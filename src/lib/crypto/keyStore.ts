import { get, set, del } from "idb-keyval";
import { hasUserId } from "@/lib/storage/userScoped";
import { INITIAL_KEY_ID } from "@/lib/crypto/envelope";

const MASTER_KEY_STORAGE_KEY = "kagelin-master-key";
const DEVICE_WRAP_KEY_STORAGE_KEY = "kagelin-device-wrap-key";
const AES_GCM_IV_BYTES = 12;

export interface Keyring {
  keyId: string;
  key: Uint8Array;
  retired: Record<string, Uint8Array>;
}

interface StoredMasterKey {
  userId: string;
  key: Uint8Array;
  keyId?: string;
  retired?: Record<string, Uint8Array>;
}

interface WrappedStoredMasterKey {
  v: 2;
  userId: string;
  keyId: string;
  wrapKey?: CryptoKey;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

interface SerializedKeyPayload {
  key: number[];
  retired: Record<string, number[]>;
}

export interface KeyStore {
  load(userId?: string): Promise<Uint8Array | null>;
  loadKeyring(
    userId?: string,
    options?: { fresh?: boolean },
  ): Promise<Keyring | null>;
  loadUserId(options?: { fresh?: boolean }): Promise<string | null>;
  save(
    userId: string,
    key: Uint8Array,
    keyId?: string,
    retired?: Record<string, Uint8Array>,
  ): Promise<void>;
  clear(): Promise<void>;
}

let cached: StoredMasterKey | null | undefined;
let generation = 0;
let writeQueue: Promise<void> = Promise.resolve();

function enqueueWrite<T>(op: () => Promise<T>): Promise<T> {
  const next = writeQueue.then(op, op);
  writeQueue = next.then(
    () => undefined,
    () => undefined,
  );
  return next;
}

function zeroStoredKey(record: StoredMasterKey | null | undefined): void {
  if (!record) return;
  record.key.fill(0);
  if (record.retired) {
    for (const k of Object.values(record.retired)) {
      if (k instanceof Uint8Array) k.fill(0);
    }
  }
}

function replaceCached(next: StoredMasterKey | null): void {
  const prev = cached;
  cached = next;
  if (prev && prev !== next) {
    zeroStoredKey(prev);
  }
}

function isStoredMasterKey(value: unknown): value is StoredMasterKey {
  return (
    hasUserId(value) && (value as StoredMasterKey).key instanceof Uint8Array
  );
}

function isWrappedStoredMasterKey(
  value: unknown,
): value is WrappedStoredMasterKey {
  if (!hasUserId(value)) return false;
  const candidate = value as Partial<WrappedStoredMasterKey>;
  return (
    candidate.v === 2 &&
    typeof candidate.keyId === "string" &&
    candidate.iv instanceof Uint8Array &&
    candidate.ciphertext instanceof Uint8Array
  );
}

function getSubtleCrypto(): SubtleCrypto | null {
  return typeof globalThis !== "undefined" && globalThis.crypto?.subtle
    ? globalThis.crypto.subtle
    : null;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

function buildKeystoreAad(userId: string, keyId: string): ArrayBuffer {
  return toArrayBuffer(
    new TextEncoder().encode(`kagelin-keystore-v2:${userId}:${keyId}`),
  );
}

function isCryptoKey(value: unknown): value is CryptoKey {
  return (
    typeof value === "object" &&
    value !== null &&
    "type" in value &&
    "algorithm" in value &&
    "usages" in value
  );
}

async function sealStoredRecord(
  record: StoredMasterKey,
): Promise<WrappedStoredMasterKey | null> {
  const subtle = getSubtleCrypto();
  if (!subtle) return null;

  const keyId = record.keyId ?? INITIAL_KEY_ID;
  const payload: SerializedKeyPayload = {
    key: Array.from(record.key),
    retired: Object.fromEntries(
      Object.entries(record.retired ?? {}).map(([id, k]) => [
        id,
        Array.from(k),
      ]),
    ),
  };
  const plaintext = new TextEncoder().encode(JSON.stringify(payload));
  const iv = new Uint8Array(AES_GCM_IV_BYTES);
  globalThis.crypto.getRandomValues(iv);

  try {
    const wrapKey = await subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    const encrypted = await subtle.encrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(iv),
        additionalData: buildKeystoreAad(record.userId, keyId),
      },
      wrapKey,
      toArrayBuffer(plaintext),
    );
    return {
      v: 2,
      userId: record.userId,
      keyId,
      wrapKey,
      iv,
      ciphertext: new Uint8Array(encrypted),
    };
  } finally {
    plaintext.fill(0);
  }
}

async function openWrappedRecord(
  wrapped: WrappedStoredMasterKey,
): Promise<{ record: StoredMasterKey | null; transient: boolean }> {
  const subtle = getSubtleCrypto();
  if (!subtle) return { record: null, transient: true };

  const wrapKey = isCryptoKey(wrapped.wrapKey)
    ? wrapped.wrapKey
    : await get<unknown>(DEVICE_WRAP_KEY_STORAGE_KEY);
  if (!isCryptoKey(wrapKey)) return { record: null, transient: false };

  try {
    const decrypted = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(wrapped.iv),
        additionalData: buildKeystoreAad(wrapped.userId, wrapped.keyId),
      },
      wrapKey,
      toArrayBuffer(wrapped.ciphertext),
    );
    const bytes = new Uint8Array(decrypted);
    try {
      const parsed = JSON.parse(
        new TextDecoder().decode(bytes),
      ) as Partial<SerializedKeyPayload>;
      if (!Array.isArray(parsed.key)) return { record: null, transient: false };
      const retired: Record<string, Uint8Array> = {};
      if (parsed.retired && typeof parsed.retired === "object") {
        for (const [id, arr] of Object.entries(parsed.retired)) {
          if (Array.isArray(arr)) {
            retired[id] = new Uint8Array(arr);
          }
        }
      }
      return {
        record: {
          userId: wrapped.userId,
          keyId: wrapped.keyId,
          key: new Uint8Array(parsed.key),
          retired,
        },
        transient: false,
      };
    } finally {
      bytes.fill(0);
    }
  } catch {
    return { record: null, transient: false };
  }
}

async function loadRecord(fresh = false): Promise<StoredMasterKey | null> {
  if (cached === undefined || fresh) {
    const startGen = generation;
    const stored = await get<unknown>(MASTER_KEY_STORAGE_KEY);
    if (generation !== startGen) {
      return cached ?? null;
    }

    let resolved: StoredMasterKey | null = null;
    let shouldDelete = false;
    let needsUpgrade = false;

    if (isWrappedStoredMasterKey(stored)) {
      const opened = await openWrappedRecord(stored);
      if (generation !== startGen) {
        zeroStoredKey(opened.record);
        return cached ?? null;
      }
      resolved = opened.record;
      shouldDelete = resolved === null && !opened.transient;
    } else if (isStoredMasterKey(stored)) {
      resolved = stored;
      needsUpgrade = true;
    } else if (stored !== undefined) {
      shouldDelete = true;
    }

    replaceCached(resolved);
    if (shouldDelete) {
      await Promise.all([
        del(MASTER_KEY_STORAGE_KEY),
        del(DEVICE_WRAP_KEY_STORAGE_KEY),
      ]);
    } else if (needsUpgrade && resolved) {
      const snapshot: StoredMasterKey = {
        userId: resolved.userId,
        key: new Uint8Array(resolved.key),
        keyId: resolved.keyId,
        retired: Object.fromEntries(
          Object.entries(resolved.retired ?? {}).map(([id, k]) => [
            id,
            new Uint8Array(k),
          ]),
        ),
      };
      void enqueueWrite(async () => {
        try {
          if (generation !== startGen) return;
          const sealed = await sealStoredRecord(snapshot);
          if (sealed && generation === startGen) {
            await set(MASTER_KEY_STORAGE_KEY, sealed);
          }
        } finally {
          zeroStoredKey(snapshot);
        }
      });
    }
  }
  return cached ?? null;
}

async function loadOwnedRecord(
  userId?: string,
  fresh = false,
): Promise<StoredMasterKey | null> {
  const record = await loadRecord(fresh);
  if (!record) return null;
  if (userId !== undefined && record.userId !== userId) {
    await keyStore.clear();
    return null;
  }
  return record;
}

export const keyStore: KeyStore = {
  async load(userId) {
    return (await loadOwnedRecord(userId))?.key ?? null;
  },
  async loadKeyring(userId, options) {
    const record = await loadOwnedRecord(userId, options?.fresh);
    if (!record) return null;
    return {
      keyId: record.keyId ?? INITIAL_KEY_ID,
      key: record.key,
      retired: record.retired ?? {},
    };
  },
  async loadUserId(options) {
    return (await loadRecord(options?.fresh))?.userId ?? null;
  },
  async save(userId, key, keyId = INITIAL_KEY_ID, retired = {}) {
    const retiredCopy = Object.fromEntries(
      Object.entries(retired).map(([id, k]) => [id, new Uint8Array(k)]),
    );
    const record: StoredMasterKey = {
      userId,
      key: new Uint8Array(key),
      keyId,
      retired: retiredCopy,
    };
    const saveGen = ++generation;
    await enqueueWrite(async () => {
      if (generation !== saveGen) {
        zeroStoredKey(record);
        return;
      }
      const sealed = await sealStoredRecord(record);
      if (generation !== saveGen) {
        zeroStoredKey(record);
        return;
      }
      if (!sealed) {
        zeroStoredKey(record);
        throw new Error("WebCrypto subtle is required to persist keys");
      }
      await set(MASTER_KEY_STORAGE_KEY, sealed);
      if (generation === saveGen) {
        replaceCached(record);
      } else {
        zeroStoredKey(record);
        await del(MASTER_KEY_STORAGE_KEY);
      }
    });
  },
  async clear() {
    generation++;
    replaceCached(null);
    await enqueueWrite(async () => {
      await Promise.all([
        del(MASTER_KEY_STORAGE_KEY),
        del(DEVICE_WRAP_KEY_STORAGE_KEY),
      ]);
    });
  },
};
