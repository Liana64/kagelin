# Kagelin Security Architecture & Threat Model

## Deployment Modes & Trust Boundaries

| Mode                 | Persistence                               | Encryption at Rest                                                           | Push / Reminders                                  | CalDAV                                     |
| -------------------- | ----------------------------------------- | ---------------------------------------------------------------------------- | ------------------------------------------------- | ------------------------------------------ |
| **Cloud (Supabase)** | Postgres + RLS (`user_id = auth.uid()`)   | Client-side E2EE (`xchacha20poly1305-v2`, row-bound AAD)                     | Encrypted payload decrypted in Service Worker     | Server BFF proxy + encrypted credentials   |
| **Self-Hosted**      | Single-writer SQLite (`/data/kagelin.db`) | Plaintext DB by default (ADR 0027); rely on host LUKS/ZFS or disk encryption | Server-side scheduler (Web Push / ntfy / webhook) | Server BFF proxy + AES-256-GCM credentials |
| **Guest**            | Browser localStorage / IndexedDB          | Unencrypted local browser storage                                            | Disabled                                          | Disabled (WebDAV backup only)              |

## Cryptographic Specification (Cloud E2EE)

- **KDF:** Argon2id (`crypto_pwhash_ALG_ARGON2ID13`, NFKC-normalized passphrase, `m = 64 MiB`, `t = 3`, `p = 1`, 16-byte random salt).
- **Content Cipher:** `XChaCha20-Poly1305-IETF` (`xchacha20poly1305-v2`) with 24-byte random nonce per field write.
- **Row-Bound AAD:** Length-prefixed `(scheme, userId, table, column, rowId)` prevents ciphertext transplantation across rows, columns, or accounts.
- **Key Wrapping:** Passphrase, recovery, and retired master-key envelopes use `xchacha20poly1305-v2` bound to `(userId, "encryption_keys", purpose, keyId)` (with read-only fallback for legacy `v1` wrappers).
- **Local Key Storage:** Device-cached master keys in IndexedDB are wrapped under a non-extractable WebCrypto `AES-GCM-256` `CryptoKey` with `(userId, keyId)` AAD; sign-out / lock zeroes in-memory buffers and deletes both the wrapped blob and the device wrap key.
- **Local Caches:** IndexedDB conflict copies (`kanso_conflict_copies`) and raw CalDAV `.ics` cache entries (`caldav-ics:*`) are sealed with the active master key when E2EE is unlocked.
- **Rotation Proof:** `rotation_verifier = SHA-256(KDF(masterKey, "rotation"))` ensures only a device holding the current master key can mutate `encryption_keys`.

## Metadata Visibility (Plaintext by Design)

The cloud database can observe structural metadata required for indexing, sync, and concurrency:

- Row IDs, `user_id`, timestamps (`created_at`, `updated_at`, `due_date`, `start_time`, `end_time`), completion booleans, numeric scores/priorities, `version` counters, colors, recurrence rules, and push subscription endpoints.
- Encrypted content fields live in `src/lib/supabase/fieldMap.ts` (enforced against `supabase/schema.sql` by `tests/unit/lib/supabase/fieldMap.test.ts`).

## XSS, Network & Self-Hosted Hardening

- **CSP:** Per-request 128-bit nonces with `'strict-dynamic'` and `'wasm-unsafe-eval'` (no `'unsafe-inline'` or `'unsafe-eval'` in production `script-src`). `object-src 'none'`, `base-uri 'none'`, `frame-ancestors 'none'`.
- **SSRF & Proxy Guards:** WebDAV, CalDAV, and push target endpoints validate all DNS-resolved IPs against private/link-local/CGNAT/loopback/IPv6 ranges (including `::ffff:` and `::/96`), enforce body caps, and require same-origin CSRF headers.
- **Self-Hosted Container Defaults:** Static Rust binary (`server/`, Axum + bundled SQLite) in minimal `alpine:3.21` runtime with no Node.js runtime, non-root UID, root-owned assets, `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, `no-new-privileges:true`, `127.0.0.1` loopback bind behind a TLS reverse proxy, `0o600` on SQLite DB/WAL/SHM and `secrets.json`, and per-request CSP nonces injected on static HTML.
- **Third-Party CalDAV:** Standard RFC 4791/5545 requires plaintext iCalendar fields for third-party clients; treat external CalDAV servers as trusted interop bridges rather than zero-knowledge storage.
