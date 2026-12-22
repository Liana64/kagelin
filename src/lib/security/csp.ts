export interface CspOptions {
  supabaseUrl?: string;
  mode?: "enforce" | "report-only";
  selfHosted?: boolean;
  nonce?: string;
  isDev?: boolean;
}

export const CSP_NONCE_HEADER = "x-nonce";

const TURNSTILE = "https://challenges.cloudflare.com";
const VALID_NONCE_RE = /^[A-Za-z0-9+/=_-]{16,128}$/;

export function generateCspNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function parseUrl(url: string | undefined): URL | null {
  if (!url) return null;
  try {
    return new URL(url);
  } catch {
    return null;
  }
}

export function contentSecurityPolicyHeader(options: CspOptions = {}): {
  key: string;
  value: string;
} {
  const supabase = parseUrl(options.supabaseUrl);

  const supabaseWs = supabase
    ? `${supabase.protocol === "http:" ? "ws:" : "wss:"}//${supabase.host}`
    : null;

  const connectSrc = options.selfHosted
    ? ["'self'"]
    : [
        "'self'",
        supabase?.origin,
        supabaseWs,
        // Direct calendar sync (Google / Microsoft)
        "https://www.googleapis.com",
        "https://graph.microsoft.com",
        // HaveIBeenPwned password breach check
        "https://api.pwnedpasswords.com",
        TURNSTILE,
      ].filter((source): source is string => Boolean(source));

  const validNonce =
    options.nonce && VALID_NONCE_RE.test(options.nonce)
      ? options.nonce
      : undefined;

  const scriptSrc = validNonce
    ? [
        "'self'",
        `'nonce-${validNonce}'`,
        "'strict-dynamic'",
        "'wasm-unsafe-eval'",
        ...(options.isDev ? ["'unsafe-eval'"] : []),
        ...(!options.selfHosted ? [TURNSTILE] : []),
      ]
    : options.selfHosted
      ? ["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'"]
      : ["'self'", "'unsafe-inline'", "'wasm-unsafe-eval'", TURNSTILE];

  const directives: Record<string, string[]> = {
    "default-src": ["'self'"],
    "script-src": scriptSrc,
    // Next.js runtime, Tailwind inline styles, and next/font inject un-nonced styles
    "style-src": ["'self'", "'unsafe-inline'"],
    "img-src": ["'self'", "data:", "blob:"],
    "connect-src": connectSrc,
    "frame-src": options.selfHosted ? ["'none'"] : [TURNSTILE],
    "worker-src": ["'self'"],
    "object-src": ["'none'"],
    "base-uri": ["'none'"],
    "form-action": ["'self'"],
    "frame-ancestors": ["'none'"],
  };

  const mode = options.mode ?? "enforce";

  return {
    key:
      mode === "report-only"
        ? "Content-Security-Policy-Report-Only"
        : "Content-Security-Policy",
    value: Object.entries(directives)
      .map(([name, sources]) => [name, ...sources].join(" "))
      .join("; "),
  };
}
