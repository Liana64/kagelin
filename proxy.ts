import { type NextRequest } from "next/server";
import { updateSession } from "@/lib/supabase/middleware";
import {
  contentSecurityPolicyHeader,
  generateCspNonce,
} from "@/lib/security/csp";

export async function proxy(request: NextRequest) {
  const nonce = generateCspNonce();
  const cspHeader = contentSecurityPolicyHeader({
    supabaseUrl: process.env.NEXT_PUBLIC_SUPABASE_URL,
    mode: process.env.CSP_MODE === "report-only" ? "report-only" : undefined,
    nonce,
    isDev: process.env.NODE_ENV === "development",
  });

  return await updateSession(request, { nonce, cspHeader });
}

export const config = {
  matcher: [
    // Bypass session middleware so /login redirects don't break SW precache or Firefox worker loading.
    "/((?!_next/static|_next/image|favicon.ico|sw.js|robots.txt|.*\\.(?:js|map|svg|png|jpg|jpeg|gif|webp|json|wasm|html)$).*)",
  ],
};
