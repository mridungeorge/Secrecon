import { NextResponse, type NextRequest } from "next/server";
import { createServerClient } from "@supabase/ssr";
import { SUPABASE_ANON_KEY, SUPABASE_URL, isAuthEnabled, noAuthBlocked } from "@/lib/auth/config";

/**
 * Runs on every request (Next 16 "proxy", formerly middleware):
 *  1. sets a per-request nonce-based Content-Security-Policy, and
 *  2. when auth is on, refreshes the Supabase session and sends signed-out
 *     users to /login. With auth off (local dev) step 2 is skipped.
 */
function contentSecurityPolicy(nonce: string): string {
  const dev = process.env.NODE_ENV !== "production";
  let supabaseOrigin = "";
  try { supabaseOrigin = SUPABASE_URL ? new URL(SUPABASE_URL).origin : ""; } catch { /* unset */ }
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    // React inline style attributes need 'unsafe-inline'; no script can run from a style.
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com",
    "img-src 'self' data:",
    `connect-src 'self'${supabaseOrigin ? ` ${supabaseOrigin}` : ""}`,
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
}

export async function proxy(req: NextRequest) {
  if (noAuthBlocked() && req.nextUrl.pathname !== "/api/health") {
    return new NextResponse(
      "SecRecon is running in production with sign-in off, so it refuses to serve. Configure Supabase sign-in, or set SECRECON_ALLOW_NO_AUTH=1 on a box that only listens on loopback.",
      { status: 503, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } },
    );
  }
  const nonce = btoa(crypto.randomUUID());
  const csp = contentSecurityPolicy(nonce);
  // Next reads the CSP from the REQUEST headers to stamp the nonce onto its own scripts.
  const headers = new Headers(req.headers);
  headers.set("x-nonce", nonce);
  headers.set("content-security-policy", csp);

  let res = NextResponse.next({ request: { headers } });

  if (isAuthEnabled()) {
    const supabase = createServerClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
      cookies: {
        getAll: () => req.cookies.getAll(),
        setAll: (list) => {
          list.forEach(({ name, value }) => req.cookies.set(name, value));
          res = NextResponse.next({ request: { headers } });
          list.forEach(({ name, value, options }) => res.cookies.set(name, value, options));
        },
      },
    });
    const {
      data: { user },
    } = await supabase.auth.getUser();
    const p = req.nextUrl.pathname;
    const open = p.startsWith("/login") || p.startsWith("/api/auth") || p === "/api/health";
    if (!user && !open) {
      // API callers get a 401 they can handle; pages go to the login screen.
      if (p.startsWith("/api/")) return NextResponse.json({ error: "not authenticated" }, { status: 401 });
      const url = req.nextUrl.clone();
      url.pathname = "/login";
      res = NextResponse.redirect(url);
    }
  }

  res.headers.set("content-security-policy", csp);
  return res;
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
