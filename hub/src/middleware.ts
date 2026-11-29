import { NextRequest, NextResponse } from "next/server";

// Per-request CSP nonce. Next.js reads the nonce from the CSP header on the
// *request* and applies it to its own bootstrap/hydration scripts.
export function middleware(req: NextRequest) {
  const nonce = btoa(crypto.randomUUID());
  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");

  const requestHeaders = new Headers(req.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const res = NextResponse.next({ request: { headers: requestHeaders } });
  res.headers.set("Content-Security-Policy", csp);
  return res;
}

export const config = {
  // Pages only — skip API, static assets, images, files with extensions
  matcher: ["/((?!api(?:/|$)|apidocs(?:/|$)|_next/static|_next/image|favicon.ico|.*\\..*).*)"],
};
