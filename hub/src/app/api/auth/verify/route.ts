import { NextRequest, NextResponse } from "next/server";
import { SESSION_COOKIE } from "@/lib/auth";
import { verifyOtp } from "@/lib/otp";
import { isTotpEnabled, verifyActiveTotp } from "@/lib/totp";
import { createSessionToken, hmacSha256 } from "@/lib/crypto";
import { env } from "@/lib/env";
import { store } from "@/lib/store";
import { bytesToHex } from "@noble/hashes/utils.js";

export const dynamic = "force-dynamic";

// Throttle code guesses: 20 attempts / 5 min per IP
const attempts = new Map<string, { windowStart: number; count: number }>();
const MAX_ATTEMPTS = 20;
const WINDOW_MS = 5 * 60 * 1000;

function timingSafeStrEqual(a: string, b: string): boolean {
  const ha = bytesToHex(hmacSha256(env.SESSION_SECRET, "cmp:" + a));
  const hb = bytesToHex(hmacSha256(env.SESSION_SECRET, "cmp:" + b));
  if (ha.length !== hb.length) return false;
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  return diff === 0;
}

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "local";
  const now = Date.now();
  const a = attempts.get(ip);
  if (a && now - a.windowStart <= WINDOW_MS && a.count >= MAX_ATTEMPTS) {
    return NextResponse.json({ ok: false, error: "too many attempts" }, { status: 429 });
  }
  if (!a || now - a.windowStart > WINDOW_MS) attempts.set(ip, { windowStart: now, count: 1 });
  else a.count++;

  let body: { username?: string; code?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  const username = String(body.username ?? "").slice(0, 100);
  const code = String(body.code ?? "").replace(/\s+/g, "").slice(0, 128);

  // Second factors are only ever issued for the configured admin user
  if (username !== env.DASH_USER) {
    return NextResponse.json({ ok: false, error: "invalid request" }, { status: 400 });
  }

  const finish = () => {
    const token = createSessionToken(username);
    const proto = req.headers.get("x-forwarded-proto") ?? req.nextUrl.protocol.replace(":", "");
    const res = NextResponse.json({ ok: true });
    res.cookies.set(SESSION_COOKIE, token, {
      httpOnly: true,
      secure: proto === "https",
      sameSite: "strict",
      path: "/",
      maxAge: 12 * 3600,
    });
    return res;
  };

  // 1. TOTP enrolled → it is the only code factor
  if (await isTotpEnabled()) {
    const ok = await verifyActiveTotp(code);
    store.auditEvent({
      kind: ok ? "auth.totp_ok" : "auth.totp_fail",
      ip,
      detail: `user=${username}${ok ? "" : " bad code"}`,
    });
    if (!ok) return NextResponse.json({ ok: false, error: "invalid authenticator code" }, { status: 401 });
    return finish();
  }

  // 2. Email OTP (if a code was actually issued)
  const otpResult = verifyOtp(username, code);
  if (otpResult !== "not_pending") {
    if (otpResult !== "ok") {
      store.auditEvent({
        kind: otpResult === "expired" ? "auth.otp_expired" : otpResult === "too_many_attempts" ? "auth.otp_locked" : "auth.otp_fail",
        ip,
        detail: `user=${username} result=${otpResult}`,
      });
      const msg =
        otpResult === "expired" ? "code expired — request a new one"
        : otpResult === "too_many_attempts" ? "too many wrong codes — request a new one"
        : "invalid code";
      return NextResponse.json({ ok: false, error: msg }, { status: 401 });
    }
    store.auditEvent({ kind: "auth.otp_ok", ip, detail: `user=${username}` });
    return finish();
  }

  // 3. Break-glass setup code — only reachable when no TOTP and no pending email OTP
  if (env.SETUP_CODE && timingSafeStrEqual(code, env.SETUP_CODE)) {
    store.auditEvent({ kind: "auth.login_ok", ip, detail: `setup-code login user=${username}` });
    return finish();
  }

  return NextResponse.json({ ok: false, error: "no pending code — log in again" }, { status: 401 });
}
