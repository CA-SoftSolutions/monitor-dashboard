import { NextRequest, NextResponse } from "next/server";
import { checkCredentials, auditLogin } from "@/lib/auth";
import { requestOtp } from "@/lib/otp";
import { sendOtpEmail, isMailConfigured } from "@/lib/mailer";
import { isTotpEnabled } from "@/lib/totp";
import { env } from "@/lib/env";
import { store } from "@/lib/store";

export const dynamic = "force-dynamic";

// In-memory throttles: 10 login attempts / 5 min per IP; 5 OTP sends / 10 min per IP
const attempts = new Map<string, { windowStart: number; count: number }>();
const otpSends = new Map<string, { windowStart: number; count: number }>();
const MAX_ATTEMPTS = 10;
const MAX_OTP_SENDS = 5;
const WINDOW_MS = 5 * 60 * 1000;
const OTP_WINDOW_MS = 10 * 60 * 1000;

function throttle(map: Map<string, { windowStart: number; count: number }>, key: string, max: number, windowMs: number): boolean {
  const now = Date.now();
  const a = map.get(key);
  if (!a || now - a.windowStart > windowMs) {
    map.set(key, { windowStart: now, count: 1 });
    return false;
  }
  a.count++;
  return a.count > max;
}

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "local";
  if (throttle(attempts, ip, MAX_ATTEMPTS, WINDOW_MS)) {
    return NextResponse.json({ ok: false, error: "too many attempts" }, { status: 429 });
  }

  let body: { username?: string; password?: string };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  const username = String(body.username ?? "").slice(0, 100);
  const password = String(body.password ?? "").slice(0, 200);

  if (!checkCredentials(username, password)) {
    auditLogin(false, ip);
    return NextResponse.json({ ok: false, error: "invalid credentials" }, { status: 401 });
  }

  // Step 1 passed — pick the second factor. Priority: TOTP > email OTP > setup code.
  if (await isTotpEnabled()) {
    return NextResponse.json({ ok: true, otpRequired: true, method: "totp" });
  }

  if (env.ADMIN_EMAIL && isMailConfigured()) {
    if (throttle(otpSends, ip, MAX_OTP_SENDS, OTP_WINDOW_MS)) {
      return NextResponse.json({ ok: false, error: "too many codes requested" }, { status: 429 });
    }
    const { code, retryAfterSec } = requestOtp(username, env.ADMIN_EMAIL);
    if (retryAfterSec || !code) {
      return NextResponse.json({ ok: false, error: "please wait before requesting a new code", retryAfterSec }, { status: 429 });
    }
    try {
      await sendOtpEmail(env.ADMIN_EMAIL, code);
    } catch (e) {
      store.auditEvent({ kind: "auth.otp_send_fail", ip, detail: e instanceof Error ? e.message.slice(0, 120) : "send failed" });
      return NextResponse.json({ ok: false, error: "could not send verification code" }, { status: 502 });
    }
    store.auditEvent({ kind: "auth.otp_sent", ip });
    auditLogin(true, ip);
    return NextResponse.json({ ok: true, otpRequired: true, method: "email" });
  }

  // No TOTP, no mail — break-glass setup code (bootstrap path only).
  if (env.SETUP_CODE) {
    auditLogin(true, ip);
    return NextResponse.json({ ok: true, otpRequired: true, method: "setup" });
  }

  store.auditEvent({ kind: "auth.otp_config_error", ip });
  return NextResponse.json({ ok: false, error: "verification unavailable" }, { status: 503 });
}
