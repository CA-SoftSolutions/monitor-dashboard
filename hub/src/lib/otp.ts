import { createHash, randomInt, timingSafeEqual } from "node:crypto";
import { env } from "./env";

// In-memory OTP store (Phase 1 — no DB). Single admin user makes this sufficient.
const OTP_TTL_MS = 10 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_ATTEMPTS = 5;
const MAX_PENDING = 100; // bound memory

interface PendingOtp {
  email: string;
  hash: string;
  expiresAt: number;
  attempts: number;
  lastSentAt: number;
}

const pending = new Map<string, PendingOtp>();

function hashCode(username: string, code: string): string {
  // pepper with session secret so a memory dump alone doesn't reveal valid codes
  return createHash("sha256").update(`${username}:${code}:${env.SESSION_SECRET}`).digest("hex");
}

export function requestOtp(username: string, email: string): { code?: string; retryAfterSec?: number } {
  const now = Date.now();
  const existing = pending.get(username);
  if (existing && now - existing.lastSentAt < RESEND_COOLDOWN_MS) {
    return { retryAfterSec: Math.ceil((RESEND_COOLDOWN_MS - (now - existing.lastSentAt)) / 1000) };
  }
  // bound map size
  if (pending.size >= MAX_PENDING) {
    for (const [k, v] of pending) if (v.expiresAt < now) pending.delete(k);
    if (pending.size >= MAX_PENDING) pending.clear();
  }
  const code = String(randomInt(0, 1000000)).padStart(6, "0");
  pending.set(username, {
    email,
    hash: hashCode(username, code),
    expiresAt: now + OTP_TTL_MS,
    attempts: 0,
    lastSentAt: now,
  });
  // Dev-only echo to server console — code is for the caller to EMAIL, never to the client
  if (env.OTP_DEV_ECHO && process.env.NODE_ENV !== "production") {
    console.log(`[otp-dev] code for ${username}: ${code}`);
  }
  return { code };
}

export type OtpResult = "ok" | "invalid" | "expired" | "too_many_attempts" | "not_pending";

export function verifyOtp(username: string, code: string): OtpResult {
  const p = pending.get(username);
  if (!p) return "not_pending";
  if (Date.now() > p.expiresAt) {
    pending.delete(username);
    return "expired";
  }
  if (p.attempts >= MAX_ATTEMPTS) {
    pending.delete(username);
    return "too_many_attempts";
  }
  p.attempts++;
  const candidate = Buffer.from(hashCode(username, code.trim()));
  const expected = Buffer.from(p.hash);
  if (candidate.length !== expected.length || !timingSafeEqual(candidate, expected)) {
    return p.attempts >= MAX_ATTEMPTS ? "too_many_attempts" : "invalid";
  }
  pending.delete(username); // single-use
  return "ok";
}
