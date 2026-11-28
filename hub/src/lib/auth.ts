import { timingSafeEqual } from "node:crypto";
import { cookies } from "next/headers";
import { verifySessionToken, verifyPassword } from "./crypto";
import { env } from "./env";
import { store } from "./store";

export const SESSION_COOKIE = "sm_session";

export async function getSession() {
  const store_ = await cookies();
  return verifySessionToken(store_.get(SESSION_COOKIE)?.value);
}

export async function isAuthed(): Promise<boolean> {
  return (await getSession()) !== null;
}

export function checkCredentials(username: string, password: string): boolean {
  if (username !== env.DASH_USER) return false;
  if (env.DASH_PASS_HASH) return verifyPassword(password, env.DASH_PASS_HASH);
  if (env.DASH_PASSWORD) {
    // constant-time-ish compare for plaintext dev fallback
    const a = Buffer.from(password);
    const b = Buffer.from(env.DASH_PASSWORD);
    return a.length === b.length && timingSafeEqual(a, b);
  }
  return false;
}

export function auditLogin(ok: boolean, ip: string): void {
  store.auditEvent({
    kind: ok ? "auth.login_ok" : "auth.login_fail",
    ip,
    detail: ok ? undefined : "bad credentials",
  });
}
