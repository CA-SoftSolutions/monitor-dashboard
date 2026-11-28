import { hmac } from "@noble/hashes/hmac.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { getDb } from "./db";
import { env } from "./env";
import { encryptSecret, decryptSecret } from "./crypto";

// RFC 6238 TOTP — HMAC-SHA1, 30s step, 6 digits. Pure JS, Workers-safe.

const B32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0, value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = B32_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error("invalid base32");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(out);
}

export function generateTotpSecret(): string {
  return base32Encode(crypto.getRandomValues(new Uint8Array(20)));
}

function hotp(secret: Uint8Array, counter: number): string {
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) {
    msg[i] = c & 0xff;
    c = Math.floor(c / 256);
  }
  const digest = hmac(sha1, secret, msg);
  const offset = digest[digest.length - 1] & 0x0f;
  const bin =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);
  return String(bin % 1_000_000).padStart(6, "0");
}

export function totpCode(secretB32: string, atMs: number = Date.now()): string {
  return hotp(base32Decode(secretB32), Math.floor(atMs / 1000 / 30));
}

export function verifyTotp(secretB32: string, code: string, window = 1): boolean {
  const clean = code.replace(/\s+/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  let secret: Uint8Array;
  try {
    secret = base32Decode(secretB32);
  } catch {
    return false;
  }
  const counter = Math.floor(Date.now() / 1000 / 30);
  for (let w = -window; w <= window; w++) {
    if (hotp(secret, counter + w) === clean) return true;
  }
  return false;
}

export function otpauthUrl(secretB32: string, account: string, issuer = "SiteMonitor"): string {
  const label = encodeURIComponent(`${issuer}:${account}`);
  return `otpauth://totp/${label}?secret=${secretB32}&issuer=${encodeURIComponent(issuer)}&digits=6&period=30`;
}

// ---------- admin_auth KV (D1 on Workers, memory fallback locally) ----------

const memoryKv = new Map<string, string>();
const g = globalThis as unknown as { __smAdminKv?: Map<string, string> };
const memKv = g.__smAdminKv ?? (g.__smAdminKv = memoryKv);

export async function getAdminValue(key: string): Promise<string | undefined> {
  const db = await getDb();
  if (db) {
    const r = await db.prepare("SELECT value FROM admin_auth WHERE key=?").bind(key).first<{ value: string }>();
    return r?.value;
  }
  return memKv.get(key);
}

export async function setAdminValue(key: string, value: string): Promise<void> {
  const db = await getDb();
  if (db) {
    await db.prepare(
      "INSERT INTO admin_auth (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value"
    ).bind(key, value).run();
    return;
  }
  memKv.set(key, value);
}

export async function deleteAdminValue(key: string): Promise<void> {
  const db = await getDb();
  if (db) {
    await db.prepare("DELETE FROM admin_auth WHERE key=?").bind(key).run();
    return;
  }
  memKv.delete(key);
}

// ---------- TOTP enrollment state ----------

const KEY_SECRET = "totp_secret_enc";
const KEY_PENDING = "totp_pending"; // JSON { secretB32, createdAt }
const PENDING_TTL_MS = 15 * 60 * 1000;

export async function isTotpEnabled(): Promise<boolean> {
  return (await getAdminValue(KEY_SECRET)) !== undefined;
}

export async function getTotpSecret(): Promise<string | undefined> {
  const enc = await getAdminValue(KEY_SECRET);
  if (!enc) return undefined;
  try {
    return decryptSecret(enc);
  } catch {
    return undefined;
  }
}

export async function startTotpEnrollment(): Promise<{ secret: string; otpauth: string }> {
  const secret = generateTotpSecret();
  await setAdminValue(KEY_PENDING, JSON.stringify({ secret, createdAt: Date.now() }));
  return { secret, otpauth: otpauthUrl(secret, env.DASH_USER) };
}

// Verify a code against the pending secret; on success promote to active.
export async function confirmTotpEnrollment(code: string): Promise<boolean> {
  const raw = await getAdminValue(KEY_PENDING);
  if (!raw) return false;
  let pending: { secret: string; createdAt: number };
  try {
    pending = JSON.parse(raw);
  } catch {
    return false;
  }
  if (Date.now() - pending.createdAt > PENDING_TTL_MS) {
    await deleteAdminValue(KEY_PENDING);
    return false;
  }
  // limited tries against pending enrollment
  const triesKey = "totp_pending_tries";
  const tries = parseInt((await getAdminValue(triesKey)) ?? "0", 10);
  if (tries >= 5) {
    await deleteAdminValue(KEY_PENDING);
    await deleteAdminValue(triesKey);
    return false;
  }
  if (!verifyTotp(pending.secret, code)) {
    await setAdminValue(triesKey, String(tries + 1));
    return false;
  }
  await setAdminValue(KEY_SECRET, encryptSecret(pending.secret));
  await deleteAdminValue(KEY_PENDING);
  await deleteAdminValue(triesKey);
  return true;
}

export async function hasPendingEnrollment(): Promise<boolean> {
  const raw = await getAdminValue(KEY_PENDING);
  if (!raw) return false;
  try {
    const p = JSON.parse(raw) as { createdAt: number };
    return Date.now() - p.createdAt <= PENDING_TTL_MS;
  } catch {
    return false;
  }
}

export async function disableTotp(): Promise<void> {
  await deleteAdminValue(KEY_SECRET);
  await deleteAdminValue(KEY_PENDING);
  await deleteAdminValue("totp_pending_tries");
}

export async function verifyActiveTotp(code: string): Promise<boolean> {
  const secret = await getTotpSecret();
  if (!secret) return false;
  return verifyTotp(secret, code);
}
