import { sha256 } from "@noble/hashes/sha2.js";
import { hmac } from "@noble/hashes/hmac.js";
import { scrypt } from "@noble/hashes/scrypt.js";
import { gcm } from "@noble/ciphers/aes.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

import { env, deriveKey } from "./env";

const utf8Decoder = new TextDecoder();
function bytesToUtf8(b: Uint8Array): string { return utf8Decoder.decode(b); }

// ---------- base64 helpers (no Buffer — Workers-safe) ----------

function b64encode(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}
function b64decode(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64urlEncode(bytes: Uint8Array): string {
  return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(s: string): Uint8Array {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  return b64decode(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
}

function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

// ---------- Secret generation ----------

const B62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
function randB62(n: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  let out = "";
  for (let i = 0; i < n; i++) out += B62[bytes[i] % 62];
  return out;
}

export interface GeneratedSecrets {
  apiKey: string;        // sm_...  bearer token (shown once)
  signingSecret: string; // sms_... HMAC secret (shown once)
  apiKeyHash: string;    // sha256 hex — stored
  signingSecretEnc: string; // AES-256-GCM encrypted — stored
}

export function generateSecrets(): GeneratedSecrets {
  const apiKey = "sm_" + randB62(40);
  const signingSecret = "sms_" + randB62(48);
  return {
    apiKey,
    signingSecret,
    apiKeyHash: sha256Hex(apiKey),
    signingSecretEnc: encryptSecret(signingSecret),
  };
}

export function sha256Hex(data: string | Uint8Array): string {
  const bytes = typeof data === "string" ? utf8ToBytes(data) : data;
  return bytesToHex(sha256(bytes));
}

// AES-256-GCM for signingSecret at rest — format: ivB64.tagB64.ctB64 (unchanged)

export function encryptSecret(plain: string): string {
  const key = env.KEK;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = gcm(key, iv).encrypt(utf8ToBytes(plain));
  // noble gcm returns ciphertext||tag concatenated; split last 16 bytes as tag
  const tag = ct.subarray(ct.length - 16);
  const data = ct.subarray(0, ct.length - 16);
  return [b64encode(iv), b64encode(tag), b64encode(data)].join(".");
}

export function decryptSecret(blob: string): string {
  const [ivB, tagB, encB] = blob.split(".");
  if (!ivB || !tagB || !encB) throw new Error("corrupt secret blob");
  const ct = new Uint8Array(b64decode(encB).length + 16);
  ct.set(b64decode(encB), 0);
  ct.set(b64decode(tagB), b64decode(encB).length);
  const pt = gcm(env.KEK, b64decode(ivB)).decrypt(ct);
  return bytesToUtf8(pt);
}

// ---------- Dashboard password hashing (scrypt) ----------

const SCRYPT_N = 16384, SCRYPT_R = 8, SCRYPT_P = 1;

// NOTE: "|" separator — "$" gets expanded/mangled by dotenv-style env loaders
export function hashPassword(password: string): string {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const dk = scrypt(utf8ToBytes(password), salt, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, dkLen: 64 });
  return `scrypt|${SCRYPT_N}|${SCRYPT_R}|${SCRYPT_P}|${b64encode(salt)}|${b64encode(dk)}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const [algo, N, r, p, saltB, hashB] = stored.split("|");
    if (algo !== "scrypt") return false;
    const dk = scrypt(utf8ToBytes(password), b64decode(saltB), {
      N: parseInt(N), r: parseInt(r), p: parseInt(p), dkLen: 64,
    });
    return timingSafeEqualBytes(dk, b64decode(hashB));
  } catch {
    return false;
  }
}

// ---------- Session tokens (HMAC-signed cookie) ----------

export interface SessionPayload {
  sub: string;
  iat: number;
  exp: number;
}

const SESSION_TTL_SEC = 12 * 3600;

export function hmacSha256(key: string | Uint8Array, data: string | Uint8Array): Uint8Array {
  const k = typeof key === "string" ? utf8ToBytes(key) : key;
  const m = typeof data === "string" ? utf8ToBytes(data) : data;
  return hmac(sha256, k, m);
}

export function createSessionToken(sub: string): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: SessionPayload = { sub, iat: now, exp: now + SESSION_TTL_SEC };
  const body = b64urlEncode(utf8ToBytes(JSON.stringify(payload)));
  const sig = b64urlEncode(hmacSha256(env.SESSION_SECRET, body));
  return `${body}.${sig}`;
}

export function verifySessionToken(token: string | undefined): SessionPayload | null {
  if (!token) return null;
  const [body, sig] = token.split(".");
  if (!body || !sig) return null;
  const expected = b64urlEncode(hmacSha256(env.SESSION_SECRET, body));
  const a = b64urlDecode(sig);
  const b = b64urlDecode(expected);
  if (!timingSafeEqualBytes(a, b)) return null;
  try {
    const payload = JSON.parse(bytesToUtf8(b64urlDecode(body))) as SessionPayload;
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

export { deriveKey };
