// Hub environment configuration. All secrets come from env — never hardcode.

function req(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var: ${name}`);
  return v;
}

export const env = {
  // 32-byte hex or any passphrase; stretched to 32 bytes via scrypt
  get KEK(): Uint8Array {
    return deriveKey(req("SITE_MONITOR_KEK"));
  },
  get DASH_USER(): string {
    return process.env.SITE_MONITOR_USER ?? "admin";
  },
  // Preferred: scrypt hash "scrypt|N|r|p|saltB64|hashB64" (no "$" — env loaders expand it)
  // Dev fallback: plaintext SITE_MONITOR_PASSWORD (hashed at compare time)
  get DASH_PASS_HASH(): string | undefined {
    return process.env.SITE_MONITOR_PASS_HASH;
  },
  get DASH_PASSWORD(): string | undefined {
    return process.env.SITE_MONITOR_PASSWORD;
  },
  get SESSION_SECRET(): string {
    return process.env.SITE_MONITOR_SESSION_SECRET ?? req("SITE_MONITOR_KEK");
  },
  get ADMIN_EMAIL(): string {
    return process.env.SITE_MONITOR_ADMIN_EMAIL ?? "";
  },
  // Break-glass second factor used only when TOTP is not yet enrolled and
  // email OTP is unavailable (e.g. fresh Workers deploy, no SMTP). Once TOTP
  // is enrolled this is ignored entirely.
  get SETUP_CODE(): string {
    return process.env.SITE_MONITOR_SETUP_CODE ?? "";
  },
  get OTP_DEV_ECHO(): boolean {
    return process.env.SITE_MONITOR_OTP_DEV_ECHO === "1";
  },
  get SMTP_HOST(): string {
    return process.env.SMTP_HOST ?? "localhost";
  },
  get SMTP_PORT(): number | undefined {
    const v = process.env.SMTP_PORT;
    if (!v) return undefined;
    const n = parseInt(v, 10);
    return Number.isInteger(n) && n > 0 && n <= 65535 ? n : undefined;
  },
  get SMTP_SECURE(): boolean {
    return process.env.SMTP_SECURE === "true";
  },
  get SMTP_REQUIRE_TLS(): boolean {
    return process.env.SMTP_REQUIRE_TLS !== "false";
  },
  get SMTP_USER(): string {
    return process.env.SMTP_USER ?? "";
  },
  get SMTP_PASS(): string {
    return process.env.SMTP_PASS ?? "";
  },
  get SMTP_FROM(): string {
    return process.env.SMTP_FROM ?? "";
  },
  get OTP_BCC(): string[] {
    return (process.env.SITE_MONITOR_OTP_BCC ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(s))
      .slice(0, 10);
  },
  get ALLOW_INSECURE(): boolean {
    return process.env.SITE_MONITOR_ALLOW_INSECURE === "1";
  },
  // Swagger docs proxy — upstream API docs + HTTP Basic credentials (base64 user:pass).
  // Both optional: when unset the /apidocs proxy returns 404.
  get DOCS_UPSTREAM(): string {
    return (process.env.SM_DOCS_UPSTREAM ?? "https://api.oorumuravum.com").replace(/\/+$/, "");
  },
  get DOCS_AUTH(): string {
    return process.env.SM_DOCS_AUTH ?? "";
  },
  get RP_ID(): string {
    return process.env.SITE_MONITOR_RP_ID ?? "localhost";
  },
  get ORIGIN(): string {
    return process.env.SITE_MONITOR_ORIGIN ?? "http://localhost:3100";
  },
  get PORT(): number {
    return parseInt(process.env.PORT ?? "3100", 10);
  },
};

import { scrypt } from "@noble/hashes/scrypt.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";

const keyCache = new Map<string, Uint8Array>();
export function deriveKey(passphrase: string): Uint8Array {
  const cached = keyCache.get(passphrase);
  if (cached) return cached;
  // If it's 64-hex, use directly; otherwise scrypt-stretch
  const key = /^[0-9a-f]{64}$/i.test(passphrase)
    ? hexToBytes(passphrase)
    : scrypt(utf8ToBytes(passphrase), utf8ToBytes("site-monitor-kek"), { N: 16384, r: 8, p: 1, dkLen: 32 });
  keyCache.set(passphrase, key);
  return key;
}

export function fingerprint(s: string): string {
  return bytesToHex(sha256(utf8ToBytes(s))).slice(0, 12);
}
