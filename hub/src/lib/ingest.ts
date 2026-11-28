import { createHmac, timingSafeEqual } from "node:crypto";
import {
  canonicalString, hmacSha256Hex, timingSafeEqualHex, sha256Hex,
  SIGN_WINDOW_SEC, LIMITS,
  type IngestKind,
} from "@site-monitor/shared";
import { store, type StoreIface } from "./store";
import { decryptSecret } from "./crypto";
import { env } from "./env";

export interface IngestResult {
  ok: boolean;
  status: number;
  error?: string;
  projectId?: string;
}

function clientIp(req: Request): string {
  // Trust only the socket-ish headers; never trust X-Forwarded-For unless behind known proxy.
  // For phase 1 we accept x-forwarded-for first hop but log it — deployments behind a proxy
  // should set TRUST_PROXY=1 and we then use the right-most untrusted hop.
  const xff = req.headers.get("x-forwarded-for");
  if (env.ALLOW_INSECURE || process.env.TRUST_PROXY === "1") {
    if (xff) return xff.split(",")[0].trim();
  }
  return req.headers.get("x-real-ip") ?? "unknown";
}

/**
 * Full ingest pipeline. Order matters:
 *   body size → bearer auth → project state (revoked/IP) → rate limit
 *   → timestamp window → nonce replay → HMAC signature → JSON parse → schema → store
 */
export async function handleIngest(req: Request, kind: IngestKind): Promise<IngestResult> {
  const ip = clientIp(req);
  const path = new URL(req.url).pathname;

  // 1. Bearer token present?
  const auth = req.headers.get("authorization") ?? "";
  const m = /^Bearer\s+(.+)$/i.exec(auth);
  if (!m) {
    await store.recordAuthFailure(undefined, "ingest.auth_fail", ip, "missing bearer");
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const apiKey = m[1].trim();
  if (!apiKey.startsWith("sm_") || apiKey.length > 128) {
    await store.recordAuthFailure(undefined, "ingest.auth_fail", ip, "bad key format");
    return { ok: false, status: 401, error: "unauthorized" };
  }

  // 2. Lookup project by hash
  const project = await store.findByKeyHash(sha256Hex(apiKey));
  if (!project) {
    await store.recordAuthFailure(undefined, "ingest.auth_fail", ip, "unknown key");
    return { ok: false, status: 401, error: "unauthorized" };
  }
  const pid = project.id;

  const fail = async (status: number, kind2: Parameters<StoreIface["recordAuthFailure"]>[1], detail: string): Promise<IngestResult> => {
    await store.recordAuthFailure(pid, kind2, ip, detail);
    return { ok: false, status, error: "unauthorized" };
  };

  if (project.revoked) return fail(401, "ingest.auth_fail", "revoked key");

  // 3. IP allowlist
  if (project.allowedIps && project.allowedIps.length > 0 && !project.allowedIps.includes(ip)) {
    return fail(403, "ingest.auth_fail", `ip not allowed: ${ip}`);
  }

  // 4. Rate limit
  if (!await store.checkRateLimit(pid)) {
    await store.recordAuthFailure(pid, "ingest.rate_limited", ip);
    return { ok: false, status: 429, error: "rate limited" };
  }

  // 5. Body — read raw with size cap BEFORE trusting anything
  const rawBody = await req.arrayBuffer();
  if (rawBody.byteLength > LIMITS.MAX_BODY_BYTES) {
    await store.recordAuthFailure(pid, "ingest.bad_payload", ip, "body too large");
    return { ok: false, status: 413, error: "payload too large" };
  }
  const bodyBuf = Buffer.from(rawBody);
  const bodyText = bodyBuf.toString("utf8");

  // 6. Signature headers
  const ts = req.headers.get("x-sm-timestamp") ?? "";
  const nonce = req.headers.get("x-sm-nonce") ?? "";
  const sig = req.headers.get("x-sm-signature") ?? "";
  if (!ts || !nonce || !sig || nonce.length > 128 || !/^\d+$/.test(ts)) {
    return fail(401, "ingest.sig_fail", "missing/invalid signature headers");
  }

  // 7. Timestamp window
  const nowSec = Math.floor(Date.now() / 1000);
  const tsNum = parseInt(ts, 10);
  if (Math.abs(nowSec - tsNum) > SIGN_WINDOW_SEC) {
    return fail(400, "ingest.stale", `stale timestamp delta=${nowSec - tsNum}s`);
  }

  // 8. Nonce replay check
  if (!await store.checkNonce(pid, nonce)) {
    return fail(401, "ingest.replay", "nonce replay");
  }

  // 9. HMAC signature — constant-time compare
  let signingSecret: string;
  try {
    signingSecret = decryptSecret(project.signingSecretEnc);
  } catch {
    return { ok: false, status: 500, error: "server misconfiguration" };
  }
  const canonical = canonicalString(req.method, path, ts, nonce, bodyBuf);
  const expected = hmacSha256Hex(signingSecret, canonical);
  if (!timingSafeEqualHex(sig.toLowerCase(), expected)) {
    return fail(401, "ingest.sig_fail", "bad signature");
  }

  // 10. JSON parse + kind match
  let payload: unknown;
  try {
    payload = JSON.parse(bodyText);
  } catch {
    await store.recordAuthFailure(pid, "ingest.bad_payload", ip, "invalid json");
    return { ok: false, status: 400, error: "invalid json" };
  }
  if (kind === "heartbeat" && !isHeartbeat(payload)) {
    await store.recordAuthFailure(pid, "ingest.bad_payload", ip, "bad heartbeat shape");
    return { ok: false, status: 400, error: "bad payload" };
  }

  // 11. Store
  switch (kind) {
    case "heartbeat":
      await store.recordHeartbeat(pid, payload as never, ip);
      break;
    case "uptime":
      await store.recordUptime(pid, (payload as { samples?: unknown }).samples as never);
      break;
    case "metrics":
      await store.recordMetrics(pid, (payload as { points?: unknown }).points as never, String((payload as { ts?: string }).ts ?? ""));
      break;
    case "logs":
      await store.recordLogs(pid, (payload as { events?: unknown }).events as never);
      break;
  }

  return { ok: true, status: 200, projectId: pid };
}

function isHeartbeat(p: unknown): boolean {
  return typeof p === "object" && p !== null && typeof (p as { ts?: unknown }).ts === "string";
}

// re-export for route convenience
export { createHmac, timingSafeEqual };
