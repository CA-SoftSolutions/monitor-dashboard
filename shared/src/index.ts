// SiteMonitor protocol types — single source of truth for hub and agents.
// Mirrors docs/AGENT_PROTOCOL.md and docs/DATA_MODEL.md.

import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export const PROTOCOL_VERSION = 1;

// ---------- Ingest payloads (agent -> hub) ----------

export interface HeartbeatPayload {
  ts: string; // ISO 8601 UTC
  agentVersion: string;
  protocolVersion?: number;
  host?: {
    hostname?: string;
    loadavg?: number[];
    memUsedPct?: number;
    diskUsedPct?: number;
  };
}

export interface UptimeSample {
  url: string;
  ok: boolean;
  statusCode?: number;
  latencyMs?: number;
  error?: string;
  ts?: string; // ISO; hub uses receipt time for freshness
}

export interface UptimePayload {
  samples: UptimeSample[];
}

export interface MetricPoint {
  endpoint: string; // normalized: no query, no ids
  method?: string;
  count: number;
  errors4xx: number;
  errors5xx: number;
  latencyMs?: { p50: number; p95: number; p99: number };
}

export interface MetricsPayload {
  bucketSec: number;
  ts: string;
  points: MetricPoint[];
}

export interface LogEvent {
  source: string;
  level: "debug" | "info" | "warn" | "error" | "fatal" | "unknown";
  line: string; // raw line, hub caps at ~4KB
  ts?: string;
}

export interface LogsPayload {
  events: LogEvent[];
}

export type IngestKind = "heartbeat" | "uptime" | "metrics" | "logs";

// ---------- Signing ----------

export const SIGN_WINDOW_SEC = 300; // ±5 min clock skew
export const NONCE_TTL_MS = 10 * 60 * 1000; // 10 min replay cache

/** Canonical string that gets HMAC-signed. Must match agent implementations exactly. */
export function canonicalString(method: string, path: string, timestamp: string, nonce: string, body: string | Buffer): string {
  const bodyHash = sha256Hex(body);
  return `${method.toUpperCase()}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
}

export function sha256Hex(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hmacSha256Hex(secret: string, data: string): string {
  return createHmac("sha256", secret).update(data, "utf8").digest("hex");
}

export function timingSafeEqualHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, "hex");
  const bb = Buffer.from(b, "hex");
  return ba.length === bb.length && timingSafeEqual(ba, bb);
}

// ---------- Validation helpers (shared caps) ----------

export const LIMITS = {
  MAX_BODY_BYTES: 1024 * 1024, // 1 MB
  MAX_LOG_LINE: 4096,
  MAX_LOG_EVENTS_PER_REQ: 500,
  MAX_UPTIME_SAMPLES: 200,
  MAX_METRIC_POINTS: 500,
  MAX_ENDPOINT_LEN: 200,
  MAX_URL_LEN: 2048,
  MAX_EVENTS_LOG: 5000, // ring buffer per project
  MAX_UPTIME_SAMPLES_BUF: 10000,
  MAX_METRIC_BUCKETS: 10080, // ~7 days at 1-min
  MAX_INGEST_PER_MIN: 120,
} as const;

const LOG_LEVELS = new Set(["debug", "info", "warn", "error", "fatal", "unknown"]);

export function normalizeLogLevel(v: unknown): LogEvent["level"] {
  return typeof v === "string" && LOG_LEVELS.has(v as LogEvent["level"]) ? (v as LogEvent["level"]) : "unknown";
}

/** Normalize an endpoint path for metric cardinality: strip query, collapse ids. */
export function normalizeEndpoint(raw: string): string {
  let p = raw.split("?")[0].split("#")[0];
  if (!p.startsWith("/")) p = "/" + p;
  // collapse numeric / uuid / long-hex segments to :id
  p = p
    .split("/")
    .map((seg) =>
      /^\d+$/.test(seg) ||
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
      /^[0-9a-f]{16,}$/i.test(seg)
        ? ":id"
        : seg
    )
    .join("/");
  return p.slice(0, LIMITS.MAX_ENDPOINT_LEN) || "/";
}
