import { NextRequest, NextResponse } from "next/server";
import { store } from "@/lib/store";
import { sha256Hex, normalizeEndpoint, normalizeLogLevel, type LogEvent, type MetricPoint } from "@site-monitor/shared";

export const dynamic = "force-dynamic";

const MAX_EVENTS = 20;
const MAX_FIELD = 500;

interface BeaconEvent {
  kind?: string;   // "pageview" | "error" | "event"
  path?: string;   // route path for pageview/metric
  message?: string;// error/event detail
  level?: string;
  ts?: string;
}

// Public write-only ingest for browser beacons (static sites can't sign HMAC).
// Auth = per-project beacon token (sha256 stored in project config), rate-limited.
// Body is text/plain JSON so sendBeacon() works without CORS preflight.
export async function POST(req: NextRequest) {
  let body: { project?: string; token?: string; events?: BeaconEvent[] };
  try {
    body = JSON.parse(await req.text());
  } catch {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  const projectId = String(body.project ?? "").slice(0, 80);
  const token = String(body.token ?? "");
  const events = Array.isArray(body.events) ? body.events.slice(0, MAX_EVENTS) : [];
  if (!projectId || !token || events.length === 0) {
    return NextResponse.json({ ok: false, error: "bad request" }, { status: 400 });
  }

  const p = await store.getProject(projectId);
  if (!p || p.revoked) {
    return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  }

  const expected = p.config?.beaconTokenHash;
  const provided = sha256Hex(token);
  if (!expected || provided !== expected) {
    store.auditEvent({ kind: "ingest.auth_fail", projectId, ip: req.headers.get("cf-connecting-ip") ?? req.headers.get("x-forwarded-for") ?? undefined, detail: "beacon bad token" });
    return NextResponse.json({ ok: false, error: "unauthorized" }, { status: 401 });
  }

  if (!(await store.checkRateLimit(projectId))) {
    return NextResponse.json({ ok: false, error: "rate limited" }, { status: 429 });
  }

  const now = new Date().toISOString();
  const logEvents: LogEvent[] = [];
  const metricMap = new Map<string, MetricPoint>();

  for (const ev of events) {
    const ts = typeof ev.ts === "string" && !Number.isNaN(Date.parse(ev.ts)) ? ev.ts.slice(0, 40) : now;
    const kind = String(ev.kind ?? "event").slice(0, 20);
    if (kind === "pageview") {
      const path = normalizeEndpoint(String(ev.path ?? "/"));
      const mp = metricMap.get(path) ?? { endpoint: path, method: "GET", count: 0, errors4xx: 0, errors5xx: 0 };
      mp.count += 1;
      metricMap.set(path, mp);
    } else {
      const level = kind === "error" ? "error" : normalizeLogLevel(ev.level ?? "info");
      const message = String(ev.message ?? "").slice(0, MAX_FIELD) || kind;
      const path = typeof ev.path === "string" ? normalizeEndpoint(ev.path) : "";
      logEvents.push({
        source: "browser",
        level: level as LogEvent["level"],
        line: `${kind === "error" ? "ERROR" : "EVENT"} ${message}${path ? ` @ ${path}` : ""}`.slice(0, 4000),
        ts,
      });
    }
  }

  const writes: Promise<unknown>[] = [];
  if (metricMap.size) writes.push(store.recordMetrics(projectId, [...metricMap.values()], now));
  if (logEvents.length) writes.push(store.recordLogs(projectId, logEvents));
  await Promise.all(writes);

  return NextResponse.json({ ok: true, metrics: metricMap.size, logs: logEvents.length });
}

// Preflight isn't needed for text/plain sendBeacon, but allow it anyway.
export async function OPTIONS() {
  return new NextResponse(null, {
    status: 204,
    headers: {
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "POST, OPTIONS",
      "access-control-allow-headers": "content-type",
      "access-control-max-age": "86400",
    },
  });
}
