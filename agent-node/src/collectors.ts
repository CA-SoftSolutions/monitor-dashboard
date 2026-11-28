import { promises as fsp, statfsSync, mkdirSync, appendFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { UptimeSample, MetricPoint, LogEvent, HeartbeatPayload } from "@site-monitor/shared";
import { normalizeEndpoint, normalizeLogLevel, LIMITS } from "@site-monitor/shared";

// ---------- host stats ----------

export function hostStats(): HeartbeatPayload["host"] {
  const total = os.totalmem();
  const free = os.freemem();
  const loadavg = os.loadavg();
  let diskUsedPct: number | undefined;
  try {
    // best-effort: statfs on cwd
    const s = statfsSync(process.cwd());
    const totalB = Number(s.blocks) * Number(s.bsize);
    const freeB = Number(s.bavail) * Number(s.bsize);
    if (totalB > 0) diskUsedPct = Math.round(((totalB - freeB) / totalB) * 1000) / 10;
  } catch { /* ignore */ }
  return {
    hostname: os.hostname(),
    loadavg: [Math.round(loadavg[0] * 100) / 100, Math.round(loadavg[1] * 100) / 100, Math.round(loadavg[2] * 100) / 100],
    memUsedPct: Math.round(((total - free) / total) * 1000) / 10,
    diskUsedPct,
  };
}

// ---------- uptime checks ----------

export async function checkUrl(url: string, timeoutMs: number): Promise<UptimeSample> {
  const t0 = Date.now();
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: ctrl.signal,
      redirect: "follow",
      headers: { "user-agent": `SiteMonitor-Agent/${process.env.SM_VERSION ?? "0.1.0"}` },
    });
    const latencyMs = Date.now() - t0;
    const ok = res.status >= 200 && res.status < 400;
    // drain body so connection can close cleanly
    await res.arrayBuffer().catch(() => {});
    return { url, ok, statusCode: res.status, latencyMs, ts: new Date().toISOString() };
  } catch (e) {
    return {
      url,
      ok: false,
      latencyMs: Date.now() - t0,
      error: e instanceof Error ? e.name === "AbortError" ? "timeout" : e.message.slice(0, 200) : "fetch failed",
      ts: new Date().toISOString(),
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function runChecks(urls: string[], timeoutMs: number): Promise<UptimeSample[]> {
  // limited concurrency to avoid hammering
  const out: UptimeSample[] = [];
  for (let i = 0; i < urls.length; i += 5) {
    const batch = urls.slice(i, i + 5);
    out.push(...(await Promise.all(batch.map((u) => checkUrl(u, timeoutMs)))));
  }
  return out;
}

// ---------- log tailing ----------

interface OffsetState { [file: string]: number }

async function readOffsets(stateDir: string): Promise<OffsetState> {
  try {
    return JSON.parse(await fsp.readFile(path.join(stateDir, "offsets.json"), "utf8")) as OffsetState;
  } catch {
    return {};
  }
}

async function writeOffsets(stateDir: string, s: OffsetState): Promise<void> {
  await fsp.mkdir(stateDir, { recursive: true });
  await fsp.writeFile(path.join(stateDir, "offsets.json"), JSON.stringify(s));
}

const MAX_READ = 1024 * 1024; // 1MB per file per run

/** Read new bytes of a file since offset; returns {chunk, newOffset}. Handles rotation. */
async function readNewBytes(file: string, offset: number): Promise<{ chunk: string; offset: number }> {
  const st = await fsp.stat(file);
  let off = offset;
  if (off > st.size) off = 0; // truncated/rotated
  if (st.size - off > MAX_READ) off = st.size - MAX_READ;
  if (st.size === off) return { chunk: "", offset: off };

  const fh = await fsp.open(file, "r");
  try {
    const len = Math.min(MAX_READ, st.size - off);
    const buf = Buffer.alloc(len);
    await fh.read(buf, 0, len, off);
    const text = buf.toString("utf8");
    // if we cut mid-UTF8-char or mid-line, that's fine — partial line handling below
    return { chunk: text, offset: off + len };
  } finally {
    await fh.close();
  }
}

export async function tailLogs(
  files: { path: string; source: string }[],
  stateDir: string,
  maxEvents = LIMITS.MAX_LOG_EVENTS_PER_REQ
): Promise<LogEvent[]> {
  const offsets = await readOffsets(stateDir);
  const events: LogEvent[] = [];
  let dirty = false;

  for (const { path: file, source } of files) {
    if (events.length >= maxEvents) break;
    try {
      const st = await fsp.stat(file);
      if (!st.isFile()) continue;
      const key = file;
      const { chunk, offset } = await readNewBytes(file, offsets[key] ?? 0);
      offsets[key] = offset;
      dirty = true;
      if (!chunk) continue;

      const hasPartial = !chunk.endsWith("\n");
      const lines = chunk.split("\n");
      // drop trailing partial line — but we already advanced offset past it.
      // To avoid losing it, rewind offset by the partial line length.
      if (hasPartial) {
        const lastLen = Buffer.byteLength(lines[lines.length - 1] ?? "", "utf8") + 1;
        offsets[key] = Math.max(0, offset - lastLen);
      }
      const complete = hasPartial ? lines.slice(0, -1) : lines;
      for (const raw of complete) {
        const line = raw.replace(/\r$/, "").slice(0, LIMITS.MAX_LOG_LINE);
        if (!line) continue;
        events.push({ source: source.slice(0, 60), level: normalizeLogLevel(detectLevel(line)), line, ts: new Date().toISOString() });
        if (events.length >= maxEvents) break;
      }
    } catch {
      // missing/unreadable file — skip, don't kill the run
    }
  }

  if (dirty) await writeOffsets(stateDir, offsets).catch(() => {});
  return events;
}

function detectLevel(line: string): LogEvent["level"] {
  if (/\b(fatal|panic|emergency|crit)\b/i.test(line)) return "fatal";
  if (/\b(error|err!|failed|exception|denied|timeout|refused)\b/i.test(line)) return "error";
  if (/\b(warn|warning)\b/i.test(line)) return "warn";
  if (/\b(debug|trace)\b/i.test(line)) return "debug";
  if (/\b(info|notice|ready|started|listening|ok)\b/i.test(line)) return "info";
  return "unknown";
}

// ---------- access-log metrics ----------

const ACCESS_RE = /"([A-Z]+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})/;

export async function parseAccessLog(
  file: string,
  stateDir: string
): Promise<MetricPoint[]> {
  try {
    const st = await fsp.stat(file);
    if (!st.isFile()) return [];
    const offsets = await readOffsets(stateDir);
    const key = "access:" + file;
    const { chunk, offset } = await readNewBytes(file, offsets[key] ?? 0);
    offsets[key] = offset;
    await writeOffsets(stateDir, offsets).catch(() => {});
    if (!chunk) return [];

    const counts = new Map<string, MetricPoint>();
    for (const raw of chunk.split("\n")) {
      const m = ACCESS_RE.exec(raw);
      if (!m) continue;
      const [, method, rawPath, statusStr] = m;
      const status = parseInt(statusStr, 10);
      const p = (rawPath.split("?")[0] || "/").slice(0, 500);
      const endpoint = normalizeEndpoint(p);
      const k = `${method} ${endpoint}`;
      let pt = counts.get(k);
      if (!pt) {
        pt = { endpoint, method, count: 0, errors4xx: 0, errors5xx: 0 };
        counts.set(k, pt);
      }
      pt.count++;
      if (status >= 400 && status < 500) pt.errors4xx++;
      if (status >= 500) pt.errors5xx++;
    }
    return [...counts.values()].slice(0, LIMITS.MAX_METRIC_POINTS);
  } catch {
    return [];
  }
}

// ---------- spool ----------

export interface SpoolItem { path: string; payload: unknown }

export async function spoolLoad(stateDir: string): Promise<SpoolItem[]> {
  try {
    const text = await fsp.readFile(path.join(stateDir, "spool.jsonl"), "utf8");
    return text.split("\n").filter(Boolean).slice(-LIMITS.MAX_LOG_EVENTS_PER_REQ * 2)
      .map((l) => { try { return JSON.parse(l) as SpoolItem; } catch { return null; } })
      .filter((x): x is SpoolItem => !!x && typeof x.path === "string");
  } catch {
    return [];
  }
}

export async function spoolSave(stateDir: string, items: SpoolItem[]): Promise<void> {
  await fsp.mkdir(stateDir, { recursive: true });
  const capped = items.slice(-500);
  await fsp.writeFile(path.join(stateDir, "spool.jsonl"), capped.map((i) => JSON.stringify(i)).join("\n") + (capped.length ? "\n" : ""));
}

export function spoolAppend(stateDir: string, item: SpoolItem): void {
  // fire-and-forget append; bounded by flush trimming
  mkdirSync(stateDir, { recursive: true });
  appendFileSync(path.join(stateDir, "spool.jsonl"), JSON.stringify(item) + "\n");
}
