import { loadConfig } from "./config.js";
import { hostStats, runChecks, tailLogs, parseAccessLog, spoolLoad, spoolSave, spoolAppend, type SpoolItem } from "./collectors.js";
import { signedPost } from "./sender.js";
import type { HeartbeatPayload, UptimeSample, MetricPoint, LogEvent } from "@site-monitor/shared";

const POLL_MS = 5000; // spool flush cadence while waiting

async function main(): Promise<void> {
  const cfg = await loadConfig();
  console.log(`[site-monitor-agent] v${cfg.agentVersion} -> ${cfg.hub} every ${cfg.intervalSec}s`);

  // ensure state dir
  const { promises: fsp } = await import("node:fs");
  await fsp.mkdir(cfg.stateDir, { recursive: true });

  // flush anything spooled from previous downtime before first report
  await flushSpool(cfg);

  const tick = async () => {
    const errors: string[] = [];

    // 1. heartbeat
    const hb: HeartbeatPayload = {
      ts: new Date().toISOString(),
      agentVersion: cfg.agentVersion,
      protocolVersion: 1,
      host: hostStats(),
    };
    await sendOrSpool(cfg, "/api/ingest/heartbeat", hb, errors);

    // 2. uptime checks
    if (cfg.checkUrls.length) {
      const samples: UptimeSample[] = await runChecks(cfg.checkUrls, cfg.requestTimeoutMs);
      await sendOrSpool(cfg, "/api/ingest/uptime", { samples }, errors);
    }

    // 3. access-log metrics
    if (cfg.accessLogPath) {
      const points: MetricPoint[] = await parseAccessLog(cfg.accessLogPath, cfg.stateDir);
      if (points.length) {
        await sendOrSpool(cfg, "/api/ingest/metrics", { bucketSec: cfg.intervalSec, ts: new Date().toISOString(), points }, errors);
      }
    }

    // 4. log events
    if (cfg.logs.length) {
      const events: LogEvent[] = await tailLogs(cfg.logs, cfg.stateDir);
      if (events.length) {
        await sendOrSpool(cfg, "/api/ingest/logs", { events }, errors);
      }
    }

    if (errors.length) console.warn(`[site-monitor-agent] ${errors.length} payload(s) spooled:`, errors.join("; "));
  };

  await tick();
  setInterval(() => { tick().catch((e) => console.error("[site-monitor-agent] tick error:", e)); }, cfg.intervalSec * 1000);

  // try spool flush periodically in case hub was down
  setInterval(() => { flushSpool(cfg).catch(() => {}); }, POLL_MS * 12);
}

async function sendOrSpool(cfg: Awaited<ReturnType<typeof loadConfig>>, apiPath: string, payload: unknown, errors: string[]): Promise<void> {
  try {
    const r = await signedPost(cfg, apiPath, payload);
    if (!r.ok) {
      spoolAppend(cfg.stateDir, { path: apiPath, payload });
      errors.push(`${apiPath}: HTTP ${r.status}${r.error ? " " + r.error : ""}`);
    }
  } catch (e) {
    spoolAppend(cfg.stateDir, { path: apiPath, payload });
    errors.push(`${apiPath}: ${e instanceof Error ? e.message : "error"}`);
  }
}

async function flushSpool(cfg: Awaited<ReturnType<typeof loadConfig>>): Promise<void> {
  const items = await spoolLoad(cfg.stateDir);
  if (!items.length) return;
  const remaining: SpoolItem[] = [];
  for (const item of items) {
    const r = await signedPost(cfg, item.path, item.payload);
    if (!r.ok) remaining.push(item);
  }
  await spoolSave(cfg.stateDir, remaining);
  if (remaining.length < items.length) console.log(`[site-monitor-agent] flushed ${items.length - remaining.length} spooled payload(s)`);
}

main().catch((e) => {
  console.error("[site-monitor-agent] fatal:", e);
  process.exit(1);
});
