import { store } from "./store";
import type { HeartbeatPayload, UptimeSample } from "@site-monitor/shared";

const CHECK_UA = "SiteMonitor-ExtCheck/1.0";
const TIMEOUT_MS = 12_000;

// Hub-side uptime checks for projects that can't run an agent
// (e.g. serverless/Vercel deployments). Runs on the Workers cron trigger.
export async function runExternalChecks(): Promise<void> {
  const projects = await store.listProjects();
  const targets = projects.filter(
    (p) => p.type === "external-only" && Array.isArray(p.config?.checkUrls) && p.config.checkUrls.length > 0
  );
  await Promise.allSettled(targets.map(checkProject));
}

async function checkProject(p: { id: string; config?: { checkUrls?: string[]; intervalSec?: number } }): Promise<void> {
  const urls = (p.config?.checkUrls ?? []).slice(0, 20);
  const samples: UptimeSample[] = await Promise.all(urls.map(async (url) => {
    const started = Date.now();
    try {
      const res = await fetch(url, {
        redirect: "follow",
        signal: AbortSignal.timeout(TIMEOUT_MS),
        headers: { "user-agent": CHECK_UA },
      });
      const ok = res.status < 400;
      return {
        url,
        ok,
        statusCode: res.status,
        latencyMs: Date.now() - started,
        error: ok ? undefined : `HTTP ${res.status}`,
        ts: new Date().toISOString(),
      };
    } catch (e) {
      return {
        url,
        ok: false,
        latencyMs: Date.now() - started,
        error: e instanceof Error ? e.message.slice(0, 200) : "fetch failed",
        ts: new Date().toISOString(),
      };
    }
  }));

  const hb: HeartbeatPayload = {
    ts: new Date().toISOString(),
    agentVersion: "hub-extcheck/1.0",
    protocolVersion: 1,
  };
  await store.recordHeartbeat(p.id, hb, "hub-cron");
  await store.recordUptime(p.id, samples);
}
