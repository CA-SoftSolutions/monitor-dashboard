export interface AgentConfig {
  hub: string;              // https://... (http only for localhost + SM_ALLOW_INSECURE=1)
  apiKey: string;           // sm_...
  signingSecret: string;    // sms_...
  agentVersion: string;
  intervalSec: number;      // report cadence, default 30
  checkUrls: string[];
  logs: { path: string; source: string }[];
  accessLogPath?: string;
  stateDir: string;         // offsets + spool
  requestTimeoutMs: number;
}

export async function loadConfig(): Promise<AgentConfig> {
  const env = process.env;
  const hub = (env.SITE_MONITOR_HUB ?? "").replace(/\/+$/, "");
  const apiKey = env.SITE_MONITOR_API_KEY ?? "";
  const signingSecret = env.SITE_MONITOR_SIGNING_SECRET ?? "";

  if (!hub || !apiKey || !signingSecret) {
    throw new Error("Missing SITE_MONITOR_HUB / SITE_MONITOR_API_KEY / SITE_MONITOR_SIGNING_SECRET");
  }
  if (!hub.startsWith("https://")) {
    const isLocal = /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?/.test(hub);
    if (!(env.SM_ALLOW_INSECURE === "1" && isLocal)) {
      throw new Error("Hub URL must be https:// (http only allowed for localhost with SM_ALLOW_INSECURE=1)");
    }
  }

  const stateDir = env.SITE_MONITOR_STATE_DIR ?? new URL("../state", import.meta.url).pathname;
  const cfgPath = env.SITE_MONITOR_CONFIG;
  let fileCfg: Partial<AgentConfig> = {};
  if (cfgPath) {
    // dynamic JSON config — secrets may also live here (chmod 600)
    const fs = await import("node:fs");
    fileCfg = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as Partial<AgentConfig>;
  }

  return {
    hub,
    apiKey,
    signingSecret,
    agentVersion: env.SITE_MONITOR_AGENT_VERSION ?? "0.1.0",
    intervalSec: clampInt(env.SITE_MONITOR_INTERVAL_SEC, fileCfg.intervalSec, 30, 15, 3600),
    checkUrls: parseList(env.SITE_MONITOR_CHECK_URLS ?? fileCfg.checkUrls),
    logs: parseLogs(env.SITE_MONITOR_LOGS ?? fileCfg.logs),
    accessLogPath: env.SITE_MONITOR_ACCESS_LOG ?? fileCfg.accessLogPath,
    stateDir,
    requestTimeoutMs: 15000,
  };
}

function clampInt(envVal: string | undefined, fileVal: number | undefined, dflt: number, min: number, max: number): number {
  const v = envVal ? parseInt(envVal, 10) : fileVal;
  if (!v || Number.isNaN(v)) return dflt;
  return Math.min(max, Math.max(min, Math.floor(v)));
}

function parseList(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String).filter((u) => /^https?:\/\//.test(u)).slice(0, 20);
  if (typeof v === "string") return v.split(",").map((s) => s.trim()).filter((u) => /^https?:\/\//.test(u)).slice(0, 20);
  return [];
}

function parseLogs(v: unknown): { path: string; source: string }[] {
  if (!Array.isArray(v)) return [];
  return v
    .map((e) => (typeof e === "string" ? { path: e, source: "log" } : { path: String((e as { path?: string }).path ?? ""), source: String((e as { source?: string }).source ?? "log") }))
    .filter((e) => e.path)
    .slice(0, 20);
}
