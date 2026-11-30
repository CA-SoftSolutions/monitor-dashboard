import {
  LIMITS, NONCE_TTL_MS, normalizeEndpoint, normalizeLogLevel,
  type HeartbeatPayload, type UptimeSample, type MetricPoint, type LogEvent,
} from "@site-monitor/shared";
import { getDb, ensureSchema } from "./db";
import { bg } from "./bg";

// ---------- Ring buffer (in-memory backend only) ----------

export class RingBuffer<T> {
  private buf: (T | undefined)[];
  private head = 0;
  private size = 0;
  constructor(private cap: number) {
    this.buf = new Array(cap);
  }
  push(v: T): void {
    this.buf[this.head] = v;
    this.head = (this.head + 1) % this.cap;
    if (this.size < this.cap) this.size++;
  }
  get length(): number { return this.size; }
  *iter(): Generator<T> {
    const start = this.size < this.cap ? 0 : this.head;
    for (let i = 0; i < this.size; i++) {
      yield this.buf[(start + i) % this.cap] as T;
    }
  }
  toArray(): T[] { return [...this.iter()]; }
  latest(): T | undefined {
    if (this.size === 0) return undefined;
    return this.buf[(this.head - 1 + this.cap) % this.cap];
  }
}

// ---------- Project ----------

export interface ProjectConfig {
  checkUrls?: string[];
  logPaths?: string[];
  accessLogPath?: string;
  intervalSec?: number;
  docsUrl?: string; // same-origin path (e.g. "/apidocs/") rendered as an "API Docs" button
  beaconTokenHash?: string; // sha256 hex of the public browser-beacon token (write-only ingest)
}

export interface Project {
  id: string;
  name: string;
  type: "node-agent" | "php-agent" | "external-only";
  apiKeyHash: string;
  signingSecretEnc: string;
  allowedIps?: string[];
  revoked: boolean;
  createdAt: string;
  lastSeenIp?: string;
  agentVersion?: string;
  config: ProjectConfig;
}

export type ProjectPublic = Omit<Project, "apiKeyHash" | "signingSecretEnc">;

export interface LogFilter {
  since?: string;   // ISO timestamp — only events at/after this time
  query?: string;   // substring match on line content
  source?: string;  // exact source match
}

export function toPublic(p: Project): ProjectPublic {
  const { apiKeyHash, signingSecretEnc, ...rest } = p;
  void apiKeyHash; void signingSecretEnc;
  return rest;
}

// ---------- Retention: nothing older than 24 hours is kept or shown ----------
export const RETENTION_MS = 24 * 3600 * 1000;
export function retentionCutoffIso(): string {
  return new Date(Date.now() - RETENTION_MS).toISOString();
}

// ---------- Per-project runtime state ----------

export interface UptimeState {
  byUrl: Map<string, RingBuffer<UptimeSample>>;
}

export interface MetricsState {
  byEndpoint: Map<string, RingBuffer<MetricPoint & { ts: string }>>;
}

export interface LogsState {
  lines: RingBuffer<LogEvent>;
}

export type AuditKind =
  | "project.created" | "project.deleted" | "key.rotated" | "project.revoked" | "project.unrevoked"
  | "auth.login_ok" | "auth.login_fail"
  | "ingest.auth_fail" | "ingest.sig_fail" | "ingest.replay" | "ingest.stale"
  | "ingest.rate_limited" | "ingest.bad_payload"
  | "auth.otp_sent" | "auth.otp_ok" | "auth.otp_fail" | "auth.otp_locked"
  | "auth.otp_expired" | "auth.otp_config_error" | "auth.otp_send_fail"
  | "auth.totp_enroll" | "auth.totp_ok" | "auth.totp_fail" | "auth.totp_locked"
  | "auth.passkey_reg" | "auth.passkey_login" | "auth.passkey_removed";

export interface AuditEvent {
  ts: string;
  kind: AuditKind;
  projectId?: string;
  ip?: string;
  detail?: string;
}

export interface AuditFilter {
  projectId?: string;  // exact project match (no global events)
  kind?: string;       // exact kind match
  kindPrefix?: string; // e.g. "auth" matches "auth.*"
  since?: string;      // ISO — events at/after this time
  query?: string;      // substring match on kind/ip/detail
}

interface ProjectState {
  heartbeat?: HeartbeatPayload & { receivedAt: number };
  uptime: UptimeState;
  metrics: MetricsState;
  logs: LogsState;
  rateWindow: { minute: number; count: number };
  nonces: Map<string, number>; // nonce -> expiry ts
  authFailures: { windowStart: number; count: number };
}

// ---------- Store interface (all async — D1 or memory) ----------

export interface StoreIface {
  addProject(p: Project): Promise<void>;
  getProject(id: string): Promise<Project | undefined>;
  findByKeyHash(hash: string): Promise<Project | undefined>;
  updateProject(id: string, patch: Partial<Project>): Promise<Project | undefined>;
  removeProject(id: string): Promise<boolean>;
  listProjects(): Promise<ProjectPublic[]>;

  recordHeartbeat(projectId: string, hb: HeartbeatPayload, ip: string): Promise<void>;
  recordUptime(projectId: string, samples: UptimeSample[]): Promise<void>;
  recordMetrics(projectId: string, points: MetricPoint[], ts: string): Promise<void>;
  recordLogs(projectId: string, events: LogEvent[]): Promise<void>;

  checkRateLimit(projectId: string): Promise<boolean>;
  checkNonce(projectId: string, nonce: string): Promise<boolean>;
  recordAuthFailure(projectId: string | undefined, kind: AuditKind, ip: string, detail?: string): Promise<void>;
  authFailureCount(projectId: string): Promise<number>;
  // Fire-and-forget: schedules the write via ctx.waitUntil on Workers.
  auditEvent(e: Omit<AuditEvent, "ts"> & { ts?: string }): void;

  getHeartbeat(projectId: string): Promise<(HeartbeatPayload & { receivedAt: number }) | undefined>;
  getUptime(projectId: string, url?: string, limit?: number): Promise<UptimeSample[]>;
  getMetrics(projectId: string, limit?: number): Promise<(MetricPoint & { ts: string })[]>;
  getLogs(projectId: string, limit?: number, level?: string, opts?: LogFilter): Promise<LogEvent[]>;
  getAudit(limit?: number, opts?: AuditFilter): Promise<AuditEvent[]>;
  statusOf(p: ProjectPublic): Promise<{
    agent: "online" | "offline" | "never";
    uptime?: { ok: boolean; statusCode?: number; latencyMs?: number; ts?: string; url?: string };
    lastHeartbeat?: string;
  }>;
}

// ================= In-memory backend (local dev / fallback) =================

class MemoryStore implements StoreIface {
  projects = new Map<string, Project>();
  private states = new Map<string, ProjectState>();
  audit = new RingBuffer<AuditEvent>(2000);

  private state(id: string): ProjectState {
    let s = this.states.get(id);
    if (!s) {
      s = {
        uptime: { byUrl: new Map() },
        metrics: { byEndpoint: new Map() },
        logs: { lines: new RingBuffer(LIMITS.MAX_EVENTS_LOG) },
        rateWindow: { minute: 0, count: 0 },
        nonces: new Map(),
        authFailures: { windowStart: Date.now(), count: 0 },
      };
      this.states.set(id, s);
    }
    return s;
  }

  async addProject(p: Project): Promise<void> {
    this.projects.set(p.id, p);
    this.state(p.id);
    this.audit.push({ ts: new Date().toISOString(), kind: "project.created", projectId: p.id });
  }

  async getProject(id: string): Promise<Project | undefined> {
    return this.projects.get(id);
  }

  async findByKeyHash(hash: string): Promise<Project | undefined> {
    for (const p of this.projects.values()) {
      if (p.apiKeyHash === hash) return p;
    }
    return undefined;
  }

  async updateProject(id: string, patch: Partial<Project>): Promise<Project | undefined> {
    const p = this.projects.get(id);
    if (!p) return undefined;
    const next = { ...p, ...patch };
    this.projects.set(id, next);
    return next;
  }

  async removeProject(id: string): Promise<boolean> {
    const ok = this.projects.delete(id);
    if (ok) {
      this.states.delete(id);
      this.audit.push({ ts: new Date().toISOString(), kind: "project.deleted", projectId: id });
    }
    return ok;
  }

  async listProjects(): Promise<ProjectPublic[]> {
    return [...this.projects.values()].map(toPublic);
  }

  async recordHeartbeat(projectId: string, hb: HeartbeatPayload, ip: string): Promise<void> {
    const p = this.projects.get(projectId);
    if (p) {
      p.lastSeenIp = ip;
      if (p.agentVersion !== hb.agentVersion) p.agentVersion = hb.agentVersion;
    }
    this.state(projectId).heartbeat = { ...hb, receivedAt: Date.now() };
  }

  async recordUptime(projectId: string, samples: UptimeSample[]): Promise<void> {
    const s = this.state(projectId);
    for (const smp of samples) {
      const url = String(smp.url ?? "").slice(0, LIMITS.MAX_URL_LEN);
      if (!url) continue;
      let buf = s.uptime.byUrl.get(url);
      if (!buf) {
        buf = new RingBuffer(LIMITS.MAX_UPTIME_SAMPLES_BUF);
        s.uptime.byUrl.set(url, buf);
      }
      buf.push({
        url,
        ok: !!smp.ok,
        statusCode: typeof smp.statusCode === "number" ? smp.statusCode : undefined,
        latencyMs: typeof smp.latencyMs === "number" ? smp.latencyMs : undefined,
        error: typeof smp.error === "string" ? smp.error.slice(0, 300) : undefined,
        ts: new Date().toISOString(),
      });
    }
  }

  async recordMetrics(projectId: string, points: MetricPoint[], ts: string): Promise<void> {
    const s = this.state(projectId);
    const bucketTs = ts || new Date().toISOString();
    for (const pt of points) {
      const endpoint = normalizeEndpoint(String(pt.endpoint ?? "/"));
      let buf = s.metrics.byEndpoint.get(endpoint);
      if (!buf) {
        buf = new RingBuffer(LIMITS.MAX_METRIC_BUCKETS);
        s.metrics.byEndpoint.set(endpoint, buf);
      }
      buf.push({
        endpoint,
        method: typeof pt.method === "string" ? pt.method.slice(0, 10).toUpperCase() : undefined,
        count: Math.max(0, Math.min(1_000_000, Math.floor(pt.count || 0))),
        errors4xx: Math.max(0, Math.floor(pt.errors4xx || 0)),
        errors5xx: Math.max(0, Math.floor(pt.errors5xx || 0)),
        latencyMs: pt.latencyMs && typeof pt.latencyMs === "object"
          ? {
              p50: Math.max(0, pt.latencyMs.p50 || 0),
              p95: Math.max(0, pt.latencyMs.p95 || 0),
              p99: Math.max(0, pt.latencyMs.p99 || 0),
            }
          : undefined,
        ts: bucketTs,
      });
    }
  }

  async recordLogs(projectId: string, events: LogEvent[]): Promise<void> {
    const s = this.state(projectId);
    for (const ev of events) {
      const line = String(ev.line ?? "").slice(0, LIMITS.MAX_LOG_LINE);
      if (!line) continue;
      s.logs.lines.push({
        source: String(ev.source ?? "agent").slice(0, 60),
        level: normalizeLogLevel(ev.level),
        line,
        ts: typeof ev.ts === "string" ? ev.ts.slice(0, 40) : new Date().toISOString(),
      });
    }
  }

  async checkRateLimit(projectId: string): Promise<boolean> {
    const s = this.state(projectId);
    const minute = Math.floor(Date.now() / 60000);
    if (s.rateWindow.minute !== minute) {
      s.rateWindow = { minute, count: 0 };
    }
    s.rateWindow.count++;
    return s.rateWindow.count <= LIMITS.MAX_INGEST_PER_MIN;
  }

  async checkNonce(projectId: string, nonce: string): Promise<boolean> {
    const s = this.state(projectId);
    const now = Date.now();
    if (s.nonces.size > 5000) {
      for (const [n, exp] of s.nonces) if (exp < now) s.nonces.delete(n);
    }
    if (s.nonces.has(nonce)) return false;
    s.nonces.set(nonce, now + NONCE_TTL_MS);
    return true;
  }

  async recordAuthFailure(projectId: string | undefined, kind: AuditKind, ip: string, detail?: string): Promise<void> {
    this.audit.push({ ts: new Date().toISOString(), kind, projectId, ip, detail });
    if (projectId) {
      const s = this.state(projectId);
      const now = Date.now();
      if (now - s.authFailures.windowStart > 3600_000) {
        s.authFailures = { windowStart: now, count: 0 };
      }
      s.authFailures.count++;
    }
  }

  async authFailureCount(projectId: string): Promise<number> {
    return this.state(projectId).authFailures.count;
  }

  async auditEvent(e: Omit<AuditEvent, "ts"> & { ts?: string }): Promise<void> {
    this.audit.push({ ts: e.ts ?? new Date().toISOString(), kind: e.kind, projectId: e.projectId, ip: e.ip, detail: e.detail });
  }

  async getHeartbeat(projectId: string) {
    return this.state(projectId).heartbeat;
  }

  async getUptime(projectId: string, url?: string, limit?: number): Promise<UptimeSample[]> {
    const s = this.state(projectId);
    const cutoff = retentionCutoffIso();
    if (url && s.uptime.byUrl.has(url)) {
      return s.uptime.byUrl.get(url)!.toArray().filter((x) => (x.ts ?? "") >= cutoff).slice(-(limit ?? 500));
    }
    const all: UptimeSample[] = [];
    for (const buf of s.uptime.byUrl.values()) all.push(...buf.toArray());
    all.sort((a, b) => (a.ts ?? "").localeCompare(b.ts ?? ""));
    return all.filter((x) => (x.ts ?? "") >= cutoff).slice(-(limit ?? 1000));
  }

  async getMetrics(projectId: string, limit?: number): Promise<(MetricPoint & { ts: string })[]> {
    const s = this.state(projectId);
    const cutoff = retentionCutoffIso();
    const all = [];
    for (const buf of s.metrics.byEndpoint.values()) all.push(...buf.toArray());
    all.sort((a, b) => a.ts.localeCompare(b.ts));
    return all.filter((x) => x.ts >= cutoff).slice(-(limit ?? 2000));
  }

  async getLogs(projectId: string, limit?: number, level?: string, opts?: LogFilter): Promise<LogEvent[]> {
    const s = this.state(projectId);
    let arr = s.logs.lines.toArray();
    const cutoff = retentionCutoffIso();
    arr = arr.filter((l) => (l.ts ?? "") >= cutoff);
    if (level) arr = arr.filter((l) => l.level === level);
    if (opts?.since) arr = arr.filter((l) => (l.ts ?? "") >= opts.since!);
    if (opts?.source) arr = arr.filter((l) => l.source === opts.source);
    if (opts?.query) {
      const q = opts.query.toLowerCase();
      arr = arr.filter((l) => l.line.toLowerCase().includes(q));
    }
    return arr.slice(-(limit ?? 200));
  }

  async getAudit(limit = 200, opts?: AuditFilter): Promise<AuditEvent[]> {
    let arr = this.audit.toArray().reverse();
    const cutoff = retentionCutoffIso();
    arr = arr.filter((a) => a.ts >= cutoff);
    if (opts?.projectId) arr = arr.filter((a) => a.projectId === opts.projectId);
    if (opts?.kind) arr = arr.filter((a) => a.kind === opts.kind);
    if (opts?.kindPrefix) arr = arr.filter((a) => a.kind.startsWith(opts.kindPrefix! + "."));
    if (opts?.since) arr = arr.filter((a) => a.ts >= opts.since!);
    if (opts?.query) {
      const q = opts.query.toLowerCase();
      arr = arr.filter((a) =>
        a.kind.toLowerCase().includes(q) ||
        (a.ip ?? "").toLowerCase().includes(q) ||
        (a.detail ?? "").toLowerCase().includes(q));
    }
    return arr.slice(0, limit);
  }

  async statusOf(p: ProjectPublic): Promise<{
    agent: "online" | "offline" | "never";
    uptime?: { ok: boolean; statusCode?: number; latencyMs?: number; ts?: string; url?: string };
    lastHeartbeat?: string;
  }> {
    const s = this.states.get(p.id);
    const hb = s?.heartbeat;
    const interval = (p.config.intervalSec ?? 60) * 1000;
    let agent: "online" | "offline" | "never" = "never";
    if (hb) agent = Date.now() - hb.receivedAt < interval * 2.5 ? "online" : "offline";

    let latest: UptimeSample | undefined;
    if (s) {
      for (const buf of s.uptime.byUrl.values()) {
        const l = buf.latest();
        if (l && (!latest || (l.ts ?? "") > (latest.ts ?? ""))) latest = l;
      }
    }
    return {
      agent,
      lastHeartbeat: hb ? new Date(hb.receivedAt).toISOString() : undefined,
      uptime: latest
        ? { ok: latest.ok, statusCode: latest.statusCode, latencyMs: latest.latencyMs, ts: latest.ts, url: latest.url }
        : undefined,
    };
  }
}

// ================= D1 backend (Cloudflare Workers) =================

interface ProjectRow {
  id: string; name: string; type: string; api_key_hash: string;
  signing_secret_enc: string; allowed_ips: string | null; revoked: number;
  created_at: string; last_seen_ip: string | null; agent_version: string | null;
  config: string;
}

function rowToProject(r: ProjectRow): Project {
  let allowedIps: string[] | undefined;
  let config: ProjectConfig = {};
  try { allowedIps = r.allowed_ips ? JSON.parse(r.allowed_ips) : undefined; } catch { /* */ }
  try { config = r.config ? JSON.parse(r.config) : {}; } catch { /* */ }
  return {
    id: r.id, name: r.name,
    type: r.type as Project["type"],
    apiKeyHash: r.api_key_hash,
    signingSecretEnc: r.signing_secret_enc,
    allowedIps,
    revoked: !!r.revoked,
    createdAt: r.created_at,
    lastSeenIp: r.last_seen_ip ?? undefined,
    agentVersion: r.agent_version ?? undefined,
    config,
  };
}

const AUDIT_KEEP = 5000;

// Pruning scans a project's rows, so it must NOT run on every ingest write —
// that was the D1 rows-read blowout. Throttle to once per project per interval
// per isolate; the time-based indexes keep each prune cheap regardless.
const PRUNE_EVERY_MS = 10 * 60 * 1000;
const lastPruneAt = new Map<string, number>();

class D1Store implements StoreIface {
  constructor(private db: D1Database) {}

  private pruneDue(projectId: string): boolean {
    const now = Date.now();
    const last = lastPruneAt.get(projectId) ?? 0;
    if (now - last < PRUNE_EVERY_MS) return false;
    lastPruneAt.set(projectId, now);
    if (lastPruneAt.size > 500) {
      for (const [k, v] of lastPruneAt) if (now - v > PRUNE_EVERY_MS * 4) lastPruneAt.delete(k);
    }
    return true;
  }

  // keep only the newest `keep` rows per project
  private pruneStmt(table: string, projectCol: string, keep: number, projectId: string) {
    return this.db.prepare(
      `DELETE FROM ${table} WHERE ${projectCol}=? AND seq NOT IN (
         SELECT seq FROM ${table} WHERE ${projectCol}=? ORDER BY seq DESC LIMIT ?
       )`
    ).bind(projectId, projectId, keep);
  }

  // delete rows older than the retention cutoff for one project
  private pruneOlderStmt(table: string, projectCol: string, tsCol: string, projectId: string) {
    return this.db.prepare(
      `DELETE FROM ${table} WHERE ${projectCol}=? AND ${tsCol} < ?`
    ).bind(projectId, retentionCutoffIso());
  }

  // Throttled maintenance for one project+table: row-count cap, age retention.
  // The rate_buckets sweep rides along (indexed, tiny). At most once per
  // PRUNE_EVERY_MS per key.
  private async maybePrune(key: string, jobs: { table: string; tsCol: string; keep: number; projectId: string }[]) {
    if (!this.pruneDue(key)) return;
    const stmts: D1PreparedStatement[] = jobs.flatMap((j) => [
      this.pruneStmt(j.table, "project_id", j.keep, j.projectId),
      this.pruneOlderStmt(j.table, "project_id", j.tsCol, j.projectId),
    ]);
    stmts.push(this.db.prepare("DELETE FROM rate_buckets WHERE minute < ?")
      .bind(Math.floor((Date.now() - RETENTION_MS) / 60000)));
    await this.db.batch(stmts).catch(() => { /* prune failure must not break ingest */ });
  }

  async addProject(p: Project): Promise<void> {
    await this.db.prepare(
      `INSERT INTO projects (id,name,type,api_key_hash,signing_secret_enc,allowed_ips,revoked,created_at,last_seen_ip,agent_version,config)
       VALUES (?,?,?,?,?,?,?,?,?,?,?)`
    ).bind(
      p.id, p.name, p.type, p.apiKeyHash, p.signingSecretEnc,
      p.allowedIps ? JSON.stringify(p.allowedIps) : null,
      p.revoked ? 1 : 0, p.createdAt, p.lastSeenIp ?? null, p.agentVersion ?? null,
      JSON.stringify(p.config ?? {})
    ).run();
    await this.auditEvent({ kind: "project.created", projectId: p.id });
  }

  async getProject(id: string): Promise<Project | undefined> {
    const r = await this.db.prepare("SELECT * FROM projects WHERE id=?").bind(id).first<ProjectRow>();
    return r ? rowToProject(r) : undefined;
  }

  async findByKeyHash(hash: string): Promise<Project | undefined> {
    const r = await this.db.prepare("SELECT * FROM projects WHERE api_key_hash=?").bind(hash).first<ProjectRow>();
    return r ? rowToProject(r) : undefined;
  }

  async updateProject(id: string, patch: Partial<Project>): Promise<Project | undefined> {
    const cur = await this.getProject(id);
    if (!cur) return undefined;
    const next = { ...cur, ...patch };
    await this.db.prepare(
      `UPDATE projects SET name=?,type=?,api_key_hash=?,signing_secret_enc=?,allowed_ips=?,revoked=?,last_seen_ip=?,agent_version=?,config=? WHERE id=?`
    ).bind(
      next.name, next.type, next.apiKeyHash, next.signingSecretEnc,
      next.allowedIps ? JSON.stringify(next.allowedIps) : null,
      next.revoked ? 1 : 0, next.lastSeenIp ?? null, next.agentVersion ?? null,
      JSON.stringify(next.config ?? {}), id
    ).run();
    return next;
  }

  async removeProject(id: string): Promise<boolean> {
    const r = await this.db.prepare("DELETE FROM projects WHERE id=?").bind(id).run();
    if (!r.meta.changes) return false;
    await this.db.batch([
      this.db.prepare("DELETE FROM heartbeats WHERE project_id=?").bind(id),
      this.db.prepare("DELETE FROM uptime_samples WHERE project_id=?").bind(id),
      this.db.prepare("DELETE FROM metric_points WHERE project_id=?").bind(id),
      this.db.prepare("DELETE FROM log_events WHERE project_id=?").bind(id),
      this.db.prepare("DELETE FROM nonces WHERE project_id=?").bind(id),
      this.db.prepare("DELETE FROM rate_buckets WHERE project_id=?").bind(id),
      this.db.prepare("DELETE FROM auth_failures WHERE project_id=?").bind(id),
    ]);
    await this.auditEvent({ kind: "project.deleted", projectId: id });
    return true;
  }

  async listProjects(): Promise<ProjectPublic[]> {
    const { results } = await this.db.prepare("SELECT * FROM projects").all<ProjectRow>();
    return (results ?? []).map(rowToProject).map(toPublic);
  }

  async recordHeartbeat(projectId: string, hb: HeartbeatPayload, ip: string): Promise<void> {
    const { agentVersion, ...rest } = hb;
    void agentVersion;
    await this.db.batch([
      this.db.prepare(
        `INSERT INTO heartbeats (project_id,payload,received_at) VALUES (?,?,?)
         ON CONFLICT(project_id) DO UPDATE SET payload=excluded.payload, received_at=excluded.received_at`
      ).bind(projectId, JSON.stringify(hb), Date.now()),
      this.db.prepare("UPDATE projects SET last_seen_ip=?, agent_version=? WHERE id=?")
        .bind(ip, hb.agentVersion ?? null, projectId),
    ]);
  }

  async recordUptime(projectId: string, samples: UptimeSample[]): Promise<void> {
    const stmts: D1PreparedStatement[] = [];
    const now = new Date().toISOString();
    for (const smp of samples) {
      const url = String(smp.url ?? "").slice(0, LIMITS.MAX_URL_LEN);
      if (!url) continue;
      stmts.push(this.db.prepare(
        `INSERT INTO uptime_samples (project_id,url,ok,status_code,latency_ms,error,ts) VALUES (?,?,?,?,?,?,?)`
      ).bind(
        projectId, url, smp.ok ? 1 : 0,
        typeof smp.statusCode === "number" ? smp.statusCode : null,
        typeof smp.latencyMs === "number" ? Math.round(smp.latencyMs) : null,
        typeof smp.error === "string" ? smp.error.slice(0, 300) : null,
        now
      ));
    }
    if (stmts.length) {
      await this.db.batch(stmts);
      await this.maybePrune(`${projectId}:uptime`, [{
        table: "uptime_samples", tsCol: "ts",
        keep: LIMITS.MAX_UPTIME_SAMPLES_BUF, projectId,
      }]);
    }
  }

  async recordMetrics(projectId: string, points: MetricPoint[], ts: string): Promise<void> {
    const stmts: D1PreparedStatement[] = [];
    const bucketTs = ts || new Date().toISOString();
    for (const pt of points) {
      const endpoint = normalizeEndpoint(String(pt.endpoint ?? "/"));
      const latency = pt.latencyMs && typeof pt.latencyMs === "object"
        ? JSON.stringify({
            p50: Math.max(0, pt.latencyMs.p50 || 0),
            p95: Math.max(0, pt.latencyMs.p95 || 0),
            p99: Math.max(0, pt.latencyMs.p99 || 0),
          })
        : null;
      stmts.push(this.db.prepare(
        `INSERT INTO metric_points (project_id,endpoint,method,bucket_ts,count,errors4xx,errors5xx,latency) VALUES (?,?,?,?,?,?,?,?)`
      ).bind(
        projectId, endpoint,
        typeof pt.method === "string" ? pt.method.slice(0, 10).toUpperCase() : null,
        bucketTs,
        Math.max(0, Math.min(1_000_000, Math.floor(pt.count || 0))),
        Math.max(0, Math.floor(pt.errors4xx || 0)),
        Math.max(0, Math.floor(pt.errors5xx || 0)),
        latency
      ));
    }
    if (stmts.length) {
      await this.db.batch(stmts);
      await this.maybePrune(`${projectId}:metrics`, [{
        table: "metric_points", tsCol: "bucket_ts",
        keep: LIMITS.MAX_METRIC_BUCKETS, projectId,
      }]);
    }
  }

  async recordLogs(projectId: string, events: LogEvent[]): Promise<void> {
    const stmts: D1PreparedStatement[] = [];
    for (const ev of events) {
      const line = String(ev.line ?? "").slice(0, LIMITS.MAX_LOG_LINE);
      if (!line) continue;
      stmts.push(this.db.prepare(
        `INSERT INTO log_events (project_id,source,level,line,ts) VALUES (?,?,?,?,?)`
      ).bind(
        projectId,
        String(ev.source ?? "agent").slice(0, 60),
        normalizeLogLevel(ev.level),
        line,
        typeof ev.ts === "string" ? ev.ts.slice(0, 40) : new Date().toISOString()
      ));
    }
    if (stmts.length) {
      await this.db.batch(stmts);
      await this.maybePrune(`${projectId}:logs`, [{
        table: "log_events", tsCol: "ts",
        keep: LIMITS.MAX_EVENTS_LOG, projectId,
      }]);
    }
  }

  async checkRateLimit(projectId: string): Promise<boolean> {
    const minute = Math.floor(Date.now() / 60000);
    const row = await this.db.prepare(
      `INSERT INTO rate_buckets (project_id,minute,count) VALUES (?,?,1)
       ON CONFLICT(project_id,minute) DO UPDATE SET count=count+1
       RETURNING count`
    ).bind(projectId, minute).first<{ count: number }>();
    return (row?.count ?? 1) <= LIMITS.MAX_INGEST_PER_MIN;
  }

  async checkNonce(projectId: string, nonce: string): Promise<boolean> {
    const now = Date.now();
    const row = await this.db.prepare(
      "SELECT 1 AS x FROM nonces WHERE project_id=? AND nonce=?"
    ).bind(projectId, nonce).first();
    if (row) return false;
    await this.db.batch([
      this.db.prepare("INSERT INTO nonces (project_id,nonce,expires_at) VALUES (?,?,?)")
        .bind(projectId, nonce, now + NONCE_TTL_MS),
      this.db.prepare("DELETE FROM nonces WHERE expires_at < ?").bind(now),
    ]);
    return true;
  }

  async recordAuthFailure(projectId: string | undefined, kind: AuditKind, ip: string, detail?: string): Promise<void> {
    await this.auditEvent({ kind, projectId, ip, detail });
    if (!projectId) return;
    const now = Date.now();
    const cutoff = now - 3600_000;
    await this.db.prepare(
      `INSERT INTO auth_failures (project_id,window_start,count) VALUES (?,?,1)
       ON CONFLICT(project_id) DO UPDATE SET
         window_start = CASE WHEN auth_failures.window_start < ? THEN ? ELSE auth_failures.window_start END,
         count = CASE WHEN auth_failures.window_start < ? THEN 1 ELSE auth_failures.count + 1 END`
    ).bind(projectId, now, cutoff, now, cutoff).run();
  }

  async authFailureCount(projectId: string): Promise<number> {
    const cutoff = Date.now() - 3600_000;
    const r = await this.db.prepare(
      "SELECT count FROM auth_failures WHERE project_id=? AND window_start >= ?"
    ).bind(projectId, cutoff).first<{ count: number }>();
    return r?.count ?? 0;
  }

  async auditEvent(e: Omit<AuditEvent, "ts"> & { ts?: string }): Promise<void> {
    await this.db.prepare(
      "INSERT INTO audit_events (ts,kind,project_id,ip,detail) VALUES (?,?,?,?,?)"
    ).bind(
      e.ts ?? new Date().toISOString(), e.kind, e.projectId ?? null, e.ip ?? null, e.detail ?? null
    ).run();
    // prune occasionally — audit writes are infrequent relative to ingest
    if (Math.random() < 0.05) {
      await this.db.batch([
        this.db.prepare(
          `DELETE FROM audit_events WHERE seq NOT IN (SELECT seq FROM audit_events ORDER BY seq DESC LIMIT ?)`
        ).bind(AUDIT_KEEP),
        this.db.prepare("DELETE FROM audit_events WHERE ts < ?").bind(retentionCutoffIso()),
      ]);
    }
  }

  async getHeartbeat(projectId: string): Promise<(HeartbeatPayload & { receivedAt: number }) | undefined> {
    const r = await this.db.prepare("SELECT payload,received_at FROM heartbeats WHERE project_id=?")
      .bind(projectId).first<{ payload: string; received_at: number }>();
    if (!r) return undefined;
    try {
      return { ...(JSON.parse(r.payload) as HeartbeatPayload), receivedAt: r.received_at };
    } catch {
      return undefined;
    }
  }

  async getUptime(projectId: string, url?: string, limit?: number): Promise<UptimeSample[]> {
    const lim = limit ?? (url ? 500 : 1000);
    const cutoff = retentionCutoffIso();
    const stmt = url
      ? this.db.prepare(
          `SELECT url,ok,status_code,latency_ms,error,ts FROM uptime_samples
           WHERE project_id=? AND url=? AND ts>=? ORDER BY seq DESC LIMIT ?`
        ).bind(projectId, url, cutoff, lim)
      : this.db.prepare(
          `SELECT url,ok,status_code,latency_ms,error,ts FROM uptime_samples
           WHERE project_id=? AND ts>=? ORDER BY seq DESC LIMIT ?`
        ).bind(projectId, cutoff, lim);
    const { results } = await stmt.all<{
      url: string; ok: number; status_code: number | null;
      latency_ms: number | null; error: string | null; ts: string;
    }>();
    return (results ?? []).reverse().map((r) => ({
      url: r.url, ok: !!r.ok,
      statusCode: r.status_code ?? undefined,
      latencyMs: r.latency_ms ?? undefined,
      error: r.error ?? undefined,
      ts: r.ts,
    }));
  }

  async getMetrics(projectId: string, limit?: number): Promise<(MetricPoint & { ts: string })[]> {
    const lim = limit ?? 2000;
    const { results } = await this.db.prepare(
      `SELECT endpoint,method,bucket_ts,count,errors4xx,errors5xx,latency FROM metric_points
       WHERE project_id=? AND bucket_ts>=? ORDER BY seq DESC LIMIT ?`
    ).bind(projectId, retentionCutoffIso(), lim).all<{
      endpoint: string; method: string | null; bucket_ts: string;
      count: number; errors4xx: number; errors5xx: number; latency: string | null;
    }>();
    return (results ?? []).reverse().map((r) => ({
      endpoint: r.endpoint,
      method: r.method ?? undefined,
      count: r.count,
      errors4xx: r.errors4xx,
      errors5xx: r.errors5xx,
      latencyMs: r.latency ? JSON.parse(r.latency) : undefined,
      ts: r.bucket_ts,
    }));
  }

  async getLogs(projectId: string, limit?: number, level?: string, opts?: LogFilter): Promise<LogEvent[]> {
    const lim = limit ?? 200;
    const conds = ["project_id=?", "ts>=?"];
    const binds: (string | number)[] = [projectId, retentionCutoffIso()];
    if (level) { conds.push("level=?"); binds.push(level); }
    if (opts?.since) { conds.push("ts>=?"); binds.push(opts.since); }
    if (opts?.source) { conds.push("source=?"); binds.push(opts.source); }
    if (opts?.query) { conds.push("instr(lower(line), lower(?))>0"); binds.push(opts.query.slice(0, 200)); }
    binds.push(lim);
    const stmt = this.db.prepare(
      `SELECT source,level,line,ts FROM log_events
       WHERE ${conds.join(" AND ")} ORDER BY seq DESC LIMIT ?`
    ).bind(...binds);
    const { results } = await stmt.all<{ source: string; level: string; line: string; ts: string }>();
    return (results ?? []).reverse().map((r) => ({
      source: r.source, level: r.level as LogEvent["level"], line: r.line, ts: r.ts,
    }));
  }

  async getAudit(limit = 200, opts?: AuditFilter): Promise<AuditEvent[]> {
    const conds = ["ts >= ?"];
    const binds: (string | number)[] = [retentionCutoffIso()];
    if (opts?.projectId) { conds.push("project_id=?"); binds.push(opts.projectId); }
    if (opts?.kind) { conds.push("kind=?"); binds.push(opts.kind); }
    if (opts?.kindPrefix) { conds.push("kind LIKE ?"); binds.push(opts.kindPrefix.replace(/[%_]/g, "") + ".%"); }
    if (opts?.since) { conds.push("ts>=?"); binds.push(opts.since); }
    if (opts?.query) {
      const q = opts.query.slice(0, 200);
      conds.push("(instr(lower(kind),lower(?))>0 OR instr(lower(coalesce(ip,'')),lower(?))>0 OR instr(lower(coalesce(detail,'')),lower(?))>0)");
      binds.push(q, q, q);
    }
    binds.push(limit);
    const { results } = await this.db.prepare(
      `SELECT ts,kind,project_id,ip,detail FROM audit_events
       WHERE ${conds.join(" AND ")} ORDER BY seq DESC LIMIT ?`
    ).bind(...binds).all<{ ts: string; kind: AuditKind; project_id: string | null; ip: string | null; detail: string | null }>();
    return (results ?? []).map((r) => ({
      ts: r.ts, kind: r.kind,
      projectId: r.project_id ?? undefined,
      ip: r.ip ?? undefined,
      detail: r.detail ?? undefined,
    }));
  }

  async statusOf(p: ProjectPublic): Promise<{
    agent: "online" | "offline" | "never";
    uptime?: { ok: boolean; statusCode?: number; latencyMs?: number; ts?: string; url?: string };
    lastHeartbeat?: string;
  }> {
    const [hb, latest] = await Promise.all([
      this.getHeartbeat(p.id),
      this.db.prepare(
        `SELECT url,ok,status_code,latency_ms,ts FROM uptime_samples
         WHERE project_id=? ORDER BY seq DESC LIMIT 1`
      ).bind(p.id).first<{ url: string; ok: number; status_code: number | null; latency_ms: number | null; ts: string }>(),
    ]);
    const interval = (p.config.intervalSec ?? 60) * 1000;
    let agent: "online" | "offline" | "never" = "never";
    if (hb) agent = Date.now() - hb.receivedAt < interval * 2.5 ? "online" : "offline";
    return {
      agent,
      lastHeartbeat: hb ? new Date(hb.receivedAt).toISOString() : undefined,
      uptime: latest
        ? {
            ok: !!latest.ok,
            statusCode: latest.status_code ?? undefined,
            latencyMs: latest.latency_ms ?? undefined,
            ts: latest.ts,
            url: latest.url,
          }
        : undefined,
    };
  }
}

// ================= Backend selection =================

const g = globalThis as unknown as { __smMemoryStore?: MemoryStore };
const memoryStore = g.__smMemoryStore ?? (g.__smMemoryStore = new MemoryStore());

let implPromise: Promise<StoreIface> | null = null;

async function impl(): Promise<StoreIface> {
  if (!implPromise) {
    implPromise = (async () => {
      const db = await getDb();
      if (db) {
        await ensureSchema(db);
        return new D1Store(db);
      }
      return memoryStore;
    })().catch(() => memoryStore);
  }
  return implPromise;
}

// Facade — every call resolves the backend (D1 on Workers, memory locally)
function makeProxy(): StoreIface {
  const handler: ProxyHandler<Record<string | symbol, unknown>> = {
    get(_t, prop) {
      if (prop === "auditEvent") {
        return (e: Omit<AuditEvent, "ts"> & { ts?: string }) => {
          bg(impl().then((s) => s.auditEvent(e)));
        };
      }
      return (...args: unknown[]) =>
        impl().then((s) => (s as unknown as Record<string | symbol, (...a: unknown[]) => unknown>)[prop](...args));
    },
  };
  return new Proxy({}, handler) as unknown as StoreIface;
}

export const store: StoreIface = makeProxy();
