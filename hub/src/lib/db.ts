import { getCloudflareContext } from "@opennextjs/cloudflare";

// D1 access layer. Returns null outside the Workers runtime (local next dev/start),
// in which case the in-memory store fallback is used.

const schemaReadyByDb = new WeakMap<D1Database, Promise<void>>();

// Returns a schema-ready D1 binding, or null outside the Workers runtime.
export async function getDb(): Promise<D1Database | null> {
  let db: D1Database | undefined;
  try {
    const { env } = await getCloudflareContext();
    db = (env as unknown as { DB?: D1Database }).DB;
  } catch {
    return null;
  }
  if (!db) return null;
  let ready = schemaReadyByDb.get(db);
  if (!ready) {
    ready = ensureSchema(db).catch((e) => {
      schemaReadyByDb.delete(db!);
      throw e;
    });
    schemaReadyByDb.set(db, ready);
  }
  await ready;
  return db;
}

export async function ensureSchema(db: D1Database): Promise<void> {
  const stmts = SCHEMA.split(";")
    .map((s) => s.trim())
    .filter((s) => s.length > 0)
    .map((s) => db.prepare(s));
  for (let i = 0; i < stmts.length; i += 50) {
    await db.batch(stmts.slice(i, i + 50));
  }
}

const SCHEMA = `
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  api_key_hash TEXT NOT NULL,
  signing_secret_enc TEXT NOT NULL,
  allowed_ips TEXT,
  revoked INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  last_seen_ip TEXT,
  agent_version TEXT,
  config TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_projects_key ON projects(api_key_hash);

CREATE TABLE IF NOT EXISTS heartbeats (
  project_id TEXT PRIMARY KEY,
  payload TEXT NOT NULL,
  received_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS uptime_samples (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  url TEXT NOT NULL,
  ok INTEGER NOT NULL,
  status_code INTEGER,
  latency_ms INTEGER,
  error TEXT,
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_uptime_proj ON uptime_samples(project_id, seq);
CREATE INDEX IF NOT EXISTS idx_uptime_url ON uptime_samples(project_id, url, seq);
CREATE INDEX IF NOT EXISTS idx_uptime_ts ON uptime_samples(project_id, ts);

CREATE TABLE IF NOT EXISTS metric_points (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  method TEXT,
  bucket_ts TEXT NOT NULL,
  count INTEGER NOT NULL,
  errors4xx INTEGER NOT NULL,
  errors5xx INTEGER NOT NULL,
  latency TEXT
);
CREATE INDEX IF NOT EXISTS idx_metrics_proj ON metric_points(project_id, seq);
CREATE INDEX IF NOT EXISTS idx_metrics_ts ON metric_points(project_id, bucket_ts);

CREATE TABLE IF NOT EXISTS log_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id TEXT NOT NULL,
  source TEXT NOT NULL,
  level TEXT NOT NULL,
  line TEXT NOT NULL,
  ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_proj ON log_events(project_id, seq);
CREATE INDEX IF NOT EXISTS idx_logs_ts ON log_events(project_id, ts);

CREATE TABLE IF NOT EXISTS audit_events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  project_id TEXT,
  ip TEXT,
  detail TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_seq ON audit_events(seq);
CREATE INDEX IF NOT EXISTS idx_audit_proj ON audit_events(project_id, seq);

CREATE TABLE IF NOT EXISTS nonces (
  project_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (project_id, nonce)
);
CREATE INDEX IF NOT EXISTS idx_nonces_exp ON nonces(expires_at);

CREATE TABLE IF NOT EXISTS rate_buckets (
  project_id TEXT NOT NULL,
  minute INTEGER NOT NULL,
  count INTEGER NOT NULL,
  PRIMARY KEY (project_id, minute)
);
CREATE INDEX IF NOT EXISTS idx_rate_min ON rate_buckets(minute);

CREATE TABLE IF NOT EXISTS auth_failures (
  project_id TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS passkeys (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL,
  transports TEXT NOT NULL DEFAULT '[]',
  device_type TEXT NOT NULL DEFAULT '',
  backed_up INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(username);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  flow_id TEXT PRIMARY KEY,
  challenge TEXT NOT NULL,
  kind TEXT NOT NULL,
  username TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_auth (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`;
