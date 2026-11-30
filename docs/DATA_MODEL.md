# Data Model

Phase 1 uses **in-memory storage** (no database). All structures are per-project ring buffers; the store interface is defined so SQLite/Redis can replace it later without protocol changes.

## Project registry (persisted — hub config)

The only durable state in phase 1: the project list itself. Stored as a JSON file or env-configured seed; editable via dashboard.

```ts
interface Project {
  id: string;              // slug, e.g. "oorum-uravum"
  name: string;            // display name
  type: "node-agent" | "php-agent" | "external-only";
  agentVersion?: string;
  apiKeyHash: string;      // sha256 of bearer key; raw key shown once at creation
  signingSecretEnc: string;// AES-256-GCM encrypted signing secret (hub KEK in env)
  allowedIps?: string[];   // optional source-IP allowlist for ingest
  revoked: boolean;
  createdAt: string;       // ISO
  lastSeenIp?: string;     // last source IP that passed auth (seed for allowlist)
  config: {
    checkUrls?: string[];        // URLs the agent self-checks
    logPaths?: string[];         // files the agent tails (agent-side)
    accessLogPath?: string;      // nginx/apache/litespeed access log to parse
    statsPaths?: string[];       // optional: /proc, df, free equivalents
    intervalSec?: number;        // agent report cadence
  };
}
```

## Runtime state (in-memory, per project)

### Heartbeat / status

```ts
interface Heartbeat {
  projectId: string;
  ts: string;                    // ISO timestamp
  agentVersion: string;
  host?: {                       // optional host stats
    loadavg?: number[];
    memUsedPct?: number;
    diskUsedPct?: number;
  };
}
```

Derived status: `online` if heartbeat < 2× interval, else `agent-offline`.

### Uptime samples

```ts
interface UptimeSample {
  projectId: string;
  ts: string;
  url: string;
  ok: boolean;
  statusCode?: number;
  latencyMs?: number;
  error?: string;                // e.g. "ECONNREFUSED", "timeout"
}
```

All telemetry tables additionally enforce a **24-hour age cutoff** (`RETENTION_MS` in `hub/src/lib/store.ts`) on top of the per-project row caps — nothing older than 24h is stored or shown. Pruning is throttled per project+table (once per 10 min) and backed by `(project_id, ts)` indexes so it never scans whole tables.

Retention: ring buffer of last **10 000 samples per URL** (~7 days at 60 s cadence).

### Metrics (request flow / API hits)

```ts
interface MetricPoint {
  projectId: string;
  ts: string;                    // bucket start (e.g. per minute)
  endpoint: string;              // normalized path, e.g. "/api/obituaries"
  method?: string;
  count: number;
  errors4xx: number;
  errors5xx: number;
  latencyMs?: { p50: number; p95: number; p99: number };
}
```

Retention: **10 080 buckets per endpoint** (~7 days at 1-min resolution). Hot counters kept separately for "last hour" instant queries.

### Log events

```ts
interface LogEvent {
  projectId: string;
  ts: string;
  source: string;                // e.g. "app", "nginx", "passenger"
  level: "debug" | "info" | "warn" | "error" | "fatal" | "unknown";
  line: string;                  // raw log line (truncated to ~4 KB)
}
```

Retention: ring buffer of last **5 000 lines per project**, plus optional level-filtered index for the UI.

## Derived dashboard queries

| View | Source |
|---|---|
| Up/down now | latest UptimeSample per URL + heartbeat freshness |
| Uptime % (24h/7d) | count(ok)/count(*) over window |
| Response time graph | UptimeSample.latencyMs series |
| Request rate graph | sum(MetricPoint.count) per bucket |
| Top endpoints | group MetricPoint by endpoint |
| Error stream | LogEvent where level ∈ {error, fatal} + 5xx metric spikes |
| Host health | Heartbeat.host stats |

## Future persistence (phase 2+)

- SQLite file on hub for registry + downsampled history
- Optional Postgres for multi-hub or long retention
- Protocol unchanged — agents don't know or care
