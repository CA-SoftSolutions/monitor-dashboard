# Architecture

## Overview

SiteMonitor is a hub-and-spoke system:

- **Hub** — a single web app that stores project registry, receives agent data, and renders dashboards.
- **Agents** — small collectors deployed on/near each monitored project. They pull local data (logs, process stats, self-checks) and push it to the hub.

The hub has **no inbound access to project servers** — all data flow is agent → hub over HTTPS. This keeps credentials off remote machines and means adding a project never requires opening firewall ports or giving the hub SSH access.

## Components

### Hub (`hub/`)

Next.js application (App Router) with two surfaces:

1. **Dashboard UI** — project overview, per-project drill-down, live graphs, log stream, alerts.
2. **Ingest API** — `POST /api/ingest/*` endpoints that accept authenticated agent payloads.

Internally:

- **Registry** — list of projects: name, type, agent version, API key hash, config (check URLs, log paths, intervals).
- **Metrics store** — in-memory ring buffers per project per metric (phase 1). Swappable for SQLite/Redis later without changing the agent protocol.
- **Event bus** — lightweight pub/sub so the UI can stream live updates (SSE or WebSocket).
- **Auth** — dashboard login (single admin or simple user accounts); agent auth via per-project bearer keys.

### Agent — Node (`agent-node/`)

A small long-running Node process for VPS/Docker/bare-metal hosts:

- Schedules checks (uptime pings, log tails, stats collection)
- Batches and POSTs payloads to the hub every N seconds
- Buffers locally if the hub is unreachable, flushes on reconnect
- No inbound ports required — pure outbound HTTPS

### Agent — PHP/cron (`agent-php/`)

For cPanel / shared hosting where a daemon is not possible (and where extra processes count against LVE limits — see DEPLOYMENT.md):

- A single PHP script run by cron every 1–5 minutes
- Each run: collect → POST → exit (zero resident processes)
- Same payload format as the Node agent — the hub can't tell the difference

## Data flow

```
Agent                          Hub
─────                          ───
collect metrics ──POST /ingest/metrics──► ring buffer ──► dashboard graphs
collect log lines ─POST /ingest/logs────► log store ────► live log view
heartbeat ────────POST /ingest/heartbeat─► status ──────► up/down indicator
```

- **Heartbeat** — agent sends a heartbeat every cycle; hub marks a project "agent offline" if heartbeats stop (distinguishes "site down" from "agent down").
- **Uptime checks** — two modes:
  - *Self-check*: agent pings its own local URLs (fast, no external dependency)
  - *External check* (phase 2): hub pings public URLs itself for true external uptime

## Latency & freshness targets

| Signal | Freshness |
|---|---|
| Uptime status | ≤ 60 s |
| API metrics | ≤ 60 s |
| Log lines | ≤ 60 s (cron agents) / ~5 s (Node agents) |
| Dashboard UI | live via SSE push |

## Failure handling

- **Hub down** → agents buffer payloads (bounded, e.g. last 500 events) and retry with backoff.
- **Agent down** → hub shows project as "no data / agent offline"; last known state preserved.
- **Site down but agent up** → uptime checks fail → red status; logs may still flow (e.g. server alive, app crashed).
- **Agent and site both down** → project shows offline; optional phase-2 external checks distinguish server-down vs app-down.

## Why not direct monitoring?

Having the hub poll servers directly would require SSH/credentials on every project — a large security surface. Agents invert this: each project only *sends* signed data outward, and revoking access = deleting one API key in the hub.
