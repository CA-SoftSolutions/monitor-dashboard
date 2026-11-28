# Roadmap

## Phase 0 — Documentation ✅
- [x] Architecture, data model, protocol, security, deployment docs

## Phase 1 — MVP ("is it up, and what broke?")

**Hub**
- [ ] Project registry (add/remove projects, generate API keys, show once)
- [ ] Ingest API: heartbeat, uptime, logs endpoints — bearer auth + HMAC signing + replay protection + validation
- [ ] Project secrets: hashed apiKey + encrypted signingSecret, IP allowlist, key rotation/revocation
- [ ] Security audit log (signature failures, logins, admin actions)
- [ ] In-memory ring-buffer store
- [ ] Dashboard: project grid (status dot, last seen, response time), per-project uptime timeline + live log stream
- [ ] Dashboard auth (single admin)

**Agent — PHP/cron** (priority: works on cPanel today)
- [ ] Uptime checks of configured URLs
- [ ] Log tailing (`~/logs/passenger.log`, access logs) with offset tracking
- [ ] Heartbeat + host stats (loadavg via `/proc/loadavg`, disk via `disk_free_space`)
- [ ] Local spool + retry on hub failure

**Agent — Node**
- [ ] Same feature set as PHP agent, daemonized
- [ ] Access-log parsing for request metrics (phase 1b)

**Exit criteria:** add the OOrum project via PHP agent on cPanel → see live up/down + error logs in dashboard.

## Phase 2 — Request flow & alerts

- [ ] Access-log parser → per-endpoint counts, 4xx/5xx rates, latency buckets
- [ ] Metrics endpoint ingestion + "requests/min" graphs
- [ ] Alert rules: downtime > N min, error spike, agent offline → webhook/email/Telegram
- [ ] External uptime checks from hub (no agent needed) for static sites
- [ ] Anomaly detection (baseline deviation alerts, signature-failure auto-flag)
- [ ] Certificate pinning option per project

## Phase 3 — Depth & polish

- [ ] SQLite persistence + longer retention (30–90 days)
- [ ] Multi-user dashboard roles (viewer vs admin)
- [ ] SSL/cert expiry monitoring, domain expiry
- [ ] Public status page (optional, token-gated)
- [ ] Agent auto-update mechanism / version reporting enforcement
- [ ] Docker images for hub + node agent; one-command installer for PHP agent

## Phase 4 — Scale

- [ ] Redis-backed store for high-cardinality metrics
- [ ] Multiple hubs / federation (agents report to nearest hub)
- [ ] Anomaly detection (baseline deviation alerts)
- [ ] Plugin model for custom collectors (DB size, queue depth, custom scripts)

## Explicit non-goals (for now)

- No APM/tracing (that's a different tool category)
- No database requirement in phase 1
- No agent command channel (send-only by design)
