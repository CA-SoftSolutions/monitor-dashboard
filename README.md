# SiteMonitor

A standalone, multi-project monitoring dashboard. Watch any website or application — uptime, error logs, API traffic, response times — from one visual dashboard, without giving the dashboard direct access to your servers.

## What it does

- **Uptime monitoring** — scheduled checks of any URL/endpoint; up/down status, response time, status code history
- **Error log streaming** — agents tail application and web-server logs and ship new lines to the dashboard in near-real-time
- **API / request flow** — request counts, top endpoints, error rates, latency percentiles parsed from access logs or app metrics
- **Multi-project registry** — add projects like a library; each gets its own agent, API key, and dashboard view
- **Live-first data model** — ring buffers / in-memory store; no database required for the current phase

## Core idea: Hub + Agents

```
┌──────────────────┐         HTTPS + API key         ┌─────────────────────┐
│   Monitor Hub    │ ◄────────────────────────────── │   Agent (per project)│
│   (dashboard)    │                                  │   Node svc or       │
│   Next.js        │                                  │   PHP + cron        │
└──────────────────┘                                  └─────────────────────┘
```

- The **hub** never touches project servers. It only receives data.
- Each project runs a small **agent** that collects metrics and POSTs them to the hub.
- Agents are **send-only** — they cannot receive commands, so a compromised agent cannot control the server it runs on.

## Documentation

| Doc | Contents |
|---|---|
| [AGENTS.md](AGENTS.md) | **Binding engineering rules** — security, protocol, reliability, resources |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System design, components, data flow |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Metric/event schemas, retention, storage |
| [docs/AGENT_PROTOCOL.md](docs/AGENT_PROTOCOL.md) | Agent ↔ hub HTTP contract, auth, payloads |
| [docs/SECURITY.md](docs/SECURITY.md) | Auth model, key management, hardening checklist |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Hosting notes, cPanel/shared-hosting constraints |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Build phases and milestones |

## Project layout (planned)

```
site-monitor/
├── docs/                  # this documentation
├── hub/                   # dashboard + ingest API (Next.js)
├── agent-node/            # Node.js agent (VPS, Docker, bare metal)
├── agent-php/             # PHP + cron agent (cPanel / shared hosting)
└── shared/                # protocol types, payload schemas
```

## Status

Design phase — documentation only. No implementation yet.
