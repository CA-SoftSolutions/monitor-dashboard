# Deployment Notes

## Hub

- Any Node.js host: VPS, Docker, or even the same cPanel account (as a fourth Passenger app — see resource warning below).
- Recommended: small VPS (1–2 GB RAM) or Docker container; in-memory store needs no database.
- Env vars: `HUB_PORT`, `DASHBOARD_PASSWORD_HASH`, optional `ALLOWED_AGENT_IPS`.

## Agents by environment

### VPS / Docker / bare metal → `agent-node`

- Install as a systemd service or Docker container.
- Config file: project ID + API key + check URLs + log paths.
- Persistent process; ~50–100 MB RAM.

### cPanel / shared hosting → `agent-php`

**Critical constraint (learned the hard way):** CloudLinux LVE limits (NPROC/EP) are shared across the whole account. A persistent Node agent would add permanent process pressure — your account already hit 55/65 NPROC and took the CMS down once.

So on cPanel:

- Agent = **one PHP file + one cron job** (every 1–5 min). Runs, collects, POSTs, exits — zero resident processes.
- Cron entry example:
  ```
  */2 * * * * /usr/local/bin/php /home/USER/site-monitor/agent.php >> /home/USER/site-monitor/agent.log 2>&1
  ```
- PHP must have `curl`/`file_get_contents` HTTPS + `json` — standard on cPanel.
- **Never place the agent inside `public_html`** if the docroot is Passenger-served — PHP files there may not execute or may be publicly reachable. Put it in `/home/USER/site-monitor/` (outside docroot) and have cron call it by absolute path.
- Log tailing on cPanel: read `~/logs/passenger.log`, domain access logs under `~/logs/` or `~/access-logs/` — same files we used for debugging.

### Static sites / external URLs only → `external-only`

- No agent at all (phase 2): hub pings the URL directly for uptime. No logs/metrics — status + response time only.

## Resource budget (cPanel account example)

| Consumer | Processes |
|---|---|
| LiteSpeed/PHP workers | ~4–8 |
| Passenger frontend app | ~2–4 |
| Passenger CMS app | ~2–4 |
| Passenger API app | ~2–4 |
| PHP cron agent | 0 resident (spikes ~1 per run) |
| **Headroom needed** | keep NPROC ≤ ~50/65 |

Rule of thumb: **one cron-php agent per cPanel account is free; a second should be evaluated.**

## Hub placement options

### Current: Cloudflare Tunnel (free) → local hub

- Tunnel `site-monitor` (id `5fa641e2-be2f-4be4-8da3-b746e223ee48`) routes `monitor.cyvok.com` → `http://localhost:3100`
- Config: `C:\Users\Tharshigan\.cloudflared\config.yml`; run: `cloudflared tunnel run site-monitor`
- For always-on: run `"C:\Program Files (x86)\cloudflared\cloudflared.exe" service install` **as Administrator**, and auto-start the hub (`next start`) similarly — both currently run in-session only
- Hub env must match public origin: `SITE_MONITOR_ORIGIN=https://monitor.cyvok.com`, `SITE_MONITOR_RP_ID=monitor.cyvok.com` (passkeys are domain-bound — re-register after domain change)
- Agents use `hub: https://monitor.cyvok.com` — TLS terminated at Cloudflare edge, tunnel encrypts to origin

1. **Separate small VPS** — cleanest isolation; agents reach it over public HTTPS.
2. **Same cPanel account** — works (hub = another Passenger app) but adds ~3–4 processes permanently; only if NPROC headroom exists.
3. **Docker on an existing server** — e.g. alongside other projects; just needs outbound HTTPS + a port.

## Secrets handling

- Agent keys: delivered to agent via env var (Node) or a root-owned config file outside docroot (PHP).
- Never commit keys; hub stores hashes only.
- Rotate keys on suspicion; revocation is instant (hub-side).
- **Env-file gotcha**: dotenv-style loaders expand `$VAR` patterns — never put `$`-separated
  values in `.env` (the scrypt password hash uses `|` separators for this reason).
