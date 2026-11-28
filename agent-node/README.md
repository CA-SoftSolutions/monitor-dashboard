# SiteMonitor Node Agent

Daemon agent for VPS / Docker / bare-metal hosts. Reports heartbeats, uptime checks, access-log metrics, and log events to the hub on a fixed interval.

## Setup

```bash
npm install
npm run build
```

## Configuration (env vars — preferred)

| Var | Required | Description |
|---|---|---|
| `SITE_MONITOR_HUB` | yes | Hub base URL, must be `https://` |
| `SITE_MONITOR_API_KEY` | yes | `sm_...` key shown once at project creation |
| `SITE_MONITOR_SIGNING_SECRET` | yes | `sms_...` secret shown once at creation |
| `SITE_MONITOR_CHECK_URLS` | no | Comma-separated URLs to uptime-check |
| `SITE_MONITOR_LOGS` | no | JSON array `[{"path":"...","source":"..."}]` |
| `SITE_MONITOR_ACCESS_LOG` | no | Path to combined-format access log for API metrics |
| `SITE_MONITOR_INTERVAL_SEC` | no | Report cadence, default 30 (min 15) |
| `SITE_MONITOR_STATE_DIR` | no | Offset/spool dir, default `./state` |
| `SM_ALLOW_INSECURE` | no | `1` allows `http://localhost` hub (dev only) |

A JSON config file can replace env vars via `SITE_MONITOR_CONFIG=/path/config.json` (mode 0600, outside web roots).

## Run

```bash
node dist/index.js            # foreground
# or under systemd:
#   Restart=always, user=<unprivileged>
```

## Behavior

- **Send-only** — no listener, no command channel.
- Every request HMAC-signed (see `docs/AGENT_PROTOCOL.md`); TLS always verified.
- Failed POSTs append to `state/spool.jsonl` and flush on the next cycle — bounded at 500 entries.
- Log files are tailed by byte offset (`state/offsets.json`); rotation/truncation detected, partial last line held for next run.
- One collector failing never kills the tick — errors are logged, payload spooled.
