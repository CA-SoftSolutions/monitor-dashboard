# SiteMonitor PHP Agent

Single-file collector for cPanel / shared hosting. Runs from cron, collects, POSTs, exits — **zero resident processes** (safe for CloudLinux LVE limits).

## Install

```bash
mkdir -p /home/<user>/site-monitor/state
cp agent.php /home/<user>/site-monitor/agent.php
cp config.example.php /home/<user>/site-monitor/config.php   # then edit
touch /home/<user>/site-monitor/agent.log
```

`config.php` holds `hub`, `api_key`, `signing_secret`, `check_urls`, `logs`, optional `access_log`, `state_dir`. **chmod 600**, keep outside `public_html`.

## Cron

```cron
*/2 * * * * /usr/local/bin/php /home/<user>/site-monitor/agent.php >> /home/<user>/site-monitor/agent.log 2>&1
```

(Adjust PHP path: `which php` — often `/usr/local/bin/php` or `/opt/alt/php82/usr/bin/php`.)

## What it collects per run

| Data | Source |
|---|---|
| Heartbeat + host stats | `/proc/loadavg`, `/proc/meminfo`, `disk_free_space` |
| Uptime samples | `check_urls` — status code, latency, ok/fail |
| Log events | `logs` — tails each file from stored byte offset, level-detected |
| API metrics | `access_log` — parses combined-format access log into per-endpoint counts + 4xx/5xx |

## Resilience

- Failed POSTs are appended to `state/spool.jsonl` (max 500 entries / 24h) and flushed on the next successful run — no data silently lost.
- Log offsets tracked per file; rotation/truncation detected (offset > size → rescan).
- Partial last log line is held for the next run.
- Each collector is isolated — one bad file doesn't kill the run.

## Security

- TLS verification always on (`VERIFYPEER`, `VERIFYHOST=2`).
- `hub` must be `https://` — `http://` rejected unless `SM_ALLOW_INSECURE=1` env AND localhost URL (dev only).
- Every request HMAC-signed per `docs/AGENT_PROTOCOL.md`.
- Agent is send-only: no listener, no command channel, no eval of remote input.
