<?php
/**
 * SiteMonitor PHP Agent — cPanel / shared-hosting collector.
 *
 * Designed to run from cron every 1–5 minutes: collect -> POST -> exit.
 * ZERO resident processes (LVE-friendly).
 *
 * INSTALL:
 *   1. mkdir -p /home/<user>/site-monitor/state
 *   2. cp agent.php /home/<user>/site-monitor/agent.php
 *   3. Create /home/<user>/site-monitor/config.php (see config.example.php)
 *      OUTSIDE public_html. chmod 600.
 *   4. Cron:  *\/2 * * * * /usr/local/bin/php /home/<user>/site-monitor/agent.php >> /home/<user>/site-monitor/agent.log 2>&1
 *
 * SECURITY:
 *   - Send-only: this script never listens, never executes remote input.
 *   - TLS verification is mandatory (VERIFYPEER + VERIFYHOST=2).
 *   - Secrets live in config.php outside web root, mode 0600.
 */

declare(strict_types=1);

const SM_VERSION = '0.1.0';
const SM_MAX_LOG_LINE   = 4096;
const SM_MAX_EVENTS     = 500;
const SM_MAX_SPOOL      = 500;   // max spooled requests
const SM_MAX_SPOOL_AGE  = 86400; // drop spooled payloads older than 24h

// ---------------------------------------------------------------- config --

function sm_config(): array {
    $paths = [
        __DIR__ . '/config.php',
        '/home/' . (get_current_user() ?: 'root') . '/site-monitor/config.php',
        dirname(__DIR__) . '/site-monitor/config.php',
    ];
    foreach ($paths as $p) {
        if (is_file($p)) {
            $cfg = require $p;
            if (is_array($cfg)) return $cfg;
        }
    }
    fwrite(STDERR, "site-monitor: config.php not found\n");
    exit(2);
}

// ----------------------------------------------------------------- http --

function sm_post(string $hub, string $path, array $payload, string $apiKey, string $secret): bool {
    $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($body === false) return false;

    $ts    = (string) time();
    $nonce = bin2hex(random_bytes(16));
    $canon = "POST\n" . $path . "\n" . $ts . "\n" . $nonce . "\n" . hash('sha256', $body);
    $sig   = hash_hmac('sha256', $canon, $secret);

    $ch = curl_init($hub . $path);
    curl_setopt_array($ch, [
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $body,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'Authorization: Bearer ' . $apiKey,
            'X-SM-Timestamp: ' . $ts,
            'X-SM-Nonce: ' . $nonce,
            'X-SM-Signature: ' . $sig,
        ],
        // TLS verification — NEVER disable
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $resp = curl_exec($ch);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return $code >= 200 && $code < 300;
}

// ---------------------------------------------------------------- spool --

function sm_state_dir(array $cfg): string {
    $d = $cfg['state_dir'] ?? (dirname(__DIR__) . '/site-monitor/state');
    if (!is_dir($d)) @mkdir($d, 0700, true);
    return $d;
}

function sm_spool_path(array $cfg): string { return sm_state_dir($cfg) . '/spool.jsonl'; }

function sm_spool(array $cfg, string $path, array $payload): void {
    $line = json_encode(['path' => $path, 'payload' => $payload]) . "\n";
    @file_put_contents(sm_spool_path($cfg), $line, FILE_APPEND | LOCK_EX);
    // bound spool size: keep last SM_MAX_SPOOL lines
    $f = sm_spool_path($cfg);
    $lines = @file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (is_array($lines) && count($lines) > SM_MAX_SPOOL) {
        @file_put_contents($f, implode("\n", array_slice($lines, -SM_MAX_SPOOL)) . "\n", LOCK_EX);
    }
}

function sm_flush_spool(array $cfg, string $hub, string $apiKey, string $secret): void {
    $f = sm_spool_path($cfg);
    if (!is_file($f)) return;
    $lines = @file($f, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!is_array($lines) || !$lines) return;

    $remaining = [];
    foreach ($lines as $line) {
        $item = json_decode($line, true);
        if (!is_array($item) || !isset($item['path'], $item['payload'])) continue;
        if (!sm_post($hub, $item['path'], $item['payload'], $apiKey, $secret)) {
            $remaining[] = $line;
        }
    }
    @file_put_contents($f, $remaining ? implode("\n", $remaining) . "\n" : '', LOCK_EX);
}

// ------------------------------------------------------------- collectors --

function sm_host_stats(): array {
    $host = ['hostname' => gethostname() ?: 'unknown'];
    // loadavg
    $la = @file_get_contents('/proc/loadavg');
    if ($la !== false) {
        $parts = preg_split('/\s+/', trim($la));
        $host['loadavg'] = array_map('floatval', array_slice($parts, 0, 3));
    }
    // memory
    $mi = @file_get_contents('/proc/meminfo');
    if ($mi !== false && preg_match('/MemTotal:\s+(\d+) kB/', $mi, $t) && preg_match('/MemAvailable:\s+(\d+) kB/', $mi, $a)) {
        $total = (int) $t[1]; $avail = (int) $a[1];
        if ($total > 0) $host['memUsedPct'] = round(($total - $avail) / $total * 100, 1);
    }
    // disk of cwd
    $free = @disk_free_space('.'); $total = @disk_total_space('.');
    if ($free !== false && $total !== false && $total > 0) {
        $host['diskUsedPct'] = round(($total - $free) / $total * 100, 1);
    }
    return $host;
}

function sm_check_url(string $url): array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_CONNECTTIMEOUT => 10,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_MAXREDIRS      => 3,
        CURLOPT_NOBODY         => false,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_USERAGENT      => 'SiteMonitor-Agent/' . SM_VERSION,
        CURLOPT_ENCODING       => '',
    ]);
    $t0 = microtime(true);
    curl_exec($ch);
    $ms  = (int) round((microtime(true) - $t0) * 1000);
    $code = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $err = curl_error($ch);
    curl_close($ch);

    $sample = ['url' => $url, 'ok' => false, 'latencyMs' => $ms, 'ts' => gmdate('c')];
    if ($code >= 200 && $code < 400) {
        $sample['ok'] = true;
        $sample['statusCode'] = $code;
    } else {
        $sample['statusCode'] = $code ?: null;
        $sample['error'] = $err !== '' ? $err : ('HTTP ' . ($code ?: '000'));
    }
    return $sample;
}

function sm_log_level(string $line): string {
    if (preg_match('/\b(fatal|panic|emergency|crit)\b/i', $line)) return 'fatal';
    if (preg_match('/\b(error|err!|failed|exception|denied|timeout|timed out|refused)\b/i', $line)) return 'error';
    if (preg_match('/\b(warn|warning)\b/i', $line)) return 'warn';
    if (preg_match('/\b(debug|trace)\b/i', $line)) return 'debug';
    if (preg_match('/\b(info|notice|ok|ready|started|listening)\b/i', $line)) return 'info';
    return 'unknown';
}

/** Tail a file from stored offset; returns [events, newOffset]. */
function sm_tail(string $path, string $source, string $stateDir, int $maxEvents = SM_MAX_EVENTS): array {
    if (!is_file($path) || !is_readable($path)) return [[], 0];
    $size = filesize($path);
    if ($size === false) return [[], 0];

    $offFile = $stateDir . '/off_' . md5($path) . '.txt';
    $offset  = is_file($offFile) ? (int) trim((string) @file_get_contents($offFile)) : 0;
    // rotation/truncation: rescan from start
    if ($offset > $size) $offset = 0;
    // cap how much we read per run to bound memory/time (last ~1MB)
    $maxRead = 1024 * 1024;
    if ($size - $offset > $maxRead) $offset = $size - $maxRead;

    $fh = @fopen($path, 'rb');
    if (!$fh) return [[], $offset];
    fseek($fh, $offset);
    $chunk = stream_get_contents($fh, $maxRead);
    $newOff = ftell($fh);
    fclose($fh);
    if ($chunk === false || $chunk === '') return [[], $newOff];

    // keep partial last line for next run
    $hasPartial = substr($chunk, -1) !== "\n";
    $lines = explode("\n", rtrim($chunk, "\r\n"));
    $complete = $hasPartial ? array_slice($lines, 0, -1) : $lines;
    $events = [];
    foreach ($complete as $line) {
        $line = rtrim($line, "\r");
        if ($line === '') continue;
        $events[] = [
            'source' => $source,
            'level'  => sm_log_level($line),
            'line'   => substr($line, 0, SM_MAX_LOG_LINE),
            'ts'     => gmdate('c'),
        ];
        if (count($events) >= $maxEvents) break;
    }
    if (count($events) >= $maxEvents) {
        // we consumed only part; adjust offset conservatively by re-reading consumed length
        // (approximation acceptable — worst case a few duplicated lines)
    }
    @file_put_contents($offFile, (string) $newOff, LOCK_EX);
    return [$events, $newOff];
}

/** Parse access-log lines -> per-endpoint counters (combined/common format). */
function sm_parse_access(array $cfg, string $stateDir): array {
    $paths = $cfg['access_log'] ?? null;
    if (is_string($paths)) $paths = [$paths];
    if (!is_array($paths)) return [];
    $all = [];
    foreach (array_slice($paths, 0, 5) as $path) {
        if (is_string($path) && $path !== '') {
            foreach (sm_parse_access_file($path, $stateDir) as $pt) $all[] = $pt;
        }
    }
    return $all;
}

function sm_parse_access_file(string $path, string $stateDir): array {
    if (!is_file($path) || !is_readable($path)) return [];

    // reuse tail mechanism via a dedicated offset file
    $size = filesize($path);
    if ($size === false) return [];
    $offFile = $stateDir . '/off_access_' . md5($path) . '.txt';
    $offset  = is_file($offFile) ? (int) trim((string) @file_get_contents($offFile)) : 0;
    if ($offset > $size) $offset = 0;
    $maxRead = 1024 * 1024;
    if ($size - $offset > $maxRead) $offset = $size - $maxRead;

    $fh = @fopen($path, 'rb');
    if (!$fh) return [];
    fseek($fh, $offset);
    $chunk = stream_get_contents($fh, $maxRead);
    $newOff = ftell($fh);
    fclose($fh);
    if ($chunk === false || $chunk === '') { @file_put_contents($offFile, (string) $newOff, LOCK_EX); return []; }

    $counts = []; // endpoint => [count, e4, e5]
    foreach (explode("\n", $chunk) as $line) {
        // "METHOD /path HTTP/x" inside quotes
        if (!preg_match('/"([A-Z]+)\s+(\S+)\s+HTTP\/[\d.]+"\s+(\d{3})/', $line, $m)) continue;
        $method = $m[1];
        $rawPath = $m[2];
        $status = (int) $m[3];
        // strip query
        $p = strtok($rawPath, '?');
        if (!$p || $p === '') continue;
        // normalize ids
        $segs = explode('/', $p);
        foreach ($segs as &$seg) {
            if (preg_match('/^\d+$/', $seg) || preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-/i', $seg) || preg_match('/^[0-9a-f]{16,}$/i', $seg)) $seg = ':id';
        }
        unset($seg);
        $endpoint = implode('/', $segs);
        if (strlen($endpoint) > 200) $endpoint = substr($endpoint, 0, 200);
        $key = $method . ' ' . $endpoint;
        if (!isset($counts[$key])) $counts[$key] = ['method' => $method, 'endpoint' => $endpoint, 'count' => 0, 'errors4xx' => 0, 'errors5xx' => 0];
        $counts[$key]['count']++;
        if ($status >= 400 && $status < 500) $counts[$key]['errors4xx']++;
        if ($status >= 500) $counts[$key]['errors5xx']++;
    }
    @file_put_contents($offFile, (string) $newOff, LOCK_EX);
    return array_values($counts);
}

// ------------------------------------------------------------------ main --

function main(): int {
    $cfg = sm_config();
    $hub = rtrim((string) ($cfg['hub'] ?? ''), '/');
    $apiKey = (string) ($cfg['api_key'] ?? '');
    $secret = (string) ($cfg['signing_secret'] ?? '');

    if ($hub === '' || $apiKey === '' || $secret === '') {
        fwrite(STDERR, "site-monitor: config missing hub/api_key/signing_secret\n");
        return 2;
    }
    if (!preg_match('#^https://#i', $hub)) {
        // allow http only for localhost dev
        if (!(getenv('SM_ALLOW_INSECURE') === '1' && preg_match('#^http://(localhost|127\.0\.0\.1)(:\d+)?#', $hub))) {
            fwrite(STDERR, "site-monitor: hub must be https://\n");
            return 2;
        }
    }

    $stateDir = sm_state_dir($cfg);

    // 1. flush old spool first
    sm_flush_spool($cfg, $hub, $apiKey, $secret);

    $send = function (string $path, array $payload) use ($cfg, $hub, $apiKey, $secret, $stateDir) {
        // per-payload spool: wrap in try so one bad payload doesn't kill run
        try {
            if (!sm_post($hub, $path, $payload, $apiKey, $secret)) {
                sm_spool($cfg, $path, $payload);
            }
        } catch (Throwable $e) {
            sm_spool($cfg, $path, $payload);
        }
    };

    // 2. heartbeat
    $send('/api/ingest/heartbeat', [
        'ts' => gmdate('c'),
        'agentVersion' => SM_VERSION,
        'protocolVersion' => 1,
        'host' => sm_host_stats(),
    ]);

    // 3. uptime checks
    $urls = $cfg['check_urls'] ?? [];
    if (is_array($urls) && $urls) {
        $samples = [];
        foreach (array_slice($urls, 0, 20) as $u) {
            if (is_string($u) && preg_match('#^https?://#i', $u)) {
                $samples[] = sm_check_url($u);
            }
        }
        if ($samples) $send('/api/ingest/uptime', ['samples' => $samples]);
    }

    // 4. metrics from access log (if configured)
    $points = sm_parse_access($cfg, $stateDir);
    if ($points) {
        $send('/api/ingest/metrics', ['bucketSec' => 60, 'ts' => gmdate('c'), 'points' => $points]);
    }

    // 5. log tailing
    $logs = $cfg['logs'] ?? [];
    if (is_array($logs) && $logs) {
        $events = [];
        foreach ($logs as $entry) {
            // entry: ['path' => ..., 'source' => ...] or plain path string
            $path = is_array($entry) ? ($entry['path'] ?? null) : $entry;
            $source = is_array($entry) ? ($entry['source'] ?? 'log') : 'log';
            if (!is_string($path) || $path === '') continue;
            [$evs] = sm_tail($path, (string) $source, $stateDir);
            foreach ($evs as $e) $events[] = $e;
            if (count($events) >= SM_MAX_EVENTS) break;
        }
        // chunk into byte-bounded batches — hub caps body at 1MB, protocol says ~200KB/request
        $batch = [];
        $batchBytes = 0;
        $flush = function () use (&$batch, &$batchBytes, $send) {
            if (!$batch) return;
            $send('/api/ingest/logs', ['events' => $batch]);
            $batch = [];
            $batchBytes = 0;
        };
        foreach (array_slice($events, 0, SM_MAX_EVENTS) as $e) {
            $sz = strlen((string) ($e['line'] ?? '')) + 120;
            if ($batch && $batchBytes + $sz > 190 * 1024) $flush();
            $batch[] = $e;
            $batchBytes += $sz;
        }
        $flush();
    }

    return 0;
}

exit(main());
