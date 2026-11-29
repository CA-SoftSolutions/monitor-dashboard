<?php
/**
 * SiteMonitor agent config — copy to /home/<user>/site-monitor/config.php
 * chmod 600. NEVER place inside public_html.
 */
return [
    // Hub base URL — must be https:// (http only for localhost dev with SM_ALLOW_INSECURE=1)
    'hub' => 'https://monitor.cyvok.com',

    // Credentials shown once at project creation in the dashboard
    'api_key'         => 'sm_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',
    'signing_secret'  => 'sms_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx',

    // URLs the agent pings each run
    'check_urls' => [
        'https://example.com/',
        'https://example.com/api/health',
    ],

    // Log files to tail: each entry ['path' => ..., 'source' => ...]
    'logs' => [
        ['path' => '/home/USER/logs/passenger.log', 'source' => 'passenger'],
        // ['path' => '/home/USER/logs/example.com-ssl_log', 'source' => 'nginx'],
    ],

    // Access log(s) for API-hit metrics (optional, combined/common format).
    // String or array — agent tails each and merges per-endpoint counters.
    // 'access_log' => '/home/USER/access-logs/example.com',
    // 'access_log' => ['/home/USER/access-logs/example.com-ssl_log', '/home/USER/access-logs/example.com'],

    // Where offsets/spool live — keep outside web root
    'state_dir' => '/home/USER/site-monitor/state',
];
