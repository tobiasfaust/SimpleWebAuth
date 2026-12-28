<?php
function local_access_allowed(string $ip): bool {
    if (filter_var($ip, FILTER_VALIDATE_IP) === false) return false;
    $packed = inet_pton($ip);
    if ($packed === false) return false;
    if (strlen($packed) === 16 && substr($packed, 0, 12) === str_repeat("\0", 10) . "\xff\xff") {
        $packed = substr($packed, 12);
    }
    if (strlen($packed) === 16) return $packed === str_repeat("\0", 15) . "\x01";
    $first = ord($packed[0]);
    $second = ord($packed[1]);
    return $first === 10
        || ($first === 172 && $second >= 16 && $second <= 31)
        || ($first === 192 && $second === 168)
        || $packed === "\x7f\x00\x00\x01";
}

function access_forbidden(): void {
    http_response_code(403);
    header('Content-Type: text/html; charset=UTF-8');
    header('Cache-Control: no-store');
    echo '<!doctype html><html lang="de"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>Zugriff verboten</title></head><body>'
        . '<main><h1>Zugriff verboten</h1><p>Der Zugriff ist nicht gestattet.</p></main>'
        . '</body></html>';
    exit;
}

function require_local_access(): void {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    if (!is_string($ip) || !local_access_allowed($ip)) access_forbidden();
}
