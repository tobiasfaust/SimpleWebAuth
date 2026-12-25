<?php
require_once __DIR__ . '/../common/utils.php';

$logFile = current_audit_log_path();

function deny_magic_link(string $logFile, string $reason): void {
    audit($logFile, 'LOGIN_DENIED reason=' . $reason);
    http_response_code(403);
    exit('Ungültiger oder abgelaufener Link.');
}

$token = $_GET['token'] ?? '';
if (!is_string($token) || !preg_match('/^[a-f0-9]{32}$/', $token)) {
    deny_magic_link($logFile, 'invalid_token');
}
$file = TOKENS_DIR . '/' . $token . '.json';
if (!is_file($file)) {
    deny_magic_link($logFile, 'invalid_token');
}
$data = read_json($file);
if (!$data) {
    error_log('SimpleWebAuth: unable to read magic-link token');
    deny_magic_link($logFile, 'invalid_token');
}
$user = $data['user'] ?? null;
$expiry = $data['exp'] ?? null;
if (!is_string($user) || !preg_match('/^[A-Za-z0-9._-]+$/', $user)
    || (!is_int($expiry) && !(is_string($expiry) && ctype_digit($expiry)))
    || (array_key_exists('kind', $data) && $data['kind'] !== 'login')) {
    deny_magic_link($logFile, 'invalid_token');
}
if ((int)$expiry <= time()) {
    if (!unlink($file)) error_log('SimpleWebAuth: unable to remove expired magic-link token');
    deny_magic_link($logFile, 'expired_token');
}

$userJson = read_json(USERS_DIR . '/' . $user . '.json');
if (!$userJson || (int)($userJson['enabled'] ?? 0) !== 1) {
    if (!unlink($file)) error_log('SimpleWebAuth: unable to remove denied magic-link token');
    deny_magic_link($logFile, 'user_unavailable');
}

$secret = get_secret_key();
if ($secret === '') {
    error_log('SimpleWebAuth: secret key unavailable for magic-link login');
    http_response_code(503);
    exit('Anmeldung derzeit nicht möglich.');
}
$cookieExpSeconds = (int)($userJson['cookie_exp_seconds'] ?? (60*60*24*30));
if ($cookieExpSeconds < 60) { $cookieExpSeconds = 60; }
if ($cookieExpSeconds > 60*60*24*365) { $cookieExpSeconds = 60*60*24*365; }

if (!unlink($file)) {
    error_log('SimpleWebAuth: unable to consume magic-link token');
    deny_magic_link($logFile, 'token_consumption_failed');
}

$payload = [
    'user' => $user,
    'exp'  => time() + $cookieExpSeconds
];

$signature = hash_hmac(
    'sha256',
    $payload['user'] . '|' . $payload['exp'],
    $secret
);

$payload['sig'] = $signature;

$session = base64_encode(json_encode($payload));

setcookie('AUTH', $session, [
    'expires'  => $payload['exp'],
    'path'     => '/',
    'secure'   => true,
    'httponly' => true,
    'samesite' => 'Strict'
]);

// Audit log
file_put_contents(
    $logFile,
    date('c') . " LOGIN user=" . $user . " ip=" . $_SERVER['REMOTE_ADDR'] . "\n",
    FILE_APPEND | LOCK_EX
);

// Kein Schreiben von last_login_at in die User-JSON; Login wird im Audit-Log erfasst

header("Location: /");
exit;
?>
