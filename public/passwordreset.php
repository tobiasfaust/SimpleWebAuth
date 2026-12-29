<?php
$tz = getenv('TZ') ?: 'Europe/Berlin';
@date_default_timezone_set($tz);
require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/user_lock.php';
require_once __DIR__ . '/../common/mfa.php';
require_once __DIR__ . '/../common/templates.php';
$logFile = current_audit_log_path();

// password_complexity_ok is provided by common/utils.php

function render_form(string $token, ?string $message = null) {
    render_template('public/password_reset.html.twig', ['token' => $token, 'message' => $message]);
}

function render_message(string $text) {
    render_template('public/password_reset.html.twig', ['token' => null, 'message' => $text]);
}

$token = trim($_GET['token'] ?? ($_POST['token'] ?? ''));
if ($token === '' || !preg_match('/^[a-f0-9]{32}$/', $token)) {
    render_message('Ungültiger Link.');
    exit;
}

$tokenFile = __DIR__ . '/../tokens/' . $token . '.json';
if (!is_file($tokenFile)) {
    render_message('Token nicht gefunden oder bereits verwendet.');
    exit;
}
$payload = json_decode(file_get_contents($tokenFile), true) ?: [];
if (($payload['kind'] ?? '') !== 'password_reset') {
    render_message('Ungültiger Token-Typ.');
    exit;
}
$user = (string)($payload['user'] ?? '');
$exp = (int)($payload['exp'] ?? 0);
if (!preg_match('/^[A-Za-z0-9._-]+$/D', $user) || time() > $exp) {
    @unlink($tokenFile);
    render_message('Token abgelaufen.');
    exit;
}

try {
    $userLock = new UserLock($user);
} catch (RuntimeException $e) {
    error_log('SimpleWebAuth: unable to lock user state: ' . $e->getMessage());
    http_response_code(503);
    render_message('Passwortänderung derzeit nicht möglich.');
    exit;
}

$userFile = USERS_DIR . '/' . $user . '.json';
$userData = read_json($userFile);
if (!$userData || mfa_enabled($userData)
    || ($payload['auth_version'] ?? null) !== ($userData['auth_version'] ?? null)) {
    render_message('Ungültiger oder abgelaufener Link.');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $password = (string)($_POST['password'] ?? '');
    $password2 = (string)($_POST['password2'] ?? '');
    if ($password === '' || $password2 === '' || $password !== $password2) {
        render_form($token, 'Passwörter stimmen nicht überein.');
        exit;
    }
    if (!password_complexity_ok($password)) {
        render_form($token, 'Passwort ist zu schwach (mind. 3 von: Groß-/Kleinschreibung, Ziffern, Sonderzeichen).');
        exit;
    }
    if (!is_file($userFile)) {
        render_message('Ungültiger oder abgelaufener Link.');
        exit;
    }
    $data = json_decode(file_get_contents($userFile), true) ?: [];
    $data['password_hash'] = password_hash($password, PASSWORD_DEFAULT);
    $data['updated_at'] = time();
    $data['last_pw_generated_at'] = $data['updated_at'];
    // atomic write
    $tmp = $userFile . '.tmp';
    if (file_put_contents($tmp, json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), LOCK_EX) !== false && rename($tmp, $userFile)) {
        @unlink($tokenFile);
        file_put_contents($logFile, date('c') . ' PASSWORD_RESET_DONE user=' . $user . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n", FILE_APPEND | LOCK_EX);
        render_message('Passwort geändert. Sie können sich nun anmelden.');
        exit;
    } else {
        render_form($token, 'Speichern fehlgeschlagen. Bitte erneut versuchen.');
        exit;
    }
}

render_form($token);
exit;
