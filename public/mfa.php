<?php
require_once __DIR__ . '/../common/mfa.php';
require_once __DIR__ . '/../common/user_lock.php';
require_once __DIR__ . '/../common/login_attempts.php';

header('Content-Type: application/json; charset=UTF-8');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    exit(json_encode(['ok' => false, 'error' => 'method_not_allowed']));
}

try {
    mfa_start_session();
    $pending = $_SESSION['mfa_login'] ?? null;
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    $config = webauthn_config();
    $origin = webauthn_request_origin($config);
    if (($_SERVER['HTTP_ORIGIN'] ?? '') !== $origin) {
        http_response_code(403);
        exit(json_encode(['ok' => false, 'error' => 'invalid_origin']));
    }
    if (!is_array($pending) || !is_string($pending['username'] ?? null)
        || !preg_match('/^[A-Za-z0-9._-]+$/D', $pending['username'])
        || ($pending['ip'] ?? null) !== $ip || ($pending['origin'] ?? null) !== $origin
        || !is_int($pending['expires'] ?? null) || $pending['expires'] < time()) {
        unset($_SESSION['mfa_login']);
        http_response_code(403);
        exit(json_encode(['ok' => false, 'error' => 'login_expired']));
    }
    $attempts = new LoginAttempts($ip);
    $remaining = $attempts->remaining();
    if ($remaining > 0) {
        http_response_code(429);
        exit(json_encode(['ok' => false, 'error' => 'locked', 'remaining' => $remaining]));
    }
    $username = $pending['username'];
    $userLock = new UserLock($username);
    $userPath = USERS_DIR . '/' . $username . '.json';
    $user = read_json($userPath);
    if (!$user || (int)($user['enabled'] ?? 0) !== 1 || !mfa_enabled($user)
        || ($pending['version'] ?? null) !== ($user['auth_version'] ?? null)
        || !is_string($user['password_hash'] ?? null)
        || ($pending['password_hash'] ?? null) !== hash('sha256', $user['password_hash'])) {
        unset($_SESSION['mfa_login']);
        http_response_code(403);
        exit(json_encode(['ok' => false, 'error' => 'login_expired']));
    }
    $credentials = mfa_credentials($user);
    $webauthn = webauthn_library($config['rp_id']);
    $action = $_POST['action'] ?? '';
    if ($action === 'start') {
        $ids = array_map(fn($credential) => webauthn_base64url_decode($credential['id'], 2048), $credentials);
        $options = $webauthn->getGetArgs($ids, 120, true, true, true, true, true, true);
        $_SESSION['mfa_login']['challenge'] = webauthn_base64url_encode($webauthn->getChallenge()->getBinaryString());
        $_SESSION['mfa_login']['challenge_expires'] = time() + 120;
        exit(json_encode(['ok' => true, 'options' => $options->publicKey], JSON_THROW_ON_ERROR));
    }

    if ($action !== 'finish') {
        http_response_code(400);
        exit(json_encode(['ok' => false, 'error' => 'invalid_action']));
    }
    unset($_SESSION['mfa_login']['challenge'], $_SESSION['mfa_login']['challenge_expires']);
    if (!is_string($pending['challenge'] ?? null) || !is_int($pending['challenge_expires'] ?? null)
        || $pending['challenge_expires'] < time()) {
        http_response_code(400);
        exit(json_encode(['ok' => false, 'error' => 'challenge_expired']));
    }

    try {
        $response = json_decode((string)($_POST['response'] ?? ''), true, 32, JSON_THROW_ON_ERROR);
        if (!is_array($response) || !is_string($response['rawId'] ?? null)
            || !is_string($response['clientDataJSON'] ?? null)
            || !is_string($response['authenticatorData'] ?? null)
            || !is_string($response['signature'] ?? null)
            || (isset($response['userHandle']) && !is_string($response['userHandle']))) {
            throw new InvalidArgumentException('Invalid assertion response');
        }
        $id = webauthn_base64url_encode(webauthn_base64url_decode($response['rawId'], 2048));
        $index = null;
        foreach ($credentials as $key => $credential) {
            if (hash_equals($credential['id'], $id)) {
                $index = $key;
                break;
            }
        }
        if ($index === null || (isset($response['userHandle'])
            && !hash_equals(webauthn_base64url_decode($user['webauthn_user_handle'], 128),
                webauthn_base64url_decode($response['userHandle'], 128)))) {
            throw new InvalidArgumentException('Credential does not belong to user');
        }
        $clientData = webauthn_base64url_decode($response['clientDataJSON'], 16384);
        webauthn_client_data_origin($clientData, $origin);
        $webauthn->processGet($clientData,
            webauthn_base64url_decode($response['authenticatorData']),
            webauthn_base64url_decode($response['signature'], 16384),
            $credentials[$index]['public_key'],
            webauthn_base64url_decode($pending['challenge'], 128),
            $credentials[$index]['sign_count'], true, true);
    } catch (RuntimeException | InvalidArgumentException | JsonException | \lbuchs\WebAuthn\WebAuthnException $e) {
        $remaining = $attempts->recordFailure();
        audit(current_audit_log_path(), 'PASSKEY_DENIED reason=invalid_assertion');
        error_log('SimpleWebAuth passkey verification rejected: ' . $e->getMessage());
        http_response_code($remaining > 0 ? 429 : 401);
        exit(json_encode(['ok' => false, 'error' => $remaining > 0 ? 'locked' : 'invalid_passkey',
            'remaining' => $remaining]));
    }

    $credentials[$index]['sign_count'] = $webauthn->getSignatureCounter();
    $user['passkeys'] = $credentials;
    if (!write_json($userPath, $user)) throw new RuntimeException('Unable to save passkey counter');
    $secret = get_secret_key();
    $cookieSeconds = max(60, min(31536000, (int)($user['cookie_exp_seconds'] ?? 2592000)));
    $payload = make_auth_payload($username, time() + $cookieSeconds, $user, $secret);
    $sessionCookie = base64_encode(json_encode($payload, JSON_THROW_ON_ERROR));
    $attempts->reset();
    unset($_SESSION['mfa_login']);
    if (!setcookie('AUTH', $sessionCookie, [
        'expires' => $payload['exp'], 'path' => '/', 'secure' => true,
        'httponly' => true, 'samesite' => 'Strict',
    ])) throw new RuntimeException('Unable to issue authentication cookie');
    audit(current_audit_log_path(), 'LOGIN_GRANTED for user=' . $username . ' target=' . ($pending['target'] ?? '/'));
    exit(json_encode(['ok' => true, 'target' => $pending['target'] ?? '/'], JSON_THROW_ON_ERROR));
} catch (RuntimeException | \lbuchs\WebAuthn\WebAuthnException | JsonException $e) {
    error_log('SimpleWebAuth passkey login unavailable: ' . $e->getMessage());
    http_response_code(503);
    exit(json_encode(['ok' => false, 'error' => 'unavailable']));
}
