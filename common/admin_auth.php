<?php
require_once __DIR__ . '/utils.php';
require_once __DIR__ . '/user_lock.php';
require_once __DIR__ . '/access_control.php';

function current_admin(): ?string {
    $cookie = $_COOKIE['AUTH'] ?? null;
    if (!is_string($cookie)) return null;
    $decoded = base64_decode($cookie, true);
    $payload = $decoded === false ? null : json_decode($decoded, true);
    $username = is_array($payload) ? ($payload['user'] ?? null) : null;
    if (!is_string($username) || !preg_match('/^[A-Za-z0-9._-]+$/D', $username)) return null;
    $lock = new UserLock($username, false);
    $userData = read_json(USERS_DIR . '/' . $username . '.json');
    if (($userData['swa_admin'] ?? false) !== true
        || !auth_payload_valid($payload, $userData, get_secret_key())) {
        return null;
    }
    return $username;
}

function require_admin(): string {
    require_local_access();
    try {
        $username = current_admin();
    } catch (RuntimeException $e) {
        error_log('SimpleWebAuth: unable to verify administrator: ' . $e->getMessage());
        http_response_code(503);
        exit('Verwaltung derzeit nicht verfügbar.');
    }
    if ($username === null) {
        http_response_code(403);
        exit('Zugriff verweigert.');
    }
    return $username;
}

function admin_csrf_token(string $scope): string {
    $secret = get_secret_key();
    $cookie = $_COOKIE['AUTH'] ?? null;
    if ($secret === '' || !is_string($cookie) || $cookie === '') {
        throw new RuntimeException('Cannot create administration CSRF token');
    }
    return hash_hmac('sha256', $scope . ':' . $cookie, $secret);
}

function is_active_swa_admin(array $user): bool {
    return ($user['swa_admin'] ?? false) === true && (int)($user['enabled'] ?? 1) === 1;
}

function active_swa_admin_count(): int {
    $count = 0;
    foreach (glob(USERS_DIR . '/*.json') as $path) {
        $user = read_json($path);
        if (!$user || ($user['id'] ?? null) !== basename($path, '.json')) {
            throw new RuntimeException('Unable to read administrator state');
        }
        if (is_active_swa_admin($user)) $count++;
    }
    return $count;
}
