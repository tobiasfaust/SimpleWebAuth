<?php
require_once __DIR__ . '/webauthn.php';

function mfa_start_session(): void {
    if (session_status() === PHP_SESSION_ACTIVE) return;
    if (ini_set('session.use_strict_mode', '1') === false
        || ini_set('session.use_only_cookies', '1') === false
        || session_name('SWA_MFA') === false) {
        throw new RuntimeException('Unable to configure MFA session');
    }
    if (!session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ])) throw new RuntimeException('Unable to configure MFA session cookie');
    if (!session_start()) throw new RuntimeException('Unable to start MFA session');
}

function mfa_credentials(array $user): array {
    $credentials = $user['passkeys'] ?? [];
    if (!is_array($credentials) || array_values($credentials) !== $credentials) {
        throw new RuntimeException('Invalid passkey data');
    }
    $ids = [];
    foreach ($credentials as $credential) {
        if (!is_array($credential) || !is_string($credential['id'] ?? null)
            || !is_string($credential['public_key'] ?? null) || $credential['public_key'] === ''
            || strlen($credential['public_key']) > 8192
            || !array_key_exists('sign_count', $credential)
            || ($credential['sign_count'] !== null
                && (!is_int($credential['sign_count']) || $credential['sign_count'] < 0))
            || in_array($credential['id'], $ids, true)) {
            throw new RuntimeException('Invalid passkey data');
        }
        webauthn_base64url_decode($credential['id'], 2048);
        $ids[] = $credential['id'];
    }
    if ($credentials) {
        $handle = $user['webauthn_user_handle'] ?? null;
        if (!is_string($handle)) throw new RuntimeException('Missing passkey user handle');
        $binaryHandle = webauthn_base64url_decode($handle, 128);
        if (strlen($binaryHandle) < 16 || strlen($binaryHandle) > 64) {
            throw new RuntimeException('Invalid passkey user handle');
        }
    }
    return $credentials;
}

function mfa_enabled(array $user): bool {
    $enabled = array_key_exists('mfa_enabled', $user) ? $user['mfa_enabled'] : false;
    if (!is_bool($enabled)) throw new RuntimeException('Invalid MFA state');
    if ($enabled) {
        $version = $user['auth_version'] ?? null;
        if (!is_string($version) || !preg_match('/^[a-f0-9]{32}$/D', $version)
            || !mfa_credentials($user)) {
            throw new RuntimeException('Incomplete MFA state');
        }
    }
    return $enabled;
}
