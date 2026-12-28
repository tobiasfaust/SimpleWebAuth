<?php
require_once __DIR__ . '/utils.php';

function webauthn_config(): array {
    $settings = read_json(SETTINGS_PATH);
    $config = $settings['webauthn'] ?? null;
    $rpId = is_array($config) ? ($config['rp_id'] ?? null) : null;
    $origins = is_array($config) ? ($config['origins'] ?? null) : null;
    if (!is_string($rpId) || $rpId !== strtolower($rpId)
        || !filter_var($rpId, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
        || !is_array($origins) || !$origins || array_values($origins) !== $origins) {
        throw new RuntimeException('Invalid WebAuthn configuration');
    }

    foreach ($origins as $origin) {
        if (!is_string($origin)) throw new RuntimeException('Invalid WebAuthn origin');
        $parts = parse_url($origin);
        $host = is_array($parts) ? ($parts['host'] ?? '') : '';
        $port = is_array($parts) && isset($parts['port']) ? ':' . $parts['port'] : '';
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'https'
            || !is_string($host) || $host !== strtolower($host)
            || !filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)
            || ($parts['port'] ?? null) === 443
            || ($host !== $rpId && !str_ends_with($host, '.' . $rpId))
            || $origin !== 'https://' . $host . $port) {
            throw new RuntimeException('Invalid WebAuthn origin');
        }
    }
    return ['rp_id' => $rpId, 'origins' => $origins];
}

function webauthn_request_origin(array $config): string {
    $https = $_SERVER['HTTPS'] ?? '';
    $host = $_SERVER['HTTP_HOST'] ?? '';
    if (!is_string($https) || ($https !== 'on' && $https !== '1')
        || !is_string($host) || !in_array('https://' . $host, $config['origins'], true)) {
        throw new RuntimeException('WebAuthn request origin is not allowed: ' . json_encode(['https' => $https, 'host' => $host]));
    }
    return 'https://' . $host;
}

function webauthn_client_data_origin(string $clientData, string $expectedOrigin): void {
    $data = json_decode($clientData, true);
    if (!is_array($data) || ($data['origin'] ?? null) !== $expectedOrigin
        || (array_key_exists('crossOrigin', $data) && $data['crossOrigin'] !== false)
        || array_key_exists('topOrigin', $data)) {
        throw new RuntimeException('Invalid WebAuthn client origin');
    }
}

function webauthn_base64url_encode(string $binary): string {
    return rtrim(strtr(base64_encode($binary), '+/', '-_'), '=');
}

function webauthn_base64url_decode(string $value, int $maxLength = 65536): string {
    if ($value === '' || strlen($value) > $maxLength
        || !preg_match('/^[A-Za-z0-9_-]+$/D', $value)) {
        throw new RuntimeException('Invalid WebAuthn binary encoding');
    }
    $decoded = base64_decode(strtr($value, '-_', '+/'), true);
    if ($decoded === false || webauthn_base64url_encode($decoded) !== $value) {
        throw new RuntimeException('Invalid WebAuthn binary encoding');
    }
    return $decoded;
}

function webauthn_library(string $rpId): \lbuchs\WebAuthn\WebAuthn {
    require_composer_autoload();
    if (!class_exists(\lbuchs\WebAuthn\WebAuthn::class)) {
        $autoload = ROOT_DIR . '/vendor/autoload.php';
        if (is_file($autoload)) require_once $autoload;
    }
    if (!class_exists(\lbuchs\WebAuthn\WebAuthn::class)) {
        throw new RuntimeException('WebAuthn library unavailable');
    }
    return new \lbuchs\WebAuthn\WebAuthn('SimpleWebAuth', $rpId, ['none'], true);
}
