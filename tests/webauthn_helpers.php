<?php
declare(strict_types=1);

function responseCookie(array $response, string $name): string {
    foreach (array_reverse($response['headers']['set-cookie'] ?? []) as $header) {
        if (preg_match('/^(' . preg_quote($name, '/') . '=[^;]+)/', $header, $match)) return $match[1];
    }
    throw new RuntimeException($name . ' cookie missing');
}

function cborBytes(string $value): string {
    $length = strlen($value);
    if ($length < 24) return chr(0x40 + $length) . $value;
    if ($length <= 255) return "\x58" . chr($length) . $value;
    if ($length <= 65535) return "\x59" . pack('n', $length) . $value;
    throw new RuntimeException('Test CBOR value too long');
}

function testAuthenticator(): array {
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    if ($key === false) throw new RuntimeException('Cannot create test authenticator key');
    $details = openssl_pkey_get_details($key);
    if (!is_array($details) || !isset($details['ec']['x'], $details['ec']['y'], $details['key'])) {
        throw new RuntimeException('Cannot inspect test authenticator key');
    }
    return ['key' => $key, 'id' => random_bytes(32), 'public_key' => $details['key'],
        'x' => str_pad($details['ec']['x'], 32, "\0", STR_PAD_LEFT),
        'y' => str_pad($details['ec']['y'], 32, "\0", STR_PAD_LEFT)];
}

function registrationResponse(array $options, array $device, string $origin = 'https://www.example.test', int $flags = 0x45): array {
    $client = json_encode(['type' => 'webauthn.create', 'challenge' => $options['challenge'], 'origin' => $origin], JSON_THROW_ON_ERROR);
    $cose = "\xa5\x01\x02\x03\x26\x20\x01\x21" . cborBytes($device['x']) . "\x22" . cborBytes($device['y']);
    $authData = hash('sha256', 'example.test', true) . chr($flags) . pack('N', 0) . str_repeat("\0", 16)
        . pack('n', strlen($device['id'])) . $device['id'] . $cose;
    $attestation = "\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData" . cborBytes($authData);
    return ['rawId' => webauthn_base64url_encode($device['id']), 'clientDataJSON' => webauthn_base64url_encode($client),
        'attestationObject' => webauthn_base64url_encode($attestation)];
}

function assertionResponse(array $options, array $device, int $count, string $origin = 'https://www.example.test', int $flags = 0x05): array {
    $client = json_encode(['type' => 'webauthn.get', 'challenge' => $options['challenge'], 'origin' => $origin], JSON_THROW_ON_ERROR);
    $authData = hash('sha256', 'example.test', true) . chr($flags) . pack('N', $count);
    if (!openssl_sign($authData . hash('sha256', $client, true), $signature, $device['key'], OPENSSL_ALGO_SHA256)) {
        throw new RuntimeException('Cannot sign test assertion');
    }
    return ['rawId' => webauthn_base64url_encode($device['id']), 'clientDataJSON' => webauthn_base64url_encode($client),
        'authenticatorData' => webauthn_base64url_encode($authData), 'signature' => webauthn_base64url_encode($signature),
        'userHandle' => null];
}

function webauthnRequest(string $path, array $post, string $cookie): array {
    $response = request($path, $post, $cookie, null, ['Host: www.example.test', 'Origin: https://www.example.test']);
    $response['json'] = json_decode($response['body'], true, 512, JSON_THROW_ON_ERROR);
    return $response;
}

function configureWebauthnFixture(): void {
    global $fixture;
    $settings = readData($fixture . '/config/settings.json');
    $settings['webauthn'] = ['rp_id' => 'example.test', 'origins' => ['https://www.example.test', 'https://camera.example.test']];
    writeData($fixture . '/config/settings.json', $settings);
}

function registerTestPasskey(array $device, ?string $name = null): string {
    global $fixture, $testSecret;
    $adminCookie = signedCookie('testadmin', time() + 300, $testSecret);
    $csrf = hash_hmac('sha256', 'passkeys:' . substr($adminCookie, 5), $testSecret);
    $startData = ['action' => 'start', 'username' => 'alice', 'csrf' => $csrf];
    if ($name !== null) $startData['name'] = $name;
    $start = webauthnRequest('/admin/passkeys.php', $startData, $adminCookie);
    if ($start['status'] !== 200) {
        preg_match_all('/^.*SimpleWebAuth.*$/m', file_get_contents($fixture . '/server.log'), $matches);
        throw new RuntimeException('Passkey registration start failed: ' . ($matches[0][count($matches[0]) - 1] ?? $start['body']));
    }
    equals(200, $start['status'], 'Passkey registration start');
    $sessionCookie = responseCookie($start, 'SWA_MFA');
    $response = registrationResponse($start['json']['options'], $device);
    $finish = webauthnRequest('/admin/passkeys.php', ['action' => 'finish', 'username' => 'alice',
        'csrf' => $csrf, 'response' => json_encode($response, JSON_THROW_ON_ERROR)], $adminCookie . '; ' . $sessionCookie);
    equals(200, $finish['status'], 'Passkey registration finish');
    return $adminCookie;
}

function enableTestMfa(string $adminCookie): void {
    global $testSecret;
    $csrf = hash_hmac('sha256', 'mfa:' . substr($adminCookie, 5), $testSecret);
    $result = api(['action' => 'set_mfa', 'username' => 'alice', 'enabled' => '1', 'csrf' => $csrf], $adminCookie);
    equals(200, $result['status'], 'Enable MFA');
}

function startTestMfaLogin(): string {
    $response = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!', 'return' => '/device'],
        null, null, ['Host: www.example.test']);
    equals(200, $response['status'], 'Password stage status');
    expect(str_contains($response['body'], 'Passkey bestätigen'), 'Passkey stage missing');
    foreach ($response['headers']['set-cookie'] ?? [] as $header) {
        expect(!str_starts_with($header, 'AUTH='), 'Password stage issued an AUTH cookie');
    }
    return responseCookie($response, 'SWA_MFA');
}
