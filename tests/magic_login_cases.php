<?php
declare(strict_types=1);

    testCase('QR login and single use', function () {
        $result = api(['action' => 'generate_qr', 'username' => 'alice']);
        expect($result['json']['ok'], 'QR token creation');
        parse_str((string)parse_url($result['json']['link'], PHP_URL_QUERY), $query);
        expect(isset($query['token']), 'QR token missing');
        $url = '/admin/auth.php?token=' . rawurlencode($query['token']);
        $login = request($url);
        equals(302, $login['status'], 'QR login redirect');
        equals('OK', validateCookie(cookieFrom($login)), 'QR login cookie');
        equals(403, request($url)['status'], 'QR token reused');
    });

    testCase('Disabled user cannot use a QR token', function () use ($fixture) {
        $user = readData($fixture . '/config/users/alice.json');
        $user['enabled'] = 0;
        writeData($fixture . '/config/users/alice.json', $user);
        $token = str_repeat('a', 32);
        writeData(tokenFile($token), ['user' => 'alice', 'exp' => time() + 60]);
        $response = request('/admin/auth.php?token=' . $token);
        equals(403, $response['status'], 'Disabled QR login');
        expect(empty($response['headers']['set-cookie']), 'Disabled QR login set a cookie');
        expect(!fileExists(tokenFile($token)), 'Disabled QR token remains usable');
    });

    testCase('Expired QR token is rejected', function () {
        $token = str_repeat('b', 32);
        writeData(tokenFile($token), ['user' => 'alice', 'exp' => time() - 60]);
        $response = request('/admin/auth.php?token=' . $token);
        expect($response['status'] !== 302 && empty($response['headers']['set-cookie']), 'Expired QR token logged in');
        expect(!fileExists(tokenFile($token)), 'Expired QR token was not removed');
    });

    testCase('Invalid magic links do not disclose internal details', function () use ($fixture) {
        $missing = request('/admin/auth.php?token=' . str_repeat('a', 32));
        $malformed = request('/admin/auth.php?token=invalid');
        equals(403, $missing['status'], 'Missing magic link status');
        equals($missing['body'], $malformed['body'], 'Magic-link errors differ');
        expect(!str_contains($missing['body'], $fixture), 'Magic link exposed a file path');

        $reset = str_repeat('c', 32);
        writeData(tokenFile($reset), ['user' => 'alice', 'exp' => time() + 60, 'kind' => 'password_reset']);
        $response = request('/admin/auth.php?token=' . $reset);
        equals(403, $response['status'], 'Password reset token accepted for login');
        expect(empty($response['headers']['set-cookie']), 'Password reset token set a login cookie');
        expect(fileExists(tokenFile($reset)), 'Rejected password reset token was consumed');

        $badExpiry = str_repeat('d', 32);
        writeData(tokenFile($badExpiry), ['user' => 'alice', 'exp' => 'invalid']);
        equals(403, request('/admin/auth.php?token=' . $badExpiry)['status'], 'Malformed expiry accepted');

        $deleted = str_repeat('e', 32);
        writeData(tokenFile($deleted), ['user' => 'missing', 'exp' => time() + 60]);
        $response = request('/admin/auth.php?token=' . $deleted);
        equals($missing['body'], $response['body'], 'Missing magic-link user disclosed');
        expect(empty($response['headers']['set-cookie']), 'Missing user set a login cookie');
    });

    testCase('Magic login fails closed when the secret is missing', function () use ($fixture) {
        $token = str_repeat('f', 32);
        writeData(tokenFile($token), ['user' => 'alice', 'exp' => time() + 60, 'kind' => 'login']);
        unlink($fixture . '/config/secret.key');
        $response = request('/admin/auth.php?token=' . $token);
        equals(503, $response['status'], 'Missing secret status');
        expect(empty($response['headers']['set-cookie']), 'Missing secret set a magic login cookie');
        expect(!str_contains($response['body'], 'secret'), 'Magic login exposed secret error');
        expect(fileExists(tokenFile($token)), 'Recoverable secret error consumed the token');
    });

    testCase('Magic login preserves token when authentication version is invalid', function () use ($fixture) {
        $token = str_repeat('f', 32);
        writeData(tokenFile($token), ['user' => 'alice', 'exp' => time() + 60, 'kind' => 'login',
            'auth_version' => 'invalid']);
        $user = readData($fixture . '/config/users/alice.json');
        $user['auth_version'] = 'invalid';
        writeData($fixture . '/config/users/alice.json', $user);
        $response = request('/admin/auth.php?token=' . $token);
        equals(500, $response['status'], 'Invalid authentication version status');
        expect(empty($response['headers']['set-cookie']), 'Invalid version set a magic login cookie');
        expect(fileExists(tokenFile($token)), 'Invalid version consumed the token');
    });
