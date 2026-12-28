<?php
declare(strict_types=1);

    testCase('Password login and cookie validation', function () use ($fixture, $testSecret) {
        $bad = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong']);
        expect(str_contains($bad['body'], 'Passwort falsch.'), 'Invalid password accepted');
        expect(empty($bad['headers']['set-cookie']), 'Invalid login set cookie');
        $login = request('/public/check.php?return=%2Fcamera', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals(302, $login['status'], 'Login redirect');
        equals('/camera', $login['headers']['location'][0] ?? '', 'Login target');
        $cookie = cookieFrom($login);
        $header = $login['headers']['set-cookie'][0];
        foreach (['secure', 'httponly', 'samesite=strict', 'path=/'] as $flag) {
            expect(str_contains(strtolower($header), $flag), 'Missing cookie flag ' . $flag);
        }
        equals('OK', validateCookie($cookie), 'Valid login cookie');
        equals('OK:alice:viewer', validateCookie($cookie, true), 'Frigate identity');
        equals('BAD', validateCookie(signedCookie('alice', time() - 10, $testSecret)), 'Expired cookie');
        equals('BAD', validateCookie(signedCookie('alice', time() + 60, 'wrong-secret')), 'Forged cookie');
        $user = readData($fixture . '/config/users/alice.json');
        $user['enabled'] = 0;
        writeData($fixture . '/config/users/alice.json', $user);
        equals('BAD', validateCookie($cookie), 'Disabled user cookie');
        $disabled = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals($bad['body'], $disabled['body'], 'Disabled login disclosed account status');
        $unknown = request('/public/check.php', ['username' => 'unknown', 'password' => 'wrong']);
        equals($bad['body'], $unknown['body'], 'Unknown login disclosed account status');
    });

    testCase('Password lockout is per IP and allows five new attempts after expiry', function () use ($fixture) {
        writeData($fixture . '/config/users/bob.json', [
            'enabled' => 0, 'password_hash' => password_hash('GoodPass1!', PASSWORD_DEFAULT),
        ]);
        $failures = [
            ['username' => 'alice', 'password' => 'wrong'],
            ['username' => 'unknown', 'password' => 'wrong'],
            ['username' => ['alice'], 'password' => 'wrong'],
            ['username' => 'bob', 'password' => 'GoodPass1!'],
        ];
        foreach ($failures as $failure) {
            $response = request('/public/check.php', $failure);
            expect(str_contains($response['body'], 'Passwort falsch.'), 'Premature lockout');
        }
        $response = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong']);
        expect(preg_match('/in (\d+) Sekunden erneut/', $response['body'], $match) === 1, 'Fifth failure did not lock');
        expect((int)$match[1] >= 298 && (int)$match[1] <= 300, 'Incorrect initial lockout duration');
        expect(!str_contains($response['body'], 'Passwort falsch.'), 'Lockout showed password error');
        expect(empty($response['headers']['set-cookie']), 'Lockout set a cookie');

        $page = request('/public/check.php');
        expect(str_contains($page['body'], '<form') && !str_contains($page['body'], 'Anmeldung gesperrt'), 'GET did not show normal login');
        $blocked = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!'], null, null, ['X-Forwarded-For: 192.0.2.1']);
        expect(str_contains($blocked['body'], 'Anmeldung gesperrt.'), 'Correct password bypassed lockout');
        expect(empty($blocked['headers']['set-cookie']), 'Blocked login set a cookie');
        $otherIp = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!'], null, '127.0.0.2');
        equals(302, $otherIp['status'], 'Another IP was locked');
        $forgot = request('/public/check.php', ['action' => 'forgot', 'username' => 'unknown']);
        expect(str_contains($forgot['body'], 'Falls ein entsprechendes Konto existiert'), 'Lockout blocked password reset');

        $stateFile = $fixture . '/audit/login-attempts-' . hash('sha256', '127.0.0.1') . '.json';
        $state = readData($stateFile);
        $state['locked_until'] = time() + 65;
        writeData($stateFile, $state);
        $blocked = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        expect(preg_match('/in (\d+) Sekunden erneut/', $blocked['body'], $match) === 1, 'Remaining time missing');
        expect((int)$match[1] >= 63 && (int)$match[1] <= 65, 'Remaining time was reset or incorrect');

        $state['locked_until'] = time() - 1;
        writeData($stateFile, $state);
        for ($i = 0; $i < 4; $i++) {
            $response = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong']);
            expect(str_contains($response['body'], 'Passwort falsch.'), 'Premature lockout after expiry');
        }
        $relocked = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong']);
        expect(str_contains($relocked['body'], 'Anmeldung gesperrt.'), 'Fifth new failure did not relock');
        $blocked = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        expect(str_contains($blocked['body'], 'Anmeldung gesperrt.'), 'Correct password bypassed renewed lockout');
        expect(empty($blocked['headers']['set-cookie']), 'Renewed lockout set a cookie');
        $state = readData($stateFile);
        $state['locked_until'] = time() - 1;
        writeData($stateFile, $state);
        $login = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals(302, $login['status'], 'Correct password after expiry was rejected');
        expect(!fileExists($stateFile), 'Successful login did not reset failures');
        for ($i = 0; $i < 4; $i++) {
            $response = request('/public/check.php', ['username' => 'unknown', 'password' => 'wrong']);
            expect(str_contains($response['body'], 'Passwort falsch.'), 'Failures were not reset');
        }
        $login = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals(302, $login['status'], 'Successful fifth attempt was rejected');
        for ($i = 0; $i < 4; $i++) {
            $response = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong']);
            expect(str_contains($response['body'], 'Passwort falsch.'), 'Successful login did not reset the attempt counter');
        }
        $response = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong']);
        expect(str_contains($response['body'], 'Anmeldung gesperrt.'), 'Fifth failure after success did not lock');
    });

    testCase('Concurrent failures cannot bypass the IP lockout', function () use ($fixture) {
        $ip = '192.0.2.90';
        $script = 'require $argv[1] . "/common/utils.php"; require $argv[1] . "/common/login_attempts.php";'
            . '$attempts = new LoginAttempts($argv[2]);'
            . 'if ($attempts->remaining() === 0) { usleep(30000); $attempts->recordFailure(); }';
        $processes = [];
        for ($i = 0; $i < 8; $i++) {
            $process = proc_open([PHP_BINARY, '-r', $script, $fixture, $ip], [
                0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w'],
            ], $pipes);
            if (!is_resource($process)) throw new RuntimeException('Cannot start concurrent login test');
            $processes[] = [$process, $pipes];
        }
        foreach ($processes as [$process, $pipes]) {
            $output = stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            equals(0, proc_close($process), 'Concurrent login process failed: ' . $output . $error);
        }
        $state = readData($fixture . '/audit/login-attempts-' . hash('sha256', $ip) . '.json');
        equals(5, $state['failures'], 'Concurrent attempts bypassed the limit');
        expect($state['locked_until'] > time(), 'Concurrent failures did not lock');
    });

    testCase('Login attempt storage errors fail closed without disclosing details', function () use ($fixture) {
        $path = $fixture . '/audit/login-attempts-' . hash('sha256', '127.0.0.1') . '.json';
        file_put_contents($path, '{');
        $response = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals(503, $response['status'], 'Invalid lockout state did not fail closed');
        expect(empty($response['headers']['set-cookie']), 'Storage failure set a login cookie');
        expect(!str_contains($response['body'], $fixture) && !str_contains($response['body'], 'Invalid login attempt state'), 'Storage failure exposed details');
        expect(str_contains(file_get_contents($fixture . '/server.log'), 'Invalid login attempt state'), 'Storage failure was not logged');
    });

    testCase('Missing secret rejects cookies', function () use ($fixture, $testSecret) {
        unlink($fixture . '/config/secret.key');
        equals('BAD', validateCookie(signedCookie('alice', time() + 60, $testSecret)), 'Missing secret');
        $response = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals(503, $response['status'], 'Missing secret login status');
        expect(empty($response['headers']['set-cookie']), 'Missing secret set a login cookie');
        expect(!str_contains($response['body'], 'secret'), 'Missing secret exposed details');
        $unknown = request('/public/check.php', ['username' => 'unknown', 'password' => 'wrong']);
        equals($response['status'], $unknown['status'], 'Missing secret disclosed user status');
        equals($response['body'], $unknown['body'], 'Missing secret disclosed user');
    });

    testCase('Authentication version invalidates old cookies on both validators', function () use ($fixture, $testSecret) {
        $userFile = $fixture . '/config/users/alice.json';
        $user = readData($userFile);
        $legacy = signedCookie('alice', time() + 300, $testSecret);
        equals('OK', validateCookie($legacy), 'Legacy cookie before versioning');

        $user['auth_version'] = str_repeat('a', 32);
        $user['mfa_enabled'] = true;
        writeData($userFile, $user);
        equals('BAD', validateCookie($legacy), 'Legacy cookie survived MFA activation');
        equals('BAD', validateCookie($legacy, true), 'Frigate accepted old cookie');
        $payload = make_auth_payload('alice', time() + 300, $user, $testSecret);
        $current = 'AUTH=' . base64_encode(json_encode($payload, JSON_THROW_ON_ERROR));
        equals('OK', validateCookie($current), 'Versioned cookie');
        equals('OK:alice:viewer', validateCookie($current, true), 'Versioned Frigate cookie');

        $user['auth_version'] = str_repeat('b', 32);
        $user['mfa_enabled'] = false;
        writeData($userFile, $user);
        equals('BAD', validateCookie($current), 'Cookie survived authentication change');
        equals('BAD', validateCookie($legacy), 'Legacy cookie revived after MFA was disabled');
    });

    testCase('Malformed cookies are rejected', function () use ($testSecret) {
        equals('BAD', validateCookie('AUTH=not-base64!'), 'Malformed cookie');
        equals('BAD', validateCookie('OTHER=value'), 'Missing AUTH cookie');
        equals('BAD', validateCookie(signedCookie('../alice', time() + 60, $testSecret)), 'Invalid username');
    });

    testCase('Missing user is rejected without PHP warnings', function () use ($testSecret) {
        $cookie = signedCookie('missing', time() + 60, $testSecret);
        equals('BAD', validateCookie($cookie), 'Missing user');
        equals('BAD', validateCookie($cookie, true), 'Missing Frigate user');
    });
