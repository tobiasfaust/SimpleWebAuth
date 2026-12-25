<?php
declare(strict_types=1);

$fixture = sys_get_temp_dir() . '/swa-tests-' . bin2hex(random_bytes(12));
if (!mkdir($fixture, 0700)) throw new RuntimeException('Cannot create test directory');
$server = null;
$failures = 0;
$count = 0;
$baseUrl = '';
$testSecret = 'isolated-test-secret';

function expect(bool $condition, string $message): void {
    if (!$condition) throw new RuntimeException($message);
}

function equals($expected, $actual, string $message): void {
    if ($expected !== $actual) {
        throw new RuntimeException($message . ': expected ' . var_export($expected, true) . ', got ' . var_export($actual, true));
    }
}

function testCase(string $name, callable $test): void {
    global $failures, $count;
    $count++;
    try {
        resetFixture();
        $test();
        echo "PASS $name\n";
    } catch (Throwable $e) {
        $failures++;
        fwrite(STDERR, "FAIL $name: " . $e->getMessage() . "\n");
    }
}

function removeTree(string $dir): void {
    $items = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($items as $item) {
        if ($item->isDir() && !$item->isLink()) {
            if (!rmdir($item->getPathname())) throw new RuntimeException('Cannot remove test directory');
        } elseif (!unlink($item->getPathname())) {
            throw new RuntimeException('Cannot remove test file');
        }
    }
    if (!rmdir($dir)) throw new RuntimeException('Cannot remove fixture');
}

function writeData(string $path, array $data): void {
    if (file_put_contents($path, json_encode($data, JSON_THROW_ON_ERROR)) === false) {
        throw new RuntimeException('Cannot write test data');
    }
}

function readData(string $path): array {
    $contents = file_get_contents($path);
    if ($contents === false) throw new RuntimeException('Cannot read test data');
    return json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
}

function fileExists(string $path): bool {
    clearstatcache(true, $path);
    return is_file($path);
}

function resetFixture(): void {
    global $fixture, $testSecret;
    foreach (['users', 'tokens', 'audit'] as $directory) {
        foreach (glob($fixture . '/' . $directory . '/*') as $path) {
            if (!is_file($path) || !unlink($path)) throw new RuntimeException('Cannot reset test data');
        }
    }
    if (is_file($fixture . '/mail.json')) unlink($fixture . '/mail.json');
    file_put_contents($fixture . '/secret.key', $testSecret);
    writeData($fixture . '/settings.json', [
        'global' => ['autoload_path' => $fixture . '/mail_stub.php'],
        'email' => ['smtp_host' => 'smtp.test', 'smtp_port' => 587, 'smtp_secure' => 'tls',
            'from_address' => 'sender@example.test', 'from_name' => 'SWA test'],
    ]);
    writeData($fixture . '/users/alice.json', [
        'id' => 'alice', 'email' => 'alice@example.test', 'enabled' => 1,
        'password_hash' => password_hash('GoodPass1!', PASSWORD_DEFAULT),
        'cookie_exp_seconds' => 3600, 'updated_at' => time(),
    ]);
}

function request(string $path, ?array $post = null, ?string $cookie = null, ?string $sourceIp = null, array $extraHeaders = []): array {
    global $baseUrl;
    $headers = ['Connection: close'];
    if ($cookie !== null) $headers[] = 'Cookie: ' . $cookie;
    $options = ['method' => $post === null ? 'GET' : 'POST', 'ignore_errors' => true,
        'follow_location' => 0, 'timeout' => 10];
    if ($post !== null) {
        $headers[] = 'Content-Type: application/x-www-form-urlencoded';
        $options['content'] = http_build_query($post);
    }
    $options['header'] = implode("\r\n", array_merge($headers, $extraHeaders));
    $context = ['http' => $options];
    if ($sourceIp !== null) $context['socket'] = ['bindto' => $sourceIp . ':0'];
    $body = file_get_contents($baseUrl . $path, false, stream_context_create($context));
    if ($body === false || empty($http_response_header)) throw new RuntimeException('HTTP request failed: ' . $path);
    if (!preg_match('/^HTTP\/\S+ (\d{3})/', $http_response_header[0], $match)) {
        throw new RuntimeException('Invalid HTTP response');
    }
    $responseHeaders = [];
    foreach (array_slice($http_response_header, 1) as $line) {
        if (str_contains($line, ':')) {
            [$name, $value] = explode(':', $line, 2);
            $responseHeaders[strtolower($name)][] = trim($value);
        }
    }
    return ['status' => (int)$match[1], 'headers' => $responseHeaders, 'body' => $body];
}

function api(array $post, ?string $cookie = null): array {
    $response = request('/admin/users.php', $post, $cookie);
    $response['json'] = json_decode($response['body'], true, 512, JSON_THROW_ON_ERROR);
    return $response;
}

function cookieFrom(array $response): string {
    foreach ($response['headers']['set-cookie'] ?? [] as $header) {
        if (preg_match('/^(AUTH=[^;]+)/', $header, $match)) return $match[1];
    }
    throw new RuntimeException('AUTH cookie missing');
}

function signedCookie(string $user, int $expiry, string $secret): string {
    $payload = ['user' => $user, 'exp' => $expiry];
    $payload['sig'] = hash_hmac('sha256', $user . '|' . $expiry, $secret);
    return 'AUTH=' . base64_encode(json_encode($payload, JSON_THROW_ON_ERROR));
}

function validateCookie(string $cookie, bool $frigate = false): string {
    global $fixture;
    $command = [PHP_BINARY, $fixture . '/validate_auth.php'];
    if ($frigate) $command[] = '--frigate';
    $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Cannot start validator');
    fwrite($pipes[0], $cookie . "|127.0.0.1||/test\n");
    fclose($pipes[0]);
    $output = trim(stream_get_contents($pipes[1]));
    $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $error !== '') throw new RuntimeException('Validator failed: ' . $error);
    return $output;
}

function runStandaloneTest(string $file): void {
    $process = proc_open([PHP_BINARY, __DIR__ . '/' . $file], [
        0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w'],
    ], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Cannot start ' . $file);
    $output = stream_get_contents($pipes[1]);
    $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0) throw new RuntimeException(trim($error . "\n" . $output));
}

function tokenFile(string $token): string {
    global $fixture;
    return $fixture . '/tokens/' . $token . '.json';
}

try {
    foreach (['admin', 'public', 'common', 'users', 'tokens', 'audit'] as $directory) {
        if (!mkdir($fixture . '/' . $directory, 0700)) throw new RuntimeException('Cannot create fixture directory');
    }
    foreach (['admin', 'public', 'common'] as $directory) {
        foreach (glob(__DIR__ . '/../' . $directory . '/*.php') as $source) {
            if (!copy($source, $fixture . '/' . $directory . '/' . basename($source))) {
                throw new RuntimeException('Cannot copy test source');
            }
        }
    }
    if (!copy(__DIR__ . '/../validate_auth.php', $fixture . '/validate_auth.php')
        || !copy(__DIR__ . '/mail_stub.php', $fixture . '/mail_stub.php')) {
        throw new RuntimeException('Cannot copy test sources');
    }
    require $fixture . '/common/utils.php';
    $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    if (!$socket) throw new RuntimeException('Cannot allocate local test port: ' . $error);
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    $baseUrl = 'http://' . $address;
    $server = proc_open([PHP_BINARY, '-d', 'display_errors=1', '-d', 'log_errors=1', '-S', $address, '-t', $fixture], [
        0 => ['file', '/dev/null', 'r'],
        1 => ['file', $fixture . '/server.log', 'a'],
        2 => ['file', $fixture . '/server.log', 'a'],
    ], $pipes);
    if (!is_resource($server)) throw new RuntimeException('Cannot start local test server');
    $ready = false;
    for ($i = 0; $i < 50; $i++) {
        $probe = @stream_socket_client('tcp://' . $address, $errno, $error, 0.1);
        if ($probe) { fclose($probe); $ready = true; break; }
        usleep(100000);
    }
    if (!$ready) throw new RuntimeException('Local test server failed to start');

    testCase('Common helpers: passwords, JSON and cookies', function () use ($fixture) {
        expect(password_complexity_ok('Example1'), 'Three password groups should be accepted');
        expect(!password_complexity_ok('lowercase123'), 'Two password groups should be rejected');
        expect(write_json($fixture . '/users/data.json', ['value' => 'ä']), 'JSON write failed');
        equals(['value' => 'ä'], read_json($fixture . '/users/data.json'), 'JSON round-trip');
        file_put_contents($fixture . '/users/bad.json', '{');
        equals([], read_json($fixture . '/users/bad.json'), 'Invalid JSON');
        $_COOKIE['AUTH'] = base64_encode(json_encode(['user' => 'alice']));
        equals('alice', get_logged_user(), 'Cookie user');
        $_COOKIE['AUTH'] = base64_encode(json_encode(['user' => '../alice']));
        equals(null, get_logged_user(), 'Invalid cookie user');
        unset($_COOKIE['AUTH']);
    });

    testCase('Expired token cleanup preserves active tokens', function () {
        $expired = str_repeat('e', 32);
        $active = str_repeat('f', 32);
        writeData(tokenFile($expired), ['user' => 'alice', 'exp' => time() - 60]);
        writeData(tokenFile($active), ['user' => 'alice', 'exp' => time() + 60]);
        purge_expired_tokens(TOKENS_DIR);
        expect(!fileExists(tokenFile($expired)), 'Expired token not removed');
        expect(fileExists(tokenFile($active)), 'Active token removed');
    });

    testCase('User creation and validation', function () use ($fixture) {
        $base = ['action' => 'create_user', 'username' => 'bob', 'email' => 'bob@example.test',
            'password' => 'Password1!', 'password2' => 'Password1!'];
        equals(400, api(array_replace($base, ['username' => '../bob']))['status'], 'Invalid username');
        equals('password_weak', api(array_replace($base, ['password' => 'weak', 'password2' => 'weak']))['json']['error'], 'Weak password');
        equals('password_mismatch', api(array_replace($base, ['password2' => 'different']))['json']['error'], 'Mismatched password');
        expect(api($base)['json']['ok'], 'Create user failed');
        $user = readData($fixture . '/users/bob.json');
        expect(password_verify('Password1!', $user['password_hash']), 'Password hash incorrect');
        equals('bob@example.test', $user['email'], 'User email');
        equals(409, api($base)['status'], 'Duplicate user');
    });

    testCase('User updates, enablement and deletion', function () use ($fixture) {
        expect(api(['action' => 'update_email', 'username' => 'alice', 'email' => 'new@example.test'])['json']['ok'], 'Email update');
        equals('new@example.test', readData($fixture . '/users/alice.json')['email'], 'Updated email');
        equals(400, api(['action' => 'set_expiry', 'username' => 'alice', 'seconds' => 59])['status'], 'Short expiry');
        equals(7200, api(['action' => 'set_expiry', 'username' => 'alice', 'seconds' => 7200])['json']['seconds'], 'Valid expiry');
        equals(400, api(['action' => 'change_password', 'username' => 'alice', 'password' => 'short', 'password2' => 'short'])['status'], 'Weak replacement password');
        expect(api(['action' => 'change_password', 'username' => 'alice', 'password' => 'NewPassword2!', 'password2' => 'NewPassword2!'])['json']['ok'], 'Password update');
        expect(password_verify('NewPassword2!', readData($fixture . '/users/alice.json')['password_hash']), 'New password hash');
        expect(api(['action' => 'toggle_enabled', 'username' => 'alice', 'enabled' => 0])['json']['ok'], 'Disable user');
        equals(0, readData($fixture . '/users/alice.json')['enabled'], 'User disabled');
        equals(0, api(['action' => 'get_user_info', 'username' => 'alice'])['json']['enabled'], 'User info');
        expect(api(['action' => 'delete_user', 'username' => 'alice'])['json']['ok'], 'Delete user');
        expect(!fileExists($fixture . '/users/alice.json'), 'User file still exists');
    });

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
        $user = readData($fixture . '/users/alice.json');
        $user['enabled'] = 0;
        writeData($fixture . '/users/alice.json', $user);
        equals('BAD', validateCookie($cookie), 'Disabled user cookie');
        $disabled = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals($bad['body'], $disabled['body'], 'Disabled login disclosed account status');
        $unknown = request('/public/check.php', ['username' => 'unknown', 'password' => 'wrong']);
        equals($bad['body'], $unknown['body'], 'Unknown login disclosed account status');
    });

    testCase('Password lockout is per IP and allows five new attempts after expiry', function () use ($fixture) {
        writeData($fixture . '/users/bob.json', [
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
        unlink($fixture . '/secret.key');
        equals('BAD', validateCookie(signedCookie('alice', time() + 60, $testSecret)), 'Missing secret');
        $response = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals(503, $response['status'], 'Missing secret login status');
        expect(empty($response['headers']['set-cookie']), 'Missing secret set a login cookie');
        expect(!str_contains($response['body'], 'secret'), 'Missing secret exposed details');
        $unknown = request('/public/check.php', ['username' => 'unknown', 'password' => 'wrong']);
        equals($response['status'], $unknown['status'], 'Missing secret disclosed user status');
        equals($response['body'], $unknown['body'], 'Missing secret disclosed user');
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
        $user = readData($fixture . '/users/alice.json');
        $user['enabled'] = 0;
        writeData($fixture . '/users/alice.json', $user);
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
        unlink($fixture . '/secret.key');
        $response = request('/admin/auth.php?token=' . $token);
        equals(503, $response['status'], 'Missing secret status');
        expect(empty($response['headers']['set-cookie']), 'Missing secret set a magic login cookie');
        expect(!str_contains($response['body'], 'secret'), 'Magic login exposed secret error');
        expect(fileExists(tokenFile($token)), 'Recoverable secret error consumed the token');
    });

    testCase('Password reset email and one-time token', function () use ($fixture) {
        $response = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        expect(str_contains($response['body'], 'Falls ein entsprechendes Konto existiert'), 'Generic reset response missing');
        $mail = readData($fixture . '/mail.json');
        equals('alice@example.test', $mail['to'], 'Reset email recipient');
        expect((bool)preg_match('/token=([a-f0-9]{32})/', $mail['alt_body'], $match), 'Reset token missing from mail');
        $token = $match[1];
        equals('password_reset', readData(tokenFile($token))['kind'], 'Reset token kind');
        $form = request('/public/passwordreset.php?token=' . $token);
        expect(str_contains($form['body'], 'Neues Passwort'), 'Reset form missing');
        $bad = request('/public/passwordreset.php', ['token' => $token, 'password' => 'weak', 'password2' => 'weak']);
        expect(str_contains($bad['body'], 'Passwort ist zu schwach'), 'Weak reset password accepted');
        expect(fileExists(tokenFile($token)), 'Invalid reset consumed token');
        $mismatch = request('/public/passwordreset.php', ['token' => $token, 'password' => 'ResetPass3!', 'password2' => 'OtherPass3!']);
        expect(str_contains($mismatch['body'], 'Passwörter stimmen nicht überein'), 'Mismatched reset password accepted');
        expect(fileExists(tokenFile($token)), 'Mismatched reset consumed token');
        $done = request('/public/passwordreset.php', ['token' => $token, 'password' => 'ResetPass3!', 'password2' => 'ResetPass3!']);
        expect(str_contains($done['body'], 'Passwort geändert'), 'Reset failed');
        expect(password_verify('ResetPass3!', readData($fixture . '/users/alice.json')['password_hash']), 'Reset password not stored');
        expect(!fileExists(tokenFile($token)), 'Reset token not consumed');
        expect(str_contains(request('/public/passwordreset.php?token=' . $token)['body'], 'bereits verwendet'), 'Reset token reused');
    });

    testCase('Invalid and expired password reset tokens', function () {
        expect(str_contains(request('/public/passwordreset.php?token=invalid')['body'], 'Ungültiger Link'), 'Invalid reset token');
        $expired = str_repeat('c', 32);
        writeData(tokenFile($expired), ['user' => 'alice', 'exp' => time() - 10, 'kind' => 'password_reset']);
        expect(str_contains(request('/public/passwordreset.php?token=' . $expired)['body'], 'Token abgelaufen'), 'Expired reset token');
        expect(!fileExists(tokenFile($expired)), 'Expired reset token not removed');
        $wrongKind = str_repeat('d', 32);
        writeData(tokenFile($wrongKind), ['user' => 'alice', 'exp' => time() + 60, 'kind' => 'login']);
        expect(str_contains(request('/public/passwordreset.php?token=' . $wrongKind)['body'], 'Ungültiger Token-Typ'), 'Wrong reset token type');
        $missingUser = str_repeat('e', 32);
        writeData(tokenFile($missingUser), ['user' => 'missing', 'exp' => time() + 60, 'kind' => 'password_reset']);
        $response = request('/public/passwordreset.php', ['token' => $missingUser, 'password' => 'ResetPass3!', 'password2' => 'ResetPass3!']);
        expect(!str_contains($response['body'], 'Nutzerkonto nicht gefunden'), 'Missing reset user disclosed');
    });

    testCase('Settings validation and mocked mail', function () use ($fixture) {
        $invalid = request('/admin/settings.php', ['action' => 'save_email', 'smtp_port' => 70000]);
        expect(str_contains($invalid['body'], 'Ungültiger Port'), 'Invalid SMTP port accepted');
        $invalid = request('/admin/settings.php', ['action' => 'save_email', 'smtp_port' => 587, 'smtp_secure' => 'invalid']);
        expect(str_contains($invalid['body'], 'Ungültige Verschlüsselung'), 'Invalid SMTP security accepted');
        $invalid = request('/admin/settings.php', ['action' => 'save_email', 'smtp_port' => 587, 'smtp_secure' => 'tls', 'from_address' => 'invalid']);
        expect(str_contains($invalid['body'], 'keine gültige E-Mail'), 'Invalid sender address accepted');
        $invalid = request('/admin/settings.php', ['action' => 'test_email', 'test_to' => 'invalid']);
        expect(str_contains($invalid['body'], 'gültige Empfänger-Adresse'), 'Invalid test recipient accepted');
        $response = request('/admin/settings.php', [
            'action' => 'save_email', 'smtp_host' => 'smtp.test', 'smtp_port' => 465,
            'smtp_secure' => 'ssl', 'from_address' => 'sender@example.test', 'from_name' => 'Test',
        ]);
        expect(str_contains($response['body'], 'Einstellungen gespeichert'), 'Email settings not saved');
        equals(465, readData($fixture . '/settings.json')['email']['smtp_port'], 'SMTP port');
        $response = request('/admin/settings.php', ['action' => 'test_email', 'test_to' => 'recipient@example.test']);
        expect(str_contains($response['body'], 'Test-E-Mail wurde versendet'), 'Test email failed');
        equals('recipient@example.test', readData($fixture . '/mail.json')['to'], 'Test mail recipient');
        $response = request('/admin/settings.php', ['action' => 'save_global', 'autoload_path' => $fixture . '/mail_stub.php']);
        expect(str_contains($response['body'], 'Globale Einstellungen gespeichert'), 'Global settings not saved');
    });

    testCase('Mail failures are logged without disclosing details', function () use ($fixture) {
        $settings = readData($fixture . '/settings.json');
        $settings['email']['smtp_host'] = 'fail.test';
        writeData($fixture . '/settings.json', $settings);
        $response = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        $unknown = request('/public/check.php', ['action' => 'forgot', 'username' => 'unknown']);
        equals($unknown['body'], $response['body'], 'Mail failure disclosed account status');
        expect(!str_contains($response['body'], 'Simulated mail failure'), 'Mail exception exposed');
        expect(!is_file($fixture . '/mail.json'), 'Unexpected mail sent');
        expect(count(glob($fixture . '/tokens/*.json')) === 0, 'Unsent reset token remains valid');
        $audit = file_get_contents(current_audit_log_path());
        expect(str_contains($audit, 'PASSWORD_RESET_EMAIL_ERROR'), 'Mail failure not audited');
        $response = request('/admin/settings.php', ['action' => 'test_email', 'test_to' => 'recipient@example.test']);
        expect(str_contains($response['body'], 'E-Mail konnte nicht gesendet werden'), 'Admin mail failure not reported');
        expect(!str_contains($response['body'], 'Simulated mail failure'), 'Admin mail exception exposed');
    });

    testCase('Forgotten password responses do not disclose users', function () use ($fixture) {
        $valid = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        $invalid = request('/public/check.php', ['action' => 'forgot', 'username' => '../alice']);
        $unknown = request('/public/check.php', ['action' => 'forgot', 'username' => 'unknown']);
        equals($valid['status'], $unknown['status'], 'Unknown reset status differs');
        equals($valid['body'], $unknown['body'], 'Unknown reset response differs');
        equals($valid['body'], $invalid['body'], 'Invalid reset response differs');
        $user = readData($fixture . '/users/alice.json');
        $user['email'] = '';
        writeData($fixture . '/users/alice.json', $user);
        $noEmail = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        equals($valid['body'], $noEmail['body'], 'Missing email disclosed');
        $user['enabled'] = 0;
        writeData($fixture . '/users/alice.json', $user);
        $disabled = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        equals($valid['body'], $disabled['body'], 'Disabled account disclosed');
    });

    testCase('Unexpected PHP errors are logged, not returned', function () use ($fixture) {
        $response = request('/public/check.php', ['action' => 'forgot', 'username' => ['alice']]);
        equals(500, $response['status'], 'Unexpected PHP error status');
        expect(!str_contains($response['body'], 'TypeError'), 'PHP error leaked to client');
        expect(!str_contains($response['body'], $fixture), 'PHP error exposed a file path');
        expect(str_contains(file_get_contents($fixture . '/server.log'), 'TypeError'), 'PHP error not logged');
    });

    testCase('Admin views and logout', function () use ($fixture) {
        file_put_contents($fixture . '/audit/2026-01-02.log', "older\nnewer <test>\n");
        $audit = request('/admin/audit.php?day=2026-01-02');
        expect(str_contains($audit['body'], 'newer &lt;test&gt;'), 'Audit escaping');
        expect(strpos($audit['body'], 'newer &lt;test&gt;') < strpos($audit['body'], 'older'), 'Audit order');
        $qr = request('/admin/qrcode.php?link=' . rawurlencode('https://example.test/?x=<tag>'));
        expect(str_contains($qr['body'], '&lt;tag&gt;'), 'QR link escaping');
        $logout = request('/admin/index.php?logout=1');
        equals(302, $logout['status'], 'Logout redirect');
        equals('/authadmin', $logout['headers']['location'][0] ?? '', 'Logout target');
        expect(str_contains(strtolower($logout['headers']['set-cookie'][0] ?? ''), 'auth='), 'Logout cookie');
    });

    testCase('Frigate role validation and backwards compatibility', function () use ($fixture, $testSecret) {
        $cookie = signedCookie('alice', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'frigate-role:' . substr($cookie, 5), $testSecret);
        $post = ['action' => 'set_frigate_role', 'username' => 'alice', 'role' => 'admin'];
        equals(403, api($post, $cookie)['status'], 'Missing CSRF rejected');
        $post['csrf'] = $csrf;
        expect(api($post, $cookie)['json']['ok'], 'Set Frigate admin');
        equals('OK:alice:admin', validateCookie($cookie, true), 'Frigate admin identity');
        equals('OK', validateCookie($cookie), 'Legacy validator output');
        $post['role'] = 'invalid';
        equals(400, api($post, $cookie)['status'], 'Invalid Frigate role');
        equals('admin', readData($fixture . '/users/alice.json')['frigate_role'], 'Invalid role changed user');
    });

    testCase('Frigate role internal errors are generic', function () use ($fixture, $testSecret) {
        $cookie = signedCookie('alice', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'frigate-role:' . substr($cookie, 5), $testSecret);
        file_put_contents($fixture . '/users/alice.json', '{');
        $response = api(['action' => 'set_frigate_role', 'username' => 'alice', 'role' => 'admin', 'csrf' => $csrf], $cookie);
        equals(500, $response['status'], 'Invalid user data status');
        equals('operation_failed', $response['json']['error'], 'Internal role error exposed');
        expect(str_contains(file_get_contents($fixture . '/server.log'), 'unable to read user data'), 'Role error not logged');
    });

    testCase('Existing Frigate authentication regression tests', function () {
        runStandaloneTest('frigate_auth_test.php');
    });

    testCase('Existing Frigate role regression tests', function () {
        runStandaloneTest('frigate_role_test.php');
    });
} finally {
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
    removeTree($fixture);
}

echo "$count test groups, $failures failed\n";
exit($failures === 0 ? 0 : 1);
