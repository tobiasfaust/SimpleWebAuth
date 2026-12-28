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

function rejects(callable $operation, string $message): void {
    try {
        $operation();
    } catch (RuntimeException $e) {
        return;
    }
    throw new RuntimeException($message);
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
    foreach (['config/users', 'tokens', 'audit'] as $directory) {
        foreach (glob($fixture . '/' . $directory . '/*') as $path) {
            if (!is_file($path) || !unlink($path)) throw new RuntimeException('Cannot reset test data');
        }
    }
    if (is_file($fixture . '/mail.json')) unlink($fixture . '/mail.json');
    file_put_contents($fixture . '/config/secret.key', $testSecret);
    writeData($fixture . '/config/settings.json', [
        'global' => ['autoload_path' => $fixture . '/mail_stub.php'],
        'email' => ['smtp_host' => 'smtp.test', 'smtp_port' => 587, 'smtp_secure' => 'tls',
            'from_address' => 'sender@example.test', 'from_name' => 'SWA test'],
    ]);
    writeData($fixture . '/config/users/alice.json', [
        'id' => 'alice', 'email' => 'alice@example.test', 'enabled' => 1,
        'password_hash' => password_hash('GoodPass1!', PASSWORD_DEFAULT),
        'cookie_exp_seconds' => 3600, 'updated_at' => time(),
    ]);
    writeData($fixture . '/config/users/testadmin.json', ['id' => 'testadmin', 'enabled' => 1, 'swa_admin' => true]);
}

function request(string $path, ?array $post = null, ?string $cookie = null, ?string $sourceIp = null, array $extraHeaders = []): array {
    global $baseUrl, $testSecret;
    $headers = ['Connection: close'];
    if ($cookie === null && str_starts_with($path, '/admin/')) {
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
    }
    if (str_starts_with($path, '/admin/settings.php') && $post !== null && !array_key_exists('csrf', $post)
        && is_string($cookie) && str_starts_with($cookie, 'AUTH=')) {
        $post['csrf'] = hash_hmac('sha256', 'settings:' . substr($cookie, 5), $testSecret);
    }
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
    global $testSecret;
    if (!in_array($post['action'] ?? '', ['set_frigate_role', 'set_mfa', 'set_swa_admin'], true)
        && !array_key_exists('csrf', $post)) {
        $effectiveCookie = $cookie ?? signedCookie('testadmin', time() + 300, $testSecret);
        $post['csrf'] = hash_hmac('sha256', 'users:' . substr($effectiveCookie, 5), $testSecret);
        $cookie = $effectiveCookie;
    }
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

function validateCookie(string $cookie, bool $frigate = false, string $uri = '/authadmin/', string $host = 'example.test'): string {
    global $fixture;
    $command = [PHP_BINARY, $fixture . '/validate_auth.php'];
    if ($frigate) $command[] = '--frigate';
    $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Cannot start validator');
    fwrite($pipes[0], $cookie . "|127.0.0.1||" . $uri . "|" . $host . "\n");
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
