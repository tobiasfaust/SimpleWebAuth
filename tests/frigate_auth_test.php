<?php
$dir = sys_get_temp_dir() . '/swa-frigate-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
mkdir($dir . '/users', 0700);
mkdir($dir . '/audit', 0700);
copy(__DIR__ . '/../validate_auth.php', $dir . '/validate_auth.php');
$secret = 'test-secret';
file_put_contents($dir . '/secret.key', $secret);

function cookieFor(string $user, int $expiry, string $secret): string {
    $payload = ['user' => $user, 'exp' => $expiry];
    $payload['sig'] = hash_hmac('sha256', $user . '|' . $expiry, $secret);
    return 'AUTH=' . base64_encode(json_encode($payload));
}

function validate(string $dir, string $cookie, bool $frigate): string {
    $command = [PHP_BINARY, $dir . '/validate_auth.php'];
    if ($frigate) $command[] = '--frigate';
    $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Unable to start validator');
    fwrite($pipes[0], $cookie . "|127.0.0.1||/\n");
    fclose($pipes[0]);
    $output = trim(stream_get_contents($pipes[1]));
    $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $error !== '') throw new RuntimeException($error);
    return $output;
}

function expectResult(string $expected, string $actual): void {
    if ($actual !== $expected) throw new RuntimeException("Expected $expected, got $actual");
}

try {
    $userFile = $dir . '/users/alice.json';
    $cookie = cookieFor('alice', time() + 300, $secret);
    file_put_contents($userFile, json_encode(['enabled' => 1]));
    expectResult('OK', validate($dir, $cookie, false));
    expectResult('OK:alice:viewer', validate($dir, $cookie, true));

    file_put_contents($userFile, json_encode(['enabled' => 1, 'frigate_role' => 'admin']));
    expectResult('OK:alice:admin', validate($dir, $cookie, true));
    expectResult('OK', validate($dir, $cookie, false));
    expectResult('BAD', validate($dir, cookieFor('alice', time() + 300, 'wrong'), true));
    expectResult('BAD', validate($dir, cookieFor('alice', time() - 1, $secret), true));

    file_put_contents($userFile, json_encode(['enabled' => 1, 'frigate_role' => 'other']));
    expectResult('BAD', validate($dir, $cookie, true));
    expectResult('OK', validate($dir, $cookie, false));
    file_put_contents($userFile, json_encode(['enabled' => 0, 'frigate_role' => 'admin']));
    expectResult('BAD', validate($dir, $cookie, true));
    expectResult('BAD', validate($dir, $cookie, false));
    unlink($dir . '/secret.key');
    expectResult('BAD', validate($dir, $cookie, true));
    echo "Frigate authentication tests passed\n";
} finally {
    foreach (glob($dir . '/audit/*') as $log) unlink($log);
    if (is_file($dir . '/secret.key')) unlink($dir . '/secret.key');
    unlink($dir . '/users/alice.json');
    unlink($dir . '/validate_auth.php');
    rmdir($dir . '/users');
    rmdir($dir . '/audit');
    rmdir($dir);
}
