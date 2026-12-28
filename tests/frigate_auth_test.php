<?php
$dir = sys_get_temp_dir() . '/swa-frigate-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
mkdir($dir . '/config', 0700);
mkdir($dir . '/config/users', 0700);
mkdir($dir . '/audit', 0700);
mkdir($dir . '/common', 0700);
copy(__DIR__ . '/../validate_auth.php', $dir . '/validate_auth.php');
copy(__DIR__ . '/../common/utils.php', $dir . '/common/utils.php');
copy(__DIR__ . '/../common/user_lock.php', $dir . '/common/user_lock.php');
copy(__DIR__ . '/../common/target_access.php', $dir . '/common/target_access.php');
$secret = 'test-secret';
file_put_contents($dir . '/config/secret.key', $secret);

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
    fwrite($pipes[0], $cookie . "|127.0.0.1||/|example.test\n");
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
    $userFile = $dir . '/config/users/alice.json';
    $cookie = cookieFor('alice', time() + 300, $secret);
    file_put_contents($userFile, json_encode(['enabled' => 1, 'allowed_targets' => ['example.test/']]));
    expectResult('OK', validate($dir, $cookie, false));
    expectResult('OK:alice:viewer', validate($dir, $cookie, true));

    file_put_contents($userFile, json_encode(['enabled' => 1, 'frigate_role' => 'admin', 'allowed_targets' => ['example.test/']]));
    expectResult('OK:alice:admin', validate($dir, $cookie, true));
    expectResult('OK', validate($dir, $cookie, false));
    expectResult('BAD', validate($dir, cookieFor('alice', time() + 300, 'wrong'), true));
    expectResult('BAD', validate($dir, cookieFor('alice', time() - 1, $secret), true));

    file_put_contents($userFile, json_encode(['enabled' => 1, 'frigate_role' => 'other', 'allowed_targets' => ['example.test/']]));
    expectResult('BAD', validate($dir, $cookie, true));
    expectResult('OK', validate($dir, $cookie, false));
    file_put_contents($userFile, json_encode(['enabled' => 0, 'frigate_role' => 'admin']));
    expectResult('BAD', validate($dir, $cookie, true));
    expectResult('BAD', validate($dir, $cookie, false));
    unlink($dir . '/config/secret.key');
    expectResult('BAD', validate($dir, $cookie, true));
    echo "Frigate authentication tests passed\n";
} finally {
    foreach (glob($dir . '/audit/*') as $log) unlink($log);
    if (is_file($dir . '/config/secret.key')) unlink($dir . '/config/secret.key');
    unlink($dir . '/config/users/alice.json');
    unlink($dir . '/validate_auth.php');
    unlink($dir . '/common/utils.php');
    unlink($dir . '/common/user_lock.php');
    unlink($dir . '/common/target_access.php');
    rmdir($dir . '/config/users');
    rmdir($dir . '/config');
    rmdir($dir . '/audit');
    rmdir($dir . '/common');
    rmdir($dir);
}
