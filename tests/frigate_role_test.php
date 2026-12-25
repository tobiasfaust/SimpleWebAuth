<?php
$dir = sys_get_temp_dir() . '/swa-role-' . bin2hex(random_bytes(8));
mkdir($dir, 0700);
foreach (['admin', 'common', 'users', 'audit'] as $name) mkdir($dir . '/' . $name, 0700);
copy(__DIR__ . '/../admin/users.php', $dir . '/admin/users.php');
copy(__DIR__ . '/../common/utils.php', $dir . '/common/utils.php');
file_put_contents($dir . '/secret.key', 'test-secret');
file_put_contents($dir . '/users/alice.json', json_encode(['id' => 'alice', 'enabled' => 1]));

function updateRole(string $dir, array $post): array {
    $code = '$_SERVER["REQUEST_METHOD"]="POST"; $_COOKIE["AUTH"]="test-cookie";'
        . '$_POST=json_decode($argv[2], true); require $argv[1];';
    $process = proc_open([PHP_BINARY, '-r', $code, $dir . '/admin/users.php', json_encode($post)],
        [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Unable to start role update');
    $output = stream_get_contents($pipes[1]);
    $error = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    if (proc_close($process) !== 0 || $error !== '') throw new RuntimeException($error);
    return json_decode($output, true, 512, JSON_THROW_ON_ERROR);
}

try {
    $csrf = hash_hmac('sha256', 'frigate-role:test-cookie', 'test-secret');
    $post = ['action' => 'set_frigate_role', 'username' => 'alice', 'role' => 'admin'];
    if (updateRole($dir, $post)['ok']) throw new RuntimeException('Missing CSRF token accepted');
    $post['csrf'] = $csrf;
    if (!updateRole($dir, $post)['ok']) throw new RuntimeException('Valid admin role rejected');
    $data = json_decode(file_get_contents($dir . '/users/alice.json'), true);
    if (($data['frigate_role'] ?? '') !== 'admin') throw new RuntimeException('Role not saved');
    $post['role'] = 'other';
    if (updateRole($dir, $post)['ok']) throw new RuntimeException('Invalid role accepted');
    $post['role'] = 'viewer';
    $post['username'] = '../other';
    if (updateRole($dir, $post)['ok']) throw new RuntimeException('Invalid username accepted');
    $post['username'] = 'missing';
    if (updateRole($dir, $post)['ok']) throw new RuntimeException('Missing user accepted');
    echo "Frigate role management tests passed\n";
} finally {
    foreach (glob($dir . '/audit/*') as $log) unlink($log);
    unlink($dir . '/users/alice.json');
    unlink($dir . '/secret.key');
    unlink($dir . '/admin/users.php');
    unlink($dir . '/common/utils.php');
    foreach (['admin', 'common', 'users', 'audit'] as $name) rmdir($dir . '/' . $name);
    rmdir($dir);
}
