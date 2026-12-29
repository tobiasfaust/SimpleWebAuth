<?php
declare(strict_types=1);

$suites = [
    'common' => 'common_cases.php',
    'users' => 'user_cases.php',
    'login' => 'login_cases.php',
    'setup' => 'setup_cases.php',
    'reset' => 'password_reset_cases.php',
    'admin' => 'admin_cases.php',
    'webauthn' => 'webauthn_cases.php',
    'frigate' => 'frigate_cases.php',
    'targets' => 'target_cases.php',
    'templates' => 'template_cases.php',
];
$requested = array_slice($argv, 1);
foreach ($requested as $name) {
    if (!isset($suites[$name])) {
        fwrite(STDERR, 'Unbekannte Testsuite: ' . $name . '. Verfügbar: ' . implode(', ', array_keys($suites)) . "\n");
        exit(2);
    }
}
$selected = $requested ? array_unique($requested) : array_keys($suites);

require __DIR__ . '/bootstrap.php';
require __DIR__ . '/webauthn_helpers.php';

try {
    foreach (['admin', 'public', 'common', 'config', 'config/users', 'tokens', 'audit', 'sessions'] as $directory) {
        if (!mkdir($fixture . '/' . $directory, 0700)) throw new RuntimeException('Cannot create fixture directory');
    }
    foreach (['admin', 'public', 'common'] as $directory) {
        foreach (glob(__DIR__ . '/../' . $directory . '/*.{php,js}', GLOB_BRACE) as $source) {
            if (!copy($source, $fixture . '/' . $directory . '/' . basename($source))) {
                throw new RuntimeException('Cannot copy test source');
            }
        }
    }
    foreach (['templates', 'public/flags'] as $directory) {
        $sources = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator(__DIR__ . '/../' . $directory, FilesystemIterator::SKIP_DOTS)
        );
        foreach ($sources as $source) {
            $relative = substr($source->getPathname(), strlen(__DIR__ . '/../'));
            $destination = $fixture . '/' . $relative;
            if (!is_dir(dirname($destination)) && !mkdir(dirname($destination), 0700, true)) {
                throw new RuntimeException('Cannot create template fixture directory');
            }
            if (!copy($source->getPathname(), $destination)) throw new RuntimeException('Cannot copy test template');
        }
    }
    if (!copy(__DIR__ . '/../validate_auth.php', $fixture . '/validate_auth.php')
        || !copy(__DIR__ . '/mail_stub.php', $fixture . '/mail_stub.php')) {
        throw new RuntimeException('Cannot copy test sources');
    }
    $vendor = realpath(getenv('SWA_TEST_VENDOR_DIR') ?: __DIR__ . '/../vendor');
    if ($vendor === false || !symlink($vendor, $fixture . '/vendor')) {
        throw new RuntimeException('WebAuthn dependencies are missing; install them or set SWA_TEST_VENDOR_DIR');
    }
    require $fixture . '/common/utils.php';
    require $fixture . '/common/webauthn.php';
    require $fixture . '/common/admin_auth.php';
    require $fixture . '/common/mfa.php';
    $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    if (!$socket) throw new RuntimeException('Cannot allocate local test port: ' . $error);
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    $baseUrl = 'http://' . $address;
    $server = proc_open([PHP_BINARY, '-d', 'display_errors=1', '-d', 'log_errors=1',
        '-d', 'session.save_path=' . $fixture . '/sessions', '-S', $address, '-t', $fixture, __DIR__ . '/https_test_router.php'], [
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

    foreach ($selected as $name) require __DIR__ . '/' . $suites[$name];

} finally {
    if (is_resource($server)) {
        proc_terminate($server);
        proc_close($server);
    }
    removeTree($fixture);
}

echo "$count test groups, $failures failed\n";
exit($failures === 0 ? 0 : 1);
