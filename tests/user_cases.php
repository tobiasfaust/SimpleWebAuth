<?php
declare(strict_types=1);

    testCase('User creation and validation', function () use ($fixture) {
        $base = ['action' => 'create_user', 'username' => 'bob', 'email' => 'bob@example.test',
            'password' => 'Password1!', 'password2' => 'Password1!'];
        equals(400, api(array_replace($base, ['username' => '../bob']))['status'], 'Invalid username');
        equals('password_weak', api(array_replace($base, ['password' => 'weak', 'password2' => 'weak']))['json']['error'], 'Weak password');
        equals('password_mismatch', api(array_replace($base, ['password2' => 'different']))['json']['error'], 'Mismatched password');
        expect(api($base)['json']['ok'], 'Create user failed');
        $user = readData($fixture . '/config/users/bob.json');
        expect(password_verify('Password1!', $user['password_hash']), 'Password hash incorrect');
        equals('bob@example.test', $user['email'], 'User email');
        expect($user['swa_admin'] === false, 'Unexpected administrator role');
        equals(409, api($base)['status'], 'Duplicate user');
        expect(api(array_replace($base, ['username' => 'carol', 'swa_admin' => '1']))['json']['ok'], 'Create administrator');
        expect(readData($fixture . '/config/users/carol.json')['swa_admin'] === true, 'Administrator role not saved');
    });

    testCase('User updates, enablement and deletion', function () use ($fixture) {
        expect(api(['action' => 'update_email', 'username' => 'alice', 'email' => 'new@example.test'])['json']['ok'], 'Email update');
        equals('new@example.test', readData($fixture . '/config/users/alice.json')['email'], 'Updated email');
        equals(400, api(['action' => 'set_expiry', 'username' => 'alice', 'seconds' => 59])['status'], 'Short expiry');
        equals(7200, api(['action' => 'set_expiry', 'username' => 'alice', 'seconds' => 7200])['json']['seconds'], 'Valid expiry');
        equals(400, api(['action' => 'change_password', 'username' => 'alice', 'password' => 'short', 'password2' => 'short'])['status'], 'Weak replacement password');
        expect(api(['action' => 'change_password', 'username' => 'alice', 'password' => 'NewPassword2!', 'password2' => 'NewPassword2!'])['json']['ok'], 'Password update');
        expect(password_verify('NewPassword2!', readData($fixture . '/config/users/alice.json')['password_hash']), 'New password hash');
        expect(api(['action' => 'toggle_enabled', 'username' => 'alice', 'enabled' => 0])['json']['ok'], 'Disable user');
        equals(0, readData($fixture . '/config/users/alice.json')['enabled'], 'User disabled');
        equals(0, api(['action' => 'get_user_info', 'username' => 'alice'])['json']['enabled'], 'User info');
        expect(api(['action' => 'delete_user', 'username' => 'alice'])['json']['ok'], 'Delete user');
        expect(!fileExists($fixture . '/config/users/alice.json'), 'User file still exists');
    });

    testCase('Concurrent user changes preserve authentication state', function () use ($fixture, $testSecret) {
        $writer = <<<'PHP'
require $argv[1] . '/common/user_lock.php';
$lock = new UserLock('alice');
echo "locked\n";
flush();
usleep(300000);
$path = USERS_DIR . '/alice.json';
$data = read_json($path);
$data['auth_version'] = str_repeat('c', 32);
if (!write_json($path, $data)) exit(2);
PHP;
        $process = proc_open([PHP_BINARY, '-r', $writer, $fixture],
            [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('Cannot start concurrent user update');
        try {
            equals("locked\n", fgets($pipes[1]), 'Concurrent writer did not acquire lock');
            $cookie = signedCookie('testadmin', time() + 300, $testSecret);
            expect(api(['action' => 'update_email', 'username' => 'alice', 'email' => 'updated@example.test'], $cookie)['json']['ok'],
                'Concurrent email update failed');
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            equals(0, proc_close($process), 'Concurrent writer failed: ' . $error);
            $process = null;
            $user = readData($fixture . '/config/users/alice.json');
            equals(str_repeat('c', 32), $user['auth_version'] ?? null, 'Concurrent update lost authentication version');
            equals('updated@example.test', $user['email'], 'Concurrent email update lost');
        } finally {
            if (is_resource($process)) {
                fclose($pipes[1]);
                fclose($pipes[2]);
                proc_terminate($process);
                proc_close($process);
            }
        }
    });

    testCase('Recreating a user does not revive old authentication cookies', function () use ($testSecret) {
        $oldCookie = signedCookie('alice', time() + 300, $testSecret);
        equals('OK', validateCookie($oldCookie), 'Initial legacy cookie');
        expect(api(['action' => 'delete_user', 'username' => 'alice'])['json']['ok'], 'Delete user');
        expect(api(['action' => 'create_user', 'username' => 'alice', 'email' => 'alice@example.test',
            'password' => 'GoodPass1!', 'password2' => 'GoodPass1!'])['json']['ok'], 'Recreate user');
        equals('BAD', validateCookie($oldCookie), 'Recreated user accepted old cookie');
        $login = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!']);
        equals('OK', validateCookie(cookieFrom($login)), 'Recreated user cannot log in');
    });

    testCase('User lock files remain bounded for arbitrary usernames', function () use ($fixture) {
        for ($i = 0; $i < 700; $i++) {
            $lock = new UserLock('unknown-' . $i);
            unset($lock);
        }
        expect(count(glob($fixture . '/audit/user-*.lock')) <= 256, 'User lock files grew without bound');
    });
