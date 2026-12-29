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
            expect(api(['action' => 'update_user', 'username' => 'alice', 'email' => 'updated@example.test',
                'seconds' => '3600', 'role' => 'viewer', 'enabled' => '1', 'swa_admin' => '0',
                'mfa_enabled' => '0', 'targets' => ''], $cookie)['json']['ok'],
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

    testCase('Edit overlay updates settings atomically and changes passwords only when requested', function () use ($fixture) {
        $path = $fixture . '/config/users/alice.json';
        $original = readData($path);
        $original['created_at'] = 1700000000;
        $original['custom_field'] = 'preserved';
        writeData($path, $original);
        $base = ['action' => 'update_user', 'username' => 'alice', 'email' => 'updated@example.test',
            'seconds' => '7200', 'role' => 'admin', 'enabled' => '1', 'swa_admin' => '1',
            'mfa_enabled' => '0', 'targets' => 'example.test/app'];
        foreach ([
            ['email' => 'invalid'], ['seconds' => '12foo'], ['role' => 'owner'],
            ['targets' => 'https://example.test/'], ['mfa_enabled' => '1'],
            ['password' => 'GoodPass1!', 'password2' => 'different'],
            ['password' => 'weak', 'password2' => 'weak'],
        ] as $invalid) {
            equals(400, api(array_replace($base, $invalid))['status'], 'Invalid edit was accepted');
            equals($original, readData($path), 'Invalid edit partially changed the account');
        }
        equals(200, api($base + ['id' => 'renamed', 'created_at' => '0'])['status'], 'Valid edit failed');
        $user = readData($path);
        equals($original['password_hash'], $user['password_hash'], 'Password changed without requesting it');
        equals(1700000000, $user['created_at'], 'Creation history was edited');
        equals('alice', $user['id'], 'Username changed');
        equals('preserved', $user['custom_field'], 'Unrelated account fields lost');
        equals(7200, $user['cookie_exp_seconds'], 'Expiry not saved');
        equals(['example.test/app'], $user['allowed_targets'], 'Targets not saved');
        expect($user['swa_admin'] === true, 'Admin setting not saved');
        expect(api($base + ['password' => 'NewPass2!', 'password2' => 'NewPass2!'])['json']['ok'], 'Password edit failed');
        $user = readData($path);
        expect(password_verify('NewPass2!', $user['password_hash']), 'Edited password hash is wrong');
        equals($user['updated_at'], $user['last_pw_generated_at'], 'Password history not updated');
        $self = array_replace($base, ['username' => 'testadmin', 'swa_admin' => '0']);
        equals(400, api($self)['status'], 'Acting admin role removed through edit');
        $self['enabled'] = '0';
        equals(400, api($self)['status'], 'Acting admin disabled through edit');
        $user['swa_admin'] = false;
        writeData($path, $user);
        $self['enabled'] = '1';
        equals('last_admin', api($self)['json']['error'], 'Last admin not protected through edit');
        expect(readData($fixture . '/config/users/testadmin.json')['swa_admin'] === true, 'Last admin role was lost');
    });

    testCase('Edit overlay preserves passkeys and requires reauthentication after own MFA changes', function () use ($fixture, $testSecret) {
        configureWebauthnFixture();
        registerTestPasskey(testAuthenticator());
        $path = $fixture . '/config/users/alice.json';
        $old = readData($path);
        $base = ['action' => 'update_user', 'username' => 'alice', 'email' => 'alice@example.test',
            'seconds' => '3600', 'role' => 'viewer', 'enabled' => '1', 'swa_admin' => '1',
            'mfa_enabled' => '1', 'targets' => 'example.test/'];
        expect(api($base)['json']['ok'], 'Edit could not enable MFA');
        $user = readData($path);
        equals($old['passkeys'], $user['passkeys'], 'Passkeys were edited by account form');
        expect($user['mfa_enabled'] === true && isset($user['auth_version']), 'MFA state not updated');
        $cookie = 'AUTH=' . base64_encode(json_encode(make_auth_payload('alice', time() + 300, $user, $testSecret)));
        $csrf = hash_hmac('sha256', 'users:' . substr($cookie, 5), $testSecret);
        $response = api(array_replace($base, ['mfa_enabled' => '0', 'csrf' => $csrf]), $cookie);
        expect($response['json']['ok'] && $response['json']['reauthenticate'], 'Own MFA change retained old login');
        equals('BAD', validateCookie($cookie), 'Old authentication cookie survived MFA change');
        equals($old['passkeys'], readData($path)['passkeys'], 'Disabling MFA removed passkeys');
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
