<?php
declare(strict_types=1);

    testCase('Administrator identity requires a valid cookie and explicit SWA role', function () use ($fixture, $testSecret) {
        $userFile = $fixture . '/config/users/alice.json';
        $user = readData($userFile);
        $user['frigate_role'] = 'admin';
        writeData($userFile, $user);
        $cookie = signedCookie('alice', time() + 300, $testSecret);
        $_COOKIE['AUTH'] = substr($cookie, 5);
        equals(null, current_admin(), 'Frigate role granted SWA administration');
        $user['swa_admin'] = true;
        writeData($userFile, $user);
        equals('alice', current_admin(), 'Valid SWA administrator rejected');
        $_COOKIE['AUTH'] = substr(signedCookie('alice', time() + 300, 'wrong-secret'), 5);
        equals(null, current_admin(), 'Forged administrator cookie accepted');
        $_COOKIE['AUTH'] = substr(signedCookie('alice', time() - 1, $testSecret), 5);
        equals(null, current_admin(), 'Expired administrator cookie accepted');
        $_COOKIE['AUTH'] = substr($cookie, 5);
        $user['auth_version'] = str_repeat('a', 32);
        writeData($userFile, $user);
        equals(null, current_admin(), 'Revoked administrator cookie accepted');
        unset($_COOKIE['AUTH']);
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
        equals(465, readData($fixture . '/config/settings.json')['email']['smtp_port'], 'SMTP port');
        $response = request('/admin/settings.php', ['action' => 'test_email', 'test_to' => 'recipient@example.test']);
        expect(str_contains($response['body'], 'Test-E-Mail wurde versendet'), 'Test email failed');
        equals('recipient@example.test', readData($fixture . '/mail.json')['to'], 'Test mail recipient');
        $response = request('/admin/settings.php', ['action' => 'save_global', 'autoload_path' => $fixture . '/mail_stub.php']);
        expect(str_contains($response['body'], 'Globale Einstellungen gespeichert'), 'Global settings not saved');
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
        $logout = request('/admin/index.php?logout=1');
        equals(302, $logout['status'], 'Logout redirect');
        equals('/authadmin', $logout['headers']['location'][0] ?? '', 'Logout target');
        expect(str_contains(strtolower($logout['headers']['set-cookie'][0] ?? ''), 'auth='), 'Logout cookie');
    });

    testCase('All administration pages reject non-administrators and forged cookies', function () use ($fixture, $testSecret) {
        $user = readData($fixture . '/config/users/alice.json');
        $user['frigate_role'] = 'admin';
        writeData($fixture . '/config/users/alice.json', $user);
        $nonAdmin = signedCookie('alice', time() + 300, $testSecret);
        $forged = signedCookie('testadmin', time() + 300, 'wrong-secret');
        foreach (['/admin/index.php', '/admin/users.php', '/admin/settings.php',
                  '/admin/audit.php', '/admin/passkeys.php?username=alice'] as $path) {
            equals(403, request($path, null, '')['status'], 'Anonymous admin access: ' . $path);
            equals(403, request($path, null, $nonAdmin)['status'], 'Non-admin access: ' . $path);
            equals(403, request($path, null, $forged)['status'], 'Forged admin access: ' . $path);
            equals(200, request($path)['status'], 'Valid admin access: ' . $path);
        }
        equals(403, request('/admin/users.php', ['action' => 'delete_user', 'username' => 'alice'], $nonAdmin)['status'],
            'Non-admin modified user');
        equals(403, request('/admin/users.php', ['action' => 'get_users', 'username' => 'testadmin'], $nonAdmin)['status'],
            'Non-admin loaded user view');
        expect(fileExists($fixture . '/config/users/alice.json'), 'Non-admin deleted user');
    });

    testCase('Administration changes require CSRF tokens', function () use ($testSecret) {
        $adminCookie = signedCookie('testadmin', time() + 300, $testSecret);
        equals(403, request('/admin/users.php', ['action' => 'delete_user', 'username' => 'alice'], $adminCookie)['status'],
            'User deletion without CSRF accepted');
        equals(403, request('/admin/users.php', ['action' => 'get_users', 'username' => 'alice'], $adminCookie)['status'],
            'User view without CSRF accepted');
        equals(403, request('/admin/settings.php', ['action' => 'save_global', 'csrf' => ''], $adminCookie)['status'],
            'Settings change without CSRF accepted');
        equals(403, api(['action' => 'set_mfa', 'username' => 'alice', 'enabled' => '1'], $adminCookie)['status'],
            'MFA activation without CSRF accepted');
        equals(403, webauthnRequest('/admin/passkeys.php', ['action' => 'start', 'username' => 'alice'], $adminCookie)['status'],
            'Passkey registration without CSRF accepted');
    });

    testCase('Administrator role management is independent and preserves the acting administrator', function () use ($fixture, $testSecret) {
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'swa-admin:' . substr($cookie, 5), $testSecret);
        $post = ['action' => 'set_swa_admin', 'username' => 'alice', 'enabled' => '1', 'csrf' => $csrf];
        equals(200, api($post, $cookie)['status'], 'Grant administrator role');
        expect(readData($fixture . '/config/users/alice.json')['swa_admin'] === true, 'Administrator role not saved');
        $alice = signedCookie('alice', time() + 300, $testSecret);
        equals(200, request('/admin/index.php', null, $alice)['status'], 'New administrator denied');
        $post['enabled'] = '0';
        equals(200, api($post, $cookie)['status'], 'Remove administrator role');
        equals(403, request('/admin/index.php', null, $alice)['status'], 'Revoked administrator retained access');
        $post['username'] = 'testadmin';
        equals(400, api($post, $cookie)['status'], 'Acting administrator removed own role');
        equals(400, api(['action' => 'delete_user', 'username' => 'testadmin'], $cookie)['status'], 'Acting administrator deleted itself');
        equals(400, api(['action' => 'toggle_enabled', 'username' => 'testadmin', 'enabled' => 0], $cookie)['status'],
            'Acting administrator disabled itself');
    });

    testCase('User action buttons protect the acting administrator', function () use ($fixture, $testSecret) {
        $checkButtons = static function (bool $aliceDisabled): void {
            foreach (['testadmin' => true, 'alice' => $aliceDisabled] as $username => $disabled) {
                $body = api(['action' => 'get_users', 'username' => $username])['json']['cardHtml'];
                expect((bool)preg_match('/<article[^>]*data-user="' . $username . '".*?<\/article>/s', $body, $row),
                    'User card missing: ' . $username);
                foreach (['btn-delete danger', 'btn-toggle'] as $class) {
                    expect((bool)preg_match('/<button[^>]*class="' . $class . '"([^>]*)>/', $row[0], $button),
                        'Button missing: ' . $class . ' for ' . $username);
                    equals($disabled, (bool)preg_match('/\bdisabled\b/', $button[1]),
                        'Button state for ' . $class . ' for ' . $username);
                }
            }
        };
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $checkButtons(false);
        $page = api(['action' => 'get_users', 'username' => 'testadmin'], $cookie)['json']['editHtml'];
        expect(str_contains($page, 'Der letzte aktive SWA-Administrator'), 'Last administrator explanation missing');
        expect((bool)preg_match('/<div id="edit-testadmin".*?<input name="swa_admin"[^>]*checked[^>]*disabled/s', $page),
            'Last administrator checkbox not protected');

        $alice = readData($fixture . '/config/users/alice.json');
        $alice['swa_admin'] = true;
        writeData($fixture . '/config/users/alice.json', $alice);
        $checkButtons(false);
        equals(400, api(['action' => 'delete_user', 'username' => 'testadmin'], $cookie)['status'],
            'Acting administrator deleted itself');
        equals(400, api(['action' => 'toggle_enabled', 'username' => 'testadmin', 'enabled' => 0], $cookie)['status'],
            'Acting administrator disabled itself');
        equals(200, api(['action' => 'toggle_enabled', 'username' => 'alice', 'enabled' => 0], $cookie)['status'],
            'Other administrator could not be disabled');
        equals(200, api(['action' => 'toggle_enabled', 'username' => 'alice', 'enabled' => 1], $cookie)['status'],
            'Other administrator could not be enabled');
        equals(200, api(['action' => 'delete_user', 'username' => 'alice'], $cookie)['status'],
            'Other administrator could not be deleted');
        expect(!fileExists($fixture . '/config/users/alice.json'), 'Other administrator was not deleted');
    });

    testCase('User cards show readonly history and keep passkeys outside the edit overlay', function () use ($fixture) {
        $user = readData($fixture . '/config/users/alice.json');
        $user['created_at'] = 1700000000;
        $user['last_pw_generated_at'] = 1700000100;
        $user['email'] = '<img src=x onerror=alert(1)>';
        writeData($fixture . '/config/users/alice.json', $user);
        $login = date('c', 1700000200);
        file_put_contents($fixture . '/audit/2026-01-01.log', "$login LOGIN_GRANTED for user=alice ip=127.0.0.1 target=/app\n");
        $page = request('/admin/users.php');
        equals(200, $page['status'], 'User cards page failed');
        expect((bool)preg_match('/<article[^>]*data-user="alice".*?<\/article>/s', $page['body'], $card), 'Alice card missing');
        expect(str_contains($page['body'], 'id="user-tab-alice"'), 'Username tab missing');
        expect(str_contains($card[0], 'btn-edit'), 'Edit action missing');
        expect(str_contains($card[0], '&lt;img src=x'), 'User data not escaped');
        expect(!preg_match('/<(?:input|select|textarea)\b/', $card[0]), 'Card is editable');
        expect(str_contains($card[0], date('d.m.Y H:i:s', 1700000200)), 'Last login not shown');
        expect(str_contains($card[0], 'passkeys.php?username=alice'), 'Passkey link missing');
        expect((bool)preg_match('/<div id="edit-alice".*?<\/form>/s', $page['body'], $edit), 'Edit overlay missing');
        expect(!str_contains($edit[0], 'passkeys.php'), 'Passkeys leaked into edit overlay');
        expect(str_contains($edit[0], 'value="******" readonly'), 'Password is not masked');
        expect(str_contains($edit[0], 'name="password" type="password" autocomplete="new-password" disabled'),
            'Password change enabled without pencil action');
    });

    testCase('User tabs load one current Twig panel without leaking account secrets', function () use ($fixture) {
        $page = request('/admin/users.php')['body'];
        equals(1, substr_count($page, '<article class="user-card"'), 'More than one main card rendered');
        equals(1, substr_count($page, 'class="modal user-edit-modal"'), 'More than one edit dialog rendered');
        expect(str_contains($page, 'id="user-tab-alice"') && str_contains($page, 'id="user-tab-testadmin"'),
            'User tabs missing');
        expect(!str_contains($page, 'id="edit-testadmin"'), 'Inactive user form loaded initially');
        $path = $fixture . '/config/users/testadmin.json';
        $user = readData($path);
        $user['email'] = 'changed@example.test';
        $user['enabled'] = 1;
        $user['password_hash'] = password_hash('ViewTest9!', PASSWORD_DEFAULT);
        writeData($path, $user);
        $response = api(['action' => 'get_users', 'username' => 'testadmin']);
        equals(200, $response['status'], 'User view failed');
        equals('no-store', $response['headers']['cache-control'][0] ?? '', 'User view can be cached');
        $view = $response['json'];
        equals('testadmin', $view['selectedUser'], 'Wrong user selected');
        expect(str_contains($view['cardHtml'], 'changed@example.test'), 'Latest account state not loaded');
        expect(str_contains($view['editHtml'], 'value="changed@example.test"'), 'Edit form is stale');
        equals(1, substr_count($view['cardHtml'], '<article '), 'View contains multiple cards');
        equals(1, substr_count($view['tabsHtml'], 'aria-selected="true"'), 'Wrong number of active tabs');
        expect((bool)preg_match('/id="user-tab-testadmin"[^>]*aria-selected="true"/s', $view['tabsHtml']),
            'Selected tab does not match panel');
        expect(!str_contains($response['body'], $user['password_hash']), 'Password hash leaked into user view');
        expect(!str_contains($response['body'], 'auth_version'), 'Authentication state leaked into user view');
        equals(400, api(['action' => 'get_users', 'username' => '../alice'])['status'], 'Invalid selection accepted');
        equals(400, api(['action' => 'get_users', 'username' => ['alice']])['status'], 'Array selection accepted');
        $alicePath = $fixture . '/config/users/alice.json';
        unlink($alicePath);
        $view = api(['action' => 'get_users', 'username' => 'alice'])['json'];
        equals('testadmin', $view['selectedUser'], 'Deleted selection did not choose remaining user');
        expect(!str_contains($view['tabsHtml'], 'user-tab-alice'), 'Deleted tab still present');
        expect(!fileExists($alicePath), 'Loading a deleted user recreated its account');
    });
