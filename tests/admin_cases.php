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
        expect(fileExists($fixture . '/config/users/alice.json'), 'Non-admin deleted user');
    });

    testCase('Administration changes require CSRF tokens', function () use ($testSecret) {
        $adminCookie = signedCookie('testadmin', time() + 300, $testSecret);
        equals(403, request('/admin/users.php', ['action' => 'delete_user', 'username' => 'alice'], $adminCookie)['status'],
            'User deletion without CSRF accepted');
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
        $checkButtons = static function (string $body, bool $aliceDisabled): void {
            foreach (['testadmin' => true, 'alice' => $aliceDisabled] as $username => $disabled) {
                expect((bool)preg_match('/<tr data-user="' . $username . '".*?<\/tr>/s', $body, $row),
                    'User row missing: ' . $username);
                foreach (['btn-delete danger', 'btn-toggle'] as $class) {
                    expect((bool)preg_match('/<button class="' . $class . '"([^>]*)>/', $row[0], $button),
                        'Button missing: ' . $class . ' for ' . $username);
                    equals($disabled, (bool)preg_match('/\bdisabled\b/', $button[1]),
                        'Button state for ' . $class . ' for ' . $username);
                }
            }
        };
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $checkButtons(request('/admin/users.php', null, $cookie)['body'], false);

        $alice = readData($fixture . '/config/users/alice.json');
        $alice['swa_admin'] = true;
        writeData($fixture . '/config/users/alice.json', $alice);
        $checkButtons(request('/admin/users.php', null, $cookie)['body'], false);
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
