<?php
declare(strict_types=1);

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
        expect(password_verify('ResetPass3!', readData($fixture . '/config/users/alice.json')['password_hash']), 'Reset password not stored');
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

    testCase('Mail failures are logged without disclosing details', function () use ($fixture) {
        $settings = readData($fixture . '/config/settings.json');
        $settings['email']['smtp_host'] = 'fail.test';
        writeData($fixture . '/config/settings.json', $settings);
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
        $user = readData($fixture . '/config/users/alice.json');
        $user['email'] = '';
        writeData($fixture . '/config/users/alice.json', $user);
        $noEmail = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        equals($valid['body'], $noEmail['body'], 'Missing email disclosed');
        $user['enabled'] = 0;
        writeData($fixture . '/config/users/alice.json', $user);
        $disabled = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        equals($valid['body'], $disabled['body'], 'Disabled account disclosed');
    });
