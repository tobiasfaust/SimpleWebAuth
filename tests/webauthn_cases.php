<?php
declare(strict_types=1);

    testCase('WebAuthn loads dependencies from the configured Composer autoloader', function () use ($fixture, $vendor) {
        $settings = readData($fixture . '/config/settings.json');
        $settings['global']['autoload_path'] = $vendor . '/autoload.php';
        writeData($fixture . '/config/settings.json', $settings);
        if (!rename($fixture . '/vendor', $fixture . '/vendor-disabled')) {
            throw new RuntimeException('Cannot hide fixture vendor directory');
        }
        try {
            $process = proc_open([PHP_BINARY, '-r',
                'require $argv[1] . "/common/webauthn.php"; webauthn_library("example.test");',
                $fixture], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            if (!is_resource($process)) throw new RuntimeException('Cannot start WebAuthn test process');
            fclose($pipes[0]);
            $output = stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            if (proc_close($process) !== 0) {
                throw new RuntimeException('Configured WebAuthn autoloader failed: ' . $error . $output);
            }
        } finally {
            if (!rename($fixture . '/vendor-disabled', $fixture . '/vendor')) {
                throw new RuntimeException('Cannot restore fixture vendor directory');
            }
        }
    });

    testCase('WebAuthn requires explicit valid RP ID and HTTPS origin allowlist', function () use ($fixture) {
        rejects(fn() => webauthn_config(), 'Missing WebAuthn configuration accepted');
        $settings = readData($fixture . '/config/settings.json');
        $settings['webauthn'] = ['rp_id' => 'example.test',
            'origins' => ['https://www.example.test', 'https://camera.example.test']];
        writeData($fixture . '/config/settings.json', $settings);
        $config = webauthn_config();
        equals('example.test', $config['rp_id'], 'RP ID');
        foreach (['http://www.example.test', 'https://evil-example.test',
                  'https://example.test.evil.test', 'https://www.example.test/path',
                  'https://www.example.test:443'] as $origin) {
            $settings['webauthn']['origins'] = [$origin];
            writeData($fixture . '/config/settings.json', $settings);
            rejects(fn() => webauthn_config(), 'Invalid origin accepted: ' . $origin);
        }
        $oldServer = $_SERVER;
        try {
            $_SERVER['HTTPS'] = 'on';
            $_SERVER['HTTP_HOST'] = 'www.example.test';
            equals('https://www.example.test', webauthn_request_origin($config), 'Request origin');
            $_SERVER['HTTP_HOST'] = 'other.example.test';
            rejects(fn() => webauthn_request_origin($config), 'Unlisted request host accepted');
            $_SERVER['HTTP_HOST'] = 'www.example.test';
            $_SERVER['HTTPS'] = 'off';
            rejects(fn() => webauthn_request_origin($config), 'Insecure request accepted');
        } finally {
            $_SERVER = $oldServer;
        }
    });

    testCase('WebAuthn client origin and binary encoding are strict', function () {
        $origin = 'https://www.example.test';
        webauthn_client_data_origin(json_encode(['origin' => $origin, 'crossOrigin' => false]), $origin);
        foreach ([
            ['origin' => 'https://other.example.test'],
            ['origin' => $origin, 'crossOrigin' => true],
            ['origin' => $origin, 'crossOrigin' => 'false'],
            ['origin' => $origin, 'crossOrigin' => null],
            ['origin' => $origin, 'topOrigin' => $origin],
        ] as $clientData) {
            rejects(fn() => webauthn_client_data_origin(json_encode($clientData), $origin), 'Invalid client origin accepted');
        }
        $binary = "\x00\xff\xfe\x01";
        equals($binary, webauthn_base64url_decode(webauthn_base64url_encode($binary)), 'Base64url round-trip');
        foreach (['', '=', 'a', 'AAAA+', 'AB'] as $invalid) {
            rejects(fn() => webauthn_base64url_decode($invalid), 'Invalid base64url accepted');
        }
    });

    testCase('MFA state rejects missing, malformed and duplicate credentials', function () {
        expect(!mfa_enabled([]), 'Legacy account unexpectedly requires MFA');
        rejects(fn() => mfa_enabled(['mfa_enabled' => 'yes']), 'Malformed MFA flag accepted');
        rejects(fn() => mfa_enabled(['mfa_enabled' => null]), 'Null MFA flag accepted');
        rejects(fn() => mfa_enabled(['mfa_enabled' => true]), 'MFA without version and credential accepted');
        $credential = ['id' => webauthn_base64url_encode('credential-id'),
            'public_key' => 'public-key', 'sign_count' => 0];
        $user = ['mfa_enabled' => true, 'auth_version' => str_repeat('a', 32),
            'webauthn_user_handle' => webauthn_base64url_encode(str_repeat('u', 32)),
            'passkeys' => [$credential]];
        expect(mfa_enabled($user), 'Valid MFA state rejected');
        $user['passkeys'][] = $credential;
        rejects(fn() => mfa_enabled($user), 'Duplicate credential accepted');
        $user['passkeys'] = [$credential];
        $user['webauthn_user_handle'] = webauthn_base64url_encode('short');
        rejects(fn() => mfa_enabled($user), 'Invalid user handle accepted');
    });

    testCase('Passkey registration, MFA login and legacy access revocation', function () use ($fixture, $testSecret) {
        configureWebauthnFixture();
        $adminCookie = signedCookie('testadmin', time() + 300, $testSecret);
        $mfaCsrf = hash_hmac('sha256', 'mfa:' . substr($adminCookie, 5), $testSecret);
        $enable = ['action' => 'set_mfa', 'username' => 'alice', 'enabled' => '1', 'csrf' => $mfaCsrf];
        equals(400, api($enable, $adminCookie)['status'], 'MFA without a passkey accepted');
        $oldResetToken = str_repeat('d', 32);
        writeData(tokenFile($oldResetToken), ['user' => 'alice', 'exp' => time() + 300, 'kind' => 'password_reset']);
        $oldCookie = signedCookie('alice', time() + 300, $testSecret);

        $device = testAuthenticator();
        $adminCookie = registerTestPasskey($device);
        enableTestMfa($adminCookie);
        equals('BAD', validateCookie($oldCookie), 'Legacy cookie survived MFA activation');
        equals('BAD', validateCookie($oldCookie, true), 'Frigate accepted old cookie');
        $reset = request('/public/passwordreset.php?token=' . $oldResetToken);
        expect(!str_contains($reset['body'], 'Neues Passwort'), 'Old password reset bypassed MFA');
        $forgot = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice']);
        expect(str_contains($forgot['body'], 'Falls ein entsprechendes Konto existiert'), 'MFA reset leaked account status');
        expect(!fileExists($fixture . '/mail.json'), 'MFA password reset email was sent');

        $session = startTestMfaLogin();
        $start = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
        equals(200, $start['status'], 'Passkey authentication start');
        equals('required', $start['json']['options']['userVerification'], 'User verification not required');
        expect(in_array('hybrid', $start['json']['options']['allowCredentials'][0]['transports'], true), 'Hybrid transport missing');
        $assertion = assertionResponse($start['json']['options'], $device, 1);
        $finish = webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session);
        equals(200, $finish['status'], 'Passkey authentication finish');
        equals('/device', $finish['json']['target'], 'Post-login target');
        $currentCookie = responseCookie($finish, 'AUTH');
        equals('OK', validateCookie($currentCookie), 'MFA cookie rejected');
        equals('OK:alice:viewer', validateCookie($currentCookie, true), 'MFA Frigate cookie rejected');
        equals(1, readData($fixture . '/config/users/alice.json')['passkeys'][0]['sign_count'], 'Counter not updated');
        equals(403, webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session)['status'],
            'Completed authentication replayed');

        $disable = ['action' => 'set_mfa', 'username' => 'alice', 'enabled' => '0',
            'csrf' => hash_hmac('sha256', 'mfa:' . substr($adminCookie, 5), $testSecret)];
        equals(200, api($disable, $adminCookie)['status'], 'Disable MFA');
        equals('BAD', validateCookie($currentCookie), 'MFA cookie survived disable');
        equals('BAD', validateCookie($oldCookie), 'Legacy cookie revived after disable');
        expect(!str_contains(request('/public/passwordreset.php?token=' . $oldResetToken)['body'], 'Neues Passwort'),
            'Old reset token revived after disable');
    });

    testCase('Password and passkey failures share lockout without counting local cancellation', function () {
        configureWebauthnFixture();
        $device = testAuthenticator();
        $adminCookie = registerTestPasskey($device);
        enableTestMfa($adminCookie);
        $session = startTestMfaLogin();
        equals(200, webauthnRequest('/public/mfa.php', ['action' => 'start'], $session)['status'], 'Canceled challenge start');
        for ($i = 0; $i < 2; $i++) {
            $badPassword = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong'],
                null, null, ['Host: www.example.test']);
            expect(str_contains($badPassword['body'], 'Passwort falsch.'), 'Password failure missing');
        }
        for ($i = 1; $i <= 3; $i++) {
            $start = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
            equals(200, $start['status'], 'Passkey retry start');
            $assertion = assertionResponse($start['json']['options'], $device, $i);
            $assertion['signature'] = webauthn_base64url_encode('invalid-signature');
            $finish = webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session);
            equals($i === 3 ? 429 : 401, $finish['status'], 'Shared lockout threshold');
        }
        $locked = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
        equals(429, $locked['status'], 'Passkey login allowed while locked');
        expect(($locked['json']['remaining'] ?? 0) > 0, 'Lockout remaining time missing');
        $password = request('/public/check.php', ['username' => 'alice', 'password' => 'GoodPass1!'],
            null, null, ['Host: www.example.test']);
        expect(str_contains($password['body'], 'Anmeldung gesperrt'), 'Password bypassed passkey lockout');
        expect(empty($password['headers']['set-cookie']) || !str_contains(implode(' ', $password['headers']['set-cookie']), 'AUTH='),
            'Lockout issued AUTH cookie');
    });

    testCase('Registration rejects missing verification, replay and duplicate credentials', function () use ($fixture, $testSecret) {
        configureWebauthnFixture();
        $device = testAuthenticator();
        $adminCookie = signedCookie('testadmin', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'passkeys:' . substr($adminCookie, 5), $testSecret);
        $start = webauthnRequest('/admin/passkeys.php', ['action' => 'start', 'username' => 'alice', 'csrf' => $csrf], $adminCookie);
        equals(200, $start['status'], 'Registration start');
        $session = responseCookie($start, 'SWA_MFA');
        $invalid = registrationResponse($start['json']['options'], $device, 'https://www.example.test', 0x41);
        $post = ['action' => 'finish', 'username' => 'alice', 'csrf' => $csrf, 'response' => json_encode($invalid)];
        equals(400, webauthnRequest('/admin/passkeys.php', $post, $adminCookie . '; ' . $session)['status'], 'Registration without user verification accepted');
        $post['response'] = json_encode(registrationResponse($start['json']['options'], $device));
        equals(400, webauthnRequest('/admin/passkeys.php', $post, $adminCookie . '; ' . $session)['status'], 'Registration challenge reused');
        expect(empty(readData($fixture . '/config/users/alice.json')['passkeys']), 'Failed registration saved a passkey');

        registerTestPasskey($device);
        $bob = readData($fixture . '/config/users/alice.json');
        unset($bob['passkeys'], $bob['webauthn_user_handle']);
        $bob['id'] = 'bob';
        writeData($fixture . '/config/users/bob.json', $bob);
        $start = webauthnRequest('/admin/passkeys.php', ['action' => 'start', 'username' => 'bob', 'csrf' => $csrf], $adminCookie);
        equals(200, $start['status'], 'Second user registration start');
        $session = responseCookie($start, 'SWA_MFA');
        $duplicate = registrationResponse($start['json']['options'], $device);
        $finish = webauthnRequest('/admin/passkeys.php', ['action' => 'finish', 'username' => 'bob', 'csrf' => $csrf,
            'response' => json_encode($duplicate)], $adminCookie . '; ' . $session);
        equals(400, $finish['status'], 'Credential was registered to two users');
        expect(empty(readData($fixture . '/config/users/bob.json')['passkeys']), 'Duplicate credential saved');
    });

    testCase('Passkey assertions enforce origin, verification, handle and counter', function () use ($fixture, $testSecret) {
        configureWebauthnFixture();
        $device = testAuthenticator();
        $adminCookie = registerTestPasskey($device);
        enableTestMfa($adminCookie);
        $session = startTestMfaLogin();
        for ($case = 0; $case < 4; $case++) {
            $start = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
            equals(200, $start['status'], 'Assertion challenge');
            $options = $start['json']['options'];
            if ($case === 3) $options['challenge'] = webauthn_base64url_encode(random_bytes(32));
            $assertion = assertionResponse($options, $device, 1,
                $case === 0 ? 'https://camera.example.test' : 'https://www.example.test',
                $case === 1 ? 0x01 : 0x05);
            if ($case === 2) $assertion['userHandle'] = webauthn_base64url_encode(str_repeat('x', 32));
            $finish = webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session);
            equals(401, $finish['status'], 'Invalid assertion accepted for case ' . $case);
            expect(empty($finish['headers']['set-cookie']), 'Invalid assertion issued a cookie');
        }
        $start = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
        $assertion = assertionResponse($start['json']['options'], $device, 2);
        equals(200, webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session)['status'],
            'Valid assertion rejected after failed assertions');
        expect(!fileExists($fixture . '/audit/login-attempts-' . hash('sha256', '127.0.0.1') . '.json'),
            'Successful MFA did not reset failures');

        $session = startTestMfaLogin();
        $start = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
        $assertion = assertionResponse($start['json']['options'], $device, 2);
        equals(401, webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session)['status'],
            'Replayed signature counter accepted');
        equals(2, readData($fixture . '/config/users/alice.json')['passkeys'][0]['sign_count'], 'Counter regressed');
        $csrf = hash_hmac('sha256', 'passkeys:' . substr($adminCookie, 5), $testSecret);
        $remove = webauthnRequest('/admin/passkeys.php', ['action' => 'remove', 'username' => 'alice',
            'csrf' => $csrf, 'id' => webauthn_base64url_encode($device['id'])], $adminCookie);
        equals(400, $remove['status'], 'Last passkey removed while MFA enabled');
    });

    testCase('Multiple passkeys can be managed without removing the last active key', function () use ($fixture, $testSecret) {
        configureWebauthnFixture();
        $first = testAuthenticator();
        $second = testAuthenticator();
        registerTestPasskey($first);
        $cookie = registerTestPasskey($second);
        $passkeys = readData($fixture . '/config/users/alice.json')['passkeys'];
        equals(2, count($passkeys), 'Second passkey missing');
        equals(['Passkey 1', 'Passkey 2'], array_column($passkeys, 'name'), 'Default passkey names');
        enableTestMfa($cookie);
        $csrf = hash_hmac('sha256', 'passkeys:' . substr($cookie, 5), $testSecret);
        $remove = ['action' => 'remove', 'username' => 'alice', 'csrf' => $csrf,
            'id' => webauthn_base64url_encode($first['id'])];
        equals(200, webauthnRequest('/admin/passkeys.php', $remove, $cookie)['status'], 'Remove one of two passkeys');
        $remove['id'] = webauthn_base64url_encode($second['id']);
        equals(400, webauthnRequest('/admin/passkeys.php', $remove, $cookie)['status'], 'Removed last active passkey');
        $disable = ['action' => 'set_mfa', 'username' => 'alice', 'enabled' => '0',
            'csrf' => hash_hmac('sha256', 'mfa:' . substr($cookie, 5), $testSecret)];
        equals(200, api($disable, $cookie)['status'], 'Disable MFA');
        equals(200, webauthnRequest('/admin/passkeys.php', $remove, $cookie)['status'], 'Remove last inactive passkey');
        equals([], readData($fixture . '/config/users/alice.json')['passkeys'], 'Passkey removal not persisted');
    });

    testCase('Passkey names and creation dates can be managed safely', function () use ($fixture, $testSecret) {
        configureWebauthnFixture();
        $first = testAuthenticator();
        $second = testAuthenticator();
        $before = time();
        registerTestPasskey($first);
        $cookie = registerTestPasskey($second, ' iPhone <Tobias> ');
        $user = readData($fixture . '/config/users/alice.json');
        equals('Passkey 1', $user['passkeys'][0]['name'], 'Default passkey name');
        equals('iPhone <Tobias>', $user['passkeys'][1]['name'], 'Custom passkey name');
        expect($user['passkeys'][0]['created_at'] >= $before && $user['passkeys'][0]['created_at'] <= time(),
            'Creation date not saved');
        $page = request('/admin/passkeys.php?username=alice', null, $cookie);
        expect(str_contains($page['body'], 'iPhone &lt;Tobias&gt;'), 'Passkey name not escaped');
        expect(str_contains($page['body'], date('d.m.Y', $user['passkeys'][0]['created_at'])), 'Creation date not displayed');

        unset($user['passkeys'][0]['name'], $user['passkeys'][0]['created_at']);
        writeData($fixture . '/config/users/alice.json', $user);
        $page = request('/admin/passkeys.php?username=alice', null, $cookie);
        expect(str_contains($page['body'], 'value="Passkey 1"'), 'Legacy default name missing');
        expect(str_contains($page['body'], 'Angelegt: Unbekannt'), 'Missing creation date not handled');
        enableTestMfa($cookie);

        $id = webauthn_base64url_encode($first['id']);
        $csrf = hash_hmac('sha256', 'passkeys:' . substr($cookie, 5), $testSecret);
        equals(400, webauthnRequest('/admin/passkeys.php', ['action' => 'start', 'username' => 'alice',
            'csrf' => $csrf, 'name' => str_repeat('x', 81)], $cookie)['status'], 'Invalid registration name accepted');
        $rename = ['action' => 'rename', 'username' => 'alice', 'csrf' => $csrf, 'id' => $id, 'name' => '  Mein iPhone  '];
        equals(403, webauthnRequest('/admin/passkeys.php', array_replace($rename, ['csrf' => 'invalid']), $cookie)['status'],
            'Rename without CSRF accepted');
        foreach ([' ', str_repeat('x', 81), "bad\nname"] as $invalid) {
            equals(400, webauthnRequest('/admin/passkeys.php', array_replace($rename, ['name' => $invalid]), $cookie)['status'],
                'Invalid passkey name accepted');
        }
        equals(400, webauthnRequest('/admin/passkeys.php', array_replace($rename, ['id' => 'unknown']), $cookie)['status'],
            'Unknown passkey renamed');
        equals(200, webauthnRequest('/admin/passkeys.php', $rename, $cookie)['status'], 'Passkey rename failed');
        $updated = readData($fixture . '/config/users/alice.json');
        equals('Mein iPhone', $updated['passkeys'][0]['name'], 'Renamed passkey not saved');
        equals($user['passkeys'][0]['public_key'], $updated['passkeys'][0]['public_key'], 'Passkey key changed during rename');
        expect(mfa_enabled($updated), 'Renaming disabled MFA');
        $session = startTestMfaLogin();
        $start = webauthnRequest('/public/mfa.php', ['action' => 'start'], $session);
        $assertion = assertionResponse($start['json']['options'], $first, 1);
        equals(200, webauthnRequest('/public/mfa.php', ['action' => 'finish', 'response' => json_encode($assertion)], $session)['status'],
            'Renamed passkey cannot authenticate');
    });

    testCase('Administrator can disable MFA when passkey data is damaged', function () use ($fixture, $testSecret) {
        $user = readData($fixture . '/config/users/alice.json');
        $user['mfa_enabled'] = true;
        $user['auth_version'] = str_repeat('a', 32);
        $user['passkeys'] = 'damaged';
        writeData($fixture . '/config/users/alice.json', $user);
        $page = request('/admin/users.php');
        equals(200, $page['status'], 'Damaged MFA state blocked administration');
        expect(str_contains($page['body'], 'MFA-Daten fehlerhaft'), 'MFA storage error was not shown');
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'mfa:' . substr($cookie, 5), $testSecret);
        equals(200, api(['action' => 'set_mfa', 'username' => 'alice', 'enabled' => '0', 'csrf' => $csrf], $cookie)['status'],
            'Emergency MFA disable failed');
        $updated = readData($fixture . '/config/users/alice.json');
        expect($updated['mfa_enabled'] === false && $updated['auth_version'] !== str_repeat('a', 32),
            'Emergency disable did not rotate authentication version');
    });

    testCase('Passkey registration handles users sharing a lock slot', function () use ($fixture) {
        configureWebauthnFixture();
        $slot = user_lock_slot('alice');
        $other = null;
        for ($i = 0; $i < 10000; $i++) {
            $candidate = 'other-' . $i;
            if (user_lock_slot($candidate) === $slot) {
                $other = $candidate;
                break;
            }
        }
        if ($other === null) throw new RuntimeException('Cannot find test lock collision');
        writeData($fixture . '/config/users/' . $other . '.json', ['id' => $other, 'enabled' => 1]);
        registerTestPasskey(testAuthenticator());
        equals(1, count(readData($fixture . '/config/users/alice.json')['passkeys']), 'Registration failed on lock collision');
    });
