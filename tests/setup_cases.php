<?php
declare(strict_types=1);

    testCase('Private network boundaries and administrator access', function () use ($testSecret) {
        require_once $GLOBALS['fixture'] . '/common/access_control.php';
        foreach (['10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.2', '127.0.0.1', '::1', '::ffff:10.0.0.1'] as $ip) {
            expect(local_access_allowed($ip), 'Private address rejected: ' . $ip);
        }
        foreach (['172.15.255.255', '172.32.0.0', '192.169.0.1', '127.0.0.2', '8.8.8.8', 'invalid', '2001:db8::1'] as $ip) {
            expect(!local_access_allowed($ip), 'Public address allowed: ' . $ip);
        }
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $response = request('/admin/index.php', null, $cookie, '127.0.0.2', ['X-Forwarded-For: 10.1.2.3']);
        equals(403, $response['status'], 'External administrator access');
        expect(str_contains($response['body'], 'Der Zugriff ist nicht gestattet.'), 'Shared forbidden page missing');
        $logout = request('/admin/index.php?logout=1', null, $cookie, '127.0.0.2');
        equals(403, $logout['status'], 'External logout access');
    });

    testCase('First administrator setup is local, CSRF protected and independent of Composer', function () use ($fixture) {
        unlink($fixture . '/config/users/alice.json');
        unlink($fixture . '/config/users/testadmin.json');
        writeData($fixture . '/config/settings.json', ['global' => ['autoload_path' => '/missing/vendor/autoload.php']]);
        $denied = request('/public/check.php', null, null, '127.0.0.2', ['X-Forwarded-For: 10.1.2.3']);
        equals(403, $denied['status'], 'External setup access');
        expect(str_contains($denied['body'], 'Der Zugriff ist nicht gestattet.'), 'Setup forbidden page missing');
        $page = request('/public/check.php?return=%2Fadmin');
        equals(200, $page['status'], 'Setup page');
        expect(str_contains($page['body'], 'id="createAdmin" name="swa_admin" value="1" checked disabled'),
            'Initial administrator checkbox is not locked');
        expect((bool)preg_match('/name="csrf" value="([a-f0-9]{64})"/', $page['body'], $match), 'Setup CSRF missing');
        $cookie = responseCookie($page, 'SWA_MFA');
        $post = ['action' => 'initial_create', 'username' => 'first', 'password' => 'GoodPass1!',
            'password2' => 'GoodPass1!', 'swa_admin' => '0', 'return' => '/admin'];
        equals(403, request('/public/check.php', $post, $cookie)['status'], 'Missing CSRF accepted');
        $post['csrf'] = $match[1];
        $weak = array_replace($post, ['password' => 'weak', 'password2' => 'weak']);
        equals(400, request('/public/check.php', $weak, $cookie)['status'], 'Weak initial password accepted');
        equals(303, request('/public/check.php', $post, $cookie)['status'], 'Initial creation failed');
        $user = readData($fixture . '/config/users/first.json');
        expect($user['swa_admin'] === true && password_verify('GoodPass1!', $user['password_hash']), 'Initial admin invalid');
        equals(409, request('/public/check.php', $post, $cookie)['status'], 'Setup replay accepted');
        $login = request('/public/check.php', ['username' => 'first', 'password' => 'GoodPass1!']);
        equals('OK', validateCookie(cookieFrom($login)), 'Initial administrator login failed');
        equals(200, request('/admin/settings.php', null, cookieFrom($login))['status'], 'Settings require Composer');
    });

    testCase('Concurrent first-administrator creation admits only one user', function () use ($fixture) {
        unlink($fixture . '/config/users/alice.json');
        unlink($fixture . '/config/users/testadmin.json');
        $code = 'require $argv[1] . "/common/initial_setup.php";'
            . '$input=["username"=>$argv[2],"password"=>"GoodPass1!","password2"=>"GoodPass1!"];'
            . 'echo create_initial_admin($input);';
        $processes = [];
        foreach (['first', 'second'] as $name) {
            $process = proc_open([PHP_BINARY, '-r', $code, $fixture, $name],
                [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
            if (!is_resource($process)) throw new RuntimeException('Cannot start setup process');
            $processes[] = [$process, $pipes];
        }
        $results = [];
        foreach ($processes as [$process, $pipes]) {
            $results[] = stream_get_contents($pipes[1]);
            $error = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            equals(0, proc_close($process), 'Setup process failed: ' . $error);
        }
        sort($results);
        equals(['ok', 'setup_complete'], $results, 'Concurrent setup result');
        equals(1, count(glob($fixture . '/config/users/*.json')), 'More than one initial user created');
    });
