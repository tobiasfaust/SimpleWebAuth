<?php
declare(strict_types=1);

    testCase('Frigate role validation and backwards compatibility', function () use ($fixture, $testSecret) {
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $aliceCookie = signedCookie('alice', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'frigate-role:' . substr($cookie, 5), $testSecret);
        $post = ['action' => 'set_frigate_role', 'username' => 'alice', 'role' => 'admin'];
        equals(403, api($post, $cookie)['status'], 'Missing CSRF rejected');
        $post['csrf'] = $csrf;
        expect(api($post, $cookie)['json']['ok'], 'Set Frigate admin');
        equals('OK:alice:admin', validateCookie($aliceCookie, true), 'Frigate admin identity');
        equals('OK', validateCookie($aliceCookie), 'Legacy validator output');
        $post['role'] = 'invalid';
        equals(400, api($post, $cookie)['status'], 'Invalid Frigate role');
        equals('admin', readData($fixture . '/config/users/alice.json')['frigate_role'], 'Invalid role changed user');
    });

    testCase('Frigate role internal errors are generic', function () use ($fixture, $testSecret) {
        $cookie = signedCookie('testadmin', time() + 300, $testSecret);
        $csrf = hash_hmac('sha256', 'frigate-role:' . substr($cookie, 5), $testSecret);
        file_put_contents($fixture . '/config/users/alice.json', '{');
        $response = api(['action' => 'set_frigate_role', 'username' => 'alice', 'role' => 'admin', 'csrf' => $csrf], $cookie);
        equals(500, $response['status'], 'Invalid user data status');
        equals('operation_failed', $response['json']['error'], 'Internal role error exposed');
        expect(str_contains(file_get_contents($fixture . '/server.log'), 'unable to read user data'), 'Role error not logged');
    });

    testCase('Existing Frigate authentication regression tests', function () {
        runStandaloneTest('frigate_auth_test.php');
    });

    testCase('Existing Frigate role regression tests', function () {
        runStandaloneTest('frigate_role_test.php');
    });
