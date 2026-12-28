<?php
declare(strict_types=1);

    testCase('Common helpers: passwords, JSON and cookies', function () use ($fixture) {
        expect(password_complexity_ok('Example1'), 'Three password groups should be accepted');
        expect(!password_complexity_ok('lowercase123'), 'Two password groups should be rejected');
        expect(write_json($fixture . '/config/users/data.json', ['value' => 'ä']), 'JSON write failed');
        equals(['value' => 'ä'], read_json($fixture . '/config/users/data.json'), 'JSON round-trip');
        file_put_contents($fixture . '/config/users/bad.json', '{');
        equals([], read_json($fixture . '/config/users/bad.json'), 'Invalid JSON');
        $_COOKIE['AUTH'] = base64_encode(json_encode(['user' => 'alice']));
        equals('alice', get_logged_user(), 'Cookie user');
        $_COOKIE['AUTH'] = base64_encode(json_encode(['user' => '../alice']));
        equals(null, get_logged_user(), 'Invalid cookie user');
        unset($_COOKIE['AUTH']);
    });

    testCase('Expired token cleanup preserves active tokens', function () {
        $expired = str_repeat('e', 32);
        $active = str_repeat('f', 32);
        writeData(tokenFile($expired), ['user' => 'alice', 'exp' => time() - 60]);
        writeData(tokenFile($active), ['user' => 'alice', 'exp' => time() + 60]);
        purge_expired_tokens(TOKENS_DIR);
        expect(!fileExists(tokenFile($expired)), 'Expired token not removed');
        expect(fileExists(tokenFile($active)), 'Active token removed');
    });
