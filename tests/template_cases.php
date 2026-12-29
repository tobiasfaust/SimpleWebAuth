<?php
declare(strict_types=1);

testCase('All Twig templates compile and undefined data fails explicitly', function () use ($fixture) {
    require_once $fixture . '/common/templates.php';
    $templates = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($fixture . '/templates', FilesystemIterator::SKIP_DOTS)
    );
    foreach ($templates as $file) {
        if (!str_ends_with($file->getPathname(), '.twig')) continue;
        $name = substr($file->getPathname(), strlen($fixture . '/templates/'));
        template_environment()->load($name);
    }
    try {
        template_html('public/login.html.twig');
    } catch (\Twig\Error\RuntimeError $e) {
        return;
    }
    throw new RuntimeException('Missing template context was silently accepted');
});

testCase('Language picker saves only supported languages and keeps the current page', function () {
    $target = '/authadmin/passkeys.php?username=alice&tab=keys';
    $response = request('/public/language.php', ['language' => 'eng', 'return' => $target]);
    equals(303, $response['status'], 'Language change redirect');
    equals($target, $response['headers']['location'][0] ?? '', 'Current page lost');
    $cookie = $response['headers']['set-cookie'][0] ?? '';
    expect(str_contains($cookie, 'SWA_LANGUAGE=eng'), 'Language cookie not saved');
    foreach (['secure', 'httponly', 'samesite=strict', 'path=/'] as $flag) {
        expect(str_contains(strtolower($cookie), $flag), 'Language cookie flag missing: ' . $flag);
    }
    foreach (['//evil.test', '/\\evil.test', "/app\r\nInjected: value", 'https://evil.test'] as $path) {
        equals(400, request('/public/language.php', ['language' => 'eng', 'return' => $path])['status'],
            'Unsafe return target accepted');
    }
    equals(400, request('/public/language.php', ['language' => '../eng', 'return' => '/'])['status'],
        'Unsupported language accepted');
    equals(400, request('/public/language.php', ['language' => ['eng'], 'return' => '/'])['status'],
        'Invalid language input accepted');
    equals(405, request('/public/language.php')['status'], 'GET changed language');
});

testCase('English preference translates public pages, admin pages and backend messages', function () use ($testSecret, $fixture) {
    $cookie = signedCookie('testadmin', time() + 300, $testSecret) . '; SWA_LANGUAGE=eng';
    $page = request('/admin/users.php', null, $cookie);
    equals(200, $page['status'], 'English users page');
    expect(str_contains($page['body'], '<html lang="en">'), 'Document language not changed');
    expect(str_contains($page['body'], 'User management'), 'English heading missing');
    expect(str_contains($page['body'], 'Frigate role'), 'English column missing');
    expect(!str_contains($page['body'], '>Benutzername<'), 'Untranslated user label');
    expect(str_contains($page['body'], 'value="eng" aria-current="true"'), 'Current language not selected');
    expect(strpos($page['body'], 'class="language-picker"') < strpos($page['body'], 'class="logout-link"'),
        'Language picker is not left of logout');
    $login = request('/public/check.php', null, 'SWA_LANGUAGE=eng');
    expect(str_contains($login['body'], 'Forgot password?'), 'English login missing');
    $failed = request('/public/check.php', ['username' => 'alice', 'password' => 'wrong'], 'SWA_LANGUAGE=eng');
    expect(str_contains($failed['body'], 'Incorrect password.'), 'Backend error not translated');
    $reset = request('/public/passwordreset.php', null, 'SWA_LANGUAGE=eng');
    expect(str_contains($reset['body'], 'Invalid link.'), 'Reset error not translated');
    $settings = request('/admin/settings.php', [
        'action' => 'save_email', 'smtp_port' => 70000,
        'csrf' => hash_hmac('sha256', 'settings:' . substr(explode(';', $cookie)[0], 5), $testSecret),
    ], $cookie);
    expect(str_contains($settings['body'], 'Invalid port.'), 'Settings error not translated');
    $email = request('/public/check.php', ['action' => 'forgot', 'username' => 'alice'], 'SWA_LANGUAGE=eng');
    equals(200, $email['status'], 'English reset email request');
    $mail = readData($fixture . '/mail.json');
    equals('Reset password', $mail['subject'], 'Email subject not translated');
    expect(str_contains($mail['body'], 'Reset password now'), 'HTML email not translated');
    expect(str_contains($mail['alt_body'], 'valid for 15 minutes'), 'Text email not translated');
    expect(!str_contains($mail['body'], '<script'), 'Browser scripts leaked into email');
    unlink($fixture . '/config/users/alice.json');
    unlink($fixture . '/config/users/testadmin.json');
    $setup = request('/public/check.php', null, 'SWA_LANGUAGE=eng');
    expect(str_contains($setup['body'], 'Create the first administrator'), 'Initial setup not translated');
    $modal = substr($setup['body'], strpos($setup['body'], 'id="modalCreate"'));
    expect(strpos($modal, 'class="language-picker"') < strpos($modal, 'id="userCreateForm"'),
        'Initial setup blocks language selection');
});

testCase('Mappings have unique matching keys, placeholders and complete template references', function () use ($fixture) {
    $catalogues = language_catalogues();
    foreach ($catalogues as $code => $mapping) {
        $contents = file_get_contents($fixture . '/templates/language/' . $code . '.json');
        preg_match_all('/^\s*"([^"]+)"\s*:/m', $contents, $keys);
        equals(count($keys[1]), count(array_unique($keys[1])), 'Duplicate language keys');
        foreach ($mapping as $key => $text) {
            preg_match_all('/\{([a-z][a-z0-9_]*)\}/i', $text, $placeholders);
            preg_match_all('/\{([a-z][a-z0-9_]*)\}/i', $catalogues['deu'][$key], $expected);
            sort($placeholders[1]);
            sort($expected[1]);
            equals($expected[1], $placeholders[1], 'Placeholder mismatch: ' . $key);
        }
    }
    $sources = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($fixture . '/templates', FilesystemIterator::SKIP_DOTS)
    );
    foreach ($sources as $source) {
        if (!str_ends_with($source->getPathname(), '.twig')) continue;
        preg_match_all("/\\bt\\('([a-z0-9_.]+)'/", file_get_contents($source->getPathname()), $matches);
        foreach ($matches[1] as $key) expect(isset($catalogues['deu'][$key]), 'Unmapped template key: ' . $key);
    }
    equals('Willkommen {literal}', language_text('admin.welcome.user', ['user' => '{literal}']),
        'Replacement values were interpreted as placeholders');
    rejects(static fn() => language_text('missing.language.key'), 'Missing key silently accepted');
    rejects(static fn() => language_text('admin.welcome.user'), 'Missing replacement silently accepted');
});

testCase('Twig escapes public form values, messages and email links exactly once', function () {
    $target = '/app/?q="><script>alert(1)</script>&next=1';
    $page = request('/public/check.php?return=' . rawurlencode($target));
    equals(200, $page['status'], 'Login page failed');
    expect(str_contains($page['body'], htmlspecialchars($target, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')),
        'Login target not escaped');
    expect(!str_contains($page['body'], '<script>alert(1)</script>'), 'Login target became markup');
    $html = template_html('public/password_reset.html.twig', [
        'token' => null, 'message' => '<img src=x onerror=alert(1)> & "test"',
    ]);
    expect(str_contains($html, '&lt;img'), 'Reset message became markup');
    expect(!str_contains($html, '&amp;lt;'), 'Reset message escaped twice');
    $email = template_html('email/password_reset.html.twig', ['resetLink' => 'https://example.test/?a=1&b="test"']);
    expect(str_contains($email, 'href="https://example.test/?a=1&amp;b=&quot;test&quot;"'), 'Mail link not escaped');
});

testCase('Backend contains no HTML and administration scripts are external', function () use ($fixture) {
    foreach (['admin', 'public', 'common'] as $directory) {
        foreach (glob($fixture . '/' . $directory . '/*.php') as $path) {
            foreach (token_get_all(file_get_contents($path)) as $token) {
                if (!is_array($token)) continue;
                expect($token[0] !== T_INLINE_HTML || trim($token[1]) === '', 'Inline HTML in ' . basename($path));
                if (in_array($token[0], [T_CONSTANT_ENCAPSED_STRING, T_ENCAPSED_AND_WHITESPACE], true)) {
                    expect(!preg_match('/<\/?(?:html|div|form|input|script|table|p|a|main)\b/i', $token[1]),
                        'HTML string in ' . basename($path));
                }
            }
        }
    }
    foreach (['users', 'passkeys'] as $page) {
        $response = request('/admin/' . $page . '.php' . ($page === 'passkeys' ? '?username=alice' : ''));
        equals(200, $response['status'], 'Admin page failed');
        expect(str_contains($response['body'], 'src="' . $page . '.js"'), 'External script missing');
        expect(!preg_match('/<script(?![^>]*\bsrc=)[^>]*>/i', $response['body']), 'Inline script remains');
        equals(200, request('/admin/' . $page . '.js')['status'], 'External script unavailable');
    }
});
