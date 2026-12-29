<?php
declare(strict_types=1);

testCase('All Twig templates compile and undefined data fails explicitly', function () use ($fixture) {
    require_once $fixture . '/common/templates.php';
    $templates = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($fixture . '/templates', FilesystemIterator::SKIP_DOTS)
    );
    foreach ($templates as $file) {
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
