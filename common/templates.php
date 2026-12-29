<?php
require_once __DIR__ . '/utils.php';
require_once __DIR__ . '/language.php';

function template_environment(): \Twig\Environment {
    static $environment = null;
    if ($environment === null) {
        if (!require_composer_autoload(\Twig\Environment::class)) {
            throw new RuntimeException('Twig is unavailable; install the Composer dependencies');
        }
        $environment = new \Twig\Environment(
            new \Twig\Loader\FilesystemLoader(ROOT_DIR . '/templates'),
            ['autoescape' => 'html', 'strict_variables' => true, 'cache' => false]
        );
        $environment->addFunction(new \Twig\TwigFunction('t', 'language_text'));
    }
    return $environment;
}

function template_html(string $template, array $context = []): string {
    $language = available_languages()[current_language()];
    $mapping = language_catalogues()[$language['code']];
    $prefixes = [
        'admin/users.html.twig' => ['admin.user.'],
        'admin/passkeys.html.twig' => ['admin.passkey.action.'],
        'public/passkey_login.html.twig' => ['public.mfa.', 'public.login.error.locked'],
    ][$template] ?? [];
    $browserMapping = [];
    foreach ($mapping as $key => $text) {
        foreach ($prefixes as $prefix) {
            if (str_starts_with($key, $prefix)) {
                $browserMapping[$key] = $text;
                break;
            }
        }
    }
    $returnPath = $_SERVER['REQUEST_URI'] ?? '/auth/check.php';
    if (!language_return_valid($returnPath)) throw new RuntimeException('Invalid language return path');
    return template_environment()->render($template, array_merge($context, [
        'language' => $language,
        'languages' => available_languages(),
        'translations' => $browserMapping,
        'languageReturn' => $returnPath,
    ]));
}

function render_template(string $template, array $context = []): void {
    $html = template_html($template, $context);
    header('Content-Type: text/html; charset=UTF-8');
    echo $html;
}
