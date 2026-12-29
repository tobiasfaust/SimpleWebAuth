<?php
require_once __DIR__ . '/utils.php';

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
    }
    return $environment;
}

function template_html(string $template, array $context = []): string {
    return template_environment()->render($template, $context);
}

function render_template(string $template, array $context = []): void {
    $html = template_html($template, $context);
    header('Content-Type: text/html; charset=UTF-8');
    echo $html;
}
