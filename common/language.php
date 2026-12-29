<?php
require_once __DIR__ . '/utils.php';

function available_languages(): array {
    return [
        'deu' => ['code' => 'deu', 'iso' => 'DEU', 'html' => 'de', 'flag' => 'de'],
        'eng' => ['code' => 'eng', 'iso' => 'ENG', 'html' => 'en', 'flag' => 'gb'],
    ];
}

function current_language(): string {
    static $invalidCookieLogged = false;
    $code = $_COOKIE['SWA_LANGUAGE'] ?? 'deu';
    if (!is_string($code) || !isset(available_languages()[$code])) {
        if (!$invalidCookieLogged) {
            error_log('SimpleWebAuth: unsupported language cookie ignored');
            $invalidCookieLogged = true;
        }
        return 'deu';
    }
    return $code;
}

function language_catalogues(): array {
    static $catalogues = null;
    if ($catalogues !== null) return $catalogues;
    $loaded = [];
    foreach (available_languages() as $code => $language) {
        $path = ROOT_DIR . '/templates/language/' . $code . '.json';
        $contents = file_get_contents($path);
        if ($contents === false) throw new RuntimeException('Unable to read language mapping: ' . $code);
        $mapping = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        if (!is_array($mapping) || !$mapping) throw new RuntimeException('Invalid language mapping: ' . $code);
        foreach ($mapping as $key => $text) {
            if (!is_string($key) || !preg_match('/^[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+$/D', $key)
                || !is_string($text)) {
                throw new RuntimeException('Invalid language entry: ' . $code);
            }
        }
        ksort($mapping);
        $loaded[$code] = $mapping;
    }
    $keys = array_keys($loaded['deu']);
    foreach ($loaded as $code => $mapping) {
        if (array_keys($mapping) !== $keys) throw new RuntimeException('Language keys differ: ' . $code);
    }
    $catalogues = $loaded;
    return $catalogues;
}

function language_text(string $key, array $values = []): string {
    $mapping = language_catalogues()[current_language()];
    if (!array_key_exists($key, $mapping)) throw new RuntimeException('Missing language key: ' . $key);
    foreach ($values as $name => $value) {
        if (!is_string($value) && !is_int($value) && !is_float($value)) {
            throw new InvalidArgumentException('Invalid language replacement: ' . $name);
        }
    }
    return preg_replace_callback('/\{([a-z][a-z0-9_]*)\}/i', static function (array $match) use ($key, $values): string {
        if (!array_key_exists($match[1], $values)) {
            throw new RuntimeException('Missing language replacement for: ' . $key);
        }
        return (string)$values[$match[1]];
    }, $mapping[$key]);
}

function language_return_valid($path): bool {
    return is_string($path) && str_starts_with($path, '/') && !str_starts_with($path, '//')
        && !preg_match('/[\\\\\x00-\x20\x7f]/', $path);
}
