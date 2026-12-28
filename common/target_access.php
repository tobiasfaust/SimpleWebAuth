<?php

function normalize_target(string $target): string {
    $target = trim($target);
    if (!preg_match('#^([A-Za-z0-9.-]+)(/.*)?$#D', $target, $match)) {
        throw new InvalidArgumentException('Ungültige Domain oder ungültiger Pfad.');
    }
    $domain = strtolower($match[1]);
    $labels = explode('.', $domain);
    if (strlen($domain) > 253 || array_filter($labels, static fn($label) =>
        !preg_match('/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/D', $label))) {
        throw new InvalidArgumentException('Ungültige Domain.');
    }
    $path = $match[2] ?? '/';
    if (!preg_match('//u', $path) || preg_match('/[\x00-\x20\x7f?#%\\\\|]/', $path)
        || str_contains($path, '//') || preg_match('~(?:^|/)\.{1,2}(?:/|$)~', $path)) {
        throw new InvalidArgumentException('Ungültiger Pfad.');
    }
    return $domain . (rtrim($path, '/') ?: '/');
}

function normalize_targets(string $text): array {
    $targets = [];
    foreach (preg_split('/\r\n|\r|\n/', $text) as $line) {
        if (trim($line) !== '') $targets[] = normalize_target($line);
    }
    return array_values(array_unique($targets));
}

function target_is_allowed($targets, string $serverName, string $requestUri): bool {
    if (!is_array($targets) || array_values($targets) !== $targets) {
        error_log('SimpleWebAuth: invalid target access state');
        return false;
    }
    if (!str_starts_with($requestUri, '/') || preg_match('/%(?:2f|5c|2e|25|00)/i', $requestUri)
        || preg_match('/%(?![0-9a-f]{2})/i', $requestUri)) return false;
    $path = rawurldecode($requestUri);
    try {
        $request = normalize_target($serverName . $path);
    } catch (InvalidArgumentException $e) {
        return false;
    }
    $prefixes = [];
    try {
        foreach ($targets as $target) {
            if (!is_string($target)) throw new InvalidArgumentException('Invalid target');
            $prefixes[] = normalize_target($target);
        }
    } catch (InvalidArgumentException $e) {
        error_log('SimpleWebAuth: invalid target access entry');
        return false;
    }
    foreach ($prefixes as $prefix) {
        if ($prefix === $request || (str_ends_with($prefix, '/')
            ? str_starts_with($request, $prefix)
            : str_starts_with($request, $prefix . '/'))) return true;
    }
    return false;
}
