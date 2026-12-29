<?php
require_once __DIR__ . '/../common/templates.php';

header('Cache-Control: no-store');
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: POST');
    http_response_code(405);
    exit(language_text('common.language.post_required'));
}
$code = $_POST['language'] ?? null;
$returnPath = $_POST['return'] ?? null;
if (!is_string($code) || !isset(available_languages()[$code]) || !language_return_valid($returnPath)) {
    http_response_code(400);
    exit(language_text('common.language.invalid_request'));
}
if (!setcookie('SWA_LANGUAGE', $code, [
    'expires' => time() + 365 * 24 * 60 * 60,
    'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict',
])) {
    throw new RuntimeException('Unable to save language preference');
}
header('Location: ' . $returnPath, true, 303);
