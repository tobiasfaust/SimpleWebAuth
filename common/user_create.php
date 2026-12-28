<?php
require_once __DIR__ . '/utils.php';

function new_user_data(array $input, bool $admin): array {
    $username = is_string($input['username'] ?? null) ? trim($input['username']) : '';
    $email = is_string($input['email'] ?? null) ? trim($input['email']) : '';
    $password = is_string($input['password'] ?? null) ? $input['password'] : '';
    $password2 = is_string($input['password2'] ?? null) ? $input['password2'] : '';
    if ($username === '' || !preg_match('/^[A-Za-z0-9._-]+$/D', $username)) {
        return ['error' => 'invalid_username'];
    }
    if ($password === '' || $password !== $password2) return ['error' => 'password_mismatch'];
    if (!password_complexity_ok($password)) return ['error' => 'password_weak'];

    $now = time();
    $hash = password_hash($password, PASSWORD_DEFAULT);
    if ($hash === false) throw new RuntimeException('Unable to hash password');
    return ['user' => [
        'id' => $username,
        'email' => $email,
        'created_at' => $now,
        'updated_at' => $now,
        'cookie_exp_seconds' => 60 * 60 * 24 * 30,
        'enabled' => 1,
        'auth_version' => bin2hex(random_bytes(16)),
        'swa_admin' => $admin,
        'password_hash' => $hash,
        'last_pw_generated_at' => $now,
    ]];
}
