<?php
// Userverwaltung: Quelle ist users/*.json; pro User synchrones users/<id>.json mit password_hash

require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/user_lock.php';
require_once __DIR__ . '/../common/admin_auth.php';
require_once __DIR__ . '/../common/mfa.php';
require_once __DIR__ . '/../common/user_create.php';
require_once __DIR__ . '/../common/target_access.php';
$loggedUser = require_admin();
$usersDir = USERS_DIR;
$auditLog = current_audit_log_path();

require_once __DIR__ . '/../common/utils.php';
$roleCsrf = hash_hmac('sha256', 'frigate-role:' . ($_COOKIE['AUTH'] ?? ''), get_secret_key());
$mfaCsrf = admin_csrf_token('mfa');
$adminCsrf = admin_csrf_token('swa-admin');
$usersCsrf = admin_csrf_token('users');


function ensure_user_json(string $usersDir, string $username): array {
    $jsonPath = $usersDir . '/' . $username . '.json';

    $existing = read_json($jsonPath);
    if (!$existing) {
        $now = time();
        $data = [
            'id' => $username,
            'email' => '',
            'created_at' => $now,
            'updated_at' => $now,
            'cookie_exp_seconds' => 60*60*24*30,
            'enabled' => 1,
            'auth_version' => bin2hex(random_bytes(16)),
            'password_hash' => '',
            'last_pw_generated_at' => $now
        ];
        write_json($jsonPath, $data);
        return $data;
    }
    // Ensure required keys exist
    if (!isset($existing['password_hash'])) $existing['password_hash'] = '';
    if (!isset($existing['cookie_exp_seconds'])) $existing['cookie_exp_seconds'] = 60*60*24*30;
    if (!isset($existing['enabled'])) $existing['enabled'] = 1;
    // Migrate/ensure last password timestamp
    if (isset($existing['last_key_generated_at']) && !isset($existing['last_pw_generated_at'])) {
        $existing['last_pw_generated_at'] = (int)$existing['last_key_generated_at'];
        unset($existing['last_key_generated_at']);
    }
    if (!isset($existing['last_pw_generated_at'])) {
        $existing['last_pw_generated_at'] = (int)($existing['updated_at'] ?? time());
    }
    write_json($jsonPath, $existing);
    return $existing;
}

// read_json, write_json, password_complexity_ok, audit are provided by common/utils.php

// Aktionen (AJAX/POST)
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $action = $_POST['action'] ?? '';
        header('Content-Type: application/json; charset=UTF-8');

        if (!in_array($action, ['set_frigate_role', 'set_mfa', 'set_swa_admin'], true)) {
            $csrf = $_POST['csrf'] ?? null;
            if (!is_string($csrf) || !hash_equals($usersCsrf, $csrf)) {
                http_response_code(403);
                exit(json_encode(['ok' => false, 'error' => 'invalid_csrf']));
            }
        }

        if (in_array($action, ['create_user', 'set_swa_admin', 'delete_user', 'toggle_enabled'], true)) {
            $adminLock = fopen(AUDIT_DIR . '/administrators.lock', 'c');
            if ($adminLock === false || !flock($adminLock, LOCK_EX)) {
                error_log('SimpleWebAuth: unable to lock administrator state');
                http_response_code(503);
                exit(json_encode(['ok' => false, 'error' => 'operation_failed']));
            }
            $loggedUser = require_admin();
        }
        if (in_array($action, ['create_user', 'update_email', 'set_frigate_role', 'set_expiry', 'set_mfa', 'set_swa_admin',
            'change_password', 'toggle_enabled', 'delete_user', 'get_user_info', 'set_allowed_targets'], true)) {
            $requestedUser = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
            if (!preg_match('/^[A-Za-z0-9._-]+$/D', $requestedUser)) {
                http_response_code(400);
                echo json_encode(['ok' => false, 'error' => 'invalid_username']);
                exit;
            }
            try {
                $userLock = new UserLock($requestedUser);
            } catch (RuntimeException $e) {
                error_log('SimpleWebAuth: unable to lock user state: ' . $e->getMessage());
                http_response_code(503);
                echo json_encode(['ok' => false, 'error' => 'operation_failed']);
                exit;
            }
        }

        if ($action === 'set_allowed_targets') {
            $input = $_POST['targets'] ?? null;
            if (!is_string($input)) {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => 'invalid_targets']));
            }
            try {
                $targets = normalize_targets($input);
            } catch (InvalidArgumentException $e) {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => 'invalid_targets']));
            }
            $jsonPath = $usersDir . '/' . $requestedUser . '.json';
            $data = read_json($jsonPath);
            if (!$data || ($data['id'] ?? null) !== $requestedUser) {
                http_response_code(404);
                exit(json_encode(['ok' => false, 'error' => 'user_not_found']));
            }
            $data['allowed_targets'] = $targets;
            $data['updated_at'] = time();
            if (!write_json($jsonPath, $data)) {
                error_log('SimpleWebAuth: unable to save allowed targets');
                http_response_code(503);
                exit(json_encode(['ok' => false, 'error' => 'operation_failed']));
            }
            audit($auditLog, 'ADMIN_TARGETS_UPDATED by=' . $loggedUser . ' user=' . $requestedUser);
            exit(json_encode(['ok' => true, 'targets' => $targets]));
        }

        if ($action === 'set_mfa' || $action === 'set_swa_admin') {
            $username = trim($_POST['username']);
            $enabled = $_POST['enabled'] ?? null;
            $csrf = $_POST['csrf'] ?? null;
            $expectedCsrf = $action === 'set_mfa' ? $mfaCsrf : $adminCsrf;
            if (!is_string($csrf) || !hash_equals($expectedCsrf, $csrf)) {
                http_response_code(403);
                exit(json_encode(['ok' => false, 'error' => 'invalid_csrf']));
            }
            if ($enabled !== '0' && $enabled !== '1') {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => 'invalid_enabled']));
            }
            if ($action === 'set_swa_admin' && $username === $loggedUser && $enabled === '0') {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => 'cannot_remove_own_admin']));
            }
            $jsonPath = $usersDir . '/' . $username . '.json';
            $data = read_json($jsonPath);
            if (!$data || ($data['id'] ?? null) !== $username) {
                http_response_code(404);
                exit(json_encode(['ok' => false, 'error' => 'user_not_found']));
            }
            try {
                if ($action === 'set_mfa') {
                    $current = array_key_exists('mfa_enabled', $data) ? $data['mfa_enabled'] : false;
                    if (!is_bool($current)) throw new RuntimeException('Invalid MFA state');
                    if ($enabled === '1') {
                        if (!mfa_credentials($data)) {
                            http_response_code(400);
                            exit(json_encode(['ok' => false, 'error' => 'passkey_required']));
                        }
                        $config = webauthn_config();
                        webauthn_library($config['rp_id']);
                    }
                    if ($current !== ($enabled === '1')) {
                        $data['auth_version'] = bin2hex(random_bytes(16));
                        $data['mfa_enabled'] = $enabled === '1';
                    }
                } else {
                    $data['swa_admin'] = $enabled === '1';
                }
                if (!write_json($jsonPath, $data)) throw new RuntimeException('Unable to save user security state');
                audit($auditLog, ($action === 'set_mfa' ? 'ADMIN_MFA_CHANGED' : 'ADMIN_SWA_ROLE_CHANGED')
                    . ' by=' . $loggedUser . ' user=' . $username . ' enabled=' . $enabled);
                exit(json_encode(['ok' => true, 'enabled' => $enabled === '1']));
            } catch (RuntimeException | \lbuchs\WebAuthn\WebAuthnException $e) {
                error_log('SimpleWebAuth: unable to update user security state: ' . $e->getMessage());
                http_response_code(503);
                exit(json_encode(['ok' => false, 'error' => 'operation_failed']));
            }
        }

        if ($action === 'create_user') {
            $admin = $_POST['swa_admin'] ?? '0';
            if ($admin !== '0' && $admin !== '1') {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => 'invalid_admin']));
            }
            $result = new_user_data($_POST, $admin === '1');
            if (isset($result['error'])) {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => $result['error']]));
            }
            $data = $result['user'];
            $username = $data['id'];
            $jsonPath = $usersDir . '/' . $username . '.json';
            if (is_file($jsonPath)) {
                http_response_code(409);
                exit(json_encode(['ok' => false, 'error' => 'user_exists']));
            }
            if (!write_json($jsonPath, $data)) {
                error_log('SimpleWebAuth: unable to create user');
                http_response_code(503);
                exit(json_encode(['ok' => false, 'error' => 'operation_failed']));
            }
            audit($auditLog, 'ADMIN_USER_CREATED user=' . $username);
            echo json_encode(['ok' => true, 'user' => $username]);
            exit;
        }

        if ($action === 'update_email') {
                $username = trim($_POST['username'] ?? '');
                $email = trim($_POST['email'] ?? '');
                $jsonPath = $usersDir . '/' . $username . '.json';
                $data = ensure_user_json($usersDir, $username);
                $data['email'] = $email;
                $data['updated_at'] = time();
                write_json($jsonPath, $data);
                audit($auditLog, 'ADMIN_EMAIL_UPDATED user=' . $username);
                echo json_encode(['ok' => true]);
                exit;
        }

        if ($action === 'set_frigate_role') {
            $username = trim($_POST['username'] ?? '');
            $role = $_POST['role'] ?? '';
            $csrf = $_POST['csrf'] ?? '';
            if (empty($_COOKIE['AUTH']) || !is_string($csrf) || !hash_equals($roleCsrf, $csrf)) {
                http_response_code(403);
                echo json_encode(['ok' => false, 'error' => 'invalid_csrf']);
                exit;
            }
            if (!preg_match('/^[A-Za-z0-9._-]+$/', $username) || !in_array($role, ['admin', 'viewer'], true)) {
                http_response_code(400);
                echo json_encode(['ok' => false, 'error' => 'invalid_role_or_username']);
                exit;
            }
            $jsonPath = $usersDir . '/' . $username . '.json';
            if (!is_file($jsonPath)) {
                http_response_code(404);
                echo json_encode(['ok' => false, 'error' => 'user_not_found']);
                exit;
            }
            $data = read_json($jsonPath);
            if (!$data) {
                error_log('SimpleWebAuth: unable to read user data for Frigate role update');
                http_response_code(500);
                echo json_encode(['ok' => false, 'error' => 'operation_failed']);
                exit;
            }
            $data['frigate_role'] = $role;
            $data['updated_at'] = time();
            if (!write_json($jsonPath, $data)) {
                error_log('SimpleWebAuth: unable to save Frigate role update');
                http_response_code(500);
                echo json_encode(['ok' => false, 'error' => 'operation_failed']);
                exit;
            }
            audit($auditLog, 'ADMIN_FRIGATE_ROLE_UPDATED by=' . ($loggedUser ?: '-') . ' user=' . $username . ' role=' . $role);
            echo json_encode(['ok' => true, 'role' => $role]);
            exit;
        }

        if ($action === 'set_expiry') {
                $username = trim($_POST['username'] ?? '');
                $seconds = (int)($_POST['seconds'] ?? 0);
                if ($seconds < 60 || $seconds > 60*60*24*365) {
                        http_response_code(400);
                        echo json_encode(['ok' => false, 'error' => 'invalid_expiry']);
                        exit;
                }
                $jsonPath = $usersDir . '/' . $username . '.json';
                $data = ensure_user_json($usersDir, $username);
                $data['cookie_exp_seconds'] = $seconds;
                $data['updated_at'] = time();
                write_json($jsonPath, $data);
                audit($auditLog, 'ADMIN_EXPIRY_SET user=' . $username . ' seconds=' . $seconds);
            echo json_encode(['ok' => true, 'seconds' => $seconds]);
                exit;
        }

            if ($action === 'change_password') {
                $username = trim($_POST['username'] ?? '');
                $password = (string)($_POST['password'] ?? '');
                $password2 = (string)($_POST['password2'] ?? '');
                if ($username === '' || !preg_match('/^[A-Za-z0-9._-]+$/', $username)) {
                    http_response_code(400);
                    echo json_encode(['ok' => false, 'error' => 'invalid_username']);
                    exit;
                }
                if ($password === '' || $password2 === '' || $password !== $password2) {
                    http_response_code(400);
                    echo json_encode(['ok' => false, 'error' => 'password_mismatch']);
                    exit;
                }
                if (!password_complexity_ok($password)) {
                    http_response_code(400);
                    echo json_encode(['ok' => false, 'error' => 'password_weak']);
                    exit;
                }
                $jsonPath = $usersDir . '/' . $username . '.json';
                if (!is_file($jsonPath)) {
                    http_response_code(404);
                    echo json_encode(['ok' => false, 'error' => 'user_not_found']);
                    exit;
                }
                $hash = password_hash($password, PASSWORD_DEFAULT);
                $data = ensure_user_json($usersDir, $username);
                $data['updated_at'] = time();
                $data['last_pw_generated_at'] = $data['updated_at'];
                $data['password_hash'] = $hash;
                write_json($jsonPath, $data);
                audit($auditLog, 'ADMIN_PASSWORD_CHANGED by=' . ($loggedUser ?: '-') . ' user=' . $username);
                echo json_encode(['ok' => true]);
                exit;
            }

        if ($action === 'toggle_enabled') {
            $username = trim($_POST['username'] ?? '');
            $enabled = isset($_POST['enabled']) ? (int)$_POST['enabled'] : null;
            if ($enabled === null || ($enabled !== 0 && $enabled !== 1)) {
                echo json_encode(['ok' => false, 'error' => 'invalid_enabled']);
                exit;
            }
            if ($username === $loggedUser && $enabled === 0) {
                http_response_code(400);
                exit(json_encode(['ok' => false, 'error' => 'cannot_disable_self']));
            }
            $jsonPath = $usersDir . '/' . $username . '.json';
            $data = ensure_user_json($usersDir, $username);
            $data['enabled'] = $enabled;
            $data['updated_at'] = time();
            write_json($jsonPath, $data);
            audit($auditLog, 'ADMIN_USER_ENABLED user=' . $username . ' enabled=' . $enabled);
            echo json_encode(['ok' => true, 'enabled' => $enabled]);
            exit;
        }

        if ($action === 'delete_user') {
                $username = trim($_POST['username'] ?? '');
                if ($username === $loggedUser) {
                    http_response_code(400);
                    exit(json_encode(['ok' => false, 'error' => 'cannot_delete_self']));
                }
                $jsonPath = $usersDir . '/' . $username . '.json';
                $ok = true;
                if (is_file($jsonPath)) $ok = $ok && unlink($jsonPath);
                audit($auditLog, 'ADMIN_USER_DELETED user=' . $username);
                echo json_encode(['ok' => $ok]);
                exit;
        }

        if ($action === 'get_user_info') {
            $username = trim($_POST['username'] ?? '');
            $data = ensure_user_json($usersDir, $username);
            // letzte Loginfreigabe aus Audit-Logs ermitteln
            $lastLoginAudit = null;
            $logDir = __DIR__ . '/../audit';
            $files = glob($logDir . '/*.log');
            rsort($files);
            foreach ($files as $lf) {
                $lines = @file($lf, FILE_IGNORE_NEW_LINES);
                if (!$lines) continue;
                for ($i = count($lines) - 1; $i >= 0; $i--) {
                    $line = $lines[$i];
                    if (strpos($line, ' LOGIN_GRANTED for user=' . $username . ' ') !== false) {
                        $ts = substr($line, 0, 25);
                        $t = strtotime($ts);
                        if ($t) { $lastLoginAudit = $t; }
                        break 2;
                    }
                }
            }
            echo json_encode([
                'ok' => true,
                'user' => $data['id'],
                'email' => $data['email'] ?? '',
                'created_at' => $data['created_at'] ?? null,
                'updated_at' => $data['updated_at'] ?? null,
                'cookie_exp_seconds' => $data['cookie_exp_seconds'] ?? null,
                'enabled' => $data['enabled'] ?? 1,
                'last_pw_generated_at' => $data['last_pw_generated_at'] ?? null,
                'last_login_audit' => $lastLoginAudit
            ]);
            exit;
        }

        http_response_code(400);
        echo json_encode(['ok' => false, 'error' => 'unknown_action']);
        exit;
}

// Liste aller Nutzer basierend auf *.json
$jsonFiles = glob($usersDir . '/*.json');
sort($jsonFiles);
$users = [];
foreach ($jsonFiles as $jsonFile) {
    $data = read_json($jsonFile);
    if (!is_array($data) || empty($data['id'])) continue;
    $username = $data['id'];
    $userLock = new UserLock($username);
    $data = ensure_user_json($usersDir, $username);
    unset($userLock);
    try {
        $data['_passkey_count'] = count(mfa_credentials($data));
        $data['_mfa_display'] = mfa_enabled($data);
        $data['_mfa_error'] = false;
    } catch (RuntimeException $e) {
        error_log('SimpleWebAuth: invalid MFA state for user ' . $username . ': ' . $e->getMessage());
        $data['_passkey_count'] = 0;
        $data['_mfa_display'] = ($data['mfa_enabled'] ?? null) === true;
        $data['_mfa_error'] = true;
    }
    $users[] = $data;
}

$displayUsers = [];
foreach ($users as $user) {
    $targets = array_key_exists('allowed_targets', $user) ? $user['allowed_targets'] : [];
    $targetsValid = is_array($targets) && array_values($targets) === $targets
        && !array_filter($targets, static fn($value) => !is_string($value));
    $role = $user['frigate_role'] ?? 'viewer';
    $displayUsers[] = [
        'id' => $user['id'], 'urlId' => rawurlencode($user['id']),
        'enabled' => isset($user['enabled']) ? (int)$user['enabled'] : 1,
        'email' => $user['email'] ?? '',
        'expiry' => (int)($user['cookie_exp_seconds'] ?? (60 * 60 * 24 * 30)),
        'roleViewer' => $role === 'viewer', 'roleAdmin' => $role === 'admin',
        'admin' => ($user['swa_admin'] ?? false) === true,
        'self' => $user['id'] === $loggedUser,
        'passkeyCount' => $user['_passkey_count'], 'mfa' => $user['_mfa_display'],
        'mfaError' => $user['_mfa_error'],
        'mfaDisabled' => (!$user['_passkey_count'] || $user['_mfa_error']) && !$user['_mfa_display'],
        'targetsValid' => $targetsValid, 'targets' => $targetsValid ? implode("\n", $targets) : '',
    ];
}
require_once __DIR__ . '/../common/templates.php';
render_template('admin/users.html.twig', [
    'loggedUser' => $loggedUser, 'users' => $displayUsers,
    'roleCsrf' => $roleCsrf, 'mfaCsrf' => $mfaCsrf,
    'adminCsrf' => $adminCsrf, 'usersCsrf' => $usersCsrf,
]);
