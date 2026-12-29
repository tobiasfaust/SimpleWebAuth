<?php
// Userverwaltung: Quelle ist users/*.json; pro User synchrones users/<id>.json mit password_hash

require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/user_lock.php';
require_once __DIR__ . '/../common/admin_auth.php';
require_once __DIR__ . '/../common/mfa.php';
require_once __DIR__ . '/../common/user_create.php';
require_once __DIR__ . '/../common/user_create_form.php';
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
?>
<!DOCTYPE html>
<html lang="de">
<head>
        <meta charset="UTF-8">
        <title>Userverwaltung</title>
        <link rel="stylesheet" href="style.css">
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@6.5.1/css/all.min.css">
</head>
<body>
<div class="container">
    <?php render_admin_welcome('index.php?logout=1'); ?>
        <h1>Userverwaltung</h1>
        <div class="actions-bar">
                <button id="btnCreate">+ Benutzer anlegen</button>
        </div>

        <div id="toast" class="toast" style="display:none;"></div>
        <p class="hint">Zugelassene Ziele: ein Apache-ServerName mit Pfad pro Zeile, z. B. example.com/fhem.
            Eine Domain mit / erlaubt alle Pfade dieser Domain.</p>

        <table>
                <tr>
                        <th>Benutzername</th>
                        <th>Passwort</th>
                        <th>Email</th>
                        <th>Cookie-Ablauf (Sek.)</th>
                        <th>Frigate-Rolle</th>
                        <th>SWA-Admin</th>
                        <th>Passkeys / MFA</th>
                        <th>Zugelassene Apps</th>
                        <th>Aktionen</th>
                </tr>
                    <?php if (empty($users)): ?>
                        <tr><td colspan="9">Keine Benutzer vorhanden.</td></tr>
                <?php else: foreach ($users as $u): ?>
                        <tr data-user="<?= htmlspecialchars($u['id'], ENT_QUOTES, 'UTF-8') ?>" data-enabled="<?= isset($u['enabled']) ? (int)$u['enabled'] : 1 ?>">
                                <td><?= htmlspecialchars($u['id'], ENT_QUOTES, 'UTF-8') ?></td>
                            <td>
                                <span class="pw-view" data-role="pw-view">**********
                                    <span class="pw-icon" aria-hidden="true" title="Passwort ändern Hinweis">✎</span>
                                </span>
                                <div class="pw-edit" data-role="pw-edit" style="display:none;">
                                    <div class="input-group">
                                        <input type="password" class="pw1" placeholder="Neues Passwort">
                                    </div>
                                    <div class="input-group">
                                        <input type="password" class="pw2" placeholder="Passwort wiederholen">
                                    </div>
                                    <div class="hint pw-hint">Mindestens 3 Gruppen: Großbuchstaben, Kleinbuchstaben, Zahlen, Sonderzeichen.</div>
                                    <div class="modal-actions">
                                        <button type="button" class="pw-save">Speichern</button>
                                        <button type="button" class="pw-cancel secondary">Abbrechen</button>
                                    </div>
                                </div>
                            </td>
                                <td>
                                    <span class="email-view" data-role="email-view"><?= htmlspecialchars($u['email'] ?? '', ENT_QUOTES, 'UTF-8') ?></span>
                                    <input class="email-edit" data-role="email-edit" type="email" value="<?= htmlspecialchars($u['email'] ?? '', ENT_QUOTES, 'UTF-8') ?>" style="display:none;" />
                                </td>
                                <td>
                                    <span class="expiry-view" data-role="expiry-view"><?=(int)($u['cookie_exp_seconds'] ?? (60*60*24*30))?></span>
                                    <input class="expiry-edit" data-role="expiry-edit" type="number" min="60" max="31536000" step="60" value="<?= (int)($u['cookie_exp_seconds'] ?? (60*60*24*30)) ?>" style="display:none;" />
                                </td>
                                <td>
                                    <select class="frigate-role" aria-label="Frigate-Rolle">
                                        <option value="viewer" <?= ($u['frigate_role'] ?? 'viewer') === 'viewer' ? 'selected' : '' ?>>Viewer</option>
                                        <option value="admin" <?= ($u['frigate_role'] ?? 'viewer') === 'admin' ? 'selected' : '' ?>>Admin</option>
                                    </select>
                                </td>
                                <td>
                                    <input type="checkbox" class="swa-admin" aria-label="SWA-Administrator"
                                        <?= ($u['swa_admin'] ?? false) === true ? 'checked' : '' ?>
                                        <?= $u['id'] === $loggedUser ? 'disabled' : '' ?>>
                                </td>
                                <td class="passkey-mfa">
                                    <?php $passkeyCount = $u['_passkey_count']; ?>
                                    <a href="passkeys.php?username=<?= rawurlencode($u['id']) ?>">Passkeys (<?= $passkeyCount ?>)</a>
                                    <label><input type="checkbox" class="mfa-enabled" aria-label="MFA aktivieren"
                                        <?= $u['_mfa_display'] ? 'checked' : '' ?>
                                        <?= (!$passkeyCount || $u['_mfa_error']) && !$u['_mfa_display'] ? 'disabled' : '' ?>> MFA</label>
                                    <?php if ($u['_mfa_error']): ?><span class="hint">MFA-Daten fehlerhaft.</span><?php endif; ?>
                                </td>
                                <td>
                                    <?php $targets = array_key_exists('allowed_targets', $u) ? $u['allowed_targets'] : []; ?>
                                    <?php $targetsValid = is_array($targets) && array_values($targets) === $targets && !array_filter($targets, static fn($v) => !is_string($v)); ?>
                                    <?php if (!$targetsValid): ?><span class="hint">Fehlerhafte Freigaben bitte ersetzen.</span><?php endif; ?>
                                    <textarea class="allowed-targets" rows="3" aria-label="Zugelassene Apps"><?= htmlspecialchars($targetsValid ? implode("\n", $targets) : '', ENT_QUOTES, 'UTF-8') ?></textarea>
                                    <button type="button" class="save-targets">Speichern</button>
                                </td>
                                <td>
                                    <button class="btn-toggle"<?= $u['id'] === $loggedUser ? ' disabled title="Der eigene Benutzer kann nicht deaktiviert werden."' : '' ?>><?= (isset($u['enabled']) ? (int)$u['enabled'] : 1) ? 'Deaktivieren' : 'Aktivieren' ?></button>
                                    <button class="btn-info">Info</button>
                                    <button class="btn-delete danger"<?= $u['id'] === $loggedUser ? ' disabled title="Der eigene Benutzer kann nicht gelöscht werden."' : '' ?>>Löschen</button>
                                </td>
                        </tr>
                <?php endforeach; endif; ?>
        </table>

        <p>
            <a href="index.php">← Zurück zum Dashboard</a>
        </p>
</div>

<?php render_user_create_form(); ?>

<!-- Confirm Delete Modal -->
<div id="modalDelete" class="modal" style="display:none;">
    <div class="modal-content">
        <h3>Benutzer löschen?</h3>
        <p id="deleteUserText"></p>
        <div class="modal-actions">
            <button id="deleteConfirm" class="danger">Löschen</button>
            <button id="deleteCancel" class="secondary">Abbrechen</button>
        </div>
    </div>
    <input type="hidden" id="deleteUsername">
    </div>

<!-- Confirm Toggle Enabled Modal -->
<div id="modalToggle" class="modal" style="display:none;">
    <div class="modal-content">
        <h3>Benutzerstatus ändern</h3>
        <p id="toggleUserText"></p>
        <div class="modal-actions">
            <button id="toggleConfirm" class="danger">Bestätigen</button>
            <button id="toggleCancel" class="secondary">Abbrechen</button>
        </div>
    </div>
    <input type="hidden" id="toggleUsername">
    <input type="hidden" id="toggleEnabled">
    </div>

<!-- Info Modal -->
<div id="modalInfo" class="modal" style="display:none;">
    <div class="modal-content">
        <h3>Benutzerdaten</h3>
        <div id="infoContent"></div>
        <div class="modal-actions">
            <button id="infoClose" class="secondary">Schließen</button>
        </div>
    </div>
</div>

<script>
const frigateRoleCsrf = <?= json_encode($roleCsrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
const mfaCsrf = <?= json_encode($mfaCsrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
const adminCsrf = <?= json_encode($adminCsrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
const usersCsrf = <?= json_encode($usersCsrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
const currentAdmin = <?= json_encode($loggedUser, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;

function showToast(msg, ok=true) {
    const t = document.getElementById('toast');
    t.textContent = msg;
    t.className = 'toast ' + (ok ? 'success' : 'error');
    t.style.display = 'block';
    setTimeout(() => { t.style.display = 'none'; }, 3000);
}

function post(action, body) {
    const fd = new FormData();
    fd.append('action', action);
    if (!body || !Object.prototype.hasOwnProperty.call(body, 'csrf')) fd.append('csrf', usersCsrf);
    Object.entries(body || {}).forEach(([k,v]) => fd.append(k, v));
    const target = window.location.pathname; // immer zur aktuellen Seite posten (ohne Query)
    return fetch(target, { method: 'POST', body: fd, credentials: 'same-origin' }).then(r => r.json());
}

document.querySelectorAll('.save-targets').forEach(button => {
    button.addEventListener('click', async () => {
        const row = button.closest('tr[data-user]');
        const input = row.querySelector('.allowed-targets');
        button.disabled = true;
        try {
            const result = await post('set_allowed_targets', {username: row.dataset.user, targets: input.value});
            if (!result.ok) {
                showToast(result.error === 'invalid_targets'
                    ? 'Ungültiges Ziel. Bitte Domain und Pfad pro Zeile angeben.'
                    : 'Freigaben konnten nicht gespeichert werden.', false);
                return;
            }
            input.value = result.targets.join('\n');
            showToast('Freigaben gespeichert.');
        } catch (error) {
            showToast('Freigaben konnten nicht gespeichert werden.', false);
        } finally {
            button.disabled = false;
        }
    });
});

document.querySelectorAll('.mfa-enabled, .swa-admin').forEach(checkbox => {
    checkbox.addEventListener('change', async () => {
        const mfa = checkbox.classList.contains('mfa-enabled');
        const username = checkbox.closest('tr[data-user]').getAttribute('data-user');
        const enabled = checkbox.checked ? '1' : '0';
        checkbox.disabled = true;
        try {
            const result = await post(mfa ? 'set_mfa' : 'set_swa_admin',
                {username, enabled, csrf: mfa ? mfaCsrf : adminCsrf});
            if (!result.ok) throw new Error('operation_failed');
            if (mfa && username === currentAdmin) {
                location.href = '/auth/check.php?return=%2Fauthadmin%2Fusers.php';
                return;
            }
            showToast(mfa ? 'MFA-Einstellung gespeichert.' : 'Administratorrolle gespeichert.');
        } catch (error) {
            checkbox.checked = !checkbox.checked;
            showToast('Einstellung konnte nicht gespeichert werden.', false);
        } finally {
            checkbox.disabled = false;
        }
    });
});

document.querySelectorAll('.frigate-role').forEach(select => {
    let previous = select.value;
    select.addEventListener('change', () => {
        const role = select.value;
        const username = select.closest('tr[data-user]').getAttribute('data-user');
        select.disabled = true;
        post('set_frigate_role', { username, role, csrf: frigateRoleCsrf }).then(resp => {
            if (resp && resp.ok) {
                previous = resp.role;
                showToast('Frigate-Rolle gespeichert.', true);
            } else {
                select.value = previous;
                showToast('Frigate-Rolle konnte nicht gespeichert werden.', false);
            }
        }).catch(() => {
            select.value = previous;
            showToast('Frigate-Rolle konnte nicht gespeichert werden.', false);
        }).finally(() => { select.disabled = false; });
    });
});

// Email inline edit
document.querySelectorAll('tr[data-user]').forEach(row => {
    const username = row.getAttribute('data-user');
    const view = row.querySelector('[data-role="email-view"]');
    const edit = row.querySelector('[data-role="email-edit"]');
    view.addEventListener('click', () => {
        view.style.display = 'none';
        edit.style.display = 'inline-block';
        edit.focus();
    });
    const commit = () => {
        const email = edit.value;
        post('update_email', { username, email }).then(resp => {
            if (resp.ok) {
                view.textContent = email;
            }
            edit.style.display = 'none';
            view.style.display = 'inline';
        });
    };
    edit.addEventListener('blur', commit);
    edit.addEventListener('keydown', (e) => { if (e.key === 'Enter') commit(); });
});

// Ablaufzeit inline edit (wie Email)
document.querySelectorAll('tr[data-user]').forEach(row => {
    const username = row.getAttribute('data-user');
    const v = row.querySelector('[data-role="expiry-view"]');
    const e = row.querySelector('[data-role="expiry-edit"]');
    v.addEventListener('click', () => {
        v.style.display = 'none';
        e.style.display = 'inline-block';
        e.focus();
    });
    const commitExp = () => {
        const seconds = e.value;
        post('set_expiry', { username, seconds }).then(resp => {
            if (resp.ok) { v.textContent = resp.seconds; }
            e.style.display = 'none';
            v.style.display = 'inline';
        });
    };
    e.addEventListener('blur', commitExp);
    e.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') commitExp(); });
});

// Cookie deaktivieren mit Bestätigungsdialog
document.querySelectorAll('.btn-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
        const row = btn.closest('tr[data-user]');
        const username = row.getAttribute('data-user');
        const current = parseInt(row.getAttribute('data-enabled') || '1', 10);
        const next = current ? 0 : 1;
        document.getElementById('toggleUsername').value = username;
        document.getElementById('toggleEnabled').value = String(next);
        document.getElementById('toggleUserText').textContent = (next ? 'Benutzer ' + username + ' aktivieren?' : 'Benutzer ' + username + ' deaktivieren?');
        document.getElementById('modalToggle').style.display = 'flex';
    });
});
document.getElementById('toggleCancel').addEventListener('click', () => {
    document.getElementById('modalToggle').style.display = 'none';
});
document.getElementById('toggleConfirm').addEventListener('click', () => {
    const username = document.getElementById('toggleUsername').value;
    const enabled = document.getElementById('toggleEnabled').value;
    post('toggle_enabled', { username, enabled }).then(resp => {
        document.getElementById('modalToggle').style.display = 'none';
        if (resp && resp.ok) {
            const row = document.querySelector('tr[data-user="' + username + '"]');
            if (row) {
                row.setAttribute('data-enabled', String(resp.enabled));
                const btn = row.querySelector('.btn-toggle');
                if (btn) btn.textContent = resp.enabled ? 'Deaktivieren' : 'Aktivieren';
            }
            showToast(resp.enabled ? 'Benutzer aktiviert.' : 'Benutzer deaktiviert.', true);
        } else {
            showToast('Aktion fehlgeschlagen.', false);
        }
    });
});

// Info modal
document.querySelectorAll('.btn-info').forEach(btn => {
    btn.addEventListener('click', () => {
        const row = btn.closest('tr[data-user]');
        const username = row.getAttribute('data-user');
        post('get_user_info', { username }).then(data => {
            if (!data || !data.ok) return;
            const lastLoginAudit = data.last_login_audit ? new Date(data.last_login_audit*1000).toLocaleString() : '—';
            const html = `
                <table class="kv">
                    <tr><th>Benutzer</th><td>${data.user}</td></tr>
                    <tr><th>Email</th><td>${(data.email||'')}</td></tr>
                    <tr><th>Erstellt</th><td>${data.created_at? new Date(data.created_at*1000).toLocaleString(): '—'}</td></tr>
                    <tr><th>Letzte Änderung</th><td>${data.updated_at? new Date(data.updated_at*1000).toLocaleString(): '—'}</td></tr>
                    <tr><th>Letzte Passwort-Änderung</th><td>${data.last_pw_generated_at? new Date(data.last_pw_generated_at*1000).toLocaleString(): '—'}</td></tr>
                    <tr><th>Cookie-Ablauf (Sek.)</th><td>${data.cookie_exp_seconds||0}</td></tr>
                    <tr><th>Status</th><td>${(data.enabled? 'Aktiviert' : 'Deaktiviert')}</td></tr>
                    <tr><th>Letzte Loginfreigabe</th><td>${lastLoginAudit}</td></tr>
                </table>`;
            document.getElementById('infoContent').innerHTML = html;
            document.getElementById('modalInfo').style.display = 'flex';
        });
    });
});
document.getElementById('infoClose').addEventListener('click', () => {
    document.getElementById('modalInfo').style.display = 'none';
});

// Delete user
document.querySelectorAll('.btn-delete').forEach(btn => {
    btn.addEventListener('click', () => {
        const row = btn.closest('tr[data-user]');
        const username = row.getAttribute('data-user');
        document.getElementById('deleteUsername').value = username;
        document.getElementById('deleteUserText').textContent = 'Benutzer ' + username + ' wirklich löschen?';
        document.getElementById('modalDelete').style.display = 'flex';
    });
});
document.getElementById('deleteCancel').addEventListener('click', () => {
    document.getElementById('modalDelete').style.display = 'none';
});
document.getElementById('deleteConfirm').addEventListener('click', () => {
    const username = document.getElementById('deleteUsername').value;
    post('delete_user', { username }).then(resp => {
        document.getElementById('modalDelete').style.display = 'none';
        if (resp.ok) location.reload();
    });
});

// Create user
document.getElementById('btnCreate').addEventListener('click', () => {
    document.getElementById('modalCreate').style.display = 'flex';
});
document.getElementById('createCancel').addEventListener('click', () => {
    document.getElementById('modalCreate').style.display = 'none';
});
document.getElementById('userCreateForm').addEventListener('submit', event => {
    event.preventDefault();
    const username = document.getElementById('createUsername').value.trim();
    const email = document.getElementById('createEmail').value.trim();
    const password = document.getElementById('createPw1').value;
    const password2 = document.getElementById('createPw2').value;
    if (password !== password2) {
        document.getElementById('createHint').textContent = 'Passwörter stimmen nicht überein.';
        return;
    }
    if (!pwComplex(password)) {
        document.getElementById('createHint').textContent = 'Passwort ist zu schwach (mind. 3 Gruppen).';
        return;
    }
    const swa_admin = document.getElementById('createAdmin').checked ? '1' : '0';
    post('create_user', { username, email, password, password2, swa_admin }).then(resp => {
        if (resp.ok) {
            document.getElementById('modalCreate').style.display = 'none';
            location.reload();
        } else {
            document.getElementById('createHint').textContent = 'Fehler: ' + (resp.error || 'unbekannt');
        }
    });
});

function pwComplex(pw) {
    let groups = 0;
    if (/[A-Z]/.test(pw)) groups++;
    if (/[a-z]/.test(pw)) groups++;
    if (/\d/.test(pw)) groups++;
    if (/[^A-Za-z0-9]/.test(pw)) groups++;
    return groups >= 3;
}

// Passwort inline ändern
document.querySelectorAll('tr[data-user]').forEach(row => {
    const username = row.getAttribute('data-user');
    const view = row.querySelector('[data-role="pw-view"]');
    const edit = row.querySelector('[data-role="pw-edit"]');
    const saveBtn = edit ? edit.querySelector('.pw-save') : null;
    const cancelBtn = edit ? edit.querySelector('.pw-cancel') : null;
    const pw1 = edit ? edit.querySelector('.pw1') : null;
    const pw2 = edit ? edit.querySelector('.pw2') : null;
    if (view && edit && saveBtn && cancelBtn && pw1 && pw2) {
        view.addEventListener('click', () => {
            view.style.display = 'none';
            edit.style.display = 'block';
            pw1.focus();
        });
        cancelBtn.addEventListener('click', () => {
            edit.style.display = 'none';
            view.style.display = 'inline';
            pw1.value = '';
            pw2.value = '';
        });
        saveBtn.addEventListener('click', () => {
            const p1 = pw1.value;
            const p2 = pw2.value;
            if (p1 !== p2) { showToast('Passwörter stimmen nicht überein.', false); return; }
            if (!pwComplex(p1)) { showToast('Passwort ist zu schwach (mind. 3 Gruppen).', false); return; }
            post('change_password', { username, password: p1, password2: p2 }).then(resp => {
                if (resp && resp.ok) {
                    showToast('Passwort geändert.', true);
                    edit.style.display = 'none';
                    view.style.display = 'inline';
                    pw1.value = '';
                    pw2.value = '';
                } else {
                    showToast('Fehler beim Ändern.', false);
                }
            });
        });
    }
});
</script>
</body>
</html>
