<?php
require_once __DIR__ . '/../common/admin_auth.php';
require_once __DIR__ . '/../common/mfa.php';

function passkey_name($value): string {
    if (!is_string($value) || !mb_check_encoding($value, 'UTF-8')) {
        throw new InvalidArgumentException('Invalid passkey name');
    }
    $name = trim($value);
    if (mb_strlen($name, 'UTF-8') > 80 || preg_match('/[\x00-\x1f\x7f]/', $name)) {
        throw new InvalidArgumentException('Invalid passkey name');
    }
    return $name;
}

function displayed_passkey_name(array $credential, int $index): string {
    $name = $credential['name'] ?? '';
    return is_string($name) && trim($name) !== '' ? $name : 'Passkey ' . ($index + 1);
}

function default_passkey_name(array $credentials): string {
    $names = [];
    foreach ($credentials as $index => $credential) {
        $names[] = displayed_passkey_name($credential, $index);
    }
    $number = 1;
    while (in_array('Passkey ' . $number, $names, true)) $number++;
    return 'Passkey ' . $number;
}

$admin = require_admin();
$csrf = admin_csrf_token('passkeys');
$username = $_SERVER['REQUEST_METHOD'] === 'POST'
    ? ($_POST['username'] ?? '') : ($_GET['username'] ?? '');
if (!is_string($username) || !preg_match('/^[A-Za-z0-9._-]+$/D', $username)) {
    http_response_code(400);
    exit('Ungültiger Benutzer.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json; charset=UTF-8');
    $providedCsrf = $_POST['csrf'] ?? null;
    if (!is_string($providedCsrf) || !hash_equals($csrf, $providedCsrf)) {
        http_response_code(403);
        exit(json_encode(['ok' => false, 'error' => 'invalid_csrf']));
    }

    try {
        $config = webauthn_config();
        $origin = webauthn_request_origin($config);
        if (($_SERVER['HTTP_ORIGIN'] ?? '') !== $origin) {
            http_response_code(403);
            exit(json_encode(['ok' => false, 'error' => 'invalid_origin']));
        }
        mfa_start_session();
        $action = $_POST['action'] ?? '';
        $registrationLock = null;
        if ($action === 'finish') {
            $registrationLock = fopen(AUDIT_DIR . '/webauthn-registration.lock', 'c');
            if ($registrationLock === false || !flock($registrationLock, LOCK_EX)) {
                throw new RuntimeException('Unable to lock passkey registration');
            }
        }
        $userLock = new UserLock($username);
        $path = USERS_DIR . '/' . $username . '.json';
        $user = read_json($path);
        if (!$user || ($user['id'] ?? null) !== $username) {
            http_response_code(404);
            exit(json_encode(['ok' => false, 'error' => 'user_not_found']));
        }
        $credentials = mfa_credentials($user);

        if ($action === 'start') {
            $name = passkey_name($_POST['name'] ?? '');
            if (!isset($user['webauthn_user_handle'])) {
                $user['webauthn_user_handle'] = webauthn_base64url_encode(random_bytes(32));
                if (!write_json($path, $user)) throw new RuntimeException('Unable to save passkey user handle');
            }
            $handle = webauthn_base64url_decode($user['webauthn_user_handle'], 128);
            if (strlen($handle) < 16 || strlen($handle) > 64) {
                throw new RuntimeException('Invalid passkey user handle');
            }
            $ids = array_map(fn($credential) => webauthn_base64url_decode($credential['id'], 2048), $credentials);
            $webauthn = webauthn_library($config['rp_id']);
            $options = $webauthn->getCreateArgs($handle, $username, $username, 120, true, true, null, $ids);
            $_SESSION['passkey_registration'] = [
                'username' => $username,
                'admin' => $admin,
                'auth' => hash('sha256', $_COOKIE['AUTH']),
                'origin' => $origin,
                'handle' => $user['webauthn_user_handle'],
                'name' => $name,
                'challenge' => webauthn_base64url_encode($webauthn->getChallenge()->getBinaryString()),
                'expires' => time() + 120,
            ];
            exit(json_encode(['ok' => true, 'options' => $options->publicKey], JSON_THROW_ON_ERROR));
        }

        if ($action === 'finish') {
            $pending = $_SESSION['passkey_registration'] ?? null;
            unset($_SESSION['passkey_registration']);
            if (!is_array($pending) || ($pending['username'] ?? null) !== $username
                || ($pending['admin'] ?? null) !== $admin
                || ($pending['auth'] ?? null) !== hash('sha256', $_COOKIE['AUTH'])
                || ($pending['origin'] ?? null) !== $origin
                || ($pending['handle'] ?? null) !== ($user['webauthn_user_handle'] ?? null)
                || !is_int($pending['expires'] ?? null) || $pending['expires'] < time()) {
                throw new InvalidArgumentException('Registration has expired');
            }
            $response = json_decode((string)($_POST['response'] ?? ''), true, 32, JSON_THROW_ON_ERROR);
            if (!is_array($response) || !is_string($response['rawId'] ?? null)
                || !is_string($response['clientDataJSON'] ?? null)
                || !is_string($response['attestationObject'] ?? null)) {
                throw new InvalidArgumentException('Invalid registration response');
            }
            $rawId = webauthn_base64url_decode($response['rawId'], 2048);
            $clientData = webauthn_base64url_decode($response['clientDataJSON'], 16384);
            $attestation = webauthn_base64url_decode($response['attestationObject']);
            webauthn_client_data_origin($clientData, $origin);
            $webauthn = webauthn_library($config['rp_id']);
            $credential = $webauthn->processCreate($clientData, $attestation,
                webauthn_base64url_decode($pending['challenge'], 128), true, true);
            if (!hash_equals($rawId, $credential->credentialId)) {
                throw new InvalidArgumentException('Credential ID mismatch');
            }
            $id = webauthn_base64url_encode($credential->credentialId);
            foreach (glob(USERS_DIR . '/*.json') as $otherPath) {
                $otherName = basename($otherPath, '.json');
                if ($otherName === $username || user_lock_slot($otherName) === user_lock_slot($username)) {
                    $other = $otherName === $username ? $user : read_json($otherPath);
                } else {
                    $otherLock = new UserLock($otherName, false);
                    $other = read_json($otherPath);
                    unset($otherLock);
                }
                if (!$other) throw new RuntimeException('Unable to read account during passkey registration');
                foreach (mfa_credentials($other) as $existing) {
                    if (hash_equals($existing['id'], $id)) {
                        throw new InvalidArgumentException('Credential already registered');
                    }
                }
            }
            $name = passkey_name($pending['name'] ?? '');
            $credentials[] = ['id' => $id, 'public_key' => $credential->credentialPublicKey,
                'name' => $name !== '' ? $name : default_passkey_name($credentials),
                'sign_count' => $credential->signatureCounter, 'created_at' => time()];
            $user['passkeys'] = $credentials;
            if (!write_json($path, $user)) throw new RuntimeException('Unable to save passkey');
            audit(current_audit_log_path(), 'ADMIN_PASSKEY_ADDED by=' . $admin . ' user=' . $username);
            exit(json_encode(['ok' => true]));
        }

        if ($action === 'rename') {
            $id = $_POST['id'] ?? null;
            $name = passkey_name($_POST['name'] ?? null);
            if (!is_string($id) || $name === '') throw new InvalidArgumentException('Invalid passkey name or ID');
            $found = false;
            foreach ($credentials as $index => $credential) {
                if (hash_equals($credential['id'], $id)) {
                    $credentials[$index]['name'] = $name;
                    $found = true;
                    break;
                }
            }
            if (!$found) throw new InvalidArgumentException('Passkey not found');
            $user['passkeys'] = $credentials;
            if (!write_json($path, $user)) throw new RuntimeException('Unable to rename passkey');
            audit(current_audit_log_path(), 'ADMIN_PASSKEY_RENAMED by=' . $admin . ' user=' . $username);
            exit(json_encode(['ok' => true]));
        }

        if ($action === 'remove') {
            $id = $_POST['id'] ?? null;
            if (!is_string($id)) throw new InvalidArgumentException('Invalid credential ID');
            $found = false;
            foreach ($credentials as $index => $credential) {
                if (hash_equals($credential['id'], $id)) {
                    unset($credentials[$index]);
                    $found = true;
                    break;
                }
            }
            if (!$found || (mfa_enabled($user) && !$credentials)) {
                throw new InvalidArgumentException('Passkey cannot be removed');
            }
            $user['passkeys'] = array_values($credentials);
            if (!write_json($path, $user)) throw new RuntimeException('Unable to remove passkey');
            audit(current_audit_log_path(), 'ADMIN_PASSKEY_REMOVED by=' . $admin . ' user=' . $username);
            exit(json_encode(['ok' => true]));
        }
        throw new InvalidArgumentException('Unknown passkey action');
    } catch (InvalidArgumentException | JsonException | \lbuchs\WebAuthn\WebAuthnException $e) {
        error_log('SimpleWebAuth passkey registration rejected: ' . $e->getMessage());
        http_response_code(400);
        exit(json_encode(['ok' => false, 'error' => 'operation_failed']));
    } catch (RuntimeException $e) {
        error_log('SimpleWebAuth passkey administration failed: ' . $e->getMessage());
        http_response_code(503);
        exit(json_encode(['ok' => false, 'error' => 'operation_failed']));
    }
}

$userLock = new UserLock($username, false);
$user = read_json(USERS_DIR . '/' . $username . '.json');
if (!$user || ($user['id'] ?? null) !== $username) {
    http_response_code(404);
    exit('Benutzer nicht gefunden.');
}
try {
    $credentials = mfa_credentials($user);
} catch (RuntimeException $e) {
    error_log('SimpleWebAuth: invalid passkey data: ' . $e->getMessage());
    http_response_code(503);
    exit('Passkeys derzeit nicht verfügbar.');
}
unset($userLock);
?>
<!doctype html>
<html lang="de"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passkeys</title><link rel="stylesheet" href="style.css"></head><body>
<div class="container">
<h1>Passkeys: <?= htmlspecialchars($username, ENT_QUOTES, 'UTF-8') ?></h1>
<p>Die Registrierung wird auf dem Gerät des Benutzers bestätigt.</p>
<ul>
<?php foreach ($credentials as $index => $credential): ?>
    <li class="passkey-item">
        <form class="rename-passkey" data-id="<?= htmlspecialchars($credential['id'], ENT_QUOTES, 'UTF-8') ?>">
            <label for="passkey-name-<?= $index ?>">Name</label>
            <input id="passkey-name-<?= $index ?>" type="text" maxlength="80" required
                value="<?= htmlspecialchars(displayed_passkey_name($credential, $index), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?>">
            <button type="submit">Namen speichern</button>
            <button type="button" class="remove" data-id="<?= htmlspecialchars($credential['id'], ENT_QUOTES, 'UTF-8') ?>">Entfernen</button>
        </form>
        <div class="hint">Angelegt: <?= is_int($credential['created_at'] ?? null) && $credential['created_at'] > 0
            ? htmlspecialchars(date('d.m.Y', $credential['created_at']), ENT_QUOTES, 'UTF-8') : 'Unbekannt' ?></div>
    </li>
<?php endforeach; ?>
</ul>
<label for="new-passkey-name">Name für neuen Passkey (optional)</label>
<input type="text" id="new-passkey-name" maxlength="80" placeholder="<?= htmlspecialchars(default_passkey_name($credentials), ENT_QUOTES, 'UTF-8') ?>">
<button type="button" id="register">Passkey hinzufügen</button>
<p id="message" role="status"></p>
<p><a href="users.php">Zurück zur Benutzerverwaltung</a></p>
</div>
<script src="/auth/webauthn.js"></script>
<script>
const username = <?= json_encode($username, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
const csrf = <?= json_encode($csrf, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;
async function post(action, fields = {}) {
    const form = new FormData();
    Object.entries({action, username, csrf, ...fields}).forEach(([key, value]) => form.append(key, value));
    const response = await fetch(location.pathname, {method: 'POST', body: form, credentials: 'same-origin'});
    const result = await response.json();
    if (!response.ok || !result.ok) throw new Error('operation_failed');
    return result;
}
document.getElementById('register').addEventListener('click', async () => {
    const message = document.getElementById('message');
    try {
        const {options} = await post('start', {name: document.getElementById('new-passkey-name').value});
        const response = await swaWebAuthn.create(options);
        await post('finish', {response: JSON.stringify(response)});
        location.reload();
    } catch (error) {
        if (error.name === 'NotAllowedError') {
            message.textContent = 'Registrierung nicht abgeschlossen. Bitte erneut versuchen.'
                + (error.message ? ' Browsermeldung: ' + error.message : '');
        } else {
            message.textContent = 'Passkey konnte nicht hinzugefügt werden.';
        }
    }
});
document.querySelectorAll('.rename-passkey').forEach(form => form.addEventListener('submit', async event => {
    event.preventDefault();
    try {
        await post('rename', {id: form.dataset.id, name: form.querySelector('input').value});
        location.reload();
    } catch (error) {
        document.getElementById('message').textContent = 'Der Passkey-Name konnte nicht gespeichert werden.';
    }
}));
document.querySelectorAll('.remove').forEach(button => button.addEventListener('click', async () => {
    if (!confirm('Diesen Passkey entfernen?')) return;
    try {
        await post('remove', {id: button.dataset.id});
        location.reload();
    } catch (error) {
        document.getElementById('message').textContent = 'Passkey konnte nicht entfernt werden. Bei aktivem MFA muss mindestens ein Passkey erhalten bleiben.';
    }
}));
</script>
</body></html>
