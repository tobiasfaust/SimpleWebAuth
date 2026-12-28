<?php
$tz = getenv('TZ') ?: 'Europe/Berlin';
@date_default_timezone_set($tz);
require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/login_attempts.php';
require_once __DIR__ . '/../common/user_lock.php';
require_once __DIR__ . '/../common/mfa.php';
require_once __DIR__ . '/../common/initial_setup.php';
require_once __DIR__ . '/../common/user_create_form.php';
$logFile = current_audit_log_path();
$secret = get_secret_key();

function render_login(string $target, ?string $message = null, ?string $setupCsrf = null, string $setupError = '', array $input = []) {
    $msgHtml = $message ? '<div class="msg">'.htmlspecialchars($message, ENT_QUOTES, 'UTF-8').'</div>' : '';
    
    echo '<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        .'<title>Anmeldung</title>'
        .'<link rel="stylesheet" href="style.css">'
        .'<link rel="stylesheet" href="/auth/user-create.css">'
        .'<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/@fortawesome/fontawesome-free@6.5.1/css/all.min.css">'
        .'</head><body><div class="center"><div class="card">'
        .'<h1>Login</h1>'
        .'<form method="post" action="">'
        .'<input type="hidden" name="return" value="'.htmlspecialchars($target, ENT_QUOTES, 'UTF-8').'">'
        .'<label for="username">Benutzername</label>'
        .'<input id="username" name="username" type="text" autocomplete="username" required>'
        .'<label for="password">Passwort</label>'
        .'<input id="password" name="password" type="password" autocomplete="current-password" required>'
        .'<div class="actions"><button type="submit">Senden</button></div>'
        .'<div class="small-actions"><button type="submit" name="action" value="forgot" class="link-button" formnovalidate>Passwort vergessen?</button></div>'
        .$msgHtml
        .'</form></div></div>';
    if ($setupCsrf !== null) render_user_create_form(true, $setupCsrf, $target, $setupError, $input);
    echo '</body></html>';
}

function deny(string $logFile, string $reason) {
    file_put_contents(
        $logFile,
        date('c') . " ACCESS_DENIED {$reason} ip=" . $_SERVER['REMOTE_ADDR'] . "\n",
        FILE_APPEND | LOCK_EX
    );
}

function render_lockout(string $target, int $remaining): void {
    render_login($target, 'Anmeldung gesperrt. Bitte versuchen Sie es in ' . $remaining . ' Sekunden erneut.');
}

function render_passkey_login(): void {
    echo '<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>Passkey-Anmeldung</title><link rel="stylesheet" href="style.css"></head>'
        . '<body><div class="center"><div class="card"><h1>Passkey bestätigen</h1>'
        . '<p>Bestätigen Sie Ihre Anmeldung mit Ihrem Passkey.</p>'
        . '<button type="button" id="passkey">Mit Passkey anmelden</button>'
        . '<p id="message" role="status"></p><p><a href="/auth/check.php">Zurück zur Anmeldung</a></p>'
        . '</div></div><script src="/auth/webauthn.js"></script><script src="/auth/mfa.js"></script></body></html>';
}

$target = isset($_GET['return']) ? $_GET['return'] : ($_POST['return'] ?? '/fhem/');
if (!is_string($target) || !str_starts_with($target, '/') || str_starts_with($target, '//')
    || preg_match('/[\\\\\r\n]/', $target)) {
    http_response_code(400);
    exit('Ungültiges Anmeldeziel.');
}

try {
    $setupNeeded = initial_setup_needed();
    if ($setupNeeded) {
        require_local_access();
        if ($secret === '') throw new RuntimeException('Secret key unavailable');
        mfa_start_session();
        if (!isset($_SESSION['initial_setup_csrf'])) {
            $_SESSION['initial_setup_csrf'] = bin2hex(random_bytes(32));
        }
        $csrf = $_SESSION['initial_setup_csrf'];
        header('Cache-Control: no-store');
        $error = '';
        if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'initial_create') {
            $submitted = $_POST['csrf'] ?? null;
            if (!is_string($submitted) || !hash_equals($csrf, $submitted)) {
                http_response_code(403);
                $error = 'Die Anfrage ist ungültig. Bitte laden Sie die Seite neu.';
            } else {
                $result = create_initial_admin($_POST);
                if ($result === 'ok') {
                    unset($_SESSION['initial_setup_csrf']);
                    session_write_close();
                    header('Location: /auth/check.php?return=' . rawurlencode($target), true, 303);
                    exit;
                }
                if ($result === 'setup_complete') {
                    http_response_code(409);
                    exit('Die Ersteinrichtung wurde bereits abgeschlossen.');
                }
                http_response_code(400);
                $errors = [
                    'invalid_username' => 'Der Benutzername ist ungültig.',
                    'password_mismatch' => 'Die Passwörter stimmen nicht überein.',
                    'password_weak' => 'Das Passwort ist zu schwach.',
                ];
                $error = $errors[$result] ?? 'Der Benutzer konnte nicht angelegt werden.';
            }
        }
        render_login($target, null, $csrf, $error, $_POST);
        exit;
    }
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'initial_create') {
        http_response_code(409);
        exit('Die Ersteinrichtung wurde bereits abgeschlossen.');
    }
} catch (RuntimeException $e) {
    error_log('SimpleWebAuth: initial setup unavailable: ' . $e->getMessage());
    http_response_code(503);
    exit('Anmeldung derzeit nicht möglich.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Forgot password flow
    if (isset($_POST['action']) && $_POST['action'] === 'forgot') {
        $forgotMessage = 'Falls ein entsprechendes Konto existiert und E-Mail-Zustellung möglich ist, erhalten Sie eine Nachricht.';
        $username = trim($_POST['username'] ?? '');
        if ($username === '' || !preg_match('/^[A-Za-z0-9._-]+$/', $username)) {
            render_login($target, $forgotMessage);
            exit;
        }

        try {
            $userLock = new UserLock($username);
        } catch (RuntimeException $e) {
            error_log('SimpleWebAuth: unable to lock user state: ' . $e->getMessage());
            http_response_code(503);
            render_login($target, 'Anmeldung derzeit nicht möglich.');
            exit;
        }
        $userJsonPath = USERS_DIR . '/' . $username . '.json';
        if (!is_file($userJsonPath)) {
            audit($logFile, 'PASSWORD_RESET_DENIED reason=user_unavailable');
            render_login($target, $forgotMessage);
            exit;
        }
        $userData = read_json($userJsonPath);
        if (!$userData || (int)($userData['enabled'] ?? 0) !== 1) {
            audit($logFile, 'PASSWORD_RESET_DENIED reason=user_unavailable user=' . $username);
            render_login($target, $forgotMessage);
            exit;
        }
        if (mfa_enabled($userData)) {
            audit($logFile, 'PASSWORD_RESET_DENIED reason=mfa_enabled');
            render_login($target, $forgotMessage);
            exit;
        }
        $to = (string)($userData['email'] ?? '');
        if ($to === '' || !filter_var($to, FILTER_VALIDATE_EMAIL)) {
            audit($logFile, 'PASSWORD_RESET_DENIED reason=email_unavailable user=' . $username);
            render_login($target, $forgotMessage);
            exit;
        }

        try {
            $token = bin2hex(random_bytes(16));
            $exp = time() + 15 * 60;
            $tokenFile = __DIR__ . '/../tokens/' . $token . '.json';
            $payload = [
                'user' => $username,
                'exp' => $exp,
                'kind' => 'password_reset',
                'auth_version' => $userData['auth_version'] ?? null
            ];
            if (file_put_contents($tokenFile, json_encode($payload, JSON_UNESCAPED_SLASHES), LOCK_EX) === false) {
                throw new RuntimeException('Unable to write password reset token');
            }
            audit($logFile, 'PASSWORD_RESET_TOKEN_CREATED user=' . $username);
            purge_expired_tokens(TOKENS_DIR);

            $settings = read_json_assoc(SETTINGS_PATH);
            $emailCfg = $settings['email'] ?? [];
            $resetLink = (isset($_SERVER['REQUEST_SCHEME']) ? $_SERVER['REQUEST_SCHEME'] : 'https') . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . '/auth/passwordreset.php?token=' . urlencode($token);
            $subject = 'Passwort zurücksetzen';
            $textBody = "Sie erhalten diese E-Mail, weil die Funktion 'Passwort vergessen' auf SimpleWebAuth verwendet wurde.\n\n".
                   "Der Link ist 15 Minuten gültig.\n\n".
                   "Klicken Sie hier, um Ihr Passwort zurückzusetzen:\n" . $resetLink . "\n\n".
                   "Wenn Sie diese Anfrage nicht gestellt haben, ignorieren Sie bitte diese E-Mail.";
            $htmlBody = '<!doctype html><html lang="de"><head><meta charset="utf-8">'
                  . '</head><body style="font-family:Arial,Segoe UI,Helvetica,Arial,sans-serif;line-height:1.5;color:#222">'
                  . '<h2 style="margin:0 0 12px;color:#0a246a">Passwort zurücksetzen</h2>'
                  . '<p>Sie erhalten diese E-Mail, weil die Funktion <strong>„Passwort vergessen“</strong> auf SimpleWebAuth verwendet wurde.</p>'
                  . '<p>Der Link ist <strong>15 Minuten</strong> gültig.</p>'
                  . '<p style="margin:16px 0"><a href="' . htmlspecialchars($resetLink, ENT_QUOTES, 'UTF-8') . '" style="display:inline-block;padding:10px 14px;background:#1f3b73;color:#fff;text-decoration:none;border-radius:6px">Passwort jetzt zurücksetzen</a></p>'
                  . '<p>Alternativ können Sie diesen Link kopieren und in Ihren Browser einfügen:<br>'
                  . '<span style="font-size:13px;color:#555">' . htmlspecialchars($resetLink, ENT_QUOTES, 'UTF-8') . '</span></p>'
                  . '<hr style="border:none;border-top:1px solid #e5e5e5;margin:16px 0">'
                  . '<p style="font-size:13px;color:#666">Wenn Sie diese Anfrage nicht gestellt haben, ignorieren Sie bitte diese E-Mail.</p>'
                  . '</body></html>';

            require_composer_autoload();
            if (!class_exists('PHPMailer\\PHPMailer\\PHPMailer')) {
                throw new RuntimeException('PHPMailer is unavailable');
            }
            $mailer = new \PHPMailer\PHPMailer\PHPMailer(true);
            $mailer->isSMTP();
            $mailer->Host = (string)($emailCfg['smtp_host'] ?? '');
            $mailer->Port = (int)($emailCfg['smtp_port'] ?? 587);
            $sec = (string)($emailCfg['smtp_secure'] ?? 'tls');
            if ($sec === 'tls' || $sec === 'ssl') { $mailer->SMTPSecure = $sec; }
            $mailer->SMTPAuth = ((string)($emailCfg['smtp_username'] ?? '') !== '' || (string)($emailCfg['smtp_password'] ?? '') !== '');
            $mailer->Username = (string)($emailCfg['smtp_username'] ?? '');
            $mailer->Password = (string)($emailCfg['smtp_password'] ?? '');
            $mailer->CharSet = 'UTF-8';

            $from = (string)($emailCfg['from_address'] ?? '');
            if ($from === '' || !filter_var($from, FILTER_VALIDATE_EMAIL)) {
                $from = filter_var((string)($emailCfg['smtp_username'] ?? ''), FILTER_VALIDATE_EMAIL) ? (string)$emailCfg['smtp_username'] : 'no-reply@localhost';
            }
            $fromName = (string)($emailCfg['from_name'] ?? 'SimpleWebAuth');
            $mailer->setFrom($from, $fromName);
            $mailer->addAddress($to);
            $mailer->Subject = $subject;
            $mailer->isHTML(true);
            $mailer->Body = $htmlBody;
            $mailer->AltBody = $textBody;
            $mailer->send();
            audit($logFile, 'PASSWORD_RESET_EMAIL_SENT user=' . $username);
        } catch (Throwable $ex) {
            error_log('SimpleWebAuth password reset failed: ' . $ex->getMessage());
            audit($logFile, 'PASSWORD_RESET_EMAIL_ERROR user=' . $username . ' err=' . str_replace(["\r", "\n"], ' ', $ex->getMessage()));
            if (isset($tokenFile) && is_file($tokenFile) && !unlink($tokenFile)) {
                error_log('SimpleWebAuth: unable to remove unsent password reset token');
            }
        }
        render_login($target, $forgotMessage);
        exit;
    }
    try {
        $preflightUser = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
        if (preg_match('/^[A-Za-z0-9._-]+$/D', $preflightUser)) {
            $preflightData = read_json(USERS_DIR . '/' . $preflightUser . '.json');
            if (($preflightData['mfa_enabled'] ?? false) !== false) mfa_start_session();
        }
        $attempts = new LoginAttempts($_SERVER['REMOTE_ADDR'] ?? '');
        $remaining = $attempts->remaining();
        if ($remaining > 0) {
            deny($logFile, 'login_locked');
            render_lockout($target, $remaining);
            exit;
        }

        if ($secret === '') {
            error_log('SimpleWebAuth: secret key unavailable for password login');
            http_response_code(503);
            render_login($target, 'Anmeldung derzeit nicht möglich.');
            exit;
        }

        $username = is_string($_POST['username'] ?? null) ? trim($_POST['username']) : '';
        $password = is_string($_POST['password'] ?? null) ? $_POST['password'] : '';
        $validInput = $username !== '' && $password !== '' && preg_match('/^[A-Za-z0-9._-]+$/', $username);
        $userData = [];
        $hash = '';
        $passwordMatches = false;
        if ($validInput) {
            $userLock = new UserLock($username);
            $userJsonPath = USERS_DIR . '/' . $username . '.json';
            $userData = is_file($userJsonPath) ? (json_decode(file_get_contents($userJsonPath), true) ?: []) : [];
            $hash = isset($userData['password_hash']) ? (string)$userData['password_hash'] : '';
            $dummyHash = '$2y$10$YSETlqkcm6Ld7PPnE6rVTeMwSqJW3x5W05X79Q3TzUAkkB2WDFjgG';
            $passwordMatches = password_verify($password, $hash !== '' ? $hash : $dummyHash);
        }

        if (!$validInput || !$hash || !$passwordMatches
            || (isset($userData['enabled']) && (int)$userData['enabled'] === 0)) {
            $remaining = $attempts->recordFailure();
            deny($logFile, 'invalid_credentials');
            if ($remaining > 0) {
                render_lockout($target, $remaining);
            } else {
                render_login($target, 'Passwort falsch.');
            }
            exit;
        }

        if (mfa_enabled($userData)) {
            if (session_status() !== PHP_SESSION_ACTIVE) {
                throw new RuntimeException('MFA state changed during login');
            }
            $config = webauthn_config();
            $origin = webauthn_request_origin($config);
            if (!session_regenerate_id(true)) throw new RuntimeException('Unable to rotate MFA session');
            $_SESSION['mfa_login'] = [
                'username' => $username,
                'origin' => $origin,
                'ip' => $_SERVER['REMOTE_ADDR'] ?? '',
                'version' => $userData['auth_version'],
                'password_hash' => hash('sha256', $hash),
                'target' => $target,
                'expires' => time() + 300,
            ];
            unset($attempts, $userLock);
            render_passkey_login();
            exit;
        }

        $attempts->reset();
        unset($attempts);
    } catch (RuntimeException $e) {
        error_log('SimpleWebAuth login attempt tracking failed: ' . $e->getMessage());
        http_response_code(503);
        render_login($target, 'Anmeldung derzeit nicht möglich.');
        exit;
    }

    // Ablaufzeit pro Nutzer aus users/<user>.json lesen
    $cookieExpSeconds = (int)($userData['cookie_exp_seconds'] ?? (60*60*24*30));
    if ($cookieExpSeconds < 60) { $cookieExpSeconds = 60; }
    if ($cookieExpSeconds > 60*60*24*365) { $cookieExpSeconds = 60*60*24*365; }

    $exp = time() + $cookieExpSeconds;
    $payload = make_auth_payload($username, $exp, $userData, $secret);
    $session = base64_encode(json_encode($payload));

    setcookie('AUTH', $session, [
        'expires'  => $exp,
        'path'     => '/',
        'secure'   => true,
        'httponly' => true,
        'samesite' => 'Strict'
    ]);

    file_put_contents(
        $logFile,
        date('c') . " LOGIN_GRANTED for user=" . $username . " ip=" . $_SERVER['REMOTE_ADDR'] . " target=" . $target . "\n",
        FILE_APPEND | LOCK_EX
    );

    header("Location: " . $target);
    exit;
}

// Cookie-Prüfung findet in validate_auth.php (RewriteMap) statt.
// Wird diese Seite aufgerufen, gilt der Cookie als ungültig/fehlend und wir zeigen die Login-Seite.
render_login($target);
exit;
?>
