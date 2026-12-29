<?php
// Admin Settings: PHPMailer SMTP configuration stored in config/settings.json

require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/admin_auth.php';
require_admin();
$settingsCsrf = admin_csrf_token('settings');

$settingsFile = SETTINGS_PATH;
$logFile = current_audit_log_path();

// Minimal auth banner (same as other admin pages)
$loggedUser = get_logged_user();

// Load existing settings
$settings = read_json_assoc($settingsFile);
if (!isset($settings['email'])) {
    $settings['email'] = [];
}
$email = $settings['email'];

// Defaults
$emailDefaults = [
    'smtp_host' => '',
    'smtp_port' => 587,
    'smtp_secure' => 'tls', // tls|ssl|none
    'smtp_username' => '',
    'smtp_password' => '', // stored as cleartext for now; PHPMailer typically requires plain password
    'from_address' => '',
    'from_name' => ''
];
$email = array_merge($emailDefaults, array_intersect_key($email, $emailDefaults));

$message = null;
$error = null;

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf'] ?? null;
    if (!is_string($csrf) || !hash_equals($settingsCsrf, $csrf)) {
        http_response_code(403);
        exit(language_text('admin.settings.error.invalid_request'));
    }
    $action = $_POST['action'] ?? 'save_email';
    if ($action === 'save_email') {
        // Save settings from form
        $smtp_host = trim($_POST['smtp_host'] ?? '');
        $smtp_port = (int)($_POST['smtp_port'] ?? 587);
        $smtp_secure = trim($_POST['smtp_secure'] ?? 'tls');
        $smtp_username = trim($_POST['smtp_username'] ?? '');
        $smtp_password = (string)($_POST['smtp_password'] ?? '');
        $from_address = trim($_POST['from_address'] ?? '');
        $from_name = trim($_POST['from_name'] ?? '');

        if ($smtp_port <= 0 || $smtp_port > 65535) {
            $error = language_text('admin.settings.error.invalid_port');
        } elseif ($smtp_secure !== 'tls' && $smtp_secure !== 'ssl' && $smtp_secure !== 'none') {
            $error = language_text('admin.settings.error.invalid_encryption');
        } elseif ($from_address !== '' && !filter_var($from_address, FILTER_VALIDATE_EMAIL)) {
            $error = language_text('admin.settings.error.invalid_from');
        }

        // PHPMailer requires the plain SMTP password; hashes cannot authenticate.
        if ($error === null) {
            $settings['email'] = [
                'smtp_host' => $smtp_host,
                'smtp_port' => $smtp_port,
                'smtp_secure' => $smtp_secure,
                'smtp_username' => $smtp_username,
                'smtp_password' => $smtp_password,
                'from_address' => $from_address,
                'from_name' => $from_name
            ];
            if (write_json_assoc($settingsFile, $settings)) {
                $message = language_text('admin.settings.notice.saved');
                @file_put_contents($logFile, date('c') . ' SETTINGS_UPDATED category=email ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n", FILE_APPEND | LOCK_EX);
                $email = $settings['email'];
            } else {
                $error = language_text('admin.settings.error.save');
            }
        }
    } elseif ($action === 'save_global') {
        $autoload_path = trim($_POST['autoload_path'] ?? '');
        $settings['global'] = $settings['global'] ?? [];
        $settings['global']['autoload_path'] = $autoload_path;
        if (write_json_assoc($settingsFile, $settings)) {
            $message = language_text('admin.settings.notice.global_saved');
            @file_put_contents($logFile, date('c') . ' SETTINGS_UPDATED category=global ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n", FILE_APPEND | LOCK_EX);
        } else {
            $error = language_text('admin.settings.error.global_save');
        }
        // refresh local
        $email = array_merge($emailDefaults, ($settings['email'] ?? []));
    } elseif ($action === 'test_email') {
        // Send test email using current settings (from disk to ensure consistency)
        $test_to = trim($_POST['test_to'] ?? '');
        if ($test_to === '' || !filter_var($test_to, FILTER_VALIDATE_EMAIL)) {
            $error = language_text('admin.settings.error.invalid_recipient');
        } else {
            // Reload fresh settings from disk
            $settings = read_json_assoc($settingsFile);
            $email = array_merge($emailDefaults, $settings['email'] ?? []);

            // Try to load PHPMailer via Composer autoload
            $autoloadLoaded = require_composer_autoload();
            if (!$autoloadLoaded || !class_exists('PHPMailer\\PHPMailer\\PHPMailer')) {
                $error = language_text('admin.settings.error.email_failed');
                error_log('SimpleWebAuth: PHPMailer is unavailable for test email');
            } else {
                try {
                    $mailer = new \PHPMailer\PHPMailer\PHPMailer(true);
                    $mailer->isSMTP();
                    $mailer->Host = (string)$email['smtp_host'];
                    $mailer->Port = (int)$email['smtp_port'];
                    $sec = (string)$email['smtp_secure'];
                    if ($sec === 'tls' || $sec === 'ssl') { $mailer->SMTPSecure = $sec; }
                    $mailer->SMTPAuth = ($email['smtp_username'] !== '' || $email['smtp_password'] !== '');
                    $mailer->Username = (string)$email['smtp_username'];
                    $mailer->Password = (string)$email['smtp_password'];
                    $mailer->CharSet = 'UTF-8';

                    $from = (string)$email['from_address'];
                    if ($from === '' || !filter_var($from, FILTER_VALIDATE_EMAIL)) {
                        // fallback: if username looks like email, use it; else default
                        $from = filter_var((string)$email['smtp_username'], FILTER_VALIDATE_EMAIL) ? (string)$email['smtp_username'] : 'no-reply@localhost';
                    }
                    $fromName = (string)$email['from_name'];
                    if ($fromName === '') { $fromName = 'SimpleWebAuth'; }
                    $mailer->setFrom($from, $fromName);
                    $mailer->addAddress($test_to);
                    $mailer->Subject = language_text('admin.settings.email.subject');
                    $mailer->Body = language_text('admin.settings.email.body', ['time' => date('c')]);
                    $mailer->AltBody = language_text('admin.settings.email.alt_body');

                    $mailer->send();
                    $message = language_text('admin.settings.notice.email_sent', ['recipient' => $test_to]);
                    @file_put_contents($logFile, date('c') . ' SETTINGS_TEST_EMAIL ok to=' . $test_to . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n", FILE_APPEND | LOCK_EX);
                } catch (Throwable $ex) {
                    $error = language_text('admin.settings.error.email_failed');
                    error_log('SimpleWebAuth test email failed: ' . $ex->getMessage());
                    @file_put_contents($logFile, date('c') . ' SETTINGS_TEST_EMAIL error=' . str_replace("\n", ' ', $ex->getMessage()) . ' ip=' . ($_SERVER['REMOTE_ADDR'] ?? '-') . "\n", FILE_APPEND | LOCK_EX);
                }
            }
        }
    }
}

// Normalize values for display without changing stored settings.
$displayEmail = [];
foreach (array_keys($emailDefaults) as $key) {
    $displayEmail[$key] = $key === 'smtp_port' ? (int)$email[$key] : (string)$email[$key];
}
$autoloadPath = (string)($settings['global']['autoload_path'] ?? '');
require_once __DIR__ . '/../common/templates.php';
render_template('admin/settings.html.twig', [
    'loggedUser' => $loggedUser, 'settingsCsrf' => $settingsCsrf,
    'email' => $displayEmail, 'autoloadPath' => $autoloadPath,
    'message' => $message, 'error' => $error,
]);
