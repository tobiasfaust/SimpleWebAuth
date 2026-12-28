#!/usr/bin/env php
<?php
// Long-running RewriteMap program to validate the AUTH cookie per request in vhost configuration.
// Input: Cookie|REMOTE_ADDR|X-Forwarded-For|REQUEST_URI|SERVER_NAME
// Output: OK for authorized requests, DENY for forbidden targets, BAD for invalid authentication.
// --frigate returns OK:<user>:<role> for authorized requests.

require_once __DIR__ . '/common/utils.php';
require_once __DIR__ . '/common/user_lock.php';
require_once __DIR__ . '/common/target_access.php';

$tz = getenv('TZ') ?: 'Europe/Berlin';
@date_default_timezone_set($tz);
$frigateMode = in_array('--frigate', $argv, true);

$logFile = __DIR__ . '/audit/' . date('Y-m-d') . '.log';
$secret = get_secret_key();

// Fallback to BAD if secret missing
if ($secret === '') {
    // Still consume lines to be a valid prg: map
    while (($line = fgets(STDIN)) !== false) {
        echo "BAD\n";
        @ob_flush();
        flush();
    }
    exit(0);
}

function deny(string $logFile, string $reason, string $ip = '-'): void {
    @file_put_contents(
        $logFile,
        date('c') . " ACCESS_DENIED {$reason} ip=" . ($ip !== '' ? $ip : '-') . "\n",
        FILE_APPEND | LOCK_EX
    );
}

function parseAuthCookie(string $cookieHeader): ?string {
    if ($cookieHeader === '-' || $cookieHeader === '') {
        return null;
    }
    // Some clients/proxies may URL-encode cookie values; also quotes may be added
    foreach (explode(';', $cookieHeader) as $part) {
        $pair = explode('=', $part, 2);
        $name = trim($pair[0] ?? '');
        $value = isset($pair[1]) ? trim($pair[1]) : '';
        if ($name !== '' && strcasecmp($name, 'AUTH') === 0) {
            if ($value === '') {
                return null;
            }
            // Strip optional surrounding quotes
            if ($value[0] === '"' && substr($value, -1) === '"') {
                $value = substr($value, 1, -1);
            }
            // Decode URL-encoded sequences (e.g., %3D)
            $value = urldecode($value);
            return $value;
        }
    }
    return null;
}

while (($line = fgets(STDIN)) !== false) {
    // Format: Cookie|REMOTE_ADDR|X-Forwarded-For|REQUEST_URI|SERVER_NAME
    $parts = explode('|', trim($line), 5);
    $cookieHeader = trim($parts[0] ?? '');
    $remoteAddr   = trim($parts[1] ?? '');
    $xff          = trim($parts[2] ?? '');
    $requestUri   = trim($parts[3] ?? '');
    $serverName   = trim($parts[4] ?? '');
    // IP bestimmen: bevorzugt X-Forwarded-For (erstes Element), sonst REMOTE_ADDR
    $ip = '-';
    if ($xff !== '') {
        $ip = trim(explode(',', $xff, 2)[0]);
    } elseif ($remoteAddr !== '') {
        $ip = $remoteAddr;
    }
    $result = 'BAD';

    $auth = parseAuthCookie($cookieHeader);
    if ($auth !== null) {
        // Strict base64 decode to avoid silent false positives
        $decoded = base64_decode($auth, true);
        if ($decoded !== false) {
            $data = json_decode($decoded, true);
        } else {
            $data = null;
        }
        if (is_array($data) && isset($data['user'], $data['exp'], $data['sig'])) {
            $user = (string)$data['user'];
            // Username-Format validieren
            if (!preg_match('/^[A-Za-z0-9._-]+$/', $user)) {
                deny($logFile, 'malformed_cookie target=' . $requestUri, $ip);
            } else if ((int)$data['exp'] < time()) {
                deny($logFile, 'expired_cookie user=' . $user . ' target=' . $requestUri, $ip);
            } else {
                $userJsonPath = USERS_DIR . '/' . $user . '.json';
                try {
                    $userLock = new UserLock($user, false);
                    $userData = read_json($userJsonPath);
                    unset($userLock);
                } catch (RuntimeException $e) {
                    error_log('SimpleWebAuth: unable to lock user state: ' . $e->getMessage());
                    $userData = [];
                }
                if (auth_payload_valid($data, $userData, $secret)) {
                        $targets = array_key_exists('allowed_targets', $userData) ? $userData['allowed_targets'] : [];
                        if (!preg_match('~^/authadmin(?:/|$)~', $requestUri)
                            && !target_is_allowed($targets, $serverName, $requestUri)) {
                            $result = 'DENY';
                            deny($logFile, 'target_denied user=' . $user . ' target=' . $requestUri, $ip);
                        } elseif ($frigateMode) {
                            $role = $userData['frigate_role'] ?? 'viewer';
                            if (in_array($role, ['admin', 'viewer'], true)) {
                                $result = 'OK:' . $user . ':' . $role;
                            } else {
                                deny($logFile, 'invalid_frigate_role user=' . $user, $ip);
                            }
                        } else {
                            $result = 'OK';
                        }
                } else {
                    deny($logFile, 'invalid_auth user=' . $user . ' target=' . $requestUri, $ip);
                }
            }
        } else {
            deny($logFile, 'malformed_cookie target=' . $requestUri, $ip);
        }
    }

    # test
    #deny($logFile, 'test_log_entry; result=' . $result . '; target=' . $requestUri . '; line=' . $line, $ip);

    echo $result, "\n";
    @ob_flush();
    flush();
}


/*
* Testaufruf-Beispiel (auf Kommandozeile):
apachectl -t
apachectl -k graceful

AUTH=$(php -r '$s=trim(file_get_contents("/var/www/SimpleWebAuth/config/secret.key")); $p=["user"=>"testuser","exp"=>time()+300]; $p["sig"]=hash_hmac("sha256",$p["user"]."|".$p["exp"],$s); echo base64_encode(json_encode($p));')
echo "AUTH=$AUTH|127.0.0.1||/fhem|www.example.com" | /usr/bin/php /var/www/SimpleWebAuth/validate_auth.php
*/