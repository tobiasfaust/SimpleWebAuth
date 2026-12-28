<?php
require_once $fixture . '/common/target_access.php';

testCase('Target validation and URL prefix boundaries', function (): void {
    equals(['www.example.test/fhem', 'frigate.example.test/'],
        normalize_targets("WWW.Example.Test/fhem/\r\nfrigate.example.test/\nwww.example.test/fhem"),
        'Normalize domain and trailing slash');
    foreach (['https://example.test/fhem', 'example.test:443/', '*.example.test/', 'example.test/a/../b',
        'example.test/a?x=1', 'example.test/%2f', 'example.test//a'] as $input) {
        try {
            normalize_targets($input);
            throw new RuntimeException('Invalid target accepted: ' . $input);
        } catch (InvalidArgumentException $expected) {
        }
    }
    $targets = ['example.test/fhem', 'frigate.example.test/'];
    expect(target_is_allowed($targets, 'example.test', '/fhem'), 'Exact path');
    expect(target_is_allowed($targets, 'example.test', '/fhem/page'), 'Child path');
    expect(!target_is_allowed($targets, 'example.test', '/fhemother'), 'Path boundary');
    expect(!target_is_allowed($targets, 'other.example.test', '/fhem'), 'Domain boundary');
    expect(target_is_allowed($targets, 'frigate.example.test', '/anything'), 'Root grant');
    expect(!target_is_allowed($targets, 'example.test', '/fhem%2fother'), 'Encoded slash denied');
    expect(!target_is_allowed($targets, 'example.test', '/fhem/../private'), 'Dot segment denied');
});

testCase('Target permission management is validated and preserves user state', function (): void {
    global $fixture, $testSecret;
    $userFile = $fixture . '/config/users/alice.json';
    $user = readData($userFile);
    $user['passkeys'] = [['id' => 'keep']];
    writeData($userFile, $user);
    $post = ['action' => 'set_allowed_targets', 'username' => 'alice', 'targets' => "EXAMPLE.test/fhem/\nfrigate.example.test/"];
    equals(403, api($post + ['csrf' => 'bad'])['status'], 'CSRF denied');
    equals(403, request('/admin/users.php', $post, signedCookie('alice', time() + 300, $testSecret))['status'], 'Non-admin denied');
    equals(400, api(array_merge($post, ['targets' => 'https://example.test/']))['status'], 'Invalid target rejected');
    expect(!array_key_exists('allowed_targets', readData($userFile)), 'Invalid change not persisted');
    $result = api($post);
    expect($result['json']['ok'], 'Grant succeeds');
    equals(['example.test/fhem', 'frigate.example.test/'], readData($userFile)['allowed_targets'], 'Targets saved');
    equals([['id' => 'keep']], readData($userFile)['passkeys'], 'Existing data preserved');
    $page = request('/admin/users.php');
    expect(str_contains($page['body'], "example.test/fhem\nfrigate.example.test/</textarea>"), 'Saved targets displayed');
    $corrupt = readData($userFile);
    $corrupt['allowed_targets'] = null;
    writeData($userFile, $corrupt);
    expect(str_contains(request('/admin/users.php')['body'], 'Fehlerhafte Freigaben bitte ersetzen'), 'Damaged targets reported');
    expect(api(array_merge($post, ['targets' => '']))['json']['ok'], 'Clearing succeeds');
    equals([], readData($userFile)['allowed_targets'], 'All permissions removed');
});

testCase('Validator denies by default and enforces target changes immediately', function (): void {
    global $fixture, $testSecret;
    $cookie = signedCookie('alice', time() + 300, $testSecret);
    equals('DENY', validateCookie($cookie, false, '/fhem', 'example.test'), 'Existing user denied by default');
    equals('OK', validateCookie($cookie), 'Admin authentication is independent of targets');
    $userFile = $fixture . '/config/users/alice.json';
    $user = readData($userFile);
    $user['allowed_targets'] = ['example.test/fhem'];
    $user['frigate_role'] = 'admin';
    writeData($userFile, $user);
    equals('OK', validateCookie($cookie, false, '/fhem/page', 'example.test'), 'Allowed target');
    equals('OK:alice:admin', validateCookie($cookie, true, '/fhem/page', 'example.test'), 'Frigate role preserved');
    equals('DENY', validateCookie($cookie, true, '/other', 'example.test'), 'Frigate target denied');
    equals('DENY', validateCookie($cookie, false, '/fhem', ''), 'Missing host denied');
    $user['allowed_targets'] = [];
    writeData($userFile, $user);
    equals('DENY', validateCookie($cookie, false, '/fhem', 'example.test'), 'Revocation immediate');
    equals('BAD', validateCookie(signedCookie('alice', time() + 300, 'wrong'), false, '/fhem', 'example.test'), 'Bad cookie');
});

testCase('Apache shows the forbidden page for disallowed URLs', function (): void {
    global $fixture, $testSecret;
    $socket = stream_socket_server('tcp://127.0.0.1:0', $errno, $error);
    if (!$socket) throw new RuntimeException('Cannot allocate Apache port');
    $address = stream_socket_get_name($socket, false);
    fclose($socket);
    $port = (int)substr(strrchr($address, ':'), 1);
    mkdir($fixture . '/site');
    mkdir($fixture . '/site/fhem');
    file_put_contents($fixture . '/site/index.html', 'root content');
    file_put_contents($fixture . '/site/fhem/index.html', 'fhem content');
    $phpModules = glob('/usr/lib/apache2/modules/libphp*.so');
    if (!$phpModules) throw new RuntimeException('Apache PHP module is unavailable');
    $config = <<<'CONF'
ServerRoot "/etc/apache2"
Listen 127.0.0.1:@PORT@
PidFile "@FIXTURE@/apache.pid"
ErrorLog "@FIXTURE@/apache-error.log"
LoadModule mpm_prefork_module /usr/lib/apache2/modules/mod_mpm_prefork.so
LoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so
LoadModule alias_module /usr/lib/apache2/modules/mod_alias.so
LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so
LoadModule mime_module /usr/lib/apache2/modules/mod_mime.so
LoadModule php_module @PHP_MODULE@
TypesConfig /etc/mime.types
AddHandler application/x-httpd-php .php
ServerName example.test
<VirtualHost 127.0.0.1:@PORT@>
    ServerName example.test
    UseCanonicalName On
    DocumentRoot "@FIXTURE@/site"
    ErrorDocument 403 /auth/forbidden.php
    Alias /auth "@FIXTURE@/public/"
    <Directory "@FIXTURE@/site">
        Require all granted
    </Directory>
    <Directory "@FIXTURE@/public">
        Require all granted
    </Directory>
    RewriteMap authcheck "prg:/usr/bin/php @FIXTURE@/validate_auth.php"
    RewriteEngine On
    RewriteCond %{REQUEST_URI} !^/auth(/|$)
    RewriteRule ^ - [E=MAPKEY:%{HTTP:Cookie}|%{REMOTE_ADDR}|%{HTTP:X-Forwarded-For}|%{REQUEST_URI}|%{SERVER_NAME}]
    RewriteCond %{REQUEST_URI} !^/auth(/|$)
    RewriteRule ^ - [E=AUTHRES:${authcheck:%{ENV:MAPKEY}}]
    RewriteCond %{REQUEST_URI} !^/auth(/|$)
    RewriteCond %{ENV:AUTHRES} =DENY
    RewriteRule ^ - [F,END]
    RewriteCond %{REQUEST_URI} !^/auth(/|$)
    RewriteCond %{ENV:AUTHRES} !^OK$
    RewriteRule ^ /auth/check.php?return=%{REQUEST_URI} [R=302,L,NE]
    RewriteRule ^/go$ /fhem/index.html [L]
</VirtualHost>
CONF;
    file_put_contents($fixture . '/apache.conf', strtr($config, [
        '@FIXTURE@' => $fixture, '@PORT@' => (string)$port, '@PHP_MODULE@' => $phpModules[0],
    ]));
    $process = proc_open(['/usr/bin/setsid', '/usr/sbin/apache2', '-f', $fixture . '/apache.conf', '-DFOREGROUND'], [
        0 => ['file', '/dev/null', 'r'], 1 => ['file', $fixture . '/apache-stdout.log', 'a'],
        2 => ['file', $fixture . '/apache-stderr.log', 'a'],
    ], $pipes);
    if (!is_resource($process)) throw new RuntimeException('Cannot start isolated Apache');
    try {
        $ready = false;
        for ($i = 0; $i < 100; $i++) {
            $probe = @stream_socket_client('tcp://' . $address, $errno, $error, 0.1);
            if ($probe) { fclose($probe); $ready = true; break; }
            usleep(100000);
        }
        if (!$ready) throw new RuntimeException('Isolated Apache did not start: ' . file_get_contents($fixture . '/apache-stderr.log'));
        $cookie = signedCookie('alice', time() + 300, $testSecret);
        $get = static function (string $path, string $cookie) use ($address): array {
            $context = stream_context_create(['http' => ['ignore_errors' => true, 'follow_location' => 0,
                'timeout' => 5, 'header' => "Host: example.test:18443\r\nCookie: $cookie\r\nConnection: close\r\n"]]);
            $body = file_get_contents('http://' . $address . $path, false, $context);
            if ($body === false || !preg_match('/^HTTP\/\S+ (\d+)/', $http_response_header[0] ?? '', $match)) {
                throw new RuntimeException('Apache request failed');
            }
            return ['status' => (int)$match[1], 'body' => $body];
        };
        equals(302, $get('/fhem/index.html', '')['status'], 'Anonymous user redirected to login');
        $denied = $get('/fhem/index.html', $cookie);
        equals(403, $denied['status'], 'Existing user denied by default');
        expect(str_contains($denied['body'], 'Zugriff verboten'), 'Reusable forbidden page shown');
        $userFile = $fixture . '/config/users/alice.json';
        $user = readData($userFile);
        $user['allowed_targets'] = ['example.test/fhem'];
        writeData($userFile, $user);
        equals(200, $get('/fhem/index.html', $cookie)['status'], 'Granted URL accessible');
        equals(403, $get('/index.html', $cookie)['status'], 'Other URL remains restricted');
        equals(403, $get('/go', $cookie)['status'], 'Unlisted rewritten URL denied');
        $user['allowed_targets'] = ['example.test/'];
        writeData($userFile, $user);
        equals(200, $get('/index.html', $cookie)['status'], 'Root grant accessible');
        equals(200, $get('/go', $cookie)['status'], 'Root grant includes rewritten URLs');
        $user['allowed_targets'] = [];
        writeData($userFile, $user);
        equals(403, $get('/fhem/index.html', $cookie)['status'], 'Revocation takes effect immediately');
    } finally {
        proc_terminate($process);
        proc_close($process);
    }
});
