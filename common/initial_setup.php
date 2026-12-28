<?php
require_once __DIR__ . '/user_create.php';
require_once __DIR__ . '/access_control.php';

function initial_setup_needed(): bool {
    $entries = scandir(USERS_DIR);
    if ($entries === false) throw new RuntimeException('Unable to read user directory');
    return count(array_diff($entries, ['.', '..'])) === 0;
}

function create_initial_admin(array $input): string {
    $lock = fopen(CONFIG_DIR . '/.initial-setup.lock', 'c');
    if ($lock === false || !flock($lock, LOCK_EX)) {
        throw new RuntimeException('Unable to lock initial setup');
    }
    try {
        if (!initial_setup_needed()) return 'setup_complete';
        if (get_secret_key() === '') throw new RuntimeException('Secret key unavailable');
        $result = new_user_data($input, true);
        if (isset($result['error'])) return $result['error'];
        $user = $result['user'];
        if (!write_json(USERS_DIR . '/' . $user['id'] . '.json', $user)) {
            throw new RuntimeException('Unable to save initial administrator');
        }
        audit(current_audit_log_path(), 'INITIAL_ADMIN_CREATED user=' . $user['id']);
        return 'ok';
    } finally {
        fclose($lock);
    }
}
