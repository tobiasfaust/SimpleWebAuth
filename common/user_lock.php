<?php
require_once __DIR__ . '/utils.php';

function user_lock_slot(string $username): string {
    if (!preg_match('/^[A-Za-z0-9._-]+$/D', $username)) {
        throw new RuntimeException('Invalid user identifier');
    }
    return substr(hash('sha256', $username), 0, 2);
}

final class UserLock {
    private $lock;

    public function __construct(string $username, bool $exclusive = true) {
        $path = AUDIT_DIR . '/user-' . user_lock_slot($username) . '.lock';
        $this->lock = fopen($path, 'c');
        if ($this->lock === false || !flock($this->lock, $exclusive ? LOCK_EX : LOCK_SH)) {
            throw new RuntimeException('Unable to lock user state');
        }
    }

    public function __destruct() {
        if (is_resource($this->lock)) fclose($this->lock);
    }
}
