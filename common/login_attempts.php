<?php

final class LoginAttempts {
    private $lock;
    private string $path;
    private array $state = ['failures' => 0, 'locked_until' => 0];

    public function __construct(string $ip) {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException('Client IP address unavailable');
        }

        $base = AUDIT_DIR . '/login-attempts-' . hash('sha256', $ip);
        $this->path = $base . '.json';
        $this->lock = fopen($base . '.lock', 'c');
        if ($this->lock === false || !flock($this->lock, LOCK_EX)) {
            throw new RuntimeException('Unable to lock login attempt state');
        }

        if (file_exists($this->path)) {
            $raw = file_get_contents($this->path);
            $state = $raw === false ? null : json_decode($raw, true);
            if (!is_array($state) || !isset($state['failures'], $state['locked_until'])
                || !is_int($state['failures']) || $state['failures'] < 0
                || !is_int($state['locked_until']) || $state['locked_until'] < 0) {
                throw new RuntimeException('Invalid login attempt state');
            }
            $this->state = $state;
        }
    }

    public function remaining(): int {
        $remaining = $this->state['locked_until'] - time();
        if ($this->state['locked_until'] > 0 && $remaining <= 0) {
            $this->state = ['failures' => 0, 'locked_until' => 0];
        }
        return max(0, $remaining);
    }

    public function recordFailure(): int {
        $this->remaining();
        $this->state['failures']++;
        if ($this->state['failures'] >= 5) {
            $this->state['locked_until'] = time() + 300;
        }
        $this->save();
        return $this->remaining();
    }

    public function reset(): void {
        if (file_exists($this->path) && !unlink($this->path)) {
            throw new RuntimeException('Unable to clear login attempt state');
        }
    }

    private function save(): void {
        $temp = tempnam(AUDIT_DIR, 'login-attempts-');
        if ($temp === false) {
            throw new RuntimeException('Unable to create login attempt state');
        }
        try {
            $data = json_encode($this->state, JSON_THROW_ON_ERROR);
            if (file_put_contents($temp, $data) !== strlen($data) || !rename($temp, $this->path)) {
                throw new RuntimeException('Unable to write login attempt state');
            }
        } finally {
            if (file_exists($temp) && !unlink($temp)) {
                error_log('SimpleWebAuth: unable to remove temporary login attempt state');
            }
        }
    }

    public function __destruct() {
        if (is_resource($this->lock)) {
            fclose($this->lock);
        }
    }
}
