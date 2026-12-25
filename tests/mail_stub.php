<?php
namespace PHPMailer\PHPMailer;

class PHPMailer {
    public $Host = '';
    public $Port = 0;
    public $SMTPSecure = '';
    public $SMTPAuth = false;
    public $Username = '';
    public $Password = '';
    public $CharSet = '';
    public $Subject = '';
    public $Body = '';
    public $AltBody = '';
    private $to = '';

    public function __construct($exceptions = false) {}
    public function isSMTP() {}
    public function isHTML($html) {}
    public function setFrom($address, $name) {}
    public function addAddress($address) { $this->to = $address; }
    public function send() {
        if ($this->Host === 'fail.test') throw new \RuntimeException('Simulated mail failure');
        file_put_contents(__DIR__ . '/mail.json', json_encode([
            'to' => $this->to,
            'subject' => $this->Subject,
            'body' => $this->Body,
            'alt_body' => $this->AltBody,
        ]));
        return true;
    }
}
