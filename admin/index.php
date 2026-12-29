<?php
require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/access_control.php';
require_local_access();
// Logout-Handler
if (isset($_GET['logout'])) {
	setcookie('AUTH', '', [
		'expires' => time() - 3600,
		'path' => '/',
		'secure' => true,
		'httponly' => true,
		'samesite' => 'Strict'
	]);
	header('Location: /authadmin');
	exit;
}
require_once __DIR__ . '/../common/admin_auth.php';
$loggedUser = require_admin();
require_once __DIR__ . '/../common/templates.php';
render_template('admin/index.html.twig', ['loggedUser' => $loggedUser]);
