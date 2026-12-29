<?php
require_once __DIR__ . '/../common/utils.php';
require_once __DIR__ . '/../common/admin_auth.php';
require_admin();
$logDir = AUDIT_DIR;
$files = glob($logDir . '/*.log');
rsort($files);

// Liste verfügbarer Tage (yyyy-mm-dd)
$days = [];
foreach ($files as $f) {
    $b = basename($f, '.log');
    if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $b)) {
        $days[] = $b;
    }
}

// Standard: jüngstes Datum
$selectedDay = $days[0] ?? null;
if (!empty($_GET['day']) && preg_match('/^\d{4}-\d{2}-\d{2}$/', $_GET['day'])) {
    if (is_file($logDir . '/' . $_GET['day'] . '.log')) {
        $selectedDay = $_GET['day'];
    }
}

$selectedContent = '';
if ($selectedDay) {
    $selFile = $logDir . '/' . $selectedDay . '.log';
    $lines = @file($selFile, FILE_IGNORE_NEW_LINES);
    if (is_array($lines)) {
        // Neueste Einträge zuerst
        $selectedContent = implode("\n", array_reverse($lines));
    }
}

$loggedUser = get_logged_user();
require_once __DIR__ . '/../common/templates.php';
render_template('admin/audit.html.twig', [
    'loggedUser' => $loggedUser, 'days' => $days, 'selectedDay' => $selectedDay,
    'selectedContent' => $selectedContent,
]);
