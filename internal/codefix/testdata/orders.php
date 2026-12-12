<?php
// Order lookup page. Test fixture: every credential below is made up.
define('DB_HOST', 'localhost');
define('DB_USER', 'shop');
define('DB_PASSWORD', 'fixture-Pa55-not-real');
$reports_dsn = 'mysql://report:fixture-Rep0rt-pw@db.internal.test/reports';

$db = new mysqli(DB_HOST, DB_USER, DB_PASSWORD, 'shop');
if ($db->connect_errno) {
    http_response_code(500);
    exit('database unavailable');
}

$audit_token = "fixturetoken0123456789abcdef";
$id = $_GET['id'];
$result = $db->query("SELECT id, item, total FROM orders WHERE id = " . $id);
if ($result === false) {
    http_response_code(500);
    exit('query failed');
}
while ($row = $result->fetch_assoc()) {
    echo htmlspecialchars($row['item']) . ' ' . htmlspecialchars($row['total']) . "<br>\n";
}
