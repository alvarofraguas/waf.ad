<?php
// Reachability check page. Test fixture.
$host = $_POST['host'];
$out = shell_exec("ping -c 1 " . $host);
echo htmlspecialchars($out);
