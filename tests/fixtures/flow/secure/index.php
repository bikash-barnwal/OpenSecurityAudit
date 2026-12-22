<?php
$stmt = $db->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$_GET['id']]);
$page = (int) $_GET['page'];
$rows = mysqli_query($db, "SELECT * FROM users LIMIT 10 OFFSET $page");
$out = shell_exec("ping -c 1 " . escapeshellarg($_POST['host']));
$text = file_get_contents('/srv/files/' . basename($_GET['name']));
echo "<h1>Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES) . "</h1>";
$cart = json_decode($_COOKIE['cart'], true);
header("Location: /home");
