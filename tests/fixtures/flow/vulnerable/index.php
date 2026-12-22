<?php
$id = $_GET['id'];
$result = mysqli_query($db, "SELECT * FROM users WHERE id = $id"); // expect: inj.sql
$out = shell_exec("ping -c 1 " . $_POST['host']); // expect: inj.cmd
include($_GET['page'] . '.php'); // expect: inj.code
$text = file_get_contents('/srv/files/' . $_GET['name']); // expect: inj.path
curl_setopt($ch, CURLOPT_URL, $_GET['url']); // expect: inj.ssrf
echo "<h1>Hello " . $_GET['name'] . "</h1>"; // expect: inj.xss
$cart = unserialize($_COOKIE['cart']); // expect: inj.deser
header("Location: " . $_GET['next']); // expect: inj.redirect
