<?php
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
$rows = $pdo->query("SELECT * FROM users WHERE name = '" . $name . "'");

system("ping -c 1 " . $_GET['host']);
$out = shell_exec("ls " . $dir);
$listing = `ls -la $dir`;

include $_GET['page'] . '.php';
readfile('/var/data/' . $_REQUEST['file']);

$prefs = unserialize($_COOKIE['prefs']);

eval($_POST['code']);
assert("is_numeric($value)");
$fn = create_function('$a', 'return $a * 2;');
$text = preg_replace('/(.*)/e', 'strtoupper("\\1")', $subject);

$stored = md5($password);
$enc = openssl_encrypt($data, 'des-ecb', $key);

$resetToken = mt_rand();
$sessionKey = rand(100000, 999999);

curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 0);
$client = new Client(['verify' => false]);

echo "Hello " . $_GET['name'];
print $_POST['comment'];

header("Location: " . $_GET['next']);

$db_password = "Tr0ub4dor&3Horse";
define('API_SECRET', 'f3a9c1d2e4b5a6978877');
$config = ['password' => 'Pr0dPassw0rd!'];

setcookie('session_id', $sid);
setcookie('auth_token', $token, time() + 3600, '/', '', false, true);

header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Credentials: true');
header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);

move_uploaded_file($_FILES['doc']['tmp_name'], 'uploads/' . $_FILES['doc']['name']);

ini_set('display_errors', 1);
var_dump($_REQUEST);

if ($password == $row['password']) { login(); }
if ($_POST['token'] != $expected) { deny(); }

file_put_contents('/tmp/export.csv', $csv);

$body = file_get_contents($_GET['url']);
$ch = curl_init($_POST['endpoint']);
curl_setopt($ch, CURLOPT_URL, $_GET['target']);
?>
<p>Search: <?= $_GET['q'] ?></p>
