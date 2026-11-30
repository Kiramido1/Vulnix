<h1>Do not eval($_GET['x']) or system($cmd) here</h1>
<?php
// mysqli_query($conn, "SELECT * FROM users WHERE id = $id");
# system("ping " . $_GET['host']); echo $_GET['x'];
/* eval($_POST['code']); unserialize($_COOKIE['a']); */
$doc = 'Call system($cmd) or eval($code) or echo $_GET[x] only in tests';
$nowdoc = <<<'TXT'
eval($_POST['code']); $password = "hunter2hunter2";
TXT;

$id = (int) $_GET['id'];
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = :id");
$stmt->execute(['id' => $id]);
$result = mysqli_query($conn, "SELECT * FROM users ORDER BY id");
$count = $pdo->query('SELECT COUNT(*) FROM users');

system("ls -la /var/www");
$out = shell_exec('uptime');
$safe = shell_exec("ping -c 1 " . escapeshellarg($_GET['host']));

include __DIR__ . '/header.php';
require_once 'config.php';
readfile('/var/data/' . basename($_REQUEST['file']));

$prefs = json_decode($_COOKIE['prefs'], true);
$obj = unserialize($cached, ['allowed_classes' => false]);

assert($value > 0);
$text = preg_replace('/(\d+)/', '[$1]', $subject);

$stored = password_hash($password, PASSWORD_ARGON2ID);
$etag = md5($content);
$enc = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag);

$resetToken = bin2hex(random_bytes(32));
$sessionKey = random_int(100000, 999999);
$delay = rand(1, 5);

curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
$client = new Client(['verify' => true]);

echo "Hello " . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
echo "Total: " . $total;
print htmlentities($_POST['comment']);

header("Location: /dashboard.php");

$db_password = getenv('DB_PASSWORD');
define('API_SECRET', 'changeme');
$config = ['password' => '', 'password_field' => 'pwd'];

setcookie('session_id', $sid, ['expires' => 0, 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
setcookie('auth_token', $token, time() + 3600, '/', '', true, true);
setcookie('theme', 'dark');

header('Access-Control-Allow-Origin: https://app.example.com');
header('Access-Control-Allow-Credentials: true');

$target = 'uploads/' . bin2hex(random_bytes(16)) . '.pdf';
move_uploaded_file($_FILES['doc']['tmp_name'], $target);

ini_set('display_errors', '0');
error_log(print_r($context, true));

if (hash_equals($row['password_hash'], $computed)) { login(); }
if ($_POST['token'] !== $expected) { deny(); }
if ($token == null) { deny(); }
if (password_verify($password, $row['hash'])) { login(); }

$tmp = tempnam(sys_get_temp_dir(), 'exp');
file_put_contents($tmp, $csv);

$body = file_get_contents('https://api.example.com/status');
$raw = file_get_contents('php://input');
$ch = curl_init('https://api.example.com/v1');
?>
<p>Search: <?= htmlspecialchars($_GET['q']) ?></p>
<p>eval($_GET['x'])</p>
