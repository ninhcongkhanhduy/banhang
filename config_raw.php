<?php
// TỆP MẪU: chép thành config.php rồi điền thông tin CSDL.
require_once __DIR__ . '/bao_mat.php';

// Công tắc chế độ: CHE_DO=vulnerable -> bản chưa vá; mặc định -> bản đã vá
define('SECURITY_MODE', trim((string)getenv('CHE_DO')) === 'vulnerable' ? 'vulnerable' : 'secure');
// Trên máy chủ: /banhang. Chạy bằng router.php (php -S) thì web nằm ở thư mục gốc.
define('BASE_URL', PHP_SAPI === 'cli-server' ? '' : '/banhang');

// Máy cá nhân không có chứng chỉ nên không ép HTTPS
$la_cuc_bo = PHP_SAPI === 'cli'
    || in_array(preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? ''), ['localhost', '127.0.0.1'], true);

$is_https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['SERVER_PORT'] ?? '') === '443')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

if (SECURITY_MODE === 'secure' && !$is_https && !$la_cuc_bo) {
    header('Location: https://' . $_SERVER['HTTP_HOST'] . $_SERVER['REQUEST_URI'], true, 301);
    exit();
}

if (SECURITY_MODE === 'secure' && PHP_SAPI !== 'cli') {
    ini_set('session.use_strict_mode', '1'); // từ chối mã phiên do kẻ tấn công tự đặt
    if ($la_cuc_bo) {
        session_name('PHPSESSID_SECURE');    // hai bản chạy trên cùng localhost không dùng chung cookie
    }
    session_set_cookie_params([
        'lifetime' => 3600,
        'path'     => BASE_URL . '/',
        'domain'   => '',
        'secure'   => true,
        'httponly' => true,
        'samesite' => 'Strict'
    ]);
    gui_header_bao_mat();
}

if (PHP_SAPI !== 'cli') {
    session_start();
}

// Điền thông tin CSDL vào config.php (tệp này không đưa lên git)
$db_host = '127.0.0.1';
$db_name = 'banhang';
$db_user = 'root';
$db_pass = '';

try {
    $pdo = new PDO(
        "mysql:host=$db_host;dbname=$db_name;charset=utf8mb4",
        $db_user,
        $db_pass,
        [
            PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES   => false
        ]
    );
} catch (PDOException $e) {
    http_response_code(500);
    if (SECURITY_MODE === 'vulnerable' || PHP_SAPI === 'cli') {
        die("Loi ket noi CSDL: " . htmlspecialchars($e->getMessage(), ENT_QUOTES, 'UTF-8') . "\n");
    }
    error_log('Loi ket noi CSDL: ' . $e->getMessage());
    die('He thong dang ban, vui long thu lai sau.');
}

// Khóa AES-256 (64 ký tự hex) nằm trong tệp riêng, không đưa lên git.
// Trên máy chủ nên đặt ngoài thư mục web bằng biến môi trường AES_KEY_FILE.
$tep_khoa = getenv('AES_KEY_FILE') ?: __DIR__ . '/du_lieu/aes_master.key';
$khoa_hex = is_file($tep_khoa) ? trim((string)file_get_contents($tep_khoa)) : '';
if (!preg_match('/^[0-9a-fA-F]{64}$/', $khoa_hex)) {
    http_response_code(500);
    die("Chua co khoa AES. Xem README.md.\n");
}
define('AES_MASTER_KEY', hex2bin($khoa_hex));
