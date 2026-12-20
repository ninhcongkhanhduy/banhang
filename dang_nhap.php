<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

$err = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    kiem_tra_csrf();
    $user = trim($_POST['ten_dang_nhap'] ?? '');
    $pass = $_POST['mat_khau'] ?? '';
    $totp = trim($_POST['totp'] ?? '');

    $ip   = $_SERVER['REMOTE_ADDR'] ?? '';

    $stmt = $pdo->prepare("SELECT * FROM nguoi_dung WHERE ten_dang_nhap = ?");
    $stmt->execute([$user]);
    $u = $stmt->fetch();

    if (bi_khoa_dang_nhap($pdo, $ip)) {
        http_response_code(429);
        $err = 'Bạn đã đăng nhập sai quá nhiều lần. Vui lòng thử lại sau 5 phút.';
    } elseif ($u && password_verify($pass, $u['mat_khau_hash'])) {
        if (xac_thuc_totp($u['totp_secret'], $totp)) {
            if (SECURITY_MODE === 'secure') {
                session_regenerate_id(true);
                xoa_dang_nhap_sai($pdo, $ip);
            }
            $_SESSION['user_id'] = $u['id'];
            $_SESSION['ten_dang_nhap'] = $u['ten_dang_nhap'];
            $_SESSION['vai_tro'] = $u['vai_tro'];
            header('Location: ' . BASE_URL . '/index.php');
            exit();
        }
        ghi_dang_nhap_sai($pdo, $ip);
        $err = 'Mã TOTP 6 số không chính xác.';
    } else {
        ghi_dang_nhap_sai($pdo, $ip);
        $err = 'Sai tên đăng nhập hoặc mật khẩu.';
    }
    // BẢN VÁ: một thông báo chung, không cho biết sai ở mật khẩu hay ở mã TOTP
    if (SECURITY_MODE === 'secure' && http_response_code() !== 429) {
        $err = 'Sai tên đăng nhập, mật khẩu hoặc mã TOTP.';
    }
}

$tpl = new XTemplate(__DIR__ . '/giao_dien/dang_nhap.html');
$tpl->assign('CSRF_TOKEN', csrf_token());
if ($err !== '') {
    $tpl->parse('LOI', ['ERR' => $err]);
}

hien_thi_trang('Đăng nhập', $tpl);