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

    $stmt = $pdo->prepare("SELECT * FROM nguoi_dung WHERE ten_dang_nhap = ?");
    $stmt->execute([$user]);
    $u = $stmt->fetch();

    if ($u && password_verify($pass, $u['mat_khau_hash'])) {
        if (xac_thuc_totp($u['totp_secret'], $totp)) {
            if (SECURITY_MODE === 'secure') {
                session_regenerate_id(true);
            }
            $_SESSION['user_id'] = $u['id'];
            $_SESSION['ten_dang_nhap'] = $u['ten_dang_nhap'];
            $_SESSION['vai_tro'] = $u['vai_tro'];
            header('Location: ' . BASE_URL . '/index.php');
            exit();
        }
        $err = 'Mã TOTP 6 số không chính xác.';
    } else {
        $err = 'Sai tên đăng nhập hoặc mật khẩu.';
    }
}

$tpl = new XTemplate(__DIR__ . '/giao_dien/dang_nhap.html');
$tpl->assign('CSRF_TOKEN', csrf_token());
if ($err !== '') {
    $tpl->parse('LOI', ['ERR' => $err]);
}

hien_thi_trang('Đăng nhập', $tpl);