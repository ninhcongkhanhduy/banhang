<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

$err = '';
$qr_data = null;
// BẢN LỖI: ai mở ?vaitro=admin cũng tự tạo được admin. BẢN VÁ: máy chủ luôn gán vai trò user.
$cho_phep_chon_vai_tro = SECURITY_MODE === 'vulnerable' && (isset($_GET['vaitro']) && $_GET['vaitro'] === 'admin');

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    kiem_tra_csrf();
    $user = trim($_POST['ten_dang_nhap'] ?? '');
    $pass = $_POST['mat_khau'] ?? '';

    // Chỉ cho phép gán quyền admin khi truy cập đúng link ?vaitro=admin
    if ($cho_phep_chon_vai_tro && ($_POST['vai_tro'] ?? 'user') === 'admin') {
        $role = 'admin';
    } else {
        $role = 'user';
    }

    if (strlen($user) < 3 || strlen($pass) < 6) {
        $err = 'Tên đăng nhập tối thiểu 3 ký tự và mật khẩu tối thiểu 6 ký tự.';
    } else {
        $hash = bam_mat_khau($pass);
        $secret = tao_totp_secret();
        try {
            $stmt = $pdo->prepare("INSERT INTO nguoi_dung (ten_dang_nhap, mat_khau_hash, totp_secret, vai_tro) VALUES (?, ?, ?, ?)");
            $stmt->execute([$user, $hash, $secret, $role]);
            $otpauth = "otpauth://totp/DuyiTek:" . rawurlencode($user) . "?secret=" . $secret . "&issuer=DuyiTek";
            $qr_data = [
                'secret' => $secret,
                'qr'     => $otpauth, // vẽ bằng giao_dien/qr.js, không gửi khóa TOTP ra trang ngoài
                'hash'   => $hash
            ];
        } catch (PDOException $e) {
            $err = 'Tên đăng nhập đã tồn tại.';
        }
    }
}

$tpl = new XTemplate(__DIR__ . '/giao_dien/dang_ky.html');
$tpl->assign('BASE_URL', BASE_URL);
$tpl->assign('CSRF_TOKEN', csrf_token());

if ($err !== '') {
    $tpl->parse('LOI', ['ERR' => $err]);
}

if ($qr_data) {
    $tpl->assignRaw('QR_NOI_DUNG', htmlspecialchars($qr_data['qr'], ENT_QUOTES, 'UTF-8'));
    $tpl->parse('QR_TOTP', [
        'SECRET' => $qr_data['secret'],
        'HASH'   => $qr_data['hash']
    ]);
} else {
    if ($cho_phep_chon_vai_tro) {
        $tpl->parse('CHON_VAI_TRO');
    }
    $tpl->parse('FORM_DANG_KY');
}

hien_thi_trang('Đăng ký tài khoản', $tpl);