<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

yeu_cau_dang_nhap();

$sp_id = (int)($_GET['sp_id'] ?? $_POST['sp_id'] ?? 0);
$stmt = $pdo->prepare("SELECT * FROM san_pham WHERE id = ?");
$stmt->execute([$sp_id]);
$sp = $stmt->fetch();
if (!$sp) die('Sản phẩm không tồn tại.');

$err = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    kiem_tra_csrf();
    if (SECURITY_MODE === 'secure') {
        if (!preg_match('/^0\d{9}$/', trim($_POST['sdt'] ?? ''))) {
            $err = 'Số điện thoại phải gồm 10 chữ số, bắt đầu bằng 0.';
        } elseif (!preg_match('/^\d{12}$/', trim($_POST['cccd'] ?? ''))) {
            $err = 'Số CCCD phải gồm đúng 12 chữ số.';
        }
    }
}
if ($_SERVER['REQUEST_METHOD'] === 'POST' && $err === '') {
    $ins = $pdo->prepare("INSERT INTO don_hang (nguoi_dung_id, san_pham_id, tong_tien, sdt_mahoa, dia_chi_mahoa, cccd_mahoa) VALUES (?, ?, ?, ?, ?, ?)");
    $ins->execute([
        $_SESSION['user_id'],
        $sp['id'],
        $sp['gia'],
        ma_hoa_du_lieu(trim($_POST['sdt'] ?? ''), 'sdt'),
        ma_hoa_du_lieu(trim($_POST['dia_chi'] ?? ''), 'dia_chi'),
        ma_hoa_du_lieu(trim($_POST['cccd'] ?? ''), 'cccd')
    ]);
    header('Location: ' . BASE_URL . '/don_hang.php?id=' . $pdo->lastInsertId());
    exit();
}

$tpl = new XTemplate(__DIR__ . '/giao_dien/thanh_toan.html');
$tpl->assign('TEN_SP', $sp['ten_sp']);
$tpl->assign('GIA_FMT', number_format((float)$sp['gia']));
$tpl->assign('CSRF_TOKEN', csrf_token());
$tpl->assign('SP_ID', (int)$sp['id']);
$tpl->assign('HINH_ANH', anh_san_pham($sp['hinh_anh']));
if ($err !== '') {
    $tpl->parse('LOI', ['ERR' => $err]);
}

hien_thi_trang('Thanh toán đơn hàng', $tpl);