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

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    kiem_tra_csrf();
    $ins = $pdo->prepare("INSERT INTO don_hang (nguoi_dung_id, san_pham_id, tong_tien, sdt_mahoa, dia_chi_mahoa, cccd_mahoa) VALUES (?, ?, ?, ?, ?, ?)");
    $ins->execute([
        $_SESSION['user_id'],
        $sp['id'],
        $sp['gia'],
        ma_hoa_du_lieu(trim($_POST['sdt'] ?? '')),
        ma_hoa_du_lieu(trim($_POST['dia_chi'] ?? '')),
        ma_hoa_du_lieu(trim($_POST['cccd'] ?? ''))
    ]);
    header('Location: ' . BASE_URL . '/don_hang.php?id=' . $pdo->lastInsertId());
    exit();
}

$tpl = new XTemplate(__DIR__ . '/giao_dien/thanh_toan.html');
$tpl->assign('TEN_SP', $sp['ten_sp']);
$tpl->assign('GIA_FMT', number_format((float)$sp['gia']));
$tpl->assign('CSRF_TOKEN', csrf_token());
$tpl->assign('SP_ID', (int)$sp['id']);
$tpl->assign('HINH_ANH', !empty($sp['hinh_anh']) ? $sp['hinh_anh'] : 'https://placehold.co/600x400/e2e8f0/475569?text=No+Image');

hien_thi_trang('Thanh toán đơn hàng', $tpl);