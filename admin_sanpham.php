<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

yeu_cau_dang_nhap();
if (($_SESSION['vai_tro'] ?? '') !== 'admin') {
    http_response_code(403);
    die('403 Forbidden: Chỉ tài khoản Admin mới có quyền truy cập.');
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    kiem_tra_csrf();
    if (isset($_POST['them_sp'])) {
        $stmt = $pdo->prepare("INSERT INTO san_pham (ten_sp, loai, gia, cau_hinh, mo_ta) VALUES (?, ?, ?, ?, ?)");
        $stmt->execute([
            $_POST['ten_sp'],
            $_POST['loai'],
            (int)$_POST['gia'],
            $_POST['cau_hinh'],
            $_POST['mo_ta']
        ]);
    } elseif (isset($_POST['xoa_id'])) {
        $stmt = $pdo->prepare("DELETE FROM san_pham WHERE id = ?");
        $stmt->execute([(int)$_POST['xoa_id']]);
    }
    header('Location: ' . BASE_URL . '/admin_sanpham.php');
    exit();
}

$san_phams = $pdo->query("SELECT * FROM san_pham ORDER BY id DESC")->fetchAll();

$tpl = new XTemplate(__DIR__ . '/giao_dien/admin_sanpham.html');
$tpl->assign('CSRF_TOKEN', csrf_token());

foreach ($san_phams as $sp) {
    $tpl->parse('SP_ROW', [
        'ID'      => (int)$sp['id'],
        'TEN_SP'  => $sp['ten_sp'],
        'LOAI'    => $sp['loai'],
        'GIA_FMT' => number_format((float)$sp['gia'])
    ]);
}

hien_thi_trang('Quản trị sản phẩm', $tpl);