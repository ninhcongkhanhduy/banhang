<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

yeu_cau_dang_nhap();

$tpl = new XTemplate(__DIR__ . '/giao_dien/don_hang.html');
$tpl->assign('BASE_URL', BASE_URL);

if (isset($_GET['id'])) {
    $order_id = (int)$_GET['id'];
    if (SECURITY_MODE === 'vulnerable') {
        $stmt = $pdo->prepare("SELECT d.*, s.ten_sp, u.ten_dang_nhap FROM don_hang d JOIN san_pham s ON d.san_pham_id = s.id JOIN nguoi_dung u ON d.nguoi_dung_id = u.id WHERE d.id = ?");
        $stmt->execute([$order_id]);
    } else {
        $stmt = $pdo->prepare("SELECT d.*, s.ten_sp, u.ten_dang_nhap FROM don_hang d JOIN san_pham s ON d.san_pham_id = s.id JOIN nguoi_dung u ON d.nguoi_dung_id = u.id WHERE d.id = ? AND d.nguoi_dung_id = ?");
        $stmt->execute([$order_id, $_SESSION['user_id']]);
    }
    $don = $stmt->fetch();

    if (!$don) {
        http_response_code(403);
        $tpl->parse('LOI_403', ['ERR_403' => '403 Forbidden: Đơn hàng không tồn tại hoặc bạn không có quyền truy cập.']);
    } else {
        $tpl->parse('CHI_TIET', [
            'ID'              => (int)$don['id'],
            'TEN_DANG_NHAP'   => $don['ten_dang_nhap'],
            'TEN_SP'          => $don['ten_sp'],
            'TONG_TIEN_FMT'   => number_format((float)$don['tong_tien']),
            'SDT_GIAI_MA'     => giai_ma_du_lieu($don['sdt_mahoa'], 'sdt'),
            'DIA_CHI_GIAI_MA' => giai_ma_du_lieu($don['dia_chi_mahoa'], 'dia_chi'),
            'CCCD_GIAI_MA'    => giai_ma_du_lieu($don['cccd_mahoa'], 'cccd'),
            'SDT_MAHOC'       => $don['sdt_mahoa'],
            'CCCD_MAHOC'      => $don['cccd_mahoa']
        ]);
    }
} else {
    $stmt = $pdo->prepare("SELECT d.id, s.ten_sp, d.tong_tien, d.ngay_tao FROM don_hang d JOIN san_pham s ON d.san_pham_id = s.id WHERE d.nguoi_dung_id = ? ORDER BY d.id DESC");
    $stmt->execute([$_SESSION['user_id']]);
    $list = $stmt->fetchAll();

    foreach ($list as $row) {
        $tpl->parse('DON_ROW', [
            'ID'            => (int)$row['id'],
            'TEN_SP'        => $row['ten_sp'],
            'TONG_TIEN_FMT' => number_format((float)$row['tong_tien']),
            'NGAY_TAO'      => $row['ngay_tao']
        ]);
    }
    $tpl->parse('DANH_SACH');
}

hien_thi_trang('Quản lý đơn hàng', $tpl);