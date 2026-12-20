<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

$q = $_GET['q'] ?? '';
$loai = $_GET['loai'] ?? '';

if (SECURITY_MODE === 'vulnerable') {
    $sql = "SELECT * FROM san_pham WHERE ten_sp LIKE '%$q%'";
    if ($loai !== '') $sql .= " AND loai = '$loai'";
    try {
        $san_phams = $pdo->query($sql)->fetchAll();
    } catch (PDOException $e) {
        http_response_code(500);
        die('Lỗi SQL: ' . $e->getMessage() . ' | ' . $sql); // BẢN LỖI: lộ câu lệnh SQL
    }
} else {
    $sql = "SELECT * FROM san_pham WHERE ten_sp LIKE ?";
    $params = ['%' . $q . '%'];
    if ($loai !== '') {
        $sql .= " AND loai = ?";
        $params[] = $loai;
    }
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    $san_phams = $stmt->fetchAll();
}

$tpl = new XTemplate(__DIR__ . '/giao_dien/index.html');
$tpl->assign('BASE_URL', BASE_URL);
$tpl->assign('Q', $q);
$tpl->assign('SEL_DT', $loai === 'DienThoai' ? 'selected' : '');
$tpl->assign('SEL_LT', $loai === 'Laptop' ? 'selected' : '');

if ($q !== '') {
    $tpl->parse('TU_KHOA_TIM');
}

foreach ($san_phams as $sp) {
    $tpl->parse('SP_ITEM', [
        'ID'       => (int)$sp['id'],
        'LOAI'     => $sp['loai'],
        'TEN_SP'   => $sp['ten_sp'],
        'CAU_HINH' => $sp['cau_hinh'],
        'MO_TA'    => $sp['mo_ta'],
        'GIA_FMT'  => number_format((float)$sp['gia']),
        'HINH_ANH' => anh_san_pham($sp['hinh_anh']),
    ]);
}

hien_thi_trang('Điện thoại & Laptop', $tpl);