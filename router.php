<?php
// Bộ định tuyến cho máy chủ tích hợp của PHP:
//   $env:CHE_DO="secure"; php -S localhost:8002 router.php
// Trên máy cá nhân, tệp này đóng vai trò của Nginx (xem cau_hinh/nginx_banhang.conf):
// chặn tệp ẩn và thư mục dữ liệu, cấm chạy PHP trong thư mục ảnh, gắn header bảo mật cho tệp tĩnh.
// Ở bản chưa vá, mọi tệp đều được phục vụ nguyên trạng (kể cả du_lieu/aes_master.key).

$duong_dan = rawurldecode((string) (parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/'));
$an_toan = trim((string) getenv('CHE_DO')) !== 'vulnerable';

if (!$an_toan) {
    return false;                          // để máy chủ tích hợp tự xử lý như bình thường
}

function tra_loi_loi(int $ma, string $noi_dung): bool
{
    http_response_code($ma);
    header('Content-Type: text/plain; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    echo $noi_dung;
    return true;
}

// Quy về đường dẫn thật trên đĩa để không lách được bằng "..", dấu \ hoặc chữ hoa, chữ thường
$goc = (string) realpath(__DIR__);
$tep = realpath(__DIR__ . $duong_dan);
if ($tep !== false && strpos($tep, $goc . DIRECTORY_SEPARATOR) === 0) {
    $duong_dan = '/' . str_replace(DIRECTORY_SEPARATOR, '/', substr($tep, strlen($goc) + 1));
}

// Chặn tệp/thư mục ẩn (.git, .env...), dữ liệu, công cụ, cấu hình và tệp thư viện
if (preg_match('#/\.#', $duong_dan)
    || preg_match('#^/(du_lieu|cong_cu|cau_hinh|tan_cong)(/|$)#i', $duong_dan)
    || preg_match('#^/(bao_mat|config|config_raw|router|xtemplate\.class)\.php$#i', $duong_dan)
    || preg_match('#^/giao_dien/.*\.(php|html)$#i', $duong_dan)) {
    return tra_loi_loi(404, '404 Not Found');
}

// Cấm thực thi mã trong thư mục ảnh tải lên
if (preg_match('#^/anh/.*\.(php\d?|phtml|phar|phps)$#i', $duong_dan)) {
    return tra_loi_loi(403, '403 Forbidden');
}

// Tệp tĩnh: tự trả về kèm header bảo mật (tương đương add_header ... always của Nginx)
if ($tep !== false && is_file($tep) && strpos($tep, $goc . DIRECTORY_SEPARATOR) === 0
    && !preg_match('/\.php$/i', $tep)) {
    $kieu = [
        'css'  => 'text/css; charset=utf-8',
        'js'   => 'application/javascript; charset=utf-8',
        'png'  => 'image/png',
        'jpg'  => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'webp' => 'image/webp',
        'gif'  => 'image/gif',
        'svg'  => 'image/svg+xml',
        'ico'  => 'image/x-icon',
    ][strtolower(pathinfo($tep, PATHINFO_EXTENSION))] ?? null;
    if ($kieu === null) {
        return tra_loi_loi(404, '404 Not Found');
    }
    require_once __DIR__ . '/bao_mat.php';
    gui_header_bao_mat();
    header('Content-Type: ' . $kieu);
    header('Content-Length: ' . filesize($tep));
    readfile($tep);
    return true;
}

return false;
