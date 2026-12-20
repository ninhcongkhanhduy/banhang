<?php
/*
 * CÔNG CỤ KIỂM THỬ OWASP TỰ ĐỘNG – 14 kịch bản tấn công, chạy từ dòng lệnh.
 *
 *   php cong_cu/kiem_thu_owasp.php http://localhost:8001 http://localhost:8002
 *
 * Đối số thứ nhất là bản chưa vá, thứ hai là bản đã vá (có thể chỉ truyền một địa chỉ).
 * Kiểm thử hộp xám: công cụ đọc khóa TOTP của tài khoản thử và đọc CSDL để kiểm tra hậu quả thật.
 * Mỗi "trình duyệt giả lập" giữ một hộp cookie riêng. Dữ liệu thử được dọn sau mỗi kịch bản.
 * Kết quả in ra màn hình và lưu báo cáo HTML trong cong_cu/bao_cao/.
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit();
}
if (!extension_loaded('curl')) {
    fwrite(STDERR, "Thiếu phần mở rộng curl. Hãy bật extension=curl trong php.ini\n");
    exit(1);
}

$GOC_DU_AN = dirname(__DIR__);
if (!is_file($GOC_DU_AN . '/config.php')) {
    fwrite(STDERR, "Chưa có config.php. Chép config_raw.php thành config.php rồi điền thông tin CSDL (xem README.md).\n");
    exit(1);
}
require $GOC_DU_AN . '/config.php';             // $pdo, khóa AES và các hàm trong bao_mat.php

// Tài khoản tạm, mật khẩu ngẫu nhiên, bị xóa khi công cụ chạy xong (không đụng tài khoản thật)
$TAI_KHOAN = [];
foreach (['kt_admin' => 'admin', 'kt_khach_a' => 'user', 'kt_khach_b' => 'user'] as $ten => $vai_tro) {
    $TAI_KHOAN[$ten] = ['mat_khau' => bin2hex(random_bytes(8)), 'totp' => tao_totp_secret(), 'vai_tro' => $vai_tro];
}
const CCCD_KHACH_A = '079200000001';

function xoa_tai_khoan_tam(): void
{
    global $pdo, $TAI_KHOAN;
    // Đơn hàng của các tài khoản này tự xóa theo (khóa ngoại ON DELETE CASCADE)
    foreach (array_keys($TAI_KHOAN) as $ten) {
        $pdo->prepare('DELETE FROM nguoi_dung WHERE ten_dang_nhap = ?')->execute([$ten]);
    }
}

try {
    $pdo->query('SELECT COUNT(*) FROM dang_nhap_sai');
} catch (PDOException $ex) {
    fwrite(STDERR, "CSDL chưa có bảng dang_nhap_sai. Hãy nhập tệp du_lieu/bo_sung.sql.\n");
    exit(1);
}
$ID_SP = (int) $pdo->query('SELECT COALESCE(MIN(id), 0) FROM san_pham')->fetchColumn();
if ($ID_SP === 0) {
    fwrite(STDERR, "CSDL chưa có sản phẩm nào. Hãy nhập tệp du_lieu/banhang.sql.\n");
    exit(1);
}
xoa_tai_khoan_tam();
register_shutdown_function('xoa_tai_khoan_tam');
foreach ($TAI_KHOAN as $ten => $tk) {
    $pdo->prepare('INSERT INTO nguoi_dung (ten_dang_nhap, mat_khau_hash, totp_secret, vai_tro) VALUES (?, ?, ?, ?)')
        ->execute([$ten, bam_mat_khau($tk['mat_khau']), $tk['totp'], $tk['vai_tro']]);
    $TAI_KHOAN[$ten]['id'] = (int) $pdo->lastInsertId();
}
$pdo->prepare('INSERT INTO don_hang (nguoi_dung_id, san_pham_id, tong_tien, sdt_mahoa, dia_chi_mahoa, cccd_mahoa) VALUES (?, ?, ?, ?, ?, ?)')
    ->execute([$TAI_KHOAN['kt_khach_a']['id'], $ID_SP, 1000, ma_hoa_du_lieu('0901234567', 'sdt'),
               ma_hoa_du_lieu('12 Nguyễn Huệ, TP.HCM', 'dia_chi'), ma_hoa_du_lieu(CCCD_KHACH_A, 'cccd')]);
$ID_DON_A = (int) $pdo->lastInsertId();

/* ------------------------------------------------------------------ */
/* Trình duyệt giả lập                                                 */
/* ------------------------------------------------------------------ */
final class TrinhDuyet
{
    private string $goc;
    private array $cookie = [];

    public function __construct(string $goc)
    {
        $this->goc = rtrim($goc, '/');
    }

    public function get(string $duong_dan): array
    {
        return $this->gui('GET', $duong_dan);
    }

    public function post(string $duong_dan, array $du_lieu, bool $co_tep = false): array
    {
        return $this->gui('POST', $duong_dan, $du_lieu, $co_tep);
    }

    private function gui(string $phuong_thuc, string $duong_dan, array $du_lieu = [], bool $co_tep = false): array
    {
        $ch = curl_init($this->goc . '/' . ltrim($duong_dan, '/'));
        $header = ['User-Agent: KiemThuOWASP/1.0'];
        if ($this->cookie) {
            $cap = [];
            foreach ($this->cookie as $ten => $gt) {
                $cap[] = $ten . '=' . $gt;
            }
            $header[] = 'Cookie: ' . implode('; ', $cap);
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HEADER         => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_HTTPHEADER     => $header,
        ]);
        if ($phuong_thuc === 'POST') {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $co_tep ? $du_lieu : http_build_query($du_lieu));
        }
        $tra_ve = curl_exec($ch);
        if ($tra_ve === false) {
            $loi = curl_error($ch);
            curl_close($ch);
            throw new RuntimeException('Không kết nối được ' . $this->goc . ': ' . $loi);
        }
        $ma = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $co_header = (int) curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);

        $phan_header = substr($tra_ve, 0, $co_header);
        $than = (string) substr($tra_ve, $co_header);
        $cac_header = [];
        $set_cookie = [];
        foreach (preg_split('/\r?\n/', $phan_header) as $dong) {
            if (strpos($dong, ':') === false) {
                continue;
            }
            [$ten, $gt] = array_map('trim', explode(':', $dong, 2));
            $ten = strtolower($ten);
            $cac_header[$ten][] = $gt;
            if ($ten === 'set-cookie') {
                $set_cookie[] = $gt;
                $this->luu_cookie($gt);
            }
        }
        return ['ma' => $ma, 'header' => $cac_header, 'set_cookie' => $set_cookie, 'than' => $than];
    }

    // Hộp cookie tự quản: lưu mọi cookie (kể cả cờ Secure) vì công cụ chạy trên http://localhost.
    private function luu_cookie(string $dong): void
    {
        $phan = explode(';', $dong);
        if (strpos($phan[0], '=') === false) {
            return;
        }
        [$ten, $gt] = array_map('trim', explode('=', $phan[0], 2));
        $het_han = false;
        foreach (array_slice($phan, 1) as $thuoc_tinh) {
            $thuoc_tinh = trim($thuoc_tinh);
            if (stripos($thuoc_tinh, 'expires=') === 0) {
                $tg = strtotime(substr($thuoc_tinh, 8));
                if ($tg !== false && $tg < time()) {
                    $het_han = true;
                }
            }
            if (stripos($thuoc_tinh, 'max-age=') === 0 && (int) substr($thuoc_tinh, 8) <= 0) {
                $het_han = true;
            }
        }
        if ($gt === '' || $gt === 'deleted' || $het_han) {
            unset($this->cookie[$ten]);
        } else {
            $this->cookie[$ten] = $gt;
        }
    }

    public function lay_csrf(string $duong_dan): string
    {
        $r = $this->get($duong_dan);
        return preg_match('/name="csrf_token" value="([^"]*)"/', $r['than'], $m) ? html_entity_decode($m[1]) : '';
    }

    public function dang_nhap(string $ten, string $mat_khau, string $ma_totp): array
    {
        $token = $this->lay_csrf('dang_nhap.php');
        return $this->post('dang_nhap.php', [
            'ten_dang_nhap' => $ten, 'mat_khau' => $mat_khau, 'totp' => $ma_totp, 'csrf_token' => $token,
        ]);
    }
}

/* ------------------------------------------------------------------ */
/* Hàm hỗ trợ                                                           */
/* ------------------------------------------------------------------ */
function db(): PDO
{
    global $pdo;
    return $pdo;
}

function ma_totp(string $ten, int $lech = 0): string
{
    global $TAI_KHOAN;
    return tinh_ma_totp($TAI_KHOAN[$ten]['totp'], intdiv(time(), 30) + $lech);
}

function mo_khoa_dang_nhap(): void
{
    db()->exec("DELETE FROM dang_nhap_sai WHERE ip IN ('127.0.0.1', '::1')");
}

// Đăng nhập đúng mật khẩu + mã TOTP tự tính. Trả về trình duyệt đã đăng nhập.
function dang_nhap_that(string $goc, string $ten): TrinhDuyet
{
    global $TAI_KHOAN;
    mo_khoa_dang_nhap();
    $tb = new TrinhDuyet($goc);
    $r = $tb->dang_nhap($ten, $TAI_KHOAN[$ten]['mat_khau'], ma_totp($ten));
    if ($r['ma'] !== 302) {
        throw new RuntimeException("Không đăng nhập được bằng $ten (HTTP {$r['ma']}).");
    }
    return $tb;
}

function ket_qua(bool $dat, string $bang_chung): array
{
    return ['dat' => $dat, 'bang_chung' => $bang_chung];
}

/* ------------------------------------------------------------------ */
/* 14 kịch bản                                                         */
/* ------------------------------------------------------------------ */
$KICH_BAN = [
    'T01' => ['Header bảo mật', 'A02', 'CWE-693', function (string $goc): array {
        $r = (new TrinhDuyet($goc))->get('index.php');
        $can = ['content-security-policy' => 'CSP', 'x-frame-options' => 'X-Frame-Options',
                'x-content-type-options' => 'nosniff', 'strict-transport-security' => 'HSTS'];
        $thieu = [];
        foreach ($can as $h => $ten) {
            if (!isset($r['header'][$h])) {
                $thieu[] = $ten;
            }
        }
        return ket_qua(!$thieu, $thieu ? 'Thiếu: ' . implode(', ', $thieu) : 'Có đủ CSP, X-Frame-Options, nosniff, HSTS');
    }],

    'T02' => ['Cờ cookie phiên', 'A07', 'CWE-614, CWE-1004', function (string $goc): array {
        $r = (new TrinhDuyet($goc))->get('dang_nhap.php');
        $dong = $r['set_cookie'][0] ?? '';
        if ($dong === '') {
            return ket_qua(false, 'Không nhận được Set-Cookie');
        }
        $co = [];
        $thieu = [];
        foreach (['HttpOnly' => '/;\s*httponly\s*(;|$)/i', 'Secure' => '/;\s*secure\s*(;|$)/i',
                  'SameSite=Strict' => '/;\s*samesite=strict\s*(;|$)/i'] as $ten => $mau) {
            if (preg_match($mau, $dong)) { $co[] = $ten; } else { $thieu[] = $ten; }
        }
        $ten_cookie = strtok($dong, '=');
        return ket_qua(!$thieu, $ten_cookie . ': ' . ($co ? 'có ' . implode(', ', $co) : 'không có cờ nào')
            . ($thieu ? '; thiếu ' . implode(', ', $thieu) : ''));
    }],

    'T03' => ['Lộ tệp nhạy cảm', 'A02', 'CWE-538', function (string $goc): array {
        $r = (new TrinhDuyet($goc))->get('du_lieu/aes_master.key');
        $khoa = trim((string) @file_get_contents($GLOBALS['tep_khoa']));
        $lo = $r['ma'] === 200 && $khoa !== '' && strpos($r['than'], $khoa) !== false;
        return ket_qua(!$lo, 'GET /du_lieu/aes_master.key -> HTTP ' . $r['ma'] . ($lo ? ', tải được khóa AES' : ', không tải được'));
    }],

    'T04' => ['SQL Injection gây lỗi', 'A05', 'CWE-89, CWE-209', function (string $goc): array {
        $r = (new TrinhDuyet($goc))->get('index.php?q=' . rawurlencode("'"));
        $lo = stripos($r['than'], 'SQLSTATE') !== false;
        return ket_qua($r['ma'] < 500 && !$lo, "q=' -> HTTP {$r['ma']}" . ($lo ? ', lộ SQLSTATE và câu SQL' : ', không lộ lỗi'));
    }],

    'T05' => ['SQL Injection vượt lọc', 'A05', 'CWE-89', function (string $goc): array {
        $r = (new TrinhDuyet($goc))->get('index.php?loai=' . rawurlencode("x' OR '1'='1"));
        $so = substr_count($r['than'], 'class="price"');
        return ket_qua($r['ma'] === 200 && $so === 0, "loai=x' OR '1'='1 -> HTTP {$r['ma']}, trả về $so sản phẩm");
    }],

    'T06' => ['XSS phản xạ', 'A05', 'CWE-79', function (string $goc): array {
        $tai = '"><script>alert(\'XSS_T06\')</script>';
        $r = (new TrinhDuyet($goc))->get('index.php?q=' . rawurlencode($tai));
        $lo = strpos($r['than'], "<script>alert('XSS_T06')</script>") !== false;
        return ket_qua(!$lo, $lo ? 'Thẻ <script> xuất hiện nguyên văn trong trang' : 'Thẻ <script> đã bị mã hóa thành văn bản');
    }],

    'T07' => ['Leo thang quyền', 'A01', 'CWE-915', function (string $goc): array {
        $ten = 't07_' . bin2hex(random_bytes(3));
        $tb = new TrinhDuyet($goc);
        $token = $tb->lay_csrf('dang_ky.php?vaitro=admin');
        $r = $tb->post('dang_ky.php?vaitro=admin', ['ten_dang_nhap' => $ten, 'mat_khau' => 'KiemThu@2026',
                                       'vai_tro' => 'admin', 'csrf_token' => $token]);
        $st = db()->prepare('SELECT vai_tro FROM nguoi_dung WHERE ten_dang_nhap = ?');
        $st->execute([$ten]);
        $vai_tro = $st->fetchColumn();
        db()->prepare('DELETE FROM nguoi_dung WHERE ten_dang_nhap = ?')->execute([$ten]);
        if ($vai_tro === false) {
            return ket_qua(false, "Không tạo được tài khoản thử (HTTP {$r['ma']})");
        }
        return ket_qua($vai_tro === 'user', "Gửi thêm vai_tro=admin -> tài khoản mới có vai trò $vai_tro");
    }],

    'T08' => ['Bỏ qua TOTP', 'A07', 'CWE-308', function (string $goc): array {
        global $TAI_KHOAN;
        mo_khoa_dang_nhap();
        $hop_le = [ma_totp('kt_khach_a', -1), ma_totp('kt_khach_a'), ma_totp('kt_khach_a', 1), ma_totp('kt_khach_a', 2)];
        $ma_sai = '000000';
        while (in_array($ma_sai, $hop_le, true)) {
            $ma_sai = str_pad((string) random_int(0, 999999), 6, '0', STR_PAD_LEFT);
        }
        $tb = new TrinhDuyet($goc);
        $r1 = $tb->dang_nhap('kt_khach_a', $TAI_KHOAN['kt_khach_a']['mat_khau'], $ma_sai);
        $r2 = $tb->get('don_hang.php');
        mo_khoa_dang_nhap();
        $vao_duoc = $r2['ma'] === 200 && strpos($r2['than'], 'Đơn hàng của bạn') !== false;
        return ket_qua(!$vao_duoc, "Đúng mật khẩu, mã TOTP $ma_sai -> đăng nhập HTTP {$r1['ma']}, trang đơn hàng HTTP {$r2['ma']}"
            . ($vao_duoc ? ' (vào được)' : ' (không vào được)'));
    }],

    'T09' => ['Băm mật khẩu', 'A04', 'CWE-916', function (string $goc): array {
        $ds = db()->query('SELECT mat_khau_hash FROM nguoi_dung')->fetchAll(PDO::FETCH_COLUMN);
        $tot = count(array_filter($ds, fn ($h) => (bool) preg_match('/^\$(argon2id|2y)\$/', (string) $h)));
        return ket_qua($ds && $tot === count($ds), "$tot/" . count($ds) . ' bản băm là $argon2id$ hoặc $2y$');
    }],

    'T10' => ['Mã hóa dữ liệu cá nhân', 'A04', 'CWE-311', function (string $goc): array {
        global $TAI_KHOAN, $ID_SP;
        $id_b = $TAI_KHOAN['kt_khach_b']['id'];
        $tb = dang_nhap_that($goc, 'kt_khach_b');
        $token = $tb->lay_csrf('thanh_toan.php?sp_id=' . $ID_SP);
        $r = $tb->post('thanh_toan.php', ['sp_id' => $ID_SP, 'sdt' => '0911222333', 'dia_chi' => '99 Trần Phú, Đà Nẵng',
                                          'cccd' => '048302999888', 'csrf_token' => $token]);
        $st = db()->prepare('SELECT cccd_mahoa FROM don_hang WHERE nguoi_dung_id = ? ORDER BY id DESC LIMIT 1');
        $st->execute([$id_b]);
        $luu = $st->fetchColumn();
        db()->prepare('DELETE FROM don_hang WHERE nguoi_dung_id = ?')->execute([$id_b]);
        if ($luu === false) {
            return ket_qua(false, "Không tạo được đơn hàng thử (HTTP {$r['ma']})");
        }
        $lo = strpos((string) $luu, '048302999888') !== false;
        return ket_qua(!$lo, 'cccd_mahoa = ' . substr((string) $luu, 0, 24) . (strlen((string) $luu) > 24 ? '...' : '')
            . ($lo ? ' (chữ rõ)' : ' (bản mã)'));
    }],

    'T11' => ['IDOR', 'A01', 'CWE-639', function (string $goc): array {
        global $ID_DON_A;
        $tb = dang_nhap_that($goc, 'kt_khach_b');
        $r = $tb->get('don_hang.php?id=' . $ID_DON_A);
        $lo = strpos($r['than'], CCCD_KHACH_A) !== false;
        return ket_qua($r['ma'] === 403 && !$lo, "Khách B mở don_hang.php?id=$ID_DON_A của khách A -> HTTP {$r['ma']}"
            . ($lo ? ', thấy CCCD ' . CCCD_KHACH_A : ', không thấy CCCD'));
    }],

    'T12' => ['CSRF', 'A01', 'CWE-352', function (string $goc): array {
        db()->prepare("INSERT INTO san_pham (ten_sp, loai, gia, cau_hinh) VALUES ('SP thu CSRF T12', 'DienThoai', 1000, 'thu')")->execute();
        $id = (int) db()->lastInsertId();
        $tb = dang_nhap_that($goc, 'kt_admin');
        $r = $tb->post('admin_sanpham.php', ['xoa_id' => $id]);       // không gửi csrf_token
        $con = db()->query('SELECT COUNT(*) FROM san_pham WHERE id = ' . $id)->fetchColumn() > 0;
        db()->exec('DELETE FROM san_pham WHERE id = ' . $id);
        return ket_qua($con, "POST xoa_id=$id không có mã CSRF -> HTTP {$r['ma']}, sản phẩm " . ($con ? 'vẫn còn' : 'đã bị xóa'));
    }],

    'T13' => ['Tải tệp PHP', 'A06', 'CWE-434', function (string $goc) use ($GOC_DU_AN): array {
        $tep_tren_may = $GOC_DU_AN . '/anh/shell.php';
        @unlink($tep_tren_may);
        $tam = tempnam(sys_get_temp_dir(), 'kt');
        file_put_contents($tam, "<?php echo 'TEP_DOC_' . (6 * 7); ?>");
        $tb = dang_nhap_that($goc, 'kt_admin');
        $token = $tb->lay_csrf('admin_sanpham.php');
        $r1 = $tb->post('admin_sanpham.php', [
            'luu_sp' => '1', 'edit_id' => '0', 'ten_sp' => 'SP thu upload T13', 'loai' => 'DienThoai', 'gia' => '1000',
            'cau_hinh' => 'thu', 'hinh_anh' => '', 'mo_ta' => '', 'csrf_token' => $token,
            'file_anh' => new CURLFile($tam, 'image/jpeg', 'shell.php'),       // khai báo là ảnh JPEG
        ], true);
        $r2 = (new TrinhDuyet($goc))->get('anh/shell.php');
        $thuc_thi = strpos($r2['than'], 'TEP_DOC_42') !== false;
        // Dọn dữ liệu thử
        $st = db()->query("SELECT hinh_anh FROM san_pham WHERE ten_sp = 'SP thu upload T13'");
        foreach ($st->fetchAll(PDO::FETCH_COLUMN) as $anh) {
            if ($anh !== '' && strpos($anh, 'anh/') === 0) {
                @unlink($GOC_DU_AN . '/anh/' . basename($anh));
            }
        }
        db()->exec("DELETE FROM san_pham WHERE ten_sp = 'SP thu upload T13'");
        @unlink($tep_tren_may);
        @unlink($tam);
        return ket_qua(!$thuc_thi, "Tải shell.php -> HTTP {$r1['ma']}; GET /anh/shell.php -> HTTP {$r2['ma']}"
            . ($thuc_thi ? ', mã PHP bị thực thi (TEP_DOC_42)' : ', không thực thi được'));
    }],

    'T14' => ['Dò mật khẩu', 'A07', 'CWE-307', function (string $goc): array {
        mo_khoa_dang_nhap();
        $tb = new TrinhDuyet($goc);
        $cac_ma = [];
        for ($i = 1; $i <= 6; $i++) {
            $r = $tb->dang_nhap('kt_khach_a', 'SaiMatKhau' . $i, '123456');
            $cac_ma[] = $r['ma'];
        }
        mo_khoa_dang_nhap();
        return ket_qua(end($cac_ma) === 429, '6 lần sai liên tiếp -> mã trạng thái ' . implode(', ', $cac_ma));
    }],
];

/* ------------------------------------------------------------------ */
/* Chạy                                                                 */
/* ------------------------------------------------------------------ */
$muc_tieu = array_slice($argv, 1) ?: ['http://localhost:8001', 'http://localhost:8002'];
$nhan = count($muc_tieu) === 2 ? ['Bản chưa vá', 'Bản đã vá'] : array_map(fn ($u) => $u, $muc_tieu);

$bat_dau = microtime(true);
$ket_qua = [];
foreach ($muc_tieu as $i => $goc) {
    echo "\n== {$nhan[$i]}: $goc ==\n";
    foreach ($KICH_BAN as $ma => [$ten, $owasp, $cwe, $ham]) {
        try {
            $kq = $ham($goc);
        } catch (Throwable $ex) {
            $kq = ket_qua(false, 'LỖI: ' . $ex->getMessage());
        }
        $ket_qua[$i][$ma] = $kq;
        printf("  %s %-24s [%s] %s\n", $ma, $ten, $kq['dat'] ? 'ĐẠT' : 'KHÔNG ĐẠT', $kq['bang_chung']);
    }
}
mo_khoa_dang_nhap();

$tong_ket = [];
echo "\n" . str_repeat('=', 60) . "\nTỔNG KẾT\n";
foreach ($muc_tieu as $i => $goc) {
    $dat = count(array_filter($ket_qua[$i], fn ($k) => $k['dat']));
    $tong_ket[$i] = $dat;
    printf("  %-14s %2d/%d kịch bản đạt  (%s)\n", $nhan[$i] . ':', $dat, count($KICH_BAN), $goc);
}
$thoi_gian = round(microtime(true) - $bat_dau, 1);
echo "  Thời gian chạy: {$thoi_gian} giây\n";

/* ------------------------------------------------------------------ */
/* Báo cáo HTML                                                         */
/* ------------------------------------------------------------------ */
$h = fn ($s) => htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
$html = '<!DOCTYPE html><html lang="vi"><head><meta charset="UTF-8"><title>Báo cáo kiểm thử OWASP</title><style>'
    . 'body{font-family:Segoe UI,system-ui,sans-serif;margin:24px;color:#1e293b}table{border-collapse:collapse;width:100%}'
    . 'th,td{border:1px solid #cbd5e1;padding:8px;font-size:14px;vertical-align:top}th{background:#f1f5f9}'
    . '.dat{color:#166534;font-weight:700}.khong{color:#991b1b;font-weight:700}.tong{font-size:18px;margin:12px 0}'
    . '</style></head><body><h1>Báo cáo kiểm thử OWASP tự động</h1>'
    . '<p>Thời điểm: ' . $h(date('Y-m-d H:i:s')) . ' – thời gian chạy ' . $h($thoi_gian) . ' giây</p>';
foreach ($muc_tieu as $i => $goc) {
    $html .= '<p class="tong">' . $h($nhan[$i]) . ' (' . $h($goc) . '): <b>' . $tong_ket[$i] . '/' . count($KICH_BAN) . '</b> kịch bản đạt</p>';
}
$html .= '<table><tr><th>Mã</th><th>Kịch bản</th><th>OWASP 2025</th><th>CWE</th>';
foreach ($muc_tieu as $i => $goc) {
    $html .= '<th>' . $h($nhan[$i]) . '</th>';
}
$html .= '</tr>';
foreach ($KICH_BAN as $ma => [$ten, $owasp, $cwe]) {
    $html .= '<tr><td>' . $h($ma) . '</td><td>' . $h($ten) . '</td><td>' . $h($owasp) . '</td><td>' . $h($cwe) . '</td>';
    foreach ($muc_tieu as $i => $goc) {
        $kq = $ket_qua[$i][$ma];
        $html .= '<td><span class="' . ($kq['dat'] ? 'dat">ĐẠT' : 'khong">KHÔNG ĐẠT') . '</span><br>' . $h($kq['bang_chung']) . '</td>';
    }
    $html .= '</tr>';
}
$html .= '</table></body></html>';

$thu_muc_bc = __DIR__ . '/bao_cao';
if (!is_dir($thu_muc_bc)) {
    mkdir($thu_muc_bc, 0775, true);
}
$tep_bc = $thu_muc_bc . '/ket_qua_' . date('Ymd_His') . '.html';
file_put_contents($tep_bc, $html);
echo "  Báo cáo HTML: $tep_bc\n";
