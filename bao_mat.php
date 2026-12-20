<?php
// 1. Băm mật khẩu Argon2id
function bam_mat_khau(string $password): string {
    if (!defined('PASSWORD_ARGON2ID')) { // PHP không hỗ trợ Argon2id thì dùng bcrypt
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }
    return password_hash($password, PASSWORD_ARGON2ID, [
        'memory_cost' => 65536,
        'time_cost'   => 4,
        'threads'     => 2
    ]);
}

// 2. Mã hóa & Giải mã AES-256-GCM
// $aad: dữ liệu liên kết (tên trường), chép bản mã sang cột khác sẽ giải mã thất bại
function ma_hoa_du_lieu(string $plaintext, string $aad = ''): string {
    if (SECURITY_MODE === 'vulnerable') {
        return $plaintext;
    }
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', AES_MASTER_KEY, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
    return base64_encode($iv . $tag . $ciphertext);
}

function giai_ma_du_lieu(string $encoded, string $aad = ''): string {
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) <= 28) {
        return $encoded;
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    $decrypted = openssl_decrypt($ciphertext, 'aes-256-gcm', AES_MASTER_KEY, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    if ($decrypted === false && $aad !== '') {
        // Đơn hàng cũ trong CSDL được mã hóa khi chưa có dữ liệu liên kết
        $decrypted = openssl_decrypt($ciphertext, 'aes-256-gcm', AES_MASTER_KEY, OPENSSL_RAW_DATA, $iv, $tag);
    }
    return $decrypted !== false ? $decrypted : '[Lỗi toàn vẹn dữ liệu]';
}

// 3. TOTP (RFC 6238 - Tương thích Google Authenticator)
function tao_totp_secret(int $length = 32): string { // 32 ký tự Base32 = 160 bit
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = '';
    for ($i = 0; $i < $length; $i++) {
        $secret .= $alphabet[random_int(0, 31)];
    }
    return $secret;
}

// Tính mã 6 số tại một bước thời gian 30 giây; trả về '' nếu khóa sai định dạng
function tinh_ma_totp(string $secret, int $slice): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split(strtoupper($secret)) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) return '';
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $key = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) $key .= chr(bindec($byte));
    }
    $time = pack('N*', 0) . pack('N*', $slice);
    $hmac = hash_hmac('sha1', $time, $key, true);
    $offset = ord(substr($hmac, -1)) & 0x0F;
    $value = unpack('N', substr($hmac, $offset, 4))[1] & 0x7FFFFFFF;
    return str_pad((string)($value % 1000000), 6, '0', STR_PAD_LEFT);
}

function xac_thuc_totp(string $secret, string $code): bool {
    if (!preg_match('/^\d{6}$/', $code)) return false;
    $currentSlice = intdiv(time(), 30);
    for ($i = -1; $i <= 1; $i++) {
        if (hash_equals(tinh_ma_totp($secret, $currentSlice + $i), $code)) return true;
    }
    return false;
}

// 4. Chống CSRF
function csrf_token(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function kiem_tra_csrf(): void {
    if (SECURITY_MODE === 'vulnerable') return;
    $token = $_POST['csrf_token'] ?? '';
    if (empty($_SESSION['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $token)) {
        http_response_code(403);
        die("<h3>403 Forbidden: Phát hiện tấn công CSRF (Token không hợp lệ)!</h3>");
    }
}

function yeu_cau_dang_nhap(): void {
    if (empty($_SESSION['user_id'])) {
        header('Location: ' . BASE_URL . '/dang_nhap.php');
        exit();
    }
}

// 5. Header bảo mật (trang PHP gọi từ config.php, tệp tĩnh gọi từ router.php hoặc do Nginx gắn)
function gui_header_bao_mat(): void {
    header('X-Frame-Options: DENY');
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        . "object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'");
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}

// 6. Chống dò mật khẩu: khóa 5 phút sau 5 lần đăng nhập sai liên tiếp từ cùng một địa chỉ
function bi_khoa_dang_nhap(PDO $pdo, string $ip): bool {
    if (SECURITY_MODE === 'vulnerable') return false;
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM dang_nhap_sai WHERE ip = ? AND thoi_gian > NOW() - INTERVAL 5 MINUTE");
    $stmt->execute([$ip]);
    return (int)$stmt->fetchColumn() >= 5;
}

function ghi_dang_nhap_sai(PDO $pdo, string $ip): void {
    if (SECURITY_MODE === 'vulnerable') return;
    $pdo->prepare("INSERT INTO dang_nhap_sai (ip) VALUES (?)")->execute([$ip]);
}

function xoa_dang_nhap_sai(PDO $pdo, string $ip): void {
    if (SECURITY_MODE === 'vulnerable') return;
    $pdo->prepare("DELETE FROM dang_nhap_sai WHERE ip = ?")->execute([$ip]);
}

// 7. Ảnh sản phẩm: dùng ảnh thay thế trong web nếu chưa có ảnh (CSP không cho tải ảnh từ trang ngoài)
function anh_san_pham(?string $duong_dan): string {
    if ($duong_dan && preg_match('#^anh/[\w.\-]+$#', $duong_dan) && is_file(__DIR__ . '/' . $duong_dan)) {
        return BASE_URL . '/' . $duong_dan;
    }
    return BASE_URL . '/giao_dien/khong_anh.svg';
}

// 8. Render trang kết hợp layout.html và nội dung từng trang
function hien_thi_trang(string $pageTitle, XTemplate $bodyTpl): void {
    $layout = new XTemplate(__DIR__ . '/giao_dien/layout.html');
    $layout->assign('PAGE_TITLE', $pageTitle);
    $layout->assign('BASE_URL', BASE_URL);
    $layout->assign('BADGE_CLASS', SECURITY_MODE === 'secure' ? 'badge-secure' : 'badge-vuln');
    $layout->assign('BADGE_TEXT', SECURITY_MODE === 'secure' ? 'OWASP SECURE' : 'VULNERABLE MODE');

    if (!empty($_SESSION['user_id'])) {
        $layout->assign('TEN_DANG_NHAP', $_SESSION['ten_dang_nhap'] ?? '');
        $layout->parse('MENU_USER');
        if (($_SESSION['vai_tro'] ?? '') === 'admin') {
            $layout->parse('MENU_ADMIN');
        }
    } else {
        $layout->parse('MENU_GUEST');
    }

    $layout->assignRaw('NOI_DUNG_CHINH', $bodyTpl->text());
    $layout->out();
}