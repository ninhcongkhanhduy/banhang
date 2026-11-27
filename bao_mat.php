<?php
// 1. Băm mật khẩu Argon2id
function bam_mat_khau(string $password): string {
    return password_hash($password, PASSWORD_ARGON2ID, [
        'memory_cost' => 65536,
        'time_cost'   => 4,
        'threads'     => 2
    ]);
}

// 2. Mã hóa & Giải mã AES-256-GCM
function ma_hoa_du_lieu(string $plaintext): string {
    if (SECURITY_MODE === 'vulnerable') {
        return $plaintext;
    }
    $iv = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', AES_MASTER_KEY, OPENSSL_RAW_DATA, $iv, $tag);
    return base64_encode($iv . $tag . $ciphertext);
}

function giai_ma_du_lieu(string $encoded): string {
    $raw = base64_decode($encoded, true);
    if ($raw === false || strlen($raw) <= 28) {
        return $encoded;
    }
    $iv = substr($raw, 0, 12);
    $tag = substr($raw, 12, 16);
    $ciphertext = substr($raw, 28);
    $decrypted = openssl_decrypt($ciphertext, 'aes-256-gcm', AES_MASTER_KEY, OPENSSL_RAW_DATA, $iv, $tag);
    return $decrypted !== false ? $decrypted : '[Lỗi toàn vẹn dữ liệu]';
}

// 3. TOTP (RFC 6238 - Tương thích Google Authenticator)
function tao_totp_secret(int $length = 16): string {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $secret = '';
    for ($i = 0; $i < $length; $i++) {
        $secret .= $alphabet[random_int(0, 31)];
    }
    return $secret;
}

function xac_thuc_totp(string $secret, string $code): bool {
    if (!preg_match('/^\d{6}$/', $code)) return false;
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    foreach (str_split(strtoupper($secret)) as $char) {
        $pos = strpos($alphabet, $char);
        if ($pos === false) return false;
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $key = '';
    foreach (str_split($bits, 8) as $byte) {
        if (strlen($byte) === 8) $key .= chr(bindec($byte));
    }
    $currentSlice = floor(time() / 30);
    for ($i = -1; $i <= 1; $i++) {
        $time = pack('N*', 0) . pack('N*', $currentSlice + $i);
        $hmac = hash_hmac('sha1', $time, $key, true);
        $offset = ord(substr($hmac, -1)) & 0x0F;
        $value = unpack('N', substr($hmac, $offset, 4))[1] & 0x7FFFFFFF;
        $otp = str_pad((string)($value % 1000000), 6, '0', STR_PAD_LEFT);
        if (hash_equals($otp, $code)) return true;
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

// 5. Render trang kết hợp layout.html và nội dung từng trang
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