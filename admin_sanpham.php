<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/bao_mat.php';
require_once __DIR__ . '/xtemplate.class.php';

yeu_cau_dang_nhap();
if (($_SESSION['vai_tro'] ?? '') !== 'admin') {
    http_response_code(403);
    die('403 Forbidden: Chỉ tài khoản Admin mới có quyền truy cập.');
}

function xu_ly_upload_anh(array $file, string &$err): ?string {
    if ($file['error'] === UPLOAD_ERR_NO_FILE) {
        return null; // Không chọn file upload
    }
    if ($file['error'] !== UPLOAD_ERR_OK) {
        $err = 'Lỗi trong quá trình tải ảnh lên server (Mã lỗi: ' . $file['error'] . ').';
        return null;
    }

    $uploadDir = __DIR__ . '/anh/';
    if (!is_dir($uploadDir)) {
        mkdir($uploadDir, 0775, true);
    }

    if (SECURITY_MODE === 'vulnerable') {
        // BẢN LỖI: Lưu nguyên tên file gốc, không kiểm tra định dạng (demo Unrestricted File Upload)
        $origName = basename($file['name']);
        if (move_uploaded_file($file['tmp_name'], $uploadDir . $origName)) {
            return 'anh/' . $origName;
        }
        $err = 'Không thể lưu file vào thư mục anh/.';
        return null;
    }

    // BẢN VÁ (OWASP File Upload):
    // 1. Giới hạn dung lượng tối đa 2MB
    if ($file['size'] > 2 * 1024 * 1024) {
        $err = 'Ảnh vượt quá dung lượng cho phép (tối đa 2MB).';
        return null;
    }

    // 2. Kiểm tra MIME type thực tế từ nội dung file (không tin $_FILES['type'] hay đuôi file)
    $finfo = new finfo(FILEINFO_MIME_TYPE);
    $mime = $finfo->file($file['tmp_name']);
    $allowed = [
        'image/jpeg' => 'jpg',
        'image/png'  => 'png',
        'image/webp' => 'webp',
        'image/gif'  => 'gif'
    ];
    if (!isset($allowed[$mime])) {
        $err = 'Định dạng file không hợp lệ. Chỉ chấp nhận ảnh JPG, PNG, WEBP hoặc GIF.';
        return null;
    }

    // 3. Xác minh cấu trúc ảnh hợp lệ
    if (@getimagesize($file['tmp_name']) === false) {
        $err = 'File tải lên không phải là hình ảnh hợp lệ.';
        return null;
    }

    // 4. Đổi tên file ngẫu nhiên để tránh ghi đè và path traversal
    $newName = bin2hex(random_bytes(16)) . '.' . $allowed[$mime];
    if (!move_uploaded_file($file['tmp_name'], $uploadDir . $newName)) {
        $err = 'Không thể lưu ảnh vào thư mục anh/ (kiểm tra quyền ghi www-data).';
        return null;
    }

    return 'anh/' . $newName;
}

$err = '';

function xoa_san_pham(PDO $pdo, int $id, string &$err): void {
    try {
        $pdo->prepare("DELETE FROM san_pham WHERE id = ?")->execute([$id]);
    } catch (PDOException $e) {
        $err = 'Không xóa được sản phẩm #' . $id . ' vì đã có đơn hàng.'; // khóa ngoại trong CSDL
    }
}

// BẢN LỖI: nhận lệnh xóa cả bằng GET, không có mã CSRF -> trang giả mạo xóa được sản phẩm
if (SECURITY_MODE === 'vulnerable' && isset($_GET['xoa_id'])) {
    xoa_san_pham($pdo, (int)$_GET['xoa_id'], $err);
}

// Xử lý Thêm, Sửa hoặc Xóa
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    kiem_tra_csrf();

    if (isset($_POST['luu_sp'])) {
        $hinh_anh = trim($_POST['hinh_anh'] ?? '');
        if (SECURITY_MODE === 'secure' && $hinh_anh !== '' && !preg_match('#^anh/[\w.\-]+$#', $hinh_anh)) {
            $hinh_anh = '';
        }

        // Nếu có upload file ảnh thì ưu tiên lấy đường dẫn ảnh vừa upload
        if (isset($_FILES['file_anh']) && $_FILES['file_anh']['error'] !== UPLOAD_ERR_NO_FILE) {
            $uploadedPath = xu_ly_upload_anh($_FILES['file_anh'], $err);
            if ($uploadedPath !== null) {
                $hinh_anh = $uploadedPath;
            }
        }

        if ($err === '') {
            $edit_id = (int)($_POST['edit_id'] ?? 0);
            if ($edit_id > 0) {
                $stmt = $pdo->prepare("UPDATE san_pham SET ten_sp = ?, loai = ?, gia = ?, cau_hinh = ?, hinh_anh = ?, mo_ta = ? WHERE id = ?");
                $stmt->execute([
                    $_POST['ten_sp'],
                    $_POST['loai'],
                    (int)$_POST['gia'],
                    $_POST['cau_hinh'],
                    $hinh_anh,
                    $_POST['mo_ta'],
                    $edit_id
                ]);
            } else {
                $stmt = $pdo->prepare("INSERT INTO san_pham (ten_sp, loai, gia, cau_hinh, hinh_anh, mo_ta) VALUES (?, ?, ?, ?, ?, ?)");
                $stmt->execute([
                    $_POST['ten_sp'],
                    $_POST['loai'],
                    (int)$_POST['gia'],
                    $_POST['cau_hinh'],
                    $hinh_anh,
                    $_POST['mo_ta']
                ]);
            }
            header('Location: ' . BASE_URL . '/admin_sanpham.php');
            exit();
        }
    } elseif (isset($_POST['xoa_id'])) {
        xoa_san_pham($pdo, (int)$_POST['xoa_id'], $err);
        if ($err === '') {
            header('Location: ' . BASE_URL . '/admin_sanpham.php');
            exit();
        }
    }
}

// Nạp dữ liệu nếu đang sửa (?edit=ID)
$edit_sp = null;
if (isset($_GET['edit'])) {
    $stmt = $pdo->prepare("SELECT * FROM san_pham WHERE id = ?");
    $stmt->execute([(int)$_GET['edit']]);
    $edit_sp = $stmt->fetch() ?: null;
}

$san_phams = $pdo->query("SELECT * FROM san_pham ORDER BY id DESC")->fetchAll();

$tpl = new XTemplate(__DIR__ . '/giao_dien/admin_sanpham.html');
$tpl->assign('BASE_URL', BASE_URL);
$tpl->assign('CSRF_TOKEN', csrf_token());

if ($err !== '') {
    $tpl->parse('LOI', ['ERR' => $err]);
}

$tpl->assign('FORM_TITLE', $edit_sp ? 'Chỉnh sửa sản phẩm #' . (int)$edit_sp['id'] : 'Thêm Điện thoại / Laptop');
$tpl->assign('BTN_LABEL', $edit_sp ? 'Cập nhật sản phẩm' : 'Lưu sản phẩm');
$tpl->assign('EDIT_ID', $edit_sp ? (int)$edit_sp['id'] : 0);
$tpl->assign('TEN_SP', $edit_sp['ten_sp'] ?? '');
$tpl->assign('SEL_DT', ($edit_sp['loai'] ?? '') === 'DienThoai' ? 'selected' : '');
$tpl->assign('SEL_LT', ($edit_sp['loai'] ?? '') === 'Laptop' ? 'selected' : '');
$tpl->assign('GIA', $edit_sp['gia'] ?? '');
$tpl->assign('CAU_HINH', $edit_sp['cau_hinh'] ?? '');
$tpl->assign('HINH_ANH', $edit_sp['hinh_anh'] ?? '');
$tpl->assign('MO_TA', $edit_sp['mo_ta'] ?? '');

if ($edit_sp) {
    $tpl->parse('NUT_HUY_SUA');
}

foreach ($san_phams as $sp) {
    $tpl->parse('SP_ROW', [
        'ID'       => (int)$sp['id'],
        'HINH_ANH' => anh_san_pham($sp['hinh_anh']),
        'TEN_SP'   => $sp['ten_sp'],
        'LOAI'     => $sp['loai'],
        'GIA_FMT'  => number_format((float)$sp['gia'])
    ]);
}

hien_thi_trang('Quản trị sản phẩm', $tpl);