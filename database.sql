-- =====================================================================
-- CSDL cho web banhang (Điện thoại & Laptop)
-- Chạy file này trong phpMyAdmin (tab Import) hoặc bằng lệnh:
--   mysql -u root -p < database.sql
-- Sau đó điền $db_name = 'banhang' trong config.php
-- =====================================================================

CREATE DATABASE IF NOT EXISTS banhang
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE banhang;

DROP TABLE IF EXISTS don_hang;
DROP TABLE IF EXISTS san_pham;
DROP TABLE IF EXISTS nguoi_dung;

-- ---------------------------------------------------------------------
-- Người dùng: mật khẩu băm Argon2id (~97 ký tự), secret TOTP base32
-- ---------------------------------------------------------------------
CREATE TABLE nguoi_dung (
    id             INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    ten_dang_nhap  VARCHAR(50)   NOT NULL,
    mat_khau_hash  VARCHAR(255)  NOT NULL,
    totp_secret    VARCHAR(64)   NOT NULL,
    vai_tro        ENUM('user', 'admin') NOT NULL DEFAULT 'user',
    ngay_tao       DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    UNIQUE KEY uq_ten_dang_nhap (ten_dang_nhap)  -- dang_ky.php dựa vào lỗi trùng khóa này
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Sản phẩm: loai = 'DienThoai' | 'Laptop' (khớp với bộ lọc ở index.php)
-- hinh_anh: URL https://... hoặc đường dẫn anh/xxx.jpg (ảnh upload)
-- ---------------------------------------------------------------------
CREATE TABLE san_pham (
    id        INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    ten_sp    VARCHAR(255)  NOT NULL,
    loai      VARCHAR(20)   NOT NULL,
    gia       INT UNSIGNED  NOT NULL DEFAULT 0,
    cau_hinh  TEXT          NULL,
    hinh_anh  VARCHAR(500)  NOT NULL DEFAULT '',
    mo_ta     TEXT          NULL,
    ngay_tao  DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_loai (loai)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Đơn hàng: SĐT, địa chỉ, CCCD lưu dạng AES-256-GCM (base64) nên dùng TEXT
-- ---------------------------------------------------------------------
CREATE TABLE don_hang (
    id             INT UNSIGNED  NOT NULL AUTO_INCREMENT,
    nguoi_dung_id  INT UNSIGNED  NOT NULL,
    san_pham_id    INT UNSIGNED  NOT NULL,
    tong_tien      INT UNSIGNED  NOT NULL DEFAULT 0,
    sdt_mahoa      TEXT          NOT NULL,
    dia_chi_mahoa  TEXT          NOT NULL,
    cccd_mahoa     TEXT          NOT NULL,
    ngay_tao       DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (id),
    KEY idx_nguoi_dung (nguoi_dung_id),
    CONSTRAINT fk_dh_nguoi_dung FOREIGN KEY (nguoi_dung_id) REFERENCES nguoi_dung (id),
    CONSTRAINT fk_dh_san_pham   FOREIGN KEY (san_pham_id)   REFERENCES san_pham (id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------
-- Dữ liệu mẫu (ảnh để trống -> web tự hiện ảnh placeholder)
-- ---------------------------------------------------------------------
INSERT INTO san_pham (ten_sp, loai, gia, cau_hinh, hinh_anh, mo_ta) VALUES
('iPhone 15 Pro Max 256GB', 'DienThoai', 29990000, 'Chip A17 Pro, RAM 8GB, màn 6.7 inch OLED 120Hz', '', 'Khung titan, camera 48MP zoom quang 5x.'),
('Samsung Galaxy S24 Ultra', 'DienThoai', 27490000, 'Snapdragon 8 Gen 3, RAM 12GB, màn 6.8 inch 120Hz', '', 'Bút S Pen tích hợp, camera 200MP.'),
('Xiaomi Redmi Note 13 Pro', 'DienThoai', 7290000, 'Helio G99 Ultra, RAM 8GB, màn 6.67 inch AMOLED', '', 'Pin 5000mAh, sạc nhanh 67W.'),
('OPPO Reno11 F 5G', 'DienThoai', 8490000, 'Dimensity 7050, RAM 8GB, màn 6.7 inch AMOLED', '', 'Thiết kế mỏng nhẹ, chống nước IP65.'),
('MacBook Air M3 13 inch', 'Laptop', 27990000, 'Apple M3, RAM 8GB, SSD 256GB, màn 13.6 inch', '', 'Mỏng nhẹ 1.24kg, pin tới 18 giờ.'),
('Dell Inspiron 15 3530', 'Laptop', 15990000, 'Core i5-1335U, RAM 16GB, SSD 512GB, màn 15.6 inch FHD', '', 'Laptop văn phòng, học tập bền bỉ.'),
('ASUS TUF Gaming F15', 'Laptop', 21490000, 'Core i7-12700H, RTX 4050, RAM 16GB, SSD 512GB', '', 'Màn 144Hz, tản nhiệt tốt cho game.'),
('Lenovo IdeaPad Slim 5', 'Laptop', 17990000, 'Ryzen 7 7730U, RAM 16GB, SSD 512GB, màn 14 inch 2.2K', '', 'Vỏ nhôm, bàn phím êm, pin lâu.');

-- Tài khoản: tạo qua trang dang_ky.php (cần quét QR TOTP nên không seed sẵn).
-- Tạo admin: đăng ký thường rồi chạy:
--   UPDATE nguoi_dung SET vai_tro = 'admin' WHERE ten_dang_nhap = 'ten_cua_ban';
