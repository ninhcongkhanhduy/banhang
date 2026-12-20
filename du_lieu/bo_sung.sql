-- BỔ SUNG cho CSDL banhang đang có: chỉ thêm một bảng mới, không sửa và không xóa dữ liệu cũ.
-- Bảng ghi các lần đăng nhập sai, dùng để khóa 5 phút sau 5 lần sai từ cùng một địa chỉ.
CREATE TABLE IF NOT EXISTS `dang_nhap_sai` (
  `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT,
  `ip` varchar(45) NOT NULL,
  `thoi_gian` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_ip_thoi_gian` (`ip`,`thoi_gian`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
