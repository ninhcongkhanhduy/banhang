-- CSDL banhang cho máy mới: cấu trúc và 12 sản phẩm lấy từ bản xuất phpMyAdmin.
-- Đã bỏ tài khoản và đơn hàng thật (bản băm, khóa TOTP, email, dữ liệu cá nhân).
-- phpMyAdmin SQL Dump
-- version 5.2.3
-- https://www.phpmyadmin.net/
--
-- Host: localhost
-- Generation Time: Dec 17, 2026 at 03:07 PM
-- Server version: 10.6.22-MariaDB-0ubuntu0.22.04.1
-- PHP Version: 8.1.2-1ubuntu2.29

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";


/*!40101 SET @OLD_CHARACTER_SET_CLIENT=@@CHARACTER_SET_CLIENT */;
/*!40101 SET @OLD_CHARACTER_SET_RESULTS=@@CHARACTER_SET_RESULTS */;
/*!40101 SET @OLD_COLLATION_CONNECTION=@@COLLATION_CONNECTION */;
/*!40101 SET NAMES utf8mb4 */;

--
-- Database: `banhang`
--

-- --------------------------------------------------------

--
-- Table structure for table `don_hang`
--

CREATE TABLE `don_hang` (
  `id` int(10) UNSIGNED NOT NULL,
  `nguoi_dung_id` int(10) UNSIGNED NOT NULL,
  `san_pham_id` int(10) UNSIGNED NOT NULL,
  `tong_tien` decimal(15,0) NOT NULL,
  `sdt_mahoa` text NOT NULL,
  `dia_chi_mahoa` text NOT NULL,
  `cccd_mahoa` text NOT NULL,
  `ngay_tao` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- --------------------------------------------------------

--
-- Table structure for table `nguoi_dung`
--

CREATE TABLE `nguoi_dung` (
  `id` int(10) UNSIGNED NOT NULL,
  `ten_dang_nhap` varchar(50) NOT NULL,
  `mat_khau_hash` varchar(255) NOT NULL,
  `totp_secret` varchar(32) NOT NULL,
  `vai_tro` enum('user','admin') NOT NULL DEFAULT 'user',
  `ngay_tao` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


-- --------------------------------------------------------

--
-- Table structure for table `san_pham`
--

CREATE TABLE `san_pham` (
  `id` int(10) UNSIGNED NOT NULL,
  `ten_sp` varchar(150) NOT NULL,
  `loai` enum('DienThoai','Laptop') NOT NULL,
  `gia` decimal(15,0) NOT NULL,
  `cau_hinh` varchar(255) NOT NULL,
  `hinh_anh` varchar(500) NOT NULL DEFAULT '',
  `mo_ta` text DEFAULT NULL,
  `ngay_tao` timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

--
-- Dumping data for table `san_pham`
--

INSERT INTO `san_pham` (`id`, `ten_sp`, `loai`, `gia`, `cau_hinh`, `hinh_anh`, `mo_ta`, `ngay_tao`) VALUES
(1, 'iPhone 16 Pro Max 256GB', 'DienThoai', 34990000, 'Chip A18 Pro, RAM 8GB, Titan Sa Mac', 'anh/20224033ed96b57873e586af30236341.webp', 'Flagship Apple, camera 48MP Fusion.', '2026-11-27 17:14:38'),
(2, 'Samsung Galaxy S25 Ultra', 'DienThoai', 33990000, 'Snapdragon 8 Elite, RAM 12GB, S-Pen', 'anh/a08221b2d6484c5e59e1910e3c09b224.webp', 'Man hinh AMOLED 6.9 inch chong choi.', '2026-11-27 17:14:38'),
(3, 'MacBook Pro 14 M4 Pro', 'Laptop', 49990000, 'Apple M4 Pro 12-core, RAM 24GB, SSD 512GB', 'anh/70e53666c5829f151763fec535ced978.webp', 'Man hinh Liquid Retina XDR cho lap trinh va do hoa.', '2026-11-27 17:14:38'),
(4, 'ASUS ROG Zephyrus G14', 'Laptop', 42500000, 'Ryzen 9 8945HS, RTX 4060, RAM 16GB', 'anh/9a8c0f4ef63fa1938e5abebba9f19d87.jpg', 'Laptop gaming mong nhe, man hinh OLED 120Hz.', '2026-11-27 17:14:38'),
(5, 'iPhone 15 128GB', 'DienThoai', 19490000, 'Chip A16 Bionic, RAM 6GB, Dynamic Island', 'anh/c348af6c0686ed85a9abe219144e9933.webp', 'Thiết kế mặt lưng kính pha màu, cổng USB-C tiện lợi.', '2026-11-29 08:29:44'),
(6, 'Samsung Galaxy Z Fold6 256GB', 'DienThoai', 41990000, 'Snapdragon 8 Gen 3, RAM 12GB, Màn gập 7.6 inch', 'anh/0afec180842d535fd92840f8ebde92f3.webp', 'Điện thoại gập đa nhiệm, hỗ trợ Galaxy AI.', '2026-11-29 08:29:44'),
(7, 'Xiaomi 15 Pro 512GB', 'DienThoai', 24990000, 'Snapdragon 8 Elite, RAM 16GB, Camera Leica', 'anh/fbd5358fd1411c16894e83c2404c2708.jpg', 'Ống kính Leica Summilux, sạc nhanh 90W.', '2026-11-29 08:29:44'),
(8, 'OPPO Find X8 Pro 512GB', 'DienThoai', 27990000, 'Dimensity 9400, RAM 16GB, Camera Hasselblad', 'anh/91f5789f7f4718b268fe42ca453f3420.jpg', 'Zoom quang học kép, pin Silicon-Carbon 5910mAh.', '2026-11-29 08:29:44'),
(9, 'MacBook Air 13 M3 16GB', 'Laptop', 27990000, 'Apple M3 8-core, RAM 16GB, SSD 256GB', 'https://placehold.co/600x400/334155/ffffff?text=MacBook+Air+M3', 'Mỏng nhẹ 1.24kg, thời lượng pin lên đến 18 giờ.', '2026-11-29 08:29:44'),
(10, 'Dell XPS 14 9440', 'Laptop', 48990000, 'Core Ultra 7 155H, RAM 16GB, SSD 1TB, OLED', 'https://placehold.co/600x400/0369a1/ffffff?text=Dell+XPS+14', 'Vỏ nhôm CNC nguyên khối, màn hình viền siêu mỏng.', '2026-11-29 08:29:44'),
(11, 'ThinkPad X1 Carbon Gen 12', 'Laptop', 45500000, 'Core Ultra 7, RAM 32GB, SSD 1TB, 1.09kg', 'https://placehold.co/600x400/18181b/ef4444?text=ThinkPad+X1+Carbon', 'Bàn phím chuẩn doanh nhân, đạt độ bền quân đội MIL-STD-810H.', '2026-11-29 08:29:44'),
(12, 'Lenovo Legion Slim 5 16\"', 'Laptop', 34990000, 'Ryzen 7 8845HS, RTX 4060 8GB, RAM 16GB, 165Hz', 'anh/efa618ec36b60a83d770e5b64c95d613.webp', 'Tản nhiệt ColdFront mát mẻ, tối ưu cho lập trình và game.', '2026-11-29 08:29:44');

--
-- Indexes for dumped tables
--

--
-- Indexes for table `don_hang`
--
ALTER TABLE `don_hang`
  ADD PRIMARY KEY (`id`),
  ADD KEY `fk_don_hang_nguoi_dung` (`nguoi_dung_id`),
  ADD KEY `fk_don_hang_san_pham` (`san_pham_id`);

--
-- Indexes for table `nguoi_dung`
--
ALTER TABLE `nguoi_dung`
  ADD PRIMARY KEY (`id`),
  ADD UNIQUE KEY `ten_dang_nhap` (`ten_dang_nhap`);

--
-- Indexes for table `san_pham`
--
ALTER TABLE `san_pham`
  ADD PRIMARY KEY (`id`);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table `don_hang`
--
ALTER TABLE `don_hang`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `nguoi_dung`
--
ALTER TABLE `nguoi_dung`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table `san_pham`
--
ALTER TABLE `san_pham`
  MODIFY `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=13;

--
-- Constraints for dumped tables
--

--
-- Constraints for table `don_hang`
--
ALTER TABLE `don_hang`
  ADD CONSTRAINT `fk_don_hang_nguoi_dung` FOREIGN KEY (`nguoi_dung_id`) REFERENCES `nguoi_dung` (`id`) ON DELETE CASCADE ON UPDATE CASCADE,
  ADD CONSTRAINT `fk_don_hang_san_pham` FOREIGN KEY (`san_pham_id`) REFERENCES `san_pham` (`id`) ON UPDATE CASCADE;
COMMIT;

/*!40101 SET CHARACTER_SET_CLIENT=@OLD_CHARACTER_SET_CLIENT */;
/*!40101 SET CHARACTER_SET_RESULTS=@OLD_CHARACTER_SET_RESULTS */;
/*!40101 SET COLLATION_CONNECTION=@OLD_COLLATION_CONNECTION */;

-- BỔ SUNG cho CSDL banhang đang có: chỉ thêm một bảng mới, không sửa và không xóa dữ liệu cũ.
-- Bảng ghi các lần đăng nhập sai, dùng để khóa 5 phút sau 5 lần sai từ cùng một địa chỉ.
CREATE TABLE IF NOT EXISTS `dang_nhap_sai` (
  `id` int(10) UNSIGNED NOT NULL AUTO_INCREMENT,
  `ip` varchar(45) NOT NULL,
  `thoi_gian` timestamp NOT NULL DEFAULT current_timestamp(),
  PRIMARY KEY (`id`),
  KEY `idx_ip_thoi_gian` (`ip`,`thoi_gian`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
