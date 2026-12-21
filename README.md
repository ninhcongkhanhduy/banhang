# DuyiTek Store — Website Thương Mại Điện Tử Bảo Mật Theo Chuẩn OWASP

Đồ án xây dựng website bán điện thoại và laptop bằng **PHP 8.1 thuần**, **MariaDB** và **Nginx**, tập trung bảo vệ dữ liệu nhạy cảm của người dùng và phòng chống các lỗ hổng web phổ biến theo chuẩn **OWASP Top 10**, kèm chế độ chuyển đổi (`SECURITY_MODE`) phục vụ kiểm thử đối chiếu bằng **OWASP ZAP**.

- **Môi trường triển khai:** Ubuntu Server, Nginx, PHP 8.1-FPM, MariaDB
- **Demo:** ``

---

## Tính năng chính

- **Khách hàng:** Xem danh sách sản phẩm, tìm kiếm theo từ khóa và lọc theo danh mục (`DienThoai`, `Laptop`).
- **Xác thực 2 lớp (2FA):** Đăng ký tài khoản tự động sinh mã QR TOTP (tương thích Google Authenticator), đăng nhập bằng mật khẩu kết hợp mã OTP 6 chữ số.
- **Đặt hàng & Quản lý đơn hàng:** Đặt mua sản phẩm với dữ liệu cá nhân được mã hóa trong CSDL; xem lịch sử và chi tiết đơn hàng của chính mình.
- **Quản trị sản phẩm (Admin):** Thêm, xóa sản phẩm và tải ảnh đại diện có kiểm duyệt định dạng an toàn.

---

## Các cơ chế bảo mật đã triển khai (`SECURITY_MODE = 'secure'`)

| Nhóm bảo mật | Kỹ thuật / Tiêu chuẩn áp dụng | Vị trí cài đặt |
| :--- | :--- | :--- |
| **Băm mật khẩu** | `Argon2id` (`memory_cost=65536`, `time_cost=4`, `threads=2`), xác thực bằng `password_verify()` | `bao_mat.php`, `dang_nhap.php` |
| **Xác thực 2 lớp (2FA)** | TOTP chuẩn **RFC 6238** (bước 30 giây, cho phép lệch ±1 bước) kèm mã QR | `bao_mat.php`, `dang_ky.php`, `dang_nhap.php` |
| **Mã hóa trường nhạy cảm** | **AES-256-GCM** (IV ngẫu nhiên 12 bytes + Auth Tag 16 bytes + khóa 256-bit) cho SĐT, địa chỉ, CCCD | `bao_mat.php`, `thanh_toan.php`, `don_hang.php` |
| **Chống SQL Injection** | PDO Prepared Statements kèm `PDO::ATTR_EMULATE_PREPARES => false` | `config.php` và toàn bộ truy vấn SQL |
| **Chống XSS** | Mã hóa đầu ra tập trung bằng `htmlspecialchars(..., ENT_QUOTES \| ENT_HTML5, 'UTF-8')` + Header `Content-Security-Policy` | `xtemplate.class.php`, `config.php` |
| **Chống CSRF** | Synchronizer Token 32 bytes (`random_bytes()`), so khớp thời gian hằng `hash_equals()` trên mọi form POST | `bao_mat.php`, các trang form POST |
| **Chống IDOR** | Ràng buộc quyền sở hữu `nguoi_dung_id = $_SESSION['user_id']`, trả về `403 Forbidden` khi truy cập chéo | `don_hang.php` |
| **Tải tệp an toàn** | Xác minh MIME thực tế (`finfo`), kiểm tra cấu trúc ảnh (`getimagesize()`), giới hạn dung lượng, đổi tên ngẫu nhiên | `admin_sanpham.php` |
| **HTTPS & Cookie phiên** | Ép chuyển hướng `301` sang HTTPS, bật HSTS, Cookie `PHPSESSID` đủ cờ `Secure; HttpOnly; SameSite=Strict`, `session_regenerate_id(true)` | `config.php` |
| **Gia cố Web Server** | Ẩn phiên bản Nginx (`server_tokens off`), chặn file ẩn (`.git`, `.env`), chặn `.sql`/`.html`, cấm chạy PHP trong `anh/` | Cấu hình Nginx |

---

## Cấu trúc thư mục

```text
banhang/
├── admin_sanpham.php     # Quản trị sản phẩm & upload ảnh an toàn
├── bao_mat.php           # Các hàm Argon2id, TOTP, AES-256-GCM, CSRF
├── config.php            # Kết nối PDO, công tắc SECURITY_MODE, HTTPS, Cookie & Headers
├── dang_ky.php           # Đăng ký tài khoản & tạo mã QR TOTP
├── dang_nhap.php         # Đăng nhập mật khẩu + TOTP 6 số
├── database.sql          # Khởi tạo cấu trúc bảng và dữ liệu mẫu
├── don_hang.php          # Xem đơn hàng cá nhân (chống IDOR, giải mã AES-GCM)
├── index.php             # Trang chủ danh sách, tìm kiếm & lọc sản phẩm
├── thanh_toan.php        # Đặt hàng & mã hóa thông tin nhạy cảm
├── xtemplate.class.php   # Template engine tự động lọc XSS
├── anh/                  # Lưu trữ ảnh sản phẩm (cấm thực thi PHP)
└── giao_dien/            # Các tệp mẫu giao diện .html và style.css
```

---

## Hướng dẫn cài đặt

### 1. Tải mã nguồn và khởi tạo cơ sở dữ liệu

```bash
git clone [https://github.com/ninhcongkhanhduy/banhang.git](https://github.com/ninhcongkhanhduy/banhang.git)
cd banhang
```

Tạo cơ sở dữ liệu MariaDB/MySQL (ví dụ `banhang`) và nạp file `database.sql`:

```bash
mysql -u root -p banhang < database.sql
```

### 2. Cấu hình `config.php`

Cập nhật thông tin kết nối cơ sở dữ liệu, khóa mã hóa `AES_MASTER_KEY` (khóa 256-bit ngẫu nhiên) và đảm bảo chế độ bảo mật được bật:

```php
define('SECURITY_MODE', 'secure'); // Chỉ đổi sang 'vulnerable' khi kiểm thử đối chiếu
```

Phân quyền chặt cho tệp cấu hình trên Linux:

```bash
chmod 640 config.php
```

### 3. Cấu hình gia cố Nginx (khuyến nghị)

Bổ sung các quy tắc phòng thủ chiều sâu trong khối `server { ... }` của Nginx:

```nginx
server_tokens off;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;

# Chặn truy cập tệp và thư mục ẩn (.git, .env, ...)
location ~ /\. {
    deny all;
}

# Chặn truy cập trực tiếp tệp SQL, tài liệu và template HTML
location ~* ^/banhang/(database\.sql|README\.md|giao_dien/.*\.html)$ {
    deny all;
}

# Cấm thực thi mã PHP trong thư mục ảnh tải lên
location ~* ^/banhang/anh/.*\.(php|phtml|phar)$ {
    deny all;
}
```

Kiểm tra và nạp lại Nginx:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

## Kết quả thực nghiệm kiểm thử (OWASP ZAP 2.17.1)

Hệ thống được kiểm thử tự động (Automated Scan) trên cùng URL mục tiêu ở hai trạng thái `vulnerable` và `secure`:

| Hạng mục kiểm thử | Trước khi vá (`vulnerable`) | Sau khi vá (`secure`) |
| :--- | :---: | :---: |
| **SQL Injection (`CWE-89`, High)** | Phát hiện (4 vị trí, lỗi `HTTP 500`) | **0** |
| **Reflected XSS (`CWE-79`, High)** | Phát hiện (2 vị trí tại tham số `q`) | **0** |
| **Lỗi cờ Cookie `PHPSESSID`** | Thiếu `HttpOnly`, `Secure`, `SameSite` | **Đạt đủ 3 cờ bảo mật** |
| **Truy cập HTTPS qua HTTP (`CWE-311`)** | 5 vị trí truy cập không mã hóa | **0** (chuyển hướng `301`) |
| **Security Headers (CSP, XFO, nosniff, HSTS)** | Thiếu trên các trang động | **Đã thiết lập đầy đủ** |
| **Kiểm thử thủ công (CSRF, IDOR, Upload)** | Khai thác được ở bản chưa vá | **Chặn `403 Forbidden` / từ chối tệp** |

---

## Lưu ý bảo mật khi vận hành

- **Không bao giờ** để `SECURITY_MODE = 'vulnerable'` lâu dài trên máy chủ công khai; chỉ bật tạm thời trong lúc thực nghiệm rồi chuyển ngay về `'secure'`.
- Không đưa thông tin mật khẩu cơ sở dữ liệu thật hoặc `AES_MASTER_KEY` lên kho lưu trữ Git công khai (nên thêm `config.php` vào `.gitignore` và chỉ lưu `config.example.php`).
