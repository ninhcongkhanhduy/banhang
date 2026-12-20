/*
 * Vẽ mã QR cho trang đăng ký (TOTP) - tự viết, không gọi dịch vụ bên ngoài,
 * để khóa bí mật TOTP không bị gửi ra khỏi website.
 * Tách thành tệp riêng để CSP chỉ cần script-src 'self'.
 * Hỗ trợ chế độ byte, mức sửa lỗi M, phiên bản 1-10 (đủ cho đường dẫn otpauth:// ~120 ký tự).
 */
(function () {
    'use strict';

    // Mức sửa lỗi M: số byte sửa lỗi mỗi khối và số khối, theo phiên bản 1..10
    var ECC_MOI_KHOI = [-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26];
    var SO_KHOI = [-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5];

    function soModuleDuLieu(ver) {
        var kq = (16 * ver + 128) * ver + 64;
        if (ver >= 2) {
            var soCanChinh = Math.floor(ver / 7) + 2;
            kq -= (25 * soCanChinh - 10) * soCanChinh - 55;
            if (ver >= 7) kq -= 36;
        }
        return kq;
    }

    function soByteDuLieu(ver) {
        return Math.floor(soModuleDuLieu(ver) / 8) - ECC_MOI_KHOI[ver] * SO_KHOI[ver];
    }

    // ---- Reed-Solomon trên GF(256), đa thức 0x11D ----
    function nhanGF(x, y) {
        var z = 0;
        for (var i = 7; i >= 0; i--) {
            z = (z << 1) ^ ((z >>> 7) * 0x11D);
            z ^= ((y >>> i) & 1) * x;
        }
        return z;
    }

    function daThucChia(bac) {
        var kq = [];
        for (var i = 0; i < bac - 1; i++) kq.push(0);
        kq.push(1);
        var goc = 1;
        for (i = 0; i < bac; i++) {
            for (var j = 0; j < kq.length; j++) {
                kq[j] = nhanGF(kq[j], goc);
                if (j + 1 < kq.length) kq[j] ^= kq[j + 1];
            }
            goc = nhanGF(goc, 0x02);
        }
        return kq;
    }

    function phanDu(duLieu, chia) {
        var kq = chia.map(function () { return 0; });
        duLieu.forEach(function (b) {
            var heSo = b ^ kq.shift();
            kq.push(0);
            chia.forEach(function (c, i) { kq[i] ^= nhanGF(c, heSo); });
        });
        return kq;
    }

    // ---- Mã hóa dữ liệu ----
    function utf8(chuoi) {
        var s = unescape(encodeURIComponent(chuoi)), kq = [];
        for (var i = 0; i < s.length; i++) kq.push(s.charCodeAt(i));
        return kq;
    }

    function taoTuMa(bytes) {
        var ver;
        for (ver = 1; ver <= 10; ver++) {
            var bitDem = ver <= 9 ? 8 : 16;
            if (4 + bitDem + bytes.length * 8 <= soByteDuLieu(ver) * 8) break;
        }
        if (ver > 10) throw new Error('Dữ liệu quá dài cho mã QR');

        var bits = [];
        function them(giaTri, soBit) {
            for (var i = soBit - 1; i >= 0; i--) bits.push((giaTri >>> i) & 1);
        }
        them(4, 4);                                   // chế độ byte: 0100
        them(bytes.length, ver <= 9 ? 8 : 16);
        bytes.forEach(function (b) { them(b, 8); });
        var dungLuong = soByteDuLieu(ver) * 8;
        them(0, Math.min(4, dungLuong - bits.length)); // kết thúc
        them(0, (8 - bits.length % 8) % 8);
        for (var dem = 0xEC; bits.length < dungLuong; dem ^= 0xEC ^ 0x11) them(dem, 8);

        var duLieu = [];
        for (var i = 0; i < bits.length; i += 8) {
            var b = 0;
            for (var j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
            duLieu.push(b);
        }

        // Chia khối, tính mã sửa lỗi, xen kẽ
        var soKhoi = SO_KHOI[ver], eccLen = ECC_MOI_KHOI[ver];
        var tongTuMa = Math.floor(soModuleDuLieu(ver) / 8);
        var soKhoiNgan = soKhoi - tongTuMa % soKhoi;
        var doDaiKhoiNgan = Math.floor(tongTuMa / soKhoi);
        var chia = daThucChia(eccLen), khoi = [], k = 0;
        for (i = 0; i < soKhoi; i++) {
            var phan = duLieu.slice(k, k + doDaiKhoiNgan - eccLen + (i < soKhoiNgan ? 0 : 1));
            k += phan.length;
            var ecc = phanDu(phan, chia);
            if (i < soKhoiNgan) phan.push(0);
            khoi.push(phan.concat(ecc));
        }
        var kq = [];
        for (i = 0; i < khoi[0].length; i++) {
            for (j = 0; j < khoi.length; j++) {
                if (i !== doDaiKhoiNgan - eccLen || j >= soKhoiNgan) kq.push(khoi[j][i]);
            }
        }
        return { ver: ver, tuMa: kq };
    }

    // ---- Vẽ ma trận ----
    function taoMaTran(noiDung) {
        var ma = taoTuMa(utf8(noiDung)), ver = ma.ver, n = ver * 4 + 17;
        var o = [], chucNang = [];
        for (var y = 0; y < n; y++) {
            o.push(new Array(n).fill(false));
            chucNang.push(new Array(n).fill(false));
        }
        function dat(x, y, toi) { o[y][x] = toi; chucNang[y][x] = true; }

        for (var i = 0; i < n; i++) { dat(6, i, i % 2 === 0); dat(i, 6, i % 2 === 0); }   // vạch định thời

        function hoaVanDinhVi(cx, cy) {
            for (var dy = -4; dy <= 4; dy++) {
                for (var dx = -4; dx <= 4; dx++) {
                    var d = Math.max(Math.abs(dx), Math.abs(dy)), xx = cx + dx, yy = cy + dy;
                    if (xx >= 0 && xx < n && yy >= 0 && yy < n) dat(xx, yy, d !== 2 && d !== 4);
                }
            }
        }
        hoaVanDinhVi(3, 3); hoaVanDinhVi(n - 4, 3); hoaVanDinhVi(3, n - 4);

        if (ver > 1) {                                                                        // hoa văn căn chỉnh
            var soCanChinh = Math.floor(ver / 7) + 2;
            var buoc = Math.ceil((ver * 4 + 4) / (soCanChinh * 2 - 2)) * 2;
            var viTri = [6];
            for (var p = n - 7; viTri.length < soCanChinh; p -= buoc) viTri.splice(1, 0, p);
            for (i = 0; i < viTri.length; i++) {
                for (var j = 0; j < viTri.length; j++) {
                    var goc = (i === 0 && j === 0) || (i === 0 && j === viTri.length - 1) || (i === viTri.length - 1 && j === 0);
                    if (goc) continue;
                    for (var dy = -2; dy <= 2; dy++) {
                        for (var dx = -2; dx <= 2; dx++) {
                            dat(viTri[i] + dx, viTri[j] + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
                        }
                    }
                }
            }
        }

        function bitDinhDang(mask) {                     // mức M = 00
            var duLieu = (0 << 3) | mask, du = duLieu;
            for (var i = 0; i < 10; i++) du = (du << 1) ^ ((du >>> 9) * 0x537);
            var bits = ((duLieu << 10) | du) ^ 0x5412;
            function b(i) { return ((bits >>> i) & 1) !== 0; }
            for (i = 0; i <= 5; i++) dat(8, i, b(i));
            dat(8, 7, b(6)); dat(8, 8, b(7)); dat(7, 8, b(8));
            for (i = 9; i < 15; i++) dat(14 - i, 8, b(i));
            for (i = 0; i < 8; i++) dat(n - 1 - i, 8, b(i));
            for (i = 8; i < 15; i++) dat(8, n - 15 + i, b(i));
            dat(8, n - 8, true);                          // mô-đun tối cố định
        }
        bitDinhDang(0);                                   // đánh dấu vùng chức năng trước

        if (ver >= 7) {                                   // thông tin phiên bản
            var du = ver;
            for (i = 0; i < 12; i++) du = (du << 1) ^ ((du >>> 11) * 0x1F25);
            var bitsVer = (ver << 12) | du;
            for (i = 0; i < 18; i++) {
                var bit = ((bitsVer >>> i) & 1) !== 0, a = n - 11 + i % 3, b2 = Math.floor(i / 3);
                dat(a, b2, bit); dat(b2, a, bit);
            }
        }

        // Đặt dữ liệu theo đường zíc zắc
        var tuMa = ma.tuMa, chiSo = 0;
        for (var phai = n - 1; phai >= 1; phai -= 2) {
            if (phai === 6) phai = 5;
            for (var doc = 0; doc < n; doc++) {
                for (j = 0; j < 2; j++) {
                    var x = phai - j, len = ((phai + 1) & 2) === 0;
                    y = len ? n - 1 - doc : doc;
                    if (!chucNang[y][x] && chiSo < tuMa.length * 8) {
                        o[y][x] = ((tuMa[chiSo >>> 3] >>> (7 - (chiSo & 7))) & 1) !== 0;
                        chiSo++;
                    }
                }
            }
        }

        function apMask(m) {
            for (var y = 0; y < n; y++) {
                for (var x = 0; x < n; x++) {
                    if (chucNang[y][x]) continue;
                    var dao;
                    switch (m) {
                        case 0: dao = (x + y) % 2 === 0; break;
                        case 1: dao = y % 2 === 0; break;
                        case 2: dao = x % 3 === 0; break;
                        case 3: dao = (x + y) % 3 === 0; break;
                        case 4: dao = (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0; break;
                        case 5: dao = (x * y) % 2 + (x * y) % 3 === 0; break;
                        case 6: dao = ((x * y) % 2 + (x * y) % 3) % 2 === 0; break;
                        default: dao = ((x + y) % 2 + (x * y) % 3) % 2 === 0;
                    }
                    if (dao) o[y][x] = !o[y][x];
                }
            }
        }

        // Điểm phạt rút gọn (quy tắc 1, 2, 4) để chọn mặt nạ dễ quét nhất
        function diemPhat() {
            var diem = 0, toi = 0, x, y, chay;
            for (y = 0; y < n; y++) {
                chay = 1;
                for (x = 1; x < n; x++) {
                    if (o[y][x] === o[y][x - 1]) { chay++; } else { if (chay >= 5) diem += chay - 2; chay = 1; }
                }
                if (chay >= 5) diem += chay - 2;
            }
            for (x = 0; x < n; x++) {
                chay = 1;
                for (y = 1; y < n; y++) {
                    if (o[y][x] === o[y - 1][x]) { chay++; } else { if (chay >= 5) diem += chay - 2; chay = 1; }
                }
                if (chay >= 5) diem += chay - 2;
            }
            for (y = 0; y < n - 1; y++) {
                for (x = 0; x < n - 1; x++) {
                    var c = o[y][x];
                    if (c === o[y][x + 1] && c === o[y + 1][x] && c === o[y + 1][x + 1]) diem += 3;
                }
            }
            for (y = 0; y < n; y++) for (x = 0; x < n; x++) if (o[y][x]) toi++;
            diem += Math.floor(Math.abs(toi * 20 - n * n * 10) / (n * n)) * 10;
            return diem;
        }

        var maskTot = 0, diemTot = Infinity;
        for (var m = 0; m < 8; m++) {
            apMask(m); bitDinhDang(m);
            var d = diemPhat();
            if (d < diemTot) { diemTot = d; maskTot = m; }
            apMask(m);                                    // XOR lần nữa để hoàn tác
        }
        apMask(maskTot); bitDinhDang(maskTot);
        return o;
    }

    function ve(canvas) {
        var noiDung = canvas.getAttribute('data-noi-dung') || '';
        var o = taoMaTran(noiDung), n = o.length, le = 4, co = 6;
        canvas.width = canvas.height = (n + le * 2) * co;
        var ctx = canvas.getContext('2d');
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        ctx.fillStyle = '#000000';
        for (var y = 0; y < n; y++) {
            for (var x = 0; x < n; x++) {
                if (o[y][x]) ctx.fillRect((x + le) * co, (y + le) * co, co, co);
            }
        }
    }

    window.taoMaTranQR = taoMaTran;                      // để kiểm tra từ DevTools nếu cần
    var c = document.getElementById('ma-qr');
    if (c) ve(c);
})();
