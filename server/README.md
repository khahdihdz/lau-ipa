# 🍲 Lẩu IPA — Server cài đặt app iOS từ file .ipa (sideload / OTA)

> Đây là bản **server VPS/Docker** trong repo Lẩu IPA (thư mục `server/`), dùng
> để ký lại IPA bằng zsign và host file. Bản **Cloudflare Workers** ở thư mục
> `worker/` chạy phân tích/manifest/QR, lưu IPA trên MediaFire (R2 tùy chọn)
> nhưng không ký được. Xem
> README ở gốc repo để chọn bản phù hợp.

Web tự host để cài ứng dụng iOS từ file `.ipa` qua Safari: tải IPA lên (theo từng phần,
file tới 2 GB, rớt mạng tải tiếp được), server phân tích app, sinh trang cài đặt +
`manifest.plist` + mã QR, và ký lại IPA chưa ký bằng chứng chỉ của chính người dùng qua
[zsign](https://github.com/zhlynn/zsign). Plain Node.js, **zero dependency** — không cần
`npm install`.

> **Trạng thái kiểm chứng (nói thẳng):** bộ test tự động chạy trên máy tạo bản này đạt
> **62/62** với IPA giả lập đúng cấu trúc và **zsign giả** (chỉ kiểm tra đường ống ký,
> không phải ký thật). **Chưa kiểm chứng:** build Docker (máy tạo bản không có Docker),
> ký thật bằng zsign + chứng chỉ thật, cài OTA thật trên iPhone. Ba việc đó cần VPS,
> tên miền, chứng chỉ và iPhone của bạn — xem mục [Kiểm chứng lần đầu](#kiểm-chứng-lần-đầu-trên-máy-thật).
>
> **Bản 1.0.1 sửa lỗi mã QR:** bản zip đầu tiên sinh mã QR có phần sửa lỗi
> (error-correction) bị ngược thứ tự, máy quét thật có thể từ chối không đọc được.
> Bản này đã sửa và thêm test giải mã QR độc lập (kiểm tra syndrome Reed-Solomon
> bằng 0 + đọc lại đúng nội dung, phủ version QR 1–10). **Hãy dùng bản zip 1.0.1
> này thay cho bản zip trước.** Quét QR bằng iPhone thật vẫn chưa kiểm chứng.

---

## Giới hạn thật của iOS — đọc trước khi dùng

Đây là giới hạn của Apple, không server nào vượt qua được:

| Loại IPA | Cài qua Safari (OTA) được không? |
|---|---|
| Đã ký chứng chỉ **Enterprise (In-House)** còn hạn, chưa bị thu hồi | ✅ Được, mọi máy. Lần đầu phải **Tin cậy** chứng chỉ trong Cài đặt. |
| Đã ký **Ad Hoc / Development** | ✅ Chỉ máy có **UDID đăng ký** trong provisioning profile. |
| Đã ký **App Store** | ❌ Không cài OTA trực tiếp được. |
| **Chưa ký** / chữ ký hết hạn / chứng chỉ bị thu hồi | ❌ Safari từ chối. Phải ký lại bằng chứng chỉ của bạn (web này hỗ trợ) hoặc dùng AltStore/SideStore/Feather/ESign. |

Thêm nữa:

- Cài OTA bắt buộc **HTTPS với tên miền thật** và chứng chỉ SSL hợp lệ. `http://`,
  IP trần, hay chứng chỉ tự ký đều bị iOS từ chối.
- Nút cài đặt dùng cơ chế chính thức của Apple:
  `itms-services://?action=download-manifest&url=<manifest.plist đã encode>`.
- Chứng chỉ Enterprise bị Apple thu hồi thì app đã cài sẽ văng khi mở — đó là phía Apple,
  không sửa được ở server.
- Apple ID miễn phí ký qua AltStore/SideStore: app sống 7 ngày, tối đa 3 app — web này
  không thay thế được cơ chế đó vì nó cần ký trên máy của bạn.

---

## Tính năng

- **Tải lên theo chunk** (mặc định 4 MB/phần, tối đa 2 GB): kéo-thả, thanh tiến trình +
  tốc độ, nút hủy, hỏi server phần nào đã nhận để tải tiếp. Hoặc dán **link IPA HTTPS**
  để server tải về (có chống SSRF: chặn IP nội bộ/metadata, ghim IP đã kiểm chứng chống
  DNS rebinding, giới hạn dung lượng/thời gian, kiểm tra lại từng lần chuyển hướng).
- **Phân tích IPA**: tên app, icon (kể cả icon CgBI của Apple — tự chuyển sang PNG thường),
  Bundle ID, phiên bản/build, iOS tối thiểu; đọc `embedded.mobileprovision` (loại chứng
  chỉ, team, ngày hết hạn, số UDID) và cảnh báo tiếng Việt khi hết hạn/không khớp.
  Đọc được Info.plist cả dạng XML lẫn binary (bplist00). Chống zip bomb + path traversal.
- **Trang cài đặt** `/i/<mã>`: icon, thông tin app, cảnh báo, nút Cài đặt, mã QR sinh tại
  server (không CDN), sao chép link, thời hạn link 24 giờ / 7 ngày / không hết hạn,
  mật khẩu link tùy chọn (chỉ lưu hash scrypt; token ngắn hạn nhúng vào manifest vì
  tiến trình cài của iOS không gửi cookie Safari). File tự xóa khi hết hạn.
- **Ký lại IPA**: tải `.p12` + mật khẩu + `.mobileprovision`, tùy chọn đổi tên/Bundle ID,
  chạy zsign theo hàng đợi, log trực tiếp trên web. Kiểm tra trước: mật khẩu + hạn chứng
  chỉ (openssl, mật khẩu qua stdin), hạn provisioning, khớp Bundle ID — lỗi nào báo đúng
  lỗi đó. Chứng chỉ nằm trong thư mục tạm quyền 0700/0600 và **bị xóa ngay sau khi ký**
  dù thành công hay thất bại; mật khẩu không lưu, không ghi log.
- **Lấy UDID**: sinh profile `.mobileconfig` (Profile Service), iPhone cài profile sẽ gửi
  UDID về server, hiện UDID để sao chép. Token dùng một lần, hết hạn sau 1 giờ.
- **Quản trị** `/admin`: token từ biến môi trường, liệt kê/xóa app, xem dung lượng.
  Giới hạn tốc độ tải lên theo IP.

### Giới hạn đã biết của phần ký

- **Flag của zsign chưa được kiểm chứng trong bản phát hành này.** Server cố ý không đoán
  flag: tính năng ký chỉ bật khi bạn đặt `ZSIGN_ARGS_TEMPLATE` sau khi tự chạy `zsign -h`
  trên bản build của mình (xem `.env.example`). Đặt sai flag thì việc ký báo lỗi kèm log,
  không hỏng dữ liệu.
- Nếu template truyền mật khẩu qua tham số dòng lệnh (`-p {password}`), mật khẩu có thể
  bị nhìn thấy trong danh sách tiến trình (`ps`) trên server **trong lúc ký**. Đây là
  giới hạn của cách gọi zsign qua CLI. Giảm thiểu: chỉ chạy server này trên VPS của riêng
  bạn, không chia sẻ tài khoản shell với người lạ.

---

## Deploy lên VPS (Docker + Caddy, khuyến nghị)

Bạn cần chuẩn bị: **1 VPS Linux** (1 GB RAM là đủ), **1 tên miền** trỏ về VPS,
và **chứng chỉ ký app** nếu muốn ký lại / cài IPA chưa ký.

### 1. Trỏ tên miền

Tạo bản ghi DNS `A` cho `ipa.ten-mien-cua-ban.com` → IP của VPS. Chờ DNS lan truyền
(`ping ipa.ten-mien-cua-ban.com` ra đúng IP).

### 2. Cài Docker trên VPS

```bash
curl -fsSL https://get.docker.com | sh
```

### 3. Đưa mã nguồn lên VPS và cấu hình

```bash
# Sao chép thư mục lau-ipa-server lên VPS (scp/rsync/git tùy bạn), rồi:
cd lau-ipa-server
cp .env.example .env
nano .env
```

Điền tối thiểu trong `.env`:

```ini
PUBLIC_BASE_URL=https://ipa.ten-mien-cua-ban.com
ADMIN_TOKEN=<token bí mật dài, tạo bằng: openssl rand -hex 24>
TRUST_PROXY=1
# ZSIGN_ARGS_TEMPLATE để trống lúc đầu; bật sau khi kiểm chứng zsign -h (bước 5)
```

### 4. Chạy server + HTTPS bằng Caddy

```bash
docker compose up -d --build
docker compose logs -f   # xem log, Ctrl+C để thoát xem log
```

Cài Caddy trên máy host (tự xin chứng chỉ Let's Encrypt):

```bash
# Debian/Ubuntu: xem https://caddyserver.com/docs/install
sudo tee /etc/caddy/Caddyfile >/dev/null <<'EOF'
ipa.ten-mien-cua-ban.com {
    reverse_proxy 127.0.0.1:3000
    # Cho phép tải IPA lớn qua proxy
    request_body {
        max_size 2100MB
    }
}
EOF
sudo systemctl reload caddy
```

Mở `https://ipa.ten-mien-cua-ban.com` — thấy trang Lẩu IPA, không còn cảnh báo HTTPS
màu vàng là đúng. (Nếu dùng Nginx thay Caddy: `proxy_pass http://127.0.0.1:3000;`
kèm `client_max_body_size 2100m;` và chứng chỉ Let's Encrypt bằng certbot.)

### 5. Bật tính năng ký lại (kiểm chứng flag zsign)

```bash
docker compose exec lau-ipa zsign -h
```

Đọc flag thật của bản zsign vừa build, rồi điền `ZSIGN_ARGS_TEMPLATE` trong `.env`.
Placeholder server thay thế: `{p12}` `{password}` `{provision}` `{input}` `{output}`
`{bundleId}` `{name}`. Ví dụ thường gặp — **tự đối chiếu với `zsign -h` trước khi dùng**:

```ini
ZSIGN_ARGS_TEMPLATE=-k {p12} -p {password} -m {provision} -o {output} {input}
```

Muốn hỗ trợ đổi tên/Bundle ID thì thêm flag tương ứng của bản zsign của bạn kèm
`{name}` / `{bundleId}` (khi đó người dùng bắt buộc nhập hai giá trị này khi ký).
Xong chạy lại: `docker compose up -d`.

> Nếu `docker compose build` thất bại ở stage `zsign-build`: đó là điểm thất bại được
> thiết kế rõ ràng — xem log, thường do cách build của zsign upstream thay đổi.
> Có thể ghim `ZSIGN_REF` (build arg trong Dockerfile) về tag/commit bạn kiểm chứng,
> hoặc tự cài zsign rồi trỏ `ZSIGN_PATH` tới binary đó khi chạy không Docker.

### Chạy không Docker (Node.js ≥ 18)

```bash
cp .env.example .env   # điền giá trị, rồi nạp biến môi trường theo cách của bạn
set -a; . ./.env; set +a
node server.js
```

Cần thêm `openssl` trong PATH (kiểm tra chứng chỉ) và tự cài zsign nếu muốn ký
(đặt `ZSIGN_PATH=/duong/dan/zsign`).

---

## Chuẩn bị chứng chỉ .p12 và .mobileprovision

Bạn cần tài khoản Apple Developer (trả phí) hoặc chứng chỉ do tổ chức của bạn cấp:

1. **Provisioning profile** (`.mobileprovision`): tạo trên
   [developer.apple.com](https://developer.apple.com/account/resources/profiles/list)
   đúng loại (Enterprise In-House, hoặc Ad Hoc có đăng ký UDID các máy cần cài),
   đúng Bundle ID của app (hoặc wildcard `*` nếu loại chứng chỉ cho phép).
2. **Chứng chỉ .p12**: xuất từ Keychain Access trên macOS (chuột phải chứng chỉ →
   Export → đặt mật khẩu), hoặc tạo từ file `.cer` + khóa riêng bằng openssl:
   `openssl pkcs12 -export -inkey key.pem -in cert.pem -out cert.p12`.
3. Chứng chỉ và provisioning phải **cùng một Team** và provisioning phải chứa chứng chỉ đó,
   nếu không zsign/iOS sẽ từ chối.

Web này không tạo chứng chỉ, không đăng nhập Apple ID, và không nên nhập Apple ID
ở bất kỳ đâu ngoài trang chính thức của Apple.

---

## Biến môi trường

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `PUBLIC_BASE_URL` | `http://localhost:3000` | Địa chỉ công khai; **bắt buộc HTTPS + tên miền thật** để iPhone cài được |
| `ADMIN_TOKEN` | (trống = tắt admin) | Token trang `/admin` |
| `ZSIGN_PATH` | (trống) | Đường dẫn binary zsign |
| `ZSIGN_ARGS_TEMPLATE` | (trống = tắt ký) | Template lệnh ký, xem `.env.example` |
| `MAX_IPA_BYTES` | `2147483648` (2 GB) | Dung lượng IPA tối đa |
| `CHUNK_BYTES` | `4194304` (4 MB) | Kích thước mỗi phần tải lên |
| `RATE_LIMIT_UPLOADS_PER_HOUR` | `20` | Số lần tải lên tối đa mỗi IP/giờ |
| `TRUST_PROXY` | `0` | `1` khi chạy sau Caddy/Nginx |
| `PORT` / `HOST` | `3000` / `0.0.0.0` | Cổng/nghe |
| `DATA_DIR` | `./data` | Nơi lưu IPA, icon, metadata |
| `SESSION_SECRET` | tự sinh, lưu trong `DATA_DIR` | Ký cookie/token link có mật khẩu |
| `OPENSSL_PATH` | `openssl` | Binary openssl kiểm tra chứng chỉ |

## API chính

| Method | Đường dẫn | Mô tả |
|---|---|---|
| POST | `/api/uploads` | Tạo phiên tải chunk `{filename, size, expiry, password?}` |
| PUT | `/api/uploads/:id/chunks/:n` | Gửi phần thứ n (raw) |
| GET | `/api/uploads/:id` | Trạng thái để tải tiếp |
| POST | `/api/uploads/:id/complete` | Ghép + phân tích, trả app + link cài |
| POST | `/api/fetch-url` | Server tải IPA từ link HTTPS `{url, expiry, password?}` |
| POST/PUT/GET | `/api/sign-jobs…` | Tạo việc ký, gửi .p12/.mobileprovision, bắt đầu, xem log |
| POST/GET | `/api/udid/token`, `/api/udid/:token` | Lấy UDID |
| GET | `/i/:id` · `/i/:id/manifest.plist` · `/i/:id/app.ipa` · `/i/:id/qr.svg` | Trang cài + OTA |
| GET/DELETE | `/api/admin/apps`, `/api/admin/storage` | Quản trị (Bearer `ADMIN_TOKEN`) |

## Bảo mật — những gì server làm và không làm

- Mật khẩu link chỉ lưu hash scrypt; token quản trị so sánh timing-safe.
- Chứng chỉ ký: thư mục tạm 0700, file 0600, xóa ngay sau việc ký; mật khẩu không lưu/log.
  Giới hạn mật khẩu trên dòng lệnh zsign: xem mục trên.
- Tải từ link: chỉ HTTPS, chặn IP riêng tư/metadata, ghim IP chống DNS rebinding,
  kiểm tra lại mỗi chuyển hướng, giới hạn dung lượng/thời gian.
- Zip: chống path traversal, giới hạn số mục/tổng giải nén/tỉ lệ nén (zip bomb);
  chỉ trích xuất các mục nhỏ (Info.plist, provisioning, icon) với trần dung lượng.
- Server **không** quét mã độc trong IPA và **không** kiểm chứng app có an toàn hay không.
  Chỉ cài IPA từ nguồn bạn tin tưởng, và cân nhắc đặt mật khẩu/hạn ngắn cho link chia sẻ.
- Ai có link cài đặt (và mật khẩu nếu đặt) đều tải được file IPA. Đừng đăng link công khai
  nếu app không dành cho công chúng.

## Xử lý lỗi cài đặt thường gặp

| Hiện tượng | Nguyên nhân thường gặp | Cách xử lý |
|---|---|---|
| Bấm Cài đặt, không có gì xảy ra | Mở bằng trình duyệt trong app (Facebook/Zalo) hoặc không phải Safari; manifest không HTTPS | Sao chép link, mở bằng Safari; kiểm tra `PUBLIC_BASE_URL` là HTTPS |
| “Không thể cài đặt ứng dụng” | Chứng chỉ hết hạn/bị thu hồi; UDID chưa đăng ký (Ad Hoc); Bundle ID không khớp provisioning; SSL lỗi | Xem cảnh báo trên trang cài; lấy UDID đăng ký lại; ký lại bằng chứng chỉ còn hạn |
| “Nhà phát triển doanh nghiệp chưa được tin cậy” | Chưa tin cậy chứng chỉ | Cài đặt → Cài đặt chung → VPN & Quản lý thiết bị → Tin cậy |
| Cài xong app văng khi mở | Chứng chỉ bị Apple thu hồi/hết hạn sau khi cài | Ký lại bằng chứng chỉ khác còn hạn, cài lại |
| iOS 16+ báo cần Chế độ nhà phát triển | Chưa bật Developer Mode | Cài đặt → Quyền riêng tư & Bảo mật → Chế độ nhà phát triển → bật, khởi động lại |
| Tải lên lỗi giữa chừng | Mạng rớt / proxy giới hạn dung lượng | Tải lại (server giữ phần đã nhận trong phiên); tăng `max_size`/`client_max_body_size` ở proxy |

## Kiểm chứng lần đầu trên máy thật

Làm theo thứ tự này sau khi deploy, mỗi bước đạt mới đi tiếp:

1. `docker compose build` thành công (đặc biệt stage `zsign-build`) → `zsign -h` chạy được.
2. Mở web qua HTTPS, không còn cảnh báo vàng; tải lên một IPA **đã ký Enterprise còn hạn**.
3. Quét QR bằng iPhone → Safari mở trang cài → bấm Cài đặt → app cài và mở được
   (tin cậy chứng chỉ nếu được hỏi).
4. Điền `ZSIGN_ARGS_TEMPLATE` theo `zsign -h`, ký lại một IPA chưa ký bằng chứng chỉ +
   provisioning thật của bạn → cài bản đã ký trên iPhone.
5. Thử lấy UDID trên iPhone thật và đối chiếu với UDID trong provisioning Ad Hoc.

Bước nào thất bại, log của server (`docker compose logs -f`) và log việc ký trên web
là nơi xem đầu tiên.

## Chạy test

```bash
npm test   # 52 kiểm tra: chunk, phân tích, manifest, mật khẩu/hạn, SSRF, UDID, admin,
           # plumbing ký với zsign giả + chứng chỉ tự sinh lúc chạy (không ký thật)
```

## Cấu trúc thư mục

```
server.js            Server chính (API, OTA, ký, UDID, admin)
lib/plist.js         Đọc plist XML + binary + plist trong CMS
lib/zip.js           Đọc zip an toàn (chống traversal/zip bomb, ZIP64)
lib/ipa.js           Phân tích IPA + provisioning + icon
lib/png.js           Chuyển icon CgBI của Apple sang PNG thường
lib/qr.js            Sinh mã QR (SVG) tại server, không CDN
public/              Giao diện tiếng Việt (index, admin, CSS, JS)
test/run-tests.js    Test tích hợp với IPA giả lập
Dockerfile           Build zsign từ upstream + server Node
docker-compose.yml   Chạy production sau reverse proxy
.env.example         Mẫu cấu hình
```
