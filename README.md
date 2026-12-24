# 🍲 Lẩu IPA — cài đặt app iOS từ file .ipa (sideload / OTA)

Web tiếng Việt để phân tích file `.ipa`, tạo link cài đặt OTA
(`itms-services`) + mã QR, và host trang cài đặt riêng. Repo có hai bản chạy
song song, dùng chung một lõi phân tích IPA/QR đã kiểm chứng:

| | Bản Workers (`worker/`) | Bản server VPS/Docker (`server/`) |
|---|---|---|
| Chạy ở đâu | Cloudflare Workers + MediaFire (R2 tùy chọn) | VPS Linux của bạn (Docker) |
| Phân tích IPA | ✅ trong trình duyệt + trên MediaFire/R2 | ✅ trên server |
| Manifest + link cài + QR | ✅ | ✅ |
| Lưu file IPA, trang cài riêng | ✅ MediaFire (mặc định) hoặc R2 tùy chọn | ✅ ổ đĩa server |
| Lấy UDID | ✅ khi bật R2 | ✅ |
| **Ký lại IPA bằng chứng chỉ (.p12 + .mobileprovision)** | ❌ Workers không chạy được zsign/binary | ✅ qua zsign |
| Tải IPA từ link ngoài về kho | ❌ (chống lạm dụng; dùng link trực tiếp ở chế độ không lưu file) | ✅ có chống SSRF |

> **Giới hạn thật của iOS (đọc trước):** chỉ IPA đã ký hợp lệ — chứng chỉ
> Enterprise, hoặc Ad Hoc/Development có đăng ký UDID của máy — mới cài qua
> Safari được. IPA chưa ký **không cài trực tiếp từ Safari được**, không web
> nào bỏ qua được. Muốn ký lại: dùng bản `server/` trên VPS với chứng chỉ của
> chính bạn, hoặc AltStore/SideStore/Feather/ESign. Không gửi chứng chỉ .p12
> hay mật khẩu lên bản Workers — nó không nhận và không ký được.

## Bản Workers

Địa chỉ đang chạy: `https://lau-ipa.khahdihdz.workers.dev`

### Lưu IPA trên MediaFire (mặc định, không cần R2, không cần secret)

1. Tải file `.ipa` đã ký lên **tài khoản MediaFire của chính bạn**, đặt file
   ở chế độ công khai (public / anyone with the link), không đặt mật khẩu.
2. Dán link file (dạng
   `https://www.mediafire.com/file/<mã-file>/ten-file.ipa/file`) vào mục 3
   trên trang chủ.
3. Web tạo trang cài đặt ngắn `/mf/<mã-file>` + mã QR. Worker lấy link tải
   trực tiếp `download*.mediafire.com` từ trang file công khai tại thời điểm
   yêu cầu (chỉ cache tối đa 5 phút trong bộ nhớ vì link trực tiếp có thể
   hết hạn), phân tích IPA bằng range read (central directory +
   Info.plist/mobileprovision/icon, có trần byte đọc và chống path
   traversal/zip bomb), sinh `manifest.plist` trỏ về proxy
   `/mf/<mã-file>/file.ipa` để iOS không phụ thuộc link trực tiếp hết hạn,
   và proxy file theo luồng (streaming, chuyển tiếp Range, không nạp cả file
   vào bộ nhớ). Chỉ các đường dẫn đúng dạng mã file MediaFire mới được proxy,
   và chuyển hướng chỉ được ở lại máy chủ `download*.mediafire.com`.
4. File đã xóa/để riêng tư/đặt mật khẩu/captcha đều báo lỗi đúng nguyên nhân.
   Nếu máy chủ tải không hỗ trợ Range nên không phân tích tự động được, trang
   cài đặt cho nhập tay tên app/Bundle ID/phiên bản thay vì trang chết.

Giới hạn nói thẳng:

- Web **không tải file lên MediaFire thay bạn được**. Việc đó cần thông tin
  đăng nhập/API của tài khoản MediaFire đặt làm secret của Worker — hiện
  không có, và **không gửi mật khẩu MediaFire qua chat**. Đây là hướng mở
  rộng tương lai chỉ khi chủ web tự đặt secret theo tài liệu API chính thức.
- Cách lấy link trực tiếp dựa trên cấu trúc trang file công khai hiện tại của
  MediaFire; MediaFire đổi cấu trúc, chặn bot/captcha hoặc đổi chính sách
  hotlink thì tính năng này có thể ngừng hoạt động cho tới khi cập nhật code.
- Giới hạn dung lượng file, băng thông và thời gian giữ file phụ thuộc gói
  MediaFire của bạn (chưa kiểm chứng theo từng gói). File bị xóa/đổi sang
  riêng tư trên MediaFire thì trang cài đặt cũng không tải được nữa.

### Chế độ không lưu file (IPA đã host HTTPS sẵn)

- Kéo-thả file `.ipa` để phân tích ngay trong trình duyệt: icon (kể cả icon
  CgBI của iOS), tên app, Bundle ID, phiên bản/build, iOS tối thiểu, kiến trúc
  Mach-O, loại + hạn provisioning profile, cảnh báo hết hạn/chưa ký. Đọc được
  Info.plist dạng XML và binary. File không gửi lên máy chủ.
- Dán link HTTPS trực tiếp tới IPA đã ký đã host sẵn → tạo `manifest.plist`
  tại `/manifest.plist?ipa=…&bid=…&name=…&version=…(&icon=…)`, link cài
  `itms-services`, và **link rút gọn `/s/<token>`** (tham số đã nén + checksum)
  để mã QR vừa sức chứa (~213 byte mức M) thay vì link itms-services dài.
  Mọi tham số đều được kiểm tra (chỉ HTTPS, giới hạn độ dài, escape XML);
  token bị sửa/hỏng bị từ chối.
- Tạo profile `.mobileconfig` lấy UDID trỏ về callback HTTPS của bạn.
- Hướng dẫn tiếng Việt: tin cậy chứng chỉ, Chế độ nhà phát triển, UDID,
  AltStore/SideStore, lỗi thường gặp.

### Chế độ kho R2 (tùy chọn phụ, bật khi có binding `IPA_BUCKET`)

Tự kích hoạt khi Worker có binding R2 tên `IPA_BUCKET`; chưa có thì mục tải
lên R2 ẩn thành ghi chú tùy chọn và MediaFire vẫn là cách lưu mặc định. Khi
đã bật:

- Tải IPA lên theo từng phần qua R2 multipart (mặc định phần 8 MiB, tối đa
  2 GiB, có tiến trình + hủy). R2 yêu cầu mỗi phần trừ phần cuối tối thiểu
  5 MiB và bằng nhau.
- Phân tích IPA trên máy chủ bằng range read (chỉ đọc central directory +
  Info.plist/mobileprovision/icon, có chống path traversal/zip bomb).
- Trang cài riêng `/i/<mã>` + manifest + QR + tải IPA hỗ trợ Range, thời hạn
  link 24 giờ / 7 ngày / vĩnh viễn (kiểm tra lười khi truy cập, không dùng
  cron), mật khẩu link tùy chọn (chỉ lưu hash PBKDF2; token ngắn hạn nhúng vào
  manifest vì iOS không gửi cookie khi cài).
- Lấy UDID trực tiếp: tạo profile, máy gửi UDID về, hiện trên web.
- Quản trị `/admin`: danh sách/dung lượng/xóa, khóa bằng secret `ADMIN_TOKEN`
  (chưa đặt secret thì quản trị tắt và báo rõ).
- Giới hạn tốc độ tải lên theo IP là best-effort trong từng isolate của
  Workers, không phải giới hạn cứng toàn cục.

### Deploy bản Workers

Cách 1 — wrangler (khuyến nghị khi tự deploy):

```bash
cd worker
npm install          # cài wrangler (devDependency)
npx wrangler login
# Mặc định deploy luôn được: lưu IPA trên MediaFire, không cần R2/secret.
# Khối [[r2_buckets]] trong wrangler.toml đang comment sẵn (R2 tùy chọn).
npx wrangler deploy
```

Bật thêm kho R2 (tùy chọn phụ, không bắt buộc):

1. Vào Cloudflare Dashboard → R2 → bật R2 cho tài khoản (có thể cần thêm
   phương thức thanh toán dù dùng trong hạn mức miễn phí) → tạo bucket tên
   `lau-ipa`. Hoặc bằng lệnh: `npx wrangler r2 bucket create lau-ipa`.
2. Bỏ comment khối `[[r2_buckets]]` trong `worker/wrangler.toml` (binding
   `IPA_BUCKET` → bucket `lau-ipa`).
3. Đặt secret quản trị: `npx wrangler secret put ADMIN_TOKEN`
   (tùy chọn thêm `SESSION_SECRET`; không đặt thì Worker tự sinh và lưu trong
   bucket tại `meta/session-secret.txt`).
4. `npx wrangler deploy` lại. Mở web, badge góc trên phải hiện
   “Lưu IPA: MediaFire + R2”.

Cách 2 — deploy một file qua Cloudflare API: file
`worker/dist/worker.js` là bản ghép một file ES module duy nhất (sinh bằng
`node worker/scripts/build-dist.mjs`, không dependency, không API Node),
upload làm Worker script `lau-ipa` rồi bật route workers.dev. MediaFire chạy
ngay không cần binding/secret; binding R2 và secret chỉ gắn thêm sau trong
Dashboard/wrangler nếu muốn bật kho R2 tùy chọn.

Cấu hình trong `worker/wrangler.toml`: `MAX_IPA_BYTES` (mặc định 2 GiB),
`UPLOAD_PART_BYTES` (mặc định 8 MiB), `RATE_LIMIT_UPLOADS_PER_HOUR`
(mặc định 20), `PUBLIC_BASE_URL` (chỉ đặt khi dùng tên miền riêng HTTPS).
`compatibility_date = "2025-01-01"`.

### Deploy tự động bằng GitHub Actions (tùy chọn)

File mẫu nằm ở `docs/github-actions-deploy.yml.txt`. Để dùng:

1. Trên GitHub, tạo file `.github/workflows/deploy.yml` bằng giao diện web và
   dán nội dung file mẫu vào (một số công cụ tự động không push được thư mục
   `.github/workflows` nên repo để dạng `.txt`).
2. Tạo API token Cloudflare có quyền sửa Workers (và R2 nếu deploy kèm
   binding), rồi vào repo → Settings → Secrets and variables → Actions, tự
   thêm hai secret: `CLOUDFLARE_API_TOKEN` và `CLOUDFLARE_ACCOUNT_ID`.
   **Tự nhập trên GitHub, không gửi token qua chat.**
3. Push lên nhánh `main` là workflow chạy `wrangler deploy` trong `worker/`.

## Bản server VPS/Docker

Xem `server/README.md`: deploy Docker Compose trên VPS + tên miền HTTPS,
tải IPA chunk/resume, ký lại bằng zsign với chứng chỉ của bạn, UDID, quản trị.
Lưu ý phần ký đang gate sau biến `ZSIGN_ARGS_TEMPLATE` — phải tự chạy
`zsign -h` trên bản build của bạn rồi điền mẫu lệnh, repo không đoán flag.

## Kiểm chứng

- Bản Workers: `cd worker && npm test` — 109 kiểm tra Node thuần với
  **mock fetch MediaFire + mock R2** (không cần wrangler/tài khoản thật): QR
  giải mã độc lập (syndrome Reed–Solomon = 0 + payload round-trip, version
  1–10), link rút gọn `/s/<token>` vừa sức chứa QR + token bị sửa bị từ chối,
  MediaFire resolve/phân tích range read/trang cài/manifest/proxy Range/
  file xóa-riêng tư-captcha-mật khẩu/link thư mục-host lạ, phương án nhập tay
  khi không Range, manifest stateless + chống lạm dụng/XSS, lõi phân tích
  phía trình duyệt trên IPA giả lập (kể cả binary plist), luồng R2 tải phần →
  phân tích → trang cài → manifest → Range → mật khẩu → hết hạn → UDID →
  quản trị, hành vi khi chưa có binding, và bundle `dist/worker.js`.
- Bản server: `cd server && npm test` — 62 kiểm tra với IPA giả lập + zsign giả.

**Chưa kiểm chứng (nói thẳng):** trang file MediaFire thật với file công khai
thật (test hiện tại dùng mock fetch theo cấu trúc trang đã biết), giới hạn
dung lượng/băng thông theo gói MediaFire, bucket R2 thật và deploy wrangler
thật, quét QR bằng iPhone thật, cài OTA thật trên iPhone (cần IPA đã ký hợp
lệ + máy thật), giải mã icon CgBI với icon iOS thật, ký thật bằng zsign.
Giới hạn CPU của Workers gói Free có thể ảnh hưởng phân tích IPA lớn — chưa
đo trên tài khoản thật.

## Cấu trúc repo

```text
lau-ipa/
├── README.md                 ← file này
├── docs/
│   └── github-actions-deploy.yml.txt
├── worker/                   ← bản Cloudflare Workers
│   ├── wrangler.toml
│   ├── package.json
│   ├── src/
│   │   ├── index.js          ← định tuyến + API
│   │   ├── ui.js             ← giao diện + /core.js
│   │   ├── client.js         ← JS trang chủ (/app.js)
│   │   └── lib/              ← plist/zip/ipa/png/qr/util/mediafire (lõi dùng chung)
│   ├── scripts/build-dist.mjs
│   ├── dist/worker.js        ← bản ghép một file để deploy qua API
│   └── test/run-tests.mjs
└── server/                   ← bản VPS/Docker v1.0.1 (ký zsign)
    ├── server.js, lib/, public/, test/
    ├── Dockerfile, docker-compose.yml, .env.example
    └── README.md
```

Giấy phép: MIT.
