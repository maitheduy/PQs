# PQ Signer · Ký số hậu lượng tử cho ảnh và PDF

Ứng dụng cục bộ bằng Python và PyQt6. Mã nguồn mở trực tiếp trong VS Code.
ML-DSA-65 được gọi qua thư viện `cryptography` theo FIPS 204.

## Mở trên Mac

Giải nén, mở thư mục `PQ-Signer` trong VS Code và chạy trong Terminal.
Dùng Python 3.12 hoặc 3.13 phiên bản 64-bit. Việc cài thư viện cần mạng.
Sau khi cài, các thao tác tạo khóa, ký và xác minh chạy cục bộ.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
python -m unittest -v
python pq_signer.py
```

Trong VS Code có thể dùng **Python: Select Interpreter** để chọn
`.venv/bin/python`.

## Ký và gửi

1. Trong **Quản lý khóa**, tạo cặp khóa với tên hiển thị và mật khẩu mạnh.
   Xuất tệp khóa công khai `.pub.bin`. Đối chiếu toàn bộ dấu vân tay SHA-256
   qua một kênh độc lập trước khi ghi nhận danh tính trên máy xác minh.
2. Trong **Ký**, chọn PNG, JPEG hoặc PDF. Tùy chọn thêm ô xác minh tạo
   một bản mới có dải thông tin dưới ảnh, hoặc thêm trang cuối cho PDF.
   Với ảnh JPEG, bản có ô xác minh xuất dưới dạng PNG.
3. Nhập mật khẩu và lưu ZIP. Gửi ZIP để người nhận xác minh. Có thể gửi
   thêm bản ảnh hoặc PDF lấy từ bên trong ZIP để xem.
4. Người nhận mở **Xác minh chữ ký**. Muốn xác thực danh tính, người nhận
   phải nhập khóa công khai và đối chiếu dấu vân tay với nguồn độc lập
   trước khi gắn danh tính đã xác nhận vào khóa đó.

Nếu bỏ chọn ô xác minh, ZIP chứa đúng từng byte của tệp nguồn. Nếu bật,
chữ ký bảo vệ bản đã thêm ô xác minh. Tệp đầu vào trên đĩa được giữ nguyên.
Ô xác minh là thông tin hiển thị. Chữ ký mật mã nằm trong gói ZIP.
Ứng dụng dùng chữ ký tách rời, chưa tích hợp chữ ký nhúng kiểu PAdES
mà trình đọc PDF có thể tự xác minh.

## CLI

```bash
python cli_verify.py signed_certificate.zip
python cli_verify.py signed_certificate.zip --trusted-fp DAU_VAN_TAY_64_HEX --require-trusted
```

Thay `DAU_VAN_TAY_64_HEX` bằng dấu vân tay thật.
`--trusted-fp` kiểm tra khóa kỳ vọng. `--require-trusted` yêu cầu có bản ghi
danh tính tương ứng trong kho tin cậy. CLI in JSON và thoát với mã 0 nếu
đáp ứng điều kiện đã chọn, 1 nếu không.

## Định dạng và quyền cấp

ZIP gồm một tài liệu, `manifest.json`, `signature.bin`, `pubkey.bin`
và `README.txt`. Khóa công khai là 1952 byte thô, chữ ký tách rời là
3309 byte. ML-DSA-65 ký trực tiếp chuỗi byte UTF-8 của `manifest.json`.
Bản kê chứa SHA-256 của đúng tài liệu trong ZIP, UUID hồ sơ, dấu vân tay
khóa, tên tự khai và thời gian theo đồng hồ máy ký.
Trình xác minh kiểm tra chữ ký trên byte bản kê gốc rồi băm tài liệu
theo khối. Tên tệp ZIP và thời gian hệ thống không có vai trò như dấu
thời gian được chứng thực.

Bản này dùng thư mục riêng `~/.pq_signer_mldsa`; khóa riêng là PKCS#8
mã hóa mật khẩu. Kho khóa của bản thử liboqs cũ dùng định dạng khác và
không tự di chuyển. Sao lưu kho khóa và mật khẩu riêng biệt. Không chia
sẻ tệp `.private.pem`. Test dùng thư mục tạm và khóa tạo riêng.

UUID giúp phân biệt từng lần phát hành. Một bản sao giữ nguyên UUID.
Để cấp văn bằng chính thức, đơn vị cấp cần quản lý thẩm quyền người ký,
công bố khóa qua kênh chính thức và quản lý trạng thái hồ sơ. Bản này
chưa triển khai sổ cấp, thu hồi liên máy hoặc dấu thời gian tin cậy.

- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
- [Tài liệu ML-DSA của cryptography](https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mldsa/)

## Phát hành

Trang Vercel phục vụ hướng dẫn và liên kết tải mã nguồn. Ứng dụng PyQt6
ký và xác minh cục bộ trên máy tính.

Sau khi chạy kiểm thử, đánh dấu một bản phát hành bằng annotated tag:

```bash
git switch main
git pull --ff-only
git tag -a v0.1.0 -m "PQ Signer v0.1.0"
git push origin v0.1.0
```

Khi có thay đổi, push commit lên nhánh production đã bật trong dự án
Vercel để cập nhật trang. Tag dùng đánh dấu phiên bản mã nguồn.
