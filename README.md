# Bài tập 10 · Xác thực JWT với Nimbus

Ví dụ Spring Boot 3 và Spring Security 6 theo bài giảng ngày 14/12/2026. Thư viện **Nimbus JOSE + JWT** ký và xác minh access token bằng HS256. Spring Data JPA lưu từng phiên trong H2.

## Chạy thử

Cài JDK 17 hoặc 21 và đặt JAVA_HOME trỏ tới JDK. Tại thư mục chứa pom.xml, chạy trong PowerShell:

```powershell
.\mvnw.cmd test
.\mvnw.cmd spring-boot:run
```

Nếu đã có Maven, dùng `mvn test` và `mvn spring-boot:run`. Trên Linux/macOS dùng `./mvnw`. Lần đầu cần Internet để tải thư viện.

1. Mở [trang đăng nhập](http://127.0.0.1:8080/login), chọn **Đăng ký**, nhập họ tên, email và mật khẩu từ 6 ký tự (tối đa 72 byte). Đăng ký thành công sẽ tự đăng nhập.
2. Trang **Hồ sơ** gọi API bằng Fetch AJAX, hiển thị người dùng hiện tại, thời gian hết hạn và danh sách tài khoản. Dùng dữ liệu giả để thử vì mọi tài khoản đăng nhập đều xem được danh sách theo ví dụ.
3. Bấm **Làm mới token**, sau đó **Thu hồi phiên và đăng xuất**. Xem các yêu cầu trong Network của trình duyệt. Giao diện cũng tự làm mới trước hạn 30 giây khi mở trang hồ sơ.

## API

Gửi JSON với Content-Type application/json. Hai API GET yêu cầu header `Authorization: Bearer <token>`.

| Phương thức | Đường dẫn | Dữ liệu và kết quả |
|---|---|---|
| POST | /auth/signup | fullName, email, password → hồ sơ |
| POST | /auth/login | email, password → token, expiresIn (ms), refreshToken, refreshExpiresAt |
| GET | /users/me | Hồ sơ của chủ token |
| GET | /users hoặc /users/ | Danh sách người dùng, không trả mật khẩu |
| POST | /auth/refresh | refreshToken → cặp token mới |
| POST | /auth/revoke | refreshToken → 204, thu hồi cả phiên |

Ví dụ đăng ký:

```json
{"fullName":"Nguyễn An","email":"an@example.org","password":"Demo2026!"}
```

Dữ liệu sai trả 400, sai thông tin đăng nhập hoặc token hết hiệu lực trả 401, tài khoản khóa khi đăng nhập trả 403, trùng email trả 409.

## Quản lý phiên trong database

- Bảng USERS lưu mật khẩu băm bằng BCrypt. Bảng TOKEN_SESSIONS lưu jti, tài khoản, SHA-256 của refresh token, mốc cấp, hai hạn dùng, thời điểm và lý do thu hồi.
- Mỗi lần đăng nhập tạo một phiên riêng. JwtFilter kiểm tra thuật toán, chữ ký, issuer, hạn dùng, chủ thể và jti còn hiệu lực trong database. Access token dùng trong 15 phút.
- Refresh token là 32 byte ngẫu nhiên, có hạn 7 ngày. Khi refresh, giao dịch khóa dòng cũ, đánh dấu ROTATED rồi tạo phiên mới. Hai yêu cầu đồng thời chỉ có một yêu cầu thành công. Đăng xuất đánh dấu LOGOUT. Các phiên trên thiết bị khác vẫn hoạt động.
- Dữ liệu nằm trong ./data/bt10.mv.db. Khi ứng dụng đã dừng, mở bằng H2 với JDBC URL `jdbc:h2:file:./data/bt10` từ thư mục dự án (sa, mật khẩu trống theo cấu hình demo). Kiểm tra lịch sử bằng câu lệnh sau.

```sql
SELECT jti, issued_at, access_expires_at, refresh_expires_at, revoked_at, reason
FROM token_sessions ORDER BY issued_at DESC;
```

Mặc định ứng dụng chỉ lắng nghe trên máy cục bộ và sinh khóa ký mới mỗi lần khởi động. Access token cũ khi đó mất hiệu lực, refresh token hợp lệ vẫn có thể đổi cặp mới. Muốn giữ khóa, đặt biến môi trường JWT_SECRET_BASE64 chứa ít nhất 32 byte ngẫu nhiên được mã hóa Base64. Không commit khóa hoặc dữ liệu thật. Bản demo dùng sessionStorage, cần xem lại cách lưu token và phân quyền trước khi triển khai thực tế.

## Kiểm thử

ApplicationTests dùng MockMvc và H2 trong bộ nhớ. Các trường hợp gồm đăng ký, đăng nhập, truy cập có xác thực, token bị sửa, thiếu token, tài khoản khóa, email trùng, phiên hết hạn trong database, xoay vòng, thu hồi và hai yêu cầu refresh đồng thời.
