# SecureVault – Hệ thống Quản lý Mật khẩu Cá nhân An toàn

Đồ án cuối môn **Kỹ thuật lập trình hướng đối tượng** – Học viện Công nghệ Bưu chính Viễn thông (PTIT).

| Thông tin | Chi tiết |
| :--- | :--- |
| **Sinh viên thực hiện** | Đoàn Ngọc Dinh (Dự án cá nhân 100%) |
| **Mã sinh viên** | B23DTCN117 |
| **Lớp** | D23TXCN-04B |
| **Giảng viên hướng dẫn** | Nguyễn Hoàng Anh |

---

## 1. Tính năng chính
- **Xác thực & Phân quyền (RBAC):** Đăng ký, đăng nhập Form Login, phân quyền `USER`/`ADMIN`, băm mật khẩu BCrypt (cost 12), bảo vệ CSRF, chống Session Fixation và giới hạn tối đa 2 phiên đồng thời.
- **Quản lý Kho mật khẩu (Vault CRUD):** Lưu trữ, tìm kiếm, thêm/sửa/xóa tài khoản; mã hóa tự động **AES-256-GCM** cho cả mật khẩu và ghi chú; kiểm tra quyền sở hữu (`getOwned`) chống IDOR.
- **Password Generator:** Sinh mật khẩu 12–64 ký tự bằng `SecureRandom`, loại bỏ ký tự dễ nhầm lẫn (`I, O, l, 0, 1`), đảm bảo xuất hiện đủ các nhóm ký tự đã chọn.
- **Password Strength Evaluator:** Đánh giá độ mạnh mật khẩu 0–100 cục bộ theo độ dài, đa dạng nhóm ký tự, mẫu phổ biến và chuỗi lặp ký tự.
- **Security Audit:** Quét toàn bộ Vault cục bộ để phát hiện mật khẩu yếu (`< 65` điểm), mật khẩu dùng trùng và tính điểm an toàn tổng quan `/100`.
- **Xác thực đa yếu tố (MFA – TOTP):** Cài đặt chuẩn **RFC 6238** (HMAC-SHA1, 6 chữ số, chu kỳ 30 giây, sai số ±30s), tạo mã QR PNG cục bộ qua **Google ZXing 3.5.3**, sinh 8 mã dự phòng dùng một lần băm BCrypt và cưỡng chế xác minh qua `MfaEnforcementFilter`.
- **Backup & Restore (`.svault`):** Xuất bản sao lưu JSON mã hóa AES-256-GCM; khôi phục chế độ gộp (merge), bỏ qua bản ghi trùng `(serviceName, loginUsername)`, giới hạn tối đa 5.000 bản ghi.
- **Trang Quản trị (Admin Dashboard):** Thống kê số người dùng `USER`, tổng số bản ghi Vault và khóa/mở khóa tài khoản `USER` (bảo vệ không cho khóa `ADMIN`, không hiển thị mật khẩu người dùng).

---

## 2. Công nghệ sử dụng
- **Java 23**, **Spring Boot 3.5.5**, **Spring Security 6**, **Spring Data JPA (Hibernate)**
- **Thymeleaf**, **Bootstrap 5.3.3**
- **Microsoft SQL Server** (`mssql-jdbc`)
- **Google ZXing 3.5.3** (sinh ảnh QR cục bộ trên server, không gọi API mạng bên ngoài)
- **JUnit 5 & Mockito** (bộ kiểm thử đơn vị cho các dịch vụ mật mã và nghiệp vụ)

---

## 3. Hướng dẫn cài đặt và chạy dự án

### Bước 1: Chuẩn bị cơ sở dữ liệu SQL Server
1. Tạo database `PasswordManager` và tài khoản `passwordmanager_app` có quyền đọc/ghi.
2. Nếu nâng cấp từ database cũ, sao lưu trước rồi chạy tệp `database/migration.sql` trên database `PasswordManager`.

### Bước 2: Thiết lập biến môi trường
Không lưu mật khẩu SQL Server hoặc khóa chủ AES trực tiếp trong Git. Sao chép `set-env.ps1.example` thành `set-env.ps1`, điền giá trị thực tế và nạp biến môi trường trên PowerShell:

```powershell
$env:DB_URL="jdbc:sqlserver://localhost:1433;databaseName=PasswordManager;encrypt=true;trustServerCertificate=true"
$env:DB_USERNAME="passwordmanager_app"
$env:DB_PASSWORD="YOUR_SQL_PASSWORD"
$env:APP_CRYPTO_MASTER_KEY="YOUR_BASE64_32_BYTE_AES_KEY"
```

Sinh khóa AES-256 (32 byte Base64) mới khi cài đặt sạch:
```powershell
$bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
[Convert]::ToBase64String($bytes)
```

> **Lưu ý dữ liệu cũ:** Nếu chạy với database đã có bản ghi Vault/MFA cũ, hãy dùng đúng giá trị khóa chủ đã mã hóa dữ liệu trước đó cho `APP_CRYPTO_MASTER_KEY`.

### Bước 3: Chạy kiểm thử và khởi động ứng dụng
- **Chạy bằng NetBeans 24 (JDK 23 + Maven Bundled):**
  1. Mở NetBeans → *File → Open Project* → chọn thư mục dự án (chứa `pom.xml`).
  2. Chuột phải dự án → *Clean and Build* (tự chạy biên dịch và toàn bộ JUnit 5 tests).
  3. Chọn *Run Project* (`nbactions.xml` ánh xạ sang `spring-boot:run`).
- **Chạy bằng Maven dòng lệnh:**
  ```powershell
  mvn clean test
  mvn spring-boot:run
  ```
- Truy cập: `http://localhost:8080`

### Bước 4: Cấp quyền ADMIN cho tài khoản quản trị
Đăng ký tài khoản bình thường tại `/register`, sau đó chạy SQL trong SSMS:
```sql
USE PasswordManager;
UPDATE dbo.users SET role = 'ADMIN' WHERE username = 'your_admin_username';
```
