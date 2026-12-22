# Hệ thống Hồ sơ Bệnh án Điện tử Zero Trust (Zero Trust EHR System)

Tài liệu hướng dẫn chi tiết cách cài đặt, cấu hình và chạy hệ thống khi clone/pull mã nguồn từ GitHub về máy mới.

---

## 1. Cấu trúc mã nguồn & Branch

Do dự án được tách nhánh trên GitHub, khi tải về cần lưu ý:
* Branch **`main`**: Chứa mã nguồn Backend (`backend/main.py`, `database.py`, các file mô hình AI `*.pkl`).
* Branch **`frontend-html`**: Chứa giao diện HTML, CSS và JS (`*.html`, `public/css/`, `public/js/`).

---

## 2. Yêu cầu môi trường trước khi chạy

* **Python**: Phiên bản `3.9` trở lên (khuyến nghị `3.10` hoặc `3.11`).
* **SQL Server**: Microsoft SQL Server (bản Express hoặc Developer) + **SQL Server Management Studio (SSMS)**.
* **ODBC Driver**: `ODBC Driver 17 for SQL Server` (hoặc `ODBC Driver 18 for SQL Server`).
* **Trình duyệt web**: Chrome / Edge.

---

## 3. Các vấn đề bắt buộc phải chỉnh sửa theo máy mới

### 3.1. Chỉnh tên SQL Server (`DB_SERVER`)
Mở file **`backend/database.py`** (hoặc file `.env` nếu máy bạn còn dùng `.env`):
1. Mở **SSMS**, copy đúng dòng **Server name** ở màn hình đăng nhập (ví dụ: `DESKTOP-ABC\SQLEXPRESS`, `LAPTOP-123` hoặc `.`).
2. Thay thế giá trị `ANH-VU` cũ thành tên Server của máy bạn:
   ```python
   DB_SERVER = "TEN_SERVER_CUA_BAN"
   DB_NAME = "EHR_DB"
   ```
3. Đảm bảo đã tạo và import đầy đủ database **`EHR_DB`** (gồm các bảng `users`, `patients`, `appointments`, `medical_records`, `lab_orders`, `audit_logs`) vào SQL Server.

### 3.2. Cấu hình Email gửi mã OTP (2FA) & Khiếu nại mở khóa
Trong file **`backend/main.py`**, tìm 3 dòng cấu hình email ở đầu file:
```python
SENDER_EMAIL = "email_cua_ban@gmail.com"
SENDER_APP_PASSWORD = "16_ky_tu_app_password"
ADMIN_EMAIL = "email_nhan_canh_bao@gmail.com"
```
**Lưu ý quan trọng:**
* **Không** dùng mật khẩu đăng nhập Gmail thông thường.
* Phải bật **Xác minh 2 bước (2-Step Verification)** trong Google Account → truy cập `https://myaccount.google.com/apppasswords` → tạo **Mật khẩu ứng dụng** gồm **16 chữ cái thường** và dán vào `SENDER_APP_PASSWORD`.
* Nếu dùng chung tài khoản Gmail đã cấu hình sẵn thì giữ nguyên không cần đổi.

### 3.3. Kiểm tra các file mô hình AI (`*.pkl`)
Đảm bảo trong thư mục `backend/` có đủ 2 file mô hình để AI hoạt động:
* `security_ai_model.pkl`
* `encoder_action.pkl`

---

## 4. Cài đặt thư viện Python

Mở Terminal (hoặc PowerShell) tại thư mục **`backend/`** và chạy lệnh:

```powershell
pip install fastapi uvicorn pyodbc passlib[bcrypt] bcrypt==4.0.1 pyjwt joblib pandas scikit-learn cryptography python-multipart
```

*(Ghi chú: Cố định `bcrypt==4.0.1` để tránh lỗi tương thích với `passlib` trên các bản Python mới.)*

## 5. Cách chạy hệ thống

### Bước 1: Khởi chạy Backend (FastAPI)
Tại Terminal đang đứng trong thư mục **`backend/`**, chạy lệnh:

```powershell
uvicorn main:app --reload --port 8000
```

* Thành công khi thấy dòng:
  * `[INFO] AI Security Core (4-feature Isolation Forest) đã khởi động thành công!`
  * `Uvicorn running on http://127.0.0.1:8000`
* Có thể kiểm tra nhanh danh sách API tại: `http://127.0.0.1:8000/docs`.

### Bước 2: Mở giao diện Frontend
* Mở trực tiếp file **`login.html`** bằng trình duyệt (Chrome/Edge) hoặc dùng tiện ích **Live Server** trong VS Code.
* Không tắt cửa sổ Terminal đang chạy Backend trong suốt quá trình sử dụng.

---
