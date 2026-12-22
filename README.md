# Hệ thống Hồ sơ Bệnh án Điện tử Zero Trust (EHR Zero Trust System)

Hệ thống quản lý Hồ sơ Bệnh án Điện tử (EHR) xây dựng theo kiến trúc **Zero Trust** (*"Never trust, always verify"*), tích hợp Backend FastAPI đóng gói bằng Docker, cơ sở dữ liệu Microsoft SQL Server, giao diện Web trực tiếp từ FastAPI, xác thực 2 bước qua Email OTP, kiểm soát truy cập RBAC/ABAC, mã hóa dữ liệu lâm sàng và mô hình phát hiện bất thường **UEBA V2**.

## Tính năng chính

- **Xác thực & 2FA/OTP qua Email:** Đăng nhập kiểm tra mật khẩu kết hợp mã OTP 6 số gửi qua Gmail SMTP (`SSL/465`, hiện cấu hình hạn dùng 30 giây).
- **Kiểm soát truy cập (RBAC & ABAC):** Phân quyền theo vai trò (Admin, Bác sĩ, ...) và giới hạn phạm vi hồ sơ bệnh nhân được phép truy cập (`ALL` hoặc từng mã hồ sơ như `EHR-BN01`).
- **Bảo mật dữ liệu & Nhật ký kiểm toán:** Mã hóa dữ liệu lâm sàng (`AES-256-GCM`), chuỗi băm chống chỉnh sửa nhật ký (`Hash Chain`), hỗ trợ sao lưu lưu trữ đám mây tương thích AWS S3.
- **Giám sát AI (UEBA V2):** Mô hình phát hiện hành vi bất thường (`ueba-v2-20261222-083022`, huấn luyện trên `7740` mẫu, F1-score `0.7836`) dựa trên 7 đặc trưng: `hour`, `is_off_hours`, `is_internal_ip`, `action_code`, `req_count_5m`, `decrypt_count_10m`, `fail_or_warn_15m`.
- **Tự động cách ly & cảnh báo:** Tự động khóa tài khoản khi phát hiện vi phạm, gửi email cảnh báo cho quản trị viên (`ADMIN_EMAIL`) và hỗ trợ gửi yêu cầu mở khóa tài khoản.

## Cấu trúc thư mục

```text
ehr-zero-trust-system/
├── .gitignore
├── README.md
├── backend/
│   ├── Dockerfile
│   ├── docker-compose.yml
│   ├── .dockerignore
│   ├── .env.example              # File mẫu biến môi trường (copy thành .env)
│   ├── requirements.txt
│   ├── start_localhost.bat       # Chạy dự phòng không dùng Docker (Windows)
│   ├── main.py                   # Backend FastAPI + mount Frontend + SMTP + UEBA V2
│   ├── database.py               # Kết nối SQL Server
│   ├── database.sql              # Script khởi tạo cơ sở dữ liệu EHR
│   ├── upgrade_cloud_ai.sql      # Script nâng cấp bảng phục vụ Cloud & AI
│   ├── cloud_ai_upgrade.py       # Module tích hợp Cloud Backup & AI
│   ├── generate_logs.py          # Sinh dữ liệu log huấn luyện
│   ├── train_ai.py / train_ai_model.py
│   ├── ehr_audit_logs.csv        # Dữ liệu log mẫu phục vụ AI
│   ├── security_ai_model.pkl     # Mô hình UEBA V2 đã huấn luyện
│   ├── encoder_action.pkl        # Encoder hành động cho mô hình
│   ├── ai_metadata.json          # Thông tin phiên bản & chỉ số mô hình
│   └── README.md
└── frontend/
    ├── login.html
    ├── dashboard.html
    ├── ai-dashboard.html
    ├── admin-users.html
    ├── doctor-workspace.html
    ├── patients.html
    ├── patient-detail.html
    ├── add-patient.html
    ├── appointments.html
    ├── logs.html
    ├── settings.html
    ├── locked.html
    ├── contact-admin.html
    └── public/
        ├── css/style.css
        └── js/common.js
```

## Yêu cầu hệ thống

- **Windows 10/11** (khuyên dùng) có bật **WSL 2**.
- **Docker Desktop** (chế độ **Linux containers**, góc dưới trái hiện **`Engine running`**).
- **Microsoft SQL Server** chạy trên máy host, đã bật giao thức **TCP/IP** trên cổng **`1433`**.
- **Tài khoản Gmail cá nhân** đã bật **Xác minh 2 bước** và tạo **Mật khẩu ứng dụng 16 ký tự** để gửi mã OTP và email cảnh báo.
- *(Tùy chọn)* **Bucket tương thích AWS S3** và IAM Access Key nếu sử dụng tính năng sao lưu đám mây.
- *(Chỉ cần khi không dùng Docker)* Python 3 và **ODBC Driver 17 for SQL Server**.

---

## Hướng dẫn cài đặt chi tiết

### Bước 1: Tải mã nguồn

```cmd
git clone [https://github.com/DangLeGiaKy/ehr-zero-trust-system.git](https://github.com/DangLeGiaKy/ehr-zero-trust-system.git)
cd ehr-zero-trust-system
```

### Bước 2: Khởi tạo SQL Server và kiểm tra cổng 1433

1. Mở **SQL Server Management Studio (SSMS)** và kết nối tới SQL Server cục bộ.
2. Mở và chạy lần lượt các file script trong thư mục `backend/`:
   - `backend/database.sql`
   - `backend/upgrade_cloud_ai.sql`
3. Đảm bảo dịch vụ **SQL Server (MSSQLSERVER)** đang chạy (`services.msc`) và TCP/IP cổng **`1433`** đã bật trong **SQL Server Configuration Manager**.
4. Kiểm tra nhanh từ CMD:

```cmd
netstat -ano | findstr :1433
```

Kết quả cần có dòng **`LISTENING`** ở cổng `1433`.

### Bước 3: Tạo Mật khẩu ứng dụng Gmail (chỉ cần làm 1 lần cho toàn hệ thống)

> **Lưu ý kiến trúc:** File `.env` chỉ khai báo **1 hộp thư tổng đài gửi đi duy nhất** (`SENDER_EMAIL`) cho toàn hệ thống. Khi admin tạo thêm tài khoản bác sĩ/nhân viên mới trên giao diện web, chỉ cần nhập email thật của người đó vào ô **Email liên kết (Dùng để nhận OTP)** — không cần sửa lại `.env` hay tạo App Password cho từng người dùng.

1. Đăng nhập tài khoản **`@gmail.com`** cá nhân dùng làm đầu gửi (tài khoản email trường/tổ chức có thể bị khóa tính năng này).
2. Vào **Quản lý Tài khoản Google → Bảo mật** và bật **Xác minh 2 bước**.
3. Truy cập `https://myaccount.google.com/apppasswords`, đặt tên ứng dụng (ví dụ `EHR Zero Trust`) rồi bấm **Tạo**.
4. Sao chép chuỗi **16 ký tự** và **xóa toàn bộ dấu cách** ở giữa (chỉ giữ 16 ký tự viết liền nhau).

### Bước 4: Cấu hình file `backend/.env`

Tạo file `.env` từ file mẫu:

```cmd
copy backend\.env.example backend\.env
notepad backend\.env
```

Điền đầy đủ thông tin (không bọc ngoặc kép, không để khoảng trắng thừa quanh dấu `=`):

```env
# Kết nối SQL Server
DB_SERVER=host.docker.internal
DB_NAME=EHR_DB
DB_USER=sa
DB_PASSWORD=your_sql_server_password
DB_DRIVER=ODBC Driver 17 for SQL Server
DB_TRUSTED_CONNECTION=false

# Khóa bảo mật & JWT
SECRET_KEY=change_me_secret_key
AES_MASTER_KEY=change_me_aes_master_key
JWT_ALGORITHM=HS256
STRICT_JWT=true

# Email SMTP (1 đầu gửi cho toàn hệ thống)
SENDER_EMAIL=your_system_email@gmail.com
SENDER_APP_PASSWORD=xxxxxxxxxxxxxxxx
ADMIN_EMAIL=your_admin_alert_email@gmail.com

# Lưu trữ đám mây tương thích AWS S3 (tùy chọn)
CLOUD_BUCKET_NAME=
AWS_DEFAULT_REGION=
AWS_REGION=
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
```

> **Ghi chú:**
> - Khi chạy bằng **Docker Desktop**, nếu `docker-compose.yml` không tự ghi đè `DB_SERVER`, hãy dùng `DB_SERVER=host.docker.internal` để container kết nối tới SQL Server trên máy host. Khi chạy trực tiếp bằng `start_localhost.bat`, dùng `DB_SERVER=localhost`.
> - `SENDER_APP_PASSWORD` phải là **16 ký tự liền nhau** của Mật khẩu ứng dụng Google (không dùng mật khẩu đăng nhập Gmail thông thường).
> - Không bao giờ commit file `backend/.env` lên Git.

### Bước 5: Chạy hệ thống bằng Docker (khuyên dùng)

1. Mở **Docker Desktop** và đợi góc dưới trái hiện **`Engine running`**.
2. Chạy lệnh trong CMD:

```cmd
cd backend
docker compose up -d --build
docker compose ps
```

3. Đảm bảo container **`ehr-zero-trust-backend`** ở trạng thái **`Up`**.
4. Xem log khởi động (nhấn `Ctrl + C` để thoát xem log, container vẫn chạy ngầm):

```cmd
docker compose logs -f
```

Log đạt yêu cầu khi hiển thị UEBA V2 đã load thành công, Frontend được mount tại `/app/../frontend` và Uvicorn lắng nghe ở cổng `8000`.

*(Những lần mở máy sau không cần `--build`, chỉ cần bật Docker Desktop rồi chạy `docker compose up -d`.)*

### Bước 6: Dự phòng chạy trực tiếp không dùng Docker

Nếu chưa mở Docker Desktop, hãy đảm bảo không có tiến trình nào chiếm cổng `8000` (chạy `docker compose down` trước nếu container đang chạy), đặt `DB_SERVER=localhost` trong `backend/.env`, cài dependencies từ `requirements.txt` nếu chạy lần đầu, sau đó chạy:

```cmd
backend\start_localhost.bat
```

---

## Truy cập & sử dụng

Mở trình duyệt bằng địa chỉ **`localhost`** *(không dùng `0.0.0.0:8000`)*:

- **Trang đăng nhập:** `http://localhost:8000/login.html`
- **Dashboard quản trị & giám sát AI:** `http://localhost:8000/ai-dashboard.html`
- **Quản lý tài khoản Y tế (RBAC/ABAC & liên kết email OTP):** `http://localhost:8000/admin-users.html`
- **Quản lý lịch hẹn:** `http://localhost:8000/appointments.html`
- **Tra cứu hồ sơ bệnh nhân:** `http://localhost:8000/patients.html`
- **Thêm bệnh nhân mới:** `http://localhost:8000/add-patient.html`
- **Chi tiết hồ sơ bệnh nhân:** `http://localhost:8000/patient-detail.html`
- **Không gian làm việc bác sĩ:** `http://localhost:8000/doctor-workspace.html`
- **Nhật ký hệ thống:** `http://localhost:8000/logs.html`
- **Cài đặt:** `http://localhost:8000/settings.html`

> Tài khoản quản trị mẫu được đề cập trong dự án là `admin_01` — kiểm tra thông tin khởi tạo trong `backend/database.sql` và đổi mật khẩu/email ngay sau khi thiết lập.

### Một số API chính

- `POST /login` — Đăng nhập & kích hoạt gửi OTP (nếu tài khoản bật 2FA)
- `GET /patients`, `GET /patients/next-id`, `GET /patients/{id}`, `GET /patients/{id}/records`
- `GET /doctors`, `GET /appointments`
- `GET /admin/users`, `POST /admin/users`
- `GET /admin/ai-metrics`, `GET /admin/ai/overview`

---

## Các lệnh vận hành thường dùng

Chạy bên trong thư mục `backend/`:

| Mục đích | Lệnh |
| --- | --- |
| Khởi động lại container từ image đã build | `docker compose up -d` |
| Áp dụng thay đổi trong **`.env`** (`restart` không nạp lại `.env`) | `docker compose up -d --force-recreate` |
| Build lại sau khi sửa **`main.py`**, **`Dockerfile`** hoặc **`requirements.txt`** | `docker compose up -d --build` |
| Kiểm tra trạng thái container | `docker compose ps` |
| Xem log trực tiếp | `docker compose logs -f` |
| Dừng và gỡ container | `docker compose down` |
| Kiểm tra biến email đã nạp vào container (không lộ mật khẩu) | `docker exec ehr-zero-trust-backend python -c "import os; p=os.getenv('SENDER_APP_PASSWORD',''); print('EMAIL_len:', len(os.getenv('SENDER_EMAIL','')), 'PASS_len:', len(p), 'has_space:', ' ' in p, 'ADMIN_len:', len(os.getenv('ADMIN_EMAIL','')))"` |

---

## Xử lý lỗi thường gặp

| Hiện tượng / Lỗi | Nguyên nhân & Cách xử lý |
| --- | --- |
| `open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified` | Docker Desktop chưa bật hoặc chưa chạy Linux Engine. Mở Docker Desktop đợi `Engine running`; nếu vẫn lỗi, chuột phải biểu tượng Docker ở taskbar chọn **Switch to Linux containers...**. |
| `netstat -ano \| findstr :1433` trả về trống | Dịch vụ SQL Server chưa chạy hoặc chưa bật TCP/IP. Vào `services.msc` khởi động **SQL Server (MSSQLSERVER)** và bật TCP/IP cổng `1433`. |
| `Lỗi gửi email SMTP: Connection unexpectedly closed` | Thường do `SENDER_EMAIL`, `SENDER_APP_PASSWORD` hoặc `ADMIN_EMAIL` bị trống/sai trong container. Kiểm tra `backend/.env`, đảm bảo `PASS_len` bằng **`16`** và `has_space: False`, rồi chạy **`docker compose up -d --force-recreate`**. |
| `Lỗi SMTP 534 / 535` | Đang dùng mật khẩu Gmail thường hoặc App Password đã bị thu hồi. Tạo lại Mật khẩu ứng dụng 16 ký tự tại `myaccount.google.com/apppasswords` và cập nhật `.env`. |
| Báo *"Mã OTP đã hết hạn! Vui lòng F5 tải lại trang."* | Hạn mã OTP hiện tại là 30 giây. Nhấn **F5** trên `login.html` để hủy phiên cũ và đăng nhập lại (nhớ kiểm tra cả mục **Thư rác / Spam**). |
| Lỗi xung đột cổng `8000` khi chạy Docker | Tiến trình cũ (như `start_localhost.bat`) đang giữ cổng `8000`. Kiểm tra bằng `netstat -ano \| findstr :8000` và đóng cửa sổ cũ trước khi chạy `docker compose up -d`. |

## Lưu ý bảo mật

- `.gitignore` đã loại trừ `.env`, `cloud_backups/`, `backup_v1/`, `ehr_backup_*.json`, `*.pem`, `*.key`, `__pycache__/`, `.venv/`.
- Nếu vô tình commit hoặc push bất kỳ khóa bí mật nào (`AWS_SECRET_ACCESS_KEY`, `SENDER_APP_PASSWORD`, `DB_PASSWORD`, `AES_MASTER_KEY`, `SECRET_KEY`), hãy **thu hồi và tạo mới ngay** vì lịch sử Git vẫn lưu dấu vết cũ.
- Khi kiểm tra kết nối SMTP trong container, **không** bật `server.set_debuglevel(1)` kèm `server.login(...)` để tránh in thông tin đăng nhập mã hóa Base64 ra terminal.