# backend/main.py
import os
import json
import time
import base64
import random
import hashlib
import smtplib
from datetime import datetime, timedelta
from email.mime.text import MIMEText
from typing import Optional, List

import jwt
import joblib
import pandas as pd
from fastapi import FastAPI, Depends, HTTPException, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from passlib.context import CryptContext
from pydantic import BaseModel
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from database import execute_query
from dotenv import load_dotenv
from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles
import cloud_ai_upgrade

load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

app = FastAPI(title="EHR Zero Trust Security API")
cloud_ai_upgrade.register_cloud_security_middleware(app)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ==========================================
# CẤU HÌNH BẢO MẬT & EMAIL TRỰC TIẾP
# ==========================================
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-in-env-secret-key")
ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

AES_MASTER_KEY = os.getenv("AES_MASTER_KEY", "dev-only-change-in-env-aes-key")
AES_KEY_BYTES = hashlib.sha256(AES_MASTER_KEY.encode("utf-8")).digest()
STRICT_JWT = os.getenv("STRICT_JWT", "true").lower() in ("1", "true", "yes")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

SENDER_EMAIL = os.getenv("SENDER_EMAIL", "")
SENDER_APP_PASSWORD = os.getenv("SENDER_APP_PASSWORD", "")
ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "")
CLOUD_BUCKET_NAME = os.getenv("CLOUD_BUCKET_NAME", "")

# ==========================================
# MÃ HÓA / GIẢI MÃ AES-256-GCM THẬT
# ==========================================
def encrypt_clinical_data(plaintext: str) -> str:
    aesgcm = AESGCM(AES_KEY_BYTES)
    nonce = os.urandom(12)  # 96-bit nonce chuẩn NIST
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    token = base64.b64encode(nonce + ciphertext).decode("utf-8")
    return f"AES256GCM:{token}"


def decrypt_clinical_data(stored_text: str) -> str:
    if not stored_text:
        return ""
    if stored_text.startswith("AES256GCM:"):
        raw = base64.b64decode(stored_text[len("AES256GCM:"):])
        nonce, ciphertext = raw[:12], raw[12:]
        aesgcm = AESGCM(AES_KEY_BYTES)
        return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
    # Tương thích ngược với dữ liệu mẫu cũ dạng ENC_AES256(...)
    if stored_text.startswith("ENC_AES256(") and stored_text.endswith(")"):
        return stored_text[len("ENC_AES256("):-1]
    return stored_text


# ==========================================
# TIỆN ÍCH IP, ABAC & XÁC THỰC ZERO TRUST (JWT)
# ==========================================
def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


def check_internal_ip(ip: str) -> int:
    ip = str(ip).strip()
    if ip in ("127.0.0.1", "::1", "localhost") or ip.startswith("192.168.") or ip.startswith("10."):
        return 1
    return 0


def parse_abac_scope(scope_str: Optional[str]) -> List[str]:
    if not scope_str:
        return []
    try:
        parsed = json.loads(scope_str)
        if isinstance(parsed, list):
            return [str(x).strip() for x in parsed]
    except Exception:
        pass
    return []


def has_patient_access(current_user: dict, patient_id: str) -> bool:
    role = current_user.get("role")
    if role in ("admin", "receptionist", "orderly", "nurse"):
        return True
    scopes = parse_abac_scope(current_user.get("abac_scope"))
    scopes_upper = [s.upper() for s in scopes]
    if "ALL" in scopes_upper:
        return True
    return patient_id.upper() in scopes_upper


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None),
    header_username: Optional[str] = Header(None, alias="username"),
) -> dict:
    token_username = None

    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            token_username = payload.get("sub")
        except jwt.ExpiredSignatureError:
            raise HTTPException(status_code=401, detail="Phiên đăng nhập (JWT) đã hết hạn!")
        except jwt.InvalidTokenError:
            raise HTTPException(status_code=401, detail="JWT không hợp lệ!")
    elif not STRICT_JWT and header_username:
        token_username = header_username
    else:
        raise HTTPException(status_code=401, detail="Zero Trust: Thiếu Bearer Token xác thực!")

    user = execute_query(
        "SELECT id, username, role, abac_scope, status, email, CAST(is_2fa_enabled AS INT) AS is_2fa_enabled FROM users WHERE username = ?",
        (token_username,),
        fetch_one=True,
    )
    if not user:
        raise HTTPException(status_code=401, detail="Tài khoản không tồn tại!")
    if user.get("status") == "blocked":
        raise HTTPException(status_code=403, detail="Tài khoản của bạn đã bị khóa bởi hệ thống Zero Trust!")

    return user


# ==========================================
# HÀM TIỆN ÍCH (GỬI EMAIL & GHI LOG)
# ==========================================
def send_otp_email(receiver_email: str, otp_code: str):
    try:
        msg = MIMEText(f"Mã xác thực 2 bước của bạn là: {otp_code}\nMã sẽ hết hạn sau 30 giây.")
        msg["Subject"] = "Mã OTP Đăng nhập EHR System"
        msg["From"] = SENDER_EMAIL
        msg["To"] = receiver_email
        server = smtplib.SMTP_SSL("smtp.gmail.com", 465)
        server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
        server.sendmail(SENDER_EMAIL, [receiver_email], msg.as_string())
        server.quit()
    except Exception as e:
        print("Lỗi gửi email SMTP:", e)


def send_security_alert(username: str, reason: str, ip: str):
    try:
        msg = MIMEText(
            f"Hệ thống Zero Trust EHR vừa tự động CÁCH LY tài khoản: {username}\n\n"
            f"- Lý do: {reason}\n"
            f"- IP vi phạm: {ip}\n"
            f"- Thời gian: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        msg["Subject"] = f"🚨 [BÁO ĐỘNG ĐỎ] AI vừa khóa tài khoản {username}"
        msg["From"] = SENDER_EMAIL
        msg["To"] = ADMIN_EMAIL
        server = smtplib.SMTP_SSL("smtp.gmail.com", 465)
        server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
        server.sendmail(SENDER_EMAIL, [ADMIN_EMAIL], msg.as_string())
        server.quit()
    except Exception as e:
        print("Lỗi gửi email cảnh báo:", e)


def write_audit_log(username: str, action_type: str, resource: str, ip: str = "127.0.0.1", run_ai: bool = True) -> bool:
    query = "INSERT INTO audit_logs (username, action_type, resource_accessed, ip_address) VALUES (?, ?, ?, ?)"
    execute_query(query, (username, action_type, resource, ip))

    # CL-3: Ghi MỌI dòng log vào chuỗi băm SHA-256 chống sửa xóa
    try:
        cloud_ai_upgrade.record_audit_chain(
            username=username,
            action_type=action_type,
            resource_accessed=resource,
            ip_address=ip,
        )
    except Exception as _chain_err:
        print(f"[CANH BAO] Loi ghi audit_hash_chain: {_chain_err}")

    # AI-1 -> AI-4: Phân tích hành vi bằng UEBA V2 (kèm Login System & Failed Decrypt)
    if run_ai and action_type in [
        "Login System",
        "Failed Login",
        "Failed Decrypt",
        "Unlock Sensitive Data",
        "Warning Access",
    ]:
        is_hacker = analyze_anomaly(username, action_type, ip, resource=resource)
        if is_hacker:
            print(f"Tài khoản {username} đã bị hệ thống cách ly.")
        return is_hacker
    return False


# ==========================================
# CẦU NỐI SANG AI UEBA V2 (7 ĐẶC TRƯNG)
# ==========================================
def analyze_anomaly(
    username: str,
    action_type: str,
    ip: str = "127.0.0.1",
    resource: Optional[str] = None,
) -> bool:
    try:
        result = cloud_ai_upgrade.analyze_anomaly_v2(
            username=username,
            action_type=action_type,
            ip_address=ip,
            resource_accessed=resource,
        )
        return result.get("action_taken") == "auto_block"
    except Exception as _ai_err:
        print(f"[CANH BAO] Loi phan tich UEBA V2: {_ai_err}")
        return False

# ==========================================
# XÁC THỰC (LOGIN / 2FA / LOGOUT)
# ==========================================
@app.post("/login")
def login_api(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    client_ip = get_client_ip(request)
    user = execute_query("SELECT * FROM users WHERE username = ?", (form_data.username,), fetch_one=True)

    if not user or not pwd_context.verify(form_data.password, user["password_hash"]):
        blocked = write_audit_log(form_data.username, "Failed Login", "POST /login", client_ip)
        if blocked:
            raise HTTPException(status_code=403, detail="Tài khoản đã bị khóa do nhập sai mật khẩu quá nhiều lần!")
        raise HTTPException(status_code=401, detail="Sai tên đăng nhập hoặc mật khẩu")

    if user.get("status") == "blocked":
        write_audit_log(user["username"], "Warning Access", "Cố đăng nhập khi bị khóa", client_ip, run_ai=False)
        raise HTTPException(status_code=403, detail="Tài khoản đã bị vô hiệu hóa!")

    if user.get("is_2fa_enabled") == 1:
        if not user.get("email"):
            raise HTTPException(status_code=400, detail="Chưa có Email để nhận OTP!")
        otp_code = str(random.randint(100000, 999999))
        expire_time = datetime.now() + timedelta(seconds=30)
        execute_query(
            "UPDATE users SET otp_code = ?, otp_expire = ? WHERE username = ?",
            (otp_code, expire_time, user["username"]),
        )
        send_otp_email(user["email"], otp_code)
        return {"require_otp": True, "message": "Kiểm tra Email để lấy OTP"}

    write_audit_log(user["username"], "Login System", "POST /login (2FA Off)", client_ip)
    expire = datetime.utcnow() + timedelta(minutes=120)
    token = jwt.encode({"sub": user["username"], "role": user["role"], "exp": expire}, SECRET_KEY, algorithm=ALGORITHM)
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "role": user["role"],
        "abac_scope": user["abac_scope"],
    }


class VerifyOTP(BaseModel):
    username: str
    otp: str


@app.post("/verify-otp")
def verify_otp_api(request: Request, data: VerifyOTP):
    client_ip = get_client_ip(request)
    user = execute_query("SELECT * FROM users WHERE username = ?", (data.username,), fetch_one=True)

    if user and user.get("status") == "blocked":
        raise HTTPException(status_code=403, detail="Tài khoản đã bị khóa!")

    if not user or user.get("otp_code") != data.otp:
        blocked = write_audit_log(data.username, "Failed Login", "POST /verify-otp (Sai OTP)", client_ip)
        if blocked:
            raise HTTPException(status_code=403, detail="Tài khoản đã bị khóa do xác thực sai nhiều lần!")
        raise HTTPException(status_code=401, detail="OTP không chính xác!")

    if user.get("otp_expire") and datetime.now() > user["otp_expire"]:
        raise HTTPException(status_code=401, detail="OTP đã hết hạn!")

    execute_query("UPDATE users SET otp_code = NULL, otp_expire = NULL WHERE username = ?", (data.username,))
    write_audit_log(user["username"], "Login System", "POST /verify-otp (2FA Success)", client_ip)
    token = jwt.encode(
        {"sub": user["username"], "role": user["role"], "exp": datetime.utcnow() + timedelta(minutes=120)},
        SECRET_KEY,
        algorithm=ALGORITHM,
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "username": user["username"],
        "role": user["role"],
        "abac_scope": user["abac_scope"],
    }


class LogoutRequest(BaseModel):
    username: str


@app.post("/logout")
def logout_api(request: Request, req: LogoutRequest):
    write_audit_log(req.username, "Logout System", "POST /logout", get_client_ip(request))
    return {"message": "Đã ghi log đăng xuất"}


# ==========================================
# KHÁNG CÁO MỞ KHÓA (THEO CÁCH CỦA MAIN1.PY)
# ==========================================
class AppealRequest(BaseModel):
    username: str
    reason: str
    contact_email: Optional[str] = None


@app.post("/appeal-block")
def submit_appeal(req: AppealRequest):
    user = execute_query("SELECT email, role, status FROM users WHERE username = ?", (req.username,), fetch_one=True)
    if not user or user["status"] != "blocked":
        raise HTTPException(status_code=400, detail="Tài khoản không hợp lệ hoặc không bị khóa.")

    user_email = (req.contact_email or "").strip() or (user["email"] if user["email"] else "Chưa có Email")
    try:
        msg = MIMEText(
            f"Yêu cầu mở khóa từ {req.username} ({user['role']}).\n"
            f"Lý do: {req.reason}\n"
            f"Email liên hệ: {user_email}"
        )
        msg["Subject"] = f"⚠️ YÊU CẦU MỞ KHÓA: {req.username}"
        msg["From"] = SENDER_EMAIL
        msg["To"] = ADMIN_EMAIL
        server = smtplib.SMTP_SSL("smtp.gmail.com", 465)
        server.login(SENDER_EMAIL, SENDER_APP_PASSWORD)
        server.sendmail(SENDER_EMAIL, [ADMIN_EMAIL], msg.as_string())
        server.quit()
    except Exception:
        raise HTTPException(status_code=500, detail="Lỗi gửi email.")
    return {"message": "Gửi yêu cầu thành công!"}


# ==========================================
# QUẢN LÝ TÀI KHOẢN (CRUD ADMIN - BẮT BUỘC QUYỀN ADMIN)
# ==========================================
class UserCreate(BaseModel):
    username: str
    password: Optional[str] = ""
    role: str
    email: Optional[str] = ""
    abac_scope: Optional[str] = '["ALL"]'


@app.get("/admin/users")
def get_all_users(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chỉ Admin mới có quyền quản lý tài khoản!")
    query = """
        SELECT id, username, role, abac_scope,
               CAST(is_2fa_enabled AS INT) AS is_2fa_enabled,
               status, email
        FROM users
    """
    users = execute_query(query, fetch=True)
    return {"users": users or []}


@app.post("/admin/users")
def create_user(request: Request, user_data: UserCreate, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chỉ Admin mới được tạo tài khoản!")
    if not user_data.password:
        raise HTTPException(status_code=400, detail="Vui lòng nhập mật khẩu cho tài khoản mới!")

    if execute_query("SELECT id FROM users WHERE username = ?", (user_data.username,), fetch_one=True):
        raise HTTPException(status_code=400, detail="Tên tài khoản này đã tồn tại!")

    hashed_pass = pwd_context.hash(user_data.password)
    insert_query = """
        INSERT INTO users (username, password_hash, role, abac_scope, is_2fa_enabled, status, email)
        VALUES (?, ?, ?, ?, 1, 'active', ?)
    """
    execute_query(insert_query, (user_data.username, hashed_pass, user_data.role, user_data.abac_scope, user_data.email))
    write_audit_log(current_user["username"], "Create User", f"Tạo tài khoản {user_data.username}", get_client_ip(request))
    return {"message": "Tạo tài khoản thành công!", "username": user_data.username}


@app.put("/admin/users/{user_id}")
def update_user(request: Request, user_id: int, user_data: UserCreate, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chỉ Admin mới được cập nhật tài khoản!")

    if user_data.password:
        hashed_pass = pwd_context.hash(user_data.password)
        query = "UPDATE users SET role = ?, abac_scope = ?, email = ?, password_hash = ? WHERE id = ?"
        params = (user_data.role, user_data.abac_scope, user_data.email, hashed_pass, user_id)
    else:
        query = "UPDATE users SET role = ?, abac_scope = ?, email = ? WHERE id = ?"
        params = (user_data.role, user_data.abac_scope, user_data.email, user_id)

    success = execute_query(query, params)
    if not success:
        raise HTTPException(status_code=500, detail="Không thể cập nhật tài khoản")
    write_audit_log(current_user["username"], "Update User", f"Cập nhật tài khoản #{user_id}", get_client_ip(request))
    return {"message": "Cập nhật thành công"}


@app.put("/admin/users/{user_id}/status")
def toggle_user_status(request: Request, user_id: int, status: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chỉ Admin mới được thay đổi trạng thái tài khoản!")
    if user_id == 1:
        raise HTTPException(status_code=403, detail="Tuyệt đối không thể khóa Master Admin!")
    if status not in ("active", "blocked"):
        raise HTTPException(status_code=400, detail="Trạng thái không hợp lệ!")

    execute_query("UPDATE users SET status = ? WHERE id = ?", (status, user_id))
    write_audit_log(current_user["username"], "Update User Status", f"Đổi trạng thái user #{user_id} -> {status}", get_client_ip(request))
    return {"message": f"Đã chuyển trạng thái thành {status}"}


@app.delete("/admin/users/{user_id}")
def delete_user(request: Request, user_id: int, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chỉ Admin mới được xóa tài khoản!")
    if user_id == 1:
        raise HTTPException(status_code=403, detail="Không thể xóa Master Admin!")

    execute_query("DELETE FROM users WHERE id = ?", (user_id,))
    write_audit_log(current_user["username"], "Delete User", f"Xóa vĩnh viễn user #{user_id}", get_client_ip(request))
    return {"message": "Đã xóa vĩnh viễn tài khoản"}


# ==========================================
# PHÂN HỆ 1: BỆNH NHÂN (PATIENTS)
# ==========================================
class PatientCreate(BaseModel):
    id: str
    full_name: str
    date_of_birth: str
    gender: str
    phone: str
    address: str
    department: str
    assigned_doctor: str


@app.get("/patients/next-id")
def get_next_patient_id(current_user: dict = Depends(get_current_user)):
    if current_user["role"] not in ("receptionist", "admin"):
        raise HTTPException(status_code=403, detail="Không có quyền truy cập!")

    patients = execute_query("SELECT id FROM patients", fetch=True)
    if not patients:
        return {"next_id": "EHR-BN01"}

    max_num = 0
    for p in patients:
        pid = p.get("id", "")
        if pid.startswith("EHR-BN"):
            try:
                num = int(pid.replace("EHR-BN", ""))
                if num > max_num:
                    max_num = num
            except ValueError:
                pass

    return {"next_id": f"EHR-BN{max_num + 1:02d}"}


@app.get("/patients")
def get_patients(current_user: dict = Depends(get_current_user)):
    role = current_user["role"]
    if role in ("admin", "receptionist", "orderly", "nurse"):
        results = execute_query("SELECT * FROM patients", fetch=True)
        return {"patients": results or []}

    scopes = parse_abac_scope(current_user.get("abac_scope"))
    if "ALL" in [s.upper() for s in scopes]:
        results = execute_query("SELECT * FROM patients", fetch=True)
        return {"patients": results or []}

    if not scopes:
        return {"patients": []}

    placeholders = ",".join(["?"] * len(scopes))
    results = execute_query(f"SELECT * FROM patients WHERE id IN ({placeholders})", tuple(scopes), fetch=True)
    return {"patients": results or []}


@app.post("/patients")
def add_patient(request: Request, p: PatientCreate, current_user: dict = Depends(get_current_user)):
    if current_user["role"] not in ("receptionist", "admin"):
        raise HTTPException(status_code=403, detail="Chỉ Lễ tân hoặc Admin được tạo hồ sơ mới!")

    # 1. Ghi hồ sơ hành chính vào bảng patients
    query = (
        "INSERT INTO patients (id, full_name, date_of_birth, gender, phone, address, department, assigned_doctor) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
    ok = execute_query(query, (p.id, p.full_name, p.date_of_birth, p.gender, p.phone, p.address, p.department, p.assigned_doctor))
    if not ok:
        raise HTTPException(status_code=400, detail="Mã bệnh nhân đã tồn tại hoặc dữ liệu không hợp lệ!")

    # 2. Tự động tạo tài khoản đăng nhập cho bệnh nhân
    patient_username = p.id.lower().strip()
    default_password = "123456"
    hashed_pass = pwd_context.hash(default_password)
    abac_scope = json.dumps([p.id])

    if not execute_query("SELECT id FROM users WHERE username = ?", (patient_username,), fetch_one=True):
        user_query = """
            INSERT INTO users (username, password_hash, role, abac_scope, is_2fa_enabled, status)
            VALUES (?, ?, 'patient', ?, 0, 'active')
        """
        execute_query(user_query, (patient_username, hashed_pass, abac_scope))

    # 3. Đồng bộ ABAC cho bác sĩ phụ trách (nếu bác sĩ chưa có quyền ALL)
    doc = execute_query(
        "SELECT abac_scope FROM users WHERE username = ? AND role = 'doctor'",
        (p.assigned_doctor,),
        fetch_one=True,
    )
    if doc:
        doc_scope = parse_abac_scope(doc.get("abac_scope"))
        if "ALL" not in [s.upper() for s in doc_scope] and p.id not in doc_scope:
            doc_scope.append(p.id)
            execute_query(
                "UPDATE users SET abac_scope = ? WHERE username = ?",
                (json.dumps(doc_scope), p.assigned_doctor),
            )

    write_audit_log(current_user["username"], "Create Patient", f"Tạo hồ sơ và cấp tài khoản cho {p.id}", get_client_ip(request))
    return {
        "message": "Thêm hồ sơ bệnh nhân thành công!",
        "new_account": {"username": patient_username, "password": default_password},
    }


@app.get("/patients/{patient_id}")
def get_patient_detail(request: Request, patient_id: str, current_user: dict = Depends(get_current_user)):
    client_ip = get_client_ip(request)
    if not has_patient_access(current_user, patient_id):
        write_audit_log(current_user["username"], "Warning Access", f"Vượt quyền ABAC xem hồ sơ {patient_id}", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust ABAC: Bạn không có quyền truy cập hồ sơ bệnh nhân này!")

    patient = execute_query("SELECT * FROM patients WHERE id = ?", (patient_id,), fetch_one=True)
    if not patient:
        raise HTTPException(status_code=404, detail="Không tìm thấy bệnh nhân")

    write_audit_log(current_user["username"], "View Profile", f"GET /patients/{patient_id}", client_ip)
    return {"patient": patient}


class PatientPersonalInfoUpdate(BaseModel):
    full_name: str
    date_of_birth: str
    gender: str
    phone: str
    address: str


@app.put("/patients/{patient_id}/personal-info")
def update_personal_info(
    request: Request,
    patient_id: str,
    p: PatientPersonalInfoUpdate,
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] != "patient" or not has_patient_access(current_user, patient_id):
        raise HTTPException(status_code=403, detail="Chỉ Bệnh nhân chính chủ mới được sửa thông tin cá nhân.")

    query = "UPDATE patients SET full_name = ?, date_of_birth = ?, gender = ?, phone = ?, address = ? WHERE id = ?"
    execute_query(query, (p.full_name, p.date_of_birth, p.gender, p.phone, p.address, patient_id))
    write_audit_log(current_user["username"], "Update Personal Info", f"Tự cập nhật thông tin cá nhân {patient_id}", get_client_ip(request))
    return {"message": "Cập nhật thông tin cá nhân thành công!"}


# ==========================================
# PHÂN HỆ 2: ĐẶT LỊCH HẸN & ĐÓN TIẾP (APPOINTMENTS)
# ==========================================
class AppointmentCreate(BaseModel):
    doctor_username: str
    department: str
    appointment_date: str
    appointment_time: str
    patient_username: Optional[str] = None
    is_walk_in: int = 0


@app.post("/appointments")
def book_appointment(request: Request, req: AppointmentCreate, current_user: dict = Depends(get_current_user)):
    role = current_user["role"]
    if role not in ("patient", "receptionist", "orderly", "admin"):
        raise HTTPException(status_code=403, detail="Không có quyền đặt lịch!")

    if role == "patient":
        patient_user = current_user["username"]
    else:
        patient_user = req.patient_username.strip().lower() if req.patient_username else "khach_vang_lai"

    query = (
        "INSERT INTO appointments (patient_username, doctor_username, department, appointment_date, appointment_time, is_walk_in) "
        "VALUES (?, ?, ?, ?, ?, ?)"
    )
    execute_query(query, (patient_user, req.doctor_username, req.department, req.appointment_date, req.appointment_time, req.is_walk_in))
    write_audit_log(
        current_user["username"],
        "Book Appointment",
        f"Đặt lịch cho {patient_user} ({req.appointment_date} {req.appointment_time})",
        get_client_ip(request),
    )
    return {"message": "Đặt lịch hẹn thành công!"}


@app.get("/appointments")
def get_appointments(current_user: dict = Depends(get_current_user)):
    role = current_user["role"]
    username = current_user["username"]

    if role == "patient":
        query = "SELECT * FROM appointments WHERE LOWER(patient_username) = LOWER(?) ORDER BY appointment_date DESC, appointment_time DESC"
        appointments = execute_query(query, (username,), fetch=True)
    elif role == "doctor":
        query = "SELECT * FROM appointments WHERE doctor_username = ? ORDER BY appointment_date DESC, appointment_time ASC"
        appointments = execute_query(query, (username,), fetch=True)
    elif role in ("orderly", "nurse", "receptionist", "admin"):
        query = "SELECT * FROM appointments ORDER BY appointment_date DESC, appointment_time ASC"
        appointments = execute_query(query, fetch=True)
    else:
        raise HTTPException(status_code=403, detail="Không có quyền truy cập danh sách lịch hẹn!")

    return {"appointments": appointments or []}


@app.put("/appointments/{app_id}/check-in")
def check_in_patient(request: Request, app_id: int, current_user: dict = Depends(get_current_user)):
    if current_user["role"] not in ("orderly", "admin"):
        raise HTTPException(status_code=403, detail="Chỉ Điều dưỡng được Check-in bệnh nhân!")

    execute_query("UPDATE appointments SET status = 'checked_in' WHERE id = ?", (app_id,))
    write_audit_log(current_user["username"], "Check-in Patient", f"Check-in lịch hẹn #{app_id}", get_client_ip(request))
    return {"message": "Đã Check-in! Bệnh nhân vào phòng đo sinh hiệu."}


@app.get("/doctors")
def get_doctor_list(patient_id: Optional[str] = None, current_user: dict = Depends(get_current_user)):
    query = "SELECT username, abac_scope FROM users WHERE role = 'doctor' AND status = 'active'"
    doctors = execute_query(query, fetch=True)
    if not doctors:
        return {"doctors": []}

    if patient_id:
        filtered_docs = []
        for d in doctors:
            scope_list = parse_abac_scope(d.get("abac_scope"))
            scope_upper = [s.upper() for s in scope_list]
            if "ALL" in scope_upper or patient_id.upper() in scope_upper:
                filtered_docs.append({"username": d["username"]})
        return {"doctors": filtered_docs}

    return {"doctors": [{"username": d["username"]} for d in doctors]}


# ==========================================
# PHÂN HỆ 3: KHÁM LÂM SÀNG (ĐIỀU DƯỠNG, BÁC SĨ & Y TÁ)
# ==========================================
class TriageInput(BaseModel):
    blood_pressure: str
    pulse: int
    temperature: float
    spo2: int
    weight: float
    height: float


@app.post("/patients/{patient_id}/triage")
def create_triage_record(
    request: Request,
    patient_id: str,
    data: TriageInput,
    current_user: dict = Depends(get_current_user),
):
    if current_user["role"] != "orderly":
        raise HTTPException(status_code=403, detail="Chỉ Điều dưỡng được đo sinh hiệu!")

    height_m = data.height / 100
    bmi = round(data.weight / (height_m * height_m), 1) if height_m > 0 else 0

    query = (
        "INSERT INTO medical_records "
        "(patient_id, orderly_username, blood_pressure, pulse, temperature, spo2, weight, height, bmi, status) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'triage')"
    )
    execute_query(
        query,
        (patient_id, current_user["username"], data.blood_pressure, data.pulse, data.temperature, data.spo2, data.weight, data.height, bmi),
    )

    patient_user = patient_id.lower().strip()
    execute_query(
        "UPDATE appointments SET status = 'triage' WHERE (LOWER(patient_username) = ? OR LOWER(patient_username) = ?) AND status = 'checked_in'",
        (patient_user, patient_id.lower()),
    )

    write_audit_log(current_user["username"], "Input Vitals", f"Nhập sinh hiệu cho {patient_id}", get_client_ip(request))
    return {"message": "Lưu sinh hiệu thành công!"}


@app.get("/patients/{patient_id}/records")
def get_patient_records(request: Request, patient_id: str, current_user: dict = Depends(get_current_user)):
    client_ip = get_client_ip(request)
    if not has_patient_access(current_user, patient_id):
        write_audit_log(current_user["username"], "Warning Access", f"Vượt quyền ABAC xem bệnh án {patient_id}", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust ABAC: Bạn không có quyền xem bệnh án này!")

    query = (
        "SELECT id, visit_date, orderly_username, doctor_username, blood_pressure, pulse, "
        "temperature, spo2, weight, height, bmi, status, encrypted_clinical_data "
        "FROM medical_records WHERE patient_id = ? ORDER BY visit_date DESC"
    )
    records = execute_query(query, (patient_id,), fetch=True)
    return {"records": records or []}


class ClinicalDiagnosisInput(BaseModel):
    chief_complaint: str
    anamnesis: str
    physical_exam: str
    diagnostics: str
    icd_10: str
    prescription: str


@app.put("/records/{record_id}/diagnose")
def doctor_save_diagnosis(
    request: Request,
    record_id: int,
    data: ClinicalDiagnosisInput,
    current_user: dict = Depends(get_current_user),
):
    client_ip = get_client_ip(request)
    if current_user["role"] != "doctor":
        write_audit_log(current_user["username"], "Warning Access", f"PUT /records/{record_id}/diagnose", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust: Chỉ Bác sĩ mới được chẩn đoán!")

    rec = execute_query("SELECT patient_id FROM medical_records WHERE id = ?", (record_id,), fetch_one=True)
    if not rec:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiếu khám!")

    patient_id = rec["patient_id"]
    if not has_patient_access(current_user, patient_id):
        write_audit_log(current_user["username"], "Warning Access", f"Chẩn đoán trái quyền ABAC {patient_id}", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust ABAC: Bạn không phụ trách bệnh nhân này!")

    patient_user = patient_id.lower().strip()
    execute_query(
        "UPDATE appointments SET status = 'completed' "
        "WHERE (LOWER(patient_username) = ? OR LOWER(patient_username) = ?) "
        "AND status IN ('checked_in', 'triage', 'testing')",
        (patient_user, patient_id.lower()),
    )

    raw_data = (
        f"Lý do: {data.chief_complaint} | Tiền sử: {data.anamnesis} | "
        f"Khám TT: {data.physical_exam} | Cận LS: {data.diagnostics} | "
        f"ICD-10: {data.icd_10} | Đơn thuốc: {data.prescription}"
    )
    encrypted_data = encrypt_clinical_data(raw_data)

    execute_query(
        "UPDATE medical_records SET doctor_username = ?, encrypted_clinical_data = ?, status = 'completed' WHERE id = ?",
        (current_user["username"], encrypted_data, record_id),
    )
    write_audit_log(current_user["username"], "Update Profile", f"PUT /records/{record_id}/diagnose (AES-256-GCM)", client_ip)
    return {"message": "Đã lưu và mã hóa hồ sơ bệnh án (AES-256-GCM) thành công!"}


class DecryptRequest(BaseModel):
    username: Optional[str] = None
    password: str


@app.post("/records/{record_id}/decrypt")
def decrypt_medical_record(
    request: Request,
    record_id: int,
    req: DecryptRequest,
    current_user: dict = Depends(get_current_user),
):
    client_ip = get_client_ip(request)
    username = current_user["username"]

    if current_user["role"] not in ("doctor", "patient", "nurse"):
        write_audit_log(username, "Warning Access", f"Cố giải mã trái vai trò phiếu #{record_id}", client_ip)
        raise HTTPException(status_code=403, detail="Vai trò của bạn không được phép giải mã bệnh án!")

    record = execute_query(
        "SELECT patient_id, encrypted_clinical_data FROM medical_records WHERE id = ?",
        (record_id,),
        fetch_one=True,
    )
    if not record or not record.get("encrypted_clinical_data"):
        raise HTTPException(status_code=404, detail="Phiếu khám chưa có chẩn đoán.")

    if not has_patient_access(current_user, record["patient_id"]):
        write_audit_log(username, "Warning Access", f"Vượt quyền ABAC giải mã phiếu #{record_id}", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust ABAC: Bạn không có quyền giải mã hồ sơ này!")

    user_db = execute_query("SELECT password_hash FROM users WHERE username = ?", (username,), fetch_one=True)
    if not user_db or not pwd_context.verify(req.password, user_db["password_hash"]):
        write_audit_log(username, "Failed Decrypt", f"Sai mật khẩu giải mã phiếu #{record_id}", client_ip)
        raise HTTPException(status_code=401, detail="Xác thực Zero Trust thất bại! Sai mật khẩu.")

    if write_audit_log(username, "Unlock Sensitive Data", f"POST /records/{record_id}/decrypt", client_ip, run_ai=True):
        raise HTTPException(status_code=403, detail="Tài khoản bị AI khóa do hành vi dị thường!")

    try:
        clean_data = decrypt_clinical_data(record["encrypted_clinical_data"])
    except Exception:
        raise HTTPException(status_code=500, detail="Lỗi giải mã AES-256-GCM (sai khóa hoặc dữ liệu hỏng)!")

    return {"message": "Giải mã thành công", "decrypted_data": clean_data}


@app.put("/records/{record_id}/dispense")
def dispense_medicine(request: Request, record_id: int, current_user: dict = Depends(get_current_user)):
    client_ip = get_client_ip(request)
    if current_user["role"] != "nurse":
        write_audit_log(current_user["username"], "Warning Access", f"PUT /records/{record_id}/dispense", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust: Chỉ Y tá mới có quyền xác nhận phát thuốc!")

    rec = execute_query("SELECT patient_id FROM medical_records WHERE id = ?", (record_id,), fetch_one=True)
    if rec:
        patient_id = rec["patient_id"]
        patient_user = patient_id.lower().strip()
        execute_query(
            "UPDATE appointments SET status = 'dispensed' "
            "WHERE (LOWER(patient_username) = ? OR LOWER(patient_username) = ?) AND status = 'completed'",
            (patient_user, patient_id.lower()),
        )

    execute_query("UPDATE medical_records SET status = 'dispensed' WHERE id = ?", (record_id,))
    write_audit_log(current_user["username"], "Dispense Medicine", f"PUT /records/{record_id}/dispense", client_ip)
    return {"message": "Đã xác nhận hoàn tất y lệnh và phát thuốc!"}


# ==========================================
# TÍNH NĂNG MỞ RỘNG CHO BÁC SĨ (DOCTOR)
# ==========================================
@app.get("/doctor/my-appointments")
def get_my_appointments(date: Optional[str] = None, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "doctor":
        raise HTTPException(status_code=403, detail="Chỉ Bác sĩ mới được xem lịch cá nhân!")

    target_date = date if date else datetime.now().strftime("%Y-%m-%d")
    query = """
        SELECT id, patient_username, department, appointment_time, status
        FROM appointments
        WHERE doctor_username = ? AND appointment_date = ?
        ORDER BY appointment_time ASC
    """
    appointments = execute_query(query, (current_user["username"], target_date), fetch=True)
    return {"date": target_date, "appointments": appointments or []}


@app.get("/doctor/my-patients")
def get_my_patients(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "doctor":
        raise HTTPException(status_code=403, detail="Không có quyền truy cập!")

    scope_list = parse_abac_scope(current_user.get("abac_scope"))
    if not scope_list:
        return {"patients": []}

    if "ALL" in [s.upper() for s in scope_list]:
        patients = execute_query("SELECT id, full_name, date_of_birth, gender, phone FROM patients", fetch=True)
        return {"patients": patients or []}

    placeholders = ",".join(["?"] * len(scope_list))
    patients = execute_query(
        f"SELECT id, full_name, date_of_birth, gender, phone FROM patients WHERE id IN ({placeholders})",
        tuple(scope_list),
        fetch=True,
    )
    return {"patients": patients or []}


class LabOrderInput(BaseModel):
    lab_tests: str
    notes: str


@app.post("/records/{record_id}/lab-orders")
def order_lab_tests(
    request: Request,
    record_id: int,
    data: LabOrderInput,
    current_user: dict = Depends(get_current_user),
):
    client_ip = get_client_ip(request)
    if current_user["role"] != "doctor":
        raise HTTPException(status_code=403, detail="Chỉ Bác sĩ mới được chỉ định cận lâm sàng!")

    rec = execute_query("SELECT patient_id FROM medical_records WHERE id = ?", (record_id,), fetch_one=True)
    if not rec:
        raise HTTPException(status_code=404, detail="Không tìm thấy phiếu khám!")
    if not has_patient_access(current_user, rec["patient_id"]):
        raise HTTPException(status_code=403, detail="Zero Trust ABAC: Bạn không phụ trách bệnh nhân này!")

    execute_query("UPDATE medical_records SET status = 'testing', doctor_username = ? WHERE id = ?", (current_user["username"], record_id))
    execute_query(
        "INSERT INTO lab_orders (record_id, doctor_username, lab_tests, notes) VALUES (?, ?, ?, ?)",
        (record_id, current_user["username"], data.lab_tests, data.notes),
    )

    patient_id = rec["patient_id"]
    execute_query(
        "UPDATE appointments SET status = 'testing' "
        "WHERE (LOWER(patient_username) = ? OR LOWER(patient_username) = ?) AND status IN ('checked_in', 'triage')",
        (patient_id.lower().strip(), patient_id.lower()),
    )

    write_audit_log(current_user["username"], "Order Lab Tests", f"Chỉ định cận lâm sàng phiếu #{record_id}", client_ip)
    return {"message": "Đã gửi y lệnh cận lâm sàng thành công!"}


@app.get("/doctor/patients/{patient_id}/history")
def get_patient_history(request: Request, patient_id: str, current_user: dict = Depends(get_current_user)):
    client_ip = get_client_ip(request)
    if current_user["role"] != "doctor":
        raise HTTPException(status_code=403, detail="Không có quyền truy cập!")
    if not has_patient_access(current_user, patient_id):
        write_audit_log(current_user["username"], "Warning Access", f"Vượt quyền ABAC xem lịch sử {patient_id}", client_ip)
        raise HTTPException(status_code=403, detail="Zero Trust ABAC: Bạn không phụ trách bệnh nhân này!")

    records_query = """
        SELECT id, visit_date, doctor_username, status
        FROM medical_records
        WHERE patient_id = ? AND status IN ('completed', 'dispensed')
        ORDER BY visit_date DESC
    """
    history = execute_query(records_query, (patient_id,), fetch=True)
    write_audit_log(current_user["username"], "View Profile", f"GET /doctor/patients/{patient_id}/history", client_ip)
    return {"patient_id": patient_id, "history": history or []}


# ==========================================
# CÀI ĐẶT TÀI KHOẢN, NHẬT KÝ & AI DASHBOARD THẬT
# ==========================================
@app.get("/logs/recent/{username}")
def get_recent_logs(username: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["username"] != username:
        raise HTTPException(status_code=403, detail="Bạn chỉ được xem nhật ký của chính mình!")
    logs = execute_query(
        "SELECT TOP 5 action_type, resource_accessed, ip_address, timestamp FROM audit_logs WHERE username = ? ORDER BY timestamp DESC",
        (username,),
        fetch=True,
    )
    return {"logs": logs or []}


@app.get("/logs/all/{username}")
def get_all_logs(username: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["username"] != username:
        raise HTTPException(status_code=403, detail="Bạn chỉ được xem nhật ký của chính mình!")
    logs = execute_query(
        "SELECT TOP 100 action_type, resource_accessed, ip_address, timestamp FROM audit_logs WHERE username = ? ORDER BY timestamp DESC",
        (username,),
        fetch=True,
    )
    return {"logs": logs or []}


@app.get("/users/profile/{username}")
def get_user_profile(username: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["username"] != username:
        raise HTTPException(status_code=403, detail="Không có quyền xem hồ sơ người khác!")
    user = execute_query(
        "SELECT username, role, CAST(is_2fa_enabled AS INT) AS is_2fa_enabled, avatar_url, email FROM users WHERE username = ?",
        (username,),
        fetch_one=True,
    )
    if not user:
        raise HTTPException(status_code=404, detail="Không tìm thấy người dùng")
    return {"user": user}


@app.get("/admin/ai-metrics")
def get_ai_metrics(current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Chỉ Admin mới được xem bảng giám sát AI!")

    t0 = time.perf_counter()

    # 1. Tổng log & log bị chặn/cảnh báo trong 24h
    stats = execute_query(
        """
        SELECT
            COUNT(*) AS total_24h,
            SUM(CASE WHEN action_type IN ('Auto Blocked', 'Warning Access', 'Failed Login', 'Failed Decrypt') THEN 1 ELSE 0 END) AS risk_24h,
            SUM(CASE WHEN timestamp >= DATEADD(minute, -1, GETDATE()) THEN 1 ELSE 0 END) AS req_last_min
        FROM audit_logs
        WHERE timestamp >= DATEADD(hour, -24, GETDATE())
        """,
        fetch_one=True,
    ) or {"total_24h": 0, "risk_24h": 0, "req_last_min": 0}

    total_24h = stats.get("total_24h") or 0
    risk_24h = stats.get("risk_24h") or 0
    req_per_min = stats.get("req_last_min") or 0
    block_rate = f"{(risk_24h / total_24h * 100):.1f}%" if total_24h > 0 else "0.0%"

    # 2. Điểm rủi ro theo từng giờ (chuẩn hóa thang 0-100 khớp Chart.js)
    hourly_rows = execute_query(
        """
        SELECT DATEPART(hour, timestamp) AS log_hour, COUNT(*) AS risk_count
        FROM audit_logs
        WHERE timestamp >= DATEADD(hour, -24, GETDATE())
          AND action_type IN ('Auto Blocked', 'Warning Access', 'Failed Login', 'Failed Decrypt')
        GROUP BY DATEPART(hour, timestamp)
        ORDER BY log_hour ASC
        """,
        fetch=True,
    ) or []

    chart_labels = [f"{r['log_hour']:02d}:00" for r in hourly_rows] if hourly_rows else [datetime.now().strftime("%H:00")]
    chart_scores = [min(100, r["risk_count"] * 20) for r in hourly_rows] if hourly_rows else [0]

    # 3. Danh sách tài khoản đang bị cách ly thật từ SQL
    blocked_users = execute_query(
        """
        SELECT u.id, u.username, u.role, u.email,
               (SELECT TOP 1 ip_address FROM audit_logs a WHERE a.username = u.username ORDER BY a.timestamp DESC) AS ip_address,
               (SELECT TOP 1 resource_accessed FROM audit_logs a WHERE a.username = u.username ORDER BY a.timestamp DESC) AS reason,
               (SELECT TOP 1 timestamp FROM audit_logs a WHERE a.username = u.username ORDER BY a.timestamp DESC) AS timestamp
        FROM users u
        WHERE u.status = 'blocked'
        """,
        fetch=True,
    ) or []

    latency_ms = max(1, int((time.perf_counter() - t0) * 1000))

    return {
        "latency": f"{latency_ms}ms",
        "requests_per_min": req_per_min,
        "block_rate": block_rate,
        "chart_labels": chart_labels,
        "chart_scores": chart_scores,
        "blocked_users": blocked_users,
    }


class PasswordChangeRequest(BaseModel):
    username: str
    old_password: str
    new_password: str


@app.put("/users/password")
def change_password(request: Request, data: PasswordChangeRequest, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["username"] != data.username:
        raise HTTPException(status_code=403, detail="Không có quyền đổi mật khẩu tài khoản khác!")

    user = execute_query("SELECT * FROM users WHERE username = ?", (data.username,), fetch_one=True)
    if not user or not pwd_context.verify(data.old_password, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Mật khẩu hiện tại sai!")

    new_hashed = pwd_context.hash(data.new_password)
    execute_query("UPDATE users SET password_hash = ? WHERE username = ?", (new_hashed, data.username))
    write_audit_log(current_user["username"], "Change Password", f"Đổi mật khẩu cho {data.username}", get_client_ip(request))
    return {"message": "Đổi mật khẩu thành công!"}


class AvatarChangeRequest(BaseModel):
    username: str
    avatar_url: str


@app.put("/users/avatar")
def update_avatar(data: AvatarChangeRequest, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["username"] != data.username:
        raise HTTPException(status_code=403, detail="Không có quyền đổi ảnh đại diện của người khác!")
    execute_query("UPDATE users SET avatar_url = ? WHERE username = ?", (data.avatar_url, data.username))
    return {"message": "Cập nhật ảnh thành công!"}


class Toggle2FA(BaseModel):
    username: str
    is_enabled: int


@app.put("/users/2fa-toggle")
def toggle_2fa(request: Request, data: Toggle2FA, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin" and current_user["username"] != data.username:
        raise HTTPException(status_code=403, detail="Không có quyền thay đổi 2FA của tài khoản khác!")
    execute_query("UPDATE users SET is_2fa_enabled = ? WHERE username = ?", (data.is_enabled, data.username))
    write_audit_log(current_user["username"], "Toggle 2FA", f"Đổi 2FA {data.username} -> {data.is_enabled}", get_client_ip(request))
    return {"message": "Đã cập nhật 2FA!"}

# ==========================================================
# TÍCH HỢP AI UEBA V2, CLOUD SECURITY & HỢP NHẤT CỔNG 8000
# ==========================================================
def require_admin(current_user: dict = Depends(get_current_user)) -> dict:
    if str(current_user.get("role", "")).lower() != "admin":
        raise HTTPException(
            status_code=403,
            detail="Chỉ tài khoản admin mới được phép truy cập.",
        )
    return current_user


def _ai_alert_adapter(
    username: str,
    ip_address: str,
    risk_score: float,
    reasons: list,
    trigger_label: str,
) -> None:
    reason_text = f"[{trigger_label} | Risk {risk_score:.1f}/100] " + "; ".join(reasons)
    send_security_alert(username, reason_text, ip_address)


_ai_info = cloud_ai_upgrade.load_ai_artifacts()
print(f"[INFO] AI Security Core UEBA V2 da khoi dong: {_ai_info}")

cloud_ai_upgrade.configure_upgrade_hooks(send_alert_email_fn=_ai_alert_adapter)
cloud_ai_upgrade.register_cloud_ai_routes(app, require_admin_dep=require_admin)


@app.get("/api/health")
def api_health():
    return {
        "status": "ok",
        "service": "EHR Zero Trust Security API",
        "ai_loaded": _ai_info.get("loaded", False),
        "model_version": _ai_info.get("version"),
    }


@app.get("/")
def root_redirect():
    return RedirectResponse(url="/login.html")


_BASE_DIR = os.path.dirname(os.path.abspath(__file__))
_FRONTEND_DIR = next(
    (
        p for p in (
            os.path.join(_BASE_DIR, "..", "frontend"),
            os.path.join(_BASE_DIR, "..", "view"),
        )
        if os.path.isdir(p)
    ),
    None,
)
if _FRONTEND_DIR:
    print(f"[INFO] Da mount Frontend tai: {_FRONTEND_DIR}")
    app.mount("/", StaticFiles(directory=_FRONTEND_DIR, html=True), name="frontend")
else:
    print("[CANH BAO] Khong tim thay thu muc ../frontend hoac ../view.")