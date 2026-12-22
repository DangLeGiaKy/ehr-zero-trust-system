# backend/cloud_ai_upgrade.py
import hashlib
import ipaddress
import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Callable, Dict, List, Literal, Optional

import joblib
import jwt
import numpy as np
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel

import database

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "security_ai_model.pkl")
ENCODER_PATH = os.path.join(BASE_DIR, "encoder_action.pkl")
METADATA_PATH = os.path.join(BASE_DIR, "ai_metadata.json")
BACKUP_DIR = os.path.join(BASE_DIR, "cloud_backups")

GENESIS_HASH = "0" * 64
SENSITIVE_PATHS = ("/login", "/verify-otp", "/appeal-block")
STATIC_EXTENSIONS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif",
    ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map",
)

_MODEL_LOCK = threading.Lock()
_CHAIN_LOCK = threading.Lock()
_RATE_LOCK = threading.Lock()

_AI_STATE: Dict[str, Any] = {
    "loaded": False,
    "model": None,
    "encoder": None,
    "metadata": {},
}

_RATE_BUCKETS: Dict[tuple, deque] = defaultdict(deque)
_LATENCY_MS: deque = deque(maxlen=500)
_ALERT_CALLBACK: Optional[Callable[[str, str, float, List[str], str], None]] = None


class FeedbackPayload(BaseModel):
    feedback_label: Literal["true_positive", "false_positive"]


def configure_upgrade_hooks(
    send_alert_email_fn: Optional[Callable[[str, str, float, List[str], str], None]] = None,
) -> None:
    """Cho phép main.py gắn hàm gửi email cảnh báo Admin khi có auto_block."""
    global _ALERT_CALLBACK
    _ALERT_CALLBACK = send_alert_email_fn


def _json_default(obj: Any) -> Any:
    if isinstance(obj, (datetime, date)):
        return obj.isoformat()
    if isinstance(obj, Decimal):
        return float(obj)
    if isinstance(obj, (bytes, bytearray)):
        return obj.decode("utf-8", errors="replace")
    return str(obj)


def _clip(value: Optional[str], max_len: int) -> Optional[str]:
    if value is None:
        return None
    return str(value)[:max_len]


def _is_internal_ip(ip_val: Optional[str]) -> int:
    if not ip_val:
        return 1
    text = str(ip_val).strip().lower()
    if not text or text in ("localhost", "::1", "testclient"):
        return 1
    try:
        addr = ipaddress.ip_address(text)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return 1 if (addr.is_private or addr.is_loopback) else 0
    except ValueError:
        return 0


def _is_off_hours(hour: int) -> int:
    return 1 if (hour < 7 or hour >= 18) else 0


def _extract_username(current_user: Any) -> str:
    if isinstance(current_user, dict):
        return str(current_user.get("username") or current_user.get("sub") or "admin")
    if hasattr(current_user, "username"):
        return str(getattr(current_user, "username"))
    if isinstance(current_user, str) and current_user.strip():
        return current_user.strip()
    return "admin"


def _fallback_require_admin(request: Request) -> Dict[str, Any]:
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Thiếu Bearer token xác thực.",
        )
    token = auth.split(" ", 1)[1].strip()
    secret_key = os.getenv("SECRET_KEY", "")
    if not secret_key:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Chưa cấu hình SECRET_KEY hoặc admin auth dependency từ main.py.",
        )
    algorithm = os.getenv("JWT_ALGORITHM", "HS256")
    try:
        payload = jwt.decode(token, secret_key, algorithms=[algorithm])
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token không hợp lệ hoặc đã hết hạn.",
        )
    role = str(payload.get("role", "")).lower()
    if role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Chỉ tài khoản admin mới được phép truy cập.",
        )
    return {
        "username": payload.get("username") or payload.get("sub") or "admin",
        "role": role,
    }


def _get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "").strip()
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _apply_security_headers(response, path_low: str) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Cloud-Security-Layer"] = "ZeroTrust-AI-Gateway"
    if path_low.startswith(("/patients", "/records", "/admin")):
        response.headers["Cache-Control"] = "no-store"


# ==========================================================
# CL-1 & CL-2: RATE LIMITING (WAF) + SECURITY HEADERS
# ==========================================================
def register_cloud_security_middleware(app: FastAPI) -> None:
    @app.middleware("http")
    async def cloud_security_headers_and_rate_limit(request: Request, call_next):
        path_low = request.url.path.lower()
        is_static = path_low.endswith(STATIC_EXTENSIONS)

        if not is_static:
            client_ip = _get_client_ip(request)
            is_sensitive = (path_low in SENSITIVE_PATHS) or ("/decrypt" in path_low)
            limit = 25 if is_sensitive else 150
            bucket_key = (client_ip, "sensitive" if is_sensitive else "general")
            now_mono = time.monotonic()

            with _RATE_LOCK:
                bucket = _RATE_BUCKETS[bucket_key]
                while bucket and (now_mono - bucket[0]) > 60.0:
                    bucket.popleft()
                if len(bucket) >= limit:
                    resp = JSONResponse(
                        status_code=429,
                        content={
                            "detail": f"Vượt giới hạn tần suất ({limit} req/phút). Vui lòng thử lại sau."
                        },
                    )
                    _apply_security_headers(resp, path_low)
                    return resp
                bucket.append(now_mono)

        start = time.perf_counter()
        response = await call_next(request)
        if not is_static:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            _LATENCY_MS.append(elapsed_ms)

        _apply_security_headers(response, path_low)
        return response


# ==========================================================
# AI-1 & AI-6: NẠP MÔ HÌNH & METADATA UEBA V2
# ==========================================================
def load_ai_artifacts() -> Dict[str, Any]:
    with _MODEL_LOCK:
        if not (os.path.exists(MODEL_PATH) and os.path.exists(ENCODER_PATH)):
            _AI_STATE["loaded"] = False
            _AI_STATE["model"] = None
            _AI_STATE["encoder"] = None
            _AI_STATE["metadata"] = {}
            return {"loaded": False, "error": "Thiếu security_ai_model.pkl hoặc encoder_action.pkl"}

        model = joblib.load(MODEL_PATH)
        encoder = joblib.load(ENCODER_PATH)
        metadata: Dict[str, Any] = {}
        if os.path.exists(METADATA_PATH):
            with open(METADATA_PATH, "r", encoding="utf-8") as f:
                metadata = json.load(f)

        _AI_STATE["model"] = model
        _AI_STATE["encoder"] = encoder
        _AI_STATE["metadata"] = metadata
        _AI_STATE["loaded"] = True

        return {
            "loaded": True,
            "version": metadata.get("version", "unknown"),
            "features": metadata.get("features", []),
            "sample_count": metadata.get("sample_count", 0),
            "f1_score": metadata.get("f1_score"),
        }


def _normalize_risk_score(decision_raw: float, metadata: Dict[str, Any]) -> float:
    score_min = float(metadata.get("score_min", -0.2))
    score_max = float(metadata.get("score_max", 0.24))
    span = score_max - score_min
    if span <= 1e-6:
        return 50.0
    ratio = (score_max - float(decision_raw)) / span
    return round(max(0.0, min(100.0, ratio * 100.0)), 2)


# ==========================================================
# AI-4: GIẢI THÍCH QUYẾT ĐỊNH AI TIẾNG VIỆT (XAI)
# ==========================================================
def _explain_risk_vietnamese(
    features: Dict[str, Any],
    risk_score: float,
    is_brute_force: bool = False,
    failed_login_5m: int = 0,
) -> List[str]:
    reasons: List[str] = []
    if is_brute_force:
        reasons.append(
            f"Phát hiện dò mật khẩu (Brute-force): {failed_login_5m} lần đăng nhập thất bại trong 5 phút."
        )
    if int(features.get("is_off_hours", 0)) == 1:
        reasons.append(
            f"Truy cập ngoài giờ hành chính ({int(features.get('hour', 0)):02d}:00)."
        )
    if int(features.get("is_internal_ip", 1)) == 0:
        reasons.append("Truy cập xuất phát từ IP bên ngoài mạng nội bộ bệnh viện.")
    if int(features.get("decrypt_count_10m", 0)) >= 5:
        reasons.append(
            f"Tần suất giải mã hồ sơ cao bất thường: {features['decrypt_count_10m']} lần trong 10 phút."
        )
    if int(features.get("fail_or_warn_15m", 0)) >= 3:
        reasons.append(
            f"Xuất hiện {features['fail_or_warn_15m']} sự kiện lỗi/cảnh báo/vượt quyền trong 15 phút."
        )
    if int(features.get("req_count_5m", 0)) >= 18:
        reasons.append(
            f"Lưu lượng yêu cầu tăng đột biến: {features['req_count_5m']} sự kiện trong 5 phút."
        )
    if not reasons and risk_score >= 50.0:
        reasons.append(
            f"Tổ hợp hành vi lệch so với mẫu bình thường của mô hình Isolation Forest (điểm {risk_score:.1f}/100)."
        )
    if not reasons:
        reasons.append("Hành vi nằm trong ngưỡng hoạt động bình thường.")
    return reasons


# ==========================================================
# CL-3: CHUỖI BĂM SHA-256 CHỐNG SỬA XÓA NHẬT KÝ
# ==========================================================
def _compute_chain_hash(
    prev_hash: str,
    audit_log_id: Optional[int],
    username: Optional[str],
    action_type: str,
    resource_accessed: Optional[str],
    ip_address: Optional[str],
    event_timestamp: str,
) -> str:
    payload = "|".join(
        [
            prev_hash or GENESIS_HASH,
            "" if audit_log_id is None else str(audit_log_id),
            username or "",
            action_type or "",
            resource_accessed or "",
            ip_address or "",
            event_timestamp or "",
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit_chain(
    username: Optional[str],
    action_type: str,
    resource_accessed: Optional[str],
    ip_address: Optional[str],
    audit_log_id: Optional[int] = None,
    event_timestamp: Optional[str] = None,
) -> Optional[str]:
    u_val = _clip(username, 50)
    a_val = _clip(action_type or "UNKNOWN", 100) or "UNKNOWN"
    r_val = _clip(resource_accessed, 255)
    ip_val = _clip(ip_address, 45)
    ts_val = _clip(event_timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f"), 40) or ""

    with _CHAIN_LOCK:
        last_row = database.execute_query(
            "SELECT TOP 1 curr_hash FROM audit_hash_chain ORDER BY id DESC",
            fetch_one=True,
        )
        prev_hash = last_row["curr_hash"] if last_row and last_row.get("curr_hash") else GENESIS_HASH
        curr_hash = _compute_chain_hash(prev_hash, audit_log_id, u_val, a_val, r_val, ip_val, ts_val)

        ok = database.execute_query(
            """
            INSERT INTO audit_hash_chain
                (audit_log_id, username, action_type, resource_accessed, ip_address,
                 event_timestamp, prev_hash, curr_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (audit_log_id, u_val, a_val, r_val, ip_val, ts_val, prev_hash, curr_hash),
        )
        return curr_hash if ok else None


def verify_audit_integrity() -> Dict[str, Any]:
    rows = database.execute_query(
        """
        SELECT id, audit_log_id, username, action_type, resource_accessed,
               ip_address, event_timestamp, prev_hash, curr_hash
        FROM audit_hash_chain
        ORDER BY id ASC
        """,
        fetch=True,
    )
    if not rows:
        return {
            "valid": True,
            "checked_count": 0,
            "tampered_id": None,
            "message": "Chuỗi băm hiện chưa có bản ghi nào.",
        }

    expected_prev = GENESIS_HASH
    for idx, row in enumerate(rows, start=1):
        if (row.get("prev_hash") or "") != expected_prev:
            return {
                "valid": False,
                "checked_count": idx,
                "tampered_id": row["id"],
                "message": f"Đứt liên kết prev_hash tại bản ghi id={row['id']}.",
            }
        recomputed = _compute_chain_hash(
            expected_prev,
            row.get("audit_log_id"),
            row.get("username"),
            row.get("action_type") or "",
            row.get("resource_accessed"),
            row.get("ip_address"),
            row.get("event_timestamp") or "",
        )
        if recomputed != (row.get("curr_hash") or ""):
            return {
                "valid": False,
                "checked_count": idx,
                "tampered_id": row["id"],
                "message": f"Nội dung hoặc mã băm bị chỉnh sửa tại bản ghi id={row['id']}.",
            }
        expected_prev = row["curr_hash"]

    return {
        "valid": True,
        "checked_count": len(rows),
        "tampered_id": None,
        "head_hash": expected_prev,
        "message": f"Toàn vẹn: đã kiểm tra {len(rows)} bản ghi SHA-256 hợp lệ.",
    }


# ==========================================================
# AI-1, AI-2, AI-3: PHÁT HIỆN BẤT THƯỜNG & PHẢN ỨNG THÍCH ỨNG
# ==========================================================
def _get_recent_counts(username: str) -> Dict[str, int]:
    counts = {
        "req_count_5m": 1,
        "decrypt_count_10m": 0,
        "fail_or_warn_15m": 0,
        "failed_login_5m": 0,
    }
    if not username:
        return counts

    r5 = database.execute_query(
        """
        SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE username = ? AND timestamp >= DATEADD(MINUTE, -5, GETDATE())
        """,
        (username,),
        fetch_one=True,
    )
    if r5:
        counts["req_count_5m"] = max(1, int(r5.get("cnt", 1)))

    d10 = database.execute_query(
        """
        SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE username = ?
        AND timestamp >= DATEADD(MINUTE, -10, GETDATE())
        AND (
            LOWER(action_type) LIKE '%decrypt%'
            OR LOWER(action_type) = 'unlock sensitive data'
            OR action_type LIKE N'%giải mã%'
            OR action_type LIKE N'%giai ma%'
          )
        """,
        (username,),
        fetch_one=True,
    )
    if d10:
        counts["decrypt_count_10m"] = int(d10.get("cnt", 0))

    fw15 = database.execute_query(
        """
        SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE username = ?
          AND timestamp >= DATEADD(MINUTE, -15, GETDATE())
          AND (
              LOWER(action_type) LIKE '%fail%'
              OR LOWER(action_type) LIKE '%warn%'
              OR LOWER(action_type) LIKE '%denied%'
              OR LOWER(action_type) LIKE '%block%'
              OR LOWER(action_type) LIKE '%abac%'
              OR LOWER(action_type) LIKE '%invalid%'
              OR LOWER(action_type) LIKE '%error%'
              OR action_type LIKE N'%lỗi%'
              OR action_type LIKE N'%vượt quyền%'
              OR action_type LIKE N'%cảnh báo%'
              OR action_type LIKE N'%từ chối%'
          )
        """,
        (username,),
        fetch_one=True,
    )
    if fw15:
        counts["fail_or_warn_15m"] = int(fw15.get("cnt", 0))

    fl5 = database.execute_query(
        """
        SELECT COUNT(*) AS cnt FROM audit_logs
        WHERE username = ?
          AND timestamp >= DATEADD(MINUTE, -5, GETDATE())
          AND LOWER(action_type) LIKE '%failed login%'
        """,
        (username,),
        fetch_one=True,
    )
    if fl5:
        counts["failed_login_5m"] = int(fl5.get("cnt", 0))

    return counts


def _block_user_and_notify(
    username: str,
    ip_address: str,
    risk_score: float,
    reasons: List[str],
    trigger_label: str,
) -> bool:
    if not username:
        return False
    user_row = database.execute_query(
        "SELECT status FROM users WHERE username = ?",
        (username,),
        fetch_one=True,
    )
    if not user_row:
        return False

    already_blocked = str(user_row.get("status", "")).lower() == "blocked"
    if already_blocked:
        return False

    database.execute_query(
        "UPDATE users SET status = 'blocked' WHERE username = ?",
        (username,),
    )
    block_action = f"AI Auto-Block ({trigger_label})"
    block_resource = f"score={risk_score:.1f}; " + "; ".join(reasons[:2])
    database.execute_query(
        """
        INSERT INTO audit_logs (username, action_type, resource_accessed, ip_address)
        VALUES (?, ?, ?, ?)
        """,
        (_clip(username, 50), _clip(block_action, 100), _clip(block_resource, 255), _clip(ip_address, 45)),
    )
    # Ghi thẳng chuỗi băm (không gọi đệ quy analyze_anomaly_v2)
    record_audit_chain(username, block_action, block_resource, ip_address)

    if _ALERT_CALLBACK is not None:
        try:
            _ALERT_CALLBACK(username, ip_address, risk_score, reasons, trigger_label)
        except Exception as exc:
            print(f"[CANH BAO] Gui email canh bao AI that bai: {exc}")
    return True


def analyze_anomaly_v2(
    username: Optional[str],
    action_type: str,
    ip_address: Optional[str],
    resource_accessed: Optional[str] = None,
    event_time: Optional[datetime] = None,
) -> Dict[str, Any]:
    if not _AI_STATE["loaded"]:
        load_ai_artifacts()

    now_dt = event_time or datetime.now()
    user_str = (username or "").strip()
    action_str = (action_type or "UNKNOWN").strip() or "UNKNOWN"
    ip_str = (ip_address or "127.0.0.1").strip() or "127.0.0.1"

    # Tránh vòng lặp nếu vô tình được gọi với sự kiện tự khóa của AI
    if action_str.startswith("AI Auto-Block"):
        return {"skipped": True, "action_taken": "skip"}

    counts = _get_recent_counts(user_str)
    hour = int(now_dt.hour)
    is_off = _is_off_hours(hour)
    is_internal = _is_internal_ip(ip_str)

    features_dict = {
        "hour": hour,
        "is_off_hours": is_off,
        "is_internal_ip": is_internal,
        "action_type": action_str,
        "req_count_5m": counts["req_count_5m"],
        "decrypt_count_10m": counts["decrypt_count_10m"],
        "fail_or_warn_15m": counts["fail_or_warn_15m"],
    }

    with _MODEL_LOCK:
        model = _AI_STATE["model"]
        encoder = _AI_STATE["encoder"]
        metadata = dict(_AI_STATE["metadata"])

    model_version = metadata.get("version", "ueba-v2-fallback")
    decision_raw: Optional[float] = None
    risk_score = 0.0

    if model is not None and encoder is not None:
        known_classes = set(encoder.classes_.tolist())
        mapped_action = action_str if action_str in known_classes else (
            "UNKNOWN" if "UNKNOWN" in known_classes else encoder.classes_[0]
        )
        action_code = int(encoder.transform([mapped_action])[0])
        features_dict["action_code"] = action_code

        vec = np.array(
            [[
                hour,
                is_off,
                is_internal,
                action_code,
                counts["req_count_5m"],
                counts["decrypt_count_10m"],
                counts["fail_or_warn_15m"],
            ]],
            dtype=float,
        )
        decision_raw = float(model.decision_function(vec)[0])
        risk_score = _normalize_risk_score(decision_raw, metadata)
    else:
        features_dict["action_code"] = -1

    # AI-3: Chặn cứng Brute-force (>= 5 Failed Login trong 5 phút)
    is_failed_login = "failed login" in action_str.lower()
    is_brute_force = is_failed_login and counts["failed_login_5m"] >= 5

    if is_brute_force:
        risk_score = 95.0
        risk_level = "HIGH"
        action_taken = "auto_block"
        reasons = _explain_risk_vietnamese(
            features_dict, risk_score, is_brute_force=True, failed_login_5m=counts["failed_login_5m"]
        )
        _block_user_and_notify(user_str, ip_str, risk_score, reasons, "Brute-force")
    else:
        reasons = _explain_risk_vietnamese(features_dict, risk_score)
        if risk_score < 50.0:
            risk_level = "LOW"
            action_taken = "allow"
        elif risk_score < 75.0:
            risk_level = "MEDIUM"
            action_taken = "warn"
        else:
            risk_level = "HIGH"
            if is_internal == 1:
                # IP nội bộ chỉ cảnh báo để giảm khóa nhầm bác sĩ trực đêm
                action_taken = "warn"
                reasons.append("Truy cập từ IP nội bộ nên hệ thống chỉ cảnh báo, không tự động khóa tài khoản.")
            else:
                action_taken = "auto_block"
                _block_user_and_notify(user_str, ip_str, risk_score, reasons, "UEBA V2 High Risk")

    database.execute_query(
        """
        INSERT INTO ai_risk_events
            (username, action_type, ip_address, decision_raw, risk_score,
             risk_level, action_taken, features_json, reasons_json, model_version)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _clip(user_str or None, 50),
            _clip(action_str, 100),
            _clip(ip_str, 45),
            decision_raw,
            risk_score,
            risk_level,
            action_taken,
            json.dumps(features_dict, ensure_ascii=False),
            json.dumps(reasons, ensure_ascii=False),
            _clip(model_version, 50),
        ),
    )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "action_taken": action_taken,
        "is_brute_force": is_brute_force,
        "decision_raw": decision_raw,
        "features": features_dict,
        "reasons": reasons,
        "model_version": model_version,
    }


# ==========================================================
# AI-7: THỐNG KÊ TỔNG QUAN AI & CLOUD THỜI GIAN THỰC
# ==========================================================
def get_ai_overview() -> Dict[str, Any]:
    if not _AI_STATE["loaded"]:
        load_ai_artifacts()

    avg_latency_ms = round(sum(_LATENCY_MS) / len(_LATENCY_MS), 2) if _LATENCY_MS else 0.0

    dist_rows = database.execute_query(
        """
        SELECT risk_level, COUNT(*) AS cnt
        FROM ai_risk_events
        WHERE created_at >= DATEADD(HOUR, -24, GETDATE())
        GROUP BY risk_level
        """,
        fetch=True,
    )
    risk_distribution_24h = {"LOW": 0, "MEDIUM": 0, "HIGH": 0}
    for r in dist_rows or []:
        lvl = str(r.get("risk_level", "")).upper()
        if lvl in risk_distribution_24h:
            risk_distribution_24h[lvl] = int(r.get("cnt", 0))

    hourly_rows = database.execute_query(
        """
        SELECT
            CONVERT(VARCHAR(13), created_at, 120) + ':00' AS hour_bucket,
            ROUND(AVG(CAST(risk_score AS FLOAT)), 2) AS avg_risk_score,
            COUNT(*) AS event_count
        FROM ai_risk_events
        WHERE created_at >= DATEADD(HOUR, -24, GETDATE())
        GROUP BY CONVERT(VARCHAR(13), created_at, 120)
        ORDER BY hour_bucket ASC
        """,
        fetch=True,
    )

    latest_events_raw = database.execute_query(
        """
        SELECT TOP 20
            id, username, action_type, ip_address, decision_raw, risk_score,
            risk_level, action_taken, reasons_json, model_version,
            feedback_label, feedback_by, feedback_at, created_at
        FROM ai_risk_events
        ORDER BY id DESC
        """,
        fetch=True,
    )
    recent_events = []
    for ev in latest_events_raw or []:
        item = dict(ev)
        try:
            item["reasons"] = json.loads(ev.get("reasons_json") or "[]")
        except (TypeError, ValueError, json.JSONDecodeError):
            item["reasons"] = []
        recent_events.append(item)

    chain_row = database.execute_query(
        "SELECT COUNT(*) AS cnt FROM audit_hash_chain",
        fetch_one=True,
    )
    backup_rows = database.execute_query(
        """
        SELECT TOP 5
            id, filename, storage_mode, bucket_name, sha256_checksum,
            record_counts_json, file_size_bytes, created_by, created_at
        FROM cloud_backups
        ORDER BY id DESC
        """,
        fetch=True,
    )
    recent_backups = []
    for b in backup_rows or []:
        item = dict(b)
        try:
            item["record_counts"] = json.loads(b.get("record_counts_json") or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            item["record_counts"] = {}
        recent_backups.append(item)

    with _MODEL_LOCK:
        metadata = dict(_AI_STATE["metadata"])
        loaded = bool(_AI_STATE["loaded"])

    return {
        "avg_api_latency_ms": avg_latency_ms,
        "risk_distribution_24h": risk_distribution_24h,
        "hourly_avg_risk_24h": hourly_rows or [],
        "recent_events": recent_events,
        "model_info": {
            "loaded": loaded,
            **metadata,
        },
        "hash_chain_length": int(chain_row.get("cnt", 0)) if chain_row else 0,
        "recent_backups": recent_backups,
        "storage_mode_default": "s3_compatible" if os.getenv("CLOUD_BUCKET_NAME", "").strip() else "local_bucket",
    }


# ==========================================================
# CL-4: SAO LƯU MÃ HÓA ĐÁM MÂY (GIỮ NGUYÊN BẢN MÃ)
# ==========================================================
def create_cloud_backup(created_by: str) -> Dict[str, Any]:
    os.makedirs(BACKUP_DIR, exist_ok=True)

    patients = database.execute_query("SELECT * FROM patients", fetch=True) or []
    # Giữ nguyên cột encrypted_clinical_data, tuyệt đối không giải mã khi backup
    medical_records = database.execute_query("SELECT * FROM medical_records", fetch=True) or []
    appointments = database.execute_query("SELECT * FROM appointments", fetch=True) or []

    now_utc = datetime.utcnow()
    record_counts = {
        "patients": len(patients),
        "medical_records": len(medical_records),
        "appointments": len(appointments),
    }

    backup_payload = {
        "backup_version": "1.0",
        "created_at_utc": now_utc.isoformat() + "Z",
        "created_by": created_by,
        "encryption_preserved": True,
        "record_counts": record_counts,
        "data": {
            "patients": patients,
            "medical_records": medical_records,
            "appointments": appointments,
        },
    }

    filename = f"ehr_backup_{now_utc.strftime('%Y%m%d_%H%M%S')}.json"
    filepath = os.path.join(BACKUP_DIR, filename)
    raw_bytes = json.dumps(
        backup_payload, ensure_ascii=False, indent=2, default=_json_default
    ).encode("utf-8")

    with open(filepath, "wb") as f:
        f.write(raw_bytes)

    sha256_checksum = hashlib.sha256(raw_bytes).hexdigest()
    file_size_bytes = len(raw_bytes)

    bucket_name = os.getenv("CLOUD_BUCKET_NAME", "").strip() or None
    storage_mode = "local_bucket"
    storage_note = "Đã lưu bản sao lưu tại thư mục local_bucket (cloud_backups/)."

    # Hook mở rộng sang S3-compatible khi cấu hình CLOUD_BUCKET_NAME + boto3
    if bucket_name:
        try:
            import boto3  # type: ignore

            s3_kwargs: Dict[str, Any] = {}
            endpoint = os.getenv("S3_ENDPOINT_URL", "").strip()
            if endpoint:
                s3_kwargs["endpoint_url"] = endpoint
            s3_client = boto3.client("s3", **s3_kwargs)
            s3_client.put_object(Bucket=bucket_name, Key=filename, Body=raw_bytes)
            storage_mode = "s3_compatible"
            storage_note = f"Đã đồng bộ bản sao lưu lên S3 bucket '{bucket_name}'."
        except ImportError:
            storage_note = (
                f"Đã lưu local_bucket. Để đẩy lên '{bucket_name}', cần cài thêm boto3."
            )
        except Exception as exc:
            storage_note = f"Đẩy S3 '{bucket_name}' thất bại ({exc}); đã giữ bản local_bucket."

    database.execute_query(
        """
        INSERT INTO cloud_backups
            (filename, storage_mode, bucket_name, sha256_checksum,
             record_counts_json, file_size_bytes, created_by)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            _clip(filename, 255),
            _clip(storage_mode, 50),
            _clip(bucket_name, 100),
            sha256_checksum,
            json.dumps(record_counts, ensure_ascii=False),
            file_size_bytes,
            _clip(created_by, 50),
        ),
    )

    return {
        "filename": filename,
        "storage_mode": storage_mode,
        "bucket_name": bucket_name,
        "sha256_checksum": sha256_checksum,
        "record_counts": record_counts,
        "file_size_bytes": file_size_bytes,
        "created_by": created_by,
        "note": storage_note,
    }


# ==========================================================
# ĐĂNG KÝ 5 ENDPOINT ADMIN (AI-5, AI-7, CL-3, CL-4)
# ==========================================================
def register_cloud_ai_routes(app: FastAPI, require_admin_dep: Optional[Callable] = None) -> None:
    admin_dep = require_admin_dep or _fallback_require_admin
    router = APIRouter(tags=["AI & Cloud Security"])

    @router.post("/admin/ai/events/{event_id}/feedback")
    def submit_ai_feedback(
        event_id: int,
        payload: FeedbackPayload,
        current_user: Any = Depends(admin_dep),
    ):
        existing = database.execute_query(
            "SELECT id FROM ai_risk_events WHERE id = ?",
            (event_id,),
            fetch_one=True,
        )
        if not existing:
            raise HTTPException(status_code=404, detail="Không tìm thấy sự kiện AI.")

        admin_name = _clip(_extract_username(current_user), 50)
        ok = database.execute_query(
            """
            UPDATE ai_risk_events
            SET feedback_label = ?, feedback_by = ?, feedback_at = GETDATE()
            WHERE id = ?
            """,
            (payload.feedback_label, admin_name, event_id),
        )
        if not ok:
            raise HTTPException(status_code=500, detail="Không thể lưu nhãn phản hồi.")

        return {
            "status": "ok",
            "event_id": event_id,
            "feedback_label": payload.feedback_label,
            "feedback_by": admin_name,
        }

    @router.post("/admin/ai/retrain")
    def retrain_ai_model(current_user: Any = Depends(admin_dep)):
        from train_ai_model import train_and_save_model

        metadata = train_and_save_model()
        reloaded = load_ai_artifacts()
        return {
            "status": "ok",
            "triggered_by": _extract_username(current_user),
            "reloaded": reloaded,
            "metadata": metadata,
        }

    @router.get("/admin/ai/overview")
    def api_ai_overview(current_user: Any = Depends(admin_dep)):
        return get_ai_overview()

    @router.get("/admin/cloud/verify-audit-integrity")
    def api_verify_audit_integrity(current_user: Any = Depends(admin_dep)):
        return verify_audit_integrity()

    @router.post("/admin/cloud/backup")
    def api_create_cloud_backup(current_user: Any = Depends(admin_dep)):
        admin_name = _extract_username(current_user)
        backup = create_cloud_backup(admin_name)
        return {"status": "ok", "backup": backup}

    app.include_router(router)