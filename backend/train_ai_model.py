# backend/train_ai_model.py
import ipaddress
import json
import os
from collections import defaultdict, deque
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CSV_PATH = os.path.join(BASE_DIR, "ehr_audit_logs.csv")
MODEL_PATH = os.path.join(BASE_DIR, "security_ai_model.pkl")
ENCODER_PATH = os.path.join(BASE_DIR, "encoder_action.pkl")
METADATA_PATH = os.path.join(BASE_DIR, "ai_metadata.json")

FEATURE_COLUMNS = [
    "hour",
    "is_off_hours",
    "is_internal_ip",
    "action_code",
    "req_count_5m",
    "decrypt_count_10m",
    "fail_or_warn_15m",
]

DEFAULT_ACTIONS = [
    "Login",
    "Failed Login",
    "Logout",
    "View Patient",
    "View Record",
    "Decrypt Record",
    "Update Record",
    "Create Record",
    "Export Record",
    "ABAC Denied",
    "Appeal Block",
    "Verify OTP",
    "UNKNOWN",
]


def _pick_col(columns, candidates):
    lower_map = {str(c).strip().lower(): c for c in columns}
    for name in candidates:
        if name in lower_map:
            return lower_map[name]
    return None


def _is_internal_ip(ip_val) -> int:
    if ip_val is None or (isinstance(ip_val, float) and np.isnan(ip_val)):
        return 1
    text = str(ip_val).strip().lower()
    if not text or text in ("localhost", "::1"):
        return 1
    try:
        addr = ipaddress.ip_address(text)
        return 1 if (addr.is_private or addr.is_loopback) else 0
    except ValueError:
        return 0


def _is_off_hours(hour: int) -> int:
    return 1 if (hour < 7 or hour >= 18) else 0


def _is_decrypt_action(action_str: str) -> bool:
    low = action_str.lower()
    return any(k in low for k in ("decrypt", "giải mã", "giai ma"))


def _is_fail_or_warn_action(action_str: str) -> bool:
    low = action_str.lower()
    keywords = (
        "fail",
        "warn",
        "denied",
        "block",
        "unauth",
        "abac",
        "invalid",
        "error",
        "lỗi",
        "vượt quyền",
        "cảnh báo",
        "từ chối",
    )
    return any(k in low for k in keywords)


def _parse_label_series(series: pd.Series) -> pd.Series:
    # Hỗ trợ cả chuẩn 0/1 (1 = bất thường) và chuẩn IsolationForest 1/-1 (-1 = bất thường)
    numeric = pd.to_numeric(series, errors="coerce")
    unique_nums = set(numeric.dropna().unique().tolist())
    uses_if_convention = (-1 in unique_nums) and (0 not in unique_nums)

    out = []
    for val, num in zip(series, numeric):
        if pd.notna(num):
            if uses_if_convention:
                out.append(1 if int(num) == -1 else 0)
            else:
                out.append(1 if float(num) > 0 else 0)
            continue

        text = str(val).strip().lower() if pd.notna(val) else ""
        if text in ("1", "true", "anomaly", "attack", "high", "malicious", "bat thuong", "bất thường"):
            out.append(1)
        elif text in ("0", "false", "normal", "benign", "low", "binh thuong", "bình thường"):
            out.append(0)
        else:
            out.append(np.nan)
    return pd.Series(out, index=series.index, dtype="float")


def _load_csv_dataset(csv_path: str):
    if not os.path.exists(csv_path):
        print(f"[CANH BAO] Khong tim thay {csv_path}, chi dung du lieu nen tong hop.")
        return pd.DataFrame(), "synthetic_only"

    try:
        df = pd.read_csv(csv_path, encoding="utf-8-sig")
    except UnicodeDecodeError:
        df = pd.read_csv(csv_path, encoding="latin-1")

    df.columns = [str(c).strip() for c in df.columns]
    col_action = _pick_col(df.columns, ["action_type", "action", "event", "hanh_dong"])
    col_ts = _pick_col(df.columns, ["timestamp", "time", "created_at", "event_time", "datetime"])
    col_ip = _pick_col(df.columns, ["ip_address", "ip", "client_ip", "source_ip"])
    col_user = _pick_col(df.columns, ["username", "user", "user_id", "account"])
    col_label = _pick_col(
        df.columns, ["is_anomaly", "anomaly", "label", "is_attack", "risk_label", "target"]
    )
    col_hour = _pick_col(df.columns, ["hour"])
    col_off = _pick_col(df.columns, ["is_off_hours", "off_hours"])
    col_internal = _pick_col(df.columns, ["is_internal_ip", "internal_ip"])
    col_req5 = _pick_col(df.columns, ["req_count_5m"])
    col_dec10 = _pick_col(df.columns, ["decrypt_count_10m"])
    col_fw15 = _pick_col(df.columns, ["fail_or_warn_15m"])

    print(f"[INFO] Phat hien {len(df)} dong trong ehr_audit_logs.csv | Cot: {list(df.columns)}")
    labels = _parse_label_series(df[col_label]) if col_label else pd.Series([np.nan] * len(df), index=df.index)

    rows = []
    if col_ts:
        work = df.copy()
        work["_ts"] = pd.to_datetime(work[col_ts], errors="coerce")
        work["_label"] = labels
        work = work.dropna(subset=["_ts"]).sort_values("_ts", kind="mergesort")

        req_q = defaultdict(deque)
        dec_q = defaultdict(deque)
        fw_q = defaultdict(deque)

        for rec in work.to_dict("records"):
            ts_dt = rec["_ts"]
            ts_sec = ts_dt.timestamp()
            user_key = str(rec.get(col_user, "__global__")).strip() if col_user else "__global__"
            action_str = str(rec.get(col_action, "UNKNOWN")).strip() if col_action else "UNKNOWN"
            if not action_str or action_str.lower() == "nan":
                action_str = "UNKNOWN"

            hour = int(ts_dt.hour)
            is_off = _is_off_hours(hour)
            is_int = _is_internal_ip(rec.get(col_ip)) if col_ip else 1

            q5 = req_q[user_key]
            while q5 and (ts_sec - q5[0]) > 300:
                q5.popleft()
            q5.append(ts_sec)

            q10 = dec_q[user_key]
            while q10 and (ts_sec - q10[0]) > 600:
                q10.popleft()
            if _is_decrypt_action(action_str):
                q10.append(ts_sec)

            q15 = fw_q[user_key]
            while q15 and (ts_sec - q15[0]) > 900:
                q15.popleft()
            if _is_fail_or_warn_action(action_str):
                q15.append(ts_sec)

            rows.append(
                {
                    "hour": hour,
                    "is_off_hours": is_off,
                    "is_internal_ip": is_int,
                    "action_type": action_str,
                    "req_count_5m": len(q5),
                    "decrypt_count_10m": len(q10),
                    "fail_or_warn_15m": len(q15),
                    "label": rec["_label"],
                }
            )
        return pd.DataFrame(rows), "csv_windowed"

    # Trường hợp CSV không có timestamp nhưng đã có cột đặc trưng sẵn
    if col_hour or col_action:
        work = df.copy()
        work["_label"] = labels
        for rec in work.to_dict("records"):
            raw_hour = rec.get(col_hour, 10) if col_hour else 10
            try:
                hour = int(float(raw_hour)) % 24
            except (TypeError, ValueError):
                hour = 10

            action_str = str(rec.get(col_action, "UNKNOWN")).strip() if col_action else "UNKNOWN"
            if not action_str or action_str.lower() == "nan":
                action_str = "UNKNOWN"

            is_off = int(rec[col_off]) if col_off and pd.notna(rec.get(col_off)) else _is_off_hours(hour)
            if col_internal and pd.notna(rec.get(col_internal)):
                is_int = int(rec[col_internal])
            elif col_ip:
                is_int = _is_internal_ip(rec.get(col_ip))
            else:
                is_int = 1

            req5 = int(rec[col_req5]) if col_req5 and pd.notna(rec.get(col_req5)) else 1
            dec10 = int(rec[col_dec10]) if col_dec10 and pd.notna(rec.get(col_dec10)) else (1 if _is_decrypt_action(action_str) else 0)
            fw15 = int(rec[col_fw15]) if col_fw15 and pd.notna(rec.get(col_fw15)) else (1 if _is_fail_or_warn_action(action_str) else 0)

            rows.append(
                {
                    "hour": hour,
                    "is_off_hours": is_off,
                    "is_internal_ip": is_int,
                    "action_type": action_str,
                    "req_count_5m": req5,
                    "decrypt_count_10m": dec10,
                    "fail_or_warn_15m": fw15,
                    "label": rec["_label"],
                }
            )
        return pd.DataFrame(rows), "csv_features_only"

    return pd.DataFrame(), "synthetic_only"


def _generate_synthetic_baseline(seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []

    normal_actions = ["Login", "Logout", "View Patient", "View Record", "Decrypt Record", "Update Record", "Create Record"]
    # 1. Nhân viên y tế làm việc giờ hành chính (IP nội bộ)
    for _ in range(700):
        hour = int(rng.integers(7, 18))
        action = str(rng.choice(normal_actions, p=[0.16, 0.08, 0.25, 0.25, 0.10, 0.10, 0.06]))
        rows.append(
            {
                "hour": hour,
                "is_off_hours": 0,
                "is_internal_ip": 1,
                "action_type": action,
                "req_count_5m": int(rng.integers(1, 9)),
                "decrypt_count_10m": int(rng.integers(0, 3)),
                "fail_or_warn_15m": int(rng.choice([0, 1], p=[0.90, 0.10])),
                "label": 0,
            }
        )

    # 2. Bác sĩ/điều dưỡng trực đêm trong mạng nội bộ (giảm cảnh báo nhầm)
    for _ in range(150):
        hour = int(rng.choice([0, 1, 2, 3, 4, 5, 6, 18, 19, 20, 21, 22, 23]))
        action = str(rng.choice(["Login", "View Patient", "View Record", "Decrypt Record", "Update Record"]))
        rows.append(
            {
                "hour": hour,
                "is_off_hours": 1,
                "is_internal_ip": 1,
                "action_type": action,
                "req_count_5m": int(rng.integers(1, 7)),
                "decrypt_count_10m": int(rng.integers(0, 3)),
                "fail_or_warn_15m": 0,
                "label": 0,
            }
        )

    # 3. Kịch bản tấn công giải mã hàng loạt (mass exfiltration)
    for _ in range(40):
        hour = int(rng.integers(0, 24))
        rows.append(
            {
                "hour": hour,
                "is_off_hours": _is_off_hours(hour),
                "is_internal_ip": int(rng.choice([0, 1], p=[0.55, 0.45])),
                "action_type": str(rng.choice(["Decrypt Record", "Export Record"])),
                "req_count_5m": int(rng.integers(14, 42)),
                "decrypt_count_10m": int(rng.integers(6, 26)),
                "fail_or_warn_15m": int(rng.integers(0, 4)),
                "label": 1,
            }
        )

    # 4. Xâm nhập ngoài giờ từ IP lạ bên ngoài
    for _ in range(35):
        hour = int(rng.choice([0, 1, 2, 3, 4, 5, 20, 21, 22, 23]))
        rows.append(
            {
                "hour": hour,
                "is_off_hours": 1,
                "is_internal_ip": 0,
                "action_type": str(rng.choice(["Login", "Decrypt Record", "View Record", "Export Record"])),
                "req_count_5m": int(rng.integers(10, 32)),
                "decrypt_count_10m": int(rng.integers(4, 15)),
                "fail_or_warn_15m": int(rng.integers(1, 6)),
                "label": 1,
            }
        )

    # 5. Dò mật khẩu Brute-force
    for _ in range(35):
        hour = int(rng.integers(0, 24))
        rows.append(
            {
                "hour": hour,
                "is_off_hours": _is_off_hours(hour),
                "is_internal_ip": int(rng.choice([0, 1], p=[0.75, 0.25])),
                "action_type": "Failed Login",
                "req_count_5m": int(rng.integers(10, 36)),
                "decrypt_count_10m": 0,
                "fail_or_warn_15m": int(rng.integers(4, 16)),
                "label": 1,
            }
        )

    # 6. Vượt quyền ABAC liên tục
    for _ in range(30):
        hour = int(rng.integers(0, 24))
        rows.append(
            {
                "hour": hour,
                "is_off_hours": _is_off_hours(hour),
                "is_internal_ip": int(rng.choice([0, 1], p=[0.5, 0.5])),
                "action_type": "ABAC Denied",
                "req_count_5m": int(rng.integers(9, 28)),
                "decrypt_count_10m": int(rng.integers(0, 5)),
                "fail_or_warn_15m": int(rng.integers(3, 12)),
                "label": 1,
            }
        )

    return pd.DataFrame(rows)


def _load_feedback_events():
    try:
        import database

        rows = database.execute_query(
            """
            SELECT action_type, features_json, feedback_label
            FROM ai_risk_events
            WHERE feedback_label IN ('true_positive', 'false_positive')
              AND features_json IS NOT NULL
            """,
            fetch=True,
        )
    except Exception as exc:
        print(f"[CANH BAO] Khong doc duoc feedback tu SQL Server (bo qua): {exc}")
        return pd.DataFrame(), {"true_positive": 0, "false_positive": 0}

    parsed = []
    counts = {"true_positive": 0, "false_positive": 0}
    for row in rows or []:
        fb = str(row.get("feedback_label", "")).strip()
        if fb not in counts:
            continue
        try:
            feats = row["features_json"]
            if isinstance(feats, str):
                feats = json.loads(feats)
        except (TypeError, ValueError, json.JSONDecodeError):
            continue

        hour = int(feats.get("hour", 10)) % 24
        action_str = str(feats.get("action_type") or row.get("action_type") or "UNKNOWN").strip() or "UNKNOWN"
        counts[fb] += 1
        parsed.append(
            {
                "hour": hour,
                "is_off_hours": int(feats.get("is_off_hours", _is_off_hours(hour))),
                "is_internal_ip": int(feats.get("is_internal_ip", 1)),
                "action_type": action_str,
                "req_count_5m": int(feats.get("req_count_5m", 1)),
                "decrypt_count_10m": int(feats.get("decrypt_count_10m", 0)),
                "fail_or_warn_15m": int(feats.get("fail_or_warn_15m", 0)),
                "label": 1 if fb == "true_positive" else 0,
                "feedback_label": fb,
            }
        )

    return pd.DataFrame(parsed), counts


def _encode_features(df: pd.DataFrame, encoder: LabelEncoder) -> np.ndarray:
    known = set(encoder.classes_.tolist())
    mapped = [a if a in known else "UNKNOWN" for a in df["action_type"].astype(str).tolist()]
    out = df.copy()
    out["action_code"] = encoder.transform(mapped)
    return out[FEATURE_COLUMNS].to_numpy(dtype=float)


def train_and_save_model(false_positive_weight: int = 5) -> dict:
    csv_df, csv_mode = _load_csv_dataset(CSV_PATH)
    synth_df = _generate_synthetic_baseline(seed=42)
    fb_df, fb_counts = _load_feedback_events()

    csv_labeled = csv_df.dropna(subset=["label"]) if not csv_df.empty else pd.DataFrame()
    has_both_classes = (
        not csv_labeled.empty
        and int((csv_labeled["label"] == 0).sum()) >= 50
        and int((csv_labeled["label"] == 1).sum()) >= 20
    )

    if has_both_classes:
        base_df = csv_labeled.copy()
        data_source = csv_mode
        # Bổ sung kịch bản tấn công/trực đêm mẫu để bao phủ đủ 7 đặc trưng UEBA V2
        synth_night = synth_df[(synth_df["is_off_hours"] == 1) & (synth_df["is_internal_ip"] == 1)]
        synth_attacks = synth_df[synth_df["label"] == 1]
        base_df = pd.concat([base_df, synth_night, synth_attacks], ignore_index=True)
        data_source = f"{csv_mode}+ueba_v2_baseline"
    elif not csv_df.empty:
        csv_clean = csv_df.copy()
        csv_clean["label"] = csv_clean["label"].fillna(0)
        base_df = pd.concat([csv_clean, synth_df], ignore_index=True)
        data_source = f"{csv_mode}+synthetic_labeled"
    else:
        base_df = synth_df.copy()
        data_source = "synthetic_only"

    base_df["label"] = base_df["label"].astype(int)
    strat = base_df["label"] if base_df["label"].value_counts().min() >= 2 else None
    train_df, eval_df = train_test_split(
        base_df, test_size=0.25, random_state=42, stratify=strat
    )

    # Tích hợp phản hồi Human-in-the-Loop (AI-5):
    # - false_positive: tăng trọng số (lặp mẫu) trong tập huấn luyện để AI bớt cảnh báo nhầm
    # - true_positive: đưa vào tập đánh giá để đo khả năng phát hiện, không làm phình cụm bình thường
    if not fb_df.empty:
        fp_rows = fb_df[fb_df["feedback_label"] == "false_positive"].drop(columns=["feedback_label"])
        tp_rows = fb_df[fb_df["feedback_label"] == "true_positive"].drop(columns=["feedback_label"])
        if not fp_rows.empty:
            repeated_fp = pd.concat([fp_rows] * max(1, int(false_positive_weight)), ignore_index=True)
            train_df = pd.concat([train_df, repeated_fp], ignore_index=True)
            eval_df = pd.concat([eval_df, fp_rows], ignore_index=True)
        if not tp_rows.empty:
            eval_df = pd.concat([eval_df, tp_rows], ignore_index=True)

    # Khớp LabelEncoder trên toàn bộ hành động đã biết + danh sách mặc định
    all_actions = sorted(
        set(DEFAULT_ACTIONS)
        | set(train_df["action_type"].astype(str).tolist())
        | set(eval_df["action_type"].astype(str).tolist())
    )
    encoder = LabelEncoder()
    encoder.fit(all_actions)

    X_train = _encode_features(train_df, encoder)
    X_eval = _encode_features(eval_df, encoder)
    y_eval = eval_df["label"].to_numpy(dtype=int)

    anom_ratio = float((train_df["label"] == 1).sum()) / max(len(train_df), 1)
    contamination = float(np.clip(anom_ratio if anom_ratio > 0 else 0.08, 0.03, 0.20))

    model = IsolationForest(
        n_estimators=200,
        contamination=contamination,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train)

    eval_scores = model.decision_function(X_eval)
    y_pred = (model.predict(X_eval) == -1).astype(int)

    score_min = float(np.min(eval_scores))
    score_max = float(np.max(eval_scores))
    if (score_max - score_min) < 1e-6:
        score_min, score_max = -0.2, 0.2

    cm = confusion_matrix(y_eval, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(v) for v in cm.ravel()]

    now_utc = datetime.now(timezone.utc)
    version = f"ueba-v2-{now_utc.strftime('%Y%m%d-%H%M%S')}"

    metadata = {
        "version": version,
        "model_type": "IsolationForest",
        "features": FEATURE_COLUMNS,
        "trained_at": now_utc.isoformat(),
        "data_source": data_source,
        "sample_count": int(len(train_df)),
        "eval_sample_count": int(len(eval_df)),
        "csv_row_count": int(len(csv_df)),
        "contamination": round(contamination, 4),
        "accuracy": round(float(accuracy_score(y_eval, y_pred)), 4),
        "precision": round(float(precision_score(y_eval, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_eval, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_eval, y_pred, zero_division=0)), 4),
        "score_min": round(score_min, 6),
        "score_max": round(score_max, 6),
        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "matrix": [[tn, fp], [fn, tp]],
        },
        "feedback_counts": fb_counts,
        "action_classes": encoder.classes_.tolist(),
    }

    joblib.dump(model, MODEL_PATH)
    joblib.dump(encoder, ENCODER_PATH)
    with open(METADATA_PATH, "w", encoding="utf-8") as f:
        json.dump(metadata, f, ensure_ascii=False, indent=2)

    print(f"[OK] Da luu model: {MODEL_PATH}")
    print(f"[OK] Da luu encoder: {ENCODER_PATH}")
    print(f"[OK] Da luu metadata: {METADATA_PATH}")
    print(
        f"[METRICS] {version} | train={metadata['sample_count']} | eval={metadata['eval_sample_count']} | "
        f"Acc={metadata['accuracy']} | Prec={metadata['precision']} | Rec={metadata['recall']} | F1={metadata['f1_score']}"
    )
    print(f"[SCORES] score_min={metadata['score_min']} | score_max={metadata['score_max']}")
    print(f"[CM] TN={tn}, FP={fp}, FN={fn}, TP={tp}")
    return metadata


if __name__ == "__main__":
    train_and_save_model()