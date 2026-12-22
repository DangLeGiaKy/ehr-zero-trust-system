# train_ai.py
import pandas as pd
import joblib
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, precision_score, recall_score, f1_score


def check_internal_ip(ip: str) -> int:
    ip = str(ip).strip()
    if ip in ("127.0.0.1", "::1", "localhost") or ip.startswith("192.168.") or ip.startswith("10."):
        return 1
    return 0


df = pd.read_csv("ehr_audit_logs.csv")
df["timestamp"] = pd.to_datetime(df["timestamp"])
df["hour"] = df["timestamp"].dt.hour
df["is_off_hours"] = df["hour"].apply(lambda h: 0 if 7 <= h <= 18 else 1)
df["is_internal_ip"] = df["ip_address"].apply(check_internal_ip)

le_action = LabelEncoder()
df["action_code"] = le_action.fit_transform(df["action_type"])

features = ["hour", "is_off_hours", "is_internal_ip", "action_code"]
X = df[features]
y = df["is_anomaly"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

model = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
model.fit(X_train)

# Chuyển đầu ra IsolationForest (-1: bất thường, 1: bình thường) -> (1: bất thường, 0: bình thường)
y_pred = [1 if p == -1 else 0 for p in model.predict(X_test)]

print("=== KẾT QUẢ ĐÁNH GIÁ MÔ HÌNH AI UEBA (TẬP TEST 20%) ===")
print("Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))
print("\nClassification Report:")
print(classification_report(y_test, y_pred, target_names=["Bình thường (0)", "Bất thường (1)"]))
print(f"Precision: {precision_score(y_test, y_pred):.4f}")
print(f"Recall:    {recall_score(y_test, y_pred):.4f}")
print(f"F1-Score:  {f1_score(y_test, y_pred):.4f}")

joblib.dump(model, "security_ai_model.pkl")
joblib.dump(le_action, "encoder_action.pkl")
print("\nĐã xuất mô hình thành công: security_ai_model.pkl & encoder_action.pkl")