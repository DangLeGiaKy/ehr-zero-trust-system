# generate_logs.py
import pandas as pd
import random
from datetime import datetime, timedelta

TOTAL_EVENTS = 10000
ANOMALY_RATE = 0.05

USERS = {
    "doctor_01": "doctor",
    "nurse_01": "nurse",
    "orderly_01": "orderly",
    "reception_01": "receptionist",
    "admin_01": "admin",
}
NORMAL_IPS = [
    "127.0.0.1", "::1",
    "192.168.1.101", "192.168.1.102", "192.168.1.103",
    "192.168.1.104", "192.168.1.105",
]
HACKER_IPS = ["203.113.44.1", "118.69.22.4", "45.22.11.9"]

start_date = datetime.now() - timedelta(days=30)
logs = []


def generate_normal_log(base_day):
    username = random.choice(list(USERS.keys()))
    role = USERS[username]
    ip = random.choice(NORMAL_IPS)
    log_time = base_day.replace(hour=random.randint(7, 18), minute=random.randint(0, 59), second=random.randint(0, 59))

    actions = [
        ("Login System", "POST /login"),
        ("View Profile", f"GET /patients/EHR-BN0{random.randint(1, 5)}"),
        ("Logout System", "POST /logout"),
    ]
    if role == "doctor":
        actions.append(("Unlock Sensitive Data", f"POST /records/{random.randint(1, 20)}/decrypt"))
        actions.append(("Update Profile", f"PUT /records/{random.randint(1, 20)}/diagnose"))
    elif role == "nurse":
        actions.append(("Unlock Sensitive Data", f"POST /records/{random.randint(1, 20)}/decrypt"))
        actions.append(("Dispense Medicine", f"PUT /records/{random.randint(1, 20)}/dispense"))

    action_type, resource = random.choice(actions)
    return [username, action_type, resource, ip, log_time, 0]


def generate_anomaly_log(base_day):
    scenario = random.choice(["brute_force", "night_access", "privilege_abuse"])

    if scenario == "brute_force":
        ip = random.choice(HACKER_IPS)
        log_time = base_day.replace(hour=random.randint(0, 23), minute=random.randint(0, 59), second=random.randint(0, 59))
        return ["unknown_user", "Failed Login", "POST /login", ip, log_time, 1]

    if scenario == "night_access":
        ip = random.choice(HACKER_IPS)
        log_time = base_day.replace(hour=random.randint(0, 4), minute=random.randint(0, 59), second=random.randint(0, 59))
        return ["doctor_01", "Unlock Sensitive Data", f"POST /records/{random.randint(1, 20)}/decrypt", ip, log_time, 1]

    ip = random.choice(NORMAL_IPS)
    log_time = base_day.replace(hour=random.randint(8, 17), minute=random.randint(0, 59), second=random.randint(0, 59))
    return ["nurse_01", "Warning Access", f"PUT /records/{random.randint(1, 20)}/diagnose", ip, log_time, 1]


for _ in range(TOTAL_EVENTS):
    base_day = start_date + timedelta(days=random.randint(0, 29))
    if random.random() < ANOMALY_RATE:
        logs.append(generate_anomaly_log(base_day))
    else:
        logs.append(generate_normal_log(base_day))

df = pd.DataFrame(logs, columns=["username", "action_type", "resource_accessed", "ip_address", "timestamp", "is_anomaly"])
df = df.sort_values(by="timestamp").reset_index(drop=True)
df.to_csv("ehr_audit_logs.csv", index=False, encoding="utf-8")
print(f"Đã tạo {len(df)} dòng log (tỷ lệ bất thường: {df['is_anomaly'].mean()*100:.2f}%).")