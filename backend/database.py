# database.py
import os
import pyodbc
from fastapi import HTTPException

_ENV_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
try:
    from dotenv import load_dotenv
    load_dotenv(_ENV_PATH)
except ImportError:
    if os.path.exists(_ENV_PATH):
        print("[CẢNH BÁO] Đã có file .env nhưng chưa cài python-dotenv. Chạy: pip install python-dotenv")

SERVER_NAME = os.getenv("DB_SERVER", "localhost")
DB_NAME = os.getenv("DB_NAME", "EHR_DB")
DB_USER = os.getenv("DB_USER", "").strip()
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_DRIVER = os.getenv("DB_DRIVER", "ODBC Driver 17 for SQL Server")
USE_TRUSTED = os.getenv("DB_TRUSTED_CONNECTION", "false").lower() in ("1", "true", "yes")


def _build_conn_str() -> str:
    base = (
        f"DRIVER={{{DB_DRIVER}}};"
        f"SERVER={SERVER_NAME};"
        f"DATABASE={DB_NAME};"
    )
    if USE_TRUSTED or (not DB_USER and not DB_PASSWORD):
        return base + "Trusted_Connection=yes;"
    if not DB_USER or not DB_PASSWORD:
        raise ValueError("Thiếu DB_USER hoặc DB_PASSWORD trong file .env hoặc biến môi trường.")
    escaped_pwd = DB_PASSWORD.replace("}", "}}")
    return base + f"UID={DB_USER};PWD={{{escaped_pwd}}};"


# Giữ biến CONN_STR để tương thích nếu code khác truy cập trực tiếp
try:
    CONN_STR = _build_conn_str()
except ValueError:
    CONN_STR = ""


def get_db_connection():
    try:
        return pyodbc.connect(_build_conn_str())
    except Exception as e:
        print(f"LỖI KẾT NỐI SQL SERVER: {e}")
        raise HTTPException(status_code=500, detail="Không thể kết nối CSDL")

def execute_query(query, params=None, fetch=False, fetch_one=False):
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        if params:
            cursor.execute(query, params)
        else:
            cursor.execute(query)

        if fetch or fetch_one:
            columns = [column[0] for column in cursor.description]
            if fetch_one:
                row = cursor.fetchone()
                return dict(zip(columns, row)) if row else None
            return [dict(zip(columns, row)) for row in cursor.fetchall()]

        conn.commit()
        return True
    except Exception as e:
        conn.rollback()
        print(f"Lỗi SQL: {e}")
        if fetch_one:
            return None
        if fetch:
            return []
        return False
    finally:
        cursor.close()
        conn.close()