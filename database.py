# database.py
import os
import pyodbc
from fastapi import HTTPException

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

SERVER_NAME = "ANH-VU"
DB_NAME = "EHR_DB"

CONN_STR = (
    f"DRIVER={{ODBC Driver 17 for SQL Server}};"
    f"SERVER={SERVER_NAME};"
    f"DATABASE={DB_NAME};"
    f"Trusted_Connection=yes;"
)


def get_db_connection():
    try:
        return pyodbc.connect(CONN_STR)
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