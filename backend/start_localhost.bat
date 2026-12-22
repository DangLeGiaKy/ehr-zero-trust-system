@echo off
chcp 65001 >nul
cd /d "%~dp0"

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
) else if exist "venv\Scripts\activate.bat" (
    call "venv\Scripts\activate.bat"
)

if not exist "cloud_backups" mkdir "cloud_backups"

if not exist "ai_metadata.json" (
    if exist "train_ai_model.py" (
        echo [INFO] Chua co ai_metadata.json, dang huan luyen mo hinh AI...
        python train_ai_model.py
    )
)

echo [INFO] Khoi dong EHR Zero Trust API tai http://localhost:8000/login.html
start "" cmd /c "timeout /t 2 /nobreak >nul & start http://localhost:8000/login.html"
python -m uvicorn main:app --reload --port 8000
pause