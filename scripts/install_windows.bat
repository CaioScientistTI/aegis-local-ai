@echo off
echo ============================================================
echo   Aegis Local AI — Instalador Windows (Python 3.12+)
echo ============================================================
cd /d "%~dp0.."

if not exist ".env" (
    copy ".env.example" ".env" >nul
    echo [OK] Arquivo .env criado a partir de .env.example
)

python -m venv .venv
if errorlevel 1 (
    echo [ERRO] Python 3.10+ nao encontrado no PATH. Instale em https://www.python.org/downloads/
    pause
    exit /b 1
)

call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
pip install -r requirements.txt

echo.
echo [OK] Dependencias instaladas!
echo Proximos passos:
echo   1. Instale o Ollama em https://ollama.com/download/windows
echo   2. Rode scripts\setup_ollama_16gb.bat para baixar os modelos offline
echo   3. Rode scripts\start_windows.bat e abra http://127.0.0.1:8787
pause
