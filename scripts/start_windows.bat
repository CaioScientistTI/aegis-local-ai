@echo off
cd /d "%~dp0.."
if not exist ".venv\Scripts\activate.bat" (
    echo [ERRO] Ambiente .venv nao encontrado. Execute scripts\install_windows.bat primeiro.
    pause
    exit /b 1
)
call .venv\Scripts\activate.bat
echo Iniciando Aegis Local AI...
python -m aegis.main
pause
