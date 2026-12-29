@echo off
setlocal enabledelayedexpansion
echo ============================================================
echo   Aegis Local AI — Instalador Windows (Python 3.10 - 3.14)
echo ============================================================
cd /d "%~dp0.."

if not exist ".env" (
    copy ".env.example" ".env" >nul
    echo [OK] Arquivo .env criado a partir de .env.example
)

REM Seleciona preferencialmente o Python oficial do Windows via Launcher (evita Python MSYS2/UCRT64 sem wheels)
set "PY_CMD="
where py >nul 2>&1
if not errorlevel 1 (
    py -3.12 --version >nul 2>&1 && set "PY_CMD=py -3.12"
    if not defined PY_CMD (py -3.13 --version >nul 2>&1 && set "PY_CMD=py -3.13")
    if not defined PY_CMD (py -3.11 --version >nul 2>&1 && set "PY_CMD=py -3.11")
    if not defined PY_CMD (py -3.14 --version >nul 2>&1 && set "PY_CMD=py -3.14")
    if not defined PY_CMD (py -3 --version >nul 2>&1 && set "PY_CMD=py -3")
)

if not defined PY_CMD (
    where python >nul 2>&1 && set "PY_CMD=python"
)

if not defined PY_CMD (
    echo [ERRO] Python oficial do Windows nao encontrado.
    echo Instale o Python 3.12 em: https://www.python.org/downloads/windows/
    echo Ou rode no PowerShell: winget install -e --id Python.Python.3.12
    pause
    exit /b 1
)

echo [INFO] Usando interpretador: !PY_CMD!
!PY_CMD! --version

REM Detecta Python MSYS2/MinGW (UCRT64), que nao possui wheels PyPI para pydantic-core
!PY_CMD! -c "import sys, sysconfig; plat = sysconfig.get_platform().lower(); sys.exit(1 if 'mingw' in plat else 0)"
if errorlevel 1 (
    echo.
    echo [ERRO] Voce esta usando o Python do MSYS2/UCRT64, que tenta compilar pydantic-core em Rust!
    echo Solucao rapida no PowerShell ou Prompt do Windows:
    echo   1. Instale o Python 3.12 oficial: winget install -e --id Python.Python.3.12
    echo   2. Feche e reabra o terminal ^(ou abra o PowerShell normal do Windows^)
    echo   3. Rode novamente: scripts\install_windows.bat
    pause
    exit /b 1
)

REM Recria .venv limpo caso exista uma tentativa quebrada anterior
if exist ".venv" (
    echo [INFO] Limpando .venv anterior...
    rmdir /s /q ".venv"
)

!PY_CMD! -m venv .venv
if errorlevel 1 (
    echo [ERRO] Falha ao criar ambiente virtual .venv.
    pause
    exit /b 1
)

call .venv\Scripts\activate.bat
python -m pip install --upgrade pip
if errorlevel 1 (
    echo [ERRO] Falha ao atualizar o pip.
    pause
    exit /b 1
)

echo [INFO] Instalando dependencias ^(preferindo pacotes binarios prontos .whl^)...
pip install --prefer-binary -r requirements.txt
if errorlevel 1 (
    echo.
    echo [ERRO] Falha ao instalar dependencias Python.
    echo Dica: se seu Python for 3.14 beta ou MSYS2, instale o Python 3.12 oficial:
    echo   winget install -e --id Python.Python.3.12
    echo Depois rode novamente scripts\install_windows.bat no PowerShell do Windows.
    pause
    exit /b 1
)

echo [INFO] Executando verificacao rapida ^(pytest^)...
pytest -q
if errorlevel 1 (
    echo [AVISO] Dependencias instaladas, mas algum teste falhou. Veja o log acima.
    pause
    exit /b 1
)

echo.
echo [OK] Instalacao e verificacao concluidas com sucesso!
echo Proximos passos:
echo   1. Instale o Ollama em https://ollama.com/download/windows
echo   2. Rode scripts\setup_ollama_16gb.bat para baixar os modelos offline
echo   3. Rode scripts\start_windows.bat e abra http://127.0.0.1:8787
pause
