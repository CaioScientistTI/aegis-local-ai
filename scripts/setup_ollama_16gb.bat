@echo off
echo ============================================================
echo   Aegis Local AI — Baixando modelos Ollama (Perfil 16 GB RAM CPU)
echo ============================================================
where ollama >nul 2>&1
if errorlevel 1 (
    echo [ERRO] Ollama nao encontrado. Baixe em https://ollama.com/download/windows
    pause
    exit /b 1
)

echo [1/3] Baixando llama3.2:3b (Chat rapido e RAG)...
ollama pull llama3.2:3b

echo [2/3] Baixando qwen2.5-coder:7b (Engenharia de Codigo e AppSec)...
ollama pull qwen2.5-coder:7b

echo [3/3] Baixando nomic-embed-text (Embeddings vetoriais 100%% offline)...
ollama pull nomic-embed-text

echo.
echo [OK] Todos os modelos offline baixados com sucesso!
pause
