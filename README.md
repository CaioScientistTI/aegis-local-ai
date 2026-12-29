# Aegis Local AI — Plataforma Offline de Agentes de IA, RAG Híbrido & Auditoria AppSec

[![CI — Tests & Self-Audit](https://github.com/CaioScientistTI/aegis-local-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/CaioScientistTI/aegis-local-ai/actions/workflows/ci.yml)
[![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)](aegis/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST%20%2B%20UI-009688?style=flat-square&logo=fastapi&logoColor=white)](aegis/main.py)
[![SQLite FTS5 + Vectors](https://img.shields.io/badge/RAG%20Offline-SQLite%20FTS5%20%2B%20Vetores-06264D?style=flat-square)](aegis/rag.py)
[![Ollama Offline](https://img.shields.io/badge/LLM-100%25%20Offline%20Ollama-111827?style=flat-square)](aegis/llm.py)
[![AppSec OWASP](https://img.shields.io/badge/AppSec-OWASP%20P0%2FP1%2FP2%20%2B%20PDF-06B6D4?style=flat-square)](aegis/security/scanner.py)

Plataforma individual de **Agentes de IA 100% offline**, **Banco de Dados RAG Híbrido local** (PDFs, livros técnicos, notas e código) e **Auditor AppSec defensivo ("Hacker do Bem" autorizado)** com exportação de laudo executivo em **PDF** — projetada para rodar privada no seu PC Windows/Linux (otimizada para **16 GB RAM CPU** com Ollama) e com acesso remoto seguro do celular via **Tailscale VPN**.

---

## Interface real (Soberania Obscura · Afro-Tech & Adinkra)

Identidade visual autoral inspirada em arquitetura contemporânea e **símbolos Adinkra legítimos** (tradição Akan — *Adinkrahene*, *Mate Masie*, *Nyansapo*, *Eban*, *Nkonsonkonson* e *Sankofa*), com paleta preto profundo, ouro Asante, terracota, verde e ciano, controles de **Alto Contraste** / **Menos Animação** e **Léxico Adinkra** integrado.

| Workspace Multi-Agentes + Voz (PT-BR) | Operador PC & Notas Mate Masie | Auditor AppSec P0/P1/P2 + PDF |
| :---: | :---: | :---: |
| ![Workspace Multi-Agentes Aegis Local AI](docs/screenshots/aegis-workspace.png) | ![Operador PC Seguro Aegis Local AI](docs/screenshots/aegis-pc-operator.png) | ![Auditor AppSec P0/P1/P2 Aegis Local AI](docs/screenshots/aegis-appsec-audit.png) |

---

## Arquitetura

```mermaid
flowchart LR
    Device["PC Local (127.0.0.1) ou Celular via Tailscale WireGuard VPN"] --> Auth["FastAPI + Bearer Auth Fail-Closed"]
    Auth --> UI["Web UI Soberania Obscura (Voz PT-BR + zero innerHTML)"]
    Auth --> Agents["Orquestrador (3 Agentes: RAG · Engenheiro · AppSec)"]
    Auth --> PC["Operador PC Seguro (Allowlist · Zero Shell · Notas Mate Masie)"]
    Auth --> Scanner["Auditor AppSec P0/P1/P2 + Allowlist Anti-Traversal"]
    Agents --> RAG["Motor RAG Híbrido (SQLite WAL + FTS5 BM25 + Vetores)"]
    PC --> RAG
    Agents --> LLM["LLMRouter: Ollama Offline (padrão) / Cloud Turbo (opcional)"]
    Scanner --> PDF["Laudo Executivo PDF (ReportLab) + AuditLog Imutável"]
```

---

## O que a plataforma entrega na prática

| Módulo | Implementação técnica verificável |
| --- | --- |
| **3 Agentes Especializados** | **Agente Conhecimento (RAG)** com citações verificáveis `[Fonte: arquivo #chunk]`, **Agente Engenheiro & Automação** e **Agente AppSec Defensivo** (OWASP Top 10 / CWE) em [`aegis/agents.py`](aegis/agents.py). |
| **Operador PC por Voz & Texto (Mate Masie)** | Fale no microfone (Web Speech API PT-BR) ou digite comandos como `abrir google`, `abrir pasta downloads`, `abrir você`, `pesquisar no google ...`, `abrir vscode` ou `anotar: ...` (salva em Markdown e indexa na hora no RAG). Sem `shell=True`, bloqueado por padrão em modo remoto e auditado em [`aegis/pc_actions.py`](aegis/pc_actions.py). |
| **Banco de Dados Gigante Offline (RAG)** | **SQLite em modo WAL + FTS5 BM25 + similaridade de cosseno** com embeddings locais (`nomic-embed-text`). Indexa arquivos individuais ou pastas inteiras (`.pdf`, `.md`, `.txt`, `.csv`, `.py`, `.ts`, `.js`, `.c`, `.cpp`, `.cs`, `.sql`) com **deduplicação SHA-256** em [`aegis/rag.py`](aegis/rag.py). |
| **Auditor AppSec ("Hacker do Bem" Ético)** | **15 regras determinísticas P0/P1/P2** mapeadas para OWASP Top 10 e CWE + integração automática opcional com `bandit` e `gitleaks`, redação automática de segredos no laudo, score 0–100 e **exportação em PDF** ([`scanner.py`](aegis/security/scanner.py) e [`report_pdf.py`](aegis/security/report_pdf.py)). |
| **Guardrails Éticos & Segurança Fail-Closed** | **Allowlist obrigatória (`AEGIS_ALLOWED_AUDIT_ROOTS`)** bloqueando Path Traversal (`../`), escapes de symlink e diretórios sensíveis (`/etc`, `C:\Windows`, `.ssh`) com `HTTP 403` + `audit_logs` imutável ([`guardrails.py`](aegis/security/guardrails.py)). Modo remoto/rede **recusa iniciar** sem `AEGIS_ACCESS_TOKEN` forte (`>= 16 chars`). |
| **Auto-Auditoria Limpa** | A própria suíte de CI executa o Auditor AppSec sobre o pacote `aegis/` e valida **score 100/100 (0 P0, 0 P1)** em [`tests/test_appsec_scanner.py`](tests/test_appsec_scanner.py). |
| **100% Offline + Modo Turbo Opcional** | Roda offline com **Ollama** (`llama3.2:3b`, `qwen2.5-coder:7b`, `nomic-embed-text` para PC 16 GB RAM CPU) e continua operacional em modo determinístico mesmo se o Ollama estiver parado. Aceita opcionalmente endpoint OpenAI-compatível (Gemini/Groq/OpenRouter) via `.env`. |

---

## Instalação rápida no Windows (16 GB RAM CPU)

Pré-requisitos: **Python 3.12+** e **[Ollama para Windows](https://ollama.com/download/windows)**.

```bat
:: 1. Clonar o repositório
git clone https://github.com/CaioScientistTI/aegis-local-ai.git
cd aegis-local-ai

:: 2. Criar .venv, .env e instalar dependências
scripts\install_windows.bat

:: 3. Baixar os modelos 100% offline otimizados para 16 GB RAM CPU
scripts\setup_ollama_16gb.bat

:: 4. Iniciar a plataforma e abrir http://127.0.0.1:8787
scripts\start_windows.bat
```

### Rodar via Docker (alternativa isolada)
```bash
docker compose up --build
```

### Acesso Remoto Seguro do Celular (Tailscale VPN)
Veja o guia passo a passo completo em **[`docs/REMOTE_TAILSCALE_GUIDE.md`](docs/REMOTE_TAILSCALE_GUIDE.md)** — inclui regra de Firewall do Windows restrita à sub-rede Tailscale (`100.64.0.0/10`) e token Bearer obrigatório.

---

## Rodar os testes automatizados

```bash
python -m venv .venv
source .venv/bin/activate  # no Windows: .venv\Scripts\activate
pip install -r requirements.txt
pytest -v
```

---

## Limites honestos e postura ética

- **Hardware local:** em PCs de 16 GB RAM sem GPU dedicada, modelos 3B–7B entregam ótima velocidade para RAG offline, scripts e revisão guiada; para raciocínio muito profundo com modelos 14B–32B recomenda-se GPU dedicada ou ativar o modo turbo opcional no `.env`.
- **Uso estritamente autorizado (Hacker do Bem):** o Aegis foi desenhado exclusivamente para **cibersegurança defensiva, revisão de código próprio, laboratórios oficiais (ex.: OWASP Juice Shop, PortSwigger, Hack The Box) e programas com escopo autorizado por escrito**. Nunca utilize ferramentas de auditoria em ativos de terceiros sem autorização formal.
