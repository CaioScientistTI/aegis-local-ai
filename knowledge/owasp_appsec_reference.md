# Guia de Referência Offline — AppSec, OWASP Top 10 & Hardening P0/P1/P2

Este documento compõe a base inicial offline (RAG) do **Aegis Local AI** para revisões defensivas de segurança em aplicações web, APIs REST e sistemas com agentes de IA.

## 1. Classificação de Severidade (P0 / P1 / P2)
- **P0 (Bloqueante / Crítico):** vulnerabilidades que permitem escalação de privilégio, vazamento de credenciais/chaves privadas, execução remota de código (RCE via `eval`/`exec`/`shell=True`), SQL Injection, bypass de autenticação ou exposição de banco sem controle de acesso. Devem ser corrigidas **antes de qualquer deploy em produção**.
- **P1 (Alto):** ausência de rate limiting em login/PIN, armazenamento inseguro de senhas (MD5/SHA1), XSS (`innerHTML` / `dangerouslySetInnerHTML`), CORS aberto (`*`) com credenciais, falta de idempotência/lock transacional em operações financeiras e ausência de validação de magic bytes em upload.
- **P2 (Médio / Higiene):** logs insuficientes, exceções silenciadas (`except:`), exposição acidental em `0.0.0.0` sem token e dependências não fixadas.

## 2. OWASP Top 10 (2021) — Checklist Prático de Revisão Defensiva
1. **A01 — Broken Access Control:** validar RBAC no servidor em todo endpoint; aplicar isolamento por proprietário (IDOR); proibir cadastro público de contas privilegiadas; usar allowlist de diretórios contra Path Traversal (`..` e symlinks).
2. **A02 — Cryptographic Failures:** usar PBKDF2/Argon2/bcrypt para senhas/PINs; SHA-256 para hash de tokens de sessão e integridade; nunca desativar verificação TLS (`verify=False`).
3. **A03 — Injection:** consultas SQL 100% parametrizadas; `subprocess` com lista de argumentos e `shell=False`; zero `eval`/`exec`; renderização DOM via `textContent`.
4. **A05 — Security Misconfiguration:** `DEBUG=False` por padrão; `127.0.0.1` como host padrão de serviços locais; fail-closed exigindo token forte ao ativar modo remoto; headers HTTP seguros.
5. **A07 — Identification and Authentication Failures:** retornar `401 Unauthorized` com `WWW-Authenticate: Bearer` para tokens ausentes/expirados; aplicar rate limiting persistente com bloqueio progressivo (`429 Retry-After`) e revogação global de sessões.
6. **A08 — Software and Data Integrity Failures:** evitar `pickle.loads` e `yaml.load` inseguros; validar arquivos enviados por MIME + tamanho + magic bytes reais; garantir integridade transacional com `SELECT ... FOR UPDATE`.
7. **A09 — Security Logging and Monitoring Failures:** registrar eventos críticos (login bloqueado, tentativa de acesso fora da allowlist, auditorias e ajustes manuais) em trilha imutável de auditoria sem vazar segredos.

## 3. Guardrails Éticos para Agentes de Cibersegurança ("Hacker do Bem")
- Operar exclusivamente em **alvos explicitamente autorizados** (repositórios próprios, laboratórios oficiais como OWASP Juice Shop / PortSwigger / Hack The Box ou programas públicos de Bug Bounty dentro do escopo).
- Nunca executar varreduras ativas contra terceiros sem autorização formal por escrito (Rules of Engagement).
- Manter aprovação humana (**Human-in-the-Loop**) antes de qualquer mudança em produção ou teste ativo.
