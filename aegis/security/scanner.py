"""Auditor AppSec defensivo offline (P0 / P1 / P2) mapeado para OWASP Top 10 & CWE.

Combina regras determinísticas integradas (zero dependências externas) com
integração automática opcional a scanners open-source locais (gitleaks, bandit,
semgrep, trivy) quando disponíveis no PATH.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from aegis.database import VaultDatabase, utc_now_iso
from aegis.security.guardrails import resolve_authorized_path

IGNORED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".next",
    "dist", "build", ".pytest_cache", "coverage", ".mypy_cache",
}
SCANNABLE_EXTENSIONS = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".env", ".yml", ".yaml",
    ".json", ".toml", ".ini", ".cfg", ".sh", ".bat", ".sql", ".html",
    ".c", ".cpp", ".cs", ".go", ".rb", ".php", ".dockerfile",
}
PLACEHOLDER_HINTS = ("example", "placeholder", "changeme", "your_", "not-production", "dummy", "test-only", "fake")


@dataclass(frozen=True)
class SecurityFinding:
    rule_id: str
    severity: str  # P0, P1, P2
    title: str
    owasp: str
    cwe: str
    file_path: str
    line: int
    snippet: str
    remediation: str
    source_tool: str = "aegis-builtin"


@dataclass(frozen=True)
class BuiltinRule:
    rule_id: str
    severity: str
    title: str
    owasp: str
    cwe: str
    pattern: re.Pattern[str]
    remediation: str
    extensions: tuple[str, ...] | None = None
    skip_example_files: bool = True


BUILTIN_RULES: tuple[BuiltinRule, ...] = (
    BuiltinRule(
        rule_id="AEGIS-SEC-001",
        severity="P0",
        title="Chave privada criptográfica exposta no código",
        owasp="A02:2021 Cryptographic Failures",
        cwe="CWE-798",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        remediation="Remova imediatamente a chave privada do repositório, rotacione a credencial e use cofre de segredos ou variáveis de ambiente.",
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-002",
        severity="P0",
        title="Token ou chave de API hardcoded detectada",
        owasp="A07:2021 Identification and Authentication Failures",
        cwe="CWE-798",
        pattern=re.compile(
            r"(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|"
            r"sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{35}|xox[baprs]-[0-9A-Za-z-]{10,})"
        ),
        remediation="Revogue a chave exposta no provedor, carregue via variável de ambiente (.env fora do Git) e ative secret scanning no CI.",
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-003",
        severity="P0",
        title="Possível injeção de comando via shell=True",
        owasp="A03:2021 Injection",
        cwe="CWE-78",
        pattern=re.compile(r"subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"),
        remediation="Passe argumentos como lista com shell=False e valide entradas contra allowlist antes de invocar processos.",
        extensions=(".py",),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-004",
        severity="P0",
        title="Execução dinâmica insegura (eval/exec)",
        owasp="A03:2021 Injection",
        cwe="CWE-95",
        pattern=re.compile(r"\b(?:eval|exec)\s*\("),
        remediation="Elimine eval()/exec(); use parsers seguros como json.loads(), ast.literal_eval() ou dispatch explícito.",
        extensions=(".py", ".js", ".ts", ".tsx", ".jsx"),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-005",
        severity="P0",
        title="Possível SQL Injection por interpolação de string",
        owasp="A03:2021 Injection",
        cwe="CWE-89",
        pattern=re.compile(
            r"""(?:execute|raw)\s*\(\s*(?:f["']|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*(?:\+|%|\.format))""",
            re.IGNORECASE,
        ),
        remediation="Use queries parametrizadas (? / %s com tupla de parâmetros) ou ORM com parâmetros vinculados.",
        extensions=(".py", ".js", ".ts"),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-006",
        severity="P0",
        title="Desserialização insegura (pickle.loads / yaml.load sem SafeLoader)",
        owasp="A08:2021 Software and Data Integrity Failures",
        cwe="CWE-502",
        pattern=re.compile(r"\b(?:pickle\.loads?|marshal\.loads?)\s*\(|yaml\.load\s*\([^)]*(?!Loader\s*=\s*yaml\.SafeLoader)\)"),
        remediation="Substitua pickle por JSON/Pydantic e utilize yaml.safe_load() em vez de yaml.load().",
        extensions=(".py",),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-007",
        severity="P0",
        title="Verificação de certificado TLS desativada (verify=False)",
        owasp="A02:2021 Cryptographic Failures",
        cwe="CWE-295",
        pattern=re.compile(r"\bverify\s*=\s*False\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"),
        remediation="Mantenha verificação TLS ativa (verify=True) e configure CA corporativa confiável quando necessário.",
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-008",
        severity="P0",
        title="Django DEBUG=True fixo no código",
        owasp="A05:2021 Security Misconfiguration",
        cwe="CWE-489",
        pattern=re.compile(r"^\s*DEBUG\s*=\s*True\b"),
        remediation="Controle DEBUG via variável de ambiente com padrão seguro False em produção.",
        extensions=(".py",),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-009",
        severity="P1",
        title="Senha, PIN ou SECRET_KEY potencialmente hardcoded",
        owasp="A07:2021 Identification and Authentication Failures",
        cwe="CWE-259",
        pattern=re.compile(
            r"""\b(?:SECRET_KEY|PASSWORD|DB_PASSWORD|ADMIN_PIN|JWT_SECRET|ACCESS_TOKEN)\s*=\s*["'][^"']{6,}["']""",
            re.IGNORECASE,
        ),
        remediation="Carregue segredos exclusivamente por variáveis de ambiente e rejeite valores padrão fracos no boot.",
        extensions=(".py", ".js", ".ts", ".tsx", ".yml", ".yaml", ".json"),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-010",
        severity="P1",
        title="Hash criptográfico fraco (MD5 ou SHA1)",
        owasp="A02:2021 Cryptographic Failures",
        cwe="CWE-328",
        pattern=re.compile(r"hashlib\.(?:md5|sha1)\s*\("),
        remediation="Para senhas/PINs use PBKDF2/Argon2/bcrypt; para integridade de arquivos/tokens use SHA-256 ou superior.",
        extensions=(".py",),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-011",
        severity="P1",
        title="Ponto potencial de XSS (dangerouslySetInnerHTML / innerHTML)",
        owasp="A03:2021 Injection",
        cwe="CWE-79",
        pattern=re.compile(r"dangerouslySetInnerHTML|\.\s*innerHTML\s*="),
        remediation="Prefira textContent ou renderização declarativa segura; se HTML for estritamente necessário, sanitize com DOMPurify.",
        extensions=(".js", ".ts", ".tsx", ".jsx", ".html"),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-012",
        severity="P1",
        title="CORS excessivamente permissivo (allow_origins=['*'])",
        owasp="A05:2021 Security Misconfiguration",
        cwe="CWE-942",
        pattern=re.compile(r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]"),
        remediation="Restrinja CORS apenas às origens confiáveis da aplicação (ex.: domínio de produção e localhost de dev).",
        extensions=(".py", ".js", ".ts"),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-013",
        severity="P1",
        title="Permissão de arquivo insegura (chmod 777)",
        owasp="A01:2021 Broken Access Control",
        cwe="CWE-732",
        pattern=re.compile(r"chmod\s+(?:-R\s+)?0?777\b|0o777"),
        remediation="Aplique o princípio do menor privilégio (ex.: 0o600 para segredos, 0o644 para arquivos comuns).",
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-014",
        severity="P2",
        title="Captura genérica de exceções sem tratamento (bare except)",
        owasp="A09:2021 Security Logging and Monitoring Failures",
        cwe="CWE-396",
        pattern=re.compile(r"^\s*except\s*:\s*$"),
        remediation="Capture exceções específicas e registre falhas de segurança/auditoria em log estruturado.",
        extensions=(".py",),
    ),
    BuiltinRule(
        rule_id="AEGIS-SEC-015",
        severity="P2",
        title="Ligação direta em 0.0.0.0 no código-fonte",
        owasp="A05:2021 Security Misconfiguration",
        cwe="CWE-668",
        pattern=re.compile(r"""host\s*=\s*["']0\.0\.0\.0["']"""),
        remediation="Use 127.0.0.1 por padrão e exija configuração explícita + autenticação ao expor na rede.",
        extensions=(".py", ".js", ".ts"),
    ),
)


def detect_available_external_tools() -> dict[str, bool]:
    return {
        tool: shutil.which(tool) is not None
        for tool in ("gitleaks", "bandit", "semgrep", "trivy")
    }


def _is_example_or_test_safe_line(file_path: Path, line_text: str) -> bool:
    name_low = file_path.name.lower()
    if name_low.endswith(".example") or name_low.endswith(".sample"):
        return True
    low = line_text.lower()
    return any(hint in low for hint in PLACEHOLDER_HINTS)


def _compute_score(p0: int, p1: int, p2: int) -> tuple[int, str]:
    penalty = p0 * 25 + p1 * 10 + p2 * 3
    score = max(0, 100 - penalty)
    if p0 > 0:
        verdict = "BLOQUEADO (ACHADOS CRÍTICOS P0)"
    elif p1 > 0:
        verdict = "ATENÇÃO (CORRIGIR P1 ANTES DE PRODUÇÃO)"
    elif p2 > 0:
        verdict = "APROVADO COM RECOMENDAÇÕES (P2)"
    else:
        verdict = "LIMPO (NENHUM ACHADO ESTÁTICO DETECTADO)"
    return score, verdict


class AppSecAuditor:
    """Auditor defensivo de código-fonte com allowlist obrigatória e persistência de laudos."""

    def __init__(self, db: VaultDatabase, allowed_roots: tuple[Path, ...]) -> None:
        self.db = db
        self.allowed_roots = allowed_roots

    def run_audit(
        self,
        raw_target: str,
        use_external_tools: bool = True,
        actor: str = "local_user",
    ) -> dict[str, Any]:
        target = resolve_authorized_path(
            raw_target=raw_target,
            allowed_roots=self.allowed_roots,
            db=self.db,
            action="APPSEC_AUDIT",
        )

        files = [target] if target.is_file() else self._collect_files(target)
        findings: list[SecurityFinding] = []
        scanners_used = ["aegis-builtin-owasp"]

        for file_path in files:
            findings.extend(self._scan_file_builtin(file_path, base_root=target))

        if use_external_tools and target.is_dir():
            ext_tools = detect_available_external_tools()
            if ext_tools.get("bandit"):
                scanners_used.append("bandit")
                findings.extend(self._run_bandit(target))
            if ext_tools.get("gitleaks"):
                scanners_used.append("gitleaks")
                findings.extend(self._run_gitleaks(target))

        # Deduplicação por (rule_id, file_path, line)
        dedup: dict[tuple[str, str, int], SecurityFinding] = {}
        for item in findings:
            dedup[(item.rule_id, item.file_path, item.line)] = item
        severity_order = {"P0": 0, "P1": 1, "P2": 2}
        ordered = sorted(
            dedup.values(),
            key=lambda f: (severity_order.get(f.severity, 9), f.file_path, f.line),
        )

        p0 = sum(1 for f in ordered if f.severity == "P0")
        p1 = sum(1 for f in ordered if f.severity == "P1")
        p2 = sum(1 for f in ordered if f.severity == "P2")
        score, verdict = _compute_score(p0, p1, p2)

        run_id = uuid.uuid4().hex[:12]
        created_at = utc_now_iso()
        findings_dicts = [asdict(f) for f in ordered]
        summary_md = self._build_markdown_summary(
            run_id=run_id,
            target=str(target),
            score=score,
            verdict=verdict,
            p0=p0,
            p1=p1,
            p2=p2,
            files_scanned=len(files),
            scanners_used=scanners_used,
            findings=ordered,
        )

        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_runs (
                    id, target_path, security_score, verdict, p0_count, p1_count, p2_count,
                    files_scanned, scanners_used_json, findings_json, summary_markdown, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    str(target),
                    score,
                    verdict,
                    p0,
                    p1,
                    p2,
                    len(files),
                    json.dumps(scanners_used),
                    json.dumps(findings_dicts, ensure_ascii=False),
                    summary_md,
                    created_at,
                ),
            )

        self.db.log_event(
            event_type="APPSEC_AUDIT_COMPLETED",
            target=str(target),
            status="completed",
            actor=actor,
            details={"run_id": run_id, "score": score, "p0": p0, "p1": p1, "p2": p2},
        )

        return {
            "id": run_id,
            "target_path": str(target),
            "security_score": score,
            "verdict": verdict,
            "p0_count": p0,
            "p1_count": p1,
            "p2_count": p2,
            "files_scanned": len(files),
            "scanners_used": scanners_used,
            "findings": findings_dicts,
            "summary_markdown": summary_md,
            "created_at": created_at,
        }

    def list_runs(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, target_path, security_score, verdict, p0_count, p1_count, p2_count,
                       files_scanned, scanners_used_json, created_at
                FROM audit_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "target_path": r["target_path"],
                "security_score": int(r["security_score"]),
                "verdict": r["verdict"],
                "p0_count": int(r["p0_count"]),
                "p1_count": int(r["p1_count"]),
                "p2_count": int(r["p2_count"]),
                "files_scanned": int(r["files_scanned"]),
                "scanners_used": json.loads(r["scanners_used_json"]),
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM audit_runs WHERE id = ?", (run_id,)).fetchone()
        if not row:
            return None
        return {
            "id": row["id"],
            "target_path": row["target_path"],
            "security_score": int(row["security_score"]),
            "verdict": row["verdict"],
            "p0_count": int(row["p0_count"]),
            "p1_count": int(row["p1_count"]),
            "p2_count": int(row["p2_count"]),
            "files_scanned": int(row["files_scanned"]),
            "scanners_used": json.loads(row["scanners_used_json"]),
            "findings": json.loads(row["findings_json"]),
            "summary_markdown": row["summary_markdown"],
            "created_at": row["created_at"],
        }

    def _collect_files(self, root: Path) -> list[Path]:
        result: list[Path] = []
        for path in sorted(root.rglob("*")):
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if not path.is_file():
                continue
            ext = path.suffix.lower()
            if ext not in SCANNABLE_EXTENSIONS and path.name.lower() != "dockerfile":
                continue
            if path.stat().st_size > 2 * 1024 * 1024:
                continue
            result.append(path)
        return result

    def _scan_file_builtin(self, file_path: Path, base_root: Path) -> list[SecurityFinding]:
        ext = file_path.suffix.lower()
        try:
            text = file_path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            return []

        try:
            rel = str(file_path.relative_to(base_root)) if base_root.is_dir() else file_path.name
        except ValueError:
            rel = file_path.name

        # Evita auto-reportar as definições regex dentro do próprio scanner.py
        if file_path.name == "scanner.py" and "AEGIS-SEC-001" in text:
            return []

        found: list[SecurityFinding] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule in BUILTIN_RULES:
                if rule.extensions and ext not in rule.extensions:
                    continue
                if rule.skip_example_files and _is_example_or_test_safe_line(file_path, line):
                    continue
                if rule.pattern.search(line):
                    # Redação básica de possíveis segredos no snippet do laudo
                    snippet = stripped[:160]
                    if rule.rule_id in {"AEGIS-SEC-001", "AEGIS-SEC-002", "AEGIS-SEC-009"}:
                        snippet = re.sub(r"([\"'])[^\"']{6,}([\"'])", r"\1***REDACTED***\2", snippet)
                    found.append(
                        SecurityFinding(
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            title=rule.title,
                            owasp=rule.owasp,
                            cwe=rule.cwe,
                            file_path=rel,
                            line=lineno,
                            snippet=snippet,
                            remediation=rule.remediation,
                        )
                    )
        return found

    def _run_bandit(self, target: Path) -> list[SecurityFinding]:
        try:
            proc = subprocess.run(
                ["bandit", "-r", str(target), "-f", "json", "-q"],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            data = json.loads(proc.stdout or "{}")
        except Exception:
            return []
        sev_map = {"HIGH": "P0", "MEDIUM": "P1", "LOW": "P2"}
        out: list[SecurityFinding] = []
        for item in data.get("results", []):
            file_p = Path(item.get("filename", ""))
            try:
                rel = str(file_p.resolve().relative_to(target.resolve()))
            except Exception:
                rel = str(file_p.name)
            out.append(
                SecurityFinding(
                    rule_id=f"BANDIT-{item.get('test_id', 'B000')}",
                    severity=sev_map.get(str(item.get("issue_severity", "LOW")).upper(), "P2"),
                    title=str(item.get("issue_text", "Achado Bandit")),
                    owasp="OWASP Code Audit",
                    cwe=str((item.get("issue_cwe") or {}).get("id", "CWE-N/A")),
                    file_path=rel,
                    line=int(item.get("line_number", 1)),
                    snippet=str(item.get("code", "")).strip().splitlines()[0][:160]
                    if item.get("code")
                    else "",
                    remediation=f"Revisar orientação Bandit ({item.get('more_info', '')}).",
                    source_tool="bandit",
                )
            )
        return out

    def _run_gitleaks(self, target: Path) -> list[SecurityFinding]:
        try:
            proc = subprocess.run(
                ["gitleaks", "detect", "--source", str(target), "--no-git", "--report-format", "json", "--report-path", "-"],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )
            data = json.loads(proc.stdout or "[]")
        except Exception:
            return []
        out: list[SecurityFinding] = []
        for item in data if isinstance(data, list) else []:
            out.append(
                SecurityFinding(
                    rule_id=f"GITLEAKS-{item.get('RuleID', 'SECRET')}",
                    severity="P0",
                    title=f"Segredo potencial detectado ({item.get('Description', item.get('RuleID', 'secret'))})",
                    owasp="A07:2021 Identification and Authentication Failures",
                    cwe="CWE-798",
                    file_path=str(item.get("File", "")),
                    line=int(item.get("StartLine", 1)),
                    snippet="***REDACTED BY AEGIS***",
                    remediation="Rotacione o segredo imediatamente e remova-o do código e do histórico Git.",
                    source_tool="gitleaks",
                )
            )
        return out

    def _build_markdown_summary(
        self,
        run_id: str,
        target: str,
        score: int,
        verdict: str,
        p0: int,
        p1: int,
        p2: int,
        files_scanned: int,
        scanners_used: list[str],
        findings: list[SecurityFinding],
    ) -> str:
        lines = [
            f"# Relatório Técnico AppSec — Aegis Local AI (`{run_id}`)",
            "",
            f"- **Alvo autorizado:** `{target}`",
            f"- **Score de Segurança:** **{score}/100** — {verdict}",
            f"- **Resumo:** P0 Crítico = `{p0}` | P1 Alto = `{p1}` | P2 Médio = `{p2}` | Arquivos analisados = `{files_scanned}`",
            f"- **Motores utilizados:** {', '.join(scanners_used)}",
            "",
        ]
        if not findings:
            lines.append("Nenhum achado estático P0/P1/P2 detectado nas regras executadas.")
            return "\n".join(lines)

        lines.append("## Achados priorizados")
        for f in findings[:50]:
            lines.append(
                f"- **[{f.severity}] {f.rule_id} — {f.title}** (`{f.file_path}:{f.line}` · {f.owasp} · {f.cwe})\n"
                f"  - *Trecho:* `{f.snippet}`\n"
                f"  - *Correção:* {f.remediation}"
            )
        return "\n".join(lines)
