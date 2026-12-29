"""Testes do auditor AppSec defensivo, allowlist anti-traversal e gerador de PDF."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.database import VaultDatabase
from aegis.security.guardrails import AuthorizationScopeError, resolve_authorized_path
from aegis.security.report_pdf import generate_audit_pdf_bytes
from aegis.security.scanner import AppSecAuditor


def test_allowlist_blocks_path_traversal_and_system_paths(tmp_path: Path) -> None:
    allowed = tmp_path / "authorized_repo"
    allowed.mkdir()
    outside = tmp_path / "secret_outside"
    outside.mkdir()
    (outside / "notes.txt").write_text("fora do escopo", encoding="utf-8")

    db = VaultDatabase(tmp_path / "vault.db")

    with pytest.raises(AuthorizationScopeError):
        resolve_authorized_path("../secret_outside", (allowed,), db=db)

    with pytest.raises(AuthorizationScopeError):
        resolve_authorized_path("/etc/passwd", (allowed,), db=db)

    with db.connect() as conn:
        blocked = conn.execute("SELECT COUNT(*) AS c FROM audit_logs WHERE status = 'blocked'").fetchone()
        assert int(blocked["c"]) >= 2


def test_scanner_detects_p0_and_p1_and_generates_pdf(tmp_path: Path) -> None:
    target = tmp_path / "vuln_lab"
    target.mkdir()
    vuln_code = (
        "import subprocess, hashlib\n"
        "DEBUG = True\n"
        "PASSWORD = 'SuperSecretProdValue999'\n"
        "def run_bad(cmd, user_id):\n"
        "    subprocess.run(cmd, shell=True)\n"
        "    cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "    return hashlib.md5(b'abc').hexdigest()\n"
    )
    (target / "app.py").write_text(vuln_code, encoding="utf-8")

    db = VaultDatabase(tmp_path / "vault.db")
    auditor = AppSecAuditor(db=db, allowed_roots=(target,))
    run = auditor.run_audit(str(target), use_external_tools=False)

    assert run["p0_count"] >= 3
    assert run["p1_count"] >= 2
    assert run["security_score"] < 50
    assert "BLOQUEADO" in run["verdict"]
    # Garante que segredos capturados são redigidos no laudo
    for finding in run["findings"]:
        assert "SuperSecretProdValue999" not in finding["snippet"]

    pdf_bytes = generate_audit_pdf_bytes(run)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1500


def test_aegis_self_audit_passes_clean(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parent.parent
    aegis_pkg = repo_root / "aegis"
    db = VaultDatabase(tmp_path / "vault.db")
    auditor = AppSecAuditor(db=db, allowed_roots=(repo_root,))

    run = auditor.run_audit(str(aegis_pkg), use_external_tools=False)
    assert run["p0_count"] == 0, f"Achados P0 inesperados no próprio Aegis: {run['findings']}"
    assert run["p1_count"] == 0, f"Achados P1 inesperados no próprio Aegis: {run['findings']}"
    assert run["security_score"] == 100
