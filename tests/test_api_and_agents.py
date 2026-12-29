"""Testes ponta a ponta da API FastAPI, autenticação fail-closed, agentes e auditoria PDF."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis.config import Settings
from aegis.main import create_app


def _make_test_settings(tmp_path: Path, access_token: str = "", remote_mode: bool = False) -> Settings:
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    knowledge_dir = Path(__file__).resolve().parent.parent / "knowledge"
    return Settings(
        project_root=tmp_path,
        host="0.0.0.0" if remote_mode else "127.0.0.1",
        port=8787,
        remote_mode=remote_mode,
        access_token=access_token,
        data_dir=data_dir,
        db_path=data_dir / "test_vault.db",
        knowledge_dir=knowledge_dir,
        allowed_audit_roots=(tmp_path,),
        ollama_url="http://127.0.0.1:1",  # força modo determinístico offline nos testes
        chat_model="llama3.2:3b",
        code_model="qwen2.5-coder:7b",
        appsec_model="qwen2.5-coder:7b",
        embed_model="nomic-embed-text",
        enable_vector_embeddings=False,
        ollama_timeout_seconds=1.0,
        cloud_base_url="",
        cloud_api_key="",
        cloud_model="",
    )


def test_remote_mode_fail_closed_without_strong_token(tmp_path: Path) -> None:
    weak_cfg = _make_test_settings(tmp_path, access_token="curto", remote_mode=True)
    with pytest.raises(ValueError, match="AEGIS_ACCESS_TOKEN"):
        create_app(settings=weak_cfg)


def test_bearer_auth_guard_enforces_401_and_allows_valid_token(tmp_path: Path) -> None:
    token = "aegis-prod-token-seguro-32-chars-ok"
    cfg = _make_test_settings(tmp_path, access_token=token, remote_mode=True)
    client = TestClient(create_app(settings=cfg))

    unauth = client.get("/api/agents")
    assert unauth.status_code == 401
    assert unauth.headers.get("www-authenticate") == "Bearer"

    auth = client.get("/api/agents", headers={"Authorization": f"Bearer {token}"})
    assert auth.status_code == 200
    assert len(auth.json()["agents"]) == 3


def test_full_end_to_end_rag_chat_and_appsec_pdf(tmp_path: Path) -> None:
    (tmp_path / "sample.py").write_text("x = eval(user_input)\n", encoding="utf-8")
    cfg = _make_test_settings(tmp_path)
    client = TestClient(create_app(settings=cfg, seed_knowledge=True))

    # 1. Health + UI
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["vault"]["documents"] >= 1
    assert client.get("/").status_code == 200

    # 2. Upload RAG + busca híbrida
    up = client.post(
        "/api/rag/upload",
        files={"file": ("runbook.md", b"Politica interna: rotacionar tokens a cada 90 dias.", "text/markdown")},
        data={"tags": "seguranca", "compute_embeddings": "false"},
    )
    assert up.status_code == 200
    assert up.json()["status"] == "indexed"

    # 3. Chat com Agente AppSec usando RAG offline
    chat = client.post(
        "/api/chat",
        json={"agent_id": "appsec", "message": "Como proteger contra OWASP Broken Access Control?", "use_rag": True},
    )
    assert chat.status_code == 200
    body = chat.json()
    assert len(body["citations"]) >= 1
    assert body["offline_fallback"] is True

    # 4. Auditoria fora da allowlist bloqueada (403)
    blocked = client.post("/api/appsec/audit", json={"target_path": "/etc/passwd", "use_external_tools": False})
    assert blocked.status_code == 403

    # 5. Auditoria autorizada + download do laudo PDF
    audit = client.post("/api/appsec/audit", json={"target_path": str(tmp_path), "use_external_tools": False})
    assert audit.status_code == 200
    run_id = audit.json()["id"]
    assert audit.json()["p0_count"] >= 1

    pdf = client.get(f"/api/appsec/runs/{run_id}/pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")
