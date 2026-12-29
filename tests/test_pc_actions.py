"""Testes do Operador PC Seguro (comandos PT-BR, notas Mate Masie e guardrails Eban)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aegis.config import Settings
from aegis.database import VaultDatabase
from aegis.llm import LLMRouter
from aegis.main import create_app
from aegis.pc_actions import LocalPCOperator, PCActionPolicyError
from aegis.rag import HybridRAGEngine


def _make_settings(
    tmp_path: Path,
    remote_mode: bool = False,
    access_token: str = "",
    allow_remote_pc_actions: bool = False,
) -> Settings:
    data_dir = tmp_path / "data"
    knowledge_dir = tmp_path / "knowledge"
    data_dir.mkdir(parents=True, exist_ok=True)
    knowledge_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        project_root=tmp_path,
        host="0.0.0.0" if remote_mode else "127.0.0.1",
        port=8787,
        remote_mode=remote_mode,
        access_token=access_token,
        data_dir=data_dir,
        db_path=data_dir / "pc_test.db",
        knowledge_dir=knowledge_dir,
        allowed_audit_roots=(tmp_path,),
        ollama_url="http://127.0.0.1:1",
        chat_model="llama3.2:3b",
        code_model="qwen2.5-coder:7b",
        appsec_model="qwen2.5-coder:7b",
        embed_model="nomic-embed-text",
        enable_vector_embeddings=False,
        ollama_timeout_seconds=1.0,
        cloud_base_url="",
        cloud_api_key="",
        cloud_model="",
        allow_pc_actions=True,
        allow_remote_pc_actions=allow_remote_pc_actions,
        assistant_url="https://gemini.google.com",
    )


def test_pc_operator_parses_and_executes_safe_commands_and_mate_masie_note(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    (tmp_path / "arquivo_demo.txt").write_text("ok", encoding="utf-8")
    db = VaultDatabase(cfg.db_path)
    rag = HybridRAGEngine(db=db, llm=LLMRouter(cfg))

    opened_urls: list[str] = []
    opened_folders: list[Path] = []
    launched_apps: list[list[str]] = []

    op = LocalPCOperator(
        db=db,
        rag=rag,
        project_root=cfg.project_root,
        knowledge_dir=cfg.knowledge_dir,
        allowed_roots=cfg.allowed_audit_roots,
        assistant_url="https://gemini.google.com",
        url_opener=lambda u: opened_urls.append(u) or True,
        folder_opener=lambda p: opened_folders.append(p),
        app_launcher=lambda cmd: launched_apps.append(cmd),
    )

    r1 = op.execute_command("ei aegis, abrir google")
    assert r1["action"] == "open_url"
    assert opened_urls[-1] == "https://www.google.com"

    r2 = op.execute_command("abre você pra mim")
    assert r2["action"] == "open_url"
    assert opened_urls[-1] == "https://gemini.google.com"

    r3 = op.execute_command("pesquisar no google OWASP Top 10")
    assert r3["action"] == "google_search"
    assert "google.com/search?q=OWASP+Top+10" in opened_urls[-1]

    r4 = op.execute_command("abrir pasta aegis")
    assert r4["action"] == "open_folder"
    assert opened_folders[-1] == tmp_path.resolve()

    r5 = op.execute_command("listar arquivos da pasta aegis")
    assert r5["action"] == "list_folder"
    assert any(item["name"] == "arquivo_demo.txt" for item in r5["items"])

    r6 = op.execute_command("abrir calculadora", dry_run=True)
    assert r6["action"] == "open_app"
    assert r6["status"] == "dry_run"

    # Mate Masie: salva nota em knowledge/notas/ e indexa imediatamente no RAG offline
    r7 = op.execute_command("anotar: revisar allowlist do servidor Abba Log")
    assert r7["action"] == "create_note"
    assert Path(r7["target"]).is_file()
    hits = rag.search("allowlist Abba Log", top_k=3)
    assert len(hits) >= 1

    history = op.list_recent_actions(limit=10)
    assert len(history) >= 6


def test_pc_operator_blocks_unsafe_urls_system_paths_and_remote_mode(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    db = VaultDatabase(cfg.db_path)
    rag = HybridRAGEngine(db=db, llm=LLMRouter(cfg))
    op = LocalPCOperator(
        db=db,
        rag=rag,
        project_root=cfg.project_root,
        knowledge_dir=cfg.knowledge_dir,
        allowed_roots=cfg.allowed_audit_roots,
    )

    with pytest.raises(PCActionPolicyError):
        op.execute_command("abrir javascript:alert(1)", dry_run=True)

    with pytest.raises(PCActionPolicyError):
        op.execute_command("abrir file:///etc/passwd", dry_run=True)

    with pytest.raises(PCActionPolicyError):
        op.execute_command("abrir pasta /etc", dry_run=True)

    with pytest.raises(PCActionPolicyError):
        op.execute_command("abrir ferramenta_desconhecida_xyz", dry_run=True)

    # Modo remoto bloqueado por padrão (fail-closed)
    token = "aegis-remote-token-seguro-32-chars"
    remote_cfg = _make_settings(tmp_path, remote_mode=True, access_token=token, allow_remote_pc_actions=False)
    client = TestClient(create_app(settings=remote_cfg, seed_knowledge=False))
    resp = client.post(
        "/api/pc/execute",
        headers={"Authorization": f"Bearer {token}"},
        json={"command": "abrir google", "dry_run": True},
    )
    assert resp.status_code == 403


def test_pc_api_endpoints_and_chat_dispatch(tmp_path: Path) -> None:
    cfg = _make_settings(tmp_path)
    client = TestClient(create_app(settings=cfg, seed_knowledge=False))

    caps = client.get("/api/pc/capabilities")
    assert caps.status_code == 200
    assert caps.json()["enabled"] is True

    exec_resp = client.post("/api/pc/execute", json={"command": "abrir google", "dry_run": True})
    assert exec_resp.status_code == 200
    assert exec_resp.json()["action"] == "open_url"

    chat_note = client.post(
        "/api/chat",
        json={
            "agent_id": "rag",
            "message": "anotar: lembrar de testar Tailscale no celular",
            "allow_pc_dispatch": True,
        },
    )
    assert chat_note.status_code == 200
    body = chat_note.json()
    assert body["provider"] == "operador-pc-eban"
    assert "Mate Masie" in body["reply"]

    hist = client.get("/api/pc/history")
    assert hist.status_code == 200
    assert len(hist.json()["actions"]) >= 2
