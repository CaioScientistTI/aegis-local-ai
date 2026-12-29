"""Servidor FastAPI do Aegis Local AI (API REST + Web UI offline + Auth fail-closed)."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from aegis import __version__
from aegis.agents import AgentOrchestrator
from aegis.config import Settings, load_settings
from aegis.database import VaultDatabase
from aegis.llm import LLMRouter
from aegis.pc_actions import LocalPCOperator, PCActionPolicyError
from aegis.rag import HybridRAGEngine
from aegis.security.guardrails import AuthorizationScopeError, resolve_authorized_path
from aegis.security.report_pdf import generate_audit_pdf_bytes
from aegis.security.scanner import AppSecAuditor, detect_available_external_tools


class ChatRequest(BaseModel):
    agent_id: str = Field(default="rag")
    message: str = Field(min_length=1, max_length=16000)
    conversation_id: str | None = None
    use_rag: bool = True
    use_cloud_turbo: bool = False
    allow_pc_dispatch: bool = False
    top_k: int = Field(default=5, ge=1, le=20)


class PCCommandRequest(BaseModel):
    command: str = Field(min_length=1, max_length=1000)
    dry_run: bool = False


class DirectoryIngestRequest(BaseModel):
    directory: str = Field(min_length=1, max_length=1000)
    tags: list[str] = Field(default_factory=list)
    compute_embeddings: bool = True


class AuditRequest(BaseModel):
    target_path: str = Field(min_length=1, max_length=1000)
    use_external_tools: bool = True


def create_app(settings: Settings | None = None, seed_knowledge: bool = True) -> FastAPI:
    cfg = settings or load_settings()
    cfg.validate_security()

    db = VaultDatabase(cfg.db_path)
    llm = LLMRouter(cfg)
    rag = HybridRAGEngine(db=db, llm=llm)
    orchestrator = AgentOrchestrator(settings=cfg, db=db, rag=rag, llm=llm)
    auditor = AppSecAuditor(db=db, allowed_roots=cfg.allowed_audit_roots)
    pc_operator = LocalPCOperator(
        db=db,
        rag=rag,
        project_root=cfg.project_root,
        knowledge_dir=cfg.knowledge_dir,
        allowed_roots=cfg.allowed_audit_roots,
        allow_pc_actions=cfg.allow_pc_actions,
        remote_mode=cfg.remote_mode,
        allow_remote_pc_actions=cfg.allow_remote_pc_actions,
        assistant_url=cfg.assistant_url,
    )

    if seed_knowledge and cfg.knowledge_dir.is_dir():
        # Indexa base inicial offline de forma idempotente (SHA-256 ignora arquivos já indexados)
        rag.ingest_directory(cfg.knowledge_dir, tags=["starter", "appsec"], compute_embeddings=False)

    app = FastAPI(
        title="Aegis Local AI",
        version=__version__,
        description="Plataforma pessoal 100% offline de Agentes de IA, RAG Híbrido, Operador PC Seguro e Auditoria AppSec defensiva.",
    )

    def require_auth(
        authorization: str | None = Header(default=None),
        token: str | None = Query(default=None),
    ) -> None:
        if not cfg.access_token:
            return
        supplied = ""
        if authorization and authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
        elif token:
            supplied = token.strip()
        if not supplied or not secrets.compare_digest(supplied, cfg.access_token):
            raise HTTPException(
                status_code=401,
                detail="Autenticação obrigatória (Bearer token inválido ou ausente).",
                headers={"WWW-Authenticate": "Bearer"},
            )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        ollama = llm.check_ollama()
        return {
            "status": "ok",
            "version": __version__,
            "mode": "remote_protected" if cfg.remote_mode else "local_offline",
            "auth_required": bool(cfg.access_token),
            "cloud_turbo_configured": cfg.cloud_enabled,
            "pc_actions_enabled": pc_operator.enabled,
            "assistant_url": cfg.assistant_url,
            "ollama": ollama,
            "models": {
                "chat": cfg.chat_model,
                "code": cfg.code_model,
                "appsec": cfg.appsec_model,
                "embed": cfg.embed_model,
            },
            "allowed_audit_roots": [str(p) for p in cfg.allowed_audit_roots],
            "external_scanners": detect_available_external_tools(),
            "vault": db.get_stats(),
        }

    @app.get("/api/agents", dependencies=[Depends(require_auth)])
    def list_agents() -> dict[str, Any]:
        return {"agents": orchestrator.list_agents()}

    @app.get("/api/conversations", dependencies=[Depends(require_auth)])
    def list_conversations() -> dict[str, Any]:
        return {"conversations": orchestrator.list_conversations()}

    @app.get("/api/conversations/{conversation_id}", dependencies=[Depends(require_auth)])
    def get_conversation(conversation_id: str) -> dict[str, Any]:
        return {"conversation_id": conversation_id, "messages": orchestrator.get_messages(conversation_id)}

    @app.post("/api/chat", dependencies=[Depends(require_auth)])
    def chat(payload: ChatRequest) -> dict[str, Any]:
        if payload.allow_pc_dispatch and pc_operator.parse_command(payload.message) is not None:
            try:
                action_result = pc_operator.execute_command(payload.message, dry_run=False)
                return {
                    "conversation_id": payload.conversation_id or "pc-operator",
                    "agent_id": payload.agent_id,
                    "reply": action_result["message"],
                    "provider": "operador-pc-eban",
                    "model": action_result["action"],
                    "offline_fallback": False,
                    "citations": [],
                    "pc_action": action_result,
                }
            except PCActionPolicyError as exc:
                return {
                    "conversation_id": payload.conversation_id or "pc-operator",
                    "agent_id": payload.agent_id,
                    "reply": f"Bloqueado pelos Guardrails Eban: {exc}",
                    "provider": "operador-pc-eban",
                    "model": "blocked",
                    "offline_fallback": False,
                    "citations": [],
                    "pc_action": {"status": "blocked", "reason": str(exc)},
                }
            except ValueError as exc:
                return {
                    "conversation_id": payload.conversation_id or "pc-operator",
                    "agent_id": payload.agent_id,
                    "reply": f"Não foi possível executar a ação local: {exc}",
                    "provider": "operador-pc-eban",
                    "model": "error",
                    "offline_fallback": False,
                    "citations": [],
                }
        try:
            return orchestrator.send_message(
                agent_id=payload.agent_id,
                message=payload.message,
                conversation_id=payload.conversation_id,
                use_rag=payload.use_rag,
                use_cloud_turbo=payload.use_cloud_turbo,
                top_k=payload.top_k,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/pc/capabilities", dependencies=[Depends(require_auth)])
    def pc_capabilities() -> dict[str, Any]:
        return pc_operator.get_capabilities()

    @app.get("/api/pc/history", dependencies=[Depends(require_auth)])
    def pc_history(limit: int = Query(default=20, ge=1, le=100)) -> dict[str, Any]:
        return {"actions": pc_operator.list_recent_actions(limit=limit)}

    @app.post("/api/pc/execute", dependencies=[Depends(require_auth)])
    def pc_execute(payload: PCCommandRequest) -> dict[str, Any]:
        try:
            return pc_operator.execute_command(payload.command, dry_run=payload.dry_run)
        except PCActionPolicyError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.get("/api/rag/documents", dependencies=[Depends(require_auth)])
    def list_documents() -> dict[str, Any]:
        return {"documents": rag.list_documents(), "stats": db.get_stats()}

    @app.post("/api/rag/upload", dependencies=[Depends(require_auth)])
    async def upload_document(
        file: UploadFile = File(...),
        tags: str = Form(default=""),
        compute_embeddings: bool = Form(default=True),
    ) -> dict[str, Any]:
        raw = await file.read()
        filename = Path(file.filename or "documento.txt").name
        tag_list = [t.strip() for t in tags.split(",") if t.strip()]
        try:
            return rag.ingest_bytes(
                source_path=f"upload://{filename}",
                title=filename,
                raw=raw,
                tags=tag_list,
                compute_embeddings=compute_embeddings,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/rag/ingest-dir", dependencies=[Depends(require_auth)])
    def ingest_directory(payload: DirectoryIngestRequest) -> dict[str, Any]:
        try:
            authorized = resolve_authorized_path(
                raw_target=payload.directory,
                allowed_roots=cfg.allowed_audit_roots + (cfg.knowledge_dir,),
                db=db,
                action="RAG_INGEST_DIR",
            )
        except AuthorizationScopeError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        if not authorized.is_dir():
            raise HTTPException(status_code=400, detail="O caminho informado precisa ser um diretório.")
        return rag.ingest_directory(
            directory=authorized,
            tags=payload.tags,
            compute_embeddings=payload.compute_embeddings,
        )

    @app.delete("/api/rag/documents/{doc_id}", dependencies=[Depends(require_auth)])
    def delete_document(doc_id: int) -> dict[str, Any]:
        deleted = rag.delete_document(doc_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Documento não encontrado.")
        return {"deleted": True, "document_id": doc_id}

    @app.get("/api/rag/search", dependencies=[Depends(require_auth)])
    def search_rag(q: str = Query(min_length=1), top_k: int = Query(default=6, ge=1, le=20)) -> dict[str, Any]:
        hits = rag.search(q, top_k=top_k)
        return {
            "query": q,
            "results": [
                {
                    "chunk_id": h.chunk_id,
                    "title": h.title,
                    "source_path": h.source_path,
                    "chunk_index": h.chunk_index,
                    "score": h.score,
                    "match_mode": h.match_mode,
                    "content": h.content,
                }
                for h in hits
            ],
        }

    @app.post("/api/appsec/audit", dependencies=[Depends(require_auth)])
    def run_appsec_audit(payload: AuditRequest) -> dict[str, Any]:
        try:
            return auditor.run_audit(
                raw_target=payload.target_path,
                use_external_tools=payload.use_external_tools,
            )
        except AuthorizationScopeError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc

    @app.get("/api/appsec/runs", dependencies=[Depends(require_auth)])
    def list_audit_runs() -> dict[str, Any]:
        return {"runs": auditor.list_runs()}

    @app.get("/api/appsec/runs/{run_id}", dependencies=[Depends(require_auth)])
    def get_audit_run(run_id: str) -> dict[str, Any]:
        run = auditor.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Execução de auditoria não encontrada.")
        return run

    @app.get("/api/appsec/runs/{run_id}/pdf", dependencies=[Depends(require_auth)])
    def download_audit_pdf(run_id: str) -> Response:
        run = auditor.get_run(run_id)
        if not run:
            raise HTTPException(status_code=404, detail="Execução de auditoria não encontrada.")
        pdf_bytes = generate_audit_pdf_bytes(run)
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="laudo-appsec-{run_id}.pdf"'},
        )

    web_dir = Path(__file__).resolve().parent / "web"
    if web_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(web_dir)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index() -> FileResponse:
            return FileResponse(
                str(web_dir / "index.html"),
                headers={"Cache-Control": "no-store, must-revalidate"},
            )

    return app


app = create_app()


def run_cli() -> None:
    import uvicorn

    cfg = load_settings()
    cfg.validate_security()
    uvicorn.run(app, host=cfg.host, port=cfg.port)


if __name__ == "__main__":
    run_cli()
