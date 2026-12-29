"""Testes do motor RAG Híbrido offline (SQLite FTS5 + embeddings + deduplicação SHA-256)."""

from __future__ import annotations

from pathlib import Path

from aegis.config import load_settings
from aegis.database import VaultDatabase
from aegis.llm import LLMRouter
from aegis.rag import HybridRAGEngine


class _StubLLM(LLMRouter):
    def __init__(self, settings, vectors: dict[str, list[float]] | None = None):
        super().__init__(settings)
        self._vectors = vectors or {}

    def embed(self, text: str) -> list[float] | None:
        low = text.lower()
        for key, vec in self._vectors.items():
            if key in low:
                return vec
        return None


def test_ingest_deduplication_and_fts5_search(tmp_path: Path) -> None:
    cfg = load_settings(tmp_path)
    db = VaultDatabase(tmp_path / "vault.db")
    rag = HybridRAGEngine(db=db, llm=_StubLLM(cfg))

    content = (
        "Guia prático de AppSec: sempre valide Path Traversal usando allowlist "
        "e proteja sessões Bearer com hash SHA-256 e rate limiting progressivo."
    ).encode("utf-8")

    first = rag.ingest_bytes("notes/appsec.md", "appsec.md", content, tags=["appsec"], compute_embeddings=False)
    assert first["status"] == "indexed"
    assert first["chunks"] >= 1

    second = rag.ingest_bytes("notes/appsec.md", "appsec.md", content, tags=["appsec"], compute_embeddings=False)
    assert second["status"] == "skipped_unchanged"

    hits = rag.search("Path Traversal allowlist SHA-256", top_k=3)
    assert len(hits) >= 1
    assert hits[0].title == "appsec.md"
    assert hits[0].match_mode == "fts5_bm25"


def test_hybrid_vector_plus_fts_search(tmp_path: Path) -> None:
    cfg = load_settings(tmp_path)
    db = VaultDatabase(tmp_path / "vault.db")
    stub = _StubLLM(
        cfg,
        vectors={
            "kubernetes": [1.0, 0.0, 0.0],
            "owasp": [0.0, 1.0, 0.0],
            "segurança": [0.0, 0.99, 0.05],
        },
    )
    rag = HybridRAGEngine(db=db, llm=stub)

    rag.ingest_bytes("doc1.md", "doc1.md", b"Cluster Kubernetes pods e deployment YAML.", compute_embeddings=True)
    rag.ingest_bytes("doc2.md", "doc2.md", b"Checklist OWASP Top 10 e hardening de API.", compute_embeddings=True)

    hits = rag.search("segurança", top_k=2)
    assert len(hits) >= 1
    assert hits[0].title == "doc2.md"
    assert hits[0].match_mode in {"vector", "hybrid_fts_vec"}


def test_directory_ingestion_skips_ignored_dirs(tmp_path: Path) -> None:
    cfg = load_settings(tmp_path)
    db = VaultDatabase(tmp_path / "vault.db")
    rag = HybridRAGEngine(db=db, llm=_StubLLM(cfg))

    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "guia.md").write_text("Manual offline de resposta a incidentes.", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.js").write_text("console.log('ignored');", encoding="utf-8")

    summary = rag.ingest_directory(tmp_path, compute_embeddings=False)
    assert summary["indexed_files"] == 1
    docs = rag.list_documents()
    assert len(docs) == 1
    assert docs[0]["title"] == "guia.md"
