"""Motor RAG Híbrido 100% Offline (SQLite FTS5 BM25 + embeddings vetoriais locais)."""

from __future__ import annotations

import hashlib
import io
import json
import math
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pypdf import PdfReader

from aegis.database import VaultDatabase, utc_now_iso
from aegis.llm import LLMRouter

SUPPORTED_TEXT_EXTENSIONS = {
    ".md", ".txt", ".csv", ".tsv", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".py", ".ts", ".tsx", ".js", ".jsx", ".html", ".css", ".sql", ".c", ".cpp", ".h",
    ".hpp", ".cs", ".rs", ".go", ".java", ".sh", ".bat", ".ps1", ".dockerfile",
}
IGNORED_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", ".next", ".pytest_cache",
    "dist", "build", ".mypy_cache", ".ruff_cache",
}
MAX_FILE_BYTES = 25 * 1024 * 1024  # 25 MB por arquivo individual


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: int
    document_id: int
    title: str
    source_path: str
    chunk_index: int
    content: str
    score: float
    match_mode: str


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    norm_a = math.sqrt(sum(x * x for x in a))
    norm_b = math.sqrt(sum(y * y for y in b))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(0.0, dot / (norm_a * norm_b))


def extract_text_from_bytes(filename: str, raw: bytes) -> tuple[str, str]:
    ext = Path(filename).suffix.lower()
    if ext == ".pdf":
        reader = PdfReader(io.BytesIO(raw))
        pages: list[str] = []
        for idx, page in enumerate(reader.pages, start=1):
            text = (page.extract_text() or "").strip()
            if text:
                pages.append(f"[Página {idx}]\n{text}")
        return "\n\n".join(pages), "pdf"
    text = raw.decode("utf-8", errors="replace")
    return text, ext.lstrip(".") or "text"


def chunk_text(text: str, chunk_size: int = 900, overlap: int = 150) -> list[str]:
    cleaned = re.sub(r"\r\n?", "\n", text).strip()
    if not cleaned:
        return []
    if len(cleaned) <= chunk_size:
        return [cleaned]

    chunks: list[str] = []
    start = 0
    total = len(cleaned)
    while start < total:
        end = min(total, start + chunk_size)
        if end < total:
            # Tenta quebrar em parágrafo ou fim de linha para preservar contexto
            para_break = cleaned.rfind("\n\n", start + chunk_size // 2, end)
            line_break = cleaned.rfind("\n", start + chunk_size // 2, end)
            space_break = cleaned.rfind(" ", start + chunk_size // 2, end)
            best = max(para_break, line_break, space_break)
            if best > start:
                end = best
        piece = cleaned[start:end].strip()
        if piece:
            chunks.append(piece)
        if end >= total:
            break
        start = max(start + 1, end - overlap)
    return chunks


def _sanitize_fts_query(query: str) -> str:
    tokens = re.findall(r"[0-9A-Za-zÀ-ÿ_]{2,}", query)
    if not tokens:
        return ""
    # Limita a 12 termos mais relevantes para busca rápida em bases gigantes
    seen: list[str] = []
    for tok in tokens:
        low = tok.lower()
        if low not in seen:
            seen.append(low)
        if len(seen) >= 12:
            break
    return " OR ".join(f'"{t}"' for t in seen)


class HybridRAGEngine:
    """Base de conhecimento gigante offline com deduplicação SHA-256 e busca híbrida."""

    def __init__(self, db: VaultDatabase, llm: LLMRouter) -> None:
        self.db = db
        self.llm = llm

    def ingest_bytes(
        self,
        source_path: str,
        title: str,
        raw: bytes,
        tags: list[str] | None = None,
        compute_embeddings: bool = True,
    ) -> dict[str, Any]:
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError(f"Arquivo excede o limite de {MAX_FILE_BYTES // (1024 * 1024)} MB.")

        digest = _sha256_bytes(raw)
        with self.db.connect() as conn:
            existing = conn.execute(
                "SELECT id, sha256, chunk_count FROM documents WHERE source_path = ?",
                (source_path,),
            ).fetchone()
            if existing and existing["sha256"] == digest:
                return {
                    "status": "skipped_unchanged",
                    "document_id": int(existing["id"]),
                    "chunks": int(existing["chunk_count"]),
                    "sha256": digest,
                }

        text, doc_type = extract_text_from_bytes(source_path, raw)
        pieces = chunk_text(text)
        if not pieces:
            return {"status": "skipped_empty", "source_path": source_path, "chunks": 0}

        now = utc_now_iso()
        embeddings: list[list[float] | None] = []
        vectorized = 0
        for piece in pieces:
            vec = self.llm.embed(piece) if compute_embeddings else None
            if vec is not None:
                vectorized += 1
            embeddings.append(vec)

        with self.db.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM documents WHERE source_path = ?",
                (source_path,),
            ).fetchone()
            if existing:
                doc_id = int(existing["id"])
                old_chunk_ids = [
                    r["id"]
                    for r in conn.execute("SELECT id FROM chunks WHERE document_id = ?", (doc_id,))
                ]
                for cid in old_chunk_ids:
                    conn.execute("DELETE FROM chunks_fts WHERE rowid = ?", (cid,))
                conn.execute("DELETE FROM chunks WHERE document_id = ?", (doc_id,))
                conn.execute(
                    """
                    UPDATE documents
                    SET title = ?, doc_type = ?, sha256 = ?, size_bytes = ?,
                        chunk_count = ?, tags_json = ?, indexed_at = ?
                    WHERE id = ?
                    """,
                    (
                        title,
                        doc_type,
                        digest,
                        len(raw),
                        len(pieces),
                        json.dumps(tags or [], ensure_ascii=False),
                        now,
                        doc_id,
                    ),
                )
            else:
                cur = conn.execute(
                    """
                    INSERT INTO documents (source_path, title, doc_type, sha256, size_bytes, chunk_count, tags_json, indexed_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        source_path,
                        title,
                        doc_type,
                        digest,
                        len(raw),
                        len(pieces),
                        json.dumps(tags or [], ensure_ascii=False),
                        now,
                    ),
                )
                doc_id = int(cur.lastrowid)

            for idx, (piece, vec) in enumerate(zip(pieces, embeddings)):
                cur = conn.execute(
                    """
                    INSERT INTO chunks (document_id, chunk_index, content, metadata_json, embedding_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        doc_id,
                        idx,
                        piece,
                        json.dumps({"doc_type": doc_type, "chunk_index": idx}, ensure_ascii=False),
                        json.dumps(vec) if vec is not None else None,
                    ),
                )
                chunk_id = int(cur.lastrowid)
                conn.execute(
                    "INSERT INTO chunks_fts (rowid, content, title, source_path) VALUES (?, ?, ?, ?)",
                    (chunk_id, piece, title, source_path),
                )

        self.db.log_event(
            "RAG_INGEST",
            target=source_path,
            status="indexed",
            details={"chunks": len(pieces), "vectorized": vectorized, "doc_type": doc_type},
        )
        return {
            "status": "indexed",
            "document_id": doc_id,
            "chunks": len(pieces),
            "vectorized_chunks": vectorized,
            "sha256": digest,
        }

    def ingest_directory(
        self,
        directory: Path,
        tags: list[str] | None = None,
        compute_embeddings: bool = True,
    ) -> dict[str, Any]:
        indexed = 0
        skipped = 0
        errors: list[str] = []
        total_chunks = 0

        for path in sorted(directory.rglob("*")):
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            if not path.is_file():
                continue
            ext = path.suffix.lower()
            if ext != ".pdf" and ext not in SUPPORTED_TEXT_EXTENSIONS:
                continue
            try:
                raw = path.read_bytes()
                res = self.ingest_bytes(
                    source_path=str(path.resolve()),
                    title=path.name,
                    raw=raw,
                    tags=tags,
                    compute_embeddings=compute_embeddings,
                )
                if res["status"] == "indexed":
                    indexed += 1
                    total_chunks += int(res.get("chunks", 0))
                else:
                    skipped += 1
            except Exception as exc:
                errors.append(f"{path.name}: {exc}")

        return {
            "directory": str(directory),
            "indexed_files": indexed,
            "skipped_files": skipped,
            "total_new_chunks": total_chunks,
            "errors": errors[:20],
        }

    def list_documents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, source_path, title, doc_type, sha256, size_bytes, chunk_count, tags_json, indexed_at
                FROM documents
                ORDER BY indexed_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "source_path": r["source_path"],
                "title": r["title"],
                "doc_type": r["doc_type"],
                "sha256": r["sha256"][:12],
                "size_bytes": int(r["size_bytes"]),
                "chunk_count": int(r["chunk_count"]),
                "tags": json.loads(r["tags_json"]),
                "indexed_at": r["indexed_at"],
            }
            for r in rows
        ]

    def delete_document(self, doc_id: int) -> bool:
        with self.db.connect() as conn:
            chunk_ids = [
                r["id"]
                for r in conn.execute("SELECT id FROM chunks WHERE document_id = ?", (doc_id,))
            ]
            for cid in chunk_ids:
                conn.execute("DELETE FROM chunks_fts WHERE rowid = ?", (cid,))
            cur = conn.execute("DELETE FROM documents WHERE id = ?", (doc_id,))
            return cur.rowcount > 0

    def search(self, query: str, top_k: int = 6) -> list[RetrievedChunk]:
        fts_query = _sanitize_fts_query(query)
        candidates: dict[int, dict[str, Any]] = {}

        with self.db.connect() as conn:
            if fts_query:
                rows = conn.execute(
                    """
                    SELECT
                        c.id AS chunk_id,
                        c.document_id,
                        d.title,
                        d.source_path,
                        c.chunk_index,
                        c.content,
                        c.embedding_json,
                        bm25(chunks_fts) AS rank_val
                    FROM chunks_fts
                    JOIN chunks c ON c.id = chunks_fts.rowid
                    JOIN documents d ON d.id = c.document_id
                    WHERE chunks_fts MATCH ?
                    ORDER BY rank_val
                    LIMIT ?
                    """,
                    (fts_query, max(top_k * 5, 25)),
                ).fetchall()
                for row in rows:
                    # bm25() no SQLite retorna valores negativos (mais negativo = mais relevante)
                    bm25_score = 1.0 / (1.0 + abs(float(row["rank_val"])))
                    candidates[int(row["chunk_id"])] = {
                        "chunk_id": int(row["chunk_id"]),
                        "document_id": int(row["document_id"]),
                        "title": row["title"],
                        "source_path": row["source_path"],
                        "chunk_index": int(row["chunk_index"]),
                        "content": row["content"],
                        "embedding_json": row["embedding_json"],
                        "bm25": bm25_score,
                        "vec": 0.0,
                    }

            # Se há embeddings no banco e Ollama respondeu ao embedding da consulta, faz re-ranking híbrido
            query_vec = self.llm.embed(query)
            if query_vec is not None:
                vec_rows = conn.execute(
                    """
                    SELECT c.id AS chunk_id, c.document_id, d.title, d.source_path,
                           c.chunk_index, c.content, c.embedding_json
                    FROM chunks c
                    JOIN documents d ON d.id = c.document_id
                    WHERE c.embedding_json IS NOT NULL
                    LIMIT 2500
                    """
                ).fetchall()
                for row in vec_rows:
                    vec = json.loads(row["embedding_json"])
                    sim = _cosine_similarity(query_vec, vec)
                    cid = int(row["chunk_id"])
                    if cid in candidates:
                        candidates[cid]["vec"] = sim
                    elif sim >= 0.35:
                        candidates[cid] = {
                            "chunk_id": cid,
                            "document_id": int(row["document_id"]),
                            "title": row["title"],
                            "source_path": row["source_path"],
                            "chunk_index": int(row["chunk_index"]),
                            "content": row["content"],
                            "embedding_json": row["embedding_json"],
                            "bm25": 0.0,
                            "vec": sim,
                        }

        scored: list[RetrievedChunk] = []
        for item in candidates.values():
            has_vec = item["vec"] > 0.0
            if has_vec and item["bm25"] > 0.0:
                score = 0.55 * item["bm25"] + 0.45 * item["vec"]
                mode = "hybrid_fts_vec"
            elif has_vec:
                score = item["vec"]
                mode = "vector"
            else:
                score = item["bm25"]
                mode = "fts5_bm25"
            scored.append(
                RetrievedChunk(
                    chunk_id=item["chunk_id"],
                    document_id=item["document_id"],
                    title=item["title"],
                    source_path=item["source_path"],
                    chunk_index=item["chunk_index"],
                    content=item["content"],
                    score=round(score, 4),
                    match_mode=mode,
                )
            )

        scored.sort(key=lambda c: c.score, reverse=True)
        return scored[:top_k]
