"""Orquestração dos 3 agentes especializados do Aegis Local AI."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from typing import Any

from aegis.config import Settings
from aegis.database import VaultDatabase, utc_now_iso
from aegis.llm import LLMRouter
from aegis.rag import HybridRAGEngine, RetrievedChunk


@dataclass(frozen=True)
class AgentProfile:
    id: str
    name: str
    role: str
    system_prompt: str
    default_model_attr: str


AGENT_PROFILES: dict[str, AgentProfile] = {
    "rag": AgentProfile(
        id="rag",
        name="Agente Conhecimento (RAG Offline)",
        role="Pesquisa profunda na base gigante local (PDFs, livros, notas, código) com citações.",
        default_model_attr="chat_model",
        system_prompt=(
            "Você é o Agente de Conhecimento Offline do Aegis Local AI. "
            "Responda em português do Brasil, de forma objetiva, técnica e fiel aos trechos "
            "recuperados da base de dados local. Sempre cite as fontes usando [Fonte: arquivo #chunk]. "
            "Se a resposta não estiver nos documentos recuperados, diga claramente o que falta."
        ),
    ),
    "coder": AgentProfile(
        id="coder",
        name="Agente Engenheiro & Automação",
        role="Arquitetura, código modular, testes automatizados, refatoração e workflows Python/TS.",
        default_model_attr="code_model",
        system_prompt=(
            "Você é o Agente Engenheiro de Software do Aegis Local AI (especialista em Python, Django, "
            "FastAPI, TypeScript, Next.js, SQL, Docker e automação). "
            "Priorize problema primeiro, arquitetura limpa, testes automatizados e zero segredos hardcoded. "
            "Responda em português do Brasil."
        ),
    ),
    "appsec": AgentProfile(
        id="appsec",
        name="Agente AppSec (Hacker do Bem Defensivo)",
        role="Modelagem de ameaças OWASP Top 10, revisão P0/P1/P2 e remediação em alvos autorizados.",
        default_model_attr="appsec_model",
        system_prompt=(
            "Você é o Agente AppSec Defensivo ('Hacker do Bem') do Aegis Local AI. "
            "Atue estritamente em defesa, revisão de código, modelagem de ameaças (OWASP Top 10 / API Top 10 / CWE), "
            "hardening P0/P1/P2 e validação em ambientes autorizados. "
            "Recuse qualquer pedido de invasão, exploração ou ataque contra sistemas sem autorização explícita. "
            "Sempre forneça correções concretas e testes de verificação em português do Brasil."
        ),
    ),
}


class AgentOrchestrator:
    """Executa conversas multi-turno com memória persistente + RAG offline."""

    def __init__(
        self,
        settings: Settings,
        db: VaultDatabase,
        rag: HybridRAGEngine,
        llm: LLMRouter,
    ) -> None:
        self.settings = settings
        self.db = db
        self.rag = rag
        self.llm = llm

    def list_agents(self) -> list[dict[str, str]]:
        return [
            {
                "id": profile.id,
                "name": profile.name,
                "role": profile.role,
                "model": getattr(self.settings, profile.default_model_attr),
            }
            for profile in AGENT_PROFILES.values()
        ]

    def list_conversations(self, limit: int = 30) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, agent_id, title, created_at, updated_at
                FROM conversations
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_messages(self, conversation_id: str) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, role, content, citations_json, provider, model, created_at
                FROM messages
                WHERE conversation_id = ?
                ORDER BY id ASC
                """,
                (conversation_id,),
            ).fetchall()
        return [
            {
                "id": int(r["id"]),
                "role": r["role"],
                "content": r["content"],
                "citations": json.loads(r["citations_json"]),
                "provider": r["provider"],
                "model": r["model"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def send_message(
        self,
        agent_id: str,
        message: str,
        conversation_id: str | None = None,
        use_rag: bool = True,
        use_cloud_turbo: bool = False,
        top_k: int = 5,
    ) -> dict[str, Any]:
        profile = AGENT_PROFILES.get(agent_id)
        if profile is None:
            raise ValueError(f"Agente inválido: {agent_id}")

        clean_msg = message.strip()
        if not clean_msg:
            raise ValueError("A mensagem não pode estar vazia.")

        now = utc_now_iso()
        conv_id = conversation_id or uuid.uuid4().hex[:12]

        with self.db.connect() as conn:
            existing = conn.execute(
                "SELECT id FROM conversations WHERE id = ?", (conv_id,)
            ).fetchone()
            if not existing:
                conn.execute(
                    """
                    INSERT INTO conversations (id, agent_id, title, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (conv_id, profile.id, clean_msg[:72], now, now),
                )
            else:
                conn.execute(
                    "UPDATE conversations SET updated_at = ? WHERE id = ?",
                    (now, conv_id),
                )
            conn.execute(
                """
                INSERT INTO messages (conversation_id, role, content, citations_json, provider, model, created_at)
                VALUES (?, 'user', ?, '[]', 'user', '', ?)
                """,
                (conv_id, clean_msg, now),
            )

            history_rows = conn.execute(
                """
                SELECT role, content FROM messages
                WHERE conversation_id = ?
                ORDER BY id DESC
                LIMIT 8
                """,
                (conv_id,),
            ).fetchall()

        retrieved: list[RetrievedChunk] = self.rag.search(clean_msg, top_k=top_k) if use_rag else []
        citations = [
            {
                "title": c.title,
                "source_path": c.source_path,
                "chunk_index": c.chunk_index,
                "score": c.score,
                "match_mode": c.match_mode,
                "excerpt": c.content[:240],
            }
            for c in retrieved
        ]

        context_block = ""
        if retrieved:
            parts = [
                f"[Fonte: {c.title} #{c.chunk_index} | score={c.score}]\n{c.content}"
                for c in retrieved
            ]
            context_block = (
                "\n\n=== CONTEXTO RECUPERADO DA BASE OFFLINE (RAG) ===\n"
                + "\n\n---\n\n".join(parts)
            )

        llm_messages = [{"role": "system", "content": profile.system_prompt + context_block}]
        for row in reversed(history_rows):
            llm_messages.append({"role": row["role"], "content": row["content"]})

        target_model = getattr(self.settings, profile.default_model_attr)
        llm_resp = self.llm.chat(
            messages=llm_messages,
            model=target_model,
            use_cloud_turbo=use_cloud_turbo,
        )

        if llm_resp.offline_fallback and not llm_resp.content:
            answer_text = self._deterministic_offline_answer(profile, clean_msg, retrieved)
        else:
            answer_text = llm_resp.content

        reply_time = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO messages (conversation_id, role, content, citations_json, provider, model, created_at)
                VALUES (?, 'assistant', ?, ?, ?, ?, ?)
                """,
                (
                    conv_id,
                    answer_text,
                    json.dumps(citations, ensure_ascii=False),
                    llm_resp.provider,
                    llm_resp.model,
                    reply_time,
                ),
            )

        return {
            "conversation_id": conv_id,
            "agent_id": profile.id,
            "reply": answer_text,
            "citations": citations,
            "provider": llm_resp.provider,
            "model": llm_resp.model,
            "offline_fallback": llm_resp.offline_fallback,
            "created_at": reply_time,
        }

    def _deterministic_offline_answer(
        self,
        profile: AgentProfile,
        query: str,
        retrieved: list[RetrievedChunk],
    ) -> str:
        header = (
            f"**{profile.name} — Modo Offline Determinístico (Ollama ainda não conectado)**\n\n"
            f"O motor LLM local (`{self.settings.ollama_url}`) não respondeu agora, mas a busca híbrida "
            "na sua base offline continua 100% operacional.\n\n"
        )
        if not retrieved:
            return (
                header
                + f"Nenhum trecho correspondente encontrado para: *\"{query}\"*.\n\n"
                "**Próximos passos:**\n"
                "1. Inicie o Ollama no PC (`ollama serve`) e execute `scripts/setup_ollama_16gb.bat`.\n"
                "2. Indexe seus PDFs, livros técnicos ou repositórios na aba **Base Offline (RAG)**."
            )

        lines = [header + f"Encontrei **{len(retrieved)} trechos relevantes** na sua base offline:"]
        for c in retrieved:
            lines.append(
                f"\n- **[Fonte: {c.title} #{c.chunk_index}]** *(score {c.score} · {c.match_mode})*\n"
                f"  > {c.content[:320].replace(chr(10), ' ')}..."
            )
        lines.append(
            "\n\n*Para síntese completa por IA generativa 100% offline, inicie o Ollama (`ollama serve`).*"
        )
        return "\n".join(lines)
