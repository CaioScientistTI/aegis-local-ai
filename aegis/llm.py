"""Camada de inferência LLM: 100% offline via Ollama + modo turbo opcional na nuvem."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from aegis.config import Settings


@dataclass(frozen=True)
class LLMResponse:
    content: str
    provider: str
    model: str
    offline_fallback: bool = False


class LLMRouter:
    """Roteia chamadas entre Ollama local (padrão offline) e provedor OpenAI-compat opcional."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def check_ollama(self) -> dict[str, Any]:
        try:
            with httpx.Client(timeout=2.5) as client:
                resp = client.get(f"{self.settings.ollama_url}/api/tags")
                resp.raise_for_status()
                payload = resp.json()
                models = [m.get("name", "") for m in payload.get("models", [])]
                return {"available": True, "url": self.settings.ollama_url, "models": models}
        except Exception as exc:
            return {
                "available": False,
                "url": self.settings.ollama_url,
                "models": [],
                "reason": str(exc),
            }

    def embed(self, text: str) -> list[float] | None:
        if not self.settings.enable_vector_embeddings or not text.strip():
            return None
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    f"{self.settings.ollama_url}/api/embed",
                    json={"model": self.settings.embed_model, "input": text[:4000]},
                )
                if resp.status_code == 404:
                    resp = client.post(
                        f"{self.settings.ollama_url}/api/embeddings",
                        json={"model": self.settings.embed_model, "prompt": text[:4000]},
                    )
                resp.raise_for_status()
                data = resp.json()
                if "embeddings" in data and data["embeddings"]:
                    return [float(x) for x in data["embeddings"][0]]
                if "embedding" in data and data["embedding"]:
                    return [float(x) for x in data["embedding"]]
        except Exception:
            return None
        return None

    def chat(
        self,
        messages: list[dict[str, str]],
        model: str,
        use_cloud_turbo: bool = False,
        temperature: float = 0.2,
    ) -> LLMResponse:
        if use_cloud_turbo and self.settings.cloud_enabled:
            try:
                return self._call_openai_compat(messages, temperature=temperature)
            except Exception as exc:
                # Se a nuvem falhar, tenta o Ollama local automaticamente
                ollama_resp = self._try_ollama(messages, model=model, temperature=temperature)
                if ollama_resp is not None:
                    return ollama_resp
                return LLMResponse(
                    content=(
                        f"Modo turbo indisponível ({exc}) e Ollama offline inacessível.\n"
                        "Inicie o Ollama no PC (`ollama serve`) para inferência 100% offline."
                    ),
                    provider="offline_fallback",
                    model="deterministic",
                    offline_fallback=True,
                )

        ollama_resp = self._try_ollama(messages, model=model, temperature=temperature)
        if ollama_resp is not None:
            return ollama_resp

        return LLMResponse(
            content="",
            provider="offline_fallback",
            model="deterministic",
            offline_fallback=True,
        )

    def _try_ollama(
        self,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
    ) -> LLMResponse | None:
        try:
            with httpx.Client(timeout=self.settings.ollama_timeout_seconds) as client:
                resp = client.post(
                    f"{self.settings.ollama_url}/api/chat",
                    json={
                        "model": model,
                        "messages": messages,
                        "stream": False,
                        "options": {"temperature": temperature},
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                text = (data.get("message") or {}).get("content", "").strip()
                if text:
                    return LLMResponse(content=text, provider="ollama", model=model)
        except Exception:
            return None
        return None

    def _call_openai_compat(
        self,
        messages: list[dict[str, str]],
        temperature: float,
    ) -> LLMResponse:
        url = f"{self.settings.cloud_base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.settings.cloud_api_key}",
            "Content-Type": "application/json",
        }
        with httpx.Client(timeout=60.0) as client:
            resp = client.post(
                url,
                headers=headers,
                json={
                    "model": self.settings.cloud_model,
                    "messages": messages,
                    "temperature": temperature,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"].strip()
            return LLMResponse(
                content=text,
                provider="cloud_turbo",
                model=self.settings.cloud_model,
            )
