"""Configuração centralizada e fail-closed do Aegis Local AI."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _load_dotenv_file(env_path: Path) -> None:
    """Carrega .env simples sem sobrescrever variáveis já definidas no ambiente."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


@dataclass(frozen=True)
class Settings:
    project_root: Path
    host: str
    port: int
    remote_mode: bool
    access_token: str
    data_dir: Path
    db_path: Path
    knowledge_dir: Path
    allowed_audit_roots: tuple[Path, ...]
    ollama_url: str
    chat_model: str
    code_model: str
    appsec_model: str
    embed_model: str
    enable_vector_embeddings: bool
    ollama_timeout_seconds: float
    cloud_base_url: str
    cloud_api_key: str
    cloud_model: str
    allow_pc_actions: bool = True
    allow_remote_pc_actions: bool = False
    assistant_url: str = "https://gemini.google.com"

    def validate_security(self) -> None:
        """Fail-closed: impede exposição em rede sem token de acesso forte."""
        is_non_loopback = self.host not in {"127.0.0.1", "localhost", "::1"}
        if (self.remote_mode or is_non_loopback) and len(self.access_token) < 16:
            raise ValueError(
                "Modo remoto/rede exige AEGIS_ACCESS_TOKEN com pelo menos 16 caracteres "
                "(fail-closed para proteger sua IA privada e auditorias locais)."
            )

    @property
    def cloud_enabled(self) -> bool:
        return bool(self.cloud_base_url and self.cloud_api_key and self.cloud_model)


def load_settings(base_dir: Path | None = None) -> Settings:
    project_root = (base_dir or Path(__file__).resolve().parent.parent).resolve()
    _load_dotenv_file(project_root / ".env")

    data_dir_raw = os.getenv("AEGIS_DATA_DIR", str(project_root / "data"))
    data_dir = Path(data_dir_raw)
    if not data_dir.is_absolute():
        data_dir = (project_root / data_dir).resolve()
    data_dir.mkdir(parents=True, exist_ok=True)

    knowledge_raw = os.getenv("AEGIS_KNOWLEDGE_DIR", str(project_root / "knowledge"))
    knowledge_dir = Path(knowledge_raw)
    if not knowledge_dir.is_absolute():
        knowledge_dir = (project_root / knowledge_dir).resolve()
    knowledge_dir.mkdir(parents=True, exist_ok=True)

    roots_raw = os.getenv("AEGIS_ALLOWED_AUDIT_ROOTS", str(project_root))
    allowed_roots: list[Path] = []
    for item in roots_raw.split(","):
        cleaned = item.strip()
        if not cleaned:
            continue
        p = Path(cleaned)
        if not p.is_absolute():
            p = (project_root / p).resolve()
        else:
            p = p.resolve()
        if p not in allowed_roots:
            allowed_roots.append(p)
    if not allowed_roots:
        allowed_roots.append(project_root)

    return Settings(
        project_root=project_root,
        host=os.getenv("AEGIS_HOST", "127.0.0.1").strip(),
        port=int(os.getenv("AEGIS_PORT", "8787")),
        remote_mode=_parse_bool(os.getenv("AEGIS_REMOTE_MODE"), default=False),
        access_token=os.getenv("AEGIS_ACCESS_TOKEN", "").strip(),
        data_dir=data_dir,
        db_path=data_dir / "aegis_vault.db",
        knowledge_dir=knowledge_dir,
        allowed_audit_roots=tuple(allowed_roots),
        ollama_url=os.getenv("AEGIS_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/"),
        chat_model=os.getenv("AEGIS_CHAT_MODEL", "llama3.2:3b").strip(),
        code_model=os.getenv("AEGIS_CODE_MODEL", "qwen2.5-coder:7b").strip(),
        appsec_model=os.getenv("AEGIS_APPSEC_MODEL", "qwen2.5-coder:7b").strip(),
        embed_model=os.getenv("AEGIS_EMBED_MODEL", "nomic-embed-text").strip(),
        enable_vector_embeddings=_parse_bool(os.getenv("AEGIS_ENABLE_VECTOR_EMBEDDINGS"), default=True),
        ollama_timeout_seconds=float(os.getenv("AEGIS_OLLAMA_TIMEOUT_SECONDS", "120")),
        cloud_base_url=os.getenv("AEGIS_CLOUD_BASE_URL", "").strip().rstrip("/"),
        cloud_api_key=os.getenv("AEGIS_CLOUD_API_KEY", "").strip(),
        cloud_model=os.getenv("AEGIS_CLOUD_MODEL", "").strip(),
        allow_pc_actions=_parse_bool(os.getenv("AEGIS_ALLOW_PC_ACTIONS"), default=True),
        allow_remote_pc_actions=_parse_bool(os.getenv("AEGIS_ALLOW_REMOTE_PC_ACTIONS"), default=False),
        assistant_url=os.getenv("AEGIS_ASSISTANT_URL", "https://gemini.google.com").strip() or "https://gemini.google.com",
    )
