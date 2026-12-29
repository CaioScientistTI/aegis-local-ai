"""Operador Local Seguro no PC (Comandos por Texto/Voz com Guardrails Eban).

Permite abrir pastas autorizadas, sites HTTPS, pesquisas no Google, aplicativos
da allowlist e salvar notas rápidas direto no cofre RAG (Mate Masie), sempre:
- SEM shell=True (zero injeção de comando)
- Bloqueado por padrão em modo remoto (fail-closed)
- Com validação rigorosa de esquemas de URL, diretórios proibidos e auditoria SQLite
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import subprocess
import unicodedata
import urllib.parse
import webbrowser
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from aegis.database import VaultDatabase
from aegis.rag import HybridRAGEngine
from aegis.security.guardrails import (
    FORBIDDEN_SEGMENTS,
    FORBIDDEN_SYSTEM_PREFIXES,
    AuthorizationScopeError,
)


class PCActionPolicyError(PermissionError):
    """Lançada quando uma ação local viola os guardrails de segurança Eban."""


@dataclass(frozen=True)
class ParsedPCCommand:
    action: str  # open_url, google_search, open_folder, open_app, list_folder, create_note
    target: str
    display_label: str
    raw_command: str
    extra: str = ""


ALLOWED_URL_SCHEMES = {"https"}
LOCAL_DEV_HOSTS = {"127.0.0.1", "localhost"}

# Atalhos seguros de sites em português / voz natural
SITE_SHORTCUTS: dict[str, tuple[str, str]] = {
    "google": ("https://www.google.com", "Google"),
    "youtube": ("https://www.youtube.com", "YouTube"),
    "github": ("https://github.com/CaioScientistTI", "GitHub (CaioScientistTI)"),
    "linkedin": ("https://www.linkedin.com", "LinkedIn"),
    "gmail": ("https://mail.google.com", "Gmail"),
    "email": ("https://mail.google.com", "Gmail"),
    "whatsapp": ("https://web.whatsapp.com", "WhatsApp Web"),
    "zap": ("https://web.whatsapp.com", "WhatsApp Web"),
    "chatgpt": ("https://chatgpt.com", "ChatGPT"),
    "claude": ("https://claude.ai", "Claude"),
    "abbalog": ("https://aplicativo-abbalog.vercel.app", "Abba Log Transportes"),
    "abba log": ("https://aplicativo-abbalog.vercel.app", "Abba Log Transportes"),
    "vercel": ("https://vercel.com/dashboard", "Vercel Dashboard"),
    "ollama": ("https://ollama.com/library", "Biblioteca Ollama"),
}

# Palavras-chave para abrir "você" / Antigravity / Gemini
ASSISTANT_ALIASES = {
    "voce",
    "vc",
    "antigravity",
    "gemini",
    "assistente",
    "ia",
}

# Allowlist estrita de aplicativos locais (sem shell, apenas binários conhecidos)
APP_ALLOWLIST: dict[str, dict[str, Any]] = {
    "calculadora": {
        "label": "Calculadora",
        "aliases": ("calculadora", "calc"),
        "windows": ["calc.exe"],
        "linux": ["gnome-calculator", "kcalc", "xcalc"],
        "darwin": ["open", "-a", "Calculator"],
    },
    "bloco de notas": {
        "label": "Bloco de Notas",
        "aliases": ("bloco de notas", "notepad", "notas"),
        "windows": ["notepad.exe"],
        "linux": ["gedit", "kate", "mousepad", "nano"],
        "darwin": ["open", "-a", "TextEdit"],
    },
    "vscode": {
        "label": "Visual Studio Code",
        "aliases": ("vscode", "vs code", "visual studio code", "code"),
        "windows": ["code.cmd", "code"],
        "linux": ["code"],
        "darwin": ["open", "-a", "Visual Studio Code"],
    },
    "explorador": {
        "label": "Explorador de Arquivos",
        "aliases": ("explorador", "explorer", "explorador de arquivos", "meus arquivos"),
        "windows": ["explorer.exe"],
        "linux": ["xdg-open", "."],
        "darwin": ["open", "."],
    },
    "terminal": {
        "label": "Terminal",
        "aliases": ("terminal", "powershell", "prompt", "cmd"),
        "windows": ["wt.exe", "powershell.exe"],
        "linux": ["x-terminal-emulator", "gnome-terminal", "konsole"],
        "darwin": ["open", "-a", "Terminal"],
    },
    "paint": {
        "label": "Paint",
        "aliases": ("paint", "mspaint"),
        "windows": ["mspaint.exe"],
        "linux": ["kolourpaint", "gimp"],
        "darwin": ["open", "-a", "Preview"],
    },
    "gerenciador de tarefas": {
        "label": "Gerenciador de Tarefas",
        "aliases": ("gerenciador de tarefas", "taskmgr", "processos"),
        "windows": ["taskmgr.exe"],
        "linux": ["gnome-system-monitor", "htop"],
        "darwin": ["open", "-a", "Activity Monitor"],
    },
    "navegador": {
        "label": "Navegador",
        "aliases": ("chrome", "google chrome", "edge", "navegador", "browser"),
        "windows": ["msedge.exe", "chrome.exe"],
        "linux": ["google-chrome", "chromium", "firefox"],
        "darwin": ["open", "-a", "Google Chrome"],
    },
}

# Prefixos naturais de voz que podem ser removidos antes do comando
WAKE_PREFIX_RE = re.compile(
    r"^(?:/pc\s+|(?:ei|oi|ola|hey|ok)\s+)?(?:aegis[\s,:-]+)?(?:por favor[\s,]+)?",
    re.IGNORECASE,
)


def _strip_accents(text: str) -> str:
    normalized = unicodedata.normalize("NFD", text)
    return "".join(ch for ch in normalized if unicodedata.category(ch) != "Mn")


def _clean_phrase(text: str) -> str:
    cleaned = WAKE_PREFIX_RE.sub("", (text or "").strip())
    return cleaned.strip().rstrip(".!?")


def _normalize_key(text: str) -> str:
    no_accents = _strip_accents(text).lower()
    no_accents = re.sub(r"\s+", " ", no_accents).strip()
    return no_accents


def _validate_safe_url(url: str) -> str:
    parsed = urllib.parse.urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme == "https" and host:
        return url.strip()
    if scheme == "http" and host in LOCAL_DEV_HOSTS:
        return url.strip()
    raise PCActionPolicyError(
        "URL bloqueada pelos guardrails Eban: somente endereços https:// ou localhost/127.0.0.1 são permitidos."
    )


def _check_not_forbidden_path(resolved: Path) -> None:
    posix = resolved.as_posix().lower()
    if len(posix) > 1 and posix[1] == ":":
        posix = posix[2:]
    for forbidden in FORBIDDEN_SYSTEM_PREFIXES:
        if posix == forbidden or posix.startswith(forbidden + "/"):
            raise AuthorizationScopeError("Acesso bloqueado: pastas críticas do sistema não podem ser abertas.")
    if any(part.lower() in FORBIDDEN_SEGMENTS for part in resolved.parts):
        raise AuthorizationScopeError("Acesso bloqueado: pastas sensíveis de credenciais (.ssh/.aws/.gnupg) são protegidas.")


class LocalPCOperator:
    """Executor seguro de comandos locais (voz/texto) com allowlist e auditoria SQLite."""

    def __init__(
        self,
        db: VaultDatabase,
        rag: HybridRAGEngine,
        project_root: Path,
        knowledge_dir: Path,
        allowed_roots: tuple[Path, ...],
        allow_pc_actions: bool = True,
        remote_mode: bool = False,
        allow_remote_pc_actions: bool = False,
        assistant_url: str = "https://gemini.google.com",
        url_opener: Callable[[str], bool] | None = None,
        folder_opener: Callable[[Path], None] | None = None,
        app_launcher: Callable[[list[str]], None] | None = None,
    ) -> None:
        self.db = db
        self.rag = rag
        self.project_root = project_root.resolve()
        self.knowledge_dir = knowledge_dir.resolve()
        self.allowed_roots = tuple(r.resolve() for r in allowed_roots)
        self.allow_pc_actions = allow_pc_actions
        self.remote_mode = remote_mode
        self.allow_remote_pc_actions = allow_remote_pc_actions
        self.assistant_url = assistant_url or "https://gemini.google.com"
        self._url_opener = url_opener or self._default_open_url
        self._folder_opener = folder_opener or self._default_open_folder
        self._app_launcher = app_launcher or self._default_launch_app

    @property
    def enabled(self) -> bool:
        if not self.allow_pc_actions:
            return False
        if self.remote_mode and not self.allow_remote_pc_actions:
            return False
        return True

    def _ensure_enabled(self, raw_command: str) -> None:
        if not self.allow_pc_actions:
            self.db.log_event(
                "PC_ACTION_BLOCKED",
                target=raw_command[:180],
                status="blocked",
                details={"reason": "pc_actions_disabled"},
            )
            raise PCActionPolicyError("Comandos no PC estão desativados em AEGIS_ALLOW_PC_ACTIONS=false.")
        if self.remote_mode and not self.allow_remote_pc_actions:
            self.db.log_event(
                "PC_ACTION_BLOCKED",
                target=raw_command[:180],
                status="blocked",
                details={"reason": "blocked_in_remote_mode"},
            )
            raise PCActionPolicyError(
                "Guardrail Eban: comandos locais no PC são bloqueados no modo remoto por segurança. "
                "Para liberar conscientemente via Tailscale, defina AEGIS_ALLOW_REMOTE_PC_ACTIONS=true no .env."
            )

    def _user_safe_folders(self) -> dict[str, Path]:
        home = Path.home().resolve()
        mapping: dict[str, Path] = {
            "aegis": self.project_root,
            "projeto": self.project_root,
            "projeto aegis": self.project_root,
            "conhecimento": self.knowledge_dir,
            "knowledge": self.knowledge_dir,
            "notas": self.knowledge_dir / "notas",
            "home": home,
            "usuario": home,
            "perfil": home,
            "desktop": home / "Desktop",
            "area de trabalho": home / "Desktop",
            "documentos": home / "Documents",
            "documents": home / "Documents",
            "downloads": home / "Downloads",
            "imagens": home / "Pictures",
            "fotos": home / "Pictures",
            "videos": home / "Videos",
            "musica": home / "Music",
            "musicas": home / "Music",
        }
        return mapping

    def _allowed_folder_roots(self) -> tuple[Path, ...]:
        home = Path.home().resolve()
        user_dirs = [
            home / name
            for name in ("Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "OneDrive")
            if (home / name).exists()
        ]
        roots: list[Path] = []
        for candidate in (*self.allowed_roots, self.project_root, self.knowledge_dir, *user_dirs):
            resolved = candidate.resolve()
            if resolved not in roots:
                roots.append(resolved)
        return tuple(roots)

    def _resolve_folder(self, raw_folder: str) -> Path:
        cleaned = raw_folder.strip().strip('"').strip("'")
        key = _normalize_key(cleaned)
        key = re.sub(r"^(?:a |o |os |as |de |da |do |dos |das |minha |meu )+", "", key).strip()

        shortcuts = self._user_safe_folders()
        if key in shortcuts:
            target = shortcuts[key]
            if key == "notas":
                target.mkdir(parents=True, exist_ok=True)
            if not target.exists():
                raise AuthorizationScopeError(f"Pasta '{cleaned}' não encontrada neste computador ({target}).")
            _check_not_forbidden_path(target.resolve())
            return target.resolve()

        candidate = Path(cleaned)
        if not candidate.is_absolute():
            # Tenta primeiro dentro do projeto, depois dentro de Home
            in_proj = self.project_root / candidate
            in_home = Path.home() / candidate
            candidate = in_proj if in_proj.exists() else in_home

        try:
            resolved = candidate.resolve(strict=True)
        except (FileNotFoundError, OSError) as exc:
            raise AuthorizationScopeError(f"Pasta não encontrada: {cleaned}") from exc

        _check_not_forbidden_path(resolved)

        if not resolved.is_dir():
            raise AuthorizationScopeError(f"O alvo informado não é uma pasta: {resolved}")

        for root in self._allowed_folder_roots():
            try:
                resolved.relative_to(root)
                return resolved
            except ValueError:
                continue

        # Permite a raiz do usuário exatamente quando explicitamente solicitada via atalho, mas bloqueia diretórios arbitrários fora da allowlist
        raise AuthorizationScopeError(
            "Pasta fora da allowlist segura (AEGIS_ALLOWED_AUDIT_ROOTS e pastas pessoais Desktop/Documents/Downloads)."
        )

    def parse_command(self, raw_command: str) -> ParsedPCCommand | None:
        """Interpreta comandos naturais em português para ações estruturadas seguras."""
        phrase = _clean_phrase(raw_command)
        if not phrase:
            return None
        norm = _normalize_key(phrase)

        # 1. Nota rápida no cofre RAG (Mate Masie — "O que ouço, eu guardo")
        note_match = re.match(
            r"^(?:anotar|anote|anota|guardar nota|salvar nota|lembrar|memorizar|mate masie)\s*[:\-]?\s+(.+)$",
            phrase,
            flags=re.IGNORECASE,
        )
        if note_match:
            content = note_match.group(1).strip()
            return ParsedPCCommand(
                action="create_note",
                target=content,
                display_label="Guardar nota na memória (Mate Masie)",
                raw_command=raw_command,
            )

        # 2. Pesquisar / Buscar no Google
        search_match = re.match(
            r"^(?:pesquisar|pesquise|pesquisa|buscar|busque|busca|procurar|procure)\s+"
            r"(?:no\s+google\s+|na\s+web\s+|na\s+internet\s+)?(?:sobre\s+|por\s+)?(.+)$",
            phrase,
            flags=re.IGNORECASE,
        )
        if search_match and (
            "google" in norm
            or norm.startswith(("pesquisar ", "pesquise ", "pesquisa ", "buscar no google", "procurar no google"))
        ):
            query = search_match.group(1).strip()
            if query:
                return ParsedPCCommand(
                    action="google_search",
                    target=query,
                    display_label=f"Pesquisar no Google: {query}",
                    raw_command=raw_command,
                )

        # 3. Listar arquivos de uma pasta
        list_match = re.match(
            r"^(?:listar|liste|lista|mostrar|mostre|ver)\s+(?:os\s+)?(?:arquivos|conteudo|itens)?\s*(?:da\s+|na\s+|em\s+)?(?:pasta\s+)?(.+)$",
            phrase,
            flags=re.IGNORECASE,
        )
        if list_match and any(w in norm for w in ("listar", "arquivos da pasta", "arquivos na pasta", "conteudo da pasta")):
            folder_raw = list_match.group(1).strip()
            return ParsedPCCommand(
                action="list_folder",
                target=folder_raw,
                display_label=f"Listar pasta: {folder_raw}",
                raw_command=raw_command,
            )

        # 4. Abrir Pasta explicitamente
        folder_match = re.match(
            r"^(?:abrir|abre|abra|acessar|acessa|ir para|mostrar)\s+(?:a\s+|o\s+)?(?:pasta|diretorio|folder)\s+(.+)$",
            phrase,
            flags=re.IGNORECASE,
        )
        if folder_match:
            folder_raw = folder_match.group(1).strip()
            return ParsedPCCommand(
                action="open_folder",
                target=folder_raw,
                display_label=f"Abrir pasta: {folder_raw}",
                raw_command=raw_command,
            )

        # 5. Abrir site / você / app / pasta por atalho ("abrir google", "abre você", "abrir downloads", "abrir calculadora", "abrir https://...")
        open_match = re.match(
            r"^(?:abrir|abre|abra|iniciar|inicie|inicia|executar|execute|executa|acessar|acessa|ir para|chamar|chame)\s+(?:o\s+|a\s+|os\s+|as\s+|site\s+do\s+|site\s+da\s+|site\s+)?(.+)$",
            phrase,
            flags=re.IGNORECASE,
        )
        if open_match:
            raw_target = open_match.group(1).strip()
            target_norm = _normalize_key(raw_target)
            # Remove artigos/pronomes soltos no final ("pra mim", "por favor")
            target_norm = re.sub(r"\s+(?:pra mim|para mim|por favor|agora)$", "", target_norm).strip()
            raw_target_clean = re.sub(r"\s+(?:pra mim|para mim|por favor|agora)$", "", raw_target, flags=re.IGNORECASE).strip()

            # 5a. URL explícita (inclusive detectar esquemas proibidos para bloquear com auditoria)
            if "://" in raw_target_clean or raw_target_clean.lower().startswith(("javascript:", "file:", "data:", "vbscript:")):
                return ParsedPCCommand(
                    action="open_url",
                    target=raw_target_clean,
                    display_label=f"Abrir URL: {raw_target_clean}",
                    raw_command=raw_command,
                )

            # 5b. Abrir "você" / Antigravity / Gemini
            if target_norm in ASSISTANT_ALIASES or target_norm.startswith("voce "):
                return ParsedPCCommand(
                    action="open_url",
                    target=self.assistant_url,
                    display_label="Abrir Assistente (Antigravity / Gemini)",
                    raw_command=raw_command,
                )

            # 5c. Atalhos de sites conhecidos
            if target_norm in SITE_SHORTCUTS:
                url, label = SITE_SHORTCUTS[target_norm]
                return ParsedPCCommand(
                    action="open_url",
                    target=url,
                    display_label=f"Abrir {label}",
                    raw_command=raw_command,
                )

            # 5d. Atalhos de pastas conhecidas sem a palavra "pasta" ("abrir downloads", "abrir documentos", "abrir aegis")
            if target_norm in self._user_safe_folders():
                return ParsedPCCommand(
                    action="open_folder",
                    target=target_norm,
                    display_label=f"Abrir pasta {target_norm}",
                    raw_command=raw_command,
                )

            # 5e. Aplicativos na allowlist
            for app_key, spec in APP_ALLOWLIST.items():
                if target_norm in spec["aliases"]:
                    return ParsedPCCommand(
                        action="open_app",
                        target=app_key,
                        display_label=f"Abrir {spec['label']}",
                        raw_command=raw_command,
                    )

            # 5f. Domínio simples tipo "github.com" ou "google.com"
            if re.match(r"^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^\s]*)?$", raw_target_clean, flags=re.IGNORECASE):
                return ParsedPCCommand(
                    action="open_url",
                    target=f"https://{raw_target_clean}",
                    display_label=f"Abrir https://{raw_target_clean}",
                    raw_command=raw_command,
                )

            # 5g. Caminho de pasta explícito (ex: C:\Users\..., ./knowledge, /etc)
            if "/" in raw_target_clean or "\\" in raw_target_clean or raw_target_clean in {".", ".."}:
                return ParsedPCCommand(
                    action="open_folder",
                    target=raw_target_clean,
                    display_label=f"Abrir pasta: {raw_target_clean}",
                    raw_command=raw_command,
                )

            # Alvo desconhecido em um pedido explícito de abrir -> marca como app não autorizado para responder claramente
            return ParsedPCCommand(
                action="open_app",
                target=target_norm,
                display_label=f"Abrir {raw_target_clean}",
                raw_command=raw_command,
            )

        return None

    def execute_command(self, raw_command: str, dry_run: bool = False) -> dict[str, Any]:
        """Valida, audita e executa um comando local no PC sob guardrails Eban."""
        self._ensure_enabled(raw_command)
        parsed = self.parse_command(raw_command)
        if parsed is None:
            raise ValueError(
                "Não reconheci um comando de ação no PC. Exemplos: "
                "'abrir google', 'abrir pasta downloads', 'abrir você', "
                "'pesquisar no google OWASP Top 10', 'abrir calculadora' ou 'anotar: revisar deploy'."
            )

        if parsed.action == "open_url":
            return self._exec_open_url(parsed, dry_run=dry_run)
        if parsed.action == "google_search":
            return self._exec_google_search(parsed, dry_run=dry_run)
        if parsed.action == "open_folder":
            return self._exec_open_folder(parsed, dry_run=dry_run)
        if parsed.action == "list_folder":
            return self._exec_list_folder(parsed)
        if parsed.action == "open_app":
            return self._exec_open_app(parsed, dry_run=dry_run)
        if parsed.action == "create_note":
            return self._exec_create_note(parsed)

        raise ValueError(f"Ação não suportada: {parsed.action}")

    def _exec_open_url(self, cmd: ParsedPCCommand, dry_run: bool) -> dict[str, Any]:
        try:
            safe_url = _validate_safe_url(cmd.target)
        except PCActionPolicyError:
            self.db.log_event(
                "PC_ACTION_BLOCKED",
                target=cmd.target[:180],
                status="blocked",
                details={"action": "open_url", "reason": "unsafe_url_scheme"},
            )
            raise

        if not dry_run:
            self._url_opener(safe_url)

        self.db.log_event(
            "PC_ACTION_EXECUTED",
            target=safe_url,
            status="ok",
            details={"action": "open_url", "dry_run": dry_run, "label": cmd.display_label},
        )
        return {
            "status": "executed" if not dry_run else "dry_run",
            "action": "open_url",
            "label": cmd.display_label,
            "target": safe_url,
            "message": f"Aberto no navegador: {cmd.display_label} ({safe_url})",
        }

    def _exec_google_search(self, cmd: ParsedPCCommand, dry_run: bool) -> dict[str, Any]:
        encoded = urllib.parse.quote_plus(cmd.target)
        url = f"https://www.google.com/search?q={encoded}"
        if not dry_run:
            self._url_opener(url)
        self.db.log_event(
            "PC_ACTION_EXECUTED",
            target=url,
            status="ok",
            details={"action": "google_search", "query": cmd.target, "dry_run": dry_run},
        )
        return {
            "status": "executed" if not dry_run else "dry_run",
            "action": "google_search",
            "label": cmd.display_label,
            "target": url,
            "message": f"Pesquisa aberta no Google para: \"{cmd.target}\"",
        }

    def _exec_open_folder(self, cmd: ParsedPCCommand, dry_run: bool) -> dict[str, Any]:
        try:
            resolved = self._resolve_folder(cmd.target)
        except AuthorizationScopeError as exc:
            self.db.log_event(
                "PC_ACTION_BLOCKED",
                target=cmd.target[:180],
                status="blocked",
                details={"action": "open_folder", "reason": str(exc)},
            )
            raise PCActionPolicyError(str(exc)) from exc

        if not dry_run:
            self._folder_opener(resolved)

        self.db.log_event(
            "PC_ACTION_EXECUTED",
            target=str(resolved),
            status="ok",
            details={"action": "open_folder", "dry_run": dry_run},
        )
        return {
            "status": "executed" if not dry_run else "dry_run",
            "action": "open_folder",
            "label": cmd.display_label,
            "target": str(resolved),
            "message": f"Pasta aberta no sistema: {resolved}",
        }

    def _exec_list_folder(self, cmd: ParsedPCCommand) -> dict[str, Any]:
        try:
            resolved = self._resolve_folder(cmd.target)
        except AuthorizationScopeError as exc:
            self.db.log_event(
                "PC_ACTION_BLOCKED",
                target=cmd.target[:180],
                status="blocked",
                details={"action": "list_folder", "reason": str(exc)},
            )
            raise PCActionPolicyError(str(exc)) from exc

        entries = sorted(resolved.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        items = [
            {"name": p.name, "type": "dir" if p.is_dir() else "file"}
            for p in entries[:40]
        ]
        self.db.log_event(
            "PC_ACTION_EXECUTED",
            target=str(resolved),
            status="ok",
            details={"action": "list_folder", "count": len(items)},
        )
        preview = ", ".join(f"[{i['name']}/]" if i["type"] == "dir" else i["name"] for i in items[:15])
        return {
            "status": "executed",
            "action": "list_folder",
            "label": cmd.display_label,
            "target": str(resolved),
            "items": items,
            "message": f"Pasta {resolved} ({len(entries)} itens): {preview or 'vazia'}",
        }

    def _exec_open_app(self, cmd: ParsedPCCommand, dry_run: bool) -> dict[str, Any]:
        spec = APP_ALLOWLIST.get(cmd.target)
        if spec is None:
            self.db.log_event(
                "PC_ACTION_BLOCKED",
                target=cmd.target[:180],
                status="blocked",
                details={"action": "open_app", "reason": "app_not_in_allowlist"},
            )
            allowed_names = ", ".join(s["label"] for s in APP_ALLOWLIST.values())
            raise PCActionPolicyError(
                f"Aplicativo '{cmd.target}' não está na allowlist segura (Eban). "
                f"Apps permitidos: {allowed_names}."
            )

        sys_name = platform.system().lower()
        candidates = spec.get(sys_name, spec.get("linux", []))
        launch_cmd: list[str] | None = None
        if sys_name == "darwin":
            launch_cmd = list(candidates)
        else:
            for item in candidates:
                if shutil.which(item):
                    launch_cmd = [item]
                    break
            if launch_cmd is None and sys_name == "windows" and candidates:
                # No Windows, calc.exe / notepad.exe / explorer.exe ficam em System32
                launch_cmd = [candidates[0]]

        if not dry_run:
            if not launch_cmd:
                raise ValueError(f"Aplicativo '{spec['label']}' não encontrado no PATH deste computador.")
            self._app_launcher(launch_cmd)

        self.db.log_event(
            "PC_ACTION_EXECUTED",
            target=spec["label"],
            status="ok",
            details={"action": "open_app", "app_key": cmd.target, "dry_run": dry_run},
        )
        return {
            "status": "executed" if not dry_run else "dry_run",
            "action": "open_app",
            "label": cmd.display_label,
            "target": spec["label"],
            "message": f"Aplicativo iniciado: {spec['label']}",
        }

    def _exec_create_note(self, cmd: ParsedPCCommand) -> dict[str, Any]:
        notes_dir = self.knowledge_dir / "notas"
        notes_dir.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        slug = now.strftime("%Y%m%d-%H%M%S")
        note_path = notes_dir / f"nota-mate-masie-{slug}.md"
        markdown = (
            f"# Nota Mate Masie — {now.strftime('%d/%m/%Y %H:%M UTC')}\n\n"
            f"> *\"Mate Masie — O que ouço, eu guardo.\"*\n\n"
            f"{cmd.target}\n"
        )
        note_path.write_text(markdown, encoding="utf-8")
        indexed = self.rag.ingest_bytes(
            source_path=str(note_path),
            title=note_path.name,
            raw=markdown.encode("utf-8"),
            tags=["nota", "mate-masie", "voz"],
            compute_embeddings=False,
        )
        self.db.log_event(
            "PC_ACTION_EXECUTED",
            target=str(note_path),
            status="ok",
            details={"action": "create_note", "chunks": indexed.get("chunks", 0)},
        )
        return {
            "status": "executed",
            "action": "create_note",
            "label": "Nota salva e indexada (Mate Masie)",
            "target": str(note_path),
            "indexed": indexed,
            "message": (
                f"Mate Masie — guardado e indexado no cofre RAG ({indexed.get('chunks', 0)} chunk): "
                f"{note_path.name}"
            ),
        }

    def get_capabilities(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "remote_mode": self.remote_mode,
            "assistant_url": self.assistant_url,
            "sites": [
                {"key": k, "label": label, "url": url}
                for k, (url, label) in SITE_SHORTCUTS.items()
                if k not in {"email", "zap", "abba log"}
            ],
            "folders": ["aegis", "downloads", "documentos", "desktop", "notas"],
            "apps": [{"key": k, "label": v["label"]} for k, v in APP_ALLOWLIST.items()],
        }

    def list_recent_actions(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, event_type, target, status, details_json, created_at
                FROM audit_logs
                WHERE event_type IN ('PC_ACTION_EXECUTED', 'PC_ACTION_BLOCKED')
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            results.append(
                {
                    "id": r["id"],
                    "event_type": r["event_type"],
                    "target": r["target"],
                    "status": r["status"],
                    "details": json.loads(r["details_json"] or "{}"),
                    "created_at": r["created_at"],
                }
            )
        return results

    @staticmethod
    def _default_open_url(url: str) -> bool:
        return bool(webbrowser.open(url, new=2))

    @staticmethod
    def _default_open_folder(path: Path) -> None:
        sys_name = platform.system().lower()
        if sys_name == "windows" and hasattr(os, "startfile"):
            os.startfile(str(path))  # type: ignore[attr-defined]
            return
        if sys_name == "darwin":
            subprocess.Popen(["open", str(path)], shell=False)
            return
        subprocess.Popen(["xdg-open", str(path)], shell=False)

    @staticmethod
    def _default_launch_app(cmd: list[str]) -> None:
        subprocess.Popen(cmd, shell=False)
