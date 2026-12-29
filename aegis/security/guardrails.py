"""Guardrails éticos e de isolamento (allowlist obrigatória de alvos autorizados)."""

from __future__ import annotations

from pathlib import Path

from aegis.database import VaultDatabase

FORBIDDEN_SYSTEM_PREFIXES = (
    "/etc",
    "/root",
    "/proc",
    "/sys",
    "/dev",
    "/boot",
    "/var/run",
    "/windows",
    "/program files",
    "/program files (x86)",
    "/programdata",
)
FORBIDDEN_SEGMENTS = {".ssh", ".gnupg", ".aws"}


class AuthorizationScopeError(PermissionError):
    """Lançada quando um alvo solicitado viola a allowlist autorizada."""


def resolve_authorized_path(
    raw_target: str,
    allowed_roots: tuple[Path, ...],
    db: VaultDatabase | None = None,
    action: str = "APPSEC_AUDIT",
) -> Path:
    """Valida que `raw_target` existe e permanece estritamente dentro de `allowed_roots`."""
    cleaned = (raw_target or "").strip()
    if not cleaned:
        raise AuthorizationScopeError("Informe um diretório ou arquivo alvo dentro dos diretórios autorizados.")

    candidate = Path(cleaned)
    if not candidate.is_absolute():
        candidate = allowed_roots[0] / candidate

    try:
        resolved = candidate.resolve(strict=True)
    except (FileNotFoundError, OSError) as exc:
        _record_block(db, action, cleaned, "target_not_found")
        raise AuthorizationScopeError(f"Alvo não encontrado: {cleaned}") from exc

    resolved_str = str(resolved)
    posix = resolved.as_posix().lower()
    if len(posix) > 1 and posix[1] == ":":
        posix = posix[2:]  # remove letra de unidade no Windows (C:)
    for forbidden in FORBIDDEN_SYSTEM_PREFIXES:
        if posix == forbidden or posix.startswith(forbidden + "/"):
            _record_block(db, action, resolved_str, "forbidden_system_path")
            raise AuthorizationScopeError("Acesso bloqueado: diretórios críticos do sistema não são alvos válidos.")

    if any(part.lower() in FORBIDDEN_SEGMENTS for part in resolved.parts):
        _record_block(db, action, resolved_str, "forbidden_sensitive_segment")
        raise AuthorizationScopeError("Acesso bloqueado: pastas sensíveis de credenciais pessoais não podem ser lidas.")

    for root in allowed_roots:
        root_resolved = root.resolve()
        try:
            resolved.relative_to(root_resolved)
            return resolved
        except ValueError:
            continue

    _record_block(db, action, resolved_str, "outside_allowed_roots")
    allowed_display = ", ".join(str(r) for r in allowed_roots)
    raise AuthorizationScopeError(
        f"Alvo fora da allowlist autorizada (AEGIS_ALLOWED_AUDIT_ROOTS). "
        f"Alvos permitidos: {allowed_display}"
    )


def _record_block(db: VaultDatabase | None, action: str, target: str, reason: str) -> None:
    if db is not None:
        db.log_event(
            event_type=f"{action}_BLOCKED",
            target=target,
            status="blocked",
            details={"reason": reason},
        )
