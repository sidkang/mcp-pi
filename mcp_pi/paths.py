"""Workspace path confinement helpers."""
from __future__ import annotations

from pathlib import Path


class PathEscapeError(ValueError):
    """Raised when a user path would escape the workspace root."""


def workspace_root_path(workspace_root: str) -> Path:
    return Path(workspace_root).resolve()


def resolve_workspace_path(workspace_root: str, user_path: str) -> Path:
    """Resolve ``user_path`` against the workspace and reject escapes.

    Relative paths are joined to the workspace root. Absolute paths are
    accepted only when they resolve inside the workspace. Symlinks are
    resolved; landing outside the root is rejected.
    """
    root = workspace_root_path(workspace_root)
    raw = Path(user_path)
    candidate = raw if raw.is_absolute() else (root / raw)
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise PathEscapeError(f"unable to resolve path: {user_path}") from exc

    if resolved == root:
        return resolved
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise PathEscapeError(f"path escapes workspace root: {user_path}") from exc
    return resolved
