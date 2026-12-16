"""Lifecycle helpers for files referenced by result rows.

The current deployment stores screenshots on a shared local volume. Keeping
path validation and cleanup here gives an object-store backend a single
integration point later.
"""

from __future__ import annotations

from collections.abc import Iterable


def _shot_dir():
    from . import traffic

    return traffic.SHOT_DIR


def delete_screenshots(names: Iterable[str | None]) -> int:
    """Delete named screenshot files, ignoring missing or unsafe paths."""
    root = _shot_dir()
    removed = 0
    for name in {name for name in names if name}:
        if "/" in name or "\\" in name or name in {".", ".."}:
            continue
        path = root / name
        try:
            path.unlink()
        except (FileNotFoundError, IsADirectoryError):
            continue
        removed += 1
    return removed


def cleanup_screenshots_with_prefix(
    prefix: str, *, keep: Iterable[str | None] = ()
) -> int:
    """Remove stale screenshots for one scan/run while preserving live refs."""
    if not prefix or "/" in prefix or "\\" in prefix or ".." in prefix:
        return 0
    root = _shot_dir()
    if not root.exists():
        return 0
    keep_names = {name for name in keep if name}
    removed = 0
    for path in root.glob(f"{prefix}*.png"):
        if path.name in keep_names:
            continue
        try:
            path.unlink()
        except FileNotFoundError:
            continue
        removed += 1
    return removed
