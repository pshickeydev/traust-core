"""Removing what a cache or scratch root holds, read-only trees included (Go's module cache
is 0555): a step the first try can't take is retried once with its parent made writable.
Symlinks are never followed."""

from __future__ import annotations

import stat
from collections.abc import Callable, Iterator
from contextlib import suppress
from pathlib import Path


def real_entries(root: Path, *, symlinks: bool) -> Iterator[Path]:
    """Every real file and directory under `root`, never following a symlink; `symlinks`
    yields the links themselves too, for a caller that removes them."""
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        with suppress(OSError):
            for entry in current.iterdir():
                if entry.is_symlink():
                    if symlinks:
                        yield entry
                    continue
                if entry.is_dir():
                    stack.append(entry)
                yield entry


def forced(path: Path, step: Callable[[], object], *, open_self: bool = False) -> bool:
    """`step` taken on `path`, retried once with its parent made writable (and `path` itself
    opened, for a directory whose own mode blocks it); False when it still fails."""
    try:
        step()
        return True
    except OSError:
        with suppress(OSError):
            parent = path.parent
            parent.chmod(parent.stat().st_mode | stat.S_IWUSR)
            if open_self:
                path.chmod(0o700)
            step()
            return True
        return False


def force_unlink(path: Path) -> bool:
    return forced(path, lambda: path.unlink(missing_ok=True))


def force_rmdir(path: Path) -> bool:
    return forced(path, path.rmdir, open_self=True)
