"""The Go caches: GOCACHE and GOMODCACHE under one directory, LRU-trimmed before a run."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from pathlib import Path

from traust_core.v1.providers.go_cache import SCRATCH_LIMIT_ENV, GoCache, scratch_cap
from traust_core.v1.providers.process import ProcessRunner

_OLD = 1_500_000_000

# holds the cache root's lock, as a concurrent worker evicting would
_HOLDER = """
import fcntl, sys, time
handle = open(sys.argv[1], "a+")
flock = fcntl.flock(handle, fcntl.LOCK_EX)
print("held", flush=True)
time.sleep(60)
"""


def _file(path: Path, size: int, *, atime: float) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"g" * size)
    os.utime(path, (atime, atime))
    return path


def test_go_builds_and_modules_live_in_one_cache_directory(tmp_path: Path) -> None:
    cache = GoCache(root=tmp_path)
    assert cache.environment() == {
        "GOCACHE": str(tmp_path / "go-build"),
        "GOMODCACHE": str(tmp_path / "go-mod"),
    }


def test_a_run_sees_the_caches_in_its_environment(tmp_path: Path) -> None:
    runner = ProcessRunner([Path(sys.executable).name], go_cache=GoCache(root=tmp_path))
    shown = runner.run(
        [sys.executable, "-c", "import os; print(os.environ['GOCACHE'], os.environ['GOMODCACHE'])"]
    )
    assert shown.stdout.strip() == f"{tmp_path / 'go-build'} {tmp_path / 'go-mod'}".encode()


def test_a_caller_cannot_point_the_caches_elsewhere(tmp_path: Path) -> None:
    runner = ProcessRunner([Path(sys.executable).name], go_cache=GoCache(root=tmp_path))
    own = runner.run(
        [sys.executable, "-c", "import os; print(os.environ['GOCACHE'])"],
        env={"GOCACHE": "/elsewhere"},
    )
    assert own.stdout.strip() == str(tmp_path / "go-build").encode()


def test_the_cache_is_trimmed_to_the_cap_before_a_run_oldest_first(tmp_path: Path) -> None:
    old = _file(tmp_path / "go-build" / "00" / "a", 500, atime=_OLD)
    fresh = _file(tmp_path / "go-build" / "00" / "b", 400, atime=_OLD + 10_000)
    runner = ProcessRunner(
        [Path(sys.executable).name],
        go_cache=GoCache(root=tmp_path, max_bytes=600),
    )
    ran = runner.run([sys.executable, "-c", "print('ran')"])
    assert ran.returncode == 0
    assert not old.exists()  # the oldest went first
    assert fresh.is_file()
    total = sum(p.stat().st_size for p in tmp_path.rglob("*") if p.is_file())
    assert total <= 600


def test_a_cache_under_the_cap_keeps_everything(tmp_path: Path) -> None:
    kept = _file(tmp_path / "go-build" / "00" / "a", 100, atime=_OLD)
    GoCache(root=tmp_path, max_bytes=600).evict()
    assert kept.is_file()


def test_empty_directories_left_by_eviction_are_pruned(tmp_path: Path) -> None:
    _file(tmp_path / "go-build" / "00" / "a", 500, atime=_OLD)
    GoCache(root=tmp_path, max_bytes=100).evict()
    assert not (tmp_path / "go-build").exists()
    assert (tmp_path / ".lock").is_file()  # the eviction guard itself stays


def test_read_only_module_cache_entries_are_still_evicted(tmp_path: Path) -> None:
    # Go's module cache is deliberately read-only (0555 dirs, 0444 files); the eviction
    # must not die on it, nor wedge every later run
    sealed_dir = tmp_path / "go-mod" / "extract-locked"
    sealed = _file(sealed_dir / "module.gobak", 500, atime=_OLD)
    sealed.chmod(0o444)
    sealed_dir.chmod(0o555)
    GoCache(root=tmp_path, max_bytes=100).evict()
    assert not sealed.exists()
    assert not sealed_dir.exists()


def test_entries_touched_in_the_last_half_hour_are_never_evicted(tmp_path: Path, caplog) -> None:
    ancient = _file(tmp_path / "go-build" / "00" / "a", 900, atime=_OLD)
    recent = _file(tmp_path / "go-build" / "00" / "b", 900, atime=time.time())
    with caplog.at_level(logging.WARNING, logger="traust_core.v1.providers.go_cache"):
        GoCache(root=tmp_path, max_bytes=100).evict()
    assert not ancient.exists()  # the oldest went and it was enough
    assert recent.is_file()  # a build running now never loses its cache
    assert "over its cap" in caplog.text


def test_eviction_waits_while_another_process_holds_the_cache(tmp_path: Path) -> None:
    ancient = _file(tmp_path / "go-build" / "00" / "a", 900, atime=_OLD)
    cache = GoCache(root=tmp_path, max_bytes=100)
    holder = subprocess.Popen(
        [sys.executable, "-c", _HOLDER, str(tmp_path / ".lock")],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert holder.stdout is not None
    assert holder.stdout.readline().strip() == "held"
    try:
        cache.evict()  # never raises, never trims under another's lock
        assert ancient.is_file()
    finally:
        holder.kill()
        holder.wait()
    cache.evict()
    assert not ancient.exists()


def test_a_planted_directory_symlink_is_never_followed_or_counted(tmp_path: Path) -> None:
    # rglob follows directory symlinks on this Python: the walk must never descend into a
    # planted link, count what it holds, or remove anything outside the cache root
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    hostage = _file(outside / "sub" / "big", 500, atime=_OLD)
    root = tmp_path / "cache"
    (root / "go-build").mkdir(parents=True)
    (root / "go-build" / "escape").symlink_to(outside, target_is_directory=True)
    _file(root / "go-build" / "real", 500, atime=_OLD)
    GoCache(root=root, max_bytes=100).evict()
    assert hostage.is_file()  # outside the root: never counted, never evicted
    assert not (root / "go-build" / "real").exists()  # inside: evicted
    assert (root / "go-build" / "escape").is_symlink()  # skipped entirely, kept


def test_a_planted_cache_root_is_refused_loudly(tmp_path: Path, caplog) -> None:
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "victim").write_text("never manage files we did not create" + chr(10))
    root = tmp_path / "traust-go-cache-planted"
    root.symlink_to(planted, target_is_directory=True)
    with caplog.at_level(logging.WARNING, logger="traust_core.v1.providers.go_cache"):
        cache = GoCache(root=root)
    assert cache.environment() == {}  # tools fall back to Go's own default cache
    assert caplog.text.strip()
    assert (planted / "victim").is_file()
    assert (planted / ".lock").exists() is False


def test_the_cache_root_is_created_private(tmp_path: Path) -> None:
    GoCache(root=tmp_path / "shared")
    assert (tmp_path / "shared").stat().st_mode & 0o777 == 0o700


def test_the_cap_is_half_the_scratch_the_pod_states_else_the_default() -> None:
    """M1: a 10Gi scratch held an 8GiB cache plus checkouts and the pod was evicted; the cap
    now leaves the checkouts their half of whatever limit the pod states."""
    ten_gi = str(10 << 30)
    assert scratch_cap({SCRATCH_LIMIT_ENV: ten_gi}) == 5 << 30
    assert scratch_cap({}) == scratch_cap({SCRATCH_LIMIT_ENV: "not-bytes"}) == 8 << 30
    assert scratch_cap({SCRATCH_LIMIT_ENV: "0"}) == 8 << 30  # a stated zero is no limit


def test_an_extracted_module_is_evicted_whole_never_in_part(tmp_path: Path) -> None:
    """Go trusts an extracted module directory as complete: evicting some of its files would
    break every later run against it, so the module goes whole (even when part would meet
    the cap) and a module touched lately stays whole."""
    mod = tmp_path / "go-mod" / "example.com" / "lib@v1.0.0"
    old_a = _file(mod / "a.go", 300, atime=_OLD)
    old_b = _file(mod / "sub" / "b.go", 300, atime=_OLD + 1)
    live = tmp_path / "go-mod" / "example.com" / "live@v2.0.0"
    live_a = _file(live / "a.go", 300, atime=_OLD)
    _file(live / "b.go", 10, atime=time.time())  # read by a build running now
    GoCache(root=tmp_path, max_bytes=700).evict()
    assert not mod.exists() and not old_a.exists() and not old_b.exists()
    assert live_a.is_file()  # one fresh file shields its whole module
    assert not any(p.name.startswith(".evicting-") for p in tmp_path.rglob("*"))


def test_an_interrupted_eviction_leaves_only_a_tombstone_the_next_trim_removes(
    tmp_path: Path,
) -> None:
    tomb = tmp_path / "go-mod" / "example.com" / ".evicting-lib@v1.0.0"
    _file(tomb / "a.go", 10, atime=time.time())  # however fresh: Go never reads it
    GoCache(root=tmp_path, max_bytes=1 << 30).evict()
    assert not tomb.exists()


def test_a_leftover_tombstone_never_passes_for_the_live_modules_eviction(tmp_path: Path) -> None:
    """Qodo #588: a cut eviction's tombstone (empty dirs) and the module Go re-extracted under
    the same name - the tombstone goes first, then the live module really goes."""
    parent = tmp_path / "go-mod" / "example.com"
    (parent / ".evicting-lib@v1.0.0" / "sub").mkdir(parents=True)
    live = _file(parent / "lib@v1.0.0" / "a.go", 600, atime=_OLD)
    GoCache(root=tmp_path, max_bytes=100).evict()
    assert not live.exists() and not (parent / "lib@v1.0.0").exists()
    assert not any(p.name.startswith(".evicting-") for p in tmp_path.rglob("*"))
