"""The store's identity, read from the database engine: a copy is a new store, a reopen is not.

PostgreSQL: the cluster's `system_identifier` and the database's OID together (a fresh
cluster's first database usually has OID 16384, so the OID alone repeats). SQLite: the main
database file's resolved path, device and inode. Either value unreadable is a refusal, never a
partial identity.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
import sqlalchemy as sa

from tests.v1.conftest import (
    contract_db,
    postgres_clone,
    postgres_restore,
    postgres_role_without,
)
from traust_core.v1.errors import ConfigError
from traust_core.v1.repositories import create_database_engine
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.sql import store_identity


def _identity(engine: sa.Engine) -> str:
    with SqlTraustUnitOfWork(engine) as uow:
        return uow.store_identity()


def test_a_sqlite_store_is_its_file_reopened_however_it_is_named(tmp_path: Path) -> None:
    with contract_db("sqlite", tmp_path) as engine:
        identity = _identity(engine)
    file = (tmp_path / "contract.db").resolve()
    stat = file.stat()
    assert identity == f"sqlite:{stat.st_dev}:{stat.st_ino}:{file}"

    (tmp_path / "link.db").symlink_to(file)
    for url in (f"sqlite:///{file}", f"sqlite:///{tmp_path / 'link.db'}"):
        reopened = create_database_engine(url)
        try:
            assert _identity(reopened) == identity
        finally:
            reopened.dispose()


def test_a_copied_sqlite_file_is_a_new_store(tmp_path: Path) -> None:
    with contract_db("sqlite", tmp_path) as engine:
        identity = _identity(engine)
    copy = tmp_path / "restored.db"
    shutil.copyfile(tmp_path / "contract.db", copy)
    copied = create_database_engine(f"sqlite:///{copy}")
    try:
        assert _identity(copied) != identity
    finally:
        copied.dispose()


def test_an_in_memory_sqlite_store_has_no_identity() -> None:
    memory = create_database_engine("sqlite://")
    try:
        with pytest.raises(ConfigError, match="no identity"):
            _identity(memory)
    finally:
        memory.dispose()


@pytest.mark.integration
def test_a_postgres_store_is_its_cluster_and_database(tmp_path: Path) -> None:
    with contract_db("postgres", tmp_path) as engine:
        with engine.connect() as connection:
            sysid, oid = connection.execute(
                sa.text(
                    "SELECT (SELECT system_identifier FROM pg_control_system()), "
                    "(SELECT oid FROM pg_database WHERE datname = current_database())"
                )
            ).one()
        assert _identity(engine) == f"postgresql:{sysid}:{oid}"
        reopened = create_database_engine(engine.url)
        try:
            assert _identity(reopened) == _identity(engine)
        finally:
            reopened.dispose()


@pytest.mark.integration
@pytest.mark.parametrize("copy", [postgres_clone, postgres_restore])
def test_a_cloned_or_restored_postgres_store_is_a_new_store(tmp_path: Path, copy: object) -> None:
    """A TEMPLATE clone and a pg_dump restore copy every row, never the database's OID."""
    with contract_db("postgres", tmp_path) as engine:
        identity = _identity(engine)
        with copy(engine) as copied:  # type: ignore[operator]
            cloned = _identity(copied)
    assert cloned != identity
    assert cloned.rsplit(":", 1)[0] == identity.rsplit(":", 1)[0]  # the same cluster


@pytest.mark.integration
def test_a_role_that_cannot_read_the_system_identifier_is_refused(tmp_path: Path) -> None:
    with (
        contract_db("postgres", tmp_path) as engine,
        postgres_role_without(engine, "pg_catalog.pg_control_system()") as denied,
        pytest.raises(ConfigError, match="pg_control_system"),
    ):
        _identity(denied)


@pytest.mark.parametrize("row", [(None, 16384), (7301234567890123456, None), (None, None)])
def test_a_postgres_identity_with_either_half_missing_is_refused(row: tuple[object, ...]) -> None:
    """A managed platform may answer NULL for either value: never a partial identity."""
    connection = SimpleNamespace(
        dialect=SimpleNamespace(name="postgresql"),
        execute=lambda *_: SimpleNamespace(one=lambda: row),
    )
    with pytest.raises(ConfigError, match="partial identity"):
        store_identity(cast(sa.Connection, connection))
