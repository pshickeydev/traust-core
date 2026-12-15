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
    libpq_target,
    postgres_clone,
    postgres_logical_copy,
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
    """A TEMPLATE clone and a logical restore (pg_dump, or the rows loaded by SQL where no
    client is new enough) carry every row, never the database's OID."""
    with contract_db("postgres", tmp_path) as engine:
        identity = _identity(engine)
        with copy(engine) as copied:  # type: ignore[operator]
            cloned = _identity(copied)
    assert cloned != identity
    assert cloned.rsplit(":", 1)[0] == identity.rsplit(":", 1)[0]  # the same cluster


@pytest.mark.integration
def test_no_operator_on_the_search_path_can_pick_another_databases_oid(tmp_path: Path) -> None:
    """A schema ahead of pg_catalog may define its own `=` for names: the lookup still uses
    pg_catalog's, so it never answers another database's OID."""
    with contract_db("postgres", tmp_path) as engine:
        identity = _identity(engine)
        with engine.begin() as connection:
            for statement in (
                "CREATE SCHEMA shadow",
                "CREATE FUNCTION shadow.other(name, name) RETURNS boolean LANGUAGE sql "
                "AS $$ SELECT $1 OPERATOR(pg_catalog.=) 'template1'::name $$",
                "CREATE OPERATOR shadow.= (LEFTARG = name, RIGHTARG = name, "
                "FUNCTION = shadow.other)",
            ):
                connection.exec_driver_sql(statement)
        with engine.connect() as connection:
            connection.exec_driver_sql("SET search_path TO shadow, pg_catalog")
            assert store_identity(connection) == identity


@pytest.mark.integration
def test_a_logical_copy_carries_every_schemas_rows_with_no_privileged_setting(
    tmp_path: Path,
) -> None:
    """The restore case's fallback copies what a dump would (the operations and ledger rows
    too) and asks for nothing a database owner may lack (`session_replication_role`)."""
    issued: list[str] = []

    def record(_conn: object, _cursor: object, sql: str, *_: object) -> None:
        issued.append(sql)

    with contract_db("postgres", tmp_path) as engine:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "INSERT INTO traust_ops.run_batch (kind, period) VALUES ('scan', '2026-12')"
            )
        sa.event.listen(sa.Engine, "before_cursor_execute", record)
        try:
            with postgres_logical_copy(engine) as copied, copied.connect() as connection:
                batches = connection.exec_driver_sql(
                    "SELECT kind, period FROM traust_ops.run_batch"
                ).all()
        finally:
            sa.event.remove(sa.Engine, "before_cursor_execute", record)

    assert [tuple(row) for row in batches] == [("scan", "2026-12")]
    assert not any("session_replication_role" in sql for sql in issued)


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


class _Refused(Exception):
    def __init__(self, sqlstate: str | None) -> None:
        super().__init__("permission denied for function pg_control_system\nDETAIL: driver text")
        self.sqlstate = sqlstate


@pytest.mark.parametrize(
    ("sqlstate", "reason"),
    [
        ("42501", "permission denied (SQLSTATE 42501)"),
        ("0A000", "not supported (SQLSTATE 0A000)"),
        ("XX000", "SQLSTATE XX000"),
        (None, "ProgrammingError"),
    ],
)
def test_a_refused_identity_read_names_a_bounded_reason_never_the_drivers_text(
    sqlstate: str | None, reason: str
) -> None:
    def refused(*_: object) -> None:
        raise sa.exc.ProgrammingError("SELECT", {}, _Refused(sqlstate))

    connection = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"), execute=refused)
    with pytest.raises(ConfigError) as raised:
        store_identity(cast(sa.Connection, connection))

    message = str(raised.value)
    assert message.endswith(f"can't be read: {reason}")
    assert "driver text" not in message and "pg_control_system\n" not in message


def test_a_dump_or_restore_target_carries_its_password_in_the_environment_alone() -> None:
    url = sa.make_url("postgresql+psycopg://traust:s3cret-test@127.0.0.1:5432/source")

    target, env = libpq_target(url)

    assert "s3cret-test" not in target and target.startswith("postgresql://traust@")
    assert target.endswith("/source") and env["PGPASSWORD"] == "s3cret-test"


def test_a_relative_sqlite_path_has_no_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A relative path names whatever file the working directory holds when a connection
    opens, so the store it names can change under a running process."""
    monkeypatch.chdir(tmp_path)
    for url in (
        "sqlite:///relative.db",
        "sqlite:///file:relative.db?uri=true",
        # SQLite decodes only a `file:` filename: this one opens `%2Frelative.db` literally
        sa.engine.URL.create("sqlite", database="%2Frelative.db", query={"uri": "true"}),
    ):
        relative = create_database_engine(url)
        try:
            with pytest.raises(ConfigError, match="relative"):
                _identity(relative)
        finally:
            relative.dispose()


def test_a_relative_path_is_refused_without_entering_the_callers_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The refusal comes before any scope opens, so a caller's pending write stays
    committable."""
    monkeypatch.chdir(tmp_path)
    relative = create_database_engine("sqlite:///relative.db")
    try:
        with SqlTraustUnitOfWork(relative) as uow:
            uow.connection.exec_driver_sql("CREATE TABLE pending (x INTEGER)")
            with pytest.raises(ConfigError, match="relative"), uow.identified():
                pass
            uow.commit()  # never made rollback-only
    finally:
        relative.dispose()


def test_a_path_with_a_control_character_has_no_identity(tmp_path: Path) -> None:
    """A marker never names one (it would be echoed), so the store has none to bind."""
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
    odd = tmp_path / "tab\tname.db"
    shutil.copyfile(tmp_path / "contract.db", odd)
    engine = create_database_engine(f"sqlite:///{odd}")
    try:
        with pytest.raises(ConfigError, match="control character"):
            _identity(engine)
    finally:
        engine.dispose()


def test_a_removed_database_file_stops_the_read_rather_than_falling_back(
    tmp_path: Path,
) -> None:
    """A pooled connection can keep a removed file open: its rows never stand in."""
    from traust_core.v1.errors import RepositoryError
    from traust_core.v1.services.artifact_publishing import ArtifactLane

    with contract_db("sqlite", tmp_path) as engine:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")  # pooled, on the file
        (tmp_path / "contract.db").unlink()
        with pytest.raises(RepositoryError, match="gone"):
            ArtifactLane(SqlTraustUnitOfWork(engine)).identified_uris()
        assert not (tmp_path / "contract.db").exists()  # never recreated empty


def test_the_identity_is_the_file_the_engines_own_connections_open(tmp_path: Path) -> None:
    """An engine whose creator opens another file than its URL names: the identity read never
    swaps in the URL's file; it refuses."""
    import sqlite3

    from traust_core.v1.errors import RepositoryError

    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
    shutil.copyfile(tmp_path / "contract.db", tmp_path / "other.db")
    other = str(tmp_path / "other.db")
    engine = sa.create_engine(
        f"sqlite:///{tmp_path / 'contract.db'}", creator=lambda: sqlite3.connect(other)
    )
    try:
        with (
            pytest.raises(RepositoryError, match="changed"),
            SqlTraustUnitOfWork(engine).identified(),
        ):
            pass
    finally:
        engine.dispose()


def test_a_symlink_loop_at_the_path_is_a_store_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python 3.11 and 3.12 raise RuntimeError for a symlink loop in a strict resolve, 3.13
    OSError: either is a store failure, never a traceback."""
    from traust_core.v1.errors import RepositoryError

    with contract_db("sqlite", tmp_path) as engine:
        resolve = Path.resolve

        def looped(self: Path, strict: bool = False) -> Path:
            if strict and self.name == "contract.db":
                raise RuntimeError(f"Symlink loop from {str(self)!r}")
            return resolve(self, strict=strict)

        monkeypatch.setattr(Path, "resolve", looped)
        with pytest.raises(RepositoryError, match="gone or unreadable"):
            _identity(engine)
