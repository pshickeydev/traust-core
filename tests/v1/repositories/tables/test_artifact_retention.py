"""Retention's two reads on the artifact table: the expired imported rows, and what survives."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import Seed, apart
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

engine, uow, seed = table_fixtures.engine, table_fixtures.uow, table_fixtures.seed

KIND = "repo-liveness"


def _imported(seed: Seed, uri: str, kind: str = KIND) -> Artifact:
    return seed.artifact(assessment_id=None, kind=kind, digest=f"sha256:{uri}", uri=uri)


def _held(seed: Seed, uri: str, kind: str = KIND) -> Artifact:
    return seed.artifact(kind=kind, digest=f"sha256:{uri}", uri=uri)


def _midpoint(first, second) -> datetime:
    assert first.created_at is not None and second.created_at is not None
    return first.created_at + (second.created_at - first.created_at) / 2


def test_the_expired_read_is_imported_rows_of_one_kind_oldest_first(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    older = _imported(seed, "artifacts/repo-liveness/older.json")
    apart()
    newer = _imported(seed, "artifacts/repo-liveness/newer.json")
    _imported(seed, "artifacts/insight-builds/other.json", kind="insight-builds")
    _held(seed, "artifacts/repo-liveness/held.json")

    rows = uow.artifacts.list_imported_before(KIND, datetime.now(UTC) + timedelta(days=1), limit=10)

    assert [row.id for row in rows] == [older.id, newer.id]


def test_the_expired_read_stops_at_the_cutoff_and_resumes_after_the_cursor(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    older = _imported(seed, "artifacts/repo-liveness/older.json")
    apart()
    newer = _imported(seed, "artifacts/repo-liveness/newer.json")
    cutoff = _midpoint(older, newer)

    assert [row.id for row in uow.artifacts.list_imported_before(KIND, cutoff, limit=10)] == [
        older.id
    ]
    assert [
        row.id
        for row in uow.artifacts.list_imported_before(
            KIND,
            datetime.now(UTC) + timedelta(days=1),
            limit=10,
            after=(older.created_at, older.id),
        )
    ] == [newer.id]


def test_the_expired_read_pages_by_the_limit(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    first = _imported(seed, "artifacts/repo-liveness/first.json")
    apart()
    second = _imported(seed, "artifacts/repo-liveness/second.json")
    far = datetime.now(UTC) + timedelta(days=1)

    assert [row.id for row in uow.artifacts.list_imported_before(KIND, far, limit=1)] == [first.id]
    assert [
        row.id
        for row in uow.artifacts.list_imported_before(
            KIND, far, limit=1, after=(first.created_at, first.id)
        )
    ] == [second.id]


def test_uris_kept_is_the_rows_retention_would_not_remove(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    expired = _imported(seed, "artifacts/repo-liveness/expired.json")
    apart()
    current = _imported(seed, "artifacts/repo-liveness/current.json")
    held = _held(seed, "artifacts/repo-liveness/held.json")
    _imported(seed, "artifacts/insight-builds/other.json", kind="insight-builds")
    cutoff = _midpoint(expired, current)

    kept = uow.artifacts.uris_kept(KIND, cutoff)

    assert kept == {current.uri, held.uri}
    assert expired.uri not in kept


def test_uris_are_every_rows_location(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    imported = _imported(seed, "artifacts/repo-liveness/imported.json")
    held = _held(seed, "artifacts/security-audit/held.json", kind="security-audit")

    uris = uow.artifacts.uris()

    assert {imported.uri, held.uri} <= uris
    assert imported.digest not in uris  # a digest verifies bytes, it never locates them
    assert "artifacts/repo-liveness/unnamed.json" not in uris


def test_uris_locating_reads_only_the_rows_that_could_locate_the_keys(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    by_key = _imported(seed, "artifacts/repo_liveness/one.json")
    absolute = seed.artifact(
        assessment_id=None, kind=KIND, digest="a" * 64, uri="file:///srv/artifacts/x/two.json"
    )
    _imported(seed, "artifacts/repoXliveness/one.json")  # `_` is never a wildcard
    asked = ["artifacts/repo_liveness/one.json", "artifacts/x/two.json", "artifacts/x/none.json"]

    assert uow.artifacts.uris_locating(asked) == {by_key.uri, absolute.uri}
    assert uow.artifacts.uris_locating([]) == set()


def test_uris_locating_is_one_statement_however_many_keys(
    uow: SqlTraustUnitOfWork, seed: Seed, engine: Engine
) -> None:
    keys = [f"artifacts/x/{n:064x}.json" for n in range(2_000)]
    issued: list[str] = []

    def record(_conn: object, _cursor: object, sql: str, *_: object) -> None:
        issued.append(sql)

    sa.event.listen(engine, "before_cursor_execute", record)
    try:
        uow.artifacts.uris_locating(keys)
    finally:
        sa.event.remove(engine, "before_cursor_execute", record)
    assert len(issued) == 1
