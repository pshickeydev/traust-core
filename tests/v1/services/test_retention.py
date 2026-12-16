"""Artifact retention: a configured kind's expired bytes go, its rows stay, other kinds don't."""

from __future__ import annotations

import importlib
import json
import logging
import os
import shutil
import sqlite3
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import boto3
import pytest
import sqlalchemy as sa
from moto import mock_aws
from sqlalchemy.engine import Engine

from tests.v1.conftest import (
    contract_db,
    postgres_clone,
    postgres_restore,
    postgres_role_without,
)
from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import Seed, apart
from tests.v1.services import test_artifact_publishing as publishing
from traust_core.v1.errors import (
    ConfigError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ValidationError,
)
from traust_core.v1.models.analysis_results import ResultKind
from traust_core.v1.models.artifacts import SecurityAuditArtifact, TriageArtifact
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.repositories import (
    InMemoryObjectStore,
    LocalObjectStore,
    create_database_engine,
)
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects.s3 import S3ObjectStore
from traust_core.v1.repositories.objects.store import ObjectKey, ObjectRef, ObjectStore
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    AssessmentLog,
    Companion,
    PublishSpec,
    PublishSpecs,
    staged_key,
)
from traust_core.v1.services.retention import (
    _CURSOR,
    ORPHAN_GRACE,
    ArtifactRetention,
    IncompletePass,
    OrphanedObjects,
    Orphans,
)

engine, uow, seed = table_fixtures.engine, table_fixtures.uow, table_fixtures.seed
retention_module = importlib.import_module("traust_core.v1.services.retention")
store_module = importlib.import_module("traust_core.v1.repositories.objects.store")

LIVENESS = "repo-liveness"
BUILDS = "insight-builds"
WEEK = timedelta(days=7)


def _document(seed: Seed, store: ObjectStore, uri: str, kind: str, **kw: object) -> Artifact:
    body = f'{{"uri": "{uri}"}}'.encode()
    store.put(ObjectKey.parse(uri), body)
    return seed.artifact(kind=kind, digest=f"sha256:{body.hex()}", uri=uri, **kw)


def _imported(seed: Seed, store: ObjectStore, uri: str, kind: str = LIVENESS) -> Artifact:
    return _document(seed, store, uri, kind, assessment_id=None)


def _retention(
    uow: SqlTraustUnitOfWork,
    store: ObjectStore,
    at: datetime,
    **windows: timedelta,
) -> ArtifactRetention:
    return ArtifactRetention(store, uow, FixedClock(at), windows)


class _CountingStore(InMemoryObjectStore):
    """An in-memory store that counts existence probes: a pass's cost is its probes."""

    def __init__(self) -> None:
        super().__init__()
        self.probes = 0

    def exists(self, key: ObjectKey) -> bool:
        self.probes += 1
        return super().exists(key)


def _after(row: Artifact, by: timedelta) -> datetime:
    assert row.created_at is not None
    return row.created_at + by


def _before(row: Artifact, by: timedelta) -> datetime:
    assert row.created_at is not None
    return row.created_at - by


def test_a_kind_past_its_window_loses_its_bytes_and_keeps_its_rows(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    new = _imported(seed, store, "artifacts/repo-liveness/new.json")

    pruned = _retention(uow, store, _after(new, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    assert pruned is not None and pruned.deleted == 1 and pruned.retained == 0
    assert not store.exists(ObjectKey.parse(old.uri))
    assert store.exists(ObjectKey.parse(new.uri))
    # The row is the tombstone: identity, digest and uri survive a pruned document.
    assert uow.artifacts.get(old.id) == old


def test_a_kind_without_a_window_is_never_pruned(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    store = InMemoryObjectStore()
    build = _imported(seed, store, "artifacts/insight-builds/build.json", kind=BUILDS)
    retention = _retention(uow, store, _after(build, WEEK), **{LIVENESS: WEEK})

    assert retention.prune(BUILDS) is None
    assert store.exists(ObjectKey.parse(build.uri))


def test_the_window_boundary_keeps_a_document_exactly_at_the_cutoff(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    older = _imported(seed, store, "artifacts/repo-liveness/older.json")
    apart()
    edge = _imported(seed, store, "artifacts/repo-liveness/edge.json")
    assert edge.created_at is not None
    # The cutoff is exactly the newer row's publication: it is kept, the older one is not.
    retention = _retention(uow, store, edge.created_at + WEEK, **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(older.uri))
    assert store.exists(ObjectKey.parse(edge.uri))


def test_an_assessment_held_document_is_the_audit_record_and_is_never_pruned(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    held = _document(seed, store, "artifacts/repo-liveness/held.json", LIVENESS)
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")

    pruned = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    # Not a candidate at all: retention walks imported documents, never assessment evidence.
    assert pruned is not None and pruned.deleted == 0 and pruned.retained == 0
    assert store.exists(ObjectKey.parse(held.uri))


def test_bytes_a_surviving_row_still_references_are_retained(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    shared = _imported(seed, store, "artifacts/repo-liveness/shared.json")
    # The same bytes attached to an assessment: pruning them would break that document's door.
    _document(seed, store, "artifacts/repo-liveness/shared.json", LIVENESS)
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")

    pruned = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    assert pruned is not None and pruned.deleted == 0 and pruned.retained == 1
    assert store.exists(ObjectKey.parse(shared.uri))


def test_a_row_whose_uri_is_not_a_store_key_is_counted_and_the_pass_continues(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    # A uri the port cannot address (an adopter's own scheme, a hand-edited row): the pass
    # counts it, never hands it to the store, and keeps going with the rest of the kind.
    seed.artifact(assessment_id=None, kind=LIVENESS, digest="sha256:broken", uri="file:///nope")
    apart()
    good = _imported(seed, store, "artifacts/repo-liveness/good.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")

    pruned = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    assert pruned is not None and pruned.unreadable == 1 and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(good.uri))
    assert store.exists(ObjectKey.parse(newest.uri))


def test_a_store_refusal_stops_the_kind_and_the_next_pass_retries(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Refusing(InMemoryObjectStore):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def delete(self, key: ObjectKey) -> None:
            self.calls += 1
            if self.calls > 1:
                raise RepositoryError(f"delete {key} failed")
            super().delete(key)

    store = Refusing()
    first = _imported(seed, store, "artifacts/repo-liveness/first.json")
    apart()
    second = _imported(seed, store, "artifacts/repo-liveness/second.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")
    retention = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK})

    stopped = retention.prune(LIVENESS)
    assert stopped is not None and stopped.deleted == 1
    assert stopped.stopped == "RepositoryError" and not stopped.complete
    assert store.exists(ObjectKey.parse(second.uri))

    healed = InMemoryObjectStore()
    for row in (first, second, newest):
        healed.put(ObjectKey.parse(row.uri), b"{}")
    assert (
        _retention(uow, healed, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS).deleted
        == 2
    )


def test_a_second_pass_over_the_same_window_deletes_nothing(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")
    retention = _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK})

    assert retention.prune(LIVENESS).deleted == 1
    assert retention.prune(LIVENESS).deleted == 0
    assert not store.exists(ObjectKey.parse(old.uri))


def test_sweep_covers_every_configured_kind_and_nothing_else(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    liveness = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    builds = _imported(seed, store, "artifacts/insight-builds/old.json", kind=BUILDS)
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK, BUILDS: WEEK})

    swept = retention.sweep()

    assert [pruned.kind for pruned in swept.kinds] == [BUILDS, LIVENESS]
    assert [pruned.deleted for pruned in swept.kinds] == [1, 1]
    assert not store.exists(ObjectKey.parse(liveness.uri))
    assert not store.exists(ObjectKey.parse(builds.uri))


def test_the_service_is_a_no_op_with_no_windows(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    store = InMemoryObjectStore()
    row = _imported(seed, store, "artifacts/repo-liveness/row.json")
    retention = _retention(uow, store, datetime.now(UTC) + timedelta(days=3650))

    assert retention.sweep().kinds == ()
    assert store.exists(ObjectKey.parse(row.uri))


def test_a_missing_document_reads_as_not_found_never_as_unverified_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    """The serving door's degradation, at the store: a pruned document's bytes are gone."""
    store = InMemoryObjectStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    newest = _imported(seed, store, "artifacts/repo-liveness/newest.json")
    _retention(uow, store, _after(newest, WEEK), **{LIVENESS: WEEK}).prune(LIVENESS)

    with pytest.raises(NotFoundError):
        store.stat(ObjectKey.parse(old.uri))


def test_a_probe_failure_stops_its_kind_and_the_sweep_keeps_going(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Unreachable(InMemoryObjectStore):
        def __init__(self) -> None:
            super().__init__()
            self.deleted: list[str] = []

        def exists(self, key: ObjectKey) -> bool:
            if key.value.startswith("artifacts/insight-builds/"):
                raise RepositoryError(f"head {key} failed")
            return super().exists(key)

        def delete(self, key: ObjectKey) -> None:
            self.deleted.append(key.value)
            super().delete(key)

    store = Unreachable()
    builds = _imported(seed, store, "artifacts/insight-builds/old.json", kind=BUILDS)
    apart()
    liveness = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK, BUILDS: WEEK})

    swept = retention.sweep()

    assert not swept.complete
    assert [pruned.kind for pruned in swept.kinds] == [BUILDS, LIVENESS]
    assert [pruned.stopped for pruned in swept.kinds] == ["RepositoryError", None]
    assert [pruned.deleted for pruned in swept.kinds] == [0, 1]
    assert store.deleted == [liveness.uri]  # the failed kind's bytes were never touched
    assert builds.uri not in store.deleted


def test_an_absent_store_fails_the_kind_instead_of_pruning_nothing(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Lost(InMemoryObjectStore):
        def ready(self) -> None:
            raise RepositoryError("the artifact volume is not there")

    store = Lost()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.stopped == "RepositoryError" and pruned.deleted == 0
    assert store.exists(ObjectKey.parse(old.uri))  # nothing was pruned on a suspicion


@pytest.mark.parametrize("versioning", [None, "Enabled", "Suspended"])
def test_s3_retention_removes_bytes_only_in_an_unversioned_bucket(
    uow: SqlTraustUnitOfWork, seed: Seed, versioning: str | None
) -> None:
    bucket = "retained-artifacts"
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=bucket)
        if versioning is not None:
            client.put_bucket_versioning(
                Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
            )
        store = S3ObjectStore(bucket, client=client)
        row = _imported(seed, store, "artifacts/repo-liveness/old.json")
        if versioning == "Suspended":
            client.put_bucket_versioning(
                Bucket=bucket, VersioningConfiguration={"Status": "Suspended"}
            )
        sweep_at = _after(row, WEEK + timedelta(seconds=1))
        retention = _retention(uow, store, sweep_at, **{LIVENESS: WEEK})

        swept = retention.sweep(full=True)
        versions = client.list_object_versions(Bucket=bucket, Prefix=row.uri)
        assert not versions.get("DeleteMarkers")
        if versioning is None:
            assert swept.complete and swept.kinds[0].deleted == 1
            assert not versions.get("Versions")
            assert not store.exists(ObjectKey.parse(row.uri))
        else:
            assert not swept.complete and swept.kinds[0].deleted == 0
            assert len(versions["Versions"]) == 1
            assert store.exists(ObjectKey.parse(row.uri))


@pytest.mark.parametrize("failure", ["listing_denied", "versioning_changed"])
def test_s3_retention_does_not_count_failed_reclamation_or_advance(
    uow: SqlTraustUnitOfWork, seed: Seed, failure: str
) -> None:
    bucket = "retained-artifacts"
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=bucket)
        store = S3ObjectStore(bucket, client=client)
        row = _imported(seed, store, "artifacts/repo-liveness/old.json")
        sweep_at = _after(row, WEEK + timedelta(seconds=1))
        retention = _retention(uow, store, sweep_at, **{LIVENESS: WEEK})

        if failure == "listing_denied":
            from botocore.exceptions import ClientError

            def deny_listing(**_: object) -> None:
                raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListObjectsV2")

            client.meta.events.register("before-call.s3.ListObjectsV2", deny_listing)
        else:

            def enable_versioning(**_: object) -> None:
                client.put_bucket_versioning(
                    Bucket=bucket, VersioningConfiguration={"Status": "Enabled"}
                )

            client.meta.events.register("before-call.s3.DeleteObject", enable_versioning)

        swept = retention.sweep()

        assert not swept.complete
        assert swept.kinds[0].deleted == 0
        versions = client.list_object_versions(Bucket=bucket, Prefix=row.uri)
        assert len(versions["Versions"]) == 1
        assert bool(versions.get("DeleteMarkers")) is (failure == "versioning_changed")
        cursor = client.list_object_versions(Bucket=bucket, Prefix=_CURSOR.format(kind=LIVENESS))
        assert not cursor.get("Versions")


def test_a_pass_resumes_where_the_last_one_stopped(uow: SqlTraustUnitOfWork, seed: Seed) -> None:
    """The rows' bytes are gone for good, so a pass must not re-walk them: append-only rows can
    never be marked pruned, which is why the pass leaves a cursor in the store."""
    store = _CountingStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    assert retention.prune(LIVENESS).deleted == 1
    store.probes = 0

    second = retention.prune(LIVENESS)

    assert second is not None and second.deleted == 0
    assert store.probes == 0  # the already-pruned rows are never probed again
    assert not store.exists(ObjectKey.parse(old.uri))


def test_a_full_pass_walks_the_kind_again_from_its_oldest_row(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = _CountingStore()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})
    assert retention.prune(LIVENESS).deleted == 1
    store.put(ObjectKey.parse(old.uri), b"{}")  # a restored volume: the bytes came back

    assert retention.prune(LIVENESS).deleted == 0  # the cursor says this row is done
    assert retention.prune(LIVENESS, full=True).deleted == 1  # --full says do not trust it


def test_an_unreadable_cursor_costs_a_walk_and_nothing_else(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    store = InMemoryObjectStore()
    _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})
    assert retention.prune(LIVENESS).deleted == 1
    store.put(ObjectKey.parse(_CURSOR.format(kind=LIVENESS)), b"not json")

    assert retention.prune(LIVENESS).deleted == 0  # the row is already pruned
    assert retention.prune(LIVENESS, full=True).deleted == 0


def test_protection_is_refreshed_for_each_page(
    uow: SqlTraustUnitOfWork, seed: Seed, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row that a surviving reference claims between two pages is kept: the protected set is
    read per page, not once for the whole pass."""
    store = InMemoryObjectStore()
    first_page = _imported(seed, store, "artifacts/repo-liveness/first.json")
    apart()
    claimed = _imported(seed, store, "artifacts/repo-liveness/claimed.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})
    pages = [[], [claimed.uri]]

    def kept(kind: str, cutoff: datetime) -> set[str]:
        return set(pages.pop(0))

    monkeypatch.setattr(ArtifactRetention, "_kept", staticmethod(kept))
    monkeypatch.setattr(retention_module, "_BATCH", 1)

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.retained == 1
    assert not store.exists(ObjectKey.parse(first_page.uri))
    assert store.exists(ObjectKey.parse(claimed.uri))


def test_a_key_that_escapes_the_store_is_counted_never_deleted(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class Escaping(InMemoryObjectStore):
        blobs = property(lambda self: self._blobs)  # what the store still holds, escaping key too

        def exists(self, key: ObjectKey) -> bool:
            if key.value.endswith("escaped.json"):
                raise ValidationError(f"object key {key} resolves outside the store")
            return super().exists(key)

    store = Escaping()
    escaped = _imported(seed, store, "artifacts/repo-liveness/escaped.json")
    apart()
    good = _imported(seed, store, "artifacts/repo-liveness/good.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.complete and pruned.unreadable == 1
    assert pruned.deleted == 1
    assert ObjectKey.parse(good.uri) not in store.blobs  # the addressable row went
    assert ObjectKey.parse(escaped.uri) in store.blobs  # the escaping row was never touched


def test_a_cursor_that_cannot_be_saved_never_fails_the_pass(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class ReadOnly(InMemoryObjectStore):
        def put(self, key: ObjectKey, data: bytes):
            if key.value.startswith("state/"):
                raise RepositoryError(f"put {key} failed")
            return super().put(key, data)

    store = ReadOnly()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.complete and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(old.uri))


def test_a_cursor_the_store_refuses_costs_a_full_walk_and_never_a_failure(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    class NoCursor(InMemoryObjectStore):
        def stat(self, key: ObjectKey):
            if key.value.startswith("state/"):
                raise RepositoryError(f"stat {key} failed")
            return super().stat(key)

    store = NoCursor()
    old = _imported(seed, store, "artifacts/repo-liveness/old.json")
    apart()
    anchor = _imported(seed, store, "artifacts/repo-liveness/anchor.json")
    retention = _retention(uow, store, _after(anchor, WEEK), **{LIVENESS: WEEK})

    pruned = retention.prune(LIVENESS)

    assert pruned is not None and pruned.complete and pruned.deleted == 1
    assert not store.exists(ObjectKey.parse(old.uri))


# orphaned objects


def _has_memdb() -> bool:
    """Whether this SQLite build ships the memdb VFS (3.36+, and it can be compiled out)."""

    try:
        sqlite3.connect("file:/traust-memdb-probe?vfs=memdb", uri=True).close()
    except sqlite3.Error:
        return False
    return True


DAY = timedelta(days=1)
NOW = datetime(2026, 12, 10, 12, tzinfo=UTC)
OLD = ORPHAN_GRACE + DAY
PATCH = b"+bounded\n"


def _hex(n: int) -> str:
    return f"{n:064x}"


def _age(root: Path, key: ObjectKey, age: timedelta) -> None:
    when = (NOW - age).timestamp()
    os.utime(root / str(key), (when, when))


def _aged(store: LocalObjectStore, root: Path, key: str, age: timedelta) -> ObjectKey:
    stored = ObjectKey.parse(key)
    store.put(stored, key.encode())
    _age(root, stored, age)
    return stored


def _orphans(uow: SqlTraustUnitOfWork, store: ObjectStore) -> OrphanedObjects:
    return OrphanedObjects(store, uow, FixedClock(NOW))


def _bound(uow: SqlTraustUnitOfWork, seed: Seed, store: ObjectStore) -> OrphanedObjects:
    """An orphan pass over a store bound to this database's identity."""
    uow.commit()
    orphans = _orphans(uow, store)
    orphans.bind()
    return orphans


def _marker(store: ObjectStore, identity: object) -> None:
    payload = json.dumps({"identity": str(identity)}).encode()
    store.put(ObjectKey.parse("state/orphans/catalog.json"), payload)


def test_staged_bytes_no_row_names_are_counted_once_past_the_grace_period(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    patch = _aged(store, tmp_path, f"artifacts/remediation/{_hex(2)}-remediation-patch.diff", OLD)
    young = _aged(store, tmp_path, f"artifacts/verification/{_hex(3)}.json", ORPHAN_GRACE - DAY)
    named = _aged(store, tmp_path, f"artifacts/verification/{_hex(4)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(4), uri=str(named))
    kept = [
        _aged(store, tmp_path, f"artifacts/triage/{_hex(5)}-triage.md", OLD),
        _aged(store, tmp_path, f"artifacts/triage/nested/{_hex(6)}.json", OLD),
        _aged(store, tmp_path, "artifacts/triage/hand-placed.json", OLD),
        _aged(store, tmp_path, f"feeds/osv/{_hex(7)}.json", OLD),
        _aged(store, tmp_path, "state/retention/repo-liveness.json", OLD),
    ]

    found = _bound(uow, seed, store).sweep()

    assert (found.listed, found.orphaned, found.young, found.bound) == (7, 2, 1, True)
    assert all(store.exists(key) for key in (orphan, patch, young, named, *kept))  # counted only


def test_bytes_a_row_locates_by_an_absolute_uri_are_kept(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """Contracts let a row locate its bytes absolutely (`file://`, `s3://`): a location ending
    in the staged key still names it, so the bytes are not an orphan."""
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(1), uri=f"file://{tmp_path}/{key}")

    assert _bound(uow, seed, store).sweep().orphaned == 0


def test_a_matching_digest_elsewhere_never_names_a_staged_key(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """A digest verifies the bytes at a row's own location: identical bytes the row doesn't
    locate (left here by a rolled-back upload) are still an orphan."""
    store = LocalObjectStore(tmp_path)
    _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(1), uri=f"s3://bucket/elsewhere/{_hex(1)}.json")

    assert _bound(uow, seed, store).sweep().orphaned == 1


def test_bytes_published_during_the_walk_are_not_counted(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """A row committed while the walk runs names bytes the pass already read as unnamed: the
    candidates are checked against the rows again once the walk is done."""
    key = ObjectKey.parse(f"artifacts/verification/{_hex(1)}.json")

    class PublishedDuringTheWalk(LocalObjectStore):
        def list(self, prefix: str = "") -> Iterator[ObjectKey]:
            for listed in super().list(prefix):
                if listed == key:
                    seed.artifact(kind="verification", digest=_hex(1), uri=str(key))
                    uow.commit()  # a publisher's row, committed mid-walk
                yield listed

    store = PublishedDuringTheWalk(tmp_path)
    _age(tmp_path, store.put(key, b"{}").key, OLD)

    found = _bound(uow, seed, store).sweep()

    assert (found.listed, found.orphaned) == (1, 0)


@pytest.mark.parametrize(
    ("located", "orphaned"),
    [
        ("file://{root}/{key}", 0),  # this store's own location for the key
        ("file://localhost{root}/{key}", 0),
        ("file://LOCALHOST{root}/{key}", 0),  # a URI host is case-insensitive
        ("file://{root}/{encoded}", 0),  # percent-encoded, decoded as a URI path is
        ("file://{root}/elsewhere/{key}", 1),  # the same key under another root
        ("s3://bucket/{key}", 1),  # another store altogether
    ],
)
def test_only_this_stores_own_location_names_a_staged_key(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, located: str, orphaned: int
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    uri = located.format(
        root=tmp_path.resolve(),
        key=key,
        encoded=str(key).replace("verification", "verific%61tion"),
    )
    seed.artifact(kind="verification", digest=_hex(2), uri=uri)

    assert _bound(uow, seed, store).sweep().orphaned == orphaned


def test_an_s3_location_names_its_key_only_in_that_bucket_and_prefix(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket="traust")
        store = S3ObjectStore("traust", client=client, prefix="prod")
        mine = ObjectKey.parse(f"artifacts/verification/{_hex(1)}.json")
        other = ObjectKey.parse(f"artifacts/verification/{_hex(2)}.json")
        for key in (mine, other):
            store.put(key, b"{}")
        seed.artifact(kind="verification", digest=_hex(3), uri=f"s3://traust/prod/{mine}")
        seed.artifact(kind="verification", digest=_hex(4), uri=f"s3://traust/staging/{other}")
        written = store.written_at(mine)
        assert written is not None
        later = OrphanedObjects(store, uow, FixedClock(written + ORPHAN_GRACE + DAY))
        uow.commit()

        assert later.sweep().orphaned == 1  # `other` is located under another prefix


@pytest.mark.parametrize(
    "uri", ["file://[unclosed/artifacts/x/y.json", "s3://[unclosed/artifacts/x/y.json"]
)
def test_a_malformed_location_names_nothing_and_never_stops_the_count(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, uri: str
) -> None:
    store = LocalObjectStore(tmp_path)
    _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(2), uri=uri)

    assert _bound(uow, seed, store).sweep().orphaned == 1


def test_a_location_through_the_configured_symlinked_root_names_its_key(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """The store is configured through a directory symlink and a row's `file://` location
    uses that configured path: it still names the key."""
    real = tmp_path / "real"
    real.mkdir()
    linked = tmp_path / "linked"
    linked.symlink_to(real, target_is_directory=True)
    store = LocalObjectStore(linked)
    key = ObjectKey.parse(f"artifacts/verification/{_hex(1)}.json")
    _age(real, store.put(key, b"{}").key, OLD)
    seed.artifact(kind="verification", digest=_hex(1), uri=f"file://{linked}/{key}")

    assert _bound(uow, seed, store).sweep().orphaned == 0


def test_a_row_published_mid_walk_at_an_encoded_location_is_not_counted(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """The recheck decides by the store's own reading of a location (decoded, query dropped),
    never by matching its raw text."""
    key = ObjectKey.parse(f"artifacts/verification/{_hex(1)}.json")
    encoded = f"file://{tmp_path.resolve()}/{str(key).replace('verification', 'verific%61tion')}"

    class PublishedDuringTheWalk(LocalObjectStore):
        def list(self, prefix: str = "") -> Iterator[ObjectKey]:
            for listed in super().list(prefix):
                if listed == key:
                    seed.artifact(kind="verification", digest=_hex(1), uri=f"{encoded}?v=1")
                    uow.commit()
                yield listed

    store = PublishedDuringTheWalk(tmp_path)
    _age(tmp_path, store.put(key, b"{}").key, OLD)

    assert _bound(uow, seed, store).sweep().orphaned == 0


def test_the_count_reads_the_artifact_rows_once_after_the_walk(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """One read of the rows, after the walk: a row committed during the walk is seen, and no
    recheck reads rows again (however many candidates, however many absolute locations)."""
    store = LocalObjectStore(tmp_path)
    for n in range(3):
        _aged(store, tmp_path, f"artifacts/verification/{_hex(n)}.json", OLD)
    orphans = _bound(uow, seed, store)
    issued: list[str] = []

    def record(_conn: object, _cursor: object, sql: str, *_: object) -> None:
        if "FROM artifact" in sql or "FROM traust.artifact" in sql:
            issued.append(sql)

    sa.event.listen(sa.Engine, "before_cursor_execute", record)
    try:
        assert orphans.sweep().orphaned == 3
    finally:
        sa.event.remove(sa.Engine, "before_cursor_execute", record)
    assert len(issued) == 1


def test_an_unbound_store_is_counted_and_reported_unbound(
    uow: SqlTraustUnitOfWork, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    uow.commit()

    counted = _orphans(uow, store).sweep()

    assert (counted.orphaned, counted.bound) == (1, False)
    assert store.exists(orphan)


def test_every_age_class_is_a_tally_the_count_reports() -> None:
    """The ages unnamed bytes are counted under are a closed set, each one a field of the
    result, so a count can never land under a name the result drops."""
    from traust_core.v1.services.retention import OrphanAge

    assert {age.value for age in OrphanAge} == {"orphaned", "young"}
    assert {age.value for age in OrphanAge} <= set(Orphans.model_fields)


def test_the_orphan_pass_has_no_way_to_delete() -> None:
    """This release counts orphans only: deleting them is a follow-up."""
    import inspect

    assert list(inspect.signature(OrphanedObjects.sweep).parameters) == ["self"]
    assert not {"apply", "delete", "collect"} & set(vars(OrphanedObjects))


def test_a_store_bound_to_another_database_is_refused_until_rebound(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """The store is bound to another database's identity: it is never silently taken over,
    however many of that database's rows this one holds."""
    store = LocalObjectStore(tmp_path)
    original = "postgresql:7301234567890123456:16384"
    _marker(store, original)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(2), uri="artifacts/verification/x.json")
    uow.commit()
    copy = uow.store_identity()
    orphans = _orphans(uow, store)

    with pytest.raises(ConfigError, match=f"bound to catalog {original}"):
        orphans.bind()
    assert not orphans.sweep().bound

    assert orphans.bind(rebind=True) == copy  # the deliberate take-over
    assert orphans.sweep().bound
    assert store.exists(orphan)


def _refused_by(engine: Engine, store: ObjectStore) -> None:
    """A database that isn't the one the store is bound to: no bind, and its count says so."""
    with SqlTraustUnitOfWork(engine) as copy:
        orphans = _orphans(copy, store)
        with pytest.raises(ConfigError, match="the store is bound to catalog"):
            orphans.bind()
        counted = orphans.sweep()
        assert (counted.orphaned, counted.bound) == (1, False)


def test_a_copied_sqlite_file_refuses_the_originals_store_and_the_original_stays_bound(
    tmp_path: Path,
) -> None:
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("sqlite", tmp_path) as engine, SqlTraustUnitOfWork(engine) as uow:
        _orphans(uow, store).bind()
    orphan = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    shutil.copyfile(tmp_path / "contract.db", tmp_path / "restored.db")

    copied = create_database_engine(f"sqlite:///{tmp_path / 'restored.db'}")
    try:
        _refused_by(copied, store)
    finally:
        copied.dispose()
    assert store.exists(orphan)

    reopened = create_database_engine(f"sqlite:///{tmp_path / 'contract.db'}")
    try:
        with SqlTraustUnitOfWork(reopened) as uow:  # the same file: the same database
            assert _orphans(uow, store).sweep().bound
    finally:
        reopened.dispose()
    assert store.exists(orphan)


@pytest.mark.integration
@pytest.mark.parametrize("copy", [postgres_clone, postgres_restore])
def test_a_cloned_or_restored_postgres_store_refuses_the_originals_store(
    tmp_path: Path, copy: Callable[[Engine], AbstractContextManager[Engine]]
) -> None:
    """A TEMPLATE clone and a pg_dump restore carry every row and a new database OID: the
    copy can never bind the original's store."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("postgres", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        orphan = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)

        with copy(engine) as copied:
            _refused_by(copied, store)
        assert store.exists(orphan)

        with SqlTraustUnitOfWork(engine) as uow:
            assert _orphans(uow, store).sweep().bound


@pytest.mark.integration
def test_a_role_that_cannot_read_the_system_identifier_never_binds(
    tmp_path: Path,
) -> None:
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    orphan = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    with (
        contract_db("postgres", tmp_path) as engine,
        postgres_role_without(engine, "pg_catalog.pg_control_system()") as denied,
        SqlTraustUnitOfWork(denied) as uow,
    ):
        orphans = _orphans(uow, store)
        with pytest.raises(ConfigError, match="pg_control_system"):
            orphans.bind()
    assert store.exists(orphan)
    assert not store.exists(ObjectKey.parse("state/orphans/catalog.json"))


def test_a_count_never_judges_by_a_pooled_connection_to_a_replaced_file(tmp_path: Path) -> None:
    """A pooled connection still open on the file a replacement unlinked reads the old rows,
    while the path (so the identity) names the replacement the store is bound to. The count
    reads the identity and the rows together, on a connection opened on the path's file."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    database = tmp_path / "contract.db"
    key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
        shutil.copyfile(database, tmp_path / "replacement.db")
        replacement = create_database_engine(f"sqlite:///{tmp_path / 'replacement.db'}")
        try:
            with SqlTraustUnitOfWork(replacement) as uow:  # only the replacement names the bytes
                Seed(uow).artifact(kind="verification", digest=_hex(1), uri=str(key))
                uow.commit()
        finally:
            replacement.dispose()
        with engine.connect() as connection:  # one pooled connection, on the old file
            connection.exec_driver_sql("SELECT 1")
        (tmp_path / "replacement.db").replace(database)
        orphans = _orphans(SqlTraustUnitOfWork(engine), store)
        orphans.bind(rebind=True)  # the path's identity: the replacement's

        found = orphans.sweep()

    assert (found.orphaned, found.bound) == (0, True)


def test_racing_binds_never_both_win(uow: SqlTraustUnitOfWork, tmp_path: Path) -> None:
    rival = "postgresql:7301234567890123456:16384"  # another database's identity

    class Raced(LocalObjectStore):
        """Another catalog's marker lands between this bind's read and its create."""

        def put_new(self, key: ObjectKey, data: bytes) -> bool:
            _marker(LocalObjectStore(tmp_path), rival)
            return super().put_new(key, data)

    uow.commit()
    orphans = _orphans(uow, Raced(tmp_path))

    with pytest.raises(ConfigError, match="another catalog bound the store first"):
        orphans.bind()
    assert not orphans.sweep().bound


def test_an_unreadable_identity_refuses_a_bind_but_still_counts(
    uow: SqlTraustUnitOfWork, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the whole identity nothing is bound: never a partial one."""
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    uow.commit()
    identity = uow.store_identity()
    _marker(store, identity)  # even a store already bound to it

    def unreadable(self: SqlTraustUnitOfWork) -> str:
        raise ConfigError("the database's identity can't be read: permission denied")

    monkeypatch.setattr(SqlTraustUnitOfWork, "store_identity", unreadable)
    orphans = _orphans(uow, store)

    with pytest.raises(ConfigError, match="permission denied"):
        orphans.bind()
    if uow.connection.dialect.name == "sqlite":
        # no server answers for a SQLite file: without its identity the rows read could be a
        # removed file's (a pooled connection outlives it), so the count stops instead
        with pytest.raises(IncompletePass, match="permission denied"):
            orphans.sweep()
    else:  # the server refused only the identity; its rows are the database's own
        counted = orphans.sweep()
        assert (counted.orphaned, counted.bound) == (1, False)
    assert store.exists(orphan)


def test_the_binding_holds_however_many_rows_the_catalog_gains(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    orphans = _bound(uow, seed, store)
    for n in range(3):
        seed.artifact(kind="verification", digest=_hex(100 + n), uri=f"artifacts/x/{n}.json")
    uow.commit()

    assert orphans.sweep().bound
    assert orphans.bind() == uow.store_identity()


def test_a_store_that_cannot_create_only_is_never_bound(uow: SqlTraustUnitOfWork) -> None:
    class Plain(InMemoryObjectStore):
        def written_at(self, key: ObjectKey) -> datetime | None:
            return NOW

    uow.commit()
    with pytest.raises(ConfigError, match="only where none is"):
        _orphans(uow, Plain()).bind()


@pytest.mark.parametrize(
    "marker",
    [
        b'{"identity": 1}',
        b'{"identity": ""}',
        b"not json",
        b'{"catalog_id": "x"}',
        # not an identity core writes: never echoed into a refusal or a log line
        b'{"identity": "sqlite:1:2:/x\\n[warning] forged"}',
        b'{"identity": "postgresql:1:2\\u001b[2K"}',
        b'{"identity": "anything"}',
        pytest.param(b"[" * 100_000, id="nested-past-the-recursion-limit"),
    ],
)
def test_an_unreadable_binding_stops_the_pass_and_refuses_a_bind(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, marker: bytes
) -> None:
    store = LocalObjectStore(tmp_path)
    store.put(ObjectKey.parse("state/orphans/catalog.json"), marker)
    uow.commit()
    orphans = _orphans(uow, store)

    with pytest.raises(IncompletePass) as stopped:
        orphans.sweep()
    with pytest.raises(RepositoryError, match="binding is unreadable") as refused:
        orphans.bind()

    assert (stopped.value.stopped, stopped.value.found.bound) == ("UnreadableBinding", False)
    assert "forged" not in str(refused.value) and "forged" not in str(stopped.value)
    assert orphans.bind(rebind=True) == uow.store_identity()  # a deliberate rebind repairs it


def _triage_publisher(uow: SqlTraustUnitOfWork, store: ObjectStore) -> ArtifactPublisher:
    return ArtifactPublisher(PublishSpecs(PublishSpec(TriageArtifact)), store, uow)


def test_a_rolled_back_publication_is_what_the_orphan_pass_counts(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    staged = _triage_publisher(uow, store).stage(
        TriageArtifact.parse(publishing.triage_with(publishing.FINDING))
    )
    (written,) = staged.objects
    _age(tmp_path, written.key, OLD)
    assert store.exists(written.key)  # the transaction that would name it never committed

    found = _bound(uow, seed, store).sweep()

    assert found.orphaned == 1 and store.exists(written.key)


def _audit_publisher(uow: SqlTraustUnitOfWork, store: ObjectStore) -> ArtifactPublisher:
    """The security audit spec as Core registers it: the Markdown rendered beside the JSON."""
    rendered = Companion(ResultKind.SECURITY_AUDIT_MD, lambda doc: b"# audit\n")
    spec = PublishSpec(SecurityAuditArtifact, companions=(rendered,))
    return ArtifactPublisher(PublishSpecs(spec), store, uow)


def _audit() -> SecurityAuditArtifact:
    from tests.v1.services.test_assessment_record_findings import finding, report

    return report(finding("AUDIT-1", "src/auth.py", "14"))


def test_a_rolled_back_audit_recordings_markdown_is_counted(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """A recorded audit's Markdown gets a row of its own (beside the JSON), so Markdown bytes
    no row names (a recording that rolled back after staging) are an orphan too."""
    store = LocalObjectStore(tmp_path)
    staged = _audit_publisher(uow, store).stage(_audit())
    markdown = next(o.key for o in staged.objects if str(o.key).endswith("-security-audit.md"))
    for written in staged.objects:
        _age(tmp_path, written.key, OLD)

    found = _bound(uow, seed, store).sweep()

    assert staged_key(str(markdown))
    assert (found.listed, found.orphaned) == (2, 2)  # the JSON and its Markdown


def test_a_recorded_audits_markdown_row_names_its_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    publisher = _audit_publisher(uow, store)
    audit = _audit()
    staged = publisher.stage(audit)
    published = publisher.publish_staged(staged)
    AssessmentLog(uow).add(
        seed.new_assessment(),
        published.artifact_id,
        sha256_hex(audit.payload),
        document=staged.artifact,
        companions=staged.companions,
    )
    for written in staged.objects:
        _age(tmp_path, written.key, OLD)
    markdown = next(o.key for o in staged.objects if str(o.key).endswith("-security-audit.md"))

    found = _bound(uow, seed, store).sweep()

    assert staged_key(str(markdown))
    assert (found.listed, found.orphaned, found.young) == (2, 0, 0)


def test_a_renderer_never_writes_a_recorded_companions_kind() -> None:
    with pytest.raises(ConfigError, match="recorded companion"):
        PublishSpecs(
            PublishSpec(
                TriageArtifact, companions=(Companion(ResultKind.REMEDIATION_PATCH, bytes),)
            )
        )


def test_a_store_that_cannot_tell_write_times_is_refused(uow: SqlTraustUnitOfWork) -> None:
    with pytest.raises(ConfigError, match="when bytes were written"):
        _orphans(uow, InMemoryObjectStore()).sweep()


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads every directory")
def test_a_directory_the_pass_cannot_read_stops_it(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    hidden = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    locked = tmp_path / "artifacts" / "verification"
    orphans = _bound(uow, seed, store)
    locked.chmod(0)
    try:
        with pytest.raises(IncompletePass) as stopped:
            orphans.sweep()
    finally:
        locked.chmod(0o755)

    assert stopped.value.stopped == "RepositoryError"
    assert store.exists(hidden)


def test_an_artifacts_prefix_outside_the_store_stops_the_pass(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    root, outside = tmp_path / "store", tmp_path / "outside"
    root.mkdir()
    (outside / "verification").mkdir(parents=True)
    (outside / "verification" / f"{_hex(1)}.json").write_bytes(b"{}")
    store = LocalObjectStore(root)
    orphans = _bound(uow, seed, store)
    (root / "artifacts").symlink_to(outside, target_is_directory=True)

    with pytest.raises(IncompletePass) as stopped:
        orphans.sweep()

    assert stopped.value.stopped == "ValidationError"
    assert (outside / "verification" / f"{_hex(1)}.json").exists()


def test_local_create_only_writes_whole_bytes_once(tmp_path: Path) -> None:
    store = LocalObjectStore(tmp_path)
    key = ObjectKey.parse("state/orphans/catalog.json")
    assert store.put_new(key, b"first")
    assert not store.put_new(key, b"second")
    assert store.read(key, sha256_hex(b"first")) == b"first"
    assert list(store.list("state")) == [key]  # no temp file left behind


def test_local_write_times_follow_the_last_write_and_a_missing_key_has_none(
    tmp_path: Path,
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, "artifacts/verification/a.json", DAY)
    assert store.written_at(key) == NOW - DAY
    store.put(key, b"again")
    assert store.written_at(key) > NOW - DAY
    assert store.written_at(ObjectKey.parse("artifacts/verification/gone.json")) is None


def test_s3_orphan_pass_reads_write_times_and_counts_only_unnamed_staged_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed
) -> None:
    bucket = "orphaned-artifacts"
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=bucket)
        store = S3ObjectStore(bucket, client=client)
        orphan = ObjectKey.parse(f"artifacts/verification/{_hex(1)}.json")
        named = ObjectKey.parse(f"artifacts/verification/{_hex(2)}.json")
        for key in (orphan, named):
            store.put(key, b"{}")
        seed.artifact(kind="verification", digest=_hex(2), uri=str(named))
        written = store.written_at(orphan)
        assert written is not None and written.tzinfo is not None
        assert store.written_at(ObjectKey.parse("artifacts/verification/gone.json")) is None
        later = OrphanedObjects(store, uow, FixedClock(written + ORPHAN_GRACE + DAY))
        uow.commit()
        later.bind()
        assert not store.put_new(ObjectKey.parse("state/orphans/catalog.json"), b"{}")

        found = later.sweep()

        assert (found.orphaned, found.bound) == (1, True)
        assert store.exists(orphan) and store.exists(named)


def test_a_rebind_replaces_an_unreadable_marker_a_bind_refuses(
    uow: SqlTraustUnitOfWork, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    store.put(ObjectKey.parse("state/orphans/catalog.json"), b"{truncated")
    uow.commit()
    orphans = _orphans(uow, store)

    with pytest.raises(RepositoryError, match="binding is unreadable"):
        orphans.bind()
    assert orphans.bind(rebind=True) == uow.store_identity()
    assert orphans.sweep().bound


def test_a_failed_takeover_is_never_logged_as_done(
    uow: SqlTraustUnitOfWork, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    class Refusing(LocalObjectStore):
        def put(self, key: ObjectKey, data: bytes) -> ObjectRef:
            raise RepositoryError("store unavailable")

    _marker(LocalObjectStore(tmp_path), "postgresql:7301234567890123456:16384")
    uow.commit()
    with caplog.at_level(logging.WARNING), pytest.raises(RepositoryError):
        _orphans(uow, Refusing(tmp_path)).bind(rebind=True)
    assert "re-bound" not in caplog.text


@pytest.mark.parametrize("changes", [1, 2])
def test_a_marker_rewritten_between_its_reads_is_read_again_or_refused(
    uow: SqlTraustUnitOfWork, tmp_path: Path, changes: int
) -> None:
    uow.commit()
    identity = uow.store_identity()
    _marker(LocalObjectStore(tmp_path), identity)
    left = [changes]

    class Rebinding(LocalObjectStore):
        def get(self, ref: ObjectRef) -> bytes:
            if left[0]:
                left[0] -= 1
                raise IntegrityError("digest mismatch")  # rewritten after the stat
            return super().get(ref)

    orphans = _orphans(uow, Rebinding(tmp_path))
    if changes == 1:
        assert orphans.bind() == identity
    else:
        with pytest.raises(RepositoryError, match="changed while read"):
            orphans.bind()


def test_a_fresh_local_store_binds_before_its_first_upload(
    uow: SqlTraustUnitOfWork, tmp_path: Path
) -> None:
    root = tmp_path / "never-written"
    uow.commit()
    orphans = _orphans(uow, LocalObjectStore(root))

    with pytest.raises(IncompletePass) as stopped:
        orphans.sweep()
    # a root never written is indistinguishable from an unmounted volume: the count stops
    # rather than report no orphans, and never creates the store
    assert (stopped.value.stopped, stopped.value.found.bound) == ("RepositoryError", False)
    assert not root.exists()
    assert orphans.bind() == uow.store_identity()


def test_local_create_only_reports_only_a_taken_key_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalObjectStore(tmp_path)
    (tmp_path / "state").write_bytes(b"a file where the directory goes")
    with pytest.raises(RepositoryError, match="create"):
        store.put_new(ObjectKey.parse("state/orphans/catalog.json"), b"{}")

    other = LocalObjectStore(tmp_path / "other")
    key = ObjectKey.parse("state/orphans/catalog.json")
    taken = uuid4()
    (tmp_path / "other" / "state" / "orphans").mkdir(parents=True)
    foreign = tmp_path / "other" / "state" / "orphans" / f".catalog.json.{taken.hex}"
    foreign.write_bytes(b"another writer's temp")
    names = iter([taken, uuid4()])
    monkeypatch.setattr(store_module.uuid, "uuid4", lambda: next(names))

    assert other.put_new(key, b"{}")  # the temp-name collision is retried, not a lost key
    assert foreign.read_bytes() == b"another writer's temp"


def test_s3_create_only_retries_a_conditional_conflict() -> None:
    from botocore.exceptions import ClientError

    def conflict() -> ClientError:
        return ClientError({"Error": {"Code": "ConditionalRequestConflict"}}, "PutObject")

    class Client:
        def __init__(self, conflicts: int) -> None:
            self.conflicts = conflicts

        def list_objects_v2(self, **_: object) -> dict[str, object]:
            return {}

        def put_object(self, **_: object) -> object:
            if self.conflicts:
                self.conflicts -= 1
                raise conflict()
            return {}

    assert S3ObjectStore("b", client=Client(1)).put_new(ObjectKey.parse("a/b"), b"x")  # type: ignore[arg-type]
    with pytest.raises(RepositoryError, match="create"):
        S3ObjectStore("b", client=Client(5)).put_new(ObjectKey.parse("a/b"), b"x")  # type: ignore[arg-type]


def test_a_rebind_never_overwrites_a_marker_it_could_not_read(
    uow: SqlTraustUnitOfWork, tmp_path: Path
) -> None:
    written: list[ObjectKey] = []

    class Denied(LocalObjectStore):
        def get(self, ref: ObjectRef) -> bytes:
            raise RepositoryError("read denied")

        def put(self, key: ObjectKey, data: bytes) -> ObjectRef:
            written.append(key)
            return super().put(key, data)

    _marker(LocalObjectStore(tmp_path), "postgresql:7301234567890123456:16384")
    uow.commit()

    with pytest.raises(RepositoryError, match="read denied"):
        _orphans(uow, Denied(tmp_path)).bind(rebind=True)
    assert written == []


def test_a_denied_marker_probe_stops_the_pass_rather_than_reading_as_unbound(
    uow: SqlTraustUnitOfWork, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalObjectStore(tmp_path)
    _marker(store, "postgresql:7301234567890123456:16384")
    uow.commit()
    stat = Path.stat

    def denied(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self.name == "catalog.json":
            raise PermissionError(13, "Permission denied", str(self))
        return stat(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "stat", denied)

    with pytest.raises(IncompletePass) as stopped:
        _orphans(uow, store).sweep()
    assert stopped.value.stopped == "RepositoryError"


@pytest.mark.parametrize(
    "url",
    [
        "sqlite://",
        "sqlite:///file::memory:?cache=shared&uri=true",
        "sqlite:///file:?uri=true",
        pytest.param(
            "sqlite:///file:/orphan-catalog?vfs=memdb&uri=true",
            marks=pytest.mark.skipif(not _has_memdb(), reason="this SQLite build has no memdb"),
        ),
    ],
)
def test_the_orphan_pass_refuses_an_in_memory_store_and_leaves_its_writes_alone(
    tmp_path: Path, url: str
) -> None:
    """Counting and binding are refused on an in-memory store, before any scope is
    opened: another scope's pending writes survive, and no binding outlives the store."""
    from traust_core.v1.repositories import create_database_engine

    memory = create_database_engine(url)
    store = LocalObjectStore(tmp_path)
    _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    with SqlTraustUnitOfWork(memory) as writer:
        writer.connection.exec_driver_sql("CREATE TABLE pending (x INTEGER)")
        writer.connection.exec_driver_sql("INSERT INTO pending VALUES (1)")
        orphans = _orphans(SqlTraustUnitOfWork(memory), store)
        for attempt in (
            orphans.sweep,
            orphans.bind,
        ):
            with pytest.raises(ConfigError, match="for durable stores"):
                attempt()
        writer.commit()
        if "file:?" not in url:  # a pathless database is private to the writer's connection
            with SqlTraustUnitOfWork(memory) as later:  # while the writer's connection keeps it
                rows = later.connection.exec_driver_sql("SELECT x FROM pending").fetchall()
                assert rows == [(1,)]
    memory.dispose()
    assert not store.exists(ObjectKey.parse("state/orphans/catalog.json"))
