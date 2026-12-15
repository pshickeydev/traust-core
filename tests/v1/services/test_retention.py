"""Artifact retention: a configured kind's expired bytes go, its rows stay, other kinds don't."""

from __future__ import annotations

import importlib
import json
import logging
import os
import shutil
import sqlite3
from collections.abc import Callable
from contextlib import AbstractContextManager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock
from uuid import UUID, uuid4

import boto3
import pytest
from moto import mock_aws
from sqlalchemy.engine import Engine

from tests.v1.conftest import (
    contract_db,
    lift_append_only_guards,
    postgres_clone,
    postgres_restore,
    postgres_role_without,
)
from tests.v1.repositories.tables import conftest as table_fixtures
from tests.v1.repositories.tables.conftest import Seed, apart
from tests.v1.services import test_artifact_publishing as publishing
from tests.v1.services.test_remediation import REPORT as REMEDIATION
from traust_core.v1.errors import (
    ConfigError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ValidationError,
)
from traust_core.v1.models.analysis_results import ResultKind
from traust_core.v1.models.artifacts import RemediationArtifact, TriageArtifact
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
    Companion,
    PublishSpec,
    PublishSpecs,
)
from traust_core.v1.services.retention import (
    _CURSOR,
    ORPHAN_GRACE,
    ArtifactRetention,
    IncompletePass,
    OrphanedObjects,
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
    import sqlite3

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


@pytest.mark.parametrize("apply", [False, True])
def test_staged_bytes_no_row_names_go_once_past_the_grace_period(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, apply: bool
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

    found = _bound(uow, seed, store).sweep(apply=apply)

    assert (found.listed, found.orphaned, found.young) == (7, 2, 1)
    assert found.deleted == (2 if apply else 0)
    assert store.exists(orphan) is not apply and store.exists(patch) is not apply
    assert all(store.exists(key) for key in (young, named, *kept))


def test_bytes_a_row_names_by_digest_from_an_absolute_uri_are_kept(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """Contracts let a row locate its bytes absolutely (`file://`, `s3://`); its digest still
    names the content-addressed key, so the bytes are not an orphan."""
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    seed.artifact(kind="verification", digest=_hex(1), uri=f"file://{tmp_path}/{key}")

    found = _bound(uow, seed, store).sweep(apply=True)

    assert (found.orphaned, found.deleted) == (0, 0)
    assert store.exists(key)


def test_an_unbound_store_is_counted_but_never_swept(
    uow: SqlTraustUnitOfWork, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    uow.commit()
    orphans = _orphans(uow, store)

    counted = orphans.sweep(apply=False)
    with pytest.raises(ConfigError, match="not bound to this catalog's identity"):
        orphans.sweep(apply=True)

    assert (counted.orphaned, counted.bound) == (1, False)
    assert store.exists(orphan)


def test_a_store_bound_to_another_database_is_refused_until_rebound(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    """The store is bound to another database's identity: it is neither swept nor silently
    taken over, however many of that database's rows this one holds."""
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
    with pytest.raises(ConfigError, match="not bound to this catalog's identity"):
        orphans.sweep(apply=True)
    assert store.exists(orphan)

    assert orphans.bind(rebind=True) == copy  # the deliberate take-over
    assert orphans.sweep(apply=True).deleted == 1


def _refused_by(engine: Engine, store: ObjectStore) -> None:
    """A database that isn't the one the store is bound to: no bind, no delete."""
    with SqlTraustUnitOfWork(engine) as copy:
        orphans = _orphans(copy, store)
        with pytest.raises(ConfigError, match="the store is bound to catalog"):
            orphans.bind()
        with pytest.raises(ConfigError, match="not bound to this catalog's identity"):
            orphans.sweep(apply=True)
        assert orphans.sweep(apply=False).orphaned == 1  # counting is still allowed


def test_a_copied_sqlite_file_refuses_the_originals_store_and_the_original_still_sweeps(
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
            assert _orphans(uow, store).sweep(apply=True).deleted == 1
    finally:
        reopened.dispose()
    assert not store.exists(orphan)


def test_a_database_file_replaced_under_a_held_batch_deletes_nothing(tmp_path: Path) -> None:
    """The write lock holds the opened file, not the path: a replacement renamed in while the
    batch holds it is caught by checking the path again just before each delete."""
    root = tmp_path / "objects"
    database = tmp_path / "contract.db"
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
        shutil.copyfile(database, tmp_path / "replacement.db")
        key = _aged(LocalObjectStore(root), root, f"artifacts/verification/{_hex(1)}.json", OLD)
        replacement = create_database_engine(f"sqlite:///{tmp_path / 'replacement.db'}")
        try:
            _insert(replacement, str(key), _hex(1))  # only the replacement names the bytes
        finally:
            replacement.dispose()

        class ReplacedWhileHeld(LocalObjectStore):
            def written_at(self, key: ObjectKey) -> datetime | None:
                if (tmp_path / "replacement.db").exists():  # the batch holds the old file
                    (tmp_path / "replacement.db").replace(database)
                return super().written_at(key)

        store = ReplacedWhileHeld(root)
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        with pytest.raises(IncompletePass, match="database changed during the pass"):
            _orphans(SqlTraustUnitOfWork(engine), store).sweep(apply=True)
    assert store.exists(key)


def test_a_symlink_retargeted_under_a_held_batch_deletes_nothing(tmp_path: Path) -> None:
    """The configured path is a symlink, retargeted to another database while the batch holds
    the first (which stays in place): the path is resolved again before each delete."""
    root = tmp_path / "objects"
    database = tmp_path / "contract.db"
    link = tmp_path / "link.db"
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
        shutil.copyfile(database, tmp_path / "other.db")
        key = _aged(LocalObjectStore(root), root, f"artifacts/verification/{_hex(1)}.json", OLD)
        other = create_database_engine(f"sqlite:///{tmp_path / 'other.db'}")
        try:
            _insert(other, str(key), _hex(1))  # only the other database names the bytes
        finally:
            other.dispose()
    link.symlink_to(database)

    class RetargetedWhileHeld(LocalObjectStore):
        def written_at(self, key: ObjectKey) -> datetime | None:
            if link.resolve() == database.resolve():  # the batch holds the first database
                (tmp_path / "next.db").symlink_to(tmp_path / "other.db")
                (tmp_path / "next.db").replace(link)  # an atomic retarget
            return super().written_at(key)

    store = RetargetedWhileHeld(root)
    linked = create_database_engine(f"sqlite:///{link}")
    try:
        with SqlTraustUnitOfWork(linked) as uow:
            _orphans(uow, store).bind()
        with pytest.raises(IncompletePass, match="database changed during the pass"):
            _orphans(SqlTraustUnitOfWork(linked), store).sweep(apply=True)
    finally:
        linked.dispose()
    assert store.exists(key)


def test_the_pin_checks_follow_the_filename_sqlite_is_handed(tmp_path: Path) -> None:
    """`d/../contract.db` with `d` a directory symlink: SQLAlchemy collapses `..` before SQLite
    opens the file, so the checks must follow that normalized path, never the raw one (which
    walks through `d` and reaches the same database by another entry)."""
    root = tmp_path / "objects"
    real, other = tmp_path / "real.db", tmp_path / "other.db"
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
        shutil.copyfile(tmp_path / "contract.db", real)
        shutil.copyfile(tmp_path / "contract.db", other)
    key = _aged(LocalObjectStore(root), root, f"artifacts/verification/{_hex(1)}.json", OLD)
    others = create_database_engine(f"sqlite:///{other}")
    try:
        _insert(others, str(key), _hex(1))  # only the other database names the bytes
    finally:
        others.dispose()
    (tmp_path / "x" / "y").mkdir(parents=True)
    (tmp_path / "d").symlink_to(tmp_path / "x" / "y", target_is_directory=True)
    (tmp_path / "x" / "store.db").symlink_to(real)  # the raw path's way to the database
    normalized = tmp_path / "store.db"
    normalized.symlink_to(real)  # the way SQLite is handed

    class RetargetedWhileHeld(LocalObjectStore):
        def written_at(self, key: ObjectKey) -> datetime | None:
            if normalized.resolve() == real.resolve():
                (tmp_path / "next.db").symlink_to(other)
                (tmp_path / "next.db").replace(normalized)
            return super().written_at(key)

    store = RetargetedWhileHeld(root)
    configured = create_database_engine(f"sqlite:///{tmp_path / 'd' / '..' / 'store.db'}")
    try:
        with SqlTraustUnitOfWork(configured) as uow:
            _orphans(uow, store).bind()
        with pytest.raises(IncompletePass, match="database changed during the pass"):
            _orphans(SqlTraustUnitOfWork(configured), store).sweep(apply=True)
    finally:
        configured.dispose()
    assert store.exists(key)


def test_a_uri_store_with_an_explicit_vfs_sweeps(tmp_path: Path) -> None:
    """`file:…?vfs=unix` is a durable store: SQLAlchemy hands SQLite the URI with its query,
    and the filename the pin checks stat ends where SQLite's does, at the query."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
    uri = create_database_engine(f"sqlite:///file:{tmp_path / 'contract.db'}?uri=true&vfs=unix")
    try:
        with SqlTraustUnitOfWork(uri) as uow:
            _orphans(uow, store).bind()
        key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
        assert _orphans(SqlTraustUnitOfWork(uri), store).sweep(apply=True).deleted == 1
    finally:
        uri.dispose()
    assert not store.exists(key)


def test_a_database_file_replaced_mid_pass_stops_the_apply(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The pass checked the identity, then the path opens another file: each batch reads its
    rows on its own connection, so it checks that connection's identity under the lock."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    database = tmp_path / "contract.db"
    with contract_db("sqlite", tmp_path) as engine:
        engine.dispose()
        shutil.copyfile(database, tmp_path / "other.db")  # another catalog, without the row
        key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
        with SqlTraustUnitOfWork(engine) as uow:
            Seed(uow).artifact(kind="verification", digest=_hex(1), uri=str(key))
            uow.commit()
            _orphans(uow, store).bind()
        orphans = _orphans(SqlTraustUnitOfWork(engine), store)  # each scope its own connection
        named = orphans._rows.named

        def replaced_then_read() -> set[str]:
            engine.dispose()
            (tmp_path / "other.db").replace(database)  # the path now opens another file
            return named()

        monkeypatch.setattr(orphans._rows, "named", replaced_then_read)

        with pytest.raises(IncompletePass, match="database changed during the pass") as stopped:
            orphans.sweep(apply=True)

    assert stopped.value.found.deleted == 0
    assert store.exists(key)


def _lose(engine: Engine, row: Artifact) -> None:
    """The database back to before `row`: what a restored backup or a recovery to an earlier
    point leaves (rows are append-only, so nothing else removes one)."""
    with SqlTraustUnitOfWork(engine) as uow:
        lift_append_only_guards(uow.connection, "artifact")
        table = uow.artifacts.table
        uow.connection.execute(table.delete().where(table.c.id == row.id))
        uow.commit()


def test_a_database_without_a_row_the_last_pass_saw_is_refused_until_rebound(
    tmp_path: Path,
) -> None:
    """The last row the store's last apply pass saw committed is gone: the database went back
    to an earlier point, so bytes its lost rows named look orphaned. --apply refuses until a
    deliberate --rebind, made once the store is reconciled."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        lost = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
        with SqlTraustUnitOfWork(engine) as uow:
            row = Seed(uow).artifact(kind="verification", digest=_hex(1), uri=str(lost))
            uow.commit()
        with SqlTraustUnitOfWork(engine) as uow:
            assert _orphans(uow, store).sweep(apply=True).deleted == 0  # it saw the row
        _lose(engine, row)

        with SqlTraustUnitOfWork(engine) as uow:
            orphans = _orphans(uow, store)
            with pytest.raises(ConfigError, match="earlier point"):
                orphans.sweep(apply=True)
            assert orphans.sweep(apply=False).orphaned == 1  # counting is still allowed
            orphans.bind()  # an ordinary bind changes nothing
            with pytest.raises(ConfigError, match="earlier point"):
                orphans.sweep(apply=True)
            assert store.exists(lost)

            orphans.bind(rebind=True)
            assert orphans.sweep(apply=True).deleted == 1


def _insert(engine: Engine, uri: str, digest: str, created_at: str | None = None) -> UUID:
    """A row, its creation time set by hand when given (a long transaction's statement time)."""
    row = uuid4()
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "INSERT INTO artifact (id, digest, kind, uri, created_at) VALUES (?, ?, ?, ?, "
            "COALESCE(?, strftime('%Y-%m-%dT%H:%M:%fZ','now')))",
            (str(row), digest, "verification", uri, created_at),
        )
    return row


def _seen(store: ObjectStore) -> str | None:
    return json.loads(store.get(store.stat(ObjectKey.parse("state/orphans/catalog.json")))).get(
        "seen"
    )


def test_the_witness_is_the_last_row_committed_not_the_latest_creation_time(
    tmp_path: Path,
) -> None:
    """A row's creation time is when its statement ran, not when it committed: the witness is
    the row SQLite committed last (rowid order: one writer at a time, rows never deleted)."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    lost = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        _insert(engine, "artifacts/verification/early.json", _hex(2), "2999-01-01T00:00:00.000Z")
        last = _insert(engine, str(lost), _hex(1))
        with SqlTraustUnitOfWork(engine) as uow:
            assert _orphans(uow, store).sweep(apply=True).deleted == 0
        assert _seen(store) == str(last)

        with engine.begin() as connection:  # back to before the last commit
            lift_append_only_guards(connection, "artifact")
            connection.exec_driver_sql("DELETE FROM artifact WHERE id = ?", (str(last),))
        with SqlTraustUnitOfWork(engine) as uow, pytest.raises(ConfigError, match="earlier point"):
            _orphans(uow, store).sweep(apply=True)
    assert store.exists(lost)


def test_an_older_pass_finishing_last_never_moves_the_witness_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        _insert(engine, "artifacts/verification/one.json", _hex(1))
        older = _orphans(SqlTraustUnitOfWork(engine), store)
        named = older._rows.named
        newer: list[UUID] = []

        def a_newer_pass_finishes_meanwhile() -> set[str]:
            newer.append(_insert(engine, "artifacts/verification/two.json", _hex(2)))
            _orphans(SqlTraustUnitOfWork(engine), store).sweep(apply=True)
            return named()

        monkeypatch.setattr(older._rows, "named", a_newer_pass_finishes_meanwhile)
        older.sweep(apply=True)

    assert _seen(store) == str(newer[0])


@pytest.mark.integration
def test_a_postgres_pass_records_no_witness(tmp_path: Path) -> None:
    """PostgreSQL rows carry no commit order (a creation time is the statement's, an id is
    random), so no row can stand for everything a pass saw: none is recorded, and a recovery
    to an earlier point is the operator's to reconcile (README)."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("postgres", tmp_path) as engine, SqlTraustUnitOfWork(engine) as uow:
        Seed(uow).artifact(kind="verification", digest=_hex(1), uri="artifacts/x/1.json")
        uow.commit()
        _orphans(uow, store).bind()
        _orphans(uow, store).sweep(apply=True)
    assert _seen(store) is None


def _stale_pool(tmp_path: Path, engine: Engine, store: LocalObjectStore, key: ObjectKey) -> Path:
    """`engine` keeps one pooled connection on its file, then a replacement naming `key` (which
    the old file doesn't) takes the path; the store is re-bound to the path's identity."""
    database = tmp_path / "contract.db"
    engine.dispose()
    shutil.copyfile(database, tmp_path / "replacement.db")
    replacement = create_database_engine(f"sqlite:///{tmp_path / 'replacement.db'}")
    try:
        _insert(replacement, str(key), _hex(1))
    finally:
        replacement.dispose()
    with engine.connect() as connection:  # one pooled connection, on the old file
        connection.exec_driver_sql("SELECT 1")
    (tmp_path / "replacement.db").replace(database)
    with SqlTraustUnitOfWork(engine) as uow:
        _orphans(uow, store).bind(rebind=True)  # the path's identity: the replacement's
    return database


def test_a_sweep_never_judges_by_a_pooled_connection_to_a_replaced_file(tmp_path: Path) -> None:
    """A pooled connection still open on the file a replacement unlinked reads the old rows
    while the path (so the identity) names the replacement. Each batch opens its own
    connection, on the file the path names, and checks it is the identity the pass bound."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    with contract_db("sqlite", tmp_path) as engine:
        _stale_pool(tmp_path, engine, store, key)
        found = _orphans(SqlTraustUnitOfWork(engine), store).sweep(apply=True)
    assert (found.orphaned, found.deleted) == (0, 0)  # the replacement names the bytes
    assert store.exists(key)


def test_another_writers_lock_never_stands_in_for_the_batch_holding_the_file(
    tmp_path: Path,
) -> None:
    """An unrelated writer holds the replacement's write lock while the pooled connection
    holds the old file: the batch waits for the path's own lock, and gives up, deleting
    nothing."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    with contract_db("sqlite", tmp_path) as engine:
        database = _stale_pool(tmp_path, engine, store, key)
        writer = sqlite3.connect(database, timeout=0, isolation_level=None)
        writer.execute("BEGIN IMMEDIATE")
        try:
            with pytest.raises(IncompletePass):
                _orphans(SqlTraustUnitOfWork(engine), store).sweep(apply=True)
        finally:
            writer.execute("ROLLBACK")
            writer.close()
    assert store.exists(key)


def test_a_restore_after_the_pass_began_stops_the_batch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A backup restored into the same file after the pass checked the witness: the batch
    rechecks it on the connection that decides what to delete."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    database = tmp_path / "contract.db"
    key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        engine.dispose()
        shutil.copyfile(database, tmp_path / "backup.db")
        _insert(engine, str(key), _hex(1))
        with SqlTraustUnitOfWork(engine) as uow:
            assert _orphans(uow, store).sweep(apply=True).deleted == 0  # records the row
        orphans = _orphans(SqlTraustUnitOfWork(engine), store)
        named = orphans._rows.named

        def restored_then_read() -> set[str]:
            engine.dispose()
            shutil.copyfile(tmp_path / "backup.db", database)  # in place: the same inode
            return named()

        monkeypatch.setattr(orphans._rows, "named", restored_then_read)
        with pytest.raises(IncompletePass, match="earlier point"):
            orphans.sweep(apply=True)
    assert store.exists(key)


def test_a_restore_that_loses_a_newer_passs_witness_stops_an_older_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An overlapping pass moved the witness on; a restore then keeps the witness this pass
    started with but loses the newer one. The batch checks the witness the marker holds now."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    database = tmp_path / "contract.db"
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        _insert(engine, "artifacts/verification/one.json", _hex(2))
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).sweep(apply=True)  # the witness: the first row
        key = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
        engine.dispose()
        shutil.copyfile(database, tmp_path / "backup.db")
        older = _orphans(SqlTraustUnitOfWork(engine), store)
        named = older._rows.named

        def a_newer_pass_then_a_restore() -> set[str]:
            _insert(engine, str(key), _hex(1))  # only this row names the bytes
            _orphans(SqlTraustUnitOfWork(engine), store).sweep(apply=True)  # witness moves on
            engine.dispose()
            shutil.copyfile(tmp_path / "backup.db", database)  # keeps the first row only
            return named()

        monkeypatch.setattr(older._rows, "named", a_newer_pass_then_a_restore)
        with pytest.raises(IncompletePass, match="earlier point"):
            older.sweep(apply=True)
    assert store.exists(key)


def test_a_restore_before_the_witness_is_recorded_is_never_masked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A restore after the last batch: recording the witness rechecks the one the marker
    holds, instead of overwriting it with a row from the restored database."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    database = tmp_path / "contract.db"
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        _insert(engine, "artifacts/verification/one.json", _hex(1))
        engine.dispose()
        shutil.copyfile(database, tmp_path / "backup.db")
        _insert(engine, "artifacts/verification/two.json", _hex(2))
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).sweep(apply=True)
        witness = _seen(store)
        orphans = _orphans(SqlTraustUnitOfWork(engine), store)
        exclusive = orphans._rows.bytes_exclusive

        def restored_then_locked(identity: str) -> AbstractContextManager[object]:
            engine.dispose()
            shutil.copyfile(tmp_path / "backup.db", database)  # loses the witness
            return exclusive(identity)

        monkeypatch.setattr(orphans._rows, "bytes_exclusive", restored_then_locked)
        with pytest.raises(IncompletePass, match="earlier point"):
            orphans.sweep(apply=True)
    assert _seen(store) == witness


def test_an_apply_pass_inside_an_open_write_refuses_and_records_nothing(tmp_path: Path) -> None:
    """A pass run inside a caller's uncommitted write would read rows that may roll back:
    the apply refuses before it reads or records anything."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        with SqlTraustUnitOfWork(engine) as uow:
            Seed(uow).artifact(kind="verification", digest=_hex(1), uri="artifacts/x/1.json")
            with pytest.raises(ConfigError, match="open write"):
                _orphans(uow, store).sweep(apply=True)
            uow.rollback()
        assert _seen(store) is None
        with SqlTraustUnitOfWork(engine) as uow:
            assert _orphans(uow, store).sweep(apply=True).deleted == 0  # never disabled


def test_a_sqlite_file_restored_in_place_is_refused_until_rebound(tmp_path: Path) -> None:
    """A backup copied over the live file keeps its path, device and inode, so its identity:
    the row the last pass saw, written after the backup, is what tells it apart."""
    root = tmp_path / "objects"
    store = LocalObjectStore(root)
    database = tmp_path / "contract.db"
    with contract_db("sqlite", tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            _orphans(uow, store).bind()
        engine.dispose()
        shutil.copyfile(database, tmp_path / "backup.db")
        lost = _aged(store, root, f"artifacts/verification/{_hex(1)}.json", OLD)
        with SqlTraustUnitOfWork(engine) as uow:
            Seed(uow).artifact(kind="verification", digest=_hex(1), uri=str(lost))
            uow.commit()
            assert _orphans(uow, store).sweep(apply=True).deleted == 0
        engine.dispose()
        inode = database.stat().st_ino
        shutil.copyfile(tmp_path / "backup.db", database)  # restored in place
        assert database.stat().st_ino == inode

        with SqlTraustUnitOfWork(engine) as uow, pytest.raises(ConfigError, match="earlier point"):
            _orphans(uow, store).sweep(apply=True)
    assert store.exists(lost)


@pytest.mark.integration
@pytest.mark.parametrize("copy", [postgres_clone, postgres_restore])
def test_a_cloned_or_restored_postgres_store_refuses_the_originals_store(
    tmp_path: Path, copy: Callable[[Engine], AbstractContextManager[Engine]]
) -> None:
    """A TEMPLATE clone and a pg_dump restore carry every row and a new database OID: the
    copy's sweep can never delete the original's newer bytes."""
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
            assert _orphans(uow, store).sweep(apply=True).deleted == 1


@pytest.mark.integration
def test_a_role_that_cannot_read_the_system_identifier_never_binds_or_deletes(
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
        with pytest.raises(ConfigError, match="pg_control_system"):
            orphans.sweep(apply=True)
    assert store.exists(orphan)
    assert not store.exists(ObjectKey.parse("state/orphans/catalog.json"))


def test_racing_binds_never_both_win(uow: SqlTraustUnitOfWork, tmp_path: Path) -> None:
    rival = uuid4()

    class Raced(LocalObjectStore):
        """Another catalog's marker lands between this bind's read and its create."""

        def put_new(self, key: ObjectKey, data: bytes) -> bool:
            _marker(LocalObjectStore(tmp_path), rival)
            return super().put_new(key, data)

    uow.commit()
    orphans = _orphans(uow, Raced(tmp_path))

    with pytest.raises(ConfigError, match="another catalog bound the store first"):
        orphans.bind()
    with pytest.raises(ConfigError, match="not bound to this catalog's identity"):
        orphans.sweep(apply=True)


def test_an_unreadable_identity_refuses_a_bind_and_an_apply_but_still_counts(
    uow: SqlTraustUnitOfWork, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the whole identity nothing is bound or deleted: never a partial one."""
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
    with pytest.raises(ConfigError, match="permission denied"):
        orphans.sweep(apply=True)
    counted = orphans.sweep(apply=False)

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

    assert orphans.sweep(apply=True).bound
    assert orphans.bind() == uow.store_identity()


def test_a_store_that_cannot_create_only_is_never_bound(uow: SqlTraustUnitOfWork) -> None:
    class Plain(InMemoryObjectStore):
        def written_at(self, key: ObjectKey) -> datetime | None:
            return NOW

    uow.commit()
    with pytest.raises(ConfigError, match="only where none is"):
        _orphans(uow, Plain()).bind()


@pytest.mark.parametrize(
    "marker", [b'{"identity": 1}', b'{"identity": ""}', b"not json", b'{"catalog_id": "x"}']
)
def test_an_unreadable_binding_stops_the_pass_and_refuses_a_bind(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, marker: bytes
) -> None:
    store = LocalObjectStore(tmp_path)
    store.put(ObjectKey.parse("state/orphans/catalog.json"), marker)
    uow.commit()
    orphans = _orphans(uow, store)

    with pytest.raises(IncompletePass) as stopped:
        orphans.sweep(apply=False)
    with pytest.raises(RepositoryError, match="binding is unreadable"):
        orphans.bind()

    assert (stopped.value.stopped, stopped.value.found.bound) == ("UnreadableBinding", False)


def test_counting_orphans_never_takes_the_bytes_lock(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalObjectStore(tmp_path)
    _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    orphans = _bound(uow, seed, store)
    monkeypatch.setattr(
        orphans._rows, "bytes_exclusive", Mock(side_effect=AssertionError("lock taken"))
    )

    assert orphans.sweep(apply=False).orphaned == 1


def test_a_row_committed_after_the_pass_read_every_uri_keeps_its_bytes(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A staged value published long after staging lands between the pass's read of every uri
    and its batch: the batch rereads under the bytes lock and spares it."""
    store = LocalObjectStore(tmp_path)
    late = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    orphans = _bound(uow, seed, store)
    named = orphans._rows.named

    def then_published() -> set[str]:
        seen = named()
        seed.artifact(kind="verification", digest=_hex(1), uri=str(late))
        uow.commit()  # another writer's row, committed before the batch takes the lock
        return seen

    monkeypatch.setattr(orphans._rows, "named", then_published)

    found = orphans.sweep(apply=True)

    assert (found.orphaned, found.deleted) == (0, 0)
    assert store.exists(late)


def test_bytes_rewritten_since_they_were_listed_are_spared(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)

    class Restaged(LocalObjectStore):
        def written_at(self, key: ObjectKey) -> datetime | None:
            return NOW  # the identical document was staged again after the listing

    found = _bound(uow, seed, Restaged(tmp_path)).sweep(apply=True)

    assert (found.orphaned, found.young, found.deleted) == (0, 1, 0)
    assert store.exists(key)


def _triage_publisher(uow: SqlTraustUnitOfWork, store: ObjectStore) -> ArtifactPublisher:
    return ArtifactPublisher(PublishSpecs(PublishSpec(TriageArtifact)), store, uow)


def test_a_rolled_back_publication_is_what_the_orphan_pass_reclaims(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    staged = _triage_publisher(uow, store).stage(
        TriageArtifact.parse(publishing.triage_with(publishing.FINDING))
    )
    (written,) = staged.objects
    _age(tmp_path, written.key, OLD)
    assert store.exists(written.key)  # the transaction that would name it never committed

    found = _bound(uow, seed, store).sweep(apply=True)

    assert found.deleted == 1 and not store.exists(written.key)


def test_a_staged_value_published_after_its_bytes_were_reclaimed_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    """A writer that comes after the pass finds its bytes gone and admits no row for them."""
    store = LocalObjectStore(tmp_path)
    with SqlTraustUnitOfWork(engine) as setup:
        _bound(setup, Seed(setup), store)
        setup.commit()
    publisher = _triage_publisher(SqlTraustUnitOfWork(engine), store)
    staged = publisher.stage(TriageArtifact.parse(publishing.triage_with(publishing.FINDING)))
    (written,) = staged.objects
    _age(tmp_path, written.key, OLD)
    with SqlTraustUnitOfWork(engine) as unit:
        assert _orphans(unit, store).sweep(apply=True).deleted == 1

    with pytest.raises(IntegrityError, match="its bytes are gone"):
        publisher.publish_staged(staged)

    with SqlTraustUnitOfWork(engine) as unit:
        assert unit.artifacts.names_among([str(written.key)]) == set()
    assert publisher.publish_staged(publisher.stage(staged.artifact)).artifact_id is not None


def test_a_recorded_companion_whose_bytes_were_reclaimed_is_refused(
    engine: Engine, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    publisher = ArtifactPublisher(
        PublishSpecs(PublishSpec(RemediationArtifact)), store, SqlTraustUnitOfWork(engine)
    )
    raw = json.loads(json.dumps(REMEDIATION))
    raw["patch"]["diff_sha256"] = sha256_hex(PATCH)
    doc = RemediationArtifact.parse(json.dumps(raw).encode())
    staged = publisher.stage_companion(doc, ResultKind.REMEDIATION_PATCH, PATCH)
    store.delete(staged.primary.key)

    with pytest.raises(IntegrityError, match="its bytes are gone"):
        publisher.record_companion(staged)

    with SqlTraustUnitOfWork(engine) as unit:
        assert unit.artifacts.names_among([str(staged.primary.key)]) == set()


def test_a_renderer_never_writes_a_recorded_companions_kind() -> None:
    with pytest.raises(ConfigError, match="recorded companion"):
        PublishSpecs(
            PublishSpec(
                TriageArtifact, companions=(Companion(ResultKind.REMEDIATION_PATCH, bytes),)
            )
        )


def test_a_store_that_cannot_tell_write_times_is_refused(uow: SqlTraustUnitOfWork) -> None:
    with pytest.raises(ConfigError, match="when bytes were written"):
        _orphans(uow, InMemoryObjectStore()).sweep(apply=True)


def test_a_store_failure_stops_the_orphan_pass(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path
) -> None:
    store = LocalObjectStore(tmp_path)
    key = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)

    class Refusing(LocalObjectStore):
        def delete(self, key: ObjectKey) -> None:
            raise RepositoryError("store unavailable")

    with pytest.raises(IncompletePass) as stopped:
        _bound(uow, seed, Refusing(tmp_path)).sweep(apply=True)

    found = stopped.value.found
    assert (stopped.value.stopped, found.orphaned, found.deleted) == ("RepositoryError", 1, 0)
    assert store.exists(key)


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
            orphans.sweep(apply=False)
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
        orphans.sweep(apply=False)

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


def test_s3_orphan_pass_reads_write_times_and_deletes_only_unnamed_staged_bytes(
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

        found = later.sweep(apply=True)

        assert (found.orphaned, found.deleted) == (1, 1)
        assert not store.exists(orphan) and store.exists(named)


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
    assert orphans.sweep(apply=False).bound


def test_a_failed_takeover_is_never_logged_as_done(
    uow: SqlTraustUnitOfWork, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    class Refusing(LocalObjectStore):
        def put(self, key: ObjectKey, data: bytes) -> ObjectRef:
            raise RepositoryError("store unavailable")

    _marker(LocalObjectStore(tmp_path), uuid4())
    uow.commit()
    with caplog.at_level(logging.WARNING), pytest.raises(RepositoryError):
        _orphans(uow, Refusing(tmp_path)).bind(rebind=True)
    assert "re-bound" not in caplog.text


def test_an_apply_pass_stops_when_the_store_is_taken_over_mid_pass(
    uow: SqlTraustUnitOfWork, seed: Seed, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalObjectStore(tmp_path)
    orphan = _aged(store, tmp_path, f"artifacts/verification/{_hex(1)}.json", OLD)
    orphans = _bound(uow, seed, store)
    checked = orphans._binding

    def taken_over_after_the_first_check() -> object:
        owner = checked()
        _marker(store, uuid4())  # another catalog's --rebind lands now
        return owner

    monkeypatch.setattr(orphans, "_binding", taken_over_after_the_first_check)

    with pytest.raises(IncompletePass) as stopped:
        orphans.sweep(apply=True)

    assert (stopped.value.stopped, stopped.value.found.deleted) == ("RepositoryError", 0)
    assert store.exists(orphan)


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
        orphans.sweep(apply=False)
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

    _marker(LocalObjectStore(tmp_path), uuid4())
    uow.commit()

    with pytest.raises(RepositoryError, match="read denied"):
        _orphans(uow, Denied(tmp_path)).bind(rebind=True)
    assert written == []


def test_a_denied_marker_probe_stops_the_pass_rather_than_reading_as_unbound(
    uow: SqlTraustUnitOfWork, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = LocalObjectStore(tmp_path)
    _marker(store, uuid4())
    uow.commit()
    stat = Path.stat

    def denied(self: Path, *args: object, **kwargs: object) -> os.stat_result:
        if self.name == "catalog.json":
            raise PermissionError(13, "Permission denied", str(self))
        return stat(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "stat", denied)

    with pytest.raises(IncompletePass) as stopped:
        _orphans(uow, store).sweep(apply=False)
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
    """Counting, binding and sweeping are refused on an in-memory store, before any scope is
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
            lambda: orphans.sweep(apply=False),
            lambda: orphans.sweep(apply=True),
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
