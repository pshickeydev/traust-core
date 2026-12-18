from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID

import pytest

from tests.v1.conftest import lift_append_only_guards
from tests.v1.repositories.tables.conftest import Seed
from tests.v1.rest.assessments.test_records import rows
from tests.v1.rest.conftest import bearer, same_as_in_process
from tests.v1.rest.findings import test_triage_records as triage
from tests.v1.rest.ops.conftest import runner
from traust_core.v1.models.artifacts import TriageArtifact
from traust_core.v1.models.assessment import Assessment
from traust_core.v1.models.findings import Finding, TriageRecordResult
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectKey
from traust_core.v1.repositories.traust.findings.finding import SqlFindingRepository
from traust_core.v1.services.findings import decisions as decisions_service
from traust_core.v1.services.findings.decisions import FindingDecisions
from traust_core.v1.services.findings.identity import EXPOSURE_ALGO

world = triage.world
keys = triage.keys


def record(world: triage.TriageWorld) -> TriageRecordResult:
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert response.status_code == 200, response.text
    return TriageRecordResult.model_validate(response.json())


def path(assessment_id: UUID) -> str:
    return f"/v1/assessments/{assessment_id}/intake"


def expected(world: triage.TriageWorld) -> dict[str, dict[str, str]]:
    return {"findings": {f"f{i + 1:03d}": str(f.id) for i, f in enumerate(world.findings)}}


def test_triage_intake_read_includes_weakness_and_undetermined_rows_without_decisions(
    world: triage.TriageWorld,
) -> None:
    result = record(world)
    assert len(result.decisions) == 2
    before = rows(world.context)
    raw = world.context.services().artifacts.payload(result.artifact_id)
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    assert response.json() == expected(world)
    same_as_in_process(
        response.json(),
        world.context.services().findings.decisions.intake_bindings(result.assessment_id),
    )
    same_as_in_process(
        response.json(), world.context.services().assessment.intake_bindings(result.assessment_id)
    )
    assert rows(world.context) == before
    assert world.context.services().artifacts.payload(result.artifact_id) == raw
    assert world.client.get(path(result.assessment_id)).status_code == 401


def test_all_undetermined_rows_have_native_bindings_even_when_no_decision_was_recorded(
    world: triage.TriageWorld,
) -> None:
    document = json.loads(world.body["payload"])
    for finding in document["findings"]:
        finding.update(verdict="undetermined", kind="weakness", confidence=0, severity=None)
        finding.pop("exclusion_rule", None)
    document["summary"].update(true_positives=0, hardening=0, undetermined=3)
    document["summary"]["by_severity"]["high"] = 0
    world.body = {**world.body, "payload": json.dumps(document)}
    result = record(world)
    assert result.decisions == []
    before = rows(world.context)
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200 and response.json() == expected(world)
    assert rows(world.context) == before


def test_triage_intake_read_requires_digest_verified_artifact_content(
    world: triage.TriageWorld,
) -> None:
    result = record(world)
    metadata = world.context.services().artifacts.metadata(result.artifact_id)
    world.context.object_store.put(ObjectKey.parse(metadata.uri), b"not the recorded triage")
    before = rows(world.context)
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 409, response.text
    assert rows(world.context) == before


def test_triage_row_binding_fails_closed_when_baseline_finding_identity_moved(
    world: triage.TriageWorld,
) -> None:
    result = record(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        uow.findings.update(world.findings[0].model_copy(update={"fingerprint": "f" * 64}))
        uow.commit()
    before = rows(world.context)
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 422, response.text
    assert "didn't report: f001" in response.json()["detail"]
    assert rows(world.context) == before


def _key(name: str) -> str:
    return hashlib.sha256(name.encode()).hexdigest()


def _move(uow: SqlTraustUnitOfWork, finding: Finding, to: str, *, audit: UUID, why: str) -> Finding:
    """`finding` moved onto `to` as Core moves one: its row first, then the `baseline_rewrite`
    recording the move (contracts 0013)."""
    moved = uow.findings.update(finding.model_copy(update={"fingerprint": to}))
    Seed(uow).decision(
        finding,
        reason="baseline_rewrite",
        validity=None,
        actor="machine:traust-core-rebaseline",
        rationale=why,
        from_fingerprint_algo=finding.fingerprint_algo,
        from_fingerprint=finding.fingerprint,
        to_fingerprint_algo=finding.fingerprint_algo,
        to_fingerprint=to,
        move_assessment_id=audit,
        statement_key=f"move-{to}",
    )
    return moved


def move(world: triage.TriageWorld, finding: Finding, to: str, why: str = "rebaseline") -> Finding:
    with SqlTraustUnitOfWork(world.context.database) as uow:
        moved = _move(uow, uow.findings.get(finding.id), to, audit=world.assessment_id, why=why)
        uow.commit()
    return moved


def naming(world: triage.TriageWorld, **fingerprints: str) -> None:
    """The triage document's rows naming these fingerprints (by row id)."""
    document = json.loads(world.body["payload"])
    for row in document["findings"]:
        row["fingerprint"] = fingerprints.get(row["id"], row["fingerprint"])
    world.body = {**world.body, "payload": json.dumps(document)}


def triage_of(world: triage.TriageWorld, result: TriageRecordResult) -> Assessment:
    with SqlTraustUnitOfWork(world.context.database) as uow:
        return uow.assessments.get(result.assessment_id)


def bound(world: triage.TriageWorld, result: TriageRecordResult) -> dict[str, Any]:
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    return response.json()


def clock(uow: SqlTraustUnitOfWork) -> datetime:
    """The database clock now."""
    if uow.connection.dialect.name == "sqlite":
        now = "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
        return datetime.fromisoformat(uow.connection.exec_driver_sql(now).scalar_one())
    return uow.connection.exec_driver_sql("SELECT clock_timestamp()").scalar_one()


def date_moves(world: triage.TriageWorld, at: Callable[[SqlTraustUnitOfWork], datetime]) -> None:
    """Every recorded move re-dated to `at` (a clock set back, or a tie)."""
    with SqlTraustUnitOfWork(world.context.database) as uow:
        lift_append_only_guards(uow.connection, "decision")
        table = uow.decisions.table
        uow.connection.execute(
            table.update().where(table.c.from_fingerprint.is_not(None)).values(created_at=at(uow))
        )
        uow.commit()


def date_admissions(
    world: triage.TriageWorld, at: Callable[[SqlTraustUnitOfWork], datetime]
) -> None:
    """Every occurrence of the triage's audit re-dated to `at` (a clock set back)."""
    with SqlTraustUnitOfWork(world.context.database) as uow:
        lift_append_only_guards(uow.connection, "occurrence")
        table = uow.occurrences.table
        uow.connection.execute(
            table.update()
            .where(table.c.assessment_id == world.assessment_id)
            .values(created_at=at(uow))
        )
        uow.commit()


def waiting(world: triage.TriageWorld) -> int:
    """How many sessions on the test's own database wait on a lock (PostgreSQL)."""
    with world.context.database.connect() as connection:
        count = connection.exec_driver_sql(
            "SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
            "AND datname = current_database()"
        )
        return int(count.scalar_one())


def until_one_waits(world: triage.TriageWorld) -> bool:
    """Whether a session came to wait on a lock within five seconds."""
    deadline = time.monotonic() + 5
    while waiting(world) == 0:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.01)
    return True


@pytest.mark.parametrize(
    "why",
    [
        "rebaseline accepted by a person's answer",
        "distribution example-distro claimed it in a re-audit",  # D37's re-key
    ],
)
def test_a_recorded_triage_keeps_its_finding_after_a_recorded_move(
    world: triage.TriageWorld, why: str
) -> None:
    """A move recorded after the triage (contracts 0013) leaves its verdict on the finding: read
    as of its recording, the finding still held the identity the verdict names."""
    result = record(world)
    moved = move(world, world.findings[0], _key("moved"), why)
    assert bound(world, result) == expected(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        assert uow.findings.get(moved.id).fingerprint == _key("moved")


def test_a_triage_recorded_after_its_finding_moved_binds_through_the_move(
    world: triage.TriageWorld,
) -> None:
    """Prepared before f001's finding moved and recorded after: the verdict names the identity
    the move left, which no other finding has held. It records, and reads back the same."""
    move(world, world.findings[0], _key("moved"))
    result = record(world)
    assert bound(world, result) == expected(world)


def _swap(world: triage.TriageWorld) -> None:
    """f001's finding moves to a new identity, then f002's moves onto the one f001 left."""
    first, second = world.findings[0], world.findings[1]
    move(world, first, _key("elsewhere"))
    move(world, second, first.fingerprint)


def test_a_recorded_triage_keeps_its_findings_after_one_takes_anothers_old_identity(
    world: triage.TriageWorld,
) -> None:
    """Read as of its recording, each verdict names the finding that held its identity then,
    never the finding that took that identity since."""
    result = record(world)
    _swap(world)
    assert bound(world, result) == expected(world)


def test_a_triage_naming_an_identity_two_findings_have_held_is_refused(
    world: triage.TriageWorld,
) -> None:
    """Recorded after one finding took another's old identity, a verdict naming it can't be
    told apart: refused, never written to either finding."""
    _swap(world)
    before = rows(world.context)
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert response.status_code == 422, response.text
    assert "didn't report: f001" in response.json()["detail"]
    assert rows(world.context) == before


def test_a_triage_an_older_core_bound_by_current_identity_still_reads_after_a_swap(
    world: triage.TriageWorld,
) -> None:
    """636f0418: an older Core bound each verdict by the identity its finding held when the
    triage was recorded, even one another finding held before. Read as of its recording, the
    finding holding the identity then wins over the one that left it."""
    _swap(world)
    first, second, third = world.findings
    document = json.loads(world.body["payload"])
    for row, fingerprint in zip(
        document["findings"],
        (_key("elsewhere"), first.fingerprint, third.fingerprint),
        strict=True,
    ):
        row["fingerprint"] = fingerprint
    stored = world.context.object_store.put(
        ObjectKey.parse("triage/older-core.json"), json.dumps(document).encode()
    )
    with SqlTraustUnitOfWork(world.context.database) as uow:
        seed = Seed(uow)
        source = uow.assessments.get(world.assessment_id)
        older = seed.assessment(
            uow.repository_refs.get(source.repository_ref_id),
            kind="triage",
            baseline_assessment_id=source.id,
        )
        seed.artifact(older, digest=stored.sha256, kind="triage", uri=str(stored.key))
        uow.commit()
    response = world.client.get(path(older.id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    assert response.json() == expected(world)
    assert second.id != first.id


def test_a_row_settled_after_a_triage_onto_a_finding_that_held_its_identity_never_unbinds_it(
    world: triage.TriageWorld,
) -> None:
    """Later reviews: f001 names the identity its finding left before the triage, which another
    finding of the repository took since. A held row of the triage's audit settled onto that
    other finding after the triage (its occurrence, then its move) is no finding the triage
    saw, so the verdict keeps its finding."""
    first = world.findings[0]
    with SqlTraustUnitOfWork(world.context.database) as uow:
        seed = Seed(uow)
        _move(uow, first, _key("first moved"), audit=world.assessment_id, why="rebaseline")
        repository = uow.repositories.get(first.repository_id)
        other = seed.finding(repository, fingerprint=_key("other"))
        other = _move(uow, other, first.fingerprint, audit=world.assessment_id, why="rebaseline")
        uow.commit()
    result = record(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        seed = Seed(uow)
        seed.occurrence(other, uow.assessments.get(world.assessment_id))
        _move(uow, other, _key("settled"), audit=world.assessment_id, why="rebaseline")
        uow.commit()
    assert bound(world, result) == expected(world)


def test_a_move_in_the_triages_own_instant_reads_its_from(world: triage.TriageWorld) -> None:
    """A move dated in the triage's own instant (SQLite's millisecond, or PostgreSQL's) reads as
    after it, as a report reads a tied move (owner decision 2026-12-11): the verdict keeps the
    finding that held its identity."""
    result = record(world)
    move(world, world.findings[0], _key("moved"))
    recorded_at = triage_of(world, result).created_at
    assert recorded_at is not None
    date_moves(world, lambda _: recorded_at)
    assert bound(world, result) == expected(world)


def test_a_triage_waits_for_the_clock_to_pass_a_move_just_ahead_of_it(
    world: triage.TriageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A move dated just ahead of the database clock as the triage starts recording: recording
    waits until the clock has passed it, so the move is strictly before the triage and the
    verdict naming its new identity binds, never a tie that reads it the other way."""
    moved = move(world, world.findings[0], _key("moved"))
    naming(world, f001=moved.fingerprint)
    linted = FindingDecisions._triage_lint_clean

    def then_ahead(self: FindingDecisions, *args: Any) -> Any:
        clean = linted(self, *args)
        date_moves(world, lambda uow: clock(uow) + timedelta(milliseconds=200))
        return clean

    monkeypatch.setattr(FindingDecisions, "_triage_lint_clean", then_ahead)
    result = record(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        [recorded] = uow.decisions.list_moves([moved.id])
    recorded_at = triage_of(world, result).created_at
    assert recorded_at is not None and recorded.created_at is not None
    assert recorded_at > recorded.created_at
    assert bound(world, result) == expected(world)


def test_a_move_far_ahead_of_the_clock_refuses_the_triage_storing_nothing(
    world: triage.TriageWorld,
) -> None:
    """A move dated further ahead than the bounded wait (the clock set back): refused at once, to
    retry, with nothing stored."""
    move(world, world.findings[0], _key("moved"))
    date_moves(world, lambda uow: clock(uow) + timedelta(days=1))
    before = rows(world.context)
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert response.status_code == 409, response.text
    assert "behind the newest recorded move" in response.json()["detail"]
    assert rows(world.context) == before


def test_a_clock_set_back_past_a_move_after_the_wait_refuses_the_triage(
    world: triage.TriageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The wait passed, then the clock was set back past a finding's move: the move would be
    dated in or after the triage's instant and read the other way, so recording is refused, to
    retry, storing nothing."""
    move(world, world.findings[0], _key("moved"))
    date_moves(world, lambda uow: clock(uow) + timedelta(days=1))
    monkeypatch.setattr(decisions_service, "wait_past_moves", lambda uow, finding_ids: True)
    before = rows(world.context)
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert response.status_code == 409, response.text
    assert "clock is behind" in response.json()["detail"]
    assert rows(world.context) == before


def test_a_triage_waits_for_the_clock_to_pass_an_admission_just_ahead_of_it(
    world: triage.TriageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """9199df1f: the audit's occurrences dated just ahead of the database clock as the triage
    starts recording (SQLite's millisecond): recording waits until the clock has passed them, so
    each is strictly before the triage and every verdict binds, never a tie read as after."""
    linted = FindingDecisions._triage_lint_clean

    def then_ahead(self: FindingDecisions, *args: Any) -> Any:
        clean = linted(self, *args)
        date_admissions(world, lambda uow: clock(uow) + timedelta(milliseconds=200))
        return clean

    monkeypatch.setattr(FindingDecisions, "_triage_lint_clean", then_ahead)
    result = record(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        admitted = uow.occurrences.list_for_assessment(world.assessment_id)
    recorded_at = triage_of(world, result).created_at
    assert recorded_at is not None
    assert all(o.created_at is not None and o.created_at < recorded_at for o in admitted)
    assert bound(world, result) == expected(world)


def test_an_admission_far_ahead_of_the_clock_refuses_the_triage_storing_nothing(
    world: triage.TriageWorld,
) -> None:
    """The twin: an occurrence dated further ahead than the bounded wait is refused at once."""
    date_admissions(world, lambda uow: clock(uow) + timedelta(days=1))
    before = rows(world.context)
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert response.status_code == 409, response.text
    assert "newest admission" in response.json()["detail"]
    assert rows(world.context) == before


def test_a_row_admitted_while_a_triage_records_is_read_by_it_never_after_it(
    world: triage.TriageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """cc996d41: a settlement admitting a held row of the audit onto another finding, still
    committing as the triage starts (PostgreSQL). That finding once held the identity f001 names
    (which f001's finding left), so the identity is ambiguous: the triage waits for the
    admission, reads it and refuses the verdict, never records one its reading would refuse."""
    if world.context.database.dialect.name != "postgresql":
        pytest.skip("SQLite's write intent keeps every other writer out of the recording")
    first = world.findings[0]
    with SqlTraustUnitOfWork(world.context.database) as uow:
        _move(uow, first, _key("first moved"), audit=world.assessment_id, why="rebaseline")
        repository = uow.repositories.get(first.repository_id)
        other = Seed(uow).finding(repository, fingerprint=first.fingerprint)
        uow.commit()
    admitting, committed = threading.Event(), threading.Event()
    waited: list[bool] = []

    def settle() -> None:
        with ExitStack() as stack:  # rolled back and closed however the settler ends
            stack.callback(committed.set)
            stack.callback(admitting.set)
            settler = stack.enter_context(SqlTraustUnitOfWork(world.context.database))
            settler.assessments.lock_for_admission(world.assessment_id)  # as `accept` does
            Seed(settler).occurrence(other, settler.assessments.get(world.assessment_id))
            _move(settler, other, _key("settled"), audit=world.assessment_id, why="rebaseline")
            admitting.set()
            waited.append(until_one_waits(world))
            settler.commit()

    linted = FindingDecisions._triage_lint_clean

    def while_admitting(self: FindingDecisions, *args: Any) -> Any:
        threading.Thread(target=settle).start()
        assert admitting.wait(10)
        return linted(self, *args)

    monkeypatch.setattr(FindingDecisions, "_triage_lint_clean", while_admitting)
    before = rows(world.context)
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert committed.wait(10)
    assert waited == [True]  # the triage waited for the admission, never ran beside it
    assert response.status_code == 422, response.text
    assert "didn't report: f001" in response.json()["detail"]
    after = rows(world.context)
    assert after["assessment"] == before["assessment"] and after["artifact"] == before["artifact"]


def test_a_move_committed_while_a_triage_records_never_unbinds_it(
    world: triage.TriageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accepted triage: a move of f001's finding dated before the triage, still committing while
    it records (PostgreSQL), is waited for and read, so the saved verdict binds on reading and
    the move stands."""
    if world.context.database.dialect.name != "postgresql":
        pytest.skip("SQLite's write intent keeps every other writer out of the recording")
    first = world.findings[0]
    original = FindingDecisions._triage_assessment
    committed = threading.Event()
    waited: list[bool] = []

    def commit_once_the_triage_waits(stack: ExitStack, mover: SqlTraustUnitOfWork) -> None:
        with stack:  # rolled back and closed however the mover ends
            stack.callback(committed.set)
            waited.append(until_one_waits(world))
            mover.commit()

    def moving_first(self: FindingDecisions, *args: Any) -> Any:
        stack = ExitStack()
        try:
            mover = stack.enter_context(SqlTraustUnitOfWork(world.context.database))
            _move(mover, first, _key("moved"), audit=world.assessment_id, why="rebaseline")
        except BaseException:
            stack.close()
            raise
        threading.Thread(target=commit_once_the_triage_waits, args=(stack, mover)).start()
        return original(self, *args)

    monkeypatch.setattr(FindingDecisions, "_triage_assessment", moving_first)
    result = record(world)
    assert committed.wait(10)
    assert waited == [True]  # the triage waited for the move, never read around it
    assert bound(world, result) == expected(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        assert uow.findings.get(first.id).fingerprint == _key("moved")


def test_reading_a_triage_reads_its_audits_findings_once(
    world: triage.TriageWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The as-of read takes the audit's findings once and resolves from them, never again per
    step."""
    result = record(world)
    move(world, world.findings[0], _key("moved"))
    reads: list[int] = []
    listed = SqlFindingRepository.list_by_ids

    def counted(self: SqlFindingRepository, finding_ids: Any, **kw: Any) -> Any:
        reads.append(len(list(finding_ids)))
        return listed(self, finding_ids, **kw)

    monkeypatch.setattr(SqlFindingRepository, "list_by_ids", counted)
    world.context.services().findings.decisions.intake_bindings(result.assessment_id)
    assert reads == [len(world.findings)]


def test_a_verdict_on_an_advisory_keyed_finding_records_and_binds(
    world: triage.TriageWorld,
) -> None:
    """Decision H: a verdict names an advisory-keyed finding by its `exposure-v1` identity, as
    the prepared item gives it (traust-contracts#234). It records, and the triage reads it
    back on that finding."""
    keyed = world.findings[0].model_copy(update={"fingerprint_algo": EXPOSURE_ALGO})
    with SqlTraustUnitOfWork(world.context.database) as uow:
        uow.findings.update(keyed)
        uow.commit()
    document = json.loads(world.body["payload"])
    document["findings"][0]["fingerprint_algo"] = EXPOSURE_ALGO
    world.body = {**world.body, "payload": json.dumps(document)}
    result = record(world)
    assert keyed.id in {d.finding_id for d in result.decisions}
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    assert response.json() == expected(world)


@pytest.mark.parametrize(
    "fault", ["empty-baseline", "wrong-ref", "missing-baseline", "missing-artifact"]
)
def test_triage_read_requires_original_baseline_scope_and_original_artifact(
    world: triage.TriageWorld, fault: str
) -> None:
    result = record(world)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        seed = Seed(uow)
        source = uow.assessments.get(world.assessment_id)
        original = uow.assessments.get(result.assessment_id)
        baseline = seed.assessment(
            uow.repository_refs.get(source.repository_ref_id) if fault != "wrong-ref" else None
        )
        assessment = seed.assessment(
            uow.repository_refs.get(original.repository_ref_id),
            kind="triage",
            baseline_assessment_id=None if fault == "missing-baseline" else baseline.id,
        )
        if fault != "missing-artifact":
            artifact = uow.artifacts.get(result.artifact_id)
            seed.artifact(assessment, digest=artifact.digest, kind="triage", uri=artifact.uri)
        uow.commit()
    before = rows(world.context)
    response = world.client.get(path(assessment.id), headers=bearer(world.context))
    status = 422 if fault == "empty-baseline" else 404 if fault == "missing-artifact" else 409
    assert response.status_code == status, response.text
    assert rows(world.context) == before


def test_historical_triage_labels_are_read_without_rewriting_legacy_verdict_bytes(
    world: triage.TriageWorld,
) -> None:
    document = json.loads(world.body["payload"])
    document["findings"][0]["verdict"] = "hardening"
    document["findings"][0].pop("kind", None)
    raw = (" \n" + json.dumps(document, ensure_ascii=False, indent=3) + "\n\t").encode("utf-8")
    TriageArtifact.parse(raw)
    stored = world.context.object_store.put(ObjectKey.parse("triage/historical-read.json"), raw)
    with SqlTraustUnitOfWork(world.context.database) as uow:
        seed = Seed(uow)
        source = uow.assessments.get(world.assessment_id)
        assessment = seed.assessment(
            uow.repository_refs.get(source.repository_ref_id),
            kind="triage",
            baseline_assessment_id=source.id,
        )
        artifact = seed.artifact(
            assessment, digest=stored.sha256, kind="triage", uri=str(stored.key)
        )
        uow.commit()
    before = rows(world.context)
    response = world.client.get(path(assessment.id), headers=bearer(world.context))
    assert response.status_code == 200 and response.json() == expected(world)
    assert world.context.services().artifacts.payload(artifact.id) == raw
    assert rows(world.context) == before
