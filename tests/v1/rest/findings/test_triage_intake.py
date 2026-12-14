from __future__ import annotations

import json
from uuid import UUID

import pytest

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.rest.assessments.test_records import rows
from tests.v1.rest.conftest import bearer, same_as_in_process
from tests.v1.rest.findings import test_triage_records as triage
from tests.v1.rest.ops.conftest import runner
from traust_core.v1.models.artifacts import TriageArtifact
from traust_core.v1.models.findings import TriageRecordResult
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectKey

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


def test_triage_row_binding_follows_a_recorded_move_of_its_baseline_finding(
    world: triage.TriageWorld,
) -> None:
    """A recorded move (Core's `baseline_rewrite`: a settled rebaseline, or a distribution's
    first claim) keeps the identity the triage verdict named: its `from` still binds the row,
    while an unrecorded change still fails closed (the test above)."""
    result = record(world)
    moved = world.findings[0]
    with SqlTraustUnitOfWork(world.context.database) as uow:
        Seed(uow).decision(
            moved,
            reason="baseline_rewrite",
            validity=None,
            actor="machine:traust-core-rebaseline",
            from_fingerprint_algo=moved.fingerprint_algo,
            from_fingerprint=moved.fingerprint,
            to_fingerprint_algo=moved.fingerprint_algo,
            to_fingerprint="f" * 64,
            move_assessment_id=world.assessment_id,
        )
        uow.findings.update(moved.model_copy(update={"fingerprint": "f" * 64}))
        uow.commit()
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    assert response.json() == expected(world)


def test_a_triage_recorded_after_its_finding_moved_binds_through_the_move(
    world: triage.TriageWorld,
) -> None:
    """Prepared before f001's finding moved and recorded after: the verdict names the identity
    the move left, which no other finding has held. It records, and reads back the same."""
    moved = world.findings[0]
    with SqlTraustUnitOfWork(world.context.database) as uow:
        Seed(uow).decision(
            moved,
            reason="baseline_rewrite",
            validity=None,
            actor="machine:traust-core-rebaseline",
            from_fingerprint_algo=moved.fingerprint_algo,
            from_fingerprint=moved.fingerprint,
            to_fingerprint_algo=moved.fingerprint_algo,
            to_fingerprint="f" * 64,
            move_assessment_id=world.assessment_id,
        )
        uow.findings.update(moved.model_copy(update={"fingerprint": "f" * 64}))
        uow.commit()
    result = record(world)
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    assert response.json() == expected(world)


def _swap(world: triage.TriageWorld) -> None:
    """f001's finding moves to a new identity, then f002's moves onto the one f001 left, each
    recorded (Core's `baseline_rewrite`)."""
    first, second = world.findings[0], world.findings[1]
    with SqlTraustUnitOfWork(world.context.database) as uow:
        seed = Seed(uow)
        for finding, to in ((first, "e" * 64), (second, first.fingerprint)):
            seed.decision(
                finding,
                reason="baseline_rewrite",
                validity=None,
                actor="machine:traust-core-rebaseline",
                from_fingerprint_algo=finding.fingerprint_algo,
                from_fingerprint=finding.fingerprint,
                to_fingerprint_algo=finding.fingerprint_algo,
                to_fingerprint=to,
                move_assessment_id=world.assessment_id,
            )
            uow.findings.update(finding.model_copy(update={"fingerprint": to}))
        uow.commit()


def test_a_recorded_triage_keeps_its_findings_after_one_takes_anothers_old_identity(
    world: triage.TriageWorld,
) -> None:
    """Read as of its recording, each verdict names the finding that held its identity then,
    never the finding that took that identity since."""
    result = record(world)
    _swap(world)
    response = world.client.get(path(result.assessment_id), headers=bearer(world.context))
    assert response.status_code == 200, response.text
    assert response.json() == expected(world)


def test_a_triage_naming_an_identity_two_findings_have_held_is_refused(
    world: triage.TriageWorld,
) -> None:
    """Recorded after one finding took another's old identity, a verdict naming it can't be
    told apart: refused, never written to either finding."""
    _swap(world)
    before = rows(world.context)
    response = world.client.post(world.path, json=world.body, headers=runner(world.context))
    assert response.status_code == 422, response.text
    assert "didn't report" in response.json()["detail"]
    assert rows(world.context) == before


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
