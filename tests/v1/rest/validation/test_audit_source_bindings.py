from __future__ import annotations

from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from tests.v1.rest.assessments.test_records import URL, body, harness_label, harness_report, runner
from tests.v1.rest.assessments.test_records import context as context
from tests.v1.rest.assessments.test_records import engine as engine
from tests.v1.rest.assessments.test_records import ref as ref
from tests.v1.services.test_validation import ATTESTATION, PROVENANCE
from traust_core.v1.context import Context
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import SecurityAuditArtifact, ValidationArtifact
from traust_core.v1.models.assessment import AssessmentRecordResult
from traust_core.v1.models.validation import (
    ValidationFindingBinding,
    ValidationRecordInput,
    ValidationSourceBinding,
    ValidationVerdict,
)

SOURCE = "findings/example/app-security-audit.json"


def unstamped_audit(context: Context, client: TestClient, ref: UUID) -> AssessmentRecordResult:
    document = harness_report(context.services().portfolio.inventory.get_ref(ref).sha)
    assert all("fingerprint" not in entry for entry in document["findings"])
    audit = SecurityAuditArtifact.from_document(document)
    response = client.post(URL, json=body(context, ref, audit), headers=runner(context))
    assert response.status_code == 200, response.text
    return AssessmentRecordResult.model_validate(response.json())


def validation(digest: str, label: str) -> ValidationArtifact:
    return ValidationArtifact.from_document(
        {
            "title": "Live validation of example application",
            "metadata": {
                "date": "2026-10-22",
                "harness_version": "0.34.3",
                "scope_binding_mode": "explicit",
                "target_fingerprint": [{"adapter": "k8s", "identity": "example-lab"}],
                "target_environment": "example-lab",
                "target_attestation": ATTESTATION,
            },
            "source_reports": [{"kind": "security-audit", "path": SOURCE, "sha256": digest}],
            "summary": {
                "by_verdict": {
                    v.value: int(v == ValidationVerdict.CONFIRMED) for v in ValidationVerdict
                },
                "by_technique": {"replay": 1},
            },
            "validated_findings": [
                {
                    "source_id": label,
                    "source_report": SOURCE,
                    "verdict": "confirmed",
                    "technique": "replay",
                    "observed_impact": "The recorded action produced the documented observation.",
                    "evidence_grade": "E0",
                }
            ],
            "attack_chains": [],
            "novel_findings": [],
            "execution_log_ref": "validation-audit.jsonl",
        }
    )


def binding(receipt: AssessmentRecordResult, label: str, finding_id: UUID) -> ValidationRecordInput:
    return ValidationRecordInput(
        sources=(
            ValidationSourceBinding(
                source_report=SOURCE,
                assessment_id=receipt.assessment_id,
                artifact_id=receipt.artifact_id,
                findings=(ValidationFindingBinding(source_id=label, finding_id=finding_id),),
            ),
        )
    )


@pytest.mark.parametrize("row", ["AUDIT-1", "AUDIT-2"])
def test_an_unstamped_audit_row_binds_only_the_finding_core_bound_it_to(
    context: Context, client: TestClient, ref: UUID, row: str
) -> None:
    receipt = unstamped_audit(context, client, ref)
    label = harness_label(row, context.services().portfolio.inventory.get_ref(ref).sha)
    services = context.services()
    (artifact,) = (
        a
        for a in services.assessment.list_artifacts(receipt.assessment_id)
        if a.id == receipt.artifact_id
    )
    doc = validation(artifact.digest, label)
    other = next(fid for name, fid in receipt.intake.findings.items() if name != label)
    with pytest.raises(ValidationError, match="not the finding core bound"):
        services.validation.record(doc, PROVENANCE, binding(receipt, label, other))
    own = receipt.intake.findings[label]
    (outcome,) = services.validation.record(doc, PROVENANCE, binding(receipt, label, own)).findings
    assert outcome.finding_id == own
