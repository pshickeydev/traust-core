"""Recording an RPM audit runs Core's report checks first, as a secure-code one does: a report
they find errors in is refused with nothing written."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any
from uuid import UUID

import pytest

from tests.v1.services.test_assessment_record import authored_report, record
from tests.v1.services.test_assessment_record import context as context
from tests.v1.services.test_assessment_record import engine as engine
from tests.v1.services.test_assessment_record import ref as ref
from traust_core.v1 import contracts
from traust_core.v1.context import Context
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import SecurityAuditArtifact
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

DIST_GIT = "https://git.example.test/rpms/widget"
Change = Callable[[dict[str, Any]], None]


def rpm_audit(change: Change | None = None) -> SecurityAuditArtifact:
    """`authored_report` as the RPM skill writes it: the dist-git URL, the audited stream, the
    packaging taxonomy and a coverage record for every review surface."""
    body = json.loads(authored_report().payload)
    body["metadata"] = {
        **body["metadata"],
        "audit_profile": "rpm",
        "repository": DIST_GIT,
        "ref": "c10s",
        "ref_kind": "stream",
    }
    for finding in body["findings"]:
        finding["category"] = "RPM02: Privileged File Modes & Capabilities"
    body["review_surface_coverage"] = {
        surface: {"status": "not_applicable", "note": "Not exposed by the widget package."}
        for surface in contracts.enum_values("review-surface")
    }
    if change is not None:
        change(body)
    return SecurityAuditArtifact.from_document(body)


def _nothing_recorded(context: Context, ref: UUID, doc: SecurityAuditArtifact) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.find(None, sha256_hex(doc.payload)) is None
    assert tuple(context.object_store.list()) == ()


def test_an_rpm_audit_naming_its_dist_git_repository_records(context: Context, ref: UUID) -> None:
    saved = record(context, rpm_audit(), ref, AssessmentKind.RPM)
    assert saved.id is not None
    occurrences = context.services().findings.occurrences(assessment_id=saved.id)
    assert len(occurrences) == 3


def _no_peach(body: dict[str, Any]) -> None:
    del body["peach_isolation_review"]


def test_an_rpm_audit_without_a_peach_review_records(context: Context, ref: UUID) -> None:
    """The RPM profile omits the PEACH review: a packaging repository is no tenant boundary."""
    saved = record(context, rpm_audit(_no_peach), ref, AssessmentKind.RPM)
    assert saved.id is not None


def test_a_code_audit_without_a_peach_review_is_still_refused(context: Context, ref: UUID) -> None:
    body = json.loads(authored_report().payload)
    del body["peach_isolation_review"]
    doc = SecurityAuditArtifact.from_document(body)
    with pytest.raises(ValidationError, match="peach_isolation_review is required"):
        record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    _nothing_recorded(context, ref, doc)


def _duplicate_id(body: dict[str, Any]) -> None:
    body["findings"][1]["id"] = body["findings"][0]["id"]


def _miscounted(body: dict[str, Any]) -> None:
    body["findings_summary"][0]["count"] += 1


def _image(body: dict[str, Any]) -> None:
    body["metadata"]["repository"] = "registry.example.test/widget@sha256:" + "0" * 64


def _surface_uncovered(body: dict[str, Any]) -> None:
    del body["review_surface_coverage"]


def _code_profile(body: dict[str, Any]) -> None:
    body["metadata"]["audit_profile"] = "code"


def _no_profile(body: dict[str, Any]) -> None:
    del body["metadata"]["audit_profile"]


@pytest.mark.parametrize("change", [_code_profile, _no_profile], ids=["code", "absent"])
def test_an_rpm_recording_holds_an_rpm_profile_report(
    context: Context, ref: UUID, change: Change
) -> None:
    doc = rpm_audit(change)
    with pytest.raises(ValidationError, match="a rpm assessment holds a rpm-profile"):
        record(context, doc, ref, AssessmentKind.RPM)
    _nothing_recorded(context, ref, doc)


def test_a_secure_code_recording_never_holds_an_rpm_profile_report(
    context: Context, ref: UUID
) -> None:
    doc = rpm_audit()
    with pytest.raises(ValidationError, match="a secure_code assessment holds a code-profile"):
        record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    _nothing_recorded(context, ref, doc)


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (_duplicate_id, "Duplicate finding ID: WIDGET-0123456-001"),
        (_miscounted, r"findings_summary\[critical\]: count is 2"),
        (_image, "does not look like a <scheme>://<host>/<org>/<repo> URL"),
        (_surface_uncovered, "review_surface_coverage is required for rpm-profile audits"),
    ],
    ids=["duplicate-id", "bad-count", "image-reference", "no-review-surfaces"],
)
def test_an_rpm_audit_failing_the_report_checks_records_nothing(
    context: Context, ref: UUID, change: Change, error: str
) -> None:
    doc = rpm_audit(change)
    with pytest.raises(ValidationError, match=r"fails \d+ of Core's report checks") as refused:
        record(context, doc, ref, AssessmentKind.RPM)
    assert refused.match(error)
    _nothing_recorded(context, ref, doc)
