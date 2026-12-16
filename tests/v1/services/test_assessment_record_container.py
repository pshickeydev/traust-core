"""Recording a container audit runs Core's report checks first, as a secure-code one does: a
report they find errors in is refused with nothing written."""

from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import pytest

from tests.v1.services.test_assessment_record import authored_report, record
from tests.v1.services.test_assessment_record import context as context
from tests.v1.services.test_assessment_record import engine as engine
from tests.v1.services.test_assessment_record import ref as ref
from traust_core.v1.context import Context
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.artifacts import SecurityAuditArtifact
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

DIGEST = "0123456789abcdef" * 4
IMAGE = f"registry.example.test/widget/widget-operator@sha256:{DIGEST}"


def container_audit(change: Any = None) -> SecurityAuditArtifact:
    """`authored_report` as the container skill writes it: the image pinned by digest, its
    digest hex as the commit, and no git ref."""
    body = json.loads(authored_report().payload)
    metadata = {k: v for k, v in body["metadata"].items() if k not in ("ref", "ref_kind")}
    body["metadata"] = {
        **metadata,
        "audit_profile": "container",
        "repository": IMAGE,
        "commit": DIGEST,
    }
    if change is not None:
        change(body)
    return SecurityAuditArtifact.from_document(body)


def _nothing_recorded(context: Context, ref: UUID, doc: SecurityAuditArtifact) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        assert uow.assessments.list_for_ref(ref) == []
        assert uow.artifacts.find(None, sha256_hex(doc.payload)) is None
    assert tuple(context.object_store.list()) == ()


def test_a_container_audit_naming_its_image_by_digest_records(context: Context, ref: UUID) -> None:
    saved = record(context, container_audit(), ref, AssessmentKind.CONTAINER)
    assert saved.id is not None
    occurrences = context.services().findings.occurrences(assessment_id=saved.id)
    assert len(occurrences) == 3


def test_a_container_audit_naming_an_image_at_an_ipv6_registry_records(
    context: Context, ref: UUID
) -> None:
    image = f"[2001:db8::1]:5000/widget/widget-operator@sha256:{DIGEST}"
    audit = container_audit(lambda body: body["metadata"].__setitem__("repository", image))
    assert record(context, audit, ref, AssessmentKind.CONTAINER).id is not None


def _duplicate_id(body: dict[str, Any]) -> None:
    body["findings"][1]["id"] = body["findings"][0]["id"]


def _miscounted(body: dict[str, Any]) -> None:
    body["findings_summary"][0]["count"] += 1


def _source_url(body: dict[str, Any]) -> None:
    body["metadata"]["repository"] = "https://github.com/example/widget-operator"


def _tag_only(body: dict[str, Any]) -> None:
    body["metadata"]["repository"] = "registry.example.test/widget/widget-operator:v1.2.0"


def _code_profile(body: dict[str, Any]) -> None:
    body["metadata"]["audit_profile"] = "code"
    body["metadata"]["repository"] = "https://github.com/example/widget-operator"


def _no_profile(body: dict[str, Any]) -> None:
    del body["metadata"]["audit_profile"]
    body["metadata"]["repository"] = "registry.example.test/widget/widget-operator:v1.2.0"


@pytest.mark.parametrize("change", [_code_profile, _no_profile], ids=["code", "absent"])
def test_a_container_recording_holds_a_container_profile_report(
    context: Context, ref: UUID, change: Any
) -> None:
    doc = container_audit(change)
    with pytest.raises(ValidationError, match="a container assessment holds a container-profile"):
        record(context, doc, ref, AssessmentKind.CONTAINER)
    _nothing_recorded(context, ref, doc)


@pytest.mark.parametrize("profile", ["container", "rpm"])
def test_a_secure_code_recording_never_holds_another_profiles_report(
    context: Context, ref: UUID, profile: str
) -> None:
    doc = container_audit(lambda body: body["metadata"].__setitem__("audit_profile", profile))
    with pytest.raises(ValidationError, match="a secure_code assessment holds a code-profile"):
        record(context, doc, ref, AssessmentKind.SECURE_CODE_CANONICAL)
    _nothing_recorded(context, ref, doc)


@pytest.mark.parametrize(
    ("change", "error"),
    [
        (_duplicate_id, "Duplicate finding ID: WIDGET-0123456-001"),
        (_miscounted, r"findings_summary\[critical\]: count is 2"),
        (_source_url, "is not a digest-pinned image reference"),
        (_tag_only, "is not a digest-pinned image reference"),
    ],
    ids=["duplicate-id", "bad-count", "source-url", "tag-only"],
)
def test_a_container_audit_failing_the_report_checks_records_nothing(
    context: Context, ref: UUID, change: Any, error: str
) -> None:
    doc = container_audit(change)
    with pytest.raises(ValidationError, match=r"fails \d+ of Core's report checks") as refused:
        record(context, doc, ref, AssessmentKind.CONTAINER)
    assert refused.match(error)
    _nothing_recorded(context, ref, doc)
