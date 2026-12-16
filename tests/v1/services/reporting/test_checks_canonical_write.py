"""What Core's record door refuses on a new write, flagged in-session by the report checks: a
finding no location anchors and a legacy effort label."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

import pytest

from tests.v1.services.reporting.documents import Doc, valid_report, write
from traust_core.v1 import contracts
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.integrity import FingerprintLocation
from traust_core.v1.services.findings.identity import require_anchor
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import CANONICAL_WRITE_SINCE, cross_validate

EARLIER = (date.fromisoformat(CANONICAL_WRITE_SINCE) - timedelta(days=1)).isoformat()
LEGACY = sorted(
    set(contracts.enum_values("remediation-effort"))
    - set(contracts.schema("report")["$defs"]["effort"]["enum"])
)


def _report(day: str = CANONICAL_WRITE_SINCE) -> Doc:
    report = valid_report()
    report["metadata"]["date"] = day
    return report


def _cross(report: Doc) -> ReportValidation:
    result = ReportValidation("<test>")
    cross_validate(report, result)
    return result


def _located(warnings: list[str]) -> list[str]:
    return [w for w in warnings if "no usable location" in w]


def _intake_refusal(path: str) -> str:
    with pytest.raises(ValidationError) as refused:
        require_anchor([FingerprintLocation(path=path)])
    return str(refused.value)


@pytest.mark.parametrize("marker", [".", "./", "/", "/./"])
def test_a_new_writes_finding_no_location_anchors_fails_with_intakes_refusal(marker: str) -> None:
    report = _report()
    report["findings"][0]["locations"] = [{"path": marker}]
    errors = _cross(report).errors
    assert f"findings[0] (TEST-001): {_intake_refusal(marker)}" in errors
    assert any("repo:maintenance" in e for e in errors)


def test_a_repo_root_marker_beside_an_artifact_path_is_anchored() -> None:
    report = _report()
    report["findings"][0]["locations"].append({"path": "."})
    result = _cross(report)
    assert (result.errors, _located(result.warnings)) == ([], [])


def test_an_earlier_audits_repo_root_location_only_warns() -> None:
    report = _report(EARLIER)
    report["findings"][0]["locations"] = [{"path": "."}]
    result = _cross(report)
    assert result.errors == []
    assert _located(result.warnings) == [f"findings[0] (TEST-001): {_intake_refusal('.')}"]


def test_a_new_writes_dependency_finding_no_location_anchors_fails() -> None:
    # intake keys it by its advisory only when Core keeps that advisory; else by its path
    report = _report()
    report["findings"][0]["locations"] = [{"path": "."}]
    report["findings"][0]["dependency"] = {"advisory": "GHSA-0000-0000-0000", "module": "m"}
    assert f"findings[0] (TEST-001): {_intake_refusal('.')}" in _cross(report).errors


def test_a_resource_anchors_a_location_as_it_does_for_intake() -> None:
    report = _report()
    report["findings"][0]["locations"] = [{"path": ".", "resource": "aws_s3_bucket.logs"}]
    result = _cross(report)
    assert (result.errors, _located(result.warnings)) == ([], [])


@pytest.mark.parametrize("label", LEGACY)
def test_a_new_writes_legacy_effort_label_fails_naming_the_sizes(label: str) -> None:
    report = _report()
    report["findings"][1]["remediation_effort"] = label
    assert _cross(report).errors == [
        f"findings[1] (TEST-002): remediation_effort {label!r} is a legacy label Core refuses on "
        "a new write — state a size (xs, s, m, l, xl), or null when the size is unknown; "
        "blocking is the separate blocked_external flag"
    ]


def test_a_new_writes_legacy_roadmap_effort_fails() -> None:
    report = _report()
    report["remediation_roadmap"][0]["effort"] = "moderate"
    [error] = _cross(report).errors
    assert error.startswith("remediation_roadmap[0]: effort 'moderate' is a legacy label")


@pytest.mark.parametrize("size", ["xs", "s", "m", "l", "xl", None])
def test_a_size_or_an_unknown_size_passes(size: str | None) -> None:
    report = _report()
    report["findings"][0]["remediation_effort"] = size
    report["remediation_roadmap"][0]["effort"] = size
    assert _cross(report).errors == []


def test_an_earlier_audits_legacy_effort_labels_stay_valid() -> None:
    report = _report(EARLIER)
    report["findings"][0]["remediation_effort"] = "trivial"
    report["remediation_roadmap"][0]["effort"] = "moderate"
    assert _cross(report).errors == []


def test_reporting_validate_flags_both_on_a_report_file(
    reporting: ReportingService, tmp_path: Path
) -> None:
    report = _report()
    report["findings"][0]["locations"] = [{"path": "."}]
    report["findings"][1]["remediation_effort"] = "trivial"
    (result,) = reporting.validate_reports(write(tmp_path, "x-security-audit.json", report))
    assert [e.split(":")[0] for e in result.errors] == [
        "findings[0] (TEST-001)",
        "findings[1] (TEST-002)",
    ]
