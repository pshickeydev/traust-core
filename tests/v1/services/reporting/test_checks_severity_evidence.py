"""CVSS remediation plan step 6 (the CVSS part, on main): a severity that isn't its vector's band
and a stated score that isn't the computed one are errors on new reports and scans."""

from __future__ import annotations

from collections.abc import Callable
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from tests.v1.services.reporting.documents import (
    HIGH_VECTOR,
    MEDIUM_VECTOR,
    Doc,
    severity_evidence_report,
    severity_evidence_scan,
    write,
)
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import (
    SEVERITY_EVIDENCE_SINCE,
    cross_validate,
    cross_validate_vuln_findings,
)

Build = Callable[[], Doc]
FAMILIES = [
    pytest.param(severity_evidence_report, cross_validate, "x-security-audit.json", id="report"),
    pytest.param(
        severity_evidence_scan,
        cross_validate_vuln_findings,
        "x-vuln-findings.json",
        id="vuln-findings",
    ),
]
EVE = (date.fromisoformat(SEVERITY_EVIDENCE_SINCE) - timedelta(days=1)).isoformat()


def _errors(check: Callable[[Doc, ReportValidation], None], document: Doc) -> list[str]:
    result = ReportValidation("<test>")
    check(document, result)
    return result.errors


def _evidence_errors(check: Callable[[Doc, ReportValidation], None], document: Doc) -> list[str]:
    """The CVSS errors only: a changed severity also unbalances the counts."""
    return [e for e in _errors(check, document) if "CVSS calculator" in e]


def _predate(document: Doc) -> None:
    if "scanned_at" in document:
        document["scanned_at"] = f"{EVE}T23:59:00Z"
    else:
        document["metadata"]["date"] = EVE


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_new_document_whose_severities_are_their_bands_passes(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    assert _errors(check, build()) == []
    (result,) = reporting.validate_reports(write(tmp_path, name, build()))
    assert result.passed, result.errors


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_vector_without_a_score_passes(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    # D14: core computes the score from the vector; omitting it is the norm
    document = build()
    assert "score" not in document["findings"][0]["cvss"]
    assert _evidence_errors(check, document) == []
    (result,) = reporting.validate_reports(write(tmp_path, name, document))
    assert result.passed, result.errors


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize("severity", ["critical", "medium", "low", "informational"])
def test_a_severity_that_is_not_its_vectors_band_is_an_error(
    build: Build, check: Any, name: str, severity: str
) -> None:
    document = build()
    document["findings"][0]["severity"] = severity
    [error] = _evidence_errors(check, document)
    assert f"severity '{severity}' is not 'high'" in error
    assert HIGH_VECTOR in error


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_severity_that_is_not_its_band_fails_validation(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    document = build()
    document["findings"][0]["severity"] = "critical"
    (result,) = reporting.validate_reports(write(tmp_path, name, document))
    assert not result.passed
    assert any("severity 'critical' is not 'high'" in e for e in result.errors), result.errors


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_no_class_of_finding_is_exempt_from_its_band(build: Build, check: Any, name: str) -> None:
    # a former floor class (credential transport at least high) files at its vector's band
    document = build()
    finding = document["findings"][0]
    finding.update(severity="high", category="secrets-management", cwe="CWE-319")
    finding["cvss"] = {"vector": MEDIUM_VECTOR}
    assert any("is not 'medium'" in e for e in _evidence_errors(check, document))


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_vector_the_calculator_cannot_score_is_an_error(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    document["findings"][0]["cvss"] = {"vector": "CVSS:3.1/AV:N"}
    assert any("can't score" in e for e in _errors(check, document))


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
@pytest.mark.parametrize(("score", "errs"), [(7.5, False), (7, True), (9.8, True), (5.3, True)])
def test_a_stated_score_is_the_one_its_vector_computes(
    build: Build, check: Any, name: str, score: float, errs: bool
) -> None:
    document = build()
    document["findings"][0]["cvss"]["score"] = score
    found = [e for e in _evidence_errors(check, document) if "cvss.score" in e]
    assert bool(found) is errs, found


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_typed_wrong_score_fails_validation_with_the_computed_one(
    reporting: ReportingService, tmp_path: Path, build: Build, check: Any, name: str
) -> None:
    document = build()
    document["findings"][0]["cvss"]["score"] = 9.8
    (result,) = reporting.validate_reports(write(tmp_path, name, document))
    assert not result.passed
    [error] = [e for e in result.errors if "cvss.score" in e]
    assert "cvss.score 9.8 is not 7.5, the score the CVSS calculator computes for" in error
    assert HIGH_VECTOR in error
    assert "omit the score or state the computed one" in error


def test_a_new_scan_is_checked_by_its_own_date_never_a_cumulative_stamp() -> None:
    scan = severity_evidence_scan()
    scan["metadata"]["additional"] = {"cumulative": {"original_report_date": "2026-01-01"}}
    scan["findings"][0]["severity"] = "low"
    assert any("is not 'high'" in e for e in _errors(cross_validate_vuln_findings, scan))


def test_a_cumulative_report_is_checked_by_its_original_audit_date() -> None:
    report = severity_evidence_report()
    report["metadata"]["additional"] = {"cumulative": {"original_report_date": EVE}}
    report["findings"][0]["severity"] = "low"
    report["findings"][0]["cvss"]["score"] = 9.8
    assert _evidence_errors(cross_validate, report) == []


@pytest.mark.parametrize(("build", "check", "name"), FAMILIES)
def test_a_document_dated_before_the_rules_is_not_corrected(
    build: Build, check: Any, name: str
) -> None:
    document = build()
    _predate(document)
    document["findings"][0]["severity"] = "low"
    document["findings"][0]["cvss"]["score"] = 9.8
    assert _evidence_errors(check, document) == []
