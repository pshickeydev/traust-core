"""A new audit states the runtime's harness version: Core's version-gated report checks read it,
so a write without a parseable `metadata.additional.harness_version` is refused."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path

import pytest

from tests.v1.services.reporting.documents import Doc, valid_report, write
from traust_core.v1.services.reporting import ReportingService, ReportValidation
from traust_core.v1.services.reporting.checks import (
    HARNESS_VERSION_SINCE,
    SEVERITY_EVIDENCE_SINCE,
    cross_validate,
)

EARLIER = (date.fromisoformat(HARNESS_VERSION_SINCE) - timedelta(days=1)).isoformat()
MISSING = (
    "metadata.additional.harness_version {!r} is not a harness version (<major>.<minor>.<patch>, "
    "optionally -<build>, e.g. 0.1.0-abc1234): a new audit states the runtime's version, which "
    "`traust reporting rate-cvss` stamps"
)


def _report(day: str = HARNESS_VERSION_SINCE, **additional: object) -> Doc:
    report = valid_report()
    report["metadata"]["date"] = day
    if additional:
        report["metadata"]["additional"] = additional
    return report


def _errors(report: Doc) -> list[str]:
    result = ReportValidation("<test>")
    cross_validate(report, result)
    return [e for e in result.errors if e.startswith("metadata.additional.harness_version")]


def test_a_new_audit_without_a_harness_version_fails() -> None:
    assert _errors(_report()) == [MISSING.format(None)]


@pytest.mark.parametrize(
    "value", ["", "unknown", "v0.1.0", "0.1", 7, "0.61.2garbage", "1.2.3.4", "0.1.0-", "0.1.0 "]
)
def test_a_new_audit_with_an_unparseable_harness_version_fails(value: object) -> None:
    assert _errors(_report(harness_version=value)) == [MISSING.format(value)]


@pytest.mark.parametrize("value", ["0.1.0", "0.1.0-abc1234", "0.61.2-dev"])
def test_a_parseable_harness_version_passes(value: str) -> None:
    assert _errors(_report(harness_version=value)) == []


def test_an_earlier_audit_without_a_harness_version_stays_valid() -> None:
    assert _errors(_report(EARLIER)) == []


def test_an_earlier_audits_malformed_version_stays_valid() -> None:
    assert _errors(_report(EARLIER, harness_version="0.61.2garbage")) == []


def test_a_cumulative_report_is_dated_by_its_original_audit() -> None:
    report = _report(cumulative={"original_report_date": EARLIER})
    assert _errors(report) == []


def test_reporting_validate_flags_it_on_a_report_file(
    reporting: ReportingService, tmp_path: Path
) -> None:
    (result,) = reporting.validate_reports(write(tmp_path, "x-security-audit.json", _report()))
    assert MISSING.format(None) in result.errors


def test_the_cutoff_is_the_score_checks_date() -> None:
    assert HARNESS_VERSION_SINCE == SEVERITY_EVIDENCE_SINCE == "2026-12-21"


@pytest.mark.parametrize(
    ("day", "additional", "refused"),
    [
        ("2026-12-21", {}, True),
        ("2026-12-21", {"harness_version": "0.61.2garbage"}, True),
        ("2026-12-21", {"harness_version": "0.1.0-abc1234"}, False),
        ("2026-12-20", {}, False),
    ],
)
def test_the_cutoff_by_date(day: str, additional: dict[str, object], refused: bool) -> None:
    assert bool(_errors(_report(day, **additional))) is refused
