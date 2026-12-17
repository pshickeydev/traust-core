"""`assessment_impact`: an impact assessment's facts, the child of `assessment` for kind impact
(data model 3a: one `assessment_<kind>` table per kind, written in its parent's transaction)."""

from __future__ import annotations

from collections.abc import Collection
from typing import Protocol
from uuid import UUID

from traust_core.v1.models.assessment import AssessmentImpact
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
    text_column,
    uuid_column,
)

ASSESSMENT_IMPACT = TableSpec(
    TRAUST,
    "assessment_impact",
    lambda: (
        uuid_column("assessment_id"),
        uuid_column("advisory_id"),
        uuid_column("package_id"),
        text_column("version", nullable=True),
        text_column("classification"),
        text_column("evidence_level", nullable=True),
    ),
    append_only=True,
)


class AssessmentImpactRepository(RecordRepository[AssessmentImpact], Protocol):
    def list_for_assessments(self, assessment_ids: Collection[UUID]) -> list[AssessmentImpact]: ...
    def list_for_advisory(self, advisory_id: UUID) -> list[AssessmentImpact]: ...


class SqlAssessmentImpactRepository(SqlAppendOnlyRepository[AssessmentImpact]):
    spec = ASSESSMENT_IMPACT
    record = AssessmentImpact

    def list_for_assessments(self, assessment_ids: Collection[UUID]) -> list[AssessmentImpact]:
        return self._many_in("list for assessments", self.table.c.assessment_id, assessment_ids)

    def list_for_advisory(self, advisory_id: UUID) -> list[AssessmentImpact]:
        return self._many(
            f"list for advisory {advisory_id}", self.table.c.advisory_id == advisory_id
        )
