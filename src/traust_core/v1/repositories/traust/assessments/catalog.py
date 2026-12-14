from __future__ import annotations

from typing import Protocol
from uuid import UUID

import sqlalchemy as sa

from traust_core.v1.models.assessment import Catalog
from traust_core.v1.repositories.tables import (
    TRAUST,
    RecordRepository,
    SqlAppendOnlyRepository,
    TableSpec,
)

CATALOG = TableSpec(
    TRAUST,
    "catalog",
    lambda: (sa.Column("singleton", sa.Boolean, nullable=False),),
    append_only=True,
)


class CatalogRepository(RecordRepository[Catalog], Protocol):
    def identity(self) -> UUID | None:
        """This database's identity; None until the store is enrolled."""
        ...

    def enroll(self) -> UUID:
        """Write the identity unless one is written; the identity either way."""
        ...


class SqlCatalogRepository(SqlAppendOnlyRepository[Catalog]):
    spec = CATALOG
    record = Catalog

    def identity(self) -> UUID | None:
        return self._execute("catalog identity", sa.select(self.table.c.id)).scalar_one_or_none()

    def enroll(self) -> UUID:
        # read first: an enrolled store needs no write, so a read-only role can open it
        if (known := self.identity()) is not None:
            return known
        found, _ = self._get_or_add_with_status(Catalog(), ["singleton"], self._only)
        assert found.id is not None
        return found.id

    def _only(self) -> Catalog | None:
        return self._one("the catalog", self.table.c.singleton.is_(True))
