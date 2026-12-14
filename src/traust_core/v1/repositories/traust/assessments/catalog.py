from __future__ import annotations

from typing import Protocol
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.pool import SingletonThreadPool, StaticPool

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

    def reads_apart(self) -> bool:
        """Whether a sibling unit of work reads on a connection of its own: false for an
        in-memory SQLite store, whose pool hands every scope one connection."""
        ...

    def shared_transaction_open(self) -> bool:
        """Whether this scope's connection is shared (`reads_apart` false) and already holds an
        open transaction, which a read here would see uncommitted."""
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

    def reads_apart(self) -> bool:
        return not isinstance(self._connection.engine.pool, (SingletonThreadPool, StaticPool))

    def shared_transaction_open(self) -> bool:
        if self.reads_apart():
            return False
        # the physical connection's state: another scope on it may hold the transaction
        return bool(getattr(self._connection.connection.driver_connection, "in_transaction", True))

    def _only(self) -> Catalog | None:
        return self._one("the catalog", self.table.c.singleton.is_(True))
