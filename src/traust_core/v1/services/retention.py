"""Artifact retention: an artifact kind's bytes past its configured window are deleted.

Only the bytes: the artifact table is append-only (its rows reject UPDATE and DELETE), so a
pruned document keeps its row (id, digest, uri) and its content answers 404, while its metadata
still reads. Kinds the config does not name are kept forever, and assessment-held documents are
never pruned — they are the audit record, not a cadence's snapshot.

A window bounds the bytes some artifact row names. Bytes no row names are what a recording left
when its transaction rolled back after staging; `OrphanedObjects` counts those older than a
grace period (deleting them is a follow-up) and reports whether the store is bound to this
database's engine identity (`repositories.sql.store_identity`). Rendered companions, which
never get a row, are left alone.
"""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from collections.abc import Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from uuid import UUID

from traust_core.v1.errors import (
    ConfigError,
    IntegrityError,
    NotFoundError,
    RepositoryError,
    ValidationError,
)
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.base import Dto
from traust_core.v1.providers.clock import Clock
from traust_core.v1.repositories.objects.store import (
    CreateOnly,
    Locates,
    ObjectKey,
    ObjectStore,
    ReclamationCheck,
    WriteTimes,
)
from traust_core.v1.repositories.traust.assessments import AssessmentsUnitOfWork
from traust_core.v1.services.artifact_publishing import ArtifactLane, staged_key

log = logging.getLogger(__name__)
_BATCH = 500  # expired documents read per page of one kind's pass
_CURSOR = "state/retention/{kind}.json"  # where a kind's pass resumes, in the store it prunes
# Staging and its transaction share one call; bytes younger than this may still be published.
ORPHAN_GRACE = timedelta(days=7)
_ARTIFACTS = "artifacts"
# The database the store's orphans are judged against: {"identity": "<store_identity>"}
_CATALOG = "state/orphans/catalog.json"
# What `store_identity` writes, and so all a marker may name (no control characters)
_IDENTITY = re.compile(r"postgresql:[0-9]+:[0-9]+|sqlite:[0-9]+:[0-9]+:/[^\x00-\x1f\x7f]*")


class Pruned(Dto):
    """One kind's pass: removed, still referenced by a surviving row, unreadable rows, and the
    failure that ended the pass early (`stopped`, None when the kind finished)."""

    kind: str
    window: timedelta
    deleted: int
    retained: int
    unreadable: int
    stopped: str | None = None

    @property
    def complete(self) -> bool:
        return self.stopped is None


class Sweep(Dto):
    """The pass over every configured kind."""

    kinds: tuple[Pruned, ...] = ()

    @property
    def complete(self) -> bool:
        return all(pruned.complete for pruned in self.kinds)


class ArtifactRetention:
    """Delete an artifact kind's bytes past its window; a kind with no window is left alone."""

    def __init__(
        self,
        objects: ObjectStore,
        uow: AssessmentsUnitOfWork,
        clock: Clock,
        windows: Mapping[str, timedelta],
    ) -> None:
        self._objects = objects
        self._rows = ArtifactLane(uow)
        self._clock = clock
        self._windows = dict(windows)

    def sweep(self, *, full: bool = False) -> Sweep:
        """Every configured kind, by name for a stable log and result; `full` ignores where the
        last pass stopped and walks each kind from its oldest expired row again."""
        return Sweep(
            kinds=tuple(
                pruned
                for kind in sorted(self._windows)
                if (pruned := self.prune(kind, full=full)) is not None
            )
        )

    def prune(self, kind: str, *, full: bool = False) -> Pruned | None:
        """One kind's expired imported documents; None when the config gives the kind no window."""
        window = self._windows.get(kind)
        if window is None:
            return None
        cutoff = self._clock.now() - window
        cursor = None if full else self._cursor(kind)
        deleted = retained = unreadable = 0
        first = True
        while rows := self._expired(kind, cutoff, cursor):
            if first:
                # Check that the store is there and that pruning actually reclaims its bytes.
                first = False
                try:
                    self._objects.ready()
                    if isinstance(self._objects, ReclamationCheck):
                        self._objects.check_reclamation()
                except RepositoryError as e:
                    return self._failed(kind, window, e, deleted, retained, unreadable)
            kept: set[str] | None = None
            for row in rows:
                try:
                    key = ObjectKey.parse(row.uri)
                except ValidationError:
                    unreadable += 1
                    continue
                try:
                    present = self._objects.exists(key)
                except ValidationError:
                    unreadable += 1  # a key that resolves outside the store is never touched
                    continue
                except RepositoryError as e:
                    return self._failed(kind, window, e, deleted, retained, unreadable)
                if not present:
                    continue
                if kept is None:
                    # Read per page, not per pass: whatever a surviving row referenced since
                    # the last page stays protected before this page's bytes go.
                    kept = self._kept(kind, cutoff)
                if row.uri in kept:
                    retained += 1
                    continue
                try:
                    self._objects.delete(key)
                except ValidationError:
                    unreadable += 1  # a key that resolves outside the store is never deleted
                    continue
                except RepositoryError as e:
                    return self._failed(kind, window, e, deleted, retained, unreadable)
                deleted += 1
            assert rows[-1].created_at is not None and rows[-1].id is not None
            cursor = (rows[-1].created_at, rows[-1].id)
            self._resume(kind, cursor)
        if deleted or retained or unreadable:
            log.info(
                "artifact retention kind=%s window=%s deleted=%d retained=%d unreadable=%d",
                kind,
                window,
                deleted,
                retained,
                unreadable,
            )
        return Pruned(
            kind=kind, window=window, deleted=deleted, retained=retained, unreadable=unreadable
        )

    def _failed(
        self,
        kind: str,
        window: timedelta,
        error: RepositoryError,
        deleted: int,
        retained: int,
        unreadable: int,
    ) -> Pruned:
        """Stop the kind at its first refused store call, keeping what the pass did: a store that
        is down would otherwise be hammered once per document. The next pass resumes here."""
        log.warning("artifact retention stopped kind=%s after %d deleted: %s", kind, deleted, error)
        return Pruned(
            kind=kind,
            window=window,
            deleted=deleted,
            retained=retained,
            unreadable=unreadable,
            stopped=type(error).__name__,
        )

    def _kept(self, kind: str, cutoff: datetime) -> set[str]:
        return self._rows.kept(kind, cutoff)

    def _expired(
        self, kind: str, cutoff: datetime, after: tuple[datetime, UUID] | None
    ) -> list[Artifact]:
        return self._rows.expired(kind, cutoff, limit=_BATCH, after=after)

    def _cursor(self, kind: str) -> tuple[datetime, UUID] | None:
        """Where the last pass over the kind stopped; None when it never ran, or when the cursor
        is unreadable (which costs one full walk and nothing else)."""
        key = ObjectKey.parse(_CURSOR.format(kind=kind))
        try:
            raw = self._objects.get(self._objects.stat(key))
        except NotFoundError:
            return None
        except (RepositoryError, ValidationError) as e:
            log.warning(
                "artifact retention kind=%s: cursor unreadable (%s)", kind, type(e).__name__
            )
            return None
        try:
            document = json.loads(raw)
            return (datetime.fromisoformat(document["created_at"]), UUID(document["id"]))
        except (ValueError, KeyError, TypeError):
            log.warning("artifact retention kind=%s: unreadable cursor, walking the kind", kind)
            return None

    def _resume(self, kind: str, cursor: tuple[datetime, UUID]) -> None:
        """Remember the page just finished: the next pass starts after it instead of re-reading
        the rows whose bytes are already gone (append-only rows can never be marked pruned)."""
        key = ObjectKey.parse(_CURSOR.format(kind=kind))
        document = {"created_at": cursor[0].isoformat(), "id": str(cursor[1])}
        try:
            self._objects.put(key, json.dumps(document).encode())
        except RepositoryError as e:
            log.warning("artifact retention kind=%s: cursor not saved (%s)", kind, type(e).__name__)


class UnreadableBinding(RepositoryError):
    """The store's marker was read but names no database identity: only a deliberate --rebind
    replaces it (a failed or racing read never is)."""


class OrphanAge(StrEnum):
    """How old unnamed staged bytes are; each is a tally `Orphans` reports."""

    ORPHANED = "orphaned"  # past ORPHAN_GRACE
    YOUNG = "young"  # inside it: an upload may still be publishing


class Orphans(Dto):
    """One orphan count: artifact objects listed, staged bytes no row names past the grace
    period, those still inside it, and whether the store is bound to this database's
    identity."""

    listed: int = 0
    orphaned: int = 0
    young: int = 0
    bound: bool = False


class IncompletePass(RepositoryError):
    """A store or database failure ended the orphan count early. `found` is what it counted
    before, `stopped` the failure's type and `reason` its message; the cause is chained."""

    def __init__(self, found: Orphans, cause: Exception) -> None:
        super().__init__(f"the orphan count stopped after {found.listed} listed: {cause}")
        self.found = found
        self.stopped = type(cause).__name__
        self.reason = str(cause)


class OrphanedObjects:
    """Count the staged artifact bytes no row names, past `ORPHAN_GRACE`: what a recording left
    when its transaction rolled back after staging. This release only counts them; deleting
    them is a follow-up. The store is bound to this database's engine identity (`bind`;
    `repositories.sql.store_identity`, which a restored, cloned or copied database never
    shares), so the count reports whether this database is the one the store belongs to."""

    def __init__(self, objects: ObjectStore, uow: AssessmentsUnitOfWork, clock: Clock) -> None:
        self._objects = objects
        self._rows = ArtifactLane(uow)
        self._clock = clock

    def bind(self, *, rebind: bool = False) -> str:
        """Bind the store to this database's identity: an operator's call, made once. The
        marker is created only where none is, so racing binds never both win. A store bound to
        another identity (or whose marker is unreadable) is re-bound only with `rebind`: a
        maintenance handoff, made after the former database stopped using the store. Refused
        when the identity can't be read whole."""
        self._rows.require_durable()
        identity = self._rows.identity()
        if not isinstance(self._objects, CreateOnly):
            raise ConfigError("the object store cannot create a key only where none is")
        marker = ObjectKey.parse(_CATALOG)
        payload = json.dumps({"identity": identity}).encode()
        try:
            bound = self._bound_to()
        except UnreadableBinding:
            if not rebind:
                raise
            self._objects.put(marker, payload)
            log.warning("orphan store re-bound to catalog %s over an unreadable marker", identity)
            return identity
        if bound == identity:
            return identity
        if bound is not None and not rebind:
            raise ConfigError(
                f"the store is bound to catalog {bound}, not {identity}: re-bind deliberately "
                "(--rebind) only if this catalog now owns it"
            )
        if bound is not None:
            self._objects.put(marker, payload)
            log.warning("orphan store re-bound from catalog %s to %s", bound, identity)
        elif not self._objects.put_new(marker, payload) and self._bound_to() != identity:
            raise ConfigError("another catalog bound the store first")
        return identity

    def sweep(self) -> Orphans:
        """Count the orphans; delete nothing. A store or database failure mid-count raises
        `IncompletePass`, carrying what it counted."""
        self._rows.require_durable()
        if not isinstance(self._objects, WriteTimes):
            raise ConfigError("the object store cannot tell when bytes were written")
        tally: Counter[str] = Counter()
        bound = False
        cutoff = self._clock.now() - ORPHAN_GRACE
        try:
            self._objects.ready()
            identity, uris = self._rows.identified_uris()
            bound = identity is not None and self._bound_to() == identity
            named = _located(uris, self._objects)
            unnamed: dict[str, OrphanAge] = {}
            for key in self._objects.list(_ARTIFACTS):
                tally["listed"] += 1
                if not staged_key(str(key)) or str(key) in named:
                    continue
                try:
                    written = self._objects.written_at(key)
                except ValidationError:
                    continue  # a key that resolves outside the store is never touched
                if written is None:
                    continue
                unnamed[str(key)] = OrphanAge.YOUNG if written > cutoff else OrphanAge.ORPHANED
            if unnamed:
                # rows are append-only: one committed during the walk names its bytes still
                _, later = self._rows.identified_uris(among=unnamed)
                located = _located(later, self._objects)
                tally.update(age.value for key, age in unnamed.items() if key not in located)
        except (RepositoryError, ValidationError) as e:
            raise IncompletePass(Orphans(**tally, bound=bound), e) from e
        found = Orphans(**tally, bound=bound)
        if found.orphaned or found.young:
            log.info(
                "orphan count listed=%d orphaned=%d young=%d",
                found.listed,
                found.orphaned,
                found.young,
            )
        return found

    def _bound_to(self) -> str | None:
        marker = ObjectKey.parse(_CATALOG)
        if not self._objects.exists(marker):  # a never-written local root holds no marker
            return None
        for attempt in range(2):
            try:
                raw = self._objects.get(self._objects.stat(marker))
                break
            except NotFoundError:
                return None
            except IntegrityError as e:  # re-bound between the two reads: read it again
                if attempt:
                    raise RepositoryError("the store's catalog binding changed while read") from e
        try:
            identity = json.loads(raw)["identity"]
            if not isinstance(identity, str) or not _IDENTITY.fullmatch(identity):
                # never an identity core writes: never echoed into a refusal or a log line
                raise TypeError("identity is not a store identity")
            return identity
        except (ValueError, KeyError, TypeError, RecursionError) as e:
            raise UnreadableBinding("the store's catalog binding is unreadable") from e


def _located(uris: set[str], objects: ObjectStore) -> set[str]:
    """The keys rows locate in `objects`: a uri that is the key itself, or an absolute location
    the store says is its own (`Locates.key_at`: this root, bucket and prefix). A digest only
    verifies the bytes at a row's own location, so it never names a key."""
    located = {uri for uri in uris if "://" not in uri}
    if isinstance(objects, Locates):
        located |= {str(key) for uri in uris if "://" in uri if (key := objects.key_at(uri))}
    return located
