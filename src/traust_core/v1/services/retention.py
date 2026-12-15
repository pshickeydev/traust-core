"""Artifact retention: an artifact kind's bytes past its configured window are deleted.

Only the bytes: the artifact table is append-only (its rows reject UPDATE and DELETE), so a
pruned document keeps its row (id, digest, uri) and its content answers 404, while its metadata
still reads. Kinds the config does not name are kept forever, and assessment-held documents are
never pruned — they are the audit record, not a cadence's snapshot.

A window bounds the bytes some artifact row names. Bytes no row names are what a recording left
when its transaction rolled back after staging; `OrphanedObjects` removes those once they are
older than a grace period, only from a store bound to this database's engine identity
(`repositories.sql.store_identity`). Rendered companions, which never get a row, are left alone.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Mapping
from contextlib import nullcontext
from datetime import datetime, timedelta
from typing import NamedTuple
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
    ObjectKey,
    ObjectStore,
    ReclamationCheck,
    WriteTimes,
)
from traust_core.v1.repositories.traust.assessments import AssessmentsUnitOfWork
from traust_core.v1.services.artifact_publishing import ArtifactLane, HeldBytes, staged_key

log = logging.getLogger(__name__)
_BATCH = 500  # expired documents read per page of one kind's pass
_CURSOR = "state/retention/{kind}.json"  # where a kind's pass resumes, in the store it prunes
# Staging and its transaction share one call; bytes younger than this may still be published.
ORPHAN_GRACE = timedelta(days=7)
_ARTIFACTS = "artifacts"
_ORPHAN_BATCH = 50  # keys deleted per hold of the bytes lock: writers wait at most one batch
# The database the store's orphans are judged against and, on SQLite, the last artifact row
# committed when its last apply pass ended: {"identity": "<store_identity>", "seen": "<id>"}
_CATALOG = "state/orphans/catalog.json"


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


class Orphans(Dto):
    """One orphan pass: artifact objects listed, unnamed bytes past the grace period (deleted
    when applied), unnamed bytes still inside it, and whether the store is bound to this
    database's identity."""

    listed: int = 0
    orphaned: int = 0
    deleted: int = 0
    young: int = 0
    bound: bool = False


class IncompletePass(RepositoryError):
    """A store or database failure ended the orphan pass early. `found` is what it did before
    (`found.deleted` bytes are gone), `stopped` the failure's type; the cause is chained."""

    def __init__(self, found: Orphans, cause: Exception) -> None:
        super().__init__(f"the orphan pass stopped after {found.deleted} deleted: {cause}")
        self.found = found
        self.stopped = type(cause).__name__


class _Binding(NamedTuple):
    identity: str
    seen: UUID | None  # SQLite: the last row committed when the last apply pass (or bind) ended


class OrphanedObjects:
    """Delete the staged artifact bytes no row names once they are past `ORPHAN_GRACE`: what a
    recording left when its transaction rolled back after staging. Deleting needs the store
    bound to this database's engine identity (`bind`; `repositories.sql.store_identity`, which
    a restored, cloned or copied database never shares), and each batch holds the bytes lock
    writers of new rows take shared, so a row is never admitted for bytes this pass removed."""

    def __init__(self, objects: ObjectStore, uow: AssessmentsUnitOfWork, clock: Clock) -> None:
        self._objects = objects
        self._rows = ArtifactLane(uow)
        self._clock = clock

    def bind(self, *, rebind: bool = False) -> str:
        """Bind the store to this database's identity: an operator's call, made once. The
        marker is created only where none is, so racing binds never both win. A store bound to
        another identity (or whose marker is unreadable) is re-bound only with `rebind`: a
        maintenance handoff, made after the former database's sweeps have stopped; on a store
        already bound here it re-records the last committed row (SQLite), once a database
        restored to an earlier point has had its store reconciled. Refused when the identity
        can't be read whole."""
        self._rows.require_durable()
        identity = self._rows.identity()
        if not isinstance(self._objects, CreateOnly):
            raise ConfigError("the object store cannot create a key only where none is")
        marker = ObjectKey.parse(_CATALOG)
        payload = _payload(identity, self._rows.last_written())
        try:
            bound = self._bound_to()
        except UnreadableBinding:
            if not rebind:
                raise
            self._objects.put(marker, payload)
            log.warning("orphan store re-bound to catalog %s over an unreadable marker", identity)
            return identity
        if bound == identity and not rebind:
            return identity
        if bound is not None and not rebind:
            raise ConfigError(
                f"the store is bound to catalog {bound}, not {identity}: stop that catalog's "
                "sweeps, then re-bind deliberately (--rebind) only if this catalog now owns it"
            )
        if bound is not None:
            self._objects.put(marker, payload)
            log.warning("orphan store re-bound from catalog %s to %s", bound, identity)
        elif not self._objects.put_new(marker, payload) and self._bound_to() != identity:
            raise ConfigError("another catalog bound the store first")
        return identity

    def sweep(self, *, apply: bool) -> Orphans:
        """Count the orphans; delete them only when `apply`, the store is bound here and the
        database still holds the row the last apply pass recorded (SQLite). A store or database
        failure mid-pass raises `IncompletePass`, carrying what the pass did."""
        self._rows.require_durable()
        if not isinstance(self._objects, WriteTimes):
            raise ConfigError("the object store cannot tell when bytes were written")
        tally: Counter[str] = Counter()
        bound = False
        cutoff = self._clock.now() - ORPHAN_GRACE
        try:
            self._objects.ready()
            try:
                identity: str | None = self._rows.identity()
            except ConfigError as e:
                if apply:
                    raise
                log.warning("orphan sweep counts only, the store can't be bound: %s", e)
                identity = None
            binding = self._binding()
            bound = identity is not None and binding is not None and binding.identity == identity
            if apply and not bound:
                raise ConfigError(
                    "the store is not bound to this catalog's identity: run the pass with --bind "
                    "first (a restored or cloned catalog has a new identity and re-binds "
                    "deliberately)"
                )
            if apply:
                assert binding is not None
                self._rows.require_no_open_write()
                self._require_seen(binding)
                if isinstance(self._objects, ReclamationCheck):
                    self._objects.check_reclamation()
            named = self._rows.named()
            batch: list[ObjectKey] = []
            for key in self._objects.list(_ARTIFACTS):
                tally["listed"] += 1
                if staged_key(str(key)) and not _names(key) & named:
                    batch.append(key)
                if len(batch) == _ORPHAN_BATCH:
                    self._collect(
                        self._objects,
                        batch,
                        cutoff,
                        tally,
                        apply=apply,
                        identity=identity,
                    )
                    batch = []
            self._collect(self._objects, batch, cutoff, tally, apply=apply, identity=identity)
            if apply:
                assert identity is not None
                self._record_seen(identity)
        except (RepositoryError, ValidationError) as e:
            raise IncompletePass(Orphans(**tally, bound=bound), e) from e
        found = Orphans(**tally, bound=bound)
        if found.orphaned or found.young:
            log.info(
                "orphan sweep listed=%d orphaned=%d deleted=%d young=%d",
                found.listed,
                found.orphaned,
                found.deleted,
                found.young,
            )
        return found

    def _collect(
        self,
        objects: WriteTimes,
        batch: list[ObjectKey],
        cutoff: datetime,
        tally: Counter[str],
        *,
        apply: bool,
        identity: str | None,
    ) -> None:
        if not batch:
            return
        # Counting deletes nothing, so it never holds writers back with the lock.
        guard = (
            self._rows.bytes_exclusive(identity)
            if apply and identity is not None
            else nullcontext(
                HeldBytes(self._rows.named_among, lambda: None, lambda _: True, lambda: True)
            )
        )
        with guard as held:
            if apply:
                assert identity is not None
                self._still_bound(held, identity)
            # Under the lock no new row can be admitted: those committed since the pass read
            # every uri are seen here, and a writer that comes after finds its bytes gone.
            taken = held.named_among([name for key in batch for name in _names(key)])
            for key in batch:
                if _names(key) & taken:
                    continue
                try:
                    # a re-staged identical document rewrites its bytes: read just before deleting
                    written = objects.written_at(key)
                    if written is None:
                        continue
                    if written > cutoff:
                        tally["young"] += 1
                        continue
                    tally["orphaned"] += 1
                    if apply:
                        if not held.still_pinned():
                            # the lock holds the opened file, not the path: a replacement
                            # renamed in since judges these bytes, never the old file's rows
                            raise RepositoryError("the database changed during the pass")
                        self._objects.delete(key)
                        tally["deleted"] += 1
                except ValidationError:
                    continue  # a key that resolves outside the store is never touched

    def _require_seen(self, binding: _Binding) -> None:
        """Artifact rows are append-only, so a SQLite store's last committed row is gone only
        when the database went back to before it (a backup restored in place): every row
        committed after the restore point is lost, and bytes they named look orphaned. Nothing
        is deleted until the store is reconciled and re-bound."""
        if binding.seen is not None and not self._rows.holds(binding.seen):
            raise ConfigError(
                f"the database no longer holds artifact {binding.seen}, the last row committed "
                "when the store's last pass ended: it was restored to an earlier point. "
                "Reconcile the store, then re-bind deliberately (--rebind)"
            )

    def _still_bound(self, held: HeldBytes, identity: str) -> _Binding:
        """Under the bytes lock, the marker as it is now: still bound here (a takeover since
        means this catalog no longer judges the store), and its witness, which an overlapping
        pass may have moved on, still held on the connection that decides what goes (a
        restore since the pass began lost it, and the rows lost with it judge nothing)."""
        binding = self._binding()
        if binding is None or binding.identity != identity:
            raise RepositoryError("the store was re-bound to another catalog during the pass")
        if binding.seen is not None and not held.holds(binding.seen):
            raise RepositoryError("the database was restored to an earlier point mid-pass")
        return binding

    def _record_seen(self, identity: str) -> None:
        """Record the last committed row for the next pass's check, under the bytes lock: on
        SQLite writers take turns there, so overlapping passes each record the row committed
        last when they write, and the witness never moves back. Only while the store is still
        bound here (a takeover since is never undone); nothing on PostgreSQL."""
        with self._rows.bytes_exclusive(identity) as held:
            binding = self._still_bound(held, identity)
            seen = held.last_written()
            if seen is not None and seen != binding.seen:
                self._objects.put(ObjectKey.parse(_CATALOG), _payload(identity, seen))

    def _bound_to(self) -> str | None:
        binding = self._binding()
        return None if binding is None else binding.identity

    def _binding(self) -> _Binding | None:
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
            document = json.loads(raw)
            identity, seen = document["identity"], document.get("seen")
            if not isinstance(identity, str) or not identity:
                raise TypeError("identity is not a non-empty string")
            if seen is not None and not isinstance(seen, str):
                raise TypeError("seen is not a string")
            return _Binding(identity, None if seen is None else UUID(seen))
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise UnreadableBinding("the store's catalog binding is unreadable") from e


def _payload(identity: str, seen: UUID | None) -> bytes:
    document = {"identity": identity} | ({} if seen is None else {"seen": str(seen)})
    return json.dumps(document).encode()


def _names(key: ObjectKey) -> set[str]:
    """How a row may name a staged key: the key itself, or the digest its name begins with."""
    return {str(key), str(key).rsplit("/", 1)[1][:64]}
