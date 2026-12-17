from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit
from uuid import UUID

from pydantic import GetCoreSchemaHandler
from pydantic_core import core_schema

from traust_core.v1.contracts import TimestampError as TimestampError
from traust_core.v1.contracts import risk_rating as risk_rating  # OWASP arithmetic, one owner
from traust_core.v1.contracts import to_rfc3339 as to_rfc3339
from traust_core.v1.errors import ValidationError

# NEED(validation): the str NewTypes elsewhere (RefName, Cwe, ...) only label meaning;
# each that needs a rule (git URI, CWE id, semver) becomes a value object here with parse().
_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_PATH_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?")
_SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
# The OCI distribution reference grammar (distribution/reference), pinned to a sha256 digest;
# a first component is the registry only with a dot or a port, as localhost or as a bracketed
# IPv6 address.
_IMAGE_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_IMAGE_REGISTRY = (
    rf"(?:{_IMAGE_LABEL}(?:\.{_IMAGE_LABEL})+(?::[0-9]+)?|{_IMAGE_LABEL}:[0-9]+|localhost"
    r"|\[[A-Fa-f0-9:]+\](?::[0-9]+)?)"
)
_IMAGE_PATH = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
_IMAGE_REF = re.compile(
    rf"(?P<name>(?:{_IMAGE_REGISTRY}/)?{_IMAGE_PATH}(?:/{_IMAGE_PATH})*)"
    r"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?"
    r"@(?P<digest>sha256:[0-9a-f]{64})"
)
_IMAGE_NAME_MAX = 255


def require_nonblank(value: str, field: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be nonblank text")


def require_slug(value: str, field: str) -> None:
    if not isinstance(value, str) or not _SLUG.fullmatch(value):
        raise ValidationError(f"{field} must be letters, digits, . _ - and start alphanumeric")


def require_uuid(value: UUID, field: str) -> None:
    if not isinstance(value, UUID):
        raise ValidationError(f"{field} must be a UUID")


def require_aware_datetime(value: datetime, field: str) -> None:
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValidationError(f"{field} must be a timezone-aware datetime")


@dataclass(frozen=True, slots=True)
class ProductSlug:
    value: str

    def __post_init__(self) -> None:
        require_slug(self.value, "product.slug")

    @classmethod
    def parse(cls, raw: str) -> ProductSlug:
        return cls(raw)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class GitSha:
    value: str

    @classmethod
    def parse(cls, raw: str) -> GitSha:
        if not _SHA.fullmatch(raw):
            raise ValidationError(f"not a full lowercase git sha: {raw!r}")
        return cls(raw)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class RepoPath:
    """A file path inside a repository: relative segments of the characters a repo URL allows."""

    value: str

    def __post_init__(self) -> None:
        segments = self.value.split("/") if isinstance(self.value, str) else [""]
        if any(
            s in {".", ".."} or s.startswith("-") or not _PATH_SEGMENT.fullmatch(s)
            for s in segments
        ):
            raise ValidationError(f"not a relative repository file path: {self.value!r}")

    @classmethod
    def parse(cls, raw: str) -> RepoPath:
        return cls(raw)

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class ImageReference:
    """A container image pinned by its manifest digest: `[registry/]path[:tag]@sha256:<hex>`."""

    name: str
    tag: str | None
    digest: str

    @classmethod
    def parse(cls, raw: str) -> ImageReference:
        found = _IMAGE_REF.fullmatch(raw) if isinstance(raw, str) else None
        if found is None or len(found["name"]) > _IMAGE_NAME_MAX:
            raise ValidationError(f"not a digest-pinned image reference: {raw!r}")
        return cls(found["name"], found["tag"], found["digest"])

    def __str__(self) -> str:
        return f"{self.name}{f':{self.tag}' if self.tag else ''}@{self.digest}"


@dataclass(frozen=True, slots=True)
class CveId:
    value: str

    @classmethod
    def parse(cls, raw: str) -> CveId:
        if not _CVE.fullmatch(raw):
            raise ValidationError(f"not a CVE id: {raw!r}")
        return cls(raw)

    @classmethod
    def find_all(cls, text: str) -> list[CveId]:
        """Every CVE id named in `text`, once each, sorted."""
        return [cls(c) for c in sorted(set(_CVE.findall(text)))]

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class HttpsRepoUrl:
    host: str
    path: str

    @classmethod
    def _parse(cls, raw: str) -> HttpsRepoUrl:
        """Structural validation only (scheme, no credentials, owner/repo path); host-agnostic."""
        # urlsplit silently drops tab/CR/LF, so a control character must refuse before it
        if not raw.isascii() or not raw.isprintable() or raw != raw.strip() or raw.startswith("-"):
            raise ValidationError(f"repo url has unsafe characters: {raw!r}")
        # urlsplit and its port access raise bare ValueError on malformed netlocs; the parse
        # contract is a typed ValidationError
        try:
            parts = urlsplit(raw)
            port = parts.port
        except ValueError as e:
            raise ValidationError(f"repo url is malformed: {raw!r}") from e
        if parts.scheme != "https":
            raise ValidationError(f"repo url must be https: {raw!r}")
        if parts.username or parts.password or port is not None or parts.query or parts.fragment:
            raise ValidationError(f"repo url must be host and path only: {raw!r}")
        segments = parts.path.strip("/").removesuffix(".git").split("/")
        if len(segments) < 2 or any(
            s in {".", ".."} or s.startswith("-") or not _PATH_SEGMENT.fullmatch(s)
            for s in segments
        ):
            raise ValidationError(f"repo url path is invalid: {raw!r}")
        host = (parts.hostname or "").lower()
        # the host becomes a directory under the mirror cache root: it must be a
        # plain hostname, never "..", a leading dash or anything path-like
        if not _HOST.fullmatch(host) or ".." in host:
            raise ValidationError(f"repo url host is invalid: {raw!r}")
        return cls(host, "/".join(segments))

    @classmethod
    def parse(cls, raw: str, allowed_hosts: Iterable[str]) -> HttpsRepoUrl:
        url = cls._parse(raw)
        if url.host not in {h.lower() for h in allowed_hosts}:
            raise ValidationError(f"repo host not allowed: {url.host!r}")
        return url

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        # On the wire a repo URL is a string (parsed structurally; the host allowlist is a
        # deployment check, not here); an instance passes through; JSON out is the string.
        from_str = core_schema.chain_schema(
            [core_schema.str_schema(), core_schema.no_info_plain_validator_function(cls._parse)]
        )
        return core_schema.json_or_python_schema(
            json_schema=from_str,
            python_schema=core_schema.union_schema([core_schema.is_instance_schema(cls), from_str]),
            serialization=core_schema.plain_serializer_function_ser_schema(
                str, when_used="json", return_schema=core_schema.str_schema()
            ),
        )

    def __str__(self) -> str:
        return f"https://{self.host}/{self.path}"


def names_other_repository(stated: object, url: str) -> bool:
    """Whether a stated https repository is not the https repository `url` (path case folds, as
    on the forges); one that does not parse names another, any other statement names none."""
    raw = stated.strip() if isinstance(stated, str) else ""
    if not raw.lower().startswith("https://"):
        return False
    try:
        recorded = HttpsRepoUrl.parse(url, (urlsplit(url).hostname or "",))
    except (ValidationError, ValueError):
        return False  # no https repository to bind a statement to
    try:
        named = HttpsRepoUrl.parse(raw, (recorded.host,))
    except (ValidationError, ValueError):
        return True
    return named.path.lower() != recorded.path.lower()


@dataclass(frozen=True, slots=True)
class LocalRepoUrl:
    """A git repository on this machine: an absolute path, cited as `file://…` or a plain path."""

    path: Path

    @classmethod
    def parse(cls, raw: str) -> LocalRepoUrl:
        if raw != raw.strip() or raw.startswith("-"):
            raise ValidationError(f"repo path has unsafe characters: {raw!r}")
        cited = raw
        if raw[:5].lower() == "file:":
            parts = urlsplit(raw)
            if parts.query or parts.fragment or parts.netloc not in ("", "localhost"):
                raise ValidationError(f"repo url must be a local file path only: {raw!r}")
            cited = unquote(parts.path)
        path = Path(cited)
        if not path.is_absolute():
            raise ValidationError(f"repo path must be absolute: {raw!r}")
        return cls(path)

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: object, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        from_str = core_schema.chain_schema(
            [
                core_schema.str_schema(),
                core_schema.no_info_plain_validator_function(cls.parse),
            ]
        )
        return core_schema.json_or_python_schema(
            json_schema=from_str,
            python_schema=core_schema.union_schema([core_schema.is_instance_schema(cls), from_str]),
            serialization=core_schema.plain_serializer_function_ser_schema(
                str, when_used="json", return_schema=core_schema.str_schema()
            ),
        )

    def __str__(self) -> str:
        # quoted: a raw `#`, `?` or `%` in the path would read back as fragment, query or
        # an escape when the citation is parsed again
        return f"file://{quote(str(self.path))}"


# Where a checkout reads a repository from: a forge over https, or a repository on this machine.
RepoOrigin = HttpsRepoUrl | LocalRepoUrl


def canonical_decimal(value: Decimal | None) -> str | None:
    """An exact decimal's shortest fixed-point form, the same whichever backend read it: SQLite
    hands back 7.5000000000 and 0E-10 where PostgreSQL has 7.5 and 0. Only trailing zeros go;
    no digit is rounded (Decimal.normalize would round under the context's precision)."""
    if value is None:
        return None
    text = format(value, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text
