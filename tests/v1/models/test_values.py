import time
from datetime import UTC, datetime

import pytest
from pydantic import TypeAdapter

from traust_core.v1.errors import ValidationError
from traust_core.v1.models.values import (
    CveId,
    GitSha,
    HttpsRepoUrl,
    ImageReference,
    LocalRepoUrl,
    RepoPath,
    TimestampError,
    names_other_repository,
    to_rfc3339,
)

HOSTS = ["github.com"]


@pytest.mark.parametrize(
    "raw",
    ["https://github.com/org/repo", "https://github.com/org/repo.git", "https://GitHub.com/o/r/"],
)
def test_repo_url_accepts(raw: str) -> None:
    assert str(HttpsRepoUrl.parse(raw, HOSTS)).startswith("https://github.com/")


@pytest.mark.parametrize(
    "raw",
    [
        "ssh://github.com/org/repo",
        "file:///etc/passwd",
        "http://github.com/org/repo",
        "https://user@github.com/org/repo",
        "https://github.com/org/--upload-pack=x",
        "https://github.com/org/../repo",
        "-https://github.com/org/repo",
        "https://g\u0456thub.com/org/repo",
        "https://github.com/org/repo ",
        "https://evil.com/org/repo",
        "https://github.com/org",
        "https://../org/repo",
        "https://a..b/org/repo",
        "https://-host/org/repo",
        "https://github..com/org/repo",
        "https://github.com:not-a-port/org/repo",
        "https://github.com:99999/org/repo",
        "https://[::1/org/repo",
        "https://github.com:0/org/repo",
        "https://github.com/org/re\tpo",
        "https://github.com/org/re\npo",
        "https://github.com/org/re\rpo",
        "https://git\thub.com/org/repo",
        "https://github.com/org/repo\x7f",
    ],
)
def test_repo_url_rejects(raw: str) -> None:
    with pytest.raises(ValidationError):
        HttpsRepoUrl.parse(raw, HOSTS)


@pytest.mark.parametrize(
    ("raw", "path", "cited"),
    [
        ("/srv/canary", "/srv/canary", "file:///srv/canary"),
        ("file:///srv/canary", "/srv/canary", "file:///srv/canary"),
        ("file://localhost/srv/canary", "/srv/canary", "file:///srv/canary"),
        ("file:///srv/a%20b", "/srv/a b", "file:///srv/a%20b"),
    ],
    ids=["plain-path", "file-url", "localhost", "percent-encoded"],
)
def test_local_repo_url_accepts(raw: str, path: str, cited: str) -> None:
    url = LocalRepoUrl.parse(raw)
    assert str(url.path) == path
    assert str(url) == cited
    assert LocalRepoUrl.parse(str(url)) == url


@pytest.mark.parametrize(
    ("path", "cited"),
    [
        ("/srv/caf#e", "file:///srv/caf%23e"),
        ("/srv/caf?e", "file:///srv/caf%3Fe"),
        ("/srv/caf%e", "file:///srv/caf%25e"),
        ("/srv/caf e", "file:///srv/caf%20e"),
        ("/srv/caf%23e", "file:///srv/caf%2523e"),
    ],
    ids=["hash", "question", "percent", "space", "encoded-hash"],
)
def test_a_local_repo_path_round_trips_through_its_citation_and_the_wire(
    path: str, cited: str
) -> None:
    adapter = TypeAdapter(LocalRepoUrl)
    for raw in (path, cited):
        url = LocalRepoUrl.parse(raw)
        assert str(url.path) == path
        assert str(url) == cited
        assert adapter.validate_json(adapter.dump_json(url)) == url


@pytest.mark.parametrize(
    "raw",
    [
        "canary",
        "./canary",
        "https://github.com/org/repo",
        "file://forge/srv/canary",
        "file:///srv/canary?ref=main",
        "file:///srv/canary#x",
        "file://user@localhost/srv/canary",
        "-/srv/canary",
        " /srv/canary",
        "/srv/canary ",
    ],
    ids=[
        "relative",
        "dot-relative",
        "https-url",
        "remote-host",
        "query",
        "fragment",
        "credentials",
        "leading-dash",
        "leading-space",
        "trailing-space",
    ],
)
def test_local_repo_url_rejects(raw: str) -> None:
    with pytest.raises(ValidationError):
        LocalRepoUrl.parse(raw)


def test_git_sha() -> None:
    assert str(GitSha.parse("a" * 40)) == "a" * 40
    for bad in ["A" * 40, "a" * 39, "-" + "a" * 39]:
        with pytest.raises(ValidationError):
            GitSha.parse(bad)


DIGEST = "sha256:" + "0123456789abcdef" * 4


@pytest.mark.parametrize(
    ("raw", "name", "tag"),
    [
        (f"reg.example.test/widget/operator@{DIGEST}", "reg.example.test/widget/operator", None),
        (f"reg.example.test:5000/apps/widget@{DIGEST}", "reg.example.test:5000/apps/widget", None),
        (f"reg.example.test/apps/widget:v1.2.0@{DIGEST}", "reg.example.test/apps/widget", "v1.2.0"),
        (f"localhost:5000/widget@{DIGEST}", "localhost:5000/widget", None),
        (f"[2001:db8::1]:5000/apps/widget@{DIGEST}", "[2001:db8::1]:5000/apps/widget", None),
        (f"[2001:db8::1]/apps/widget@{DIGEST}", "[2001:db8::1]/apps/widget", None),
        (f"widget@{DIGEST}", "widget", None),
        (f"example/widget_x.y__z-w@{DIGEST}", "example/widget_x.y__z-w", None),
    ],
)
def test_image_reference_accepts_an_image_pinned_by_digest(
    raw: str, name: str, tag: str | None
) -> None:
    image = ImageReference.parse(raw)
    assert (image.name, image.tag, image.digest) == (name, tag, DIGEST)
    assert str(image) == raw


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "registry.example.test/apps/widget",
        "registry.example.test/apps/widget:v1.2.0",
        "https://registry.example.test/apps/widget@" + DIGEST,
        "https://github.com/example/widget",
        "registry.example.test/apps/Widget@" + DIGEST,
        "Example/widget@" + DIGEST,
        "[2001:db8::1]@" + DIGEST,
        "[2001:db8::g]/widget@" + DIGEST,
        "[]/widget@" + DIGEST,
        "example:tag/widget@" + DIGEST,
        "registry.example.test/apps/widget@sha256:abc",
        "registry.example.test/apps/widget@sha256:" + "A" * 64,
        "registry.example.test/apps/widget@sha512:" + "a" * 128,
        "<registry.example.test/apps/widget@" + DIGEST + ">",
        " registry.example.test/apps/widget@" + DIGEST,
        "registry.example.test/apps/widget@" + DIGEST + "\n",
        "registry.example.test//widget@" + DIGEST,
        "registry.example.test/apps/-widget@" + DIGEST,
        "registry.example.test/apps/widget:-v1@" + DIGEST,
        "registry.example.test/apps/widget:" + "v" * 129 + "@" + DIGEST,
        "a" * 256 + "@" + DIGEST,
        "registry.example.test/apps/widgét@" + DIGEST,
    ],
)
def test_image_reference_refuses_anything_but_an_image_pinned_by_digest(raw: str) -> None:
    with pytest.raises(ValidationError, match="digest-pinned image reference"):
        ImageReference.parse(raw)


def test_image_reference_refuses_a_hostile_value_in_linear_time() -> None:
    hostile = "a" + "-a" * 200_000 + "!"
    started = time.perf_counter()
    with pytest.raises(ValidationError, match="digest-pinned image reference"):
        ImageReference.parse(hostile + "/x@" + DIGEST)
    assert time.perf_counter() - started < 0.5


def test_cve_id() -> None:
    assert str(CveId.parse("CVE-2024-12345")) == "CVE-2024-12345"
    for bad in ["cve-2024-1234", "CVE-24-1234", "CVE-2024-123"]:
        with pytest.raises(ValidationError):
            CveId.parse(bad)


@pytest.mark.parametrize(
    "raw", ["OWNERS", "bundle/manifests/x.clusterserviceversion.yaml", ".github/CODEOWNERS"]
)
def test_repo_path_accepts(raw: str) -> None:
    assert str(RepoPath.parse(raw)) == raw


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "/etc/passwd",
        "a/../b",
        "./a",
        "a//b",
        "a/",
        "-x",
        "a?ref=main",
        "a b",
        "a#b",
        "a\\b",
        "é",
    ],
)
def test_repo_path_rejects(raw: str) -> None:
    with pytest.raises(ValidationError):
        RepoPath.parse(raw)
    with pytest.raises(ValidationError):
        RepoPath(raw)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("2026-06-24T09:15:00+00:00", "2026-06-24T09:15:00+00:00"),
        ("2026-06-24T09:15:00Z", "2026-06-24T09:15:00Z"),
        ("2026-06-24T09:15:00.5-05:00", "2026-06-24T09:15:00.5-05:00"),
        ("2026-06-24", "2026-06-24T00:00:00+00:00"),
        (" 2026-06-24 ", "2026-06-24T00:00:00+00:00"),
    ],
)
def test_to_rfc3339_keeps_conforming_timestamps_byte_for_byte_and_pads_bare_dates(
    raw: str, expected: str
) -> None:
    assert to_rfc3339(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "2026-06-24T09:15:00",
        "2026-06-24 09:15:00+00:00",
        "2026-13-01",
        "",
        True,
        None,
        datetime(2026, 6, 24, tzinfo=UTC),
    ],
)
def test_to_rfc3339_rejects_what_would_need_an_invented_offset_or_coercion(raw: object) -> None:
    with pytest.raises(TimestampError, match="expected RFC 3339"):
        to_rfc3339(raw)


RECORDED = "https://github.com/acme/widget"


@pytest.mark.parametrize(
    ("stated", "other"),
    [
        (None, False),
        ("", False),
        (7, False),
        (RECORDED, False),
        (f"{RECORDED}.git", False),
        (f"{RECORDED}/", False),
        ("https://GitHub.com/acme/widget", False),
        ("https://github.com/Acme/Widget", False),
        ("  https://github.com/acme/widget  ", False),
        ("file:///tmp/fixtures/widget", False),
        ("https://github.com/acme/gadget", True),
        ("https://gitlab.com/acme/widget", True),
        ("https://token@github.com/acme/widget", True),
        ("https://github.com", True),
        ("https://[github.com/acme/widget", True),
        ("HTTPS://github.com/acme/gadget", True),
        ("https://github.com:0/acme/widget", True),
        ("https://github.com/acme/wid\tget", True),
        ("https://github.com/acme/wid\nget", True),
    ],
)
def test_a_stated_repository_names_another_only_by_a_different_https_identity(
    stated: object, other: bool
) -> None:
    assert names_other_repository(stated, RECORDED) is other


def test_nothing_is_compared_against_a_recorded_url_that_is_not_an_https_repository() -> None:
    assert not names_other_repository(RECORDED, "file:///tmp/widget")
