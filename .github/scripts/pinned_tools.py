"""List or apply updates to the scanner binaries pinned by hand in the workflows.

Dependabot has no ecosystem for these pins (the gitleaks binary its action downloads, the
trivy and TruffleHog release archives, and the SBOM tools), so this does its job for them: for each tool it finds the newest
stable GitHub release that is at least COOLDOWN_DAYS old (the cooldown .github/dependabot.yml gives
every ecosystem), and, where the workflow also pins a SHA-256, the digest of the asset it downloads.

  python3 -I .github/scripts/pinned_tools.py            # list what would change
  python3 -I .github/scripts/pinned_tools.py --apply    # rewrite the workflow files

Standard library only; GITHUB_TOKEN (when set) only lifts the API rate limit. A digest comes from the
one GitHub records for the asset and must match the project's own checksums file where it publishes
one; a release without either fails that tool rather than trusting a hash of the download. A tool
that fails (a pin not found, or found twice, a missing asset, a network error) is reported on stderr
and skipped, the others are still checked, and the exit status is 1.

Each pin is a `NAME: value` line in a workflow; a line with "pinned-tools: skip" leaves it unread. The
exception is .github/python-version, the Python (X.Y) setup-python installs for the pip tools: the whole
file is the version, and the releases are the builds setup-python and the runner images use.
"""

from __future__ import annotations

import datetime
import http.client
import itertools
import json
import os
import re
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COOLDOWN_DAYS = 7
# The API's largest page. actions/python-versions had 545 releases in December 2026 and keeps them all.
PAGE_SIZE = 100
MAX_PAGES = 20


WHOLE_FILE = ""


@dataclass(frozen=True)
class Tool:
    name: str
    path: str  # workflow file, relative to the repository root
    version_key: str  # the YAML key holding the version (WHOLE_FILE: the file is nothing but the version)
    repo: str  # GitHub owner/name
    value_prefix: str = ""  # written before the version in the file (e.g. "v" for v1.2.3)
    tag_prefix: str = "v"  # release tag = tag_prefix + version
    tag_pattern: str | None = None  # instead of tag_prefix: a regex for the whole tag, group 1 = version
    sha_key: str | None = None  # the YAML key holding the asset's SHA-256, if the workflow pins one
    asset: str | None = None  # the downloaded asset ({v} = version)
    checksums: str | None = None  # the project's checksums file ({v} = version)


TOOLS = [
    Tool("gitleaks", ".github/workflows/gitleaks.yml", "GITLEAKS_VERSION", "gitleaks/gitleaks"),
    Tool(
        "trivy",
        ".github/workflows/osv-scanner.yml",
        "TRIVY_RELEASE",
        "aquasecurity/trivy",
        sha_key="TRIVY_ASSET_SHA256",
        asset="trivy_{v}_Linux-64bit.tar.gz",
        checksums="trivy_{v}_checksums.txt",
    ),
    Tool(
        "trufflehog",
        ".github/workflows/trufflehog.yml",
        "TRUFFLEHOG_VERSION",
        "trufflesecurity/trufflehog",
        sha_key="TRUFFLEHOG_SHA256",
        asset="trufflehog_{v}_linux_amd64.tar.gz",
        checksums="trufflehog_{v}_checksums.txt",
    ),
    Tool(
        "syft",
        ".github/actions/sboms/action.yml",
        "SYFT_VERSION",
        "anchore/syft",
        sha_key="SYFT_SHA256",
        asset="syft_{v}_windows_amd64.zip",
        checksums="syft_{v}_checksums.txt",
    ),
    Tool(
        "sbom-tool",
        ".github/actions/sboms/action.yml",
        "SBOM_TOOL_VERSION",
        "microsoft/sbom-tool",
        sha_key="SBOM_TOOL_SHA256",
        asset="sbom-tool-win-x64.exe",
    ),
    Tool(
        "tools-java",
        ".github/actions/sboms/action.yml",
        "SPDX_TOOLS_VERSION",
        "spdx/tools-java",
        sha_key="SPDX_TOOLS_SHA256",
        asset="tools-java-{v}.zip",
    ),
    Tool(
        "cyclonedx-cli",
        ".github/actions/sboms/action.yml",
        "CYCLONEDX_CLI_VERSION",
        "CycloneDX/cyclonedx-cli",
        sha_key="CYCLONEDX_CLI_SHA256",
        asset="cyclonedx-win-x64.exe",
    ),
    # Tags are like 3.15.3-48195386273; the pattern leaves out alphas, betas and release candidates.
    Tool(
        "python",
        ".github/python-version",
        WHOLE_FILE,
        "actions/python-versions",
        tag_pattern=r"([0-9]+\.[0-9]+)\.[0-9]+-[0-9]+",
    ),
]

# ASCII digits (\d also matches other scripts' digits), and short enough for int() and for a sane version.
STABLE = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,5}")
SHA256 = re.compile(r"[0-9a-f]{64}")


class PinError(RuntimeError):
    """A tool that cannot be checked or updated."""


# HTTPS only. Asset URLs come from the API's JSON, so the opener has no file:, ftp:, data: or plain
# http: handler: neither such a URL nor a redirect to one can read a local file or leave TLS.
OPENER = urllib.request.OpenerDirector()
for handler in (
    urllib.request.UnknownHandler(),
    urllib.request.HTTPSHandler(),
    urllib.request.HTTPRedirectHandler(),
    urllib.request.HTTPDefaultErrorHandler(),
    urllib.request.HTTPErrorProcessor(),
):
    OPENER.add_handler(handler)


def get(url: str) -> bytes:
    scheme, _, rest = url.partition("://")
    if scheme != "https":
        raise PinError(f"not an https URL: {url!r}")
    request = urllib.request.Request(f"https://{rest}", headers={"User-Agent": "jenkinsasservice-pinned-tools"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Unredirected: a redirect (a renamed repository) must not carry the token to another host.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with OPENER.open(request, timeout=60) as response:
        return response.read()


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def old_enough(published: str, now: datetime.datetime) -> bool:
    when = datetime.datetime.fromisoformat(published)
    return now - when >= datetime.timedelta(days=COOLDOWN_DAYS)


def version_in(tool: Tool, tag: str) -> str | None:
    """The version a release tag names, or None for a tag of another kind."""
    if tool.tag_pattern:
        match = re.fullmatch(tool.tag_pattern, tag)
        return match.group(1) if match else None
    return tag[len(tool.tag_prefix) :] if tag.startswith(tool.tag_prefix) else None


def latest_release(tool: Tool, now: datetime.datetime) -> tuple[str, dict] | None:
    """(version, release) of the newest stable release past the cooldown, or None."""
    best: tuple[tuple[int, ...], str, dict] | None = None
    for page in itertools.count(1):
        if page > MAX_PAGES:
            raise PinError(f"more than {MAX_PAGES} pages of releases")
        releases = json.loads(
            get(f"https://api.github.com/repos/{tool.repo}/releases?per_page={PAGE_SIZE}&page={page}")
        )
        for release in releases:
            tag = release.get("tag_name") or ""
            if release.get("draft") or release.get("prerelease"):
                continue
            version = version_in(tool, tag)
            if version is None or not STABLE.fullmatch(version) or not release.get("published_at"):
                continue
            if old_enough(release["published_at"], now) and (best is None or version_key(version) > best[0]):
                best = (version_key(version), version, release)
        if len(releases) < PAGE_SIZE:
            break
    return None if best is None else (best[1], best[2])


def _pin_pattern(key: str) -> re.Pattern[str]:
    if key == WHOLE_FILE:
        return re.compile(r"^(?P<value>\S+)(?P<tail>.*)$", re.MULTILINE)
    return re.compile(
        rf"^(?P<lead>[ \t]*{re.escape(key)}:[ \t]*(?P<q>[\"']?))(?P<value>[^\s\"'#]+)(?P=q)(?P<tail>.*)$", re.MULTILINE
    )


def _matches(text: str, key: str) -> list[re.Match[str]]:
    return [m for m in _pin_pattern(key).finditer(text) if "pinned-tools: skip" not in m.group("tail")]


def _only(text: str, key: str) -> re.Match[str]:
    found = _matches(text, key)
    if len(found) != 1:
        raise PinError(f"{key}: expected one pin, found {len(found)}")
    return found[0]


def pinned(text: str, key: str) -> str:
    return _only(text, key).group("value")


def replace(text: str, key: str, value: str) -> str:
    match = _only(text, key)
    return text[: match.start("value")] + value + text[match.end("value") :]


def checksum_for(checksums: bytes, asset: str) -> str:
    for line in checksums.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == asset:
            return parts[0].lower()
    raise PinError(f"{asset} is not in the checksums file")


def asset_digest(tool: Tool, version: str, release: dict) -> str:
    """The SHA-256 of the asset the workflow downloads, cross-checked with the checksums file."""
    if tool.asset is None:
        raise PinError(f"{tool.name}: a SHA-256 is pinned but no asset is named")
    name = tool.asset.format(v=version)
    assets = {a.get("name"): a for a in release.get("assets") or []}
    if name not in assets:
        raise PinError(f"release {release.get('tag_name')} has no asset {name}")
    recorded = (assets[name].get("digest") or "").removeprefix("sha256:").lower()
    published = None
    if tool.checksums:
        checksums_name = tool.checksums.format(v=version)
        if checksums_name in assets:
            published = checksum_for(get(assets[checksums_name]["browser_download_url"]), name)
    if recorded and published and recorded != published:
        raise PinError(f"{name}: GitHub records {recorded}, the checksums file says {published}")
    digest = recorded or published
    if not digest or not SHA256.fullmatch(digest):
        raise PinError(f"{name}: no SHA-256 recorded by GitHub or in a checksums file")
    return digest


def update(text: str, tool: Tool, now: datetime.datetime) -> tuple[str | None, str]:
    """(new text, or None when nothing changes; the line to print) for one tool."""
    current = pinned(text, tool.version_key)
    if not current.startswith(tool.value_prefix):
        raise PinError(f"{tool.version_key}: {current} does not start with {tool.value_prefix!r}")
    current = current[len(tool.value_prefix) :]
    if not STABLE.fullmatch(current):
        raise PinError(f"{tool.version_key}: {current!r} is not a release version")
    if tool.sha_key:
        pinned(text, tool.sha_key)  # present and unique, before anything is fetched
    found = latest_release(tool, now)
    if found is None:
        return None, f"{tool.name}: nothing past the {COOLDOWN_DAYS}-day cooldown"
    version, release = found
    if version_key(version) <= version_key(current):
        return None, f"{tool.name}: {current} is current"
    new = replace(text, tool.version_key, tool.value_prefix + version)
    line = f"{tool.name}: {current} -> {version}"
    if tool.sha_key:
        digest = asset_digest(tool, version, release)
        new = replace(new, tool.sha_key, digest)
        line += f"  sha256 {digest}"
    return new, line


def run(apply: bool, tools: list[Tool] = TOOLS, now: datetime.datetime | None = None) -> int:
    now = now or datetime.datetime.now(datetime.UTC)
    texts: dict[str, str] = {}
    changed = failed = 0
    for tool in tools:
        try:
            if tool.path not in texts:
                texts[tool.path] = (ROOT / tool.path).read_text(encoding="utf-8")
            new, line = update(texts[tool.path], tool, now)
        except (PinError, OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as error:
            print(f"{tool.name}: FAILED, skipped: {error}", file=sys.stderr)
            failed += 1
            continue
        print(line)
        if new is not None:
            texts[tool.path] = new
            changed += 1
    if apply:
        for path, text in texts.items():
            target = ROOT / path
            if target.read_text(encoding="utf-8") != text:
                target.write_text(text, encoding="utf-8")
    print(f"{changed} tool(s) {'updated' if apply else 'could be updated (--apply)'}, {failed} failed")
    return 1 if failed else 0


def main(argv: list[str]) -> int:
    unknown = [a for a in argv if a != "--apply"]
    if unknown:
        print(f"usage: pinned_tools.py [--apply]  (unknown: {' '.join(unknown)})", file=sys.stderr)
        return 2
    return run("--apply" in argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
