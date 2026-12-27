"""Atheris fuzz target for the other parsers in .github/scripts that read text from outside the repository.

The first byte picks one:
  0  pinned_tools: a pin in a workflow file. Replacing one pin reads back and leaves the others alone.
  1  pinned_tools: a release's recorded digest and its downloaded checksums file. What would be written
     into a workflow is 64 lower-case hex digits, or the update is refused (PinError).
  2  pinned_tools: a release version. One STABLE accepts is ASCII and converts with version_key.
  3  audit_main_commits: commit authors and finding lines. A cleaned cell is printable ASCII without
     Markdown table or mention characters; each finding becomes exactly one four-pipe table row.
  4  check_dco: a sign-off identity. normalize() is idempotent.
Any other exception, or a failed assertion, is a bug the fuzzer reports. Nothing here runs git or
reaches the network: pinned_tools.get is replaced before the first input.
"""

import sys

import atheris

# build.sh copies the scripts next to this file: the packed fuzzer cannot reach .github/scripts.
with atheris.instrument_imports():
    import audit_main_commits as audit
    import check_dco as dco
    import pinned_tools as pt

KEYS = ("GITLEAKS_VERSION", "version", "TRUFFLEHOG_SHA256")
TRUFFLEHOG = next(tool for tool in pt.TOOLS if tool.sha_key)
DOWNLOAD = {"body": b""}
pt.get = lambda url: DOWNLOAD["body"]


def check(ok: object, detail: object = "") -> None:
    """A failed check is the bug the fuzzer reports (an assert would vanish under python -O)."""
    if not ok:
        raise AssertionError(detail)


def pin_of(text: str, key: str) -> str | None:
    try:
        return pt.pinned(text, key)
    except pt.PinError:
        return None


def pins(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    for key in KEYS:
        if pin_of(text, key) is None:
            continue
        new = pt.replace(text, key, "9.8.7")
        check(pin_of(new, key) == "9.8.7")
        for other in KEYS:
            if other != key:
                check(pin_of(new, other) == pin_of(text, other), (key, other))


def digest(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    recorded = fdp.ConsumeUnicodeNoSurrogates(fdp.ConsumeIntInRange(0, 80))
    DOWNLOAD["body"] = fdp.ConsumeBytes(fdp.remaining_bytes())
    version = "3.0.0"
    release = {
        "tag_name": f"v{version}",
        "assets": [
            {"name": TRUFFLEHOG.asset.format(v=version), "digest": recorded},
            {"name": TRUFFLEHOG.checksums.format(v=version), "browser_download_url": "https://example.invalid/"},
        ],
    }
    try:
        found = pt.asset_digest(TRUFFLEHOG, version, release)
    except pt.PinError:
        return
    check(pt.SHA256.fullmatch(found), found)


def version(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    if pt.STABLE.fullmatch(text):
        check(len(pt.version_key(text)) == text.count(".") + 1)


def audit_cells(data: bytes) -> None:
    text = data.decode("utf-8", "replace")
    cell = audit.clean(text)
    check(len(cell) <= 200 and all(" " <= c <= "~" and c not in "|`<>@" for c in cell), cell)
    try:
        findings = audit.parse_findings(text)
    except audit.AuditError:
        return
    rows = [line for line in audit.issue_body(findings, "main").splitlines() if line.startswith("| `")]
    check(len(rows) == len(findings) and all(row.count("|") == 4 for row in rows), rows)


def identity(data: bytes) -> None:
    once = dco.normalize(data.decode("utf-8", "replace"))
    check(dco.normalize(once) == once, once)


PARSERS = (pins, digest, version, audit_cells, identity)


def test_one_input(data: bytes) -> None:
    if data:
        PARSERS[data[0] % len(PARSERS)](data[1:])


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
