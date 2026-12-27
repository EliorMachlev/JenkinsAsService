"""Fail the TruffleHog job on any finding that is not a reviewed non-secret (EXCEPTIONS.md #12).

Reads TruffleHog's JSON lines (``trufflehog ... --json``) on stdin. A finding is skipped when the
SHA-256 of its exact value (``RawV2``, else ``Raw``) is listed in the ignore file; every other
finding is reported as an error annotation with its detector, file, line, commit and value hash,
and fails the run. The value itself is never printed.

Usage: trufflehog git file://. --json ... | python3 -I trufflehog_gate.py IGNORE_FILE
Exit: 0 = no unreviewed finding, 1 = findings, 2 = bad input or ignore file.
"""

import hashlib
import json
import re
import sys
from pathlib import Path

_SHA256 = re.compile(r"[0-9a-f]{64}")


def _escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_property(text: str) -> str:
    return _escape_data(text).replace(":", "%3A").replace(",", "%2C")


def load_ignored(lines):
    """Return the set of SHA-256 values in an ignore file; '#' starts a comment."""
    ignored = set()
    for number, line in enumerate(lines, 1):
        entry = line.split("#", 1)[0].strip()
        if not entry:
            continue
        if not _SHA256.fullmatch(entry):
            raise ValueError(f"line {number}: not a lower-case SHA-256")
        ignored.add(entry)
    return ignored


def value_hash(finding: dict) -> str:
    raw = finding.get("RawV2") or finding.get("Raw") or ""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def gate(stream, ignored, out):
    """Report unreviewed findings to out; return (unreviewed, skipped, hashes used)."""
    unreviewed = skipped = 0
    used = set()
    for number, raw in enumerate(stream, 1):
        line = raw.strip()
        if not line:
            continue
        try:
            finding = json.loads(line)
        except json.JSONDecodeError:
            # The line is not echoed: it may hold a secret.
            raise ValueError(f"input line {number} is not JSON") from None
        if not isinstance(finding, dict) or "DetectorName" not in finding:
            raise ValueError(f"input line {number} is not a TruffleHog finding")
        digest = value_hash(finding)
        if digest in ignored:
            used.add(digest)
            skipped += 1
            continue
        unreviewed += 1
        git = finding.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
        path = str(git.get("file", ""))
        lineno = str(git.get("line", ""))
        commit = str(git.get("commit", ""))[:12]
        detector = str(finding.get("DetectorName", ""))
        out.write(
            f"::error file={_escape_property(path)},line={_escape_property(lineno)}::"
            + _escape_data(f"TruffleHog {detector} finding in commit {commit}, value SHA-256 {digest}")
            + "\n"
        )
    return unreviewed, skipped, used


def main(argv) -> int:
    if len(argv) != 2:
        sys.stderr.write("usage: trufflehog_gate.py IGNORE_FILE < trufflehog.jsonl\n")
        return 2
    try:
        with Path(argv[1]).open(encoding="utf-8") as handle:
            ignored = load_ignored(handle)
        unreviewed, skipped, used = gate(sys.stdin, ignored, sys.stdout)
    except (OSError, ValueError) as error:
        sys.stdout.write(f"::error::{_escape_data(f'{argv[1]}: {error}')}\n")
        return 2
    for digest in sorted(ignored - used):
        sys.stdout.write(f"::warning::{_escape_data(f'{argv[1]}: {digest} matched no finding; remove it')}\n")
    print(f"{unreviewed} unreviewed finding(s), {skipped} skipped as reviewed (EXCEPTIONS.md #12)")
    return 1 if unreviewed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
