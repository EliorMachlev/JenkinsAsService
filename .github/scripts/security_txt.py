"""Check and renew docs/.well-known/security.txt (RFC 9116).

  python3 -I .github/scripts/security_txt.py check    # the file is valid and has 30+ days left
  python3 -I .github/scripts/security_txt.py status   # days left; due/current/new to $GITHUB_OUTPUT
  python3 -I .github/scripts/security_txt.py renew    # move Expires to RENEW_DAYS from today

check fails on a line that is not a comment or a `Field: value`, a missing Contact, an Expires that is
missing, repeated, not an RFC 3339 time, past, fewer than MIN_DAYS away or more than a year away, a
Contact/Canonical/Policy that is not https (Contact may also be mailto: or tel:), a repeated
Preferred-Languages, or no Canonical naming the site in docs/CNAME. status calls it due once fewer
than DUE_DAYS are left. Standard library only.
"""

from __future__ import annotations

import datetime
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECURITY_TXT = Path("docs/.well-known/security.txt")
CNAME = Path("docs/CNAME")
MIN_DAYS = 30  # check fails below this: the monthly renewal issue had three months to act
DUE_DAYS = 120  # status opens the renewal issue below this
RENEW_DAYS = 335  # renew writes a date this far ahead: under RFC 9116's year, on a midnight
MAX_DAYS = 366

FIELD = re.compile(r"^(?P<name>[A-Za-z0-9-]+): (?P<value>\S.*)$")
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
EXPIRES_LINE = re.compile(r"^Expires: .*$", re.MULTILINE)


def fields(text: str) -> tuple[list[tuple[str, str]], list[str]]:
    """([(lower-case name, value)], problems) for every line that is not blank or a comment."""
    found, problems = [], []
    for number, line in enumerate(text.splitlines(), 1):
        line = line.rstrip("\r")
        if not line.strip() or line.startswith("#"):
            continue
        match = FIELD.match(line)
        if match is None:
            problems.append(f"line {number} is not a comment or a 'Field: value' line")
        else:
            found.append((match["name"].lower(), match["value"].strip()))
    return found, problems


def expires(text: str) -> datetime.datetime:
    values = [v for n, v in fields(text)[0] if n == "expires"]
    if len(values) != 1:
        raise ValueError(f"expected one Expires, found {len(values)}")
    if not RFC3339.match(values[0]):
        raise ValueError(f"Expires {values[0]!r} is not an RFC 3339 time")
    return datetime.datetime.fromisoformat(values[0])


def problems(text: str, site: str, now: datetime.datetime) -> list[str]:
    found, issues = fields(text)
    by_name: dict[str, list[str]] = {}
    for name, value in found:
        by_name.setdefault(name, []).append(value)
    contacts = by_name.get("contact", [])
    if not contacts:
        issues.append("no Contact")
    for value in contacts:
        if not value.startswith(("https://", "mailto:", "tel:")):
            issues.append(f"Contact {value!r} is not https:, mailto: or tel:")
    for name in ("canonical", "policy", "encryption", "acknowledgments", "hiring"):
        for value in by_name.get(name, []):
            if not value.startswith("https://"):
                issues.append(f"{name.title()} {value!r} is not https")
    if len(by_name.get("preferred-languages", [])) > 1:
        issues.append("Preferred-Languages is repeated")
    canonical = f"https://{site}/.well-known/security.txt"
    if canonical not in by_name.get("canonical", []):
        issues.append(f"no Canonical {canonical}")
    try:
        when = expires(text)
    except ValueError as error:
        issues.append(str(error))
    else:
        left = when - now
        if left < datetime.timedelta(days=MIN_DAYS):
            issues.append(f"Expires {when.isoformat()} is {left.days} days away, under {MIN_DAYS}: renew it")
        elif left > datetime.timedelta(days=MAX_DAYS):
            issues.append(f"Expires {when.isoformat()} is more than a year away")
    return issues


def renewed(now: datetime.datetime) -> str:
    return (now + datetime.timedelta(days=RENEW_DAYS)).strftime("%Y-%m-%dT00:00:00.000Z")


def renew(text: str, now: datetime.datetime) -> str:
    if len(EXPIRES_LINE.findall(text)) != 1:
        raise ValueError("expected one Expires line")
    return EXPIRES_LINE.sub(f"Expires: {renewed(now)}", text)


def main(argv: list[str], now: datetime.datetime | None = None) -> int:
    now = now or datetime.datetime.now(datetime.UTC)
    if len(argv) != 1 or argv[0] not in ("check", "status", "renew"):
        print("usage: security_txt.py check|status|renew", file=sys.stderr)
        return 2
    path = ROOT / SECURITY_TXT
    text = path.read_text(encoding="utf-8")
    if argv[0] == "check":
        site = (ROOT / CNAME).read_text(encoding="utf-8").strip().lower()
        found = problems(text, site, now)
        for problem in found:
            print(f"::error file={SECURITY_TXT}::{problem}")
        if not found:
            print(f"{SECURITY_TXT}: OK, expires {expires(text).date()}")
        return 1 if found else 0
    if argv[0] == "renew":
        path.write_text(renew(text, now), encoding="utf-8")
        print(f"Expires: {renewed(now)}")
        return 0
    when = expires(text)
    left = (when - now).days
    due = when - now < datetime.timedelta(days=DUE_DAYS)
    current = when.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    print(f"Expires {current}: {left} days left; " + (f"renew to {renewed(now)}" if due else "nothing to do"))
    output = os.environ.get("GITHUB_OUTPUT")
    if output:
        with open(output, "a", encoding="utf-8") as out:
            out.write(f"due={'true' if due else 'false'}\ncurrent={current}\nnew={renewed(now)}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
