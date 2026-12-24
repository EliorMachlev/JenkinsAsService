"""The hand-written part of a release's notes, from RELEASE-NOTES.md.

  python3 -I .github/scripts/release_notes.py <version> <output file>

Writes the section headed `## <version>` (or `## v<version>`) to the output file, empty when there is
none; the release workflow hands it to `gh release create --notes-file`, which puts it above the
generated list of pull requests. Fails while the `## Unreleased` section holds anything but blank lines:
those notes belong to this release, and its heading has not been renamed to the version yet. Standard
library only.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NOTES = Path("RELEASE-NOTES.md")
UNRELEASED = "Unreleased"
# A plain dotted version, as the release workflow's Set version step requires.
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")


class NotesError(Exception):
    pass


def sections(text: str) -> dict[str, str]:
    """The `## ` sections of text by heading, each body stripped. A heading repeated is an error."""
    found: dict[str, list[str]] = {}
    current: list[str] | None = None
    for line in text.splitlines():
        if line.startswith("## "):
            heading = line[3:].strip()
            if heading in found:
                raise NotesError(f"{NOTES}: the heading '## {heading}' appears twice")
            current = found[heading] = []
        elif line.startswith("# "):
            current = None
        elif current is not None:
            current.append(line)
    return {heading: "\n".join(lines).strip() for heading, lines in found.items()}


def notes_for(text: str, version: str) -> str:
    """The notes of version: its section's body, or "" when it has none."""
    if not VERSION.fullmatch(version):
        raise NotesError(f"'{version}' is not a dotted numeric version")
    found = sections(text)
    if found.get(UNRELEASED):
        raise NotesError(
            f"{NOTES}: '## {UNRELEASED}' still holds notes. Rename that heading to '## {version}' and add an "
            f"empty '## {UNRELEASED}' above it, then release again."
        )
    plain, prefixed = found.get(version), found.get("v" + version)
    if plain is not None and prefixed is not None:
        raise NotesError(f"{NOTES}: both '## {version}' and '## v{version}' are present")
    return (plain if plain is not None else prefixed) or ""


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    version, output = argv[1], Path(argv[2])
    try:
        notes = notes_for((ROOT / NOTES).read_text(encoding="utf-8"), version)
    except (NotesError, OSError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    output.write_text(notes + "\n" if notes else "", encoding="utf-8")
    print(f"release notes for {version}: {len(notes.splitlines())} line(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
