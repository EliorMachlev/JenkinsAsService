"""Check that every published fingerprint of the release signing key is the key's real one.

The fingerprint is the SHA-256 of the DER public key in docs/release-signing-key.pem (what
`openssl pkey -pubin -outform DER | sha256sum` prints). release.yml pins it as SIGNER_FINGERPRINT
(the secret must match it before anything is signed), and Security.md and docs/installation.html
give it to users (installation.html twice: the text and the verification script). Rotating the key
means changing all four together; this fails when one is left behind, naming it.

  python3 -I .github/scripts/check_signing_key.py
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PEM = Path("docs/release-signing-key.pem")
RELEASE = Path(".github/workflows/release.yml")
# file -> how many times the fingerprint must appear in it
PUBLISHED = {Path("Security.md"): 1, Path("docs/installation.html"): 2}

PEM_BODY = re.compile(r"-----BEGIN PUBLIC KEY-----\s*(?P<body>[A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----")
PINNED = re.compile(r"^\s*SIGNER_FINGERPRINT:\s*(?P<value>\S+)\s*$", re.MULTILINE)


def fingerprint(pem: str) -> str:
    matches = PEM_BODY.findall(pem)
    if len(matches) != 1:
        raise ValueError(f"expected one PUBLIC KEY block, found {len(matches)}")
    try:
        der = base64.b64decode("".join(matches[0].split()), validate=True)
    except binascii.Error as error:
        raise ValueError(f"the PUBLIC KEY block is not base64: {error}") from error
    return hashlib.sha256(der).hexdigest()


def problems(root: Path) -> tuple[str | None, list[str]]:
    try:
        expected = fingerprint((root / PEM).read_text(encoding="ascii"))
    except (OSError, ValueError) as error:
        return None, [f"{PEM}: {error}"]
    found = []
    pinned = PINNED.findall((root / RELEASE).read_text(encoding="utf-8"))
    if pinned != [expected]:
        found.append(f"{RELEASE}: SIGNER_FINGERPRINT is {pinned or 'missing'}, the key's is {expected}")
    for path, want in PUBLISHED.items():
        got = (root / path).read_text(encoding="utf-8").count(expected)
        if got != want:
            found.append(f"{path}: the fingerprint appears {got} time(s), expected {want}")
    return expected, found


def main() -> int:
    expected, found = problems(ROOT)
    for problem in found:
        print(f"::error::{problem}")
    if not found:
        print(f"release signing key {expected}: release.yml, Security.md and docs/installation.html agree")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
