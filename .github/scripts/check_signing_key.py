"""Check that every published fingerprint of the release signing key is the key's real one.

The fingerprint is the SHA-256 of the DER public key in docs/release-signing-key.pem (what
`openssl pkey -pubin -outform DER | sha256sum` prints). release.yml pins it as SIGNER_FINGERPRINT
(the secret must match it before anything is signed), and Security.md and docs/installation.html
give it to users (installation.html twice: the text and the verification script).
docs/release-allowed-signers.txt carries the same key in OpenSSH form, for `git verify-tag` on the release
tags the workflow signs with it. Rotating the key means changing all five together; this fails when one
is left behind, naming it.

  python3 -I .github/scripts/check_signing_key.py
  python3 -I .github/scripts/check_signing_key.py --write-fingerprint FINGERPRINT.txt

The second form, after the same check, writes the fingerprint to the file (release.yml publishes it next to
the key, as FINGERPRINT.txt). Nothing is written when the check fails.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PEM = Path("docs/release-signing-key.pem")
RELEASE = Path(".github/workflows/release.yml")
ALLOWED_SIGNERS = Path("docs/release-allowed-signers.txt")
# file -> how many times the fingerprint must appear in it
PUBLISHED = {Path("Security.md"): 1, Path("docs/installation.html"): 2}

PEM_BODY = re.compile(r"-----BEGIN PUBLIC KEY-----\s*(?P<body>[A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----")
PINNED = re.compile(r"^\s*SIGNER_FINGERPRINT:\s*(?P<value>\S+)\s*$", re.MULTILINE)


def public_der(pem: str) -> bytes:
    matches = PEM_BODY.findall(pem)
    if len(matches) != 1:
        raise ValueError(f"expected one PUBLIC KEY block, found {len(matches)}")
    try:
        return base64.b64decode("".join(matches[0].split()), validate=True)
    except binascii.Error as error:
        raise ValueError(f"the PUBLIC KEY block is not base64: {error}") from error


def fingerprint(pem: str) -> str:
    return hashlib.sha256(public_der(pem)).hexdigest()


def openssh(der: bytes) -> str:
    """The P-256 key as OpenSSH writes it: its SubjectPublicKeyInfo ends with the 65-byte point."""
    def field(value: bytes) -> bytes:
        return struct.pack(">I", len(value)) + value
    blob = field(b"ecdsa-sha2-nistp256") + field(b"nistp256") + field(der[-65:])
    return "ecdsa-sha2-nistp256 " + base64.b64encode(blob).decode()


def problems(root: Path) -> tuple[str | None, list[str]]:
    try:
        der = public_der((root / PEM).read_text(encoding="ascii"))
    except (OSError, ValueError) as error:
        return None, [f"{PEM}: {error}"]
    expected = hashlib.sha256(der).hexdigest()
    found = []
    signers = [line.split() for line in (root / ALLOWED_SIGNERS).read_text(encoding="ascii").splitlines()
               if line.strip() and not line.lstrip().startswith("#")]
    # Lines of earlier keys may stay (with a valid-before) for the tags they signed; the current key once.
    if [" ".join(line[-2:]) for line in signers].count(openssh(der)) != 1:
        found.append(f"{ALLOWED_SIGNERS}: expected one line ending in the key's OpenSSH form {openssh(der)}")
    pinned = PINNED.findall((root / RELEASE).read_text(encoding="utf-8"))
    if pinned != [expected]:
        found.append(f"{RELEASE}: SIGNER_FINGERPRINT is {pinned or 'missing'}, the key's is {expected}")
    for path, want in PUBLISHED.items():
        got = (root / path).read_text(encoding="utf-8").count(expected)
        if got != want:
            found.append(f"{path}: the fingerprint appears {got} time(s), expected {want}")
    return expected, found


def main(argv: list[str]) -> int:
    if len(argv) not in (1, 3) or (len(argv) == 3 and argv[1] != "--write-fingerprint"):
        print(__doc__.split("\n\n")[2], file=sys.stderr)
        return 2
    expected, found = problems(ROOT)
    for problem in found:
        print(f"::error::{problem}")
    if not found:
        print(f"release signing key {expected}: release.yml, Security.md, docs/installation.html and "
              f"{ALLOWED_SIGNERS} agree")
        if len(argv) == 3:
            Path(argv[2]).write_text(f"{expected}\n", encoding="ascii", newline="\n")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
