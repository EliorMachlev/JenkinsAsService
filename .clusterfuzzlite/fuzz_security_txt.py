"""Atheris fuzz target for .github/scripts/security_txt.py.

The first two bytes move the clock up to about 90 years either way; the rest is read as a security.txt.
problems() must return one-line messages (the check prints each as a workflow command), expires() must
give an aware time or refuse with its own message, and renew() must either refuse because the file does
not have exactly one Expires, or change only that line, after which the file expires on the renewed date.
Any other exception, or a failed assertion, is a bug the fuzzer reports.
"""

import datetime
import sys

import atheris

# build.sh copies .github/scripts/security_txt.py next to this file: the packed fuzzer cannot reach the
# repository's .github/scripts folder.
with atheris.instrument_imports():
    import security_txt as st

SITE = "jenkinsasservice.machlev.org"
NOW = datetime.datetime(2026, 12, 22, tzinfo=datetime.UTC)


def check(ok: object, detail: object = "") -> None:
    """A failed check is the bug the fuzzer reports (an assert would vanish under python -O)."""
    if not ok:
        raise AssertionError(detail)


def test_one_input(data: bytes) -> None:
    now = NOW + datetime.timedelta(days=int.from_bytes(data[:2], "little") - 0x8000)
    text = data[2:].decode("utf-8", "replace")

    for issue in st.problems(text, SITE, now):
        check("\n" not in issue and "\r" not in issue, issue)

    try:
        check(st.expires(text).tzinfo is not None)
    except ValueError as error:
        check(str(error).startswith(("expected one Expires, found", "Expires ")), error)

    count = sum(name == "expires" for _, name, _ in st.entries(text)[0])
    try:
        new = st.renew(text, now)
    except ValueError as error:
        check(count != 1 and str(error) == f"expected one Expires line, found {count}", error)
        return
    check(count == 1)
    before, after = st.lines(text), st.lines(new)
    check(len(before) == len(after))
    check(sum(old != line for old, line in zip(before, after, strict=True)) <= 1)
    check(st.expires(new) == datetime.datetime.fromisoformat(st.renewed(now)))


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
