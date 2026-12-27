"""Write the SBOMs of each architecture's release files: CycloneDX 1.6 and three SPDX files, each from a
different generator at the highest version it writes.

  JenkinsAsService_<v>_<arch>.cdx.json          CycloneDX 1.6  Syft, over the 7z archive's files
  JenkinsAsService_<v>_<arch>.build.spdx.json   SPDX 2.3       the build view (spdx_build_view.py)
  JenkinsAsService_<v>_<arch>.syft.spdx3.json   SPDX 3.0.1     Syft, over the 7z archive's files
  JenkinsAsService_<v>_<arch>.msft.spdx3.json   SPDX 3.0       Microsoft's SBOM tool, over the same files

Usage (from the repository root, after the release files are built and renamed):
  python -I .github/scripts/make_sboms.py <version> <tag> <arch>...

Reads, per architecture, JenkinsAsService_<v>_<arch>.msi and .7z and build-records/win-<arch>.json (the
publish action writes it), and writes the four files next to them. The archive is extracted and scanned,
so the scanned files are the shipped ones. Each file is validated: CycloneDX against its schema by the
CycloneDX project's CLI, SPDX by the SPDX project's validator (tools-java, needs java) for the 2.3 and
Syft files and by the Microsoft tool's own for its file. SBOM_EXTRA_CYCLONEDX (space-separated paths, may
be empty) names more CycloneDX files to validate the same way: the release's project SBOM.

The tools are downloaded for Windows x64, the release runner, each pinned to a version and the SHA-256 of
its download (environment: SYFT_VERSION/_SHA256, SBOM_TOOL_VERSION/_SHA256, SPDX_TOOLS_VERSION/_SHA256,
CYCLONEDX_CLI_VERSION/_SHA256, set in .github/actions/sboms/action.yml, where pinned_tools.py updates them), and refused before use if
the digest differs. Standard library only. A failure is one ::error:: line and exit status 1.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

PROJECT = "JenkinsAsService"
SPDX_NAMESPACE_BASE = "https://github.com/EliorMachlev/JenkinsAsService/spdx"
SPDX_VALID_MESSAGE = "This SPDX Document is valid."
CYCLONEDX_SPEC = re.compile(r"1\.[0-9]")
BUILD_VIEW = Path(__file__).with_name("spdx_build_view.py")
RECORDS = Path("build-records")
ARCHITECTURES = ("x64", "x86", "arm64")
SUFFIXES = (".cdx.json", ".build.spdx.json", ".syft.spdx3.json", ".msft.spdx3.json")

VERSION = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){1,3}")
SHA256 = re.compile(r"[0-9a-f]{64}")
ATTEMPTS = 3

# HTTPS only, as in pinned_tools.py: no file:, ftp:, data: or plain http: handler, so neither a URL nor a
# redirect can read a local file or leave TLS.
OPENER = urllib.request.OpenerDirector()
for handler in (
    urllib.request.UnknownHandler(),
    urllib.request.HTTPDefaultErrorHandler(),
    urllib.request.HTTPRedirectHandler(),
    urllib.request.HTTPErrorProcessor(),
    urllib.request.HTTPSHandler(),
):
    OPENER.add_handler(handler)


class SbomError(RuntimeError):
    """A tool, an input or a result that is not what it must be."""


@dataclass(frozen=True)
class Pin:
    """One downloaded tool: version, digest, and where its release puts the Windows x64 download."""

    name: str
    env: str  # prefix of the <ENV>_VERSION / <ENV>_SHA256 variables
    url: str  # {v} = version

    def resolve(self, environ: dict[str, str]) -> tuple[str, str, str]:
        version = environ.get(f"{self.env}_VERSION", "")
        digest = environ.get(f"{self.env}_SHA256", "")
        if not VERSION.fullmatch(version):
            raise SbomError(f"{self.env}_VERSION is not set to a version")
        if not SHA256.fullmatch(digest):
            raise SbomError(f"{self.env}_SHA256 is not set to a SHA-256")
        return version, digest, self.url.format(v=version)


SYFT = Pin("syft", "SYFT", "https://github.com/anchore/syft/releases/download/v{v}/syft_{v}_windows_amd64.zip")
SBOM_TOOL = Pin("sbom-tool", "SBOM_TOOL", "https://github.com/microsoft/sbom-tool/releases/download/v{v}/sbom-tool-win-x64.exe")
SPDX_TOOLS = Pin("tools-java", "SPDX_TOOLS", "https://github.com/spdx/tools-java/releases/download/v{v}/tools-java-{v}.zip")
CYCLONEDX_CLI = Pin("cyclonedx-cli", "CYCLONEDX_CLI", "https://github.com/CycloneDX/cyclonedx-cli/releases/download/v{v}/cyclonedx-win-x64.exe")


@dataclass(frozen=True)
class Tools:
    syft: Path
    sbom_tool: Path
    tools_java: Path
    cyclonedx: Path


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def fetch_verified(url: str, digest: str, dest: Path, opener=OPENER) -> Path:
    """Download url to dest; refused (and removed) unless its SHA-256 is digest."""
    partial = dest.with_name(dest.name + ".part")
    for attempt in range(1, ATTEMPTS + 1):
        try:
            with opener.open(url, timeout=60) as response, partial.open("wb") as f:
                shutil.copyfileobj(response, f)
            break
        except (urllib.error.URLError, OSError) as e:
            if attempt == ATTEMPTS:
                raise SbomError(f"{url}: {e}") from None
            time.sleep(5 * attempt)
    actual = sha256_of(partial)
    if actual != digest:
        partial.unlink()
        raise SbomError(f"{url}: SHA-256 {actual}, pinned {digest}")
    partial.replace(dest)
    return dest


def extract_member(archive: Path, member: str, dest: Path) -> Path:
    """One named file out of a verified zip, written as dest (no other member, no path from the archive)."""
    with zipfile.ZipFile(archive) as z:
        try:
            info = z.getinfo(member)
        except KeyError:
            raise SbomError(f"{archive.name} has no {member}") from None
        with z.open(info) as src, dest.open("wb") as out:
            shutil.copyfileobj(src, out)
    return dest


def install_tools(tools_dir: Path, environ: dict[str, str]) -> Tools:
    tools_dir.mkdir(parents=True, exist_ok=True)
    v, digest, url = SYFT.resolve(environ)
    syft_zip = fetch_verified(url, digest, tools_dir / "syft.zip")
    syft = extract_member(syft_zip, "syft.exe", tools_dir / "syft.exe")
    v, digest, url = SBOM_TOOL.resolve(environ)
    sbom_tool = fetch_verified(url, digest, tools_dir / "sbom-tool.exe")
    v, digest, url = SPDX_TOOLS.resolve(environ)
    tj_zip = fetch_verified(url, digest, tools_dir / "tools-java.zip")
    tools_java = extract_member(tj_zip, f"tools-java-{v}-jar-with-dependencies.jar", tools_dir / "tools-java.jar")
    v, digest, url = CYCLONEDX_CLI.resolve(environ)
    cyclonedx = fetch_verified(url, digest, tools_dir / "cyclonedx.exe")
    return Tools(syft, sbom_tool, tools_java, cyclonedx)


def run(args: list[str | Path], **kwargs) -> subprocess.CompletedProcess[str]:
    """Run a tool; its output is shown, and a non-zero exit is an error naming it."""
    # UTF-8 with replacement, not the locale's code page: on Windows that is cp1252, which sbom-tool's output
    # does not decode in, and a reader thread that fails leaves stdout None.
    program = shutil.which(str(args[0]))  # java comes from PATH, the other tools are paths already
    if program is None:
        raise SbomError(f"{args[0]} is not installed or not executable")
    result = subprocess.run([program, *map(str, args[1:])], text=True, encoding="utf-8", errors="replace",
                            capture_output=True, check=False, **kwargs)
    sys.stderr.write((result.stdout or "") + (result.stderr or ""))
    if result.returncode != 0:
        raise SbomError(f"{Path(str(args[0])).name} {args[1]} exited with {result.returncode}")
    return result


def fresh_dir(path: Path) -> Path:
    shutil.rmtree(path, ignore_errors=True)
    path.mkdir(parents=True)
    return path


def validate_spdx(tools: Tools, path: Path) -> None:
    # The SPDX library fetches the license list from spdx.org unless told otherwise; the jar's own copy keeps
    # validation offline and the same on every run. Both names: the current one and the legacy one.
    offline = ["-Dorg.spdx.useJARLicenseInfoOnly=true", "-DSPDXParser.OnlyUseLocalLicenses=true"]
    result = run(["java", *offline, "-jar", tools.tools_java, "Verify", path])
    if SPDX_VALID_MESSAGE not in result.stdout + result.stderr:
        raise SbomError(f"{path.name} did not validate")


def validate_cyclonedx(tools: Tools, path: Path) -> None:
    """Schema validation (offline: the CLI carries the schemas) at the version the file declares."""
    try:
        spec = json.loads(path.read_text(encoding="utf-8-sig")).get("specVersion")
    except (OSError, ValueError, AttributeError) as e:
        raise SbomError(f"{path.name} is not a CycloneDX JSON document: {e}") from None
    if not isinstance(spec, str) or not CYCLONEDX_SPEC.fullmatch(spec):
        raise SbomError(f"{path.name} declares no CycloneDX specVersion")
    run([tools.cyclonedx, "validate", "--input-file", path, "--input-format", "json",
         "--input-version", "v" + spec.replace(".", "_"), "--fail-on-errors"])


def check_msft_validation(report: Path) -> None:
    try:
        result = json.loads(report.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as e:
        raise SbomError(f"the Microsoft SBOM tool's validation report: {e}") from None
    if not isinstance(result, dict) or result.get("Result") != "Success":
        errors = result.get("ValidationErrors") if isinstance(result, dict) else None
        raise SbomError(f"the Microsoft SBOM tool's validation: {result.get('Result') if isinstance(result, dict) else result}; {errors}")


def release_name(version: str, arch: str) -> str:
    return f"{PROJECT}_{version}_{arch}"


def sboms_for(tools: Tools, version: str, tag: str, arch: str, work: Path, out: Path) -> list[Path]:
    """The four SBOMs of one architecture, each validated."""
    base = release_name(version, arch)
    msi, archive = out / f"{base}.msi", out / f"{base}.7z"
    record = RECORDS / f"win-{arch}.json"
    for path in (msi, archive, record):
        if not path.is_file():
            raise SbomError(f"{path} is missing")
    print(f"SBOMs for {base}", file=sys.stderr)

    root = fresh_dir(work / f"sbom-root-{arch}")
    run(["7z", "x", "-y", f"-o{root}", archive])
    syft_args = ["--source-name", PROJECT, "--source-version", version, "-q"]
    # Syft's update check is the one call it would make: off.
    syft_env = {**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"}
    targets = {s: out / f"{base}{s}" for s in SUFFIXES}

    # 1. CycloneDX 1.6 (Syft, the archive's files).
    run([tools.syft, f"dir:{root}", "-o", f"cyclonedx-json@1.6={targets['.cdx.json']}", *syft_args], env=syft_env)
    # 2. SPDX 2.3: the build view.
    run([sys.executable, "-I", BUILD_VIEW, record, msi, archive, version, tag, targets[".build.spdx.json"]])
    # 3. SPDX 3.0.1 (Syft, the archive's files).
    run([tools.syft, f"dir:{root}", "-o", f"spdx-json@3.0={targets['.syft.spdx3.json']}", *syft_args], env=syft_env)
    # 4. SPDX 3.0 (Microsoft's SBOM tool).
    drop = fresh_dir(work / f"sbom-drop-{arch}")
    run([tools.sbom_tool, "generate", "-b", root, "-bc", root, "-pn", PROJECT, "-pv", version, "-ps", PROJECT,
         "-m", drop, "-nsb", SPDX_NAMESPACE_BASE, "-mi", "SPDX:3.0", "-V", "Error"])
    shutil.copyfile(drop / "_manifest" / "spdx_3.0" / "manifest.spdx.json", targets[".msft.spdx3.json"])

    validate_cyclonedx(tools, targets[".cdx.json"])
    for path in (targets[".build.spdx.json"], targets[".syft.spdx3.json"]):
        validate_spdx(tools, path)
    report = work / f"msft-validation-{arch}.json"
    run([tools.sbom_tool, "validate", "-b", root, "-m", drop / "_manifest", "-o", report, "-mi", "SPDX:3.0", "-V", "Error"])
    check_msft_validation(report)
    for path in targets.values():
        if not path.is_file() or path.stat().st_size == 0:
            raise SbomError(f"{path.name} was not written")
    shutil.rmtree(root, ignore_errors=True)
    shutil.rmtree(drop, ignore_errors=True)
    return list(targets.values())


def check_arguments(version: str, tag: str, archs: list[str]) -> None:
    if not VERSION.fullmatch(version):
        raise SbomError(f"version {version!r} is not a dotted numeric version")
    if not tag or tag.strip() != tag or "/" in tag:
        raise SbomError(f"tag {tag!r} is not a release tag")
    if not archs or len(set(archs)) != len(archs) or any(a not in ARCHITECTURES for a in archs):
        raise SbomError(f"architectures {archs} are not a list of {', '.join(ARCHITECTURES)}")


def main(argv: list[str], environ: dict[str, str] | None = None) -> int:
    environ = dict(os.environ) if environ is None else environ
    if len(argv) < 4:
        print(__doc__.split("\n\n")[2], file=sys.stderr)
        return 2
    version, tag, archs = argv[1], argv[2], argv[3:]
    try:
        check_arguments(version, tag, archs)
        work = Path(environ.get("RUNNER_TEMP") or ".sbom-work")
        tools = install_tools(work / "sbom-tools", environ)
        for arch in archs:
            sboms_for(tools, version, tag, arch, work, Path())
        for extra in environ.get("SBOM_EXTRA_CYCLONEDX", "").split():
            validate_cyclonedx(tools, Path(extra))
    except SbomError as e:
        print(f"::error::{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
