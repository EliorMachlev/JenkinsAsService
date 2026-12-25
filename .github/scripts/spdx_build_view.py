"""Write the build view of one architecture's release files as an SPDX 2.3 document.

Usage (from the repository root):
  python3 -I .github/scripts/spdx_build_view.py <build-record> <msi> <7z> <version> <tag> <out.json>
  python3 -I .github/scripts/spdx_build_view.py record <runtime> <sdk> <commit> <out-record.json>

The second form writes the build record, right after `dotnet publish -r <runtime>`: the SDK and commit
it is given, and the framework references and downloaded packs of the restore that publish ran
(obj/project.assets.json, which the next publish overwrites).

What the build used, as the build recorded it (no scan; Syft and the Microsoft SBOM tool write the
other views, from the shipped files):

- the MSI and the 7z archive, with their SHA-256, each containing the service;
- the service, built from this repository at the recorded commit;
- the NuGet packages it was built with: packages.lock.json's framework section plus the section of the
  record's runtime, with the SHA-512 the lock file pins and the dependency edges it lists;
- the .NET packs the build record lists (the publish action reads them from project.assets.json): the
  runtime pack of each framework reference and the host pack, which the single-file exe embeds, and
  Crossgen2, the ReadyToRun compiler. Packs restore downloads but nothing references (the ASP.NET Core and
  Windows Desktop runtimes) are left out;
- the build tools: the .NET SDK (recorded), Microsoft.NET.ILLink.Tasks (in the lock file, used only at
  publish), and WiX (the installer project's SDK and its lock file), which builds the MSI;
- the wizard's check DLL, which the MSI carries.

A build record that is not what the publish action writes is refused with a one-line error and exit
status 1, never a traceback. test_spdx_build_view.py checks this file.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

PROJECT = "JenkinsAsService"
PROJECT_URL = "https://github.com/EliorMachlev/JenkinsAsService"
SPDX_NAMESPACE_BASE = f"{PROJECT_URL}/spdx"
CREATOR_TOOL = "Tool: jenkinsasservice-spdx-build-view"
LICENSE = "BSD-3-Clause"
NOASSERTION = "NOASSERTION"
MICROSOFT = "Organization: Microsoft Corporation"

APP_LOCK = Path("src/JenkinsAsService/packages.lock.json")
APP_ASSETS = Path("src/JenkinsAsService/obj/project.assets.json")
INSTALLER_LOCK = Path("src/JenkinsAsService.Installer/packages.lock.json")
INSTALLER_PROJECT = Path("src/JenkinsAsService.Installer/JenkinsAsService.Installer.wixproj")

# Packages in the app's lock file that only run during the build.
BUILD_ONLY_PACKAGES = frozenset({"Microsoft.NET.ILLink.Tasks"})
HOST_PACK = "Microsoft.NETCore.App.Host.{rid}"
CROSSGEN_PACK = re.compile(r"Microsoft\.NETCore\.App\.Crossgen2\.[A-Za-z0-9-]+")

DOCUMENT_ID = "SPDXRef-DOCUMENT"
MSI_ID = "SPDXRef-Package-msi"
ARCHIVE_ID = "SPDXRef-Package-archive"
APP_ID = "SPDXRef-Package-app"
WIZARD_CHECK_ID = "SPDXRef-Package-wizard-check"
SDK_ID = "SPDXRef-Package-dotnet-sdk"
WIX_SDK_ID = "SPDXRef-Package-wix-sdk"

RUNTIME = re.compile(r"win-(x64|x86|arm64)")
VERSION = re.compile(r"[0-9]+(?:\.[0-9]+){1,3}")
NUGET_VERSION = re.compile(r"[0-9A-Za-z.+-]+")
PACK_NAME = re.compile(r"[A-Za-z0-9.-]+")
PINNED_RANGE = re.compile(r"\[(?P<low>[^,\]]+),\s*(?P<high>[^,\]]+)\]")
COMMIT = re.compile(r"[0-9a-f]{40}")
SPDX_ID_UNSAFE = re.compile(r"[^A-Za-z0-9.-]")
PROJECT_SDK = re.compile(r'<Project\b[^>]*?\sSdk\s*=\s*["\'](?P<sdk>[^"\']*)["\']')
WIX_SDK = re.compile(r"WixToolset\.Sdk/(?P<version>[0-9A-Za-z.+-]+)")

Package = dict[str, Any]
Relationship = dict[str, str]


class BuildRecordError(ValueError):
    """The build record, or a file it is read with, is not what the build writes."""


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise BuildRecordError(f"{path}: {e}") from None


def text(record: dict, field: str, pattern: re.Pattern[str]) -> str:
    value = record.get(field)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise BuildRecordError(f"{field} is missing or not what the publish action writes")
    return value


def pack_version(value: Any) -> str:
    """A pack version as project.assets.json writes it, "[10.0.16, 10.0.16]", or a plain version."""
    if not isinstance(value, str):
        raise BuildRecordError("a pack version is not a string")
    m = PINNED_RANGE.fullmatch(value.strip())
    if m:
        if m["low"].strip() != m["high"].strip():
            raise BuildRecordError(f"pack version {value} is a range, not one version")
        value = m["low"].strip()
    if not NUGET_VERSION.fullmatch(value):
        raise BuildRecordError(f"pack version {value!r} is not a version")
    return value


def check_build_record(record: Any) -> dict[str, Any]:
    """The record's fields, checked: runtime, sdk, commit, frameworkReferences, downloadDependencies."""
    if not isinstance(record, dict):
        raise BuildRecordError(f"the build record is not a JSON object but {type(record).__name__}")
    checked: dict[str, Any] = {
        "runtime": text(record, "runtime", RUNTIME),
        "sdk": text(record, "sdk", VERSION),
        "commit": text(record, "commit", COMMIT),
    }
    refs = record.get("frameworkReferences")
    if not isinstance(refs, list) or not refs or not all(isinstance(r, str) and PACK_NAME.fullmatch(r) for r in refs):
        raise BuildRecordError("frameworkReferences is missing or not a list of names")
    checked["frameworkReferences"] = refs
    downloads = record.get("downloadDependencies")
    if not isinstance(downloads, list) or not downloads:
        raise BuildRecordError("downloadDependencies is missing or empty")
    packs: dict[str, str] = {}
    for d in downloads:
        if not isinstance(d, dict) or not isinstance(d.get("name"), str) or not PACK_NAME.fullmatch(d["name"]):
            raise BuildRecordError("a downloadDependencies entry has no valid name")
        packs[d["name"]] = pack_version(d.get("version"))
    checked["packs"] = packs
    return checked


def spdx_id(prefix: str, *parts: str) -> str:
    return prefix + SPDX_ID_UNSAFE.sub("-", "-".join(parts))


def purl_nuget(name: str, version: str) -> list[dict[str, str]]:
    return [
        {
            "referenceCategory": "PACKAGE-MANAGER",
            "referenceType": "purl",
            "referenceLocator": f"pkg:nuget/{quote(name, safe='')}@{quote(version, safe='')}",
        }
    ]


def nuget_download(name: str, version: str) -> str:
    n, v = name.lower(), version.lower()
    return f"https://api.nuget.org/v3-flatcontainer/{quote(n, safe='')}/{quote(v, safe='')}/{quote(n, safe='')}.{quote(v, safe='')}.nupkg"


def relationship(element: str, kind: str, related: str) -> Relationship:
    return {"spdxElementId": element, "relationshipType": kind, "relatedSpdxElement": related}


def pkg(spdx_id_: str, name: str, version: str, download: str, **extra: Any) -> Package:
    p = {
        "SPDXID": spdx_id_,
        "name": name,
        "versionInfo": version,
        "downloadLocation": download,
        "filesAnalyzed": False,
        "licenseConcluded": NOASSERTION,
        "licenseDeclared": NOASSERTION,
        "copyrightText": NOASSERTION,
    }
    p.update(extra)
    return p


def nuget_pkg(name: str, version: str, content_hash: str | None = None, **extra: Any) -> Package:
    extra.setdefault("externalRefs", purl_nuget(name, version))
    if content_hash is not None:
        try:
            sha512 = base64.b64decode(content_hash, validate=True).hex()
        except (binascii.Error, ValueError):
            raise BuildRecordError(f"{name}: contentHash is not base64") from None
        if len(sha512) != 128:
            raise BuildRecordError(f"{name}: contentHash is not a SHA-512")
        extra["checksums"] = [{"algorithm": "SHA512", "checksumValue": sha512}]
    return pkg(spdx_id("SPDXRef-Package-nuget-", name, version), name, version, nuget_download(name, version), **extra)


def lock_packages(lock: Any, rid: str) -> dict[str, dict]:
    """The lock file's framework section with the runtime's section over it: name -> entry."""
    sections = lock.get("dependencies") if isinstance(lock, dict) else None
    if not isinstance(sections, dict):
        raise BuildRecordError(f"{APP_LOCK} has no dependencies")
    frameworks = [k for k in sections if "/" not in k]
    if len(frameworks) != 1:
        raise BuildRecordError(f"{APP_LOCK} has {len(frameworks)} framework sections, not one")
    runtime_section = f"{frameworks[0]}/{rid}"
    if runtime_section not in sections:
        raise BuildRecordError(f"{APP_LOCK} has no {runtime_section} section")
    merged: dict[str, dict] = {}
    for section in (frameworks[0], runtime_section):
        for name, entry in sections[section].items():
            if not isinstance(entry, dict) or not isinstance(entry.get("resolved"), str):
                raise BuildRecordError(f"{APP_LOCK}: {name} has no resolved version")
            if entry.get("type") != "Project":
                merged[name] = entry
    return merged


def nuget_packages(lock: Any, rid: str) -> tuple[list[Package], list[Relationship]]:
    entries = lock_packages(lock, rid)
    ids = {name: spdx_id("SPDXRef-Package-nuget-", name, e["resolved"]) for name, e in entries.items()}
    packages, rels = [], []
    for name, e in entries.items():
        if not NUGET_VERSION.fullmatch(e["resolved"]):
            raise BuildRecordError(f"{APP_LOCK}: {name} has version {e['resolved']!r}")
        packages.append(nuget_pkg(name, e["resolved"], e.get("contentHash")))
        if name in BUILD_ONLY_PACKAGES:
            rels.append(relationship(ids[name], "BUILD_TOOL_OF", APP_ID))
            continue
        if e.get("type") == "Direct":
            rels.append(relationship(APP_ID, "DEPENDS_ON", ids[name]))
        for dep in e.get("dependencies") or {}:
            if dep not in ids:
                raise BuildRecordError(f"{APP_LOCK}: {name} depends on {dep}, which the lock file does not list")
            rels.append(relationship(ids[name], "DEPENDS_ON", ids[dep]))
    return packages, rels


def pack_packages(build: dict[str, Any]) -> tuple[list[Package], list[Relationship]]:
    rid, packs = build["runtime"], build["packs"]
    packages, rels = [], []

    def add(name: str, kind: str, comment: str) -> None:
        p = nuget_pkg(name, packs[name], supplier=MICROSOFT, comment=comment)
        packages.append(p)
        rels.append(relationship(APP_ID, kind, p["SPDXID"]) if kind == "DEPENDS_ON" else relationship(p["SPDXID"], kind, APP_ID))

    for ref in build["frameworkReferences"]:
        runtime_pack = f"{ref}.Runtime.{rid}"
        if runtime_pack not in packs:
            raise BuildRecordError(f"the build record lists no {runtime_pack}")
        add(runtime_pack, "DEPENDS_ON", "Runtime pack, embedded in the self-contained single-file exe.")
    # Restore downloads the host pack only for a RID other than the build machine's: for its own (win-x64 on
    # the x64 runner) the SDK carries it, and the .NET SDK package below stands for it.
    host = HOST_PACK.format(rid=rid)
    if host in packs:
        add(host, "DEPENDS_ON", "Host pack: the single-file host the exe is built on.")
    crossgen = [name for name in packs if CROSSGEN_PACK.fullmatch(name)]
    if len(crossgen) != 1:
        raise BuildRecordError(f"the build record lists {len(crossgen)} Crossgen2 packs, not one")
    add(crossgen[0], "BUILD_TOOL_OF", "ReadyToRun compiler.")
    return packages, rels


def wix_packages(project: Path, lock: Any) -> tuple[list[Package], list[Relationship]]:
    # The Sdk attribute of the root <Project> element, read with a regular expression rather than an XML
    # parser: nothing else in the file is needed, and the stdlib parser expands entities (Semgrep refuses it).
    try:
        root = PROJECT_SDK.search(project.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError) as e:
        raise BuildRecordError(f"{project}: {e}") from None
    sdk = root["sdk"] if root else ""
    m = WIX_SDK.fullmatch(sdk)
    if not m:
        raise BuildRecordError(f"{project} does not name a WixToolset.Sdk version")
    packages = [nuget_pkg("WixToolset.Sdk", m["version"], SPDXID=WIX_SDK_ID)]
    rels = [relationship(WIX_SDK_ID, "BUILD_TOOL_OF", MSI_ID)]
    sections = lock.get("dependencies") if isinstance(lock, dict) else None
    if not isinstance(sections, dict):
        raise BuildRecordError(f"{INSTALLER_LOCK} has no dependencies")
    for section in sections.values():
        for name, e in section.items():
            if not isinstance(e, dict) or not isinstance(e.get("resolved"), str) or not NUGET_VERSION.fullmatch(e["resolved"]):
                raise BuildRecordError(f"{INSTALLER_LOCK}: {name} has no resolved version")
            p = nuget_pkg(name, e["resolved"], e.get("contentHash"))
            packages.append(p)
            rels.append(relationship(p["SPDXID"], "BUILD_TOOL_OF", MSI_ID))
    return packages, rels


def build_document(
    record: Any, msi: Path, archive: Path, version: str, tag: str, app_lock: Any, installer_lock: Any, wixproj: Path
) -> dict[str, Any]:
    build = check_build_record(record)
    if not VERSION.fullmatch(version):
        raise BuildRecordError(f"version {version!r} is not a dotted numeric version")
    if not tag or tag.strip() != tag or "/" in tag:
        raise BuildRecordError(f"tag {tag!r} is not a release tag")
    arch = RUNTIME.fullmatch(build["runtime"])[1]
    name = f"{PROJECT}_{version}_{arch}"
    for path, suffix in ((msi, ".msi"), (archive, ".7z")):
        if path.name != name + suffix:
            raise BuildRecordError(f"{path.name} is not {name}{suffix}: the record is for {build['runtime']}")
    release = f"{PROJECT_URL}/releases/download/{quote(tag, safe='')}"
    source = f"git+{PROJECT_URL}.git@{build['commit']}"

    packages = [
        pkg(MSI_ID, msi.name, version, f"{release}/{msi.name}",
            checksums=[{"algorithm": "SHA256", "checksumValue": file_sha256(msi)}],
            licenseDeclared=LICENSE, primaryPackagePurpose="INSTALL"),
        pkg(ARCHIVE_ID, archive.name, version, f"{release}/{archive.name}",
            checksums=[{"algorithm": "SHA256", "checksumValue": file_sha256(archive)}],
            licenseDeclared=LICENSE, primaryPackagePurpose="ARCHIVE"),
        pkg(APP_ID, PROJECT, version, source, licenseDeclared=LICENSE, primaryPackagePurpose="APPLICATION",
            sourceInfo=f"Built from commit {build['commit']}, self-contained single-file for {build['runtime']}."),
        pkg(WIZARD_CHECK_ID, f"{PROJECT}.WizardCheck", version, source, licenseDeclared=LICENSE,
            primaryPackagePurpose="LIBRARY", comment="The installer wizard's check DLL, carried in the MSI."),
        pkg(SDK_ID, ".NET SDK", build["sdk"], "https://dotnet.microsoft.com/download/dotnet", supplier=MICROSOFT,
            primaryPackagePurpose="APPLICATION"),
    ]
    rels = [
        relationship(DOCUMENT_ID, "DESCRIBES", MSI_ID),
        relationship(DOCUMENT_ID, "DESCRIBES", ARCHIVE_ID),
        relationship(MSI_ID, "CONTAINS", APP_ID),
        relationship(ARCHIVE_ID, "CONTAINS", APP_ID),
        relationship(MSI_ID, "CONTAINS", WIZARD_CHECK_ID),
        relationship(SDK_ID, "BUILD_TOOL_OF", APP_ID),
    ]
    for more, more_rels in (
        nuget_packages(app_lock, build["runtime"]),
        pack_packages(build),
        wix_packages(wixproj, installer_lock),
    ):
        packages += more
        rels += more_rels
    seen: set[str] = set()
    for p in packages:
        if p["SPDXID"] in seen:
            raise BuildRecordError(f"two packages share the identifier {p['SPDXID']}")
        seen.add(p["SPDXID"])

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": DOCUMENT_ID,
        "name": name,
        "documentNamespace": f"{SPDX_NAMESPACE_BASE}/{name}-{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": [CREATOR_TOOL],
        },
        "documentDescribes": [MSI_ID, ARCHIVE_ID],
        "packages": packages,
        "relationships": rels,
    }


def make_record(runtime: str, sdk: str, commit: str, assets: Any) -> dict[str, Any]:
    """The build record of one publish, from its project.assets.json; checked before it is returned."""
    project = assets.get("project") if isinstance(assets, dict) else None
    frameworks = project.get("frameworks") if isinstance(project, dict) else None
    if not isinstance(frameworks, dict) or len(frameworks) != 1:
        raise BuildRecordError(f"{APP_ASSETS} does not have one target framework")
    (framework,) = frameworks.values()
    if not isinstance(framework, dict):
        raise BuildRecordError(f"{APP_ASSETS}: the target framework is not an object")
    refs = framework.get("frameworkReferences")
    downloads = framework.get("downloadDependencies")
    record = {
        "runtime": runtime,
        "sdk": sdk,
        "commit": commit,
        "frameworkReferences": sorted(refs) if isinstance(refs, dict) else refs,
        "downloadDependencies": [
            {"name": d.get("name"), "version": d.get("version")} if isinstance(d, dict) else d
            for d in downloads
        ] if isinstance(downloads, list) else downloads,
    }
    build = check_build_record(record)
    # The packs of the runtime published are what the record is for: a record without them is refused here,
    # in the publish step, not later when the SBOM is written.
    pack_packages(build)
    return record


def main(argv: list[str]) -> int:
    if len(argv) == 6 and argv[1] == "record":
        runtime, sdk, commit, out = argv[2:]
        try:
            record = make_record(runtime, sdk, commit, read_json(APP_ASSETS))
        except BuildRecordError as e:
            print(f"::error::{APP_ASSETS}: {e}", file=sys.stderr)
            return 1
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
        return 0
    if len(argv) != 7:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    record, msi, archive, version, tag, out = argv[1:]
    try:
        doc = build_document(
            read_json(Path(record)), Path(msi), Path(archive), version, tag,
            read_json(APP_LOCK), read_json(INSTALLER_LOCK), INSTALLER_PROJECT,
        )
    except (BuildRecordError, OSError) as e:
        print(f"::error::{record}: {e}", file=sys.stderr)
        return 1
    Path(out).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
