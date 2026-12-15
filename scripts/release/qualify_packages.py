"""Check the complete release build before staging a NuGet candidate."""

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[2]
PROFILE = json.loads((ROOT / ".github/signing/producer-profile.json").read_bytes())
PROFILE_SHA256 = "6ca1efbad728225460dbc8c2c257b9afbadef9593980c7182d401b03b90f5be7"
RIO_SHA256 = "285afd328504cf349935ac7f2f42956dde3c087e1736058356df9b1d19d71b11"
SIBLINGS = {
    "Incursa.Qpack": (),
    "Incursa.Quic": (),
    "Incursa.Quic.Diagnostics.Qlog": ("Incursa.Quic", "Incursa.Quic.Http3"),
    "Incursa.Quic.Dns": ("Incursa.Quic",),
    "Incursa.Quic.Http3": ("Incursa.Qpack", "Incursa.Quic"),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_intent(env, version):
    repo = PROFILE["repository"]
    require(env["GITHUB_REPOSITORY"] == repo and env["GITHUB_REPOSITORY_ID"] == str(PROFILE["repository_id"])
            and env["GITHUB_EVENT_NAME"] == "workflow_dispatch" and env["GITHUB_RUN_ATTEMPT"] == "1"
            and env["GITHUB_REF_PROTECTED"] == "true" and env["GITHUB_REF"] == "refs/heads/main"
            and env["GITHUB_WORKFLOW_REF"] == f"{repo}/{PROFILE['workflow']}@refs/heads/main"
            and env["GITHUB_WORKFLOW_SHA"] == env["GITHUB_SHA"], "Expected first protected main dispatch")
    require(env["SIGNED_ONLY"] == "true" and (env["SIGN_ONLY"], env["PROMOTION"])
            in {("true", "false"), ("false", "true")}, "Choose exactly one signed release mode")
    require(env["VERSION"] == version, "Version differs from Directory.Build.props")


def check_package(path, package, version, revision):
    identity = package["id"]
    member, = package["members"]
    dll = member["path"]
    project = ROOT / package["project"]
    spec = identity + ".nuspec"
    with ZipFile(path) as archive:
        names = archive.namelist()
        core, = [n for n in names if re.fullmatch(
            r"package/services/metadata/core-properties/[a-f0-9]{32}\.psmdcp", n)]
        expected = [spec, core, "_rels/.rels", "[Content_Types].xml", "README.md", "icon.png",
                    dll, dll[:-4] + ".xml"]
        require(sorted(names) == sorted(expected), f"{identity}: unexpected archive members")
        for name in (dll, dll[:-4] + ".xml"):
            built = project.parent / "bin/Release" / name.removeprefix("lib/")
            require(built.stat().st_size and archive.read(name) == built.read_bytes(),
                    f"{identity}: {name} differs from Release output")
        require(sha(archive.read("icon.png")) == RIO_SHA256, f"{identity}: wrong Rio icon")
        require(archive.read("README.md") == (project.parent / "README.md").read_bytes(),
                f"{identity}: wrong package readme")
        metadata, = ET.fromstring(archive.read(spec)).findall("{*}metadata")
        for key, value in (("id", identity), ("version", version), ("authors", PROFILE["authors"]),
                           ("readme", "README.md"), ("icon", "icon.png")):
            field, = metadata.findall("{*}" + key)
            require(field.text == value, f"{identity}: wrong {key}")
        repository, = metadata.findall("{*}repository")
        require(repository.get("commit") == revision and repository.get("type") == "git"
                and repository.get("url") == "https://github.com/" + PROFILE["repository"],
                f"{identity}: repository mismatch")
        dependencies, = metadata.findall("{*}dependencies")
        group, = dependencies
        require(group.tag.endswith("}group") and group.get("targetFramework") == "net10.0",
                f"{identity}: unexpected framework")
        wanted = [(name, version) for name in SIBLINGS[identity]]
        if identity == "Incursa.Quic.Diagnostics.Qlog":
            wanted.extend([("Incursa.Qlog", "1.1.3"), ("Incursa.Qlog.Quic", "1.1.3")])
        actual = [(dep.attrib["id"], dep.attrib["version"]) for dep in group.findall("{*}dependency")]
        require(len(group) == len(actual) and sorted(actual) == sorted(wanted),
                f"{identity}: unexpected dependencies")


def qualify(folder, version, revision):
    require(sha(json.dumps(PROFILE, sort_keys=True, separators=(",", ":")).encode()) == PROFILE_SHA256,
            "Unreviewed ownership profile")
    require(re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version)
            and re.fullmatch("[a-f0-9]{40}", revision), "Expected stable version and commit")
    names = [f"{p['id']}.{version}.nupkg" for p in PROFILE["packages"]]
    require(sorted(p.name for p in folder.iterdir()) == sorted(names), "Unexpected candidate files")
    items = []
    for name, package in zip(names, PROFILE["packages"]):
        path = folder / name
        check_package(path, package, version, revision)
        items.append({"file": name, "sha256": sha(path.read_bytes()),
                      "metadata": {"packageId": package["id"], "packageVersion": version}})
    return {"schemaVersion": 1, "artifactKind": "nuget-packages", "artifactMetadata": {},
            "sourceRepository": PROFILE["repository"], "sourceCommitSha": revision,
            "releaseVersion": version, "artifacts": items, "evidence": []}


def check_conformance(summary, manifest):
    core, = [i for i in manifest["artifacts"] if i["metadata"]["packageId"] == "Incursa.Quic"]
    package = summary["package"]
    require(summary["schemaVersion"] == "incursa.quic.package-backed-raw-quic-conformance.v1"
            and package["id"] == "Incursa.Quic" and package["version"] == manifest["releaseVersion"]
            and package["sha256"].lower() == core["sha256"]
            and package["assemblySha256"] == summary["server"]["binarySha256"]
            and package["assemblySha256"] == sha((ROOT / "src/Incursa.Quic/bin/Release/net10.0/Incursa.Quic.dll").read_bytes())
            and summary["sourceRootOverride"]["present"] is False
            and summary["tests"]["passed"] == summary["tests"]["total"] == 5
            and summary["tests"]["failed"] == 0, "Missing or mismatched package conformance")


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    version = ET.parse(ROOT / "Directory.Build.props").findtext(".//Version")
    check_intent(os.environ, version)
    manifest = qualify(folder, version, os.environ["GITHUB_SHA"])
    check_conformance(json.loads(Path(sys.argv[2]).read_bytes()), manifest)
    (folder / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
