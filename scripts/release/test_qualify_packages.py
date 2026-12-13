"""Exercise qualification against the actual packed Release outputs without a feed."""

import json
from pathlib import Path
import runpy
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

import qualify_packages as q


class PackageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.version = q.ET.parse(q.ROOT / "Directory.Build.props").findtext(".//Version")
        cls.manifest = q.qualify(cls.folder, cls.version, cls.revision)
        cls.core, = [i for i in cls.manifest["artifacts"] if i["metadata"]["packageId"] == "Incursa.Quic"]

    def test_complete_sign_only_batch(self):
        self.assertEqual(5, len(self.manifest["artifacts"]))
        self.assertEqual({}, self.manifest["artifactMetadata"])
        self.assertEqual([], self.manifest["evidence"])
        self.assertEqual(self.revision, self.manifest["sourceCommitSha"])
        with self.assertRaisesRegex(ValueError, "Unexpected candidate files"):
            with TemporaryDirectory() as temp:
                q.qualify(Path(temp), self.version, self.revision)

    def test_reject_modified_adapter(self):
        adapter, = [p for p in q.PROFILE["packages"] if p["id"] == "Incursa.Quic.Diagnostics.Qlog"]
        name = adapter["id"] + "." + self.version + ".nupkg"
        with ZipFile(self.folder / name) as source:
            entries = {key: source.read(key) for key in source.namelist()}
        spec = adapter["id"] + ".nuspec"
        cases = {
            "wrong Rio icon": {"icon.png": b"wrong"},
            "unexpected archive members": {"lib/net10.0/Incursa.Qlog.dll": b"extra"},
            "differs from Release output": {"lib/net10.0/Incursa.Quic.Qlog.dll": b"other"},
            "unexpected dependencies": {spec: entries[spec].replace(b"Incursa.Qlog.Quic", b"Unknown")},
            "wrong version": {spec: entries[spec].replace(b"<version>", b"<version>9.")},
            "repository mismatch": {spec: entries[spec].replace(self.revision.encode(), b"other")},
        }
        for error, changes in cases.items():
            with self.subTest(error=error), TemporaryDirectory() as temp:
                path = Path(temp) / name
                with ZipFile(path, "w") as edited:
                    for key, data in (entries | changes).items():
                        edited.writestr(key, data)
                with self.assertRaisesRegex(ValueError, error):
                    q.check_package(path, adapter, self.version, self.revision)

    def test_require_one_protected_signed_intent(self):
        env = dict(GITHUB_REPOSITORY="incursa/quic-dotnet", GITHUB_REPOSITORY_ID="1200007383",
                   GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_RUN_ATTEMPT="1",
                   GITHUB_REF="refs/heads/main", GITHUB_REF_PROTECTED="true",
                   GITHUB_SHA=self.revision, GITHUB_WORKFLOW_SHA=self.revision,
                   GITHUB_WORKFLOW_REF="incursa/quic-dotnet/.github/workflows/publish-nuget-packages.yml@refs/heads/main",
                   SIGNED_ONLY="true", SIGN_ONLY="true", PROMOTION="false", VERSION=self.version)
        q.check_intent(env, self.version)
        q.check_intent(env | {"SIGN_ONLY": "false", "PROMOTION": "true"}, self.version)
        for key, value in dict(GITHUB_REF_PROTECTED="false", GITHUB_RUN_ATTEMPT="2", GITHUB_EVENT_NAME="push",
                               GITHUB_REF="refs/tags/v1.0.0", GITHUB_WORKFLOW_SHA="other", GITHUB_REPOSITORY_ID="1",
                               SIGN_ONLY="false", PROMOTION="true", SIGNED_ONLY="", VERSION="invalid").items():
            with self.subTest(key=key), self.assertRaises(ValueError):
                q.check_intent(env | {key: value}, self.version)

    def test_prepare_requires_qualified_bytes_and_explicit_intent(self):
        prepare = runpy.run_path(str(q.ROOT / ".github/signing/prepare-nuget.py"))["prepare"]
        env = dict(GITHUB_SHA=self.revision, GITHUB_REPOSITORY=q.PROFILE["repository"],
                   REQUESTED_VERSION=self.version, SIGNED_ONLY="true", SIGN_ONLY="true", PROMOTION="false")

        def construct(inputs, manifest):
            with TemporaryDirectory() as temp, patch.dict(prepare.__globals__, ENV=inputs):
                source = Path(temp) / "qualified"
                target = Path(temp) / "candidate"
                shutil.copytree(self.folder, source)
                if manifest is not None:
                    (source / "release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                prepare(source, target, "nuget-packages", list(q.SIBLINGS), 1024 ** 3)
                return json.loads((target / "release-manifest.json").read_bytes())

        self.assertEqual({}, construct(env, self.manifest)["artifactMetadata"])
        promotion = env | {"SIGN_ONLY": "false", "PROMOTION": "true"}
        self.assertEqual({"publicationDestination": "public"},
                         construct(promotion, self.manifest)["artifactMetadata"])
        for changes in ({"SIGNED_ONLY": ""}, {"PROMOTION": "true"}, {"SIGN_ONLY": "false"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "one signed release mode"):
                construct(env | changes, self.manifest)
        with self.assertRaisesRegex(ValueError, "qualification manifest"):
            construct(env, None)
        stale = self.manifest | {"artifacts": [a | {"sha256": "0" * 64} for a in self.manifest["artifacts"]]}
        with self.assertRaisesRegex(ValueError, "manifest disagrees"):
            construct(env, stale)

    def test_conformance_belongs_to_core(self):
        assembly = q.sha((q.ROOT / "src/Incursa.Quic/bin/Release/net10.0/Incursa.Quic.dll").read_bytes())
        summary = {
            "schemaVersion": "incursa.quic.package-backed-raw-quic-conformance.v1",
            "package": {"id": "Incursa.Quic", "version": self.version, "sha256": self.core["sha256"],
                        "assemblySha256": assembly},
            "server": {"binarySha256": assembly}, "sourceRootOverride": {"present": False},
            "tests": {"passed": 5, "failed": 0, "total": 5},
        }
        q.check_conformance(summary, self.manifest)
        for field, changes in (("package", {"sha256": "stale"}), ("tests", {"passed": 4}),
                               ("server", {"binarySha256": "wrong"}), ("sourceRootOverride", {"present": True})):
            with self.subTest(field=field), self.assertRaises(ValueError):
                q.check_conformance(summary | {field: summary[field] | changes}, self.manifest)


if __name__ == "__main__":
    import sys

    PackageTests.folder = Path(sys.argv.pop(1))
    PackageTests.revision = sys.argv.pop(1)
    unittest.main()
