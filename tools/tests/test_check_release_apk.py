"""Check the APK gate's independent producer inputs and rerun boundaries."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_release_apk import check_apk_identity, check_peer_payload, check_standalone_payload, expected_workflow


class ReleaseApkTests(unittest.TestCase):
    def setUp(self):
        self.materials = {
            "emulebbRust": "a" * 40,
            "emulebbBuild": "b" * 40,
            "emulebbTooling": "c" * 40,
            "emulebbMiniupnp": "d" * 40,
            "emulebbLibpcpnatpmp": "e" * 40,
        }
        self.version = "0.1.0-beta.1.nightly.20000101.gaaaaaaa"
        self.workflow = {
            "repository": "emulebb/emulebb-rust", "runId": "10", "workflowSha": "a" * 40, "runAttempt": "1",
        }
        self.arguments = {
            "materials": self.materials, "version": self.version, "code": 12,
            "apk_sha256": "f" * 64, "workflow": self.workflow,
        }
        self.manifest = {
            "sourceDirty": False,
            "buildIdentity": {"sourceRevision": "a" * 40, "version": self.version, "channel": "nightly"},
            "versionCode": 12,
            "origin": "github-actions",
            "workflow": deepcopy(self.workflow),
            "source": {name: {"commit": pin} for name, pin in self.materials.items()},
            "apk": {"path": f"emulebb-rust-v{self.version}-android-universal.apk", "sha256": "f" * 64},
        }

    def test_standalone_apks_require_the_complete_manifest_bound_inventory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stem = f"emulebb-rust-v{self.version}-android-"
            records = {}
            for suffix in ("universal.apk", "universal.apk.manifest.json", "universal.sbom.spdx.json"):
                (root / (stem + suffix)).touch()
            for abi in ("arm64-v8a", "armeabi-v7a", "x86_64"):
                raw = abi.encode()
                path = root / f"{stem}{abi}.apk"
                path.write_bytes(raw)
                records[abi] = {"path": path.name, "sizeBytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
            check_standalone_payload(root, {"standaloneApks": records}, version=self.version)
            with self.assertRaisesRegex(RuntimeError, "all three"):
                check_standalone_payload(root, {"standaloneApks": {}}, version=self.version)
            records["x86_64"]["path"] = "../other.apk"
            with self.assertRaisesRegex(RuntimeError, "path or size"):
                check_standalone_payload(root, {"standaloneApks": records}, version=self.version)
            records["x86_64"]["path"] = path.name
            path.write_bytes(b"B" * len(raw))
            with self.assertRaisesRegex(RuntimeError, "bytes differ"):
                check_standalone_payload(root, {"standaloneApks": records}, version=self.version)

    def test_rejects_wrong_independent_identity_after_harness_admission(self):
        check_apk_identity(self.manifest, **self.arguments)
        for field, value in (
            ("apk", {"path": self.manifest["apk"]["path"], "sha256": "e" * 64}),
            ("buildIdentity", {**self.manifest["buildIdentity"], "channel": "development"}),
            ("source", {**self.manifest["source"], "emulebbBuild": {"commit": "a" * 40}}),
            ("sourceDirty", True),
            ("versionCode", 13),
            ("workflow", {**self.workflow, "runAttempt": "2"}),
            ("origin", "local-development"),
        ):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                check_apk_identity({**self.manifest, field: value}, **self.arguments)

    def test_stable_apk_must_match_explicit_channel_version_and_source(self):
        version = "1.2.3"
        manifest = {**self.manifest,
                    "buildIdentity": {"sourceRevision": "a" * 40, "version": version, "channel": "stable"},
                    "apk": {**self.manifest["apk"], "path": f"emulebb-rust-v{version}-android-universal.apk"}}
        options = {**self.arguments, "version": version, "channel": "stable"}
        check_apk_identity(manifest, **options)
        for key, value in (("channel", "nightly"), ("version", "1.2.4"), ("sourceRevision", "b" * 40)):
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "prepared release identity"):
                check_apk_identity({**manifest, "buildIdentity": {**manifest["buildIdentity"], key: value}}, **options)

    def test_reexecution_accepts_exact_earlier_producer_only_inside_the_same_run(self):
        environment = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_WORKFLOW_SHA": self.workflow["workflowSha"],
            "GITHUB_REPOSITORY": self.workflow["repository"],
            "GITHUB_RUN_ID": self.workflow["runId"],
            "GITHUB_RUN_ATTEMPT": "2",
        }
        self.assertEqual(expected_workflow(environment, "a" * 40, "1"), self.workflow)
        for context, attempt in (
            ({**environment, "GITHUB_ACTIONS": "false"}, "1"),
            ({**environment, "GITHUB_WORKFLOW_SHA": "b" * 40}, "1"),
            ({**environment, "GITHUB_RUN_ID": ""}, "1"),
            (environment, "01"),
            (environment, "3"),
        ):
            with self.subTest(context=context, attempt=attempt), self.assertRaises(RuntimeError):
                expected_workflow(context, "a" * 40, attempt)

    def test_peer_gate_rejects_wrong_source_run_and_bytes_before_guest_boot(self):
        environment = {
            "GITHUB_ACTIONS": "true", "GITHUB_WORKFLOW_SHA": self.workflow["workflowSha"],
            "GITHUB_REPOSITORY": self.workflow["repository"], "GITHUB_RUN_ID": self.workflow["runId"],
            "GITHUB_RUN_ATTEMPT": "2", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF_TYPE": "branch",
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / f"emulebb-rust-v{self.version}-android-x86_64.tar.zst"
            sbom = root / f"emulebb-rust-v{self.version}-android-x86_64.sbom.spdx.json"
            manifest = root / (archive.name + ".manifest.json")
            archive.write_bytes(b"native")
            sbom.write_bytes(b"sbom")
            metadata = {
                "source": self.manifest["source"], "sourceDirty": False, "origin": "github-actions",
                "workflow": self.workflow, "schema": "emulebb.android.native-package/1", "asset": archive.name,
                "version": self.version, "channel": "nightly", "abi": "x86_64", "target": "x86_64-linux-android",
                "distribution": "native-shell", "runtimeExecution": "not-run", "sbom": sbom.name,
                "sha256": hashlib.sha256(b"native").hexdigest(), "sbomSha256": hashlib.sha256(b"sbom").hexdigest(),
            }
            options = dict(materials=self.materials, version=self.version, environment=environment, universal_api28=True)
            manifest.write_text(json.dumps(metadata), encoding="utf-8")
            self.assertEqual(check_peer_payload(root, **options), metadata["sha256"])
            for field, value in (
                ("source", {**metadata["source"], "emulebbBuild": {"commit": "a" * 40}}),
                ("workflow", {**self.workflow, "runId": "11"}),
                ("workflow", {**self.workflow, "runAttempt": "3"}),
            ):
                manifest.write_text(json.dumps({**metadata, field: value}), encoding="utf-8")
                with self.subTest(field=field), self.assertRaises(RuntimeError):
                    check_peer_payload(root, **options)
            manifest.write_text(json.dumps(metadata), encoding="utf-8")
            archive.write_bytes(b"changed")
            with self.assertRaisesRegex(RuntimeError, "bytes differ"):
                check_peer_payload(root, **options)

    def test_universal_apk_admits_manual_branch_and_scheduled_main(self):
        environment = {
            "GITHUB_ACTIONS": "true", "GITHUB_WORKFLOW_SHA": self.workflow["workflowSha"],
            "GITHUB_REPOSITORY": self.workflow["repository"], "GITHUB_RUN_ID": self.workflow["runId"],
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF_TYPE": "branch",
        }
        for event, ref in (("workflow_dispatch", "refs/heads/feature"), ("workflow_dispatch", "refs/heads/main"),
                           ("schedule", "refs/heads/main")):
            with self.subTest(event=event, ref=ref):
                context = {**environment, "GITHUB_EVENT_NAME": event, "GITHUB_REF": ref}
                self.assertEqual(expected_workflow(context, "a" * 40, "1", universal_api28=True), self.workflow)
        for overrides in ({"GITHUB_EVENT_NAME": "schedule"},
                          {"GITHUB_EVENT_NAME": "schedule", "GITHUB_REF": "refs/heads/feature"},
                          {"GITHUB_EVENT_NAME": "pull_request"}, {"GITHUB_REF_TYPE": "tag"}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(RuntimeError, "manual branch run or scheduled main"):
                expected_workflow({**environment, **overrides}, "a" * 40, "1", universal_api28=True)

    def test_stable_universal_apk_admits_only_tag_or_manual_events(self):
        environment = {"GITHUB_ACTIONS": "true", "GITHUB_WORKFLOW_SHA": self.workflow["workflowSha"],
                       "GITHUB_REPOSITORY": self.workflow["repository"], "GITHUB_RUN_ID": self.workflow["runId"],
                       "GITHUB_RUN_ATTEMPT": "1"}
        for event, ref_type in (("push", "tag"), ("workflow_dispatch", "tag"), ("workflow_dispatch", "branch")):
            with self.subTest(event=event, ref_type=ref_type):
                context = {**environment, "GITHUB_EVENT_NAME": event, "GITHUB_REF_TYPE": ref_type}
                self.assertEqual(expected_workflow(context, "a" * 40, "1", universal_api28=True, channel="stable"),
                                 self.workflow)
                with self.assertRaisesRegex(RuntimeError, "stable APK admission requires"):
                    expected_workflow(context, "a" * 40, "1", channel="stable")
        for event, ref_type in (("push", "branch"), ("pull_request", "branch"), ("schedule", "branch")):
            with self.subTest(event=event), self.assertRaisesRegex(RuntimeError, "stable APK admission requires"):
                expected_workflow({**environment, "GITHUB_EVENT_NAME": event, "GITHUB_REF_TYPE": ref_type},
                                  "a" * 40, "1", universal_api28=True, channel="stable")


if __name__ == "__main__":
    unittest.main()
