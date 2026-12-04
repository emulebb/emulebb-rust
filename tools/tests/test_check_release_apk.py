"""Check the APK gate's independent producer inputs and rerun boundaries."""

from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_release_apk import check_apk_identity, expected_workflow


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

    def test_universal_apk_requires_a_manually_selected_branch(self):
        environment = {
            "GITHUB_ACTIONS": "true", "GITHUB_WORKFLOW_SHA": self.workflow["workflowSha"],
            "GITHUB_REPOSITORY": self.workflow["repository"], "GITHUB_RUN_ID": self.workflow["runId"],
            "GITHUB_RUN_ATTEMPT": "1", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF_TYPE": "branch",
        }
        self.assertEqual(expected_workflow(environment, "a" * 40, "1", universal_api28=True), self.workflow)
        for overrides in ({"GITHUB_EVENT_NAME": "schedule"}, {"GITHUB_REF_TYPE": "tag"}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(RuntimeError, "manual branch"):
                expected_workflow({**environment, **overrides}, "a" * 40, "1", universal_api28=True)


if __name__ == "__main__":
    unittest.main()
