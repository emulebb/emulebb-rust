"""Reject drift between the requested producer, GitHub asset and staged binary."""

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from zipfile import ZipFile


SPEC = importlib.util.spec_from_file_location(
    "rest_ci_replay", Path(__file__).resolve().parents[1] / "rest_ci_replay.py",
)
REPLAY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REPLAY)
REPO, BRANCH = "emulebb/emulebb-rust", "fix/testing"
SOURCE, ARCHIVE_SHA = "a" * 40, "b" * 64
PINS = {"harnessSha": "c" * 40, "toolingSha": "d" * 40, "openapiSha256": "e" * 64}


class RestCiReplayTests(unittest.TestCase):
    def test_shutdown_inputs_match_all_verified_manifest_values(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "outputs"
            env = dict(os.environ, GITHUB_OUTPUT=str(output))
            command = [sys.executable, "-I", "-B", str(REPLAY.REPO / "tools/rest_ci_replay.py"), "source-inputs"]
            subprocess.run(command, cwd=folder, env=env, check=True, timeout=30)
            manifest = json.loads((REPLAY.REPO / "tools/ci-toolchain.json").read_bytes())
            self.assertEqual(output.read_text(encoding="utf-8").splitlines(), [
                "harnessSha=" + manifest["inputs"]["emulebb-build-tests"],
                "toolingSha=" + manifest["inputs"]["emulebb-tooling"],
                "openapiSha256=" + manifest["openapi_sha256"],
            ])

    def test_source_inputs_reject_invalid_manifest_pins_before_output(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "tools").mkdir()
            path = root / "tools/ci-toolchain.json"
            for key in ("emulebb-build-tests", "emulebb-tooling", "openapi_sha256"):
                manifest = json.loads((REPLAY.REPO / "tools/ci-toolchain.json").read_bytes())
                target = manifest if key == "openapi_sha256" else manifest["inputs"]
                target[key] += "\nextra=value"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "hexadecimal digest"):
                    REPLAY.source_inputs(root)

    def test_only_the_exact_successful_producer_attempt_is_admitted(self):
        run = {
            "id": 11, "run_attempt": 2, "head_sha": SOURCE, "head_branch": BRANCH,
            "head_repository": {"full_name": REPO}, "path": ".github/workflows/ci.yml",
            "event": "workflow_dispatch",
        }
        job = {
            "name": REPLAY.PRODUCER_JOB, "conclusion": "success",
            "run_id": 11, "run_attempt": 2, "head_sha": SOURCE,
        }
        asset = {
            "id": 12, "name": REPLAY.producer_name(SOURCE, 2), "expired": False,
            "digest": f"sha256:{ARCHIVE_SHA}", "size_in_bytes": 12,
            "workflow_run": {
                "id": 11, "head_sha": SOURCE, "head_branch": BRANCH,
                "repository_id": 13, "head_repository_id": 13,
            },
        }

        def verify(run, job, asset):
            REPLAY.verify_producer(run, {"jobs": [job]}, asset, repo=REPO, branch=BRANCH, source=SOURCE,
                                   run_id=11, attempt=2, asset_id=12, archive_sha=ARCHIVE_SHA)

        verify(run, job, asset)
        for index, field, changed in (
            (0, "run_attempt", 1), (0, "head_branch", "fix/another"),
            (0, "event", "pull_request"), (0, "path", ".github/workflows/nightly.yml"),
            (1, "conclusion", "failure"), (1, "run_attempt", 3),
            (2, "id", 999), (2, "name", REPLAY.producer_name(SOURCE, 1)),
            (2, "digest", f"sha256:{'0' * 64}"), (2, "expired", True),
        ):
            with self.subTest(index=index, field=field, changed=changed):
                values = copy.deepcopy((run, job, asset))
                values[index][field] = changed
                with self.assertRaises(RuntimeError):
                    verify(*values)

    def test_archive_digest_entries_pins_and_binary_are_verified_before_handoff(self):
        daemon_data = b"native synthetic daemon bytes"
        receipt = {
            "schema": REPLAY.SCHEMA, "sourceSha": SOURCE, "runId": 11, "attempt": 2,
            "builderSha": "f" * 40, "binarySha256": hashlib.sha256(daemon_data).hexdigest(), **PINS,
        }
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "artifact.zip"
            destination = Path(tmp) / "stage" / "emulebb-rust"

            def write(bundle_receipt, extra=None):
                with ZipFile(archive, "w") as bundle:
                    bundle.writestr("emulebb-rust", daemon_data)
                    bundle.writestr(REPLAY.RECEIPT_NAME, json.dumps(bundle_receipt))
                    if extra:
                        bundle.writestr(extra, "")

            def stage(digest=None):
                return REPLAY.stage_archive(archive, destination, archive_sha=digest or REPLAY.file_sha256(archive),
                                            source=SOURCE, run_id=11, attempt=2, pins=PINS)

            write(receipt)
            with self.assertRaisesRegex(RuntimeError, "archive digest"):
                stage("0" * 64)
            write(receipt, "../unexpected")
            with self.assertRaisesRegex(RuntimeError, "exactly"):
                stage()
            write({**receipt, "harnessSha": "0" * 40})
            with self.assertRaisesRegex(RuntimeError, "expected REST inputs"):
                stage()
            self.assertFalse(destination.exists())
            write(receipt)
            self.assertEqual(stage(), receipt)
            self.assertEqual(destination.read_bytes(), daemon_data)


if __name__ == "__main__":
    unittest.main()
