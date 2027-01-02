"""Exercise immutable REST preflight inputs without the Rust compiler."""

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
import check_rest_contract as REST
from check_release_preflight import OPENAPI_CONTRACT


def commit(root: Path) -> str:
    environment = os.environ | {
        "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
    }
    for arguments in (["init", "--quiet"], ["add", "."], ["commit", "--quiet", "-m", "Fixture"]):
        subprocess.run(["git", *arguments], cwd=root, env=environment, check=True, capture_output=True)
    return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()


class RestContractPreflightTests(unittest.TestCase):
    def test_only_exact_checkouts_and_digest_reach_the_validator(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, harness, tooling = (root / name for name in ("rust", "harness", "tooling"))
            checker = harness / "scripts/check-rust-openapi-routes.py"
            checker.parent.mkdir(parents=True)
            checker.write_text("print('Fixture')\n", encoding="utf-8")
            contract = tooling / OPENAPI_CONTRACT
            contract.parent.mkdir(parents=True)
            contract.write_bytes(b"openapi: 3.1.0\n")
            toolchain = source / "tools/ci-toolchain.json"
            toolchain.parent.mkdir(parents=True)
            digest = hashlib.sha256(contract.read_bytes()).hexdigest()
            pins = {"emulebb-build-tests": commit(harness), "emulebb-tooling": commit(tooling)}

            def write_manifest(harness_sha: str, openapi_sha: str) -> None:
                inputs = pins | {"emulebb-build-tests": harness_sha}
                toolchain.write_text(json.dumps({"inputs": inputs, "openapi_sha256": openapi_sha}), encoding="utf-8")

            write_manifest(pins["emulebb-build-tests"], digest)
            output = root / "outputs"
            REST.write_checkout_pins(source, output)
            self.assertEqual(output.read_text(encoding="utf-8").splitlines(), [
                f"harness_sha={pins['emulebb-build-tests']}",
                f"tooling_sha={pins['emulebb-tooling']}",
            ])
            with (patch.object(REST, "check_openapi_routes") as dispatch,
                  patch.object(REST, "check_windows_profile_import_collection") as profiles):
                with self.assertRaisesRegex(RuntimeError, "REST Harness checkout does not exist"):
                    REST.check_pinned_contract(source, root / "missing", tooling)
                write_manifest("0" * 40, digest)
                with self.assertRaisesRegex(RuntimeError, "REST Harness must be a clean Git root"):
                    REST.check_pinned_contract(source, harness, tooling)
                write_manifest(pins["emulebb-build-tests"], "0" * 64)
                with self.assertRaisesRegex(RuntimeError, "OpenAPI digest differs"):
                    REST.check_pinned_contract(source, harness, tooling)
                dispatch.assert_not_called()
                profiles.assert_not_called()

                write_manifest(pins["emulebb-build-tests"], digest)
                REST.check_pinned_contract(source, harness, tooling)
                dispatch.assert_called_once_with(source, harness, contract)
                profiles.assert_called_once_with(source, harness, contract)
                profiles.side_effect = RuntimeError("stale profile fixtures")
                with self.assertRaisesRegex(RuntimeError, "stale profile fixtures"):
                    REST.check_pinned_contract(source, harness, tooling)
