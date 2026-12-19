"""Exercise the release preflight's independent contract and image inputs."""

from __future__ import annotations

import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_release_preflight as PREFLIGHT


class ReleasePreflightTests(unittest.TestCase):
    def test_public_page_preflight_rejects_missing_or_empty_changelog_before_rendering(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            notes = root / "RELEASE-1.0.0-NOTES.md"
            changelog = root / "RELEASE-1.0.0-CHANGELOG.md"
            notes.write_text("# Notes\n", encoding="utf-8")
            for channel in ("beta", "nightly", "stable"):
                with self.subTest(channel=channel), patch.object(PREFLIGHT.subprocess, "run") as renderer:
                    settings = {"channel": channel, "version": "1.0.0"}
                    for empty in (False, True):
                        if empty:
                            changelog.touch()
                        with self.assertRaisesRegex(RuntimeError, "requires a nonempty changelog"):
                            PREFLIGHT.check_release_page(root, notes, settings=settings)
                    renderer.assert_not_called()
                    changelog.unlink()

    def test_managed_builder_workflows_require_fetched_main_and_exact_paths(self) -> None:
        revision, main = "a" * 40, "b" * 40
        verified_main = SimpleNamespace(returncode=0, stdout=main + "\n")
        with tempfile.TemporaryDirectory() as directory:
            validator = Path(directory)
            workflows = validator / ".github/workflows"
            workflows.mkdir(parents=True)
            for filename, _ in PREFLIGHT.RELEASE_BUILDER_LAUNCHES.values():
                (workflows / filename).touch()
            with patch.object(PREFLIGHT.subprocess, "run", side_effect=[
                verified_main, SimpleNamespace(returncode=0),
            ]) as git:
                self.assertEqual(PREFLIGHT.check_canonical_builder_workflows(validator, revision), main)
            self.assertEqual(git.call_args_list[0].args[0][-3:],
                             ["rev-parse", "--verify", "refs/remotes/origin/main^{commit}"])
            self.assertEqual(git.call_args_list[1].args[0][-4:], ["merge-base", "--is-ancestor", revision, main])
            with (patch.object(PREFLIGHT.subprocess, "run", return_value=SimpleNamespace(returncode=128)),
                  self.assertRaisesRegex(RuntimeError, "fetched Builder origin/main")):
                PREFLIGHT.check_canonical_builder_workflows(validator, revision)
            with (patch.object(PREFLIGHT.subprocess, "run", side_effect=[verified_main, SimpleNamespace(returncode=1)]),
                  self.assertRaisesRegex(RuntimeError, "is not reachable from Builder main")):
                PREFLIGHT.check_canonical_builder_workflows(validator, revision)
            (workflows / "release-scoop.yml").unlink()
            with (patch.object(PREFLIGHT.subprocess, "run", return_value=verified_main),
                  self.assertRaisesRegex(RuntimeError, "lacks release-scoop.yml")):
                PREFLIGHT.check_canonical_builder_workflows(validator, revision)

    def test_stable_appstream_validates_the_pinned_built_tree(self) -> None:
        source, builder = Path("reviewed-rust"), Path("pinned-builder")
        failure = SimpleNamespace(returncode=3, stdout="W: releases-not-in-order", stderr="")
        with (
            patch.dict(os.environ, {"GH_TOKEN": "fixture-token"}),
            patch.object(PREFLIGHT.subprocess, "run", side_effect=[None, failure]) as run,
            self.assertRaisesRegex(RuntimeError, "releases-not-in-order"),
        ):
            PREFLIGHT.check_linux_appstream(source, builder, "0.1.0")
        render, validate = run.call_args_list
        self.assertIn("stage_linux_appstream(", render.args[0][4])
        self.assertEqual(render.args[0][-4], str(builder))
        self.assertEqual(render.args[0][-2:], [str(source), "0.1.0"])
        self.assertEqual(Path(render.args[0][-3]), Path(validate.args[0][-1]) / "usr")
        self.assertEqual(validate.args[0][:-1], ["appstreamcli", "validate-tree", "--no-net"])
        self.assertNotIn("GH_TOKEN", render.kwargs["env"])
        self.assertNotIn("GH_TOKEN", validate.kwargs["env"])

    def test_freebsd_preflight_uses_the_exact_builder_for_both_architectures(self) -> None:
        builder = Path("exact-builder")
        verifier = Mock()
        verifier.check_catalog.side_effect = lambda architecture: {"platform": f"freebsd-{architecture}"}
        with patch.object(PREFLIGHT, "builder_module", return_value=verifier) as loader:
            self.assertEqual(PREFLIGHT.check_freebsd_catalogs(builder),
                             [{"platform": "freebsd-x64"}, {"platform": "freebsd-arm64"}])
        loader.assert_called_once_with(builder, "freebsd_arm64_diagnostic")

    def test_cli_checks_distinct_apk_producer_and_release_validator(self) -> None:
        builder, tooling, harness, apk_builder, apk_harness, validator = (
            Path(name) for name in ("builder", "tooling", "harness", "apk-builder", "apk-harness", "validator")
        )
        args = ["check-release-preflight", "--source-sha", "0" * 40, "--prepared-image", "pinned-image"]
        for name, path, digit in zip(
            ("builder", "tooling", "harness", "apk-builder", "apk-harness", "validator"),
            (builder, tooling, harness, apk_builder, apk_harness, validator),
            "123456",
            strict=True,
        ):
            args.extend((f"--{name}-repo", str(path), f"--{name}-sha", digit * 40))

        with (
            patch.object(sys, "argv", args),
            patch.dict(os.environ, {"DISTRIBUTIONS": "false", "PORT_MODE": "none"}),
            patch.object(sys, "stdout", new_callable=StringIO) as output,
            patch.object(PREFLIGHT, "checked_checkout", side_effect=lambda path, sha, label: path) as checkout,
            patch.object(PREFLIGHT, "check_canonical_builder_workflows", return_value="7" * 40) as canonical,
            patch.object(PREFLIGHT, "check_apk_schema", return_value="emulebb.android.apk-package/1") as apk,
            patch.object(PREFLIGHT, "check_android_shell_schema", return_value="emulebb.android.native-package/1") as shell,
            patch.object(PREFLIGHT, "check_openapi_digest", return_value=(Path("openapi.yaml"), "a" * 64)),
            patch.object(PREFLIGHT, "check_openapi_routes"),
            patch.object(PREFLIGHT, "check_apk_peer_profile") as seed_peer,
            patch.object(PREFLIGHT, "check_prepared_builder", return_value={"cryptographicallyVerified": True}) as native,
        ):
            PREFLIGHT.main()
            canonical.assert_not_called()
            shell.assert_called_once_with(builder, validator)
            with patch.dict(os.environ, {"PORT_MODE": "full"}):
                PREFLIGHT.main()
            canonical.assert_called_once_with(validator, "6" * 40)
        self.assertEqual(native.call_count, 2)
        native.assert_called_with(builder, "1" * 40, "pinned-image")

        checkout.assert_any_call(apk_builder, "4" * 40, label="Signed APK Builder")
        checkout.assert_any_call(validator, "6" * 40, label="Package release validator")
        self.assertEqual(apk.call_count, 2)
        apk.assert_called_with(builder, producer=(apk_builder, "4" * 40), harness=(apk_harness, "5" * 40),
                               validator=(validator, "6" * 40))
        seed_peer.assert_called_with(PREFLIGHT.ROOT, apk_harness, Path("openapi.yaml"))
        first, receipt = map(json.loads, output.getvalue().splitlines())
        self.assertIsNone(first["managedWorkflowBuilderMain"])
        self.assertEqual(receipt["managedWorkflowBuilderMain"], "7" * 40)
        self.assertEqual(receipt["apkPeerProfileSeed"], "passed")
        self.assertEqual(receipt["apkBuilderSha"], "4" * 40)
        self.assertEqual(receipt["validatorSha"], "6" * 40)

        with (patch.object(sys, "argv", [*args, "--channel", "stable"]),
              patch.object(PREFLIGHT, "checked_checkout") as checkout):
            with self.assertRaisesRegex(RuntimeError, "same pinned APK Builder and release validator"):
                PREFLIGHT.main()
            checkout.assert_not_called()

    def test_openapi_digest_binds_exact_tooling_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, tooling = root / "source", root / "tooling"
            toolchain = source / "tools/ci-toolchain.json"
            toolchain.parent.mkdir(parents=True)
            contract = tooling / PREFLIGHT.OPENAPI_CONTRACT
            contract.parent.mkdir(parents=True)
            content = b"openapi: 3.1.0\n"
            contract.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            toolchain.write_text(json.dumps({"openapi_sha256": digest}), encoding="utf-8")
            self.assertEqual(PREFLIGHT.check_openapi_digest(source, tooling), (contract, digest))
            contract.write_bytes(content + b"info: {}\n")
            with self.assertRaisesRegex(RuntimeError, "differs from the Rust pin"):
                PREFLIGHT.check_openapi_digest(source, tooling)

    def test_openapi_routes_use_selected_sources_and_exclude_github_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, harness = root / "prepared-source", root / "pinned-harness"
            checker = harness / "scripts/check-rust-openapi-routes.py"
            checker.parent.mkdir(parents=True)
            checker.touch()
            contract = root / "openapi.yaml"
            with patch.dict(os.environ, {"GH_TOKEN": "fixture-token", "GITHUB_TOKEN": "fixture-token"}), \
                    patch.object(PREFLIGHT.subprocess, "run") as process:
                PREFLIGHT.check_openapi_routes(source, harness, contract)
            args, options = process.call_args
            self.assertEqual(args[0][:4], [sys.executable, "-I", "-B", str(checker)])
            self.assertEqual(args[0][-2:], ["--openapi", str(contract)])
            self.assertIn(str(source / "crates/emulebb-rest/src/route_metadata.rs"), args[0])
            self.assertIn(str(source / "crates/emulebb-settings/src/surface.rs"), args[0])
            self.assertTrue(options["check"])
            self.assertNotIn("GH_TOKEN", options["env"])
            self.assertNotIn("GITHUB_TOKEN", options["env"])

    def test_windows_collection_uses_the_release_selector_and_pinned_contract(self) -> None:
        harness = Path("pinned-harness")
        contract = Path("pinned-tooling/openapi.yaml")
        with (patch.dict(os.environ, {"GH_TOKEN": "fixture-token", "GITHUB_TOKEN": "fixture-token"}),
              patch.object(PREFLIGHT.subprocess, "run") as process):
            PREFLIGHT.check_windows_profile_import_collection(harness, contract)

        self.assertEqual(process.call_args.args[0], [
            sys.executable, "-I", "-B", "-m", "pytest", "-p", "no:cacheprovider", "--collect-only", "-m", "native",
            PREFLIGHT.WINDOWS_PROFILE_IMPORT_TEST,
        ])
        self.assertEqual(process.call_args.kwargs["cwd"], harness)
        self.assertTrue(process.call_args.kwargs["check"])
        environment = process.call_args.kwargs["env"]
        self.assertEqual(environment["EMULEBB_REST_OPENAPI_CONTRACT_PATH"], str(contract))
        self.assertNotIn("GH_TOKEN", environment)
        self.assertNotIn("GITHUB_TOKEN", environment)

    def test_apk_preflight_reads_each_exact_role_through_the_pinned_checker(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            builder, producer, harness, validator = (root / name for name in ("builder", "producer", "harness", "validator"))
            apk, consumer, release = (digit * 40 for digit in "abc")
            roles = (("emulebb-build", apk, producer), ("emulebb-build-tests", consumer, harness),
                     ("emulebb-build", release, validator))
            for _, revision, location in roles:
                location.mkdir()
                (location / "contract.py").write_bytes(revision.encode())

            def check(*, producer_sha, harness_sha, validator_sha, read):
                self.assertEqual((producer_sha, harness_sha, validator_sha), (apk, consumer, release))
                for repo, revision, _ in roles:
                    self.assertEqual(read(repo, revision, "contract.py"), revision.encode())
                with self.assertRaisesRegex(RuntimeError, "exact selected checkout"):
                    read("emulebb-build", apk, "../validator/contract.py")
                return "emulebb.android.apk-package/1"

            module = SimpleNamespace(__file__=str(builder / "emule_workspace/android_release_contract.py"),
                                     check_apk_manifest_contract=check)
            with patch.object(PREFLIGHT.importlib, "import_module", return_value=module) as imported:
                schema = PREFLIGHT.check_apk_schema(builder, producer=(producer, apk), harness=(harness, consumer),
                                                     validator=(validator, release))
            self.assertEqual(schema, "emulebb.android.apk-package/1")
            imported.assert_called_once_with("emule_workspace.android_release_contract")

    def test_image_requires_pinned_owner_and_successful_exact_attestation(self) -> None:
        builder = Path("pinned-builder").resolve()
        image_name = "ghcr.io/emulebb/emulebb-build-ci/ubuntu-rust"
        image = image_name + "@sha256:" + "a" * 64
        revision = "b" * 40
        verified = {"sourceSha": revision, "cryptographicallyVerified": True}
        verify = Mock(return_value=verified)
        module_path = builder / "emule_workspace/prepared_native_ci.py"
        producer = SimpleNamespace(__file__=str(module_path), PREPARED=image_name, verify_attestation=verify)
        with patch.object(PREFLIGHT.importlib, "import_module", return_value=producer):
            self.assertEqual(PREFLIGHT.check_prepared_builder(builder, revision, image), verified)
            verify.assert_called_once_with(image, revision)
            with self.assertRaisesRegex(RuntimeError, "immutable prepared"):
                PREFLIGHT.check_prepared_builder(builder, revision, image_name + ":latest")
            verify.return_value = {**verified, "sourceSha": "c" * 40}
            with self.assertRaisesRegex(RuntimeError, "does not identify the pinned Builder"):
                PREFLIGHT.check_prepared_builder(builder, revision, image)
            producer.__file__ = str(module_path.with_name("other.py"))
            with self.assertRaisesRegex(RuntimeError, "different Builder checkout"):
                PREFLIGHT.check_prepared_builder(builder, revision, image)

    def test_prepared_frontend_admission_compares_exact_rust_and_builder_pins(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, builder = root / "rust", root / "builder"
            rust_pins = source / "tools/ci-toolchain.json"
            recipe = builder / "emule_workspace/release_assets/ci_linux/toolchain.json"
            for path in (rust_pins, recipe):
                path.parent.mkdir(parents=True)
            rust_pins.write_text(json.dumps({"node": "26.15.0", "npm": "12.2.3"}), encoding="utf-8")
            recipe.write_text(json.dumps({"node": {"version": "26.13.0"}, "npm": {"version": "11.20.0"}}),
                              encoding="utf-8")
            self.assertEqual(PREFLIGHT.prepared_frontend_mismatch(source, builder),
                             "node: Rust requires 26.15.0, Builder supplies 26.13.0, "
                             "npm: Rust requires 12.2.3, Builder supplies 11.20.0")
            recipe.write_text(json.dumps({"node": {"version": "26.15.0"}, "npm": {"version": "12.2.3"}}),
                              encoding="utf-8")
            self.assertEqual(PREFLIGHT.prepared_frontend_mismatch(source, builder), "")

    def test_shell_preflight_requires_the_pinned_validator_to_confirm_the_producer(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            builder = Path(directory).resolve() / "builder"
            validator = builder.with_name("validator")
            producer = builder / "emule_workspace/android_package.py"
            producer.parent.mkdir(parents=True)
            producer.touch()
            schema = "emulebb.android.native-package/1"
            with patch.object(PREFLIGHT.subprocess, "run", return_value=SimpleNamespace(
                    returncode=0, stdout=schema + "\n", stderr="")) as run:
                self.assertEqual(PREFLIGHT.check_android_shell_schema(builder, validator), schema)
                args, options = run.call_args
                self.assertEqual(args[0][-2:], ["--shell-producer", str(producer)])
                self.assertEqual(options["cwd"], validator)
                run.return_value.stdout = ""
                with self.assertRaisesRegex(RuntimeError, "validator did not return"):
                    PREFLIGHT.check_android_shell_schema(builder, validator)


if __name__ == "__main__":
    unittest.main()
