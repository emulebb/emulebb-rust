"""Exercise the release preflight's independent contract and image inputs."""

from __future__ import annotations

import hashlib
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_release_preflight as PREFLIGHT


class StableAssetContinuityTests(unittest.TestCase):
    def test_floor_matches_the_immutable_011_release_and_accepts_additions(self) -> None:
        # https://github.com/emulebb/emulebb-rust/releases/tag/rust-v0.1.1
        baseline = json.loads((PREFLIGHT.ROOT / "tools/stable-asset-baseline.json").read_bytes())
        self.assertEqual((baseline["version"], baseline["releaseId"]), ("0.1.1", 494123785))
        names = baseline["assets"]
        self.assertEqual(len(names), 175)
        digest = hashlib.sha256(("\n".join(names) + "\n").encode("utf-8")).hexdigest()
        self.assertEqual(digest, "c702ce925beaf13d3c2487a588b7331430a4571be46515434c90837049a023a6")
        # Five public files from rust-v0.1.0 were absent in 0.1.1.
        [retained] = baseline["retained"]
        self.assertEqual((retained["version"], retained["releaseId"]), ("0.1.0", 485881940))
        mac = retained["assets"]
        self.assertEqual(len(mac), 5)
        digest = hashlib.sha256(("\n".join(mac) + "\n").encode("utf-8")).hexdigest()
        self.assertEqual(digest, "f23c48300290286de029f0cb8e52ea64dfebddf251b25f29cada2f3eff587a9d")
        proposed = {name.replace("0.1.1", "0.1.2") for name in names}
        proposed.update(name.replace("0.1.0", "0.1.2") for name in mac)
        self.assertEqual(len(proposed), 180)
        PREFLIGHT.check_previous_stable_assets(PREFLIGHT.ROOT, "0.1.2", proposed | {"new-platform.pkg"})
        for missing in sorted(proposed):
            with self.subTest(missing=missing):
                with self.assertRaises(RuntimeError) as caught:
                    PREFLIGHT.check_previous_stable_assets(PREFLIGHT.ROOT, "0.1.2", proposed - {missing})
                self.assertIn(missing, str(caught.exception))

    def test_floor_requires_separate_older_assets_and_the_exact_upgrade_source(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary)
            tools = source / "tools"
            tools.mkdir()
            (tools / "stable-profile-baseline.json").write_text('{"version":"0.1.1"}', encoding="utf-8")
            path = tools / "stable-asset-baseline.json"
            baseline = {"version": "0.1.1", "releaseId": 2, "assets": ["a-0.1.1"], "retained": []}
            earlier = {"version": "0.1.0", "releaseId": 1, "assets": ["b-0.1.0"]}
            names = {"a-0.1.2", "b-0.1.2"}
            for retained in ([], [earlier]):
                path.write_text(json.dumps(baseline | {"retained": retained}), encoding="utf-8")
                PREFLIGHT.check_previous_stable_assets(source, "0.1.2", names)
            for change in (
                {"version": "0.0.1"}, {"assets": []}, {"assets": ["a", "a"]}, {"assets": ["a-0.1.1", "a-0.1.2"]},
                {"retained": None}, {"retained": [None]}, {"retained": [earlier, earlier]},
                {"retained": [earlier | {"releaseId": 2}]}, {"retained": [earlier | {"version": "0.1.3"}]},
                {"retained": [earlier | {"assets": ["a-0.1.0"]}]}, {"retained": [earlier | {"assets": ["../b"]}]},
            ):
                with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "baseline"):
                    path.write_text(json.dumps(baseline | change), encoding="utf-8")
                    PREFLIGHT.check_previous_stable_assets(source, "0.1.2", names)


class StableBsdBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.release = yaml.safe_load((PREFLIGHT.ROOT / ".github/workflows/release.yml").read_bytes())
        self.steps = self.release["jobs"]["seal-distributions"]["steps"]
        self.lanes = {"freebsd-x64", "freebsd-arm64", "openbsd-x64", "openbsd-arm64",
                      "netbsd-x64", "netbsd-arm64", "dragonfly-x64"}
        self.outputs = {lane + "_artifact_id": {"value": "${{ jobs." + lane + ".outputs.package_artifact_id }}"}
                        for lane in self.lanes}
        self.jobs = {}
        for lane in self.lanes:
            family, arch = lane.rsplit("-", 1)
            worker = f"./.github/workflows/rust-{family}-guest.yml"
            inputs = {key: "${{ inputs." + key + " }}" for key in ("builder_sha", "harness_sha", "source_sha", "release_version")}
            inputs["release_channel"] = "stable"
            if family != "dragonfly":
                inputs["architecture"] = arch
            self.jobs[lane] = {"uses": worker, "with": inputs}
            if arch == "x64":
                baseline = lane + "-baseline"
                self.jobs[baseline] = {"uses": worker}
                self.jobs[lane]["needs"] = baseline
                inputs["baseline_artifact_id"] = "${{ needs." + baseline + ".outputs.package_artifact_id }}"
        self.jobs["openbsd-arm64"]["if"] = "inputs.release_version != '0.1.0'"
        self.producer = {True: {"workflow_call": {"outputs": self.outputs}}, "jobs": self.jobs}

    def check(self, version: str = "0.1.1") -> None:
        lanes = self.lanes - {"openbsd-arm64"} if version == "0.1.0" else self.lanes
        PREFLIGHT.check_bsd_artifact_bindings(self.producer, self.release, version, lanes)

    def test_only_the_approved_version_can_skip_openbsd_arm64(self) -> None:
        self.check("0.1.0")
        self.check()
        self.jobs["openbsd-arm64"]["if"] = "inputs.release_version != '0.1.1'"
        with self.assertRaisesRegex(RuntimeError, "producer.*openbsd-arm64"):
            self.check()

    def test_missing_crossed_and_unpinned_producers_fail(self) -> None:
        name = "freebsd-x64_artifact_id"
        with patch.dict(self.outputs), self.assertRaisesRegex(RuntimeError, "producer outputs.*freebsd-x64"):
            del self.outputs[name]
            self.check()
        with patch.dict(self.outputs, {name: self.outputs["freebsd-arm64_artifact_id"]}), \
                self.assertRaisesRegex(RuntimeError, "producer.*freebsd-x64"):
            self.check()
        self.jobs["netbsd-x64"]["with"]["builder_sha"] = "main"
        with self.assertRaisesRegex(RuntimeError, "producer.*netbsd-x64"):
            self.check()

    def test_producer_rejects_wrong_guest_source_or_baseline(self) -> None:
        job = self.jobs["freebsd-x64"]
        for target, mutation in (
            (job, {"uses": self.jobs["netbsd-x64"]["uses"]}),
            (job["with"], {"source_sha": "a" * 40}),
            (job["with"], {"release_channel": "nightly"}),
            (job["with"], {"architecture": "arm64"}),
            (job, {"needs": "netbsd-x64-baseline"}),
            (job["with"], {"baseline_artifact_id": self.jobs["netbsd-x64"]["with"]["baseline_artifact_id"]}),
        ):
            with self.subTest(mutation=mutation), patch.dict(target, mutation), self.assertRaisesRegex(RuntimeError, "freebsd-x64"):
                self.check()

    def test_seal_rejects_wrong_id_guard_path_selector_and_duplicate_download(self) -> None:
        guard = next(step["env"] for step in self.steps if "INCLUDE_OPENBSD_ARM64" in step.get("env", {}))
        download = next(step for step in self.steps if step.get("with", {}).get("path", "").endswith("/native-bsd/openbsd-arm64"))
        for target, mutation in (
            (guard, {"OPENBSD_ARM64_ID": guard["OPENBSD_X64_ID"]}),
            (download, {"if": "${{ needs.prepare.outputs.channel == 'stable' }}"}),
            (download["with"], {"path": "another-location"}),
            (download["with"], {"artifact-ids": guard["OPENBSD_X64_ID"]}),
            (download["with"], {"run-id": "123"}),
        ):
            with self.subTest(mutation=mutation), patch.dict(target, mutation), self.assertRaisesRegex(RuntimeError, "Stable BSD"):
                self.check()
        self.steps.append(download)
        with self.assertRaisesRegex(RuntimeError, "seal.*openbsd-arm64"):
            self.check()


class StableJobGateTests(unittest.TestCase):
    def test_guard_rejects_missing_or_misplaced_checks_and_renamed_callers(self):
        release = yaml.safe_load((PREFLIGHT.ROOT / ".github/workflows/release.yml").read_bytes())
        PREFLIGHT.check_stable_job_gate(release)
        jobs = release["jobs"]
        seal = jobs["seal-distributions"]
        check, = [step for step in seal["steps"] if "check_stable_jobs.py" in step.get("run", "")]
        for target, change in (
            (jobs["optional-distributions"], {"name": "Renamed optional job"}),
            (seal, {"steps": [step for step in seal["steps"] if step is not check]}),
            (seal, {"steps": [*seal["steps"][-1:], check]}),
            (seal, {"permissions": {"actions": "write"}}),
            (check, {"if": "always()"}),
            (check, {"continue-on-error": True}),
            (check, {"env": {}}),
        ):
            with self.subTest(field=list(change)), patch.dict(target, change), self.assertRaises(RuntimeError):
                PREFLIGHT.check_stable_job_gate(release)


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

    def test_freebsd_preflight_isolates_both_architectures_from_prepared_builder(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            validator = Path(directory).resolve()
            package = validator / "emule_workspace"
            package.mkdir()
            (package / "__init__.py").touch()
            (package / "freebsd_arm64_diagnostic.py").write_text(
                "import os\n"
                "def check_catalog(*, architecture):\n"
                "    assert not {'GH_TOKEN', 'GITHUB_TOKEN'}.intersection(os.environ)\n"
                "    return {'platform': 'freebsd-' + architecture}\n", encoding="utf-8")
            with (patch.dict(os.environ, {"GH_TOKEN": "fixture-token", "GITHUB_TOKEN": "fixture-token"}),
                  patch.dict(sys.modules, {"emule_workspace": Mock()})):
                catalogs = PREFLIGHT.check_freebsd_catalogs(validator)
            self.assertEqual(catalogs,
                             [{"platform": "freebsd-x64"}, {"platform": "freebsd-arm64"}])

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
            stable = [*args, "--channel", "stable"]
            stable[stable.index("--apk-builder-sha") + 1] = "6" * 40
            with (patch.object(sys, "argv", stable), patch.object(sys, "stdout", new_callable=StringIO),
                  patch.object(PREFLIGHT, "workspace_version", return_value="0.1.1"),
                  patch.object(PREFLIGHT, "check_windows_profile_import_collection") as collect,
                  patch.object(PREFLIGHT, "check_linux_appstream") as appstream,
                  patch.object(PREFLIGHT, "check_stable_inventory", return_value=[]) as inventory,
                  patch.object(PREFLIGHT, "check_freebsd_catalogs", return_value=[]) as catalogs):
                PREFLIGHT.main()
                collect.assert_called_once_with(PREFLIGHT.ROOT, harness, Path("openapi.yaml"))
                appstream.assert_called_once_with(PREFLIGHT.ROOT, builder, "0.1.1")
                inventory.assert_called_once_with(PREFLIGHT.ROOT, validator, "0.1.1", "6" * 40, "5" * 40)
                catalogs.assert_called_once_with(validator)
        self.assertEqual(native.call_count, 3)
        native.assert_called_with(builder, "1" * 40, "pinned-image")

        checkout.assert_any_call(apk_builder, "4" * 40, label="Signed APK Builder")
        checkout.assert_any_call(validator, "6" * 40, label="Package release validator")
        self.assertEqual(apk.call_count, 3)
        apk.assert_any_call(builder, producer=(apk_builder, "4" * 40), harness=(apk_harness, "5" * 40),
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

    def test_openapi_routes_require_every_daemon_channel_before_harness_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            checker = root / "scripts/check-rust-openapi-routes.py"
            checker.parent.mkdir()
            checker.touch()
            contract = root / "openapi.yaml"
            valid = ["development", "candidate", "beta", "nightly", "stable"]
            cases = [valid[:index] + valid[index + 1:] for index in range(len(valid))]
            for enum in [*cases, [*valid, "unknown"], [*valid, "stable"], "stable", [valid], None]:
                with self.subTest(enum=enum), patch.object(PREFLIGHT.subprocess, "run") as process:
                    channel = {"type": "string", "enum": enum}
                    app = {"properties": {"channel": channel}}
                    contract.write_text(json.dumps({"components": {"schemas": {"App": app}}}), encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "App.channel"):
                        PREFLIGHT.check_openapi_routes(root, root, contract)
                    process.assert_not_called()

    def test_kad_webui_fixture_rejects_old_names_and_uninformative_counters(self) -> None:
        schemas = {
            "FirewallState": {"enum": ["unknown", "open", "firewalled"]},
            "Kad": {
                "type": "object", "additionalProperties": False, "required": ["firewallState"],
                "properties": {
                    "firewallState": {"$ref": "#/components/schemas/FirewallState"},
                    "indexedKeywords": {"type": "integer"}, "indexedSources": {"type": "integer"},
                },
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            fixture = source / "webui/tests/fixtures/kad.json"
            fixture.parent.mkdir(parents=True)
            good = {"firewallState": "open", "indexedKeywords": 8, "indexedSources": 2}
            fixture.write_text(json.dumps(good), encoding="utf-8")
            PREFLIGHT.check_kad_fixture(source, schemas)
            for invalid in [{"firewalled": False}, {"firewallState": False}, {"indexedKeywordCount": 8},
                            {"indexedSourceCount": 2}, {"indexedSources": 0}]:
                with self.subTest(invalid=invalid), self.assertRaisesRegex(RuntimeError, "Kad WebUI fixture"):
                    fixture.write_text(json.dumps(good | invalid), encoding="utf-8")
                    PREFLIGHT.check_kad_fixture(source, schemas)
            with self.assertRaisesRegex(RuntimeError, "positive"):
                fixture.write_text(json.dumps({"firewallState": "open"}), encoding="utf-8")
                PREFLIGHT.check_kad_fixture(source, schemas)

    def test_filter_fixture_rejects_missing_digest_and_schema_omission(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "webui/tests/fixtures/ip-filter.json"
            fixture.parent.mkdir(parents=True)
            sample = {"configured": True, "reloadable": True, "rangeCount": 2, "loadedSha256": "a" * 64}
            fixture.write_text(json.dumps(sample), encoding="utf-8")
            fields = dict.fromkeys(sample, {})
            schemas = {"IpFilterStatus": {"type": "object", "additionalProperties": False, "properties": fields}}
            PREFLIGHT.check_ip_filter_fixture(root, schemas)
            del fields["loadedSha256"]
            with self.assertRaisesRegex(RuntimeError, "IpFilterStatus WebUI fixture differs"):
                PREFLIGHT.check_ip_filter_fixture(root, schemas)
            fields["loadedSha256"] = {}
            for change in ({"rangeCount": 0}, {"reloadable": False}, {"loadedSha256": None},
                           {"loadedSha256": "B" * 64}, {"loadedSha256": "a" * 63}):
                with self.subTest(change=change), self.assertRaisesRegex(RuntimeError, "loaded file"):
                    fixture.write_text(json.dumps(sample | change), encoding="utf-8")
                    PREFLIGHT.check_ip_filter_fixture(root, schemas)

    def test_openapi_routes_use_selected_sources_and_exclude_github_credentials(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, harness = root / "prepared-source", root / "pinned-harness"
            checker = harness / "scripts/check-rust-openapi-routes.py"
            checker.parent.mkdir(parents=True)
            checker.touch()
            contract = root / "openapi.yaml"
            contract.write_text(
                "components:\n  schemas:\n    App:\n      properties:\n        channel:\n"
                "          type: string\n          enum: [stable, nightly, development, beta, candidate]\n"
                "    Kad: {type: object}\n    IpFilterStatus: {type: object}\n",
                encoding="utf-8",
            )
            fixture = source / "webui/tests/fixtures/kad.json"
            fixture.parent.mkdir(parents=True)
            fixture.write_text('{"indexedKeywords": 2, "indexedSources": 4}', encoding="utf-8")
            fixture.with_name("ip-filter.json").write_text(json.dumps({
                "configured": True, "reloadable": True, "rangeCount": 2, "loadedSha256": "a" * 64,
            }), encoding="utf-8")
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
        source = Path("selected-rust")
        names = ["collected-case"]
        with (patch.dict(os.environ, {"GH_TOKEN": "fixture-token", "GITHUB_TOKEN": "fixture-token",
                                      "PYTEST_ADDOPTS": "-k wrong", "PYTEST_PLUGINS": "unselected",
                                      "LD_LIBRARY_PATH": "/hosted/libraries"}),
              patch.object(PREFLIGHT.subprocess, "run") as process,
              patch.object(PREFLIGHT, "verify_windows_profile_import_cases") as verify):
            process.return_value.stdout = json.dumps({"names": names, "schema": 162})
            verify.return_value = 162
            PREFLIGHT.check_windows_profile_import_collection(source, harness, contract)
            verify.assert_called_once_with(source, names)

        command = process.call_args.args[0]
        self.assertEqual(command[:4], [sys.executable, "-I", "-B", "-c"])
        self.assertEqual(command[5:], [
            "-p", "no:cacheprovider", "--collect-only", "-m", "native", PREFLIGHT.WINDOWS_PROFILE_IMPORT_TEST,
        ])
        self.assertEqual(process.call_args.kwargs["cwd"], harness)
        self.assertTrue(process.call_args.kwargs["check"])
        environment = process.call_args.kwargs["env"]
        self.assertEqual(environment["EMULEBB_REST_OPENAPI_CONTRACT_PATH"], str(contract))
        self.assertNotIn("GH_TOKEN", environment)
        self.assertNotIn("GITHUB_TOKEN", environment)
        self.assertEqual(environment["LD_LIBRARY_PATH"], "/hosted/libraries")
        self.assertNotIn("PYTEST_ADDOPTS", environment)
        self.assertNotIn("PYTEST_PLUGINS", environment)
        self.assertEqual(environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"], "1")

    @unittest.skipUnless(importlib.util.find_spec("pytest"), "requires the release preflight dependencies")
    def test_collects_windows_only_cases_and_rejects_stale_harness_before_packaging(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            source, harness = root / "source", root / "harness"
            schema = source / "crates/emulebb-metadata/src/schema.rs"
            schema.parent.mkdir(parents=True)
            path, test = PREFLIGHT.WINDOWS_PROFILE_IMPORT_TEST.split("::")
            suite = harness / path
            suite.parent.mkdir(parents=True)
            (harness / "pytest.ini").write_text(
                "[pytest]\npythonpath = .\nmarkers = native\naddopts = -ra -m 'not native'\n", encoding="utf-8")
            metadata = harness / "emule_test_harness/rust_metadata.py"
            metadata.parent.mkdir()
            (metadata.parent / "__init__.py").touch()

            def collect(target: int, latest_fixture: int, declared: int | None = None) -> None:
                fixture = target if declared is None else declared
                metadata.write_text(f"UPGRADE_FIXTURE_SCHEMA = {fixture!r}\n", encoding="utf-8")
                schema.write_text(f"pub const SCHEMA_VERSION: i64 = {target};\n", encoding="utf-8")
                profiles = ["current", *(f"schema-{n}" for n in range(latest_fixture, 148, -1)), "published-nightly"]
                suite.write_text(
                    "import pytest\n"
                    "from emule_test_harness import rust_metadata\n"
                    "@pytest.mark.native\n"
                    "@pytest.mark.skipif(True, reason='Windows only')\n"
                    "@pytest.mark.parametrize('flavor', ['stock', 'mfc'])\n"
                    f"@pytest.mark.parametrize('profile', {profiles!r})\n"
                    f"def {test}(flavor, profile):\n"
                    "    raise AssertionError('collect only')\n", encoding="utf-8")
                PREFLIGHT.check_windows_profile_import_collection(source, harness, root / "openapi.yaml")

            collect(154, 153)
            with self.assertRaisesRegex(RuntimeError, "schema 155.*Expected 16 cases, got 14") as caught:
                collect(155, 153)
            for flavor in ("stock", "mfc"):
                self.assertIn(f"schema-154-{flavor}", str(caught.exception))
            collect(155, 154)
            with self.assertRaisesRegex(RuntimeError, "schema 162.*Expected 30 cases, got 26"):
                collect(162, 159, 160)
            with self.assertRaisesRegex(RuntimeError, "fixtures require schema 160, selected Rust writes 162"):
                collect(162, 161, 160)
            collect(162, 161)
            self.assertFalse((harness / ".pytest_cache").exists())
            self.assertFalse((suite.parent / "__pycache__").exists())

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
