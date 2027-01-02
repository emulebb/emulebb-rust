"""Linux release packaging must use the verified prepared Builder pipeline."""

from pathlib import Path
import importlib.util
import shlex
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("release_publish_linux_provisioning", ROOT / "tools/release_publish.py")
assert SPEC is not None and SPEC.loader is not None
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)


class ReleaseLinuxProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        self.job = self.workflow["jobs"]["native-package"]
        self.steps = self.job["steps"]
        self.prepared = next(step for step in self.steps
                             if "package-emulebb-rust-prepared-ci" in step.get("run", ""))
        self.host = next(step for step in self.steps
                         if "package-emulebb-rust-ci --release-version" in step.get("run", ""))

    def test_linux_uses_prepared_pipeline_without_host_provisioning_or_fallback(self):
        self.assertEqual(self.prepared["if"], "matrix.os == 'linux'")
        self.assertEqual(self.host["if"], "matrix.os != 'linux'")
        self.assertEqual(shlex.split(self.prepared["run"]), [
            "python", "-B", "-m", "emule_workspace", "package-emulebb-rust-prepared-ci",
            "--image", "$PREPARED_IMAGE", "--release-version", "$RELEASE_VERSION",
            "--platform", "${{", "matrix.arch", "}}",
        ])
        commands = "\n".join(step.get("run", "") for step in self.steps)
        for forbidden in ("apt-get", "provision-ubuntu-dependencies-ci", "appimagetool-", "APPIMAGE_EXTRACT_AND_RUN"):
            self.assertNotIn(forbidden, commands)
        self.assertNotIn("||", self.prepared["run"], "An unverified image must never select a host fallback")

    def test_prepared_source_identity_output_and_host_verification_are_explicit(self):
        self.assertEqual(self.prepared["env"], {
            **self.host["env"],
            "PREPARED_IMAGE": "${{ env.EMULEBB_LINUX_PREPARED_IMAGE }}",
            "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        })
        self.assertEqual(self.prepared["env"]["EMULEBB_SOURCE_REVISION"], "${{ needs.prepare.outputs.source_sha }}")
        self.assertNotIn("timeout-minutes", self.prepared)
        self.assertEqual(self.job["timeout-minutes"], 360)
        self.assertNotIn("continue-on-error", self.prepared)
        self.assertNotIn("continue-on-error", self.job)

    def test_prepared_execution_identity_and_failure_log_are_retained(self):
        diagnostics = next(step for step in self.steps
                           if step.get("name") == "Retain build diagnostics")
        self.assertEqual(diagnostics["if"], "always()")
        self.assertEqual(set(diagnostics["with"]["path"].splitlines()), {
            "${{ runner.temp }}/emulebb-rust-out/logs/builds/**/*.log",
            "${{ runner.temp }}/emulebb-rust-out/reports/prepared-native/**/execution.json",
            "${{ runner.temp }}/emulebb-rust-out/reports/prepared-native/**/package.log",
        })

    def test_prepared_packaging_uses_pinned_owner_and_native_docker_before_upload(self):
        checkout = next(step for step in self.steps
                        if step.get("with", {}).get("repository") == "emulebb/emulebb-build")
        self.assertEqual(checkout["with"]["ref"], "${{ env.EMULEBB_BUILD_REF }}")
        self.assertRegex(self.workflow["env"]["EMULEBB_BUILD_REF"], r"^[0-9a-f]{40}$")
        self.assertRegex(
            self.workflow["env"]["EMULEBB_LINUX_PREPARED_IMAGE"],
            r"^ghcr\.io/emulebb/emulebb-build-ci/ubuntu-rust@sha256:[0-9a-f]{64}$",
        )
        self.assertEqual(self.prepared["working-directory"], checkout["with"]["path"])
        docker = next(step for step in self.steps if step.get("uses", "").startswith("docker/setup-docker-action@"))
        self.assertEqual(docker["if"], "matrix.os == 'linux'")
        self.assertEqual(docker["with"]["version"], "v29.6.1")
        self.assertRegex(docker["uses"], r"@[0-9a-f]{40}$")
        index = self.steps.index(self.prepared)
        self.assertLess(self.steps.index(checkout), index)
        self.assertLess(self.steps.index(docker), index)
        upload = next(step for step in self.steps if step.get("with", {}).get("name") ==
                      "${{ env.NATIVE_PAYLOAD_PREFIX }}-${{ matrix.slug }}")
        self.assertLess(index, self.steps.index(upload))
        self.assertEqual(upload["with"]["if-no-files-found"], "error")

    def test_profiles_keep_native_smoke_and_optional_artifact_graph(self):
        matrix = {"include": "${{ fromJSON(needs.prepare.outputs.native_matrix) }}"}
        smoke = self.workflow["jobs"]["native-package-smoke"]
        self.assertEqual(self.job["strategy"]["matrix"], matrix)
        self.assertEqual(smoke["strategy"]["matrix"], matrix)
        for profile, expected in (
            ("full", {"windows-x64", "windows-arm64", "linux-x64", "linux-arm64", "macos-x64", "macos-arm64"}),
            ("windows-linux", {"windows-x64", "windows-arm64", "linux-x64", "linux-arm64"}),
        ):
            with self.subTest(profile=profile):
                self.assertEqual({row["slug"] for row in PUBLISH.native_matrix(profile)}, expected)
        self.assertEqual(self.job["env"]["NATIVE_PAYLOAD_PREFIX"], "emulebb-rust-native-payload")
        self.assertEqual(smoke["env"]["NATIVE_PAYLOAD_PREFIX"], "emulebb-rust-native-payload")
        optional = self.workflow["jobs"]["optional-macos-package"]
        optional_smoke = self.workflow["jobs"]["optional-macos-smoke"]
        self.assertEqual(optional["if"], "${{ needs.prepare.outputs.platform_profile == 'windows-linux' }}")
        self.assertEqual(optional_smoke["needs"], ["prepare", "optional-macos-package"])
        self.assertEqual(optional["env"]["NATIVE_PAYLOAD_PREFIX"], "emulebb-rust-optional-native-payload")
        self.assertEqual(optional_smoke["env"]["NATIVE_PAYLOAD_PREFIX"], "emulebb-rust-optional-native-payload")
        self.assertEqual(optional_smoke["steps"], smoke["steps"])
        self.assertEqual(self.workflow["jobs"]["native-package-smoke"]["needs"], ["prepare", "native-package"])
        self.assertEqual(self.host["run"],
                         "python -m emule_workspace package-emulebb-rust-ci --release-version ${{ env.RELEASE_VERSION }} "
                         "--target-os ${{ matrix.os }} --platform ${{ matrix.arch }}")

    def test_linux_image_owns_toolchains_while_host_keeps_python_control(self):
        setup = [step for step in self.steps
                 if step.get("uses", "").startswith(("dtolnay/rust-toolchain@", "actions/setup-node@"))
                 or step.get("run") == "npm install --global npm@12.2.3"]
        self.assertEqual(len(setup), 3)
        for step in setup:
            self.assertEqual(step["if"], "matrix.os != 'linux'")
        python = next(step for step in self.steps if step.get("uses", "").startswith("actions/setup-python@"))
        dependencies = next(step for step in self.steps
                            if "pip install -r tools/requirements-ci.txt" in step.get("run", ""))
        for step in (python, dependencies):
            self.assertNotIn("if", step)
            self.assertLess(self.steps.index(step), self.steps.index(self.prepared))
        self.assertFalse(any("tools/check_rust_client_policy.py" in step.get("run", "") for step in self.steps))

    def test_pinned_inputs_precede_exact_source_wait_and_every_producer(self):
        jobs = self.workflow["jobs"]
        steps = jobs["verify-source"]["steps"]
        commands = [step.get("run", "") for step in steps]
        policy = commands.index("python tools/check_rust_client_policy.py")
        inputs = next(index for index, command in enumerate(commands) if "tools/check_release_preflight.py" in command)
        source = next(index for index, command in enumerate(commands) if "tools/nightly_release.py verify-source" in command)
        self.assertLess(policy, inputs)
        self.assertLess(inputs, source)
        for producer in ("native-package", "optional-macos-package", "musl-package", "android-package", "android-apk-package"):
            self.assertIn("verify-source", jobs[producer]["needs"])

    def test_frontend_mismatch_stops_gnu_only_and_preserves_same_run_smoke(self):
        jobs = self.workflow["jobs"]
        self.assertEqual(jobs["verify-source"]["outputs"]["gnu_admitted"],
                         "${{ steps.release-preflight.outputs.gnu_admitted }}")
        guard = jobs["native-package"]["steps"][0]
        self.assertEqual(guard["if"], "matrix.os == 'linux'")
        self.assertIn("needs.verify-source.outputs.gnu_admitted", guard["env"]["GNU_ADMITTED"])
        smoke = jobs["native-package-smoke"]
        self.assertIn("needs.native-package.result == 'failure'", smoke["if"])
        download = next(step for step in smoke["steps"] if step["name"] == "Download native package")
        self.assertNotIn("run-id", download["with"])
        self.assertEqual(download["with"]["name"], "${{ env.NATIVE_PAYLOAD_PREFIX }}-${{ matrix.slug }}")

    def test_native_smoke_proves_identity_and_owns_profile_contention_scratch(self):
        for name in ("native-package-smoke", "optional-macos-smoke"):
            steps = self.workflow["jobs"][name]["steps"]
            dependencies = next(step for step in steps
                                if step.get("run") == "python -m pip install -r tools/requirements-ci.txt psutil==7.2.2")
            smoke = next(step for step in steps
                         if "smoke-rust-release-package.py" in step.get("run", ""))
            contract_checkout = next(step for step in steps
                                     if step.get("with", {}).get("repository") == "emulebb/emulebb-tooling")
            self.assertLess(steps.index(contract_checkout), steps.index(smoke))
            self.assertEqual(contract_checkout["with"]["ref"], "${{ env.EMULEBB_TOOLING_REF }}")
            self.assertEqual(smoke["env"]["EMULEBB_REST_OPENAPI_CONTRACT_PATH"],
                             "${{ github.workspace }}/" + contract_checkout["with"]["path"]
                             + "/docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")
            self.assertNotIn("if", dependencies)
            self.assertLess(steps.index(dependencies), steps.index(smoke))
            self.assertEqual(smoke["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"],
                             "${{ runner.temp }}/emulebb-rust-out")
            self.assertIn("--expected-source-sha", smoke["run"])
            self.assertIn('--expected-channel "${{ env.RELEASE_CHANNEL }}"', smoke["run"])
            self.assertIn("${{ matrix.os != 'macos' && '--verify-profile-ownership' || '' }}", smoke["run"])
            self.assertIn("${{ matrix.os == 'windows' && matrix.arch == 'x64' && '--render-webui' || '' }}", smoke["run"])
            self.assertIn("${{ matrix.os == 'linux' && needs.prepare.outputs.channel == 'stable' && '--verify-deb-install' || '' }}",
                          smoke["run"])
            self.assertEqual(smoke["run"].count("--verify-deb-install"), 1)
            self.assertNotIn("continue-on-error", smoke)

    def test_image_build_validation_and_evidence_use_the_pinned_oci_builder(self):
        steps = self.workflow["jobs"]["assemble-candidate"]["steps"]
        assemble = next(step for step in steps if "assemble-emulebb-rust-image-evidence-ci" in step.get("run", ""))
        producer = next(step for step in steps if step.get("with", {}).get("path") == assemble["working-directory"])
        validator = next(step for step in steps if step.get("with", {}).get("path") == "emulebb-build")
        self.assertLess(steps.index(producer), steps.index(assemble))
        self.assertEqual(producer["with"]["repository"], "emulebb/emulebb-build")
        self.assertEqual(producer["with"]["ref"], "${{ env.EMULEBB_OCI_BUILD_REF }}")
        self.assertEqual(validator["with"]["ref"], "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}")
        self.assertRegex(self.workflow["env"]["EMULEBB_OCI_BUILD_REF"], r"^[0-9a-f]{40}$")
        for job, command in (("image-candidate", "package-emulebb-rust-image-ci"),
                             ("image-native-validation", "validate-emulebb-rust-image-ci")):
            with self.subTest(job=job):
                steps = self.workflow["jobs"][job]["steps"]
                step = next(item for item in steps if command in item.get("run", ""))
                owner = next(item for item in steps if item.get("with", {}).get("path") == step["working-directory"])
                self.assertEqual(owner["with"]["ref"], producer["with"]["ref"])
                self.assertLess(steps.index(owner), steps.index(step))
                if job == "image-candidate":
                    self.assertIn('--package-builder-sha "$EMULEBB_BUILD_REF"', step["run"])

    def test_candidate_readers_verify_tool_data_from_the_pinned_producer(self):
        for name in ("assemble-candidate", "publish-image", "publish-native"):
            steps = self.workflow["jobs"][name]["steps"]
            producer = next(step for step in steps if step.get("with", {}).get("path") == "emulebb-native-build")
            self.assertEqual(producer["with"]["ref"], "${{ env.EMULEBB_BUILD_REF }}")
            readers = [step for step in steps if "--build-repo " in step.get("run", "")]
            self.assertTrue(readers)
            for reader in readers:
                self.assertLess(steps.index(producer), steps.index(reader))
                self.assertIn("--producer-build-repo emulebb-native-build", reader["run"])

    def test_musl_and_image_consumers_select_mirrors_without_changing_runtime_base(self):
        for job, command in (("musl-package", "package-emulebb-rust-linux-ci"),
                             ("image-candidate", "package-emulebb-rust-image-ci")):
            package = next(step for step in self.workflow["jobs"][job]["steps"]
                           if command in step.get("run", ""))
            self.assertIn("--use-ci-image-mirrors", shlex.split(package["run"]))
            self.assertNotIn("continue-on-error", package)
        recipe = (ROOT / "packaging/docker/Dockerfile.alpine").read_text(encoding="utf-8").splitlines()
        self.assertIn("ARG ALPINE_UNPACK_IMAGE=docker.io/library/alpine:3.24@sha256:"
                      "f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf", recipe)
        self.assertEqual([line for line in recipe if line.startswith("FROM ")], [
            "FROM ${ALPINE_UNPACK_IMAGE} AS unpack",
            "FROM ghcr.io/linuxserver/baseimage-alpine:3.25@sha256:"
            "3f24289803ab07ed1a6326031e1580dd8ee3770b0f4731d3b75e3549805202fa",
        ])

    def test_musl_host_cache_preflight_inherits_an_existing_owned_target(self):
        steps = self.workflow["jobs"]["musl-package"]["steps"]
        package = next(step for step in steps
                       if "package-emulebb-rust-linux-ci" in step.get("run", ""))
        prepare = next(step for step in steps
                       if step.get("name") == "Prepare inherited host Cargo target for the source-cache fence")
        target = "${{ runner.temp }}/emulebb-rust-out/builds/rust/target"
        self.assertEqual(package["env"]["CARGO_TARGET_DIR"], target)
        self.assertEqual(prepare["env"]["CARGO_TARGET_DIR"], target)
        self.assertIn("Path(os.environ['CARGO_TARGET_DIR']).mkdir(parents=True, exist_ok=True)", prepare["run"])
        self.assertLess(steps.index(prepare), steps.index(package))
        self.assertEqual(package["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"],
                         "${{ runner.temp }}/emulebb-rust-out")


if __name__ == "__main__":
    unittest.main()
