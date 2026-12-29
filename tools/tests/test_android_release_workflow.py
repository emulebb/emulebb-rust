"""Android developer artifacts extend nightly without replacing native proofs."""
from copy import deepcopy
from functools import partial
from pathlib import Path
import sys
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import check_rust_client_policy as POLICY
import release_publish as PUBLISH

dump_workflow = partial(yaml.dump, Dumper=getattr(yaml, "CSafeDumper", yaml.SafeDumper))


class AndroidReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.workflow = POLICY.load_workflow_yaml(self.text)
        self.jobs = self.workflow["jobs"]

    def test_current_android_release_graph_passes_policy(self):
        self.assertEqual(POLICY.check_release_android_packages(self.text), [])

    def test_android_payload_contains_each_standalone_exactly_once(self):
        for key in ("arm64_v8a_apk_path", "armeabi_v7a_apk_path", "x86_64_apk_path"):
            with self.subTest(key=key):
                changed = self.text.replace("steps.apk.outputs." + key, "steps.apk.outputs.apk_path")
                self.assertIn("Signed APK upload must contain the universal APK, three standalones, manifest and SBOM",
                              POLICY.check_release_android_packages(changed))

    def test_admission_must_use_the_selected_release_channel(self):
        workflow = self.text.replace('--channel "$RELEASE_CHANNEL" --universal-api28',
                                     '--channel nightly --universal-api28', 1)
        self.assertNotEqual(workflow, self.text)
        self.assertIn("tools/check_release_apk.py must bind all trusted APK authorities",
                      POLICY.check_release_android_packages(workflow))

    def test_api28_child_permissions_remain_read_only_under_the_caller_ceiling(self):
        for job in ("prepare", "verify-source", "android-package", "android-apk-package", "android-apk-admission",
                    "android-apk-qualification", "assemble-android-api28-candidate"):
            with self.subTest(job=job):
                workflow = deepcopy(self.workflow)
                workflow["jobs"][job]["permissions"] = {"contents": "read", "packages": "write"}
                errors = POLICY.check_release_android_packages(dump_workflow(workflow))
                self.assertTrue(any(f"API 28 release job {job} must have only read-only" in error for error in errors))
        workflow = deepcopy(self.workflow)
        workflow["permissions"]["contents"] = "write"
        errors = POLICY.check_release_android_packages(dump_workflow(workflow))
        self.assertTrue(any("API 28 release job android-apk-package" in error for error in errors))

    def test_each_failed_prerequisite_remains_blocking_when_android_is_required(self):
        # Mutate the actual workflow condition, rather than simulate an Actions runner.
        condition = self.jobs["assemble-candidate"]["if"]
        mutations = [condition.replace(f"needs.{job}.result == 'success'", "true", 1)
                     for job in ("prepare", "native-package-smoke", "musl-package",
                                 "image-native-validation", "android-package", "android-apk-package",
                                 "android-apk-admission", "android-apk-qualification")]
        mutations.extend((condition.replace("needs.prepare.outputs.android == 'false' && ", ""),
                          condition.replace("!cancelled()", "always()"),
                          condition.replace("'skipped'", "'failure'")))
        for mutated in mutations:
            with self.subTest(condition=mutated):
                workflow = deepcopy(self.workflow)
                workflow["jobs"]["assemble-candidate"]["if"] = mutated
                self.assertTrue(POLICY.check_release_android_packages(dump_workflow(workflow)))

    def test_pre_emulator_admission_cannot_be_bypassed_or_use_unqualified_artifacts(self):
        for fault in ("runtime-edge", "wrong-harness", "wrong-archive", "self-expected-digest", "secrets", "waiver",
                      "peer-edge", "foreign-peer-run", "peer-check-removed"):
            with self.subTest(fault=fault):
                workflow = deepcopy(self.workflow)
                jobs = workflow["jobs"]
                admission = jobs["android-apk-admission"]
                if fault == "runtime-edge":
                    jobs["android-apk-qualification"]["needs"].remove("android-apk-admission")
                elif fault == "peer-edge":
                    admission["needs"].remove("android-package")
                elif fault == "foreign-peer-run":
                    admission["steps"][-2]["with"]["run-id"] = 321
                elif fault == "peer-check-removed":
                    admission["steps"][-1]["run"] = admission["steps"][-1]["run"].replace(
                        '--peer-payload "$PEER_PAYLOAD" --peer-builder-sha "$PEER_BUILD_REF"', "")
                elif fault == "wrong-harness":
                    admission["steps"][1]["with"]["ref"] = "${{ env.EMULEBB_BUILD_TESTS_REF }}"
                elif fault == "wrong-archive":
                    admission["steps"][3]["with"]["artifact-ids"] = "123"
                elif fault == "self-expected-digest":
                    admission["steps"][-1]["env"]["APK_SHA256"] = "${{ github.sha }}"
                elif fault == "secrets":
                    admission["steps"][-1]["env"]["TEST_SECRET"] = "${{ secrets.TEST_SECRET }}"
                else:
                    admission["continue-on-error"] = True
                self.assertTrue(POLICY.check_release_android_packages(dump_workflow(workflow)))

    def test_apk_api_and_authority_mutations_are_rejected(self):
        for mutation in ("api", "source", "certificate", "version", "reader", "apk-assembler", "apk-pin",
                         "authority", "reader-mode", "assembly-mode", "waiver"):
            workflow = deepcopy(self.workflow)
            job = workflow["jobs"]["android-apk-qualification"]
            step = next(step for step in job["steps"] if "qualify-rust-android-apk-ci" in step.get("run", ""))
            if mutation == "api":
                matrix = job["strategy"]["matrix"]
                matrix["image"].remove("apk28")
            elif mutation == "source":
                step["env"]["EXPECTED_SOURCE_SHA"] = "${{ github.sha }}"
            elif mutation == "certificate":
                step["run"] = step["run"].replace('--expected-cert-sha256 "$EMULEBB_ANDROID_SIGNER_SHA256"', "")
            elif mutation == "version":
                job["env"]["EMULEBB_ANDROID_VERSION_CODE"] = "${{ github.run_number }}"
            elif mutation == "reader":
                reader = next(step for step in workflow["jobs"]["assemble-candidate"]["steps"]
                              if step.get("with", {}).get("path") == "emulebb-build")
                reader["with"]["ref"] = "${{ env.EMULEBB_BUILD_REF }}"
            elif mutation == "apk-assembler":
                assembler = next(step for step in workflow["jobs"]["assemble-candidate"]["steps"]
                                 if "assemble-rust-android-apk-evidence-ci" in step.get("run", ""))
                assembler["working-directory"] = "emulebb-native-build"
            elif mutation == "apk-pin":
                producer = next(step for step in workflow["jobs"]["assemble-candidate"]["steps"]
                                if step.get("with", {}).get("path") == "emulebb-apk-build")
                producer["with"]["ref"] = "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}"
            elif mutation == "authority":
                workflow["env"].pop("EMULEBB_APK_BUILD_REF")
            elif mutation == "reader-mode":
                workflow["env"]["EMULEBB_APK_UNIVERSAL_API28"] = "false"
            elif mutation == "assembly-mode":
                assembler = next(step for step in workflow["jobs"]["assemble-candidate"]["steps"]
                                 if "assemble-rust-android-apk-evidence-ci" in step.get("run", ""))
                assembler["run"] = assembler["run"].replace(" --universal-api28", "")
            else:
                job["continue-on-error"] = True
            with self.subTest(mutation=mutation):
                self.assertTrue(POLICY.check_release_android_packages(dump_workflow(workflow)))

    def test_standalone_diagnostic_evidence_cannot_enter_the_ordinary_release_graph(self):
        for mutation in ("assembly-guard", "publication-edge", "write-access", "selector", "older-peer", "universal-flag"):
            with self.subTest(mutation=mutation):
                workflow = deepcopy(self.workflow)
                jobs = workflow["jobs"]
                candidate = jobs["assemble-android-api28-candidate"]
                if mutation == "assembly-guard":
                    jobs["assemble-candidate"]["if"] = jobs["assemble-candidate"]["if"].replace(
                        " !inputs.android_api28_candidate &&", "")
                elif mutation == "publication-edge":
                    jobs["publish-image"]["needs"].append("assemble-android-api28-candidate")
                elif mutation == "write-access":
                    candidate["permissions"]["contents"] = "write"
                elif mutation == "selector":
                    step = next(step for step in jobs["prepare"]["steps"] if step.get("id") == "apk-authority")
                    step["env"]["APK_BUILD_REF"] = "${{ env.EMULEBB_BUILD_REF }}"
                elif mutation == "older-peer":
                    step = next(step for step in jobs["android-apk-qualification"]["steps"] if step.get("with", {}).get("name") ==
                                "emulebb-rust-android-developer-payload-x86_64")
                    step.pop("if")
                else:
                    step = next(step for step in candidate["steps"] if "assemble-rust-android-apk-evidence-ci" in step.get("run", ""))
                    step["run"] = step["run"].replace(" --universal-api28", "")
                self.assertTrue(POLICY.check_release_android_packages(dump_workflow(workflow)))

    def test_source_identity_and_exact_two_abis_cannot_be_removed(self):
        for mutation in ("source", "abi", "gate", "step-waiver", "job-waiver"):
            workflow = deepcopy(self.workflow)
            job = workflow["jobs"]["android-package"]
            if mutation == "source":
                step = next(step for step in job["steps"] if "package-rust-android-ci" in step.get("run", ""))
                step["env"]["EXPECTED_SOURCE_SHA"] = "${{ github.sha }}"
            elif mutation == "abi":
                job["strategy"]["matrix"]["abi"].pop()
            elif mutation == "gate":
                job["needs"].remove("verify-source")
            elif mutation == "step-waiver":
                job["steps"][0]["continue-on-error"] = True
            elif mutation == "authority":
                workflow["env"].pop("EMULEBB_APK_BUILD_REF")
            else:
                job["continue-on-error"] = True
            with self.subTest(mutation=mutation):
                self.assertTrue(POLICY.check_release_android_packages(dump_workflow(workflow)))

    def test_only_four_public_files_per_abi_flow_into_unified_candidate(self):
        job = self.jobs["android-package"]
        upload = next(step for step in job["steps"]
                      if step.get("with", {}).get("name") == "emulebb-rust-android-developer-payload-${{ matrix.abi }}")
        paths = upload["with"]["path"].splitlines()
        self.assertEqual(len(paths), 4)
        self.assertEqual({Path(path).name for path in paths},
                         {"*.tar.zst", "*.manifest.json", "*.sbom.spdx.json", "*-compile-elf.json"})
        self.assertTrue(all("/packages/rust-android/${{ env.RELEASE_VERSION }}/${{ matrix.abi }}/" in path
                            for path in paths))
        self.assertEqual(upload["with"]["if-no-files-found"], "error")
        self.assertNotIn("SHA256SUMS", upload["with"]["path"])
        steps = self.jobs["assemble-candidate"]["steps"]
        download = next(step for step in steps if step.get("with", {}).get("pattern") ==
                        "emulebb-rust-android-developer-payload-*")
        checksum = next(step for step in steps if "assemble-emulebb-rust-release-ci" in step.get("run", ""))
        manifest = next(step for step in steps if "candidate-manifest" in step.get("run", ""))
        self.assertLess(steps.index(download), steps.index(checksum))
        self.assertLess(steps.index(checksum), steps.index(manifest))
        self.assertEqual(download["with"]["path"],
                         "${{ runner.temp }}/emulebb-rust-out/release/rust-v${{ env.RELEASE_VERSION }}")

    def test_existing_native_musl_and_oci_proofs_keep_full_inventory(self):
        self.assertEqual(len(PUBLISH.native_matrix("full")), 6)
        for job in ("native-package", "native-package-smoke"):
            self.assertEqual(self.jobs[job]["strategy"]["matrix"]["include"],
                             "${{ fromJSON(needs.prepare.outputs.native_matrix) }}")
        self.assertEqual({row["architecture"] for row in self.jobs["musl-package"]["strategy"]["matrix"]["include"]},
                         {"amd64", "arm64"})
        self.assertEqual(self.jobs["image-candidate"]["strategy"]["matrix"]["variant"], ["debian", "alpine"])
        images = self.jobs["image-native-validation"]["strategy"]["matrix"]
        self.assertEqual(images["variant"], ["debian", "alpine"])
        self.assertEqual({row["architecture"] for row in images["include"]}, {"amd64", "arm64"})
        smoke, = (step["run"] for step in self.jobs["native-package-smoke"]["steps"]
                  if "smoke-rust-release-package.py" in step.get("run", "")
                  and "--upgrade-from-windows-zip" not in step["run"])
        self.assertIn('--expected-channel "${{ env.RELEASE_CHANNEL }}"', smoke)
        self.assertIn('--expected-source-sha "${{ needs.prepare.outputs.source_sha }}"', smoke)
        self.assertIs(self.jobs["native-package-smoke"]["steps"], self.jobs["optional-macos-smoke"]["steps"])
        self.assertNotIn("package-smoke", str(self.jobs["android-package"]))

    def test_profile_ownership_proof_is_selected_only_for_windows_and_linux(self):
        step = next(step for step in self.jobs["native-package-smoke"]["steps"]
                    if "smoke-rust-release-package.py" in step.get("run", ""))
        self.assertIn("${{ matrix.os != 'macos' && '--verify-profile-ownership' || '' }}", step["run"])
        self.assertEqual(step["env"]["EMULEBB_WORKSPACE_ROOT"], "${{ github.workspace }}")
        self.assertEqual(step["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"],
                         "${{ runner.temp }}/emulebb-rust-out")
        self.assertIn('--expected-channel "${{ env.RELEASE_CHANNEL }}"', step["run"])
        self.assertNotIn('$RELEASE_CHANNEL', step["run"],
                         "Native smoke also runs under PowerShell, which uses different environment syntax")

    def test_android_uses_pinned_frontend_and_compiler_recipe_inputs(self):
        job = self.jobs["android-package"]
        steps = job["steps"]
        self.assertEqual(steps[0]["with"]["ref"], "${{ github.workflow_sha }}")
        node = next(step for step in steps if step.get("uses", "").startswith("actions/setup-node@"))
        self.assertEqual(node["with"]["node-version"], "26.15.0")
        self.assertTrue(any(step.get("run") == "npm install --global npm@12.2.3" for step in steps))
        checkout = {step["with"]["repository"]: step["with"]["ref"] for step in steps
                    if "repository" in step.get("with", {})}
        self.assertEqual(checkout["emulebb/emulebb-build"],
                         "${{ needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.apk_build_ref "
                         "|| env.EMULEBB_BUILD_REF }}")
        self.assertEqual(checkout["emulebb/emulebb-tooling"], "${{ env.EMULEBB_TOOLING_REF }}")
        self.assertEqual(checkout["emulebb/emulebb-miniupnp"], "${{ env.MINIUPNP_REF }}")
        self.assertEqual(checkout["emulebb/emulebb-libpcpnatpmp"], "${{ env.PCPNATPMP_REF }}")


if __name__ == "__main__":
    unittest.main()
