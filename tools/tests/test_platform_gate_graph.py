"""Exercise real profile selection and aggregate scripts with failed producers."""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

import yaml

ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") if os.name != "nt" else None
if os.name == "nt" and shutil.which("git"):
    candidate = Path(shutil.which("git")).parents[1] / "bin/bash.exe"
    BASH = str(candidate) if candidate.is_file() else None
SPEC = importlib.util.spec_from_file_location("platform_release_control", ROOT / "tools/release_publish.py")
PUBLISH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PUBLISH)


def jobs(name):
    return yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))["jobs"]


class TestPlatformGraph(unittest.TestCase):
    def test_loongarch_media_pins_are_explicit_inputs_in_both_release_entry_points(self):
        release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        events = release[True]
        dispatch = events["workflow_dispatch"]["inputs"]
        reusable = events["workflow_call"]["inputs"]
        ports, = (step for step in release["jobs"]["prepare"]["steps"] if step.get("id") == "ports")
        for field in ("iso_sha256", "checksums_sha256", "media_run_id", "media_artifact_id", "media_artifact_digest"):
            key = "loongarch_" + field
            with self.subTest(key=key):
                self.assertEqual(dispatch[key], reusable[key])
                self.assertEqual(dispatch[key]["type"], "string")
                self.assertEqual(ports["env"][field.upper()], "${{ inputs." + key + " }}")

    @unittest.skipUnless(BASH, "Bash is required")
    def test_ports_require_signed_media_before_a_stable_or_full_nightly_run(self):
        prepare = jobs("release.yml")["prepare"]
        step, = (step for step in prepare["steps"] if step.get("id") == "ports")
        self.assertEqual(prepare["outputs"]["port_mode"], "${{ steps.ports.outputs.mode }}")
        self.assertIn('git -C .ci/candidate fetch --no-tags origin "refs/tags/$STABLE_TAG"', step["run"])
        defaults = {
            "VALIDATED_CHANNEL": "stable", "VALIDATED_PUBLISH": "false", "REQUESTED_FULL": "false",
            "STABLE_REHEARSAL": "false", "AWAIT_STABLE_TAG": "false",
            "GNU_ADDITIONS": "false", "RELEASE_PLATFORM_PROFILE": "full",
            "REHEARSE_DISTRIBUTIONS": "false", "GITHUB_REF": "refs/heads/main", "GITHUB_REF_TYPE": "branch",
            "GITHUB_EVENT_NAME": "workflow_dispatch", "ISO_SHA256": "a" * 64, "CHECKSUMS_SHA256": "b" * 64,
            "MEDIA_RUN_ID": "", "MEDIA_ARTIFACT_ID": "", "MEDIA_ARTIFACT_DIGEST": "",
            "APPROVED_SOURCE": "", "SOURCE_SHA": "c" * 40, "STABLE_TAG": "rust-v1.2.3",
        }
        cases = (
            ({}, "full"),
            ({"GNU_ADDITIONS": "true"}, None),
            ({"GNU_ADDITIONS": "true", "APPROVED_SOURCE": "c" * 40}, "full"),
            ({"GNU_ADDITIONS": "true", "APPROVED_SOURCE": "c" * 40, "STABLE_REHEARSAL": "true",
              "GITHUB_REF": "refs/heads/feature"}, "rehearsal"),
            ({"GNU_ADDITIONS": "true", "APPROVED_SOURCE": "c" * 40, "VALIDATED_CHANNEL": "nightly"}, None),
            ({"GNU_ADDITIONS": "true", "APPROVED_SOURCE": "c" * 40, "RELEASE_PLATFORM_PROFILE": "windows-linux"}, None),
            ({"ISO_SHA256": ""}, None),
            ({"GITHUB_REF": "refs/heads/feature"}, None),
            ({"GITHUB_REF": "refs/heads/feature", "STABLE_REHEARSAL": "true",
              "APPROVED_SOURCE": "c" * 40}, "rehearsal"),
            ({"GITHUB_REF": "refs/heads/feature", "STABLE_REHEARSAL": "true",
              "APPROVED_SOURCE": "c" * 40, "ISO_SHA256": "", "CHECKSUMS_SHA256": ""}, "rehearsal"),
            ({"GITHUB_REF": "refs/heads/feature", "STABLE_REHEARSAL": "true"}, None),
            ({"GITHUB_REF": "refs/heads/feature", "STABLE_REHEARSAL": "true",
              "APPROVED_SOURCE": "c" * 40, "VALIDATED_PUBLISH": "true"}, None),
            ({"VALIDATED_PUBLISH": "true"}, None),
            ({"MEDIA_RUN_ID": "123"}, None),
            ({"VALIDATED_CHANNEL": "nightly", "VALIDATED_PUBLISH": "true", "REQUESTED_FULL": "true"}, "full"),
            ({"VALIDATED_CHANNEL": "nightly", "REQUESTED_FULL": "true"}, None),
            ({"VALIDATED_CHANNEL": "nightly", "REHEARSE_DISTRIBUTIONS": "true",
              "ISO_SHA256": "", "CHECKSUMS_SHA256": ""}, "rehearsal"),
            ({"VALIDATED_CHANNEL": "candidate", "ISO_SHA256": "", "CHECKSUMS_SHA256": ""}, "none"),
        )
        for overrides, expected in cases:
            with self.subTest(overrides=overrides), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "outputs"
                run = subprocess.run([BASH, "-c", step["run"]], text=True, capture_output=True, timeout=20,
                                     env={**os.environ, **defaults, **overrides, "GITHUB_OUTPUT": str(output)})
                if expected is None:
                    self.assertNotEqual(run.returncode, 0)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(run.returncode, 0, run.stderr)
                    self.assertIn(f"mode={expected}", output.read_text().splitlines())

    @unittest.skipUnless(BASH, "Bash is required")
    def test_approval_wait_requires_exact_full_main_publication_and_absence(self):
        ports, = (step for step in jobs("release.yml")["prepare"]["steps"] if step.get("id") == "ports")
        env = {
            **os.environ, "AWAIT_STABLE_TAG": "true", "VALIDATED_CHANNEL": "stable", "VALIDATED_PUBLISH": "true",
            "STABLE_REHEARSAL": "false", "REHEARSE_DISTRIBUTIONS": "false", "GNU_ADDITIONS": "false",
            "RELEASE_PLATFORM_PROFILE": "full", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main", "GITHUB_REF_TYPE": "branch",
            "GITHUB_WORKFLOW_REF": "emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main",
            "APPROVED_SOURCE": "c" * 40, "SOURCE_SHA": "c" * 40, "STABLE_TAG": "rust-v1.2.3",
            "ISO_SHA256": "a" * 64, "CHECKSUMS_SHA256": "b" * 64, "MEDIA_RUN_ID": "",
            "MEDIA_ARTIFACT_ID": "", "MEDIA_ARTIFACT_DIGEST": "", "ABSENT_RESULT": "0", "REQUESTED_FULL": "false",
        }
        # Exercise the real dispatch shell without contacting a remote or invoking gh.
        script = """
        git() { exit 97; }
        python() {
          [[ "$*" == "-I -B tools/stable_tag_gate.py absent" ]] || exit 98
          echo checked
          return "$ABSENT_RESULT"
        }
        """ + ports["run"]
        for change in ({}, {"ABSENT_RESULT": "1"}, {"APPROVED_SOURCE": ""}, {"APPROVED_SOURCE": "d" * 40},
                       {"GITHUB_REF": "refs/heads/topic"}, {"GITHUB_WORKFLOW_REF": "other"},
                       {"GITHUB_EVENT_NAME": "push"}, {"VALIDATED_CHANNEL": "nightly"},
                       {"VALIDATED_PUBLISH": "false"}, {"STABLE_REHEARSAL": "true"},
                       {"REHEARSE_DISTRIBUTIONS": "true"}, {"RELEASE_PLATFORM_PROFILE": "windows-linux"}):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "outputs"
                run = subprocess.run([BASH, "-c", script], cwd=directory, text=True, capture_output=True, timeout=20,
                                     env={**env, **change, "GITHUB_OUTPUT": str(output)})
                self.assertEqual(run.returncode == 0, not change, run.stderr)
                self.assertEqual(output.exists(), not change)
                self.assertEqual("checked" in run.stdout, not change or "ABSENT_RESULT" in change)

    def test_stable_gnu_ports_have_independent_exact_guest_outputs(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        dispatch = workflow[True]["workflow_dispatch"]["inputs"]
        release = workflow["jobs"]
        port_step, = (step for step in release["prepare"]["steps"] if step.get("id") == "ports")
        seal = release["seal-distributions"]
        steps = {step["name"]: (index, step) for index, step in enumerate(seal["steps"])}
        validate, ids = steps["Require exact GNU package and verifier artifact IDs"]
        stage, bind = steps["Bind the requested GNU guest receipts to the exact candidate archives"]
        admit, _ = steps["Admit exact passing packages before sealing the release"]
        self.assertLess(stage, admit)
        self.assertLessEqual(len(dispatch), 25)
        expected = {
            "armv7": ("ARMv7", "armv7-unknown-linux-gnueabihf"),
            "riscv64": ("RISC-V64", "riscv64gc-unknown-linux-gnu"),
            "ppc64le": ("PPC64LE", "powerpc64le-unknown-linux-gnu"),
            "i686": ("i686", "i686-unknown-linux-gnu"),
        }
        self.assertEqual(expected.keys(), PUBLISH._STABLE_GNU_ADDITIONS.keys())
        self.assertEqual(port_step["env"]["GNU_ADDITIONS"],
                         "${{ " + " || ".join("inputs.gnu_" + cpu for cpu in expected) + " || false }}")
        for cpu, (label, target) in expected.items():
            with self.subTest(cpu=cpu):
                name, option = f"gnu-{cpu}-guest", f"gnu_{cpu}"
                job = release[name]
                self.assertEqual(dispatch[option]["type"], "boolean")
                self.assertIs(dispatch[option]["default"], False)
                self.assertNotIn(option, workflow[True]["workflow_call"]["inputs"])
                selection = f"EMULEBB_STABLE_GNU_{cpu.upper()}"
                self.assertEqual(workflow["env"][selection], "${{ inputs." + option + " || false }}")
                self.assertEqual(job["needs"], ["prepare", "verify-source"])
                self.assertEqual(job["permissions"], {"actions": "read", "contents": "read"})
                self.assertNotIn("secrets", job)
                self.assertEqual(job["with"], release["ibm-z-guest"]["with"] | {"target": target})
                self.assertEqual(job["with"]["harness_sha"], workflow["env"]["EMULEBB_BUILD_TESTS_REF"])
                self.assertEqual(job["uses"], "emulebb/emulebb-build/.github/workflows/rust-gnu-port-guest.yml@"
                                 + workflow["env"]["EMULEBB_RELEASE_VALIDATOR_REF"])
                for guard in (f"inputs.{option}", "needs.prepare.outputs.channel == 'stable'",
                              "needs.prepare.outputs.platform_profile == 'full'",
                              "needs.prepare.outputs.port_mode != 'none'", "needs.prepare.outputs.source_sha == github.sha"):
                    self.assertIn(guard, job["if"])
                self.assertIn(f"(!inputs.{option} || needs.{name}.result == 'success')", seal["if"])
                source = "${{ needs." + name + ".outputs."
                self.assertEqual(bind["env"][cpu.upper() + "_VERIFIED_SHA"], source + "verified_receipt_sha }}")
                self.assertIn(f'if [[ "${selection}" == true ]]; then\n  stage gnu-{cpu} "${cpu.upper()}_VERIFIED_SHA"',
                              bind["run"])
                for title, folder, key in (
                    (f"Download the verified {label} package", "package", "package"),
                    (f"Download the independent {label} verifier receipt", "verification", "verified"),
                ):
                    index, download = steps[title]
                    self.assertLess(validate, index)
                    self.assertLess(index, stage)
                    self.assertEqual(download["if"], "${{ inputs." + option +
                                     " && needs.prepare.outputs.port_mode != 'none' }}")
                    artifact = source + key + "_artifact_id }}"
                    self.assertEqual(ids["env"][f"{cpu}_{key}_ID".upper()], artifact)
                    self.assertEqual(download["with"], {
                        "artifact-ids": artifact,
                        "path": "${{ runner.temp }}/emulebb-rust-out/gnu-" + cpu + "/" + folder,
                    })

    @unittest.skipUnless(BASH, "Bash is required")
    def test_gnu_download_selectors_reject_empty_duplicate_or_malformed_ids(self):
        steps = jobs("release.yml")["seal-distributions"]["steps"]
        guard, = (s["run"] for s in steps if s["name"] == "Require exact GNU package and verifier artifact IDs")
        base = {"IBM_PACKAGE_ID": "1", "IBM_VERIFIED_ID": "2", "LOONG_REQUESTED": "false"}
        cpus = ("armv7", "riscv64", "ppc64le", "i686")
        base.update({f"EMULEBB_STABLE_GNU_{cpu.upper()}": "false" for cpu in cpus})
        selected = {f"EMULEBB_STABLE_GNU_{cpu.upper()}": "true" for cpu in cpus}
        for index, cpu in enumerate(cpus):
            selected[cpu.upper() + "_PACKAGE_ID"] = str(3 + 2 * index)
            selected[cpu.upper() + "_VERIFIED_ID"] = str(4 + 2 * index)
        for overrides, expected in (
            ({}, True), (selected, True),
            (selected | {"ARMV7_PACKAGE_ID": ""}, False),
            (selected | {"PPC64LE_VERIFIED_ID": "0"}, False),
            (selected | {"RISCV64_PACKAGE_ID": "2"}, False),
            (selected | {"I686_VERIFIED_ID": "1,2"}, False),
        ):
            with self.subTest(overrides=overrides):
                result = subprocess.run([BASH, "-c", guard], text=True, capture_output=True, timeout=20,
                                        env={**os.environ, **base, **overrides})
                self.assertEqual(result.returncode == 0, expected, result.stderr)

    def test_retained_loongarch_media_preflight_uses_the_same_refs_as_the_guest(self):
        release = jobs("release.yml")
        verify_source = release["verify-source"]
        self.assertIn("prepare", verify_source["needs"])
        step, = (step for step in verify_source["steps"]
                 if "check_release_access.py --loongarch-media" in step.get("run", ""))
        self.assertEqual(step["if"], "${{ needs.prepare.outputs.loongarch_media_artifact_id != '' }}")
        for field in ("media_run_id", "media_artifact_id", "media_artifact_digest", "iso_sha256", "checksums_sha256"):
            with self.subTest(field=field):
                output = "${{ needs.prepare.outputs.loongarch_" + field + " }}"
                self.assertEqual(step["env"][field.upper()], output)
                self.assertEqual(release["loongarch-guest"]["with"][field], output)

    def test_gnu_admission_preserves_the_exact_release_preflight_command(self):
        release = jobs("release.yml")
        verify_source = release["verify-source"]
        step, = (step for step in verify_source["steps"] if step.get("id") == "release-preflight")
        self.assertEqual(step["env"]["REPORT_GNU_ADMISSION"],
                         "${{ !inputs.android_api28_candidate && !inputs.android_profile_upgrade }}")
        self.assertTrue(step["run"].rstrip().endswith('--channel "$RELEASE_CHANNEL"'))
        self.assertEqual(verify_source["outputs"]["gnu_admitted"],
                         "${{ steps.release-preflight.outputs.gnu_admitted }}")
        gate = release["native-package"]["steps"][0]
        self.assertEqual(gate["if"], "matrix.os == 'linux'")
        self.assertEqual(gate["env"]["GNU_ADMITTED"], "${{ needs.verify-source.outputs.gnu_admitted }}")

    @unittest.skipUnless(BASH and shutil.which("git"), "Git and Bash are required")
    def test_stable_publication_requires_the_exact_remote_tag_commit(self):
        step, = (step for step in jobs("release.yml")["prepare"]["steps"] if step.get("id") == "ports")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            origin = root / "origin"
            candidate = root / ".ci/candidate"
            subprocess.run(["git", "init", "-q", str(origin)], check=True, timeout=30)

            def git(*args):
                return subprocess.check_output([
                    "git", "-C", str(origin), "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
                    "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args,
                ], text=True, timeout=30).strip()

            git("commit", "-qm", "candidate", "--allow-empty")
            source = git("rev-parse", "HEAD")
            git("tag", "-am", "approved", "rust-v1.2.3")
            git("commit", "-qm", "different", "--allow-empty")
            git("tag", "rust-v1.2.4")
            subprocess.run(["git", "clone", "-q", str(origin), str(candidate)], check=True, timeout=30)
            output = root / "outputs"
            env = {
                **os.environ, "GITHUB_OUTPUT": str(output), "APPROVED_SOURCE": source, "SOURCE_SHA": source,
                "VALIDATED_CHANNEL": "stable", "VALIDATED_PUBLISH": "true", "REQUESTED_FULL": "false",
                "GNU_ADDITIONS": "true", "RELEASE_PLATFORM_PROFILE": "full", "AWAIT_STABLE_TAG": "false",
                "REHEARSE_DISTRIBUTIONS": "false", "GITHUB_REF": "refs/heads/main", "GITHUB_REF_TYPE": "branch",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "ISO_SHA256": "a" * 64, "CHECKSUMS_SHA256": "b" * 64,
                "MEDIA_RUN_ID": "", "MEDIA_ARTIFACT_ID": "", "MEDIA_ARTIFACT_DIGEST": "",
            }
            for tag in ("rust-v1.2.3", "rust-v1.2.4", "rust-v1.2.5"):
                with self.subTest(tag=tag):
                    output.unlink(missing_ok=True)
                    run = subprocess.run([BASH, "-c", step["run"]], cwd=root, text=True, capture_output=True,
                                         timeout=30, env={**env, "STABLE_TAG": tag})
                    self.assertEqual(run.returncode == 0, tag == "rust-v1.2.3", run.stderr)
                    self.assertEqual(output.exists(), tag == "rust-v1.2.3")

    def test_stable_windows_zip_must_pass_profile_import_before_retaining_lifecycle_evidence(self):
        smoke = jobs("release.yml")["native-package-smoke"]
        steps = {step["name"]: step for step in smoke["steps"]}
        install = steps["Install pinned Windows profile import test dependency"]
        fixture = steps["Download and verify the published Windows profile upgrade fixture"]
        proof = steps["Verify stock and MFC profile imports with the same Windows ZIP"]
        results = steps["Retain Stable Windows upgrade and import results"]
        baseline = steps["Checkout the published Windows upgrade baseline source"]
        upgrade = steps["Resume a verified partial transfer after Windows ZIP replacement"]
        upgrade_results = steps["Retain Windows ZIP replacement evidence"]
        guard = "${{ needs.prepare.outputs.channel == 'stable' && matrix.slug == 'windows-x64' }}"
        upgrade_guard = (
            "${{ matrix.slug == 'windows-x64' && (needs.prepare.outputs.channel == 'stable' || "
            "(inputs.windows_profile_upgrade && needs.prepare.outputs.publish == 'false')) }}"
        )
        self.assertEqual(install["if"], guard)
        for step in (fixture, baseline, upgrade, upgrade_results):
            self.assertEqual(step["if"], upgrade_guard)
            self.assertNotIn("continue-on-error", step)
        self.assertEqual(proof["if"], guard)
        self.assertEqual(results["if"], guard)
        self.assertEqual(proof["working-directory"], ".ci/emulebb-build-tests")
        self.assertEqual(
            proof["env"]["EMULEBB_IMPORT_TEST_WINDOWS_ZIP"],
            "${{ runner.temp }}/emulebb-rust-out/release/rust-v${{ env.RELEASE_VERSION }}/"
            "emulebb-rust-v${{ env.RELEASE_VERSION }}-windows-x64.zip",
        )
        self.assertIn("test_operator_import_reuses_shareddir_hashes_with_existing_profile", proof["run"])
        self.assertIn("tools/nightly_release.py profile-upgrade-fixture", fixture["run"])
        self.assertEqual(baseline["with"]["ref"], "${{ needs.prepare.outputs.desktop_baseline_source }}")
        self.assertEqual(upgrade["env"]["UPGRADE_BASELINE_SHA256"],
                         "${{ needs.prepare.outputs.desktop_baseline_windows_sha256 }}")
        self.assertIn('--desktop-baseline $env:DESKTOP_BASELINE', fixture["run"])
        self.assertIn("--upgrade-from-stable-version", upgrade["run"])
        self.assertIn("--upgrade-from-rust-repo " + baseline["with"]["path"], upgrade["run"])
        self.assertIn("--expected-harness-sha $env:EMULEBB_BUILD_TESTS_REF", upgrade["run"])
        self.assertIn("--expected-source-sha $env:UPGRADE_SOURCE_SHA", upgrade["run"])
        self.assertEqual(upgrade_results["with"]["if-no-files-found"], "error")
        self.assertLess(smoke["steps"].index(upgrade), smoke["steps"].index(upgrade_results))
        legacy_import_path = proof["env"]["EMULEBB_IMPORT_TEST_PREVIOUS_WINDOWS_ZIP"]
        self.assertIn("'stable' && 'nightly' || 'baseline'", legacy_import_path)
        self.assertIn("published-nightly-windows-x64.zip", fixture["run"])
        self.assertEqual(proof["env"]["PROFILE_UPGRADE_REPORT"], results["with"]["path"])
        self.assertEqual(results["with"]["if-no-files-found"], "error")
        self.assertIn("--junitxml $env:PROFILE_UPGRADE_REPORT", proof["run"])
        self.assertIn('tools/nightly_release.py" verify-windows-profile-imports', proof["run"])
        self.assertIn('--report "$env:PROFILE_UPGRADE_REPORT" --source-root "$env:GITHUB_WORKSPACE/.ci/candidate"',
                      proof["run"])
        self.assertNotIn("continue-on-error", fixture)
        self.assertNotIn("continue-on-error", proof)
        self.assertLess(smoke["steps"].index(fixture), smoke["steps"].index(proof))
        self.assertLess(smoke["steps"].index(proof), smoke["steps"].index(results))
        self.assertLess(smoke["steps"].index(proof), smoke["steps"].index(steps["Retain package lifecycle evidence"]))

    def test_stable_linux_musl_requires_its_published_upgrade_fixture(self):
        graph = jobs("release.yml")
        upgrade = graph["linux-profile-upgrade"]
        steps = {step["name"]: step for step in upgrade["steps"]}
        baseline = steps["Checkout the published Linux upgrade baseline source"]
        proof = steps["Resume a verified partial transfer after Linux musl archive replacement"]
        retained = steps["Retain Linux musl replacement evidence"]
        guard = ("${{ needs.prepare.outputs.channel == 'stable' || "
                 "(inputs.linux_profile_upgrade && needs.prepare.outputs.publish == 'false') }}")
        self.assertEqual(upgrade["if"], guard)
        self.assertEqual(upgrade["needs"], ["prepare", "musl-package"])
        self.assertIn("needs.linux-profile-upgrade.result == 'success'", graph["assemble-candidate"]["if"])
        self.assertEqual(steps["Download the exact amd64 musl archive"]["with"]["name"], "emulebb-rust-musl-payload-amd64")
        self.assertIn("tools/requirements-ci.txt", steps["Install pinned package smoke dependencies"]["run"])
        for step in (baseline, proof, retained):
            self.assertNotIn("continue-on-error", step)
        self.assertEqual(baseline["with"]["ref"], "${{ needs.prepare.outputs.desktop_baseline_source }}")
        self.assertEqual(proof["env"]["UPGRADE_BASELINE_SHA256"],
                         "${{ needs.prepare.outputs.desktop_baseline_linux_sha256 }}")
        self.assertIn('--desktop-baseline "$DESKTOP_BASELINE"', proof["run"])
        self.assertIn("--upgrade-from-stable-version", proof["run"])
        self.assertIn("--platform linux-amd64-musl", proof["run"])
        self.assertIn("--upgrade-from-linux-archive", proof["run"])
        self.assertEqual(retained["with"]["if-no-files-found"], "error")
        self.assertLess(upgrade["steps"].index(proof), upgrade["steps"].index(retained))

    def test_fedora_rehearsal_uses_the_release_control_source_and_pins(self):
        release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        job = jobs("release-fedora.yml")["installed-rpm"]
        self.assertEqual(release["jobs"]["optional-fedora"]["with"], {
            "version": "${{ needs.prepare.outputs.release_version }}",
            "channel": "${{ needs.prepare.outputs.channel }}",
            "source_sha": "${{ needs.prepare.outputs.source_sha }}",
            "allow_failure": True,
        })
        self.assertEqual(job["env"]["EXPECTED_SOURCE_SHA"], "${{ inputs.source_sha || github.workflow_sha }}")
        self.assertEqual(job["continue-on-error"], "${{ inputs.allow_failure }}")
        checkouts = {step["with"]["path"]: step["with"] for step in job["steps"]
                     if step.get("uses", "").startswith("actions/checkout@")}
        self.assertEqual(checkouts["rust"], {
            "path": "rust", "ref": "${{ github.workflow_sha }}", "persist-credentials": False,
        })
        for path, repo, pin in (
            ("builder", "emulebb-build", "EMULEBB_RELEASE_VALIDATOR_REF"),
            ("harness", "emulebb-build-tests", "EMULEBB_BUILD_TESTS_REF"),
            ("tooling", "emulebb-tooling", "EMULEBB_TOOLING_REF"),
        ):
            with self.subTest(path=path):
                revision = release["env"][pin]
                self.assertEqual(checkouts[path], {
                    "path": path, "repository": f"emulebb/{repo}",
                    "ref": revision, "persist-credentials": False,
                })

    def test_rest_replay_imports_the_same_verified_contract_as_live_ci(self):
        variable = "EMULEBB_REST_OPENAPI_CONTRACT_PATH"
        live = jobs("ci.yml")["rest-openapi"]["env"][variable]
        replay = jobs("rest-openapi-replay.yml")["replay"]
        step = next(step for step in replay["steps"] if "rust-rest-openapi-ci.py" in step.get("run", ""))
        self.assertEqual(step["env"][variable], live)
        script = step["run"]
        self.assertLess(script.index(f'contract="${variable}"'), script.index("sha256sum --check"))
        self.assertLess(script.index("sha256sum --check"), script.index("rust-rest-openapi-ci.py"))
        self.assertIn('--openapi-contract "$contract"', script)

    @unittest.skipUnless(BASH and shutil.which("git"), "Git and Bash are required")
    def test_rest_replay_materializes_only_an_ancestor_of_the_event_checkout(self):
        steps = jobs("rest-openapi-replay.yml")["replay"]["steps"]
        step = next(step for step in steps if "git worktree add" in step.get("run", ""))
        with tempfile.TemporaryDirectory() as path:
            repo = Path(path)

            def git(*args):
                return subprocess.check_output(
                    ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
                     "-c", "commit.gpgsign=false", *args], cwd=repo, text=True, timeout=30,
                ).strip()

            git("init", "-q")
            git("commit", "-qm", "producer", "--allow-empty")
            ancestor = git("rev-parse", "HEAD")
            git("commit", "-qm", "workflow", "--allow-empty")
            head = git("rev-parse", "HEAD")
            outside = git("commit-tree", git("rev-parse", "HEAD^{tree}"), "-m", "unrelated history")
            worktree = repo / "repos/emulebb-rust"

            def materialize(event_sha, producer_sha):
                return subprocess.run(
                    [BASH, "-c", step["run"]], cwd=repo, capture_output=True, text=True, timeout=30,
                    env={**os.environ, "GITHUB_SHA": event_sha, "SOURCE_SHA": producer_sha},
                )

            for event_sha, producer_sha in ((ancestor, ancestor), (head, outside)):
                with self.subTest(event_sha=event_sha, producer_sha=producer_sha):
                    self.assertNotEqual(materialize(event_sha, producer_sha).returncode, 0)
                    self.assertFalse(worktree.exists())
            accepted = materialize(head, ancestor)
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(git("-C", str(worktree), "rev-parse", "HEAD"), ancestor)

    def test_selected_package_and_smoke_graphs_share_the_actual_profile_matrix(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        release = workflow["jobs"]
        selected_matrix = "${{ fromJSON(needs.prepare.outputs.native_matrix) }}"
        for name in ("native-package", "native-package-smoke"):
            self.assertEqual(release[name]["strategy"]["matrix"]["include"], selected_matrix)
        self.assertEqual({row["slug"] for row in PUBLISH.native_matrix("full")}, {
            "windows-x64", "windows-arm64", "linux-x64", "linux-arm64", "macos-x64", "macos-arm64",
        })
        self.assertEqual({row["slug"] for row in PUBLISH.native_matrix("windows-linux")}, {
            "windows-x64", "windows-arm64", "linux-x64", "linux-arm64",
        })
        self.assertEqual(set(release["assemble-candidate"]["needs"]), {
            "prepare", "native-package-smoke", "musl-package", "linux-profile-upgrade", "native-nas-package", "image-native-validation", "android-package",
            "android-apk-package", "android-apk-admission", "android-apk-qualification",
            "android-apk-profile-upgrade",
        })
        nas = release["native-nas-package"]
        self.assertEqual(nas["needs"], ["prepare", "musl-package"])
        source, = (step for step in nas["steps"] if step.get("with", {}).get("path") == ".ci/candidate")
        self.assertEqual(source["with"]["ref"], "${{ github.workflow_sha }}")
        self.assertEqual(nas["strategy"]["matrix"]["include"], [
            {"architecture": "amd64", "target": "x64"}, {"architecture": "arm64", "target": "arm64"},
        ])
        self.assertIn("needs.prepare.outputs.channel == 'stable'", nas["if"])
        self.assertIn("inputs.native_nas_packages && needs.prepare.outputs.publish == 'false'", nas["if"])
        self.assertIn("needs.native-nas-package.result == 'success'", release["assemble-candidate"]["if"])
        downloads = [step for step in release["assemble-candidate"]["steps"]
                     if step.get("with", {}).get("pattern") == "emulebb-rust-native-nas-*"]
        self.assertEqual(len(downloads), 1)
        self.assertEqual(downloads[0]["if"], "${{ needs.prepare.outputs.channel == 'stable' }}")
        self.assertNotIn("needs.optional-fedora.result", release["assemble-candidate"]["if"])
        self.assertIn("needs.prepare.outputs.distributions == 'true'", release["optional-fedora"]["if"])
        optional = release["optional-distributions"]
        self.assertEqual(optional["needs"], ["prepare", "assemble-candidate"])
        self.assertEqual(optional["permissions"], {"actions": "read", "contents": "read"})
        self.assertRegex(optional["with"]["builder_ref"], r"^[0-9a-f]{40}$")
        self.assertEqual(optional["uses"].rpartition("@")[2], optional["with"]["builder_ref"])
        # The recipe producer and the final sealer share the Builder's proof registry.
        self.assertEqual(optional["with"]["builder_ref"], workflow["env"]["EMULEBB_RELEASE_VALIDATOR_REF"])
        self.assertEqual(optional["with"]["base_candidate_artifact_id"], "${{ needs.assemble-candidate.outputs.artifact_id }}")
        self.assertEqual(optional["with"]["base_candidate_manifest_sha256"], "${{ needs.assemble-candidate.outputs.candidate_sha256 }}")
        self.assertEqual(optional["with"]["base_candidate_source_sha"], "${{ needs.prepare.outputs.source_sha }}")
        seal = release["seal-distributions"]
        self.assertEqual(set(seal["needs"]), {
            "prepare", "assemble-candidate", "optional-distributions", "optional-fedora",
            "optional-nas", "optional-compose", "optional-scoop", "gluetun-controlled",
            "optional-windows-x86-package", "windows-x86-guest", "ibm-z-guest", "loongarch-guest", "bsd-packages",
            "gnu-armv7-guest", "gnu-riscv64-guest", "gnu-ppc64le-guest", "gnu-i686-guest",
        })
        for name in ("optional-nas", "optional-compose", "optional-scoop", "gluetun-controlled"):
            job = release[name]
            self.assertEqual(job["permissions"], optional["permissions"])
            self.assertEqual(job["if"], optional["if"])
            self.assertEqual(job["needs"], optional["needs"])
            if name == "gluetun-controlled":
                self.assertIn("needs.gluetun-controlled.result == 'success'", seal["if"])
            else:
                self.assertNotIn(f"needs.{name}.result", seal["if"])
            self.assertEqual(job["uses"].rpartition("@")[2], job["with"]["builder_ref"])
            self.assertEqual(
                {k: v for k, v in job["with"].items() if k not in {"builder_ref", "distribution"}},
                {k: v for k, v in optional["with"].items() if k != "builder_ref"},
            )
        self.assertEqual(release["optional-compose"]["with"]["distribution"], "compose")
        self.assertEqual(release["gluetun-controlled"]["with"]["distribution"], "gluetun")
        self.assertIn("!cancelled()", seal["if"])
        self.assertNotIn("needs.optional-distributions.result", seal["if"])
        self.assertNotIn("needs.optional-fedora.result", seal["if"])
        self.assertEqual(seal["permissions"], {"contents": "read", "actions": "read"})
        steps = seal["steps"]
        guard, = [step for step in steps if "check_stable_jobs.py" in step.get("run", "")]
        self.assertEqual(guard["if"], "${{ needs.prepare.outputs.channel == 'stable' }}")
        self.assertEqual(guard["env"], {"GH_TOKEN": "${{ github.token }}"})
        self.assertEqual(guard["run"], "python -I -B emulebb-rust/tools/check_stable_jobs.py")
        self.assertNotIn("continue-on-error", guard)
        position = steps.index(guard)
        self.assertTrue(steps[position - 1]["uses"].startswith("actions/setup-python@"))
        self.assertTrue(all("download-artifact@" not in step.get("uses", "") for step in steps[:position]))
        self.assertEqual(steps[0]["with"]["ref"], "${{ github.workflow_sha }}")
        self.assertEqual(steps[0]["with"]["path"], "emulebb-rust")
        for pattern in ("emulebb-rust-qualified-fedora-*", "emulebb-rust-qualified-distro-*"):
            download = next(step for step in seal["steps"] if step.get("with", {}).get("pattern") == pattern)
            self.assertTrue(download["with"]["merge-multiple"])
            self.assertTrue(download["with"]["path"].endswith("/qualified-distributions"))
            self.assertNotIn("continue-on-error", download)
        self.assertIn("needs.prepare.outputs.distributions == 'true' && needs.seal-distributions.result == 'success'",
                      release["publish-image"]["if"])
        self.assertEqual(set(release["image-candidate"]["needs"]), {"prepare", "native-package", "musl-package"})
        self.assertEqual(release["native-package-smoke"]["needs"], ["prepare", "native-package"])
        x86 = release["optional-windows-x86-package"]
        self.assertEqual(x86["strategy"]["matrix"]["include"], [
            {"os": "windows", "arch": "x86", "slug": "windows-x86", "runner": "windows-2025"},
        ])
        self.assertEqual(x86["env"]["NATIVE_PAYLOAD_PREFIX"], "emulebb-rust-port-candidate")
        self.assertRegex(x86["env"]["EMULEBB_BUILD_REF"], r"^[0-9a-f]{40}$")
        self.assertEqual(x86["env"]["EMULEBB_BUILD_REF"], workflow["env"]["EMULEBB_RELEASE_VALIDATOR_REF"])
        self.assertEqual(x86["steps"], release["native-package"]["steps"])
        self.assertIn("optional-windows-x86-package", seal["needs"])
        self.assertIn("needs.optional-windows-x86-package.result == 'success'", seal["if"])
        self.assertIn("needs.prepare.outputs.port_mode == 'rehearsal'", x86["if"])
        self.assertEqual(x86["continue-on-error"], "${{ needs.prepare.outputs.channel != 'stable' }}")
        guest = release["windows-x86-guest"]
        self.assertEqual(guest["runs-on"], {"group": "rust-release-x86", "labels": ["self-hosted", "windows", "x64"]})
        self.assertEqual(set(guest["needs"]), {"prepare", "verify-source", "optional-windows-x86-package"})
        self.assertEqual(guest["permissions"], {"actions": "read", "contents": "read"})
        self.assertEqual(guest["steps"][0]["with"]["ref"], "${{ github.sha }}")
        for guard in (
            "github.repository == 'emulebb/emulebb-rust'", "needs.prepare.outputs.port_mode == 'full'",
            "github.workflow_ref == 'emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main'",
            "needs.prepare.outputs.source_sha == github.sha",
        ):
            self.assertIn(guard, guest["if"])
        steps = {step["name"]: (index, step) for index, step in enumerate(seal["steps"])}
        stage, stage_step = steps["Bind the Windows x86 guest receipt to the production ZIP"]
        admit, _ = steps["Admit exact passing packages before sealing the release"]
        require, require_step = steps["Require all four new platform receipts in the final candidate"]
        retain, _ = steps["Retain the exact public release candidate"]
        self.assertLess(stage, admit)
        self.assertLess(admit, require)
        self.assertLess(require, retain)
        self.assertEqual(stage_step["if"], "${{ needs.prepare.outputs.port_mode == 'full' }}")
        self.assertEqual(require_step["if"], stage_step["if"])
        self.assertIn('--channel "$RELEASE_CHANNEL"', stage_step["run"])
        for distribution in ("arch-arm", "windows-x86", "gnu-s390x", "gnu-loong64"):
            self.assertIn(f'has("{distribution}")', require_step["run"])
        for job_name, label in (("ibm-z-guest", "IBM Z"), ("loongarch-guest", "LoongArch64")):
            job = release[job_name]
            self.assertEqual(job["needs"], ["prepare", "verify-source"])
            self.assertEqual(job["permissions"], {"actions": "read", "contents": "read"})
            for guard in ("needs.prepare.outputs.port_mode != 'none'",
                          "needs.prepare.outputs.source_sha == github.sha"):
                self.assertIn(guard, job["if"])
            if job_name == "ibm-z-guest":
                self.assertNotIn("loongarch_iso_sha256", job["if"])
            else:
                self.assertIn("needs.prepare.outputs.loongarch_iso_sha256 != ''", job["if"])
            self.assertEqual(job["with"]["release_channel"], "${{ needs.prepare.outputs.channel }}")
            self.assertRegex(job["with"]["builder_sha"], r"^[0-9a-f]{40}$")
            self.assertEqual(job["uses"].rpartition("@")[2], job["with"]["builder_sha"])
            self.assertEqual(job["with"]["builder_sha"], workflow["env"]["EMULEBB_RELEASE_VALIDATOR_REF"])
            self.assertIn(f"needs.{job_name}.result == 'success'", seal["if"])
            for name, output in (("Download the verified " + label + " package", "package_artifact_id"),
                                 ("Download the independent " + label + " verifier receipt", "verified_artifact_id")):
                index, step = steps[name]
                self.assertEqual(step["with"]["artifact-ids"], "${{ needs." + job_name + ".outputs." + output + " }}")
                self.assertLess(index, admit)
                self.assertIn("needs.prepare.outputs.port_mode != 'none'", step["if"])
                self.assertEqual("loongarch_iso_sha256" in step["if"], job_name == "loongarch-guest")
        bind, bind_step = steps["Bind the requested GNU guest receipts to the exact candidate archives"]
        self.assertLess(bind, admit)
        self.assertIn('if [[ "$LOONG_REQUESTED" == true ]]; then', bind_step["run"])
        self.assertIn('--channel "$RELEASE_CHANNEL"', bind_step["run"])
        rehearsal, rehearsal_step = steps["Require Arch ARM64 and IBM Z in the unpublished rehearsal"]
        self.assertLess(require, rehearsal)
        self.assertLess(rehearsal, retain)
        self.assertIn('has("arch-arm") and has("gnu-s390x")', rehearsal_step["run"])
        self.assertEqual(release["loongarch-guest"]["with"]["iso_sha256"], "${{ needs.prepare.outputs.loongarch_iso_sha256 }}")
        self.assertEqual(release["loongarch-guest"]["with"]["checksums_sha256"],
                         "${{ needs.prepare.outputs.loongarch_checksums_sha256 }}")
        for field in ("run_id", "artifact_id", "artifact_digest"):
            self.assertEqual(release["loongarch-guest"]["with"][f"media_{field}"],
                             "${{ needs.prepare.outputs.loongarch_media_" + field + " }}")
        for name in ("optional-macos-package", "optional-macos-smoke"):
            self.assertIn("platform_profile == 'windows-linux'", release[name]["if"])
            self.assertEqual({row["os"] for row in release[name]["strategy"]["matrix"]["include"]}, {"macos"})
        self.assertIs(release["native-package"]["steps"], release["optional-macos-package"]["steps"])
        self.assertIs(release["native-package-smoke"]["steps"], release["optional-macos-smoke"]["steps"])
        for name, payload, smoke in (
            ("native-package", "emulebb-rust-native-payload", None),
            ("optional-macos-package", "emulebb-rust-optional-native-payload", None),
            ("native-package-smoke", "emulebb-rust-native-payload", "emulebb-rust-package-smoke"),
            ("optional-macos-smoke", "emulebb-rust-optional-native-payload", "emulebb-rust-optional-package-smoke"),
        ):
            job = release[name]
            self.assertEqual(job["env"]["NATIVE_PAYLOAD_PREFIX"], payload)
            if smoke:
                self.assertEqual(job["env"]["PACKAGE_SMOKE_PREFIX"], smoke)
            artifacts = [step["with"]["name"] for step in job["steps"]
                         if step.get("uses", "").startswith(("actions/upload-artifact@", "actions/download-artifact@"))]
            self.assertIn("${{ env.NATIVE_PAYLOAD_PREFIX }}-${{ matrix.slug }}", artifacts)
            if smoke:
                self.assertIn("${{ env.PACKAGE_SMOKE_PREFIX }}-${{ matrix.slug }}", artifacts)

    def test_reduced_profile_is_only_an_explicit_unpublished_manual_candidate(self):
        self.assertEqual(PUBLISH.resolve_platform_profile(
            "windows-linux", event_name="workflow_dispatch", channel="candidate", publish="false"), "windows-linux")
        for event, channel, publish in (("push", "beta", "false"), ("schedule", "nightly", "true"),
                                         ("workflow_dispatch", "nightly", "false"),
                                         ("workflow_dispatch", "candidate", "true")):
            with self.subTest(event=event, channel=channel, publish=publish), self.assertRaises(RuntimeError):
                PUBLISH.resolve_platform_profile("windows-linux", event_name=event, channel=channel, publish=publish)
        for profile in ("unknown", "", "FULL"):
            with self.assertRaises(RuntimeError):
                PUBLISH.resolve_platform_profile(profile, event_name="workflow_dispatch", channel="candidate", publish="false")

    def test_branch_upgrade_diagnostic_requires_unpublished_nightly_migration_behavior(self):
        profile = PUBLISH.resolve_platform_profile("windows-linux", event_name="workflow_dispatch",
                                                   channel="nightly", publish="false", branch_diagnostic=True)
        self.assertEqual(profile, "windows-linux")
        for profile, channel, publish in (("full", "nightly", "false"), ("windows-linux", "candidate", "false"),
                                          ("windows-linux", "nightly", "true")):
            with self.subTest(profile=profile, channel=channel, publish=publish), self.assertRaises(RuntimeError):
                PUBLISH.resolve_platform_profile(profile, event_name="workflow_dispatch", channel=channel,
                                                 publish=publish, branch_diagnostic=True)
        identity = PUBLISH.resolve_workflow_release(event_name="workflow_dispatch", ref_type="branch",
            ref_name="feature/upgrade-proof", requested_channel="nightly",
            requested_version="0.1.0-nightly.20261212.g1234abcd", publish=False,
            stable_rehearsal=False, rehearse_distributions=False, cargo_version="0.1.0", branch_diagnostic=True)
        self.assertEqual(identity["channel"], "nightly")
        self.assertEqual(identity["android"], "false")
        self.assertEqual(identity["publish"], "false")

    def test_optional_workflow_has_independent_concurrency_and_retains_pins(self):
        main = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        optional = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8"))
        self.assertNotEqual(main["concurrency"]["group"], optional["concurrency"]["group"])
        self.assertEqual(main["permissions"], optional["permissions"])
        self.assertEqual(main["env"].keys(), optional["env"].keys())
        # Only the optional workflow consumes this independently pinned Builder.
        android_ref = "EMULEBB_ANDROID_BUILD_REF"
        self.assertEqual({key: value for key, value in main["env"].items() if key != android_ref},
                         {key: value for key, value in optional["env"].items() if key != android_ref})
        self.assertEqual(optional["jobs"]["optional-platform-ci"]["needs"],
                         ["change-scope", "single-active-pr", "workflow-lint", "preflight", "build-macos", "build-android"])
        self.assertIn("extra-platforms", main["jobs"]["required-ci"]["needs"])
        self.assertEqual(main["jobs"]["extra-platforms"]["uses"], "./.github/workflows/optional-platforms.yml")
        self.assertIn("github.event.pull_request.draft == false", main["jobs"]["extra-platforms"]["if"])
        self.assertIn("preflight", main["jobs"]["extra-platforms"]["needs"])
        self.assertEqual(main["jobs"]["preflight"]["uses"], optional["jobs"]["preflight"]["uses"])
        for workflow in (main, optional):
            self.assertNotIn("with", workflow["jobs"]["preflight"])
        for name in ("build-macos", "build-android"):
            self.assertIn("preflight", optional["jobs"][name]["needs"])
            self.assertIn("needs.preflight.result == 'success'", optional["jobs"][name]["if"])

    @unittest.skipUnless(BASH, "Media input validation requires Bash")
    def test_expanded_nightly_requires_retained_media_before_packaging(self):
        step = next(step for step in jobs("nightly.yml")["prepare"]["steps"]
                    if step["name"].startswith("Validate LoongArch64 media"))
        signed_media = {"ISO_SHA256": "a" * 64, "CHECKSUMS_SHA256": "b" * 64}
        retained = {"MEDIA_RUN_ID": "123", "MEDIA_ARTIFACT_ID": "456", "MEDIA_ARTIFACT_DIGEST": "c" * 64}
        publication = {"PUBLISH_PORTS": "true", "REHEARSE_GNU": "false",
                       "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                       "GITHUB_REF_TYPE": "branch"}
        rehearsal = {**publication, "PUBLISH_PORTS": "false", "REHEARSE_GNU": "true",
                     "GITHUB_REF": "refs/heads/feature"}

        def execute(values):
            env = {**os.environ, **dict.fromkeys(step["env"], ""), **values}
            return subprocess.run([BASH, "-c", step["run"]], env=env, capture_output=True,
                                  text=True, timeout=5).returncode

        self.assertEqual(execute({**publication, **signed_media, **retained}), 0)
        self.assertEqual(execute({**rehearsal, **signed_media, **retained}), 0)
        self.assertEqual(execute({**rehearsal, **signed_media}), 0)
        self.assertNotEqual(execute({**publication, **signed_media}), 0)
        self.assertNotEqual(execute({**publication, **signed_media, **retained,
                                     "GITHUB_REF": rehearsal["GITHUB_REF"]}), 0)
        for field in signed_media | retained:
            with self.subTest(field=field):
                self.assertNotEqual(execute({**rehearsal, **signed_media, **retained, field: ""}), 0)
                self.assertNotEqual(execute({**publication, **signed_media, **retained, field: "invalid"}), 0)

    def test_reduced_profile_publication_is_rejected_before_loading_any_packaging_owner(self):
        for command in ("publish-images", "release-assets"):
            with self.subTest(command=command), mock.patch.object(PUBLISH, "build_parser") as parser, \
                    mock.patch.object(PUBLISH, "candidate_owner") as owner:
                parser.return_value.parse_args.return_value = SimpleNamespace(command=command, platform_profile="windows-linux")
                with self.assertRaisesRegex(RuntimeError, "Publication requires the full"):
                    PUBLISH.main([])
                owner.assert_not_called()

    @unittest.skipUnless(BASH, "Aggregate scripts require Bash")
    def test_actual_aggregate_shell_fails_for_each_failed_cancelled_or_skipped_dependency(self):
        scope_keys = {"SCOPE_RESULT", "SCOPE", "DOCS_VALIDATED", "CLASSIFIED_TESTED_SHA", "CLASSIFIER_BLOB",
                      "EXPECTED_TESTED_SHA", "PR_EVENT", "DRAFT_PR", "MANUAL_LANE"}
        heavy_keys = {"PREFLIGHT_RESULT", "BUILD_LINUX_RESULT", "BUILD_TEST_RESULT", "BUILD_MUSL_RESULT", "REST_OPENAPI_RESULT",
                      "MACOS_RESULT", "ANDROID_RESULT", "ANALYZE_RESULT"}
        for workflow, name in (("ci.yml", "required-ci"), ("optional-platforms.yml", "optional-platform-ci"),
                               ("codeql.yml", "required-codeql")):
            step = jobs(workflow)[name]["steps"][0]
            environment = {**os.environ, **dict.fromkeys(step["env"], "success"), "GITHUB_STEP_SUMMARY": "/dev/null",
                           "SCOPE": "full", "DOCS_VALIDATED": "false", "CLASSIFIED_TESTED_SHA": "a" * 40,
                           "EXPECTED_TESTED_SHA": "a" * 40, "CLASSIFIER_BLOB": "b" * 40}
            if "PR_EVENT" in step["env"]:
                environment["PR_EVENT"] = "true" if workflow == "ci.yml" else "false"
            if "DRAFT_PR" in step["env"]:
                environment["DRAFT_PR"] = "false"
            if "MANUAL_LANE" in step["env"]:
                environment["MANUAL_LANE"] = ""
            def execute():
                return subprocess.run([BASH, "-c", step["run"]], env=environment,
                                      capture_output=True, text=True, timeout=5).returncode
            for scope in ("full", "docs"):
                environment["SCOPE"] = scope
                environment["DOCS_VALIDATED"] = "true" if scope == "docs" else "false"
                for key in heavy_keys & set(step["env"]):
                    environment[key] = "skipped" if scope == "docs" else "success"
                self.assertEqual(execute(), 0, (workflow, scope))
                if workflow == "ci.yml":
                    environment.update(PR_EVENT="false", EXTRA_PLATFORMS_RESULT="skipped")
                    self.assertEqual(execute(), 0, (workflow, scope, "main"))
                    environment.update(PR_EVENT="true", EXTRA_PLATFORMS_RESULT="skipped")
                    self.assertNotEqual(execute(), 0, (workflow, scope, "unqualified PR"))
                    environment["EXTRA_PLATFORMS_RESULT"] = "success"
                for key in set(step["env"]) - (scope_keys - {"SCOPE_RESULT"}):
                    original = environment[key]
                    for failed in ({"success", "failure", "cancelled", "skipped", ""} - {original}):
                        with self.subTest(workflow=workflow, scope=scope, dependency=key, state=failed):
                            environment[key] = failed
                            self.assertNotEqual(execute(), 0)
                    environment[key] = original
                for key, bad_values in {
                    "SCOPE": ("", "unexpected"), "DOCS_VALIDATED": ("", "false" if scope == "docs" else "true"),
                    "CLASSIFIED_TESTED_SHA": ("", "c" * 40), "EXPECTED_TESTED_SHA": ("",),
                    **({"CLASSIFIER_BLOB": ("", "invalid")} if scope == "docs" else {}),
                }.items():
                    original = environment[key]
                    for bad in bad_values:
                        environment[key] = bad
                        self.assertNotEqual(execute(), 0, (workflow, scope, key, bad))
                    environment[key] = original

    @unittest.skipUnless(BASH, "Aggregate scripts require Bash")
    def test_optional_dispatch_checks_lane_and_exact_revision_before_checkout(self):
        step = jobs("optional-platforms.yml")["change-scope"]["steps"][0]
        self.assertEqual(step["env"]["LANE"], "${{ inputs.lane }}")
        self.assertEqual(step["env"]["EXPECTED_SOURCE_SHA"], "${{ inputs.expected_source_sha }}")
        sha = "a" * 40
        for lane, requested in (("macos", sha), ("android", sha), ("full", sha),
                                ("macos", ""), ("macos", "b" * 40), ("macos", sha[:8]), ("unknown", sha)):
            with self.subTest(lane=lane, requested=requested):
                result = subprocess.run(
                    [BASH, "-eo", "pipefail", "-c", step["run"]],
                    env={**os.environ, "LANE": lane, "EXPECTED_SOURCE_SHA": requested, "GITHUB_SHA": sha},
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode == 0, lane != "unknown" and requested == sha, result.stderr)

    @unittest.skipUnless(BASH, "Aggregate scripts require Bash")
    def test_manual_platform_lanes_require_the_selected_jobs_and_only_those_jobs(self):
        step = jobs("optional-platforms.yml")["optional-platform-ci"]["steps"][0]
        base = {**os.environ, **dict.fromkeys(step["env"], "success"), "SCOPE": "full", "DOCS_VALIDATED": "false",
                "CLASSIFIED_TESTED_SHA": "a" * 40, "EXPECTED_TESTED_SHA": "a" * 40, "PR_EVENT": "false"}

        def execute(**values):
            return subprocess.run([BASH, "-c", step["run"]], env={**base, **values},
                                  capture_output=True, text=True).returncode

        for lane, android, macos in (("android", "success", "skipped"), ("macos", "skipped", "success"),
                                     ("full", "success", "success")):
            outcomes = {"MANUAL_LANE": lane, "ANDROID_RESULT": android, "MACOS_RESULT": macos}
            with self.subTest(lane=lane):
                self.assertEqual(execute(**outcomes), 0)
                for key in ("ANDROID_RESULT", "MACOS_RESULT"):
                    for state in {"failure", "cancelled", "skipped", "success"} - {outcomes[key]}:
                        self.assertNotEqual(execute(**{**outcomes, key: state}), 0, (lane, key, state))
                self.assertNotEqual(execute(**outcomes, PR_EVENT="true", PREFLIGHT_RESULT="skipped"), 0)
                self.assertNotEqual(execute(**outcomes, PREFLIGHT_RESULT="skipped"), 0)
        self.assertNotEqual(execute(MANUAL_LANE="unknown"), 0)

    @unittest.skipUnless(BASH, "Aggregate scripts require Bash")
    def test_manual_lane_fails_for_missing_selected_proof_or_an_unexpected_platform(self):
        step = jobs("ci.yml")["required-ci"]["steps"][0]
        core = {
            "SCOPE_RESULT": "success", "SCOPE": "full", "DOCS_VALIDATED": "false",
            "CLASSIFIED_TESTED_SHA": "a" * 40, "EXPECTED_TESTED_SHA": "a" * 40,
            "SINGLE_ACTIVE_PR_RESULT": "success", "WORKFLOW_LINT_RESULT": "success",
            "SUPPLY_CHAIN_RESULT": "success", "PREFLIGHT_RESULT": "success",
            "EXTRA_PLATFORMS_RESULT": "skipped",
        }
        selected = {
            "preflight": (),
            "native": ("BUILD_LINUX_RESULT", "REST_OPENAPI_RESULT", "BUILD_TEST_RESULT"),
            "linux-rest": ("BUILD_LINUX_RESULT", "REST_OPENAPI_RESULT"),
            "windows": ("BUILD_TEST_RESULT",),
            "musl": ("BUILD_MUSL_RESULT",),
            "full": ("BUILD_LINUX_RESULT", "REST_OPENAPI_RESULT", "BUILD_TEST_RESULT",
                     "BUILD_MUSL_RESULT", "QUALITY_RESULT"),
        }
        for lane, required in selected.items():
            flags = {key: "success" if key in required else "skipped" for key in selected["full"]}
            environment = {**os.environ, **core, **flags, "MANUAL_LANE": lane}

            def execute():
                return subprocess.run([BASH, "-c", step["run"]], env=environment,
                                      capture_output=True, text=True, timeout=5).returncode

            with self.subTest(lane=lane):
                self.assertEqual(execute(), 0)
                for key, result in flags.items():
                    environment[key] = "skipped" if result == "success" else "success"
                    self.assertNotEqual(execute(), 0, key)
                    environment[key] = result

    @unittest.skipUnless(BASH, "Aggregate scripts require Bash")
    def test_draft_feedback_and_reusable_optional_workflow_expect_only_their_real_jobs(self):
        for workflow, name, event, draft, fixed_skips in (
            ("ci.yml", "required-ci", "true", "true", ("PREFLIGHT_RESULT", "BUILD_LINUX_RESULT", "BUILD_MUSL_RESULT",
             "REST_OPENAPI_RESULT", "QUALITY_RESULT", "EXTRA_PLATFORMS_RESULT")),
            ("codeql.yml", "required-codeql", "true", "true", ("ANALYZE_RESULT",)),
            ("optional-platforms.yml", "optional-platform-ci", "true", "false", ("PREFLIGHT_RESULT",)),
        ):
            step = jobs(workflow)[name]["steps"][0]
            for scope in ("full", "docs"):
                with self.subTest(workflow=workflow, scope=scope):
                    environment = {
                        **os.environ, **dict.fromkeys(step["env"], "success"),
                        "PR_EVENT": event, "DRAFT_PR": draft, "SCOPE": scope,
                        "DOCS_VALIDATED": "true" if scope == "docs" else "false",
                        "CLASSIFIED_TESTED_SHA": "a" * 40, "EXPECTED_TESTED_SHA": "a" * 40,
                        "CLASSIFIER_BLOB": "b" * 40,
                    }
                    environment.update(dict.fromkeys(fixed_skips, "skipped"))
                    if "MANUAL_LANE" in step["env"]:
                        environment["MANUAL_LANE"] = ""
                    if scope == "docs":
                        for dependency in ("BUILD_TEST_RESULT", "MACOS_RESULT", "ANDROID_RESULT"):
                            if dependency in step["env"]:
                                environment[dependency] = "skipped"

                    def execute():
                        return subprocess.run([BASH, "-c", step["run"]], env=environment,
                                              capture_output=True, text=True, timeout=5).returncode

                    self.assertEqual(execute(), 0)
                    for dependency in fixed_skips:
                        environment[dependency] = "failure"
                        self.assertNotEqual(execute(), 0, dependency)
                        environment[dependency] = "skipped"
                    if workflow != "optional-platforms.yml":
                        environment["DRAFT_PR"] = "unknown"
                        self.assertNotEqual(execute(), 0)
                    if workflow == "ci.yml":
                        environment.update(DRAFT_PR="true", PR_EVENT="false")
                        self.assertNotEqual(execute(), 0, "a non-PR run cannot be a draft")


if __name__ == "__main__":
    unittest.main()
