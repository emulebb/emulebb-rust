"""Verify workflow dispatch covers exactly the locally required Rust checks."""
import importlib.util
import json
from pathlib import Path
import shlex
import subprocess
import sys
import unittest
from unittest.mock import call, patch

import yaml

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("quality_parity", ROOT / "tools/rust_quality_gate.py")
QUALITY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUALITY)
sys.path.insert(0, str(ROOT / "tools"))
import branch_cargo_lock_scope as LOCK_SCOPE
import check_local_cargo_locks as LOCAL_LOCKS


class CiParityTests(unittest.TestCase):
    def assert_workflow_parity(self, jobs):
        covered = set()
        for job, gate in QUALITY.CI_JOBS.items():
            definition = jobs[job]
            if job == "preflight":
                self.assertEqual(definition["uses"], "./.github/workflows/ci-preflight.yml")
                definition = yaml.safe_load((ROOT / definition["uses"]).read_text(encoding="utf-8"))["jobs"]["preflight"]
            steps = definition["steps"]
            dispatched = [shlex.split(step["run"]) for step in steps if "rust_quality_gate.py" in step.get("run", "")]
            self.assertTrue(any(command[-1] == gate for command in dispatched), f"{job} must dispatch {gate}")
            covered.update(QUALITY.GATES[gate])
        self.assertEqual(covered, set(QUALITY.GATES["pre-push"]))

    def test_required_workflow_and_local_gate_cover_the_same_checks(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
        self.assert_workflow_parity(jobs)

    def test_omitted_dispatch_is_rejected(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
        jobs["quality"]["steps"] = []
        with self.assertRaises(AssertionError):
            self.assert_workflow_parity(jobs)

    def test_required_and_optional_matrices_cover_six_native_targets_and_both_musl_cpus(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
        optional = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8"))["jobs"]
        self.assertEqual(jobs["build-linux"]["runs-on"], "ubuntu-24.04")
        matrix = jobs["build-test"]["strategy"]["matrix"]["runner"]
        self.assertIn("""github.event.pull_request.draft == true) && '["windows-latest"]'""", matrix)
        self.assertIn(
            """(github.event_name == 'workflow_dispatch' && inputs.lane == 'windows') """
            """&& '["windows-latest","windows-11-arm"]' || '["ubuntu-24.04-arm","windows-latest","windows-11-arm"]'""",
            matrix,
        )
        self.assertEqual(set(optional["build-macos"]["strategy"]["matrix"]["runner"]), {"macos-15-intel", "macos-26"})
        self.assertEqual(set(optional["build-android"]["strategy"]["matrix"]["abi"]), {"arm64-v8a", "x86_64"})
        self.assertIn("extra-platforms", jobs["required-ci"]["needs"])
        musl = jobs["build-musl"]
        self.assertEqual({(row["architecture"], row["runner"]) for row in musl["strategy"]["matrix"]["include"]},
                         {("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")})
        package = next(step for step in musl["steps"]
                       if "package-emulebb-rust-linux-ci" in step.get("run", ""))
        self.assertIn("--test-scope full --smoke", package["run"])
        self.assertIn("--use-ci-image-mirrors", package["run"])
        self.assertNotIn("permissions", musl)
        self.assertFalse(any(step.get("uses", "").startswith("docker/login-action@") for step in musl["steps"]))
        self.assertIn('mkdir -p "$CARGO_TARGET_DIR"', package["run"])
        self.assertLess(package["run"].index('mkdir -p "$CARGO_TARGET_DIR"'),
                        package["run"].index("python -B -m emule_workspace"))
        self.assertIn("build-musl", jobs["required-ci"]["needs"])
        aggregate = jobs["required-ci"]["steps"][0]
        self.assertEqual(aggregate["env"]["BUILD_MUSL_RESULT"], "${{ needs.build-musl.result }}")
        self.assertIn('"$BUILD_MUSL_RESULT"', aggregate["run"])

    def test_native_ci_cache_matches_the_external_target_and_only_trusted_producers_save(self):
        for filename, names in (("ci.yml", ("build-linux", "build-test")),
                                ("optional-platforms.yml", ("build-macos", "macos-shutdown"))):
            workflow = yaml.safe_load((ROOT / ".github/workflows" / filename).read_text(encoding="utf-8"))
            for name in names:
                with self.subTest(job=name):
                    steps = workflow["jobs"][name]["steps"]
                    index, cache = next((index, step) for index, step in enumerate(steps)
                                        if step.get("uses", "").startswith("Swatinem/rust-cache@"))
                    mapping = steps[index - 1]
                    build = next(step for step in steps if "CARGO_TARGET_DIR" in step.get("env", {})
                                 and step.get("id") != "rust-cache-target" and "run" in step)
                    self.assertLess(index, steps.index(build))
                    self.assertNotIn("if", mapping)
                    self.assertNotIn("continue-on-error", mapping)
                    self.assertEqual(mapping["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"], build["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"])
                    self.assertEqual(mapping["id"], "rust-cache-target")
                    self.assertEqual(mapping["run"], "python -B tools/ci_environment.py --rust-cache-workspaces")
                    self.assertEqual(mapping["env"]["CARGO_TARGET_DIR"], build["env"]["CARGO_TARGET_DIR"])
                    self.assertEqual(cache["env"]["CARGO_TARGET_DIR"], build["env"]["CARGO_TARGET_DIR"])
                    self.assertEqual(cache["if"], "steps.rust-cache-target.outputs.workspaces != ''")
                    self.assertNotIn("if", build)
                    inputs = cache["with"].copy()
                    save = " ".join(inputs.pop("save-if").split())
                    if name == "macos-shutdown":
                        self.assertEqual(inputs.pop("shared-key"), "macos-arm64-standalone-shutdown")
                        self.assertEqual(save, "${{ github.repository == 'emulebb/emulebb-rust' && "
                                         "github.event_name == 'workflow_dispatch' && github.ref == 'refs/heads/main' }}")
                    else:
                        self.assertEqual(save, "${{ github.repository == 'emulebb/emulebb-rust' && "
                                         "((github.event_name == 'push' && github.ref == 'refs/heads/main') || "
                                         "(github.event_name == 'workflow_dispatch' && github.ref_type == 'branch' && "
                                         "inputs.expected_source_sha == github.sha)) }}")
                    self.assertEqual(inputs, {
                        "workspaces": "${{ steps.rust-cache-target.outputs.workspaces }}",
                        "prefix-key": "native-deps-v2",
                        "env-vars": "MINIUPNP_REF PCPNATPMP_REF",
                        "cache-bin": False,
                        "cache-workspace-crates": False,
                    })

    def test_ci_checkout_credentials_do_not_survive_into_builds(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
        for name, job in jobs.items():
            for step in job.get("steps", []):
                if step.get("uses", "").startswith("actions/checkout@"):
                    self.assertIs(step.get("with", {}).get("persist-credentials"), False, name)

    def test_macos_build_reports_each_native_check_as_its_own_step(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_bytes())
        steps = workflow["jobs"]["build-macos"]["steps"]
        gates = [step for step in steps if "rust_quality_gate.py" in step.get("run", "")]
        self.assertEqual(tuple(shlex.split(step["run"])[-1] for step in gates), QUALITY.GATES["ci-test"])
        self.assertTrue(all("if" not in step and "continue-on-error" not in step for step in gates))
        self.assertTrue(all(step["env"] == gates[0]["env"] for step in gates))

    def test_preflight_reuses_pinned_native_quality_inputs_and_gates_fanout(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        jobs = workflow["jobs"]
        caller = jobs["preflight"]
        self.assertEqual(caller["needs"], ["single-active-pr", "workflow-lint", "change-scope"])
        self.assertEqual(caller["uses"], "./.github/workflows/ci-preflight.yml")
        self.assertIn("needs.change-scope.outputs.scope == 'full'", caller["if"])
        self.assertIn("github.event.pull_request.draft == false", caller["if"])
        preflight = yaml.safe_load((ROOT / caller["uses"]).read_text(encoding="utf-8"))["jobs"]["preflight"]
        self.assertEqual(preflight["runs-on"], "ubuntu-24.04")
        self.assertEqual(preflight["timeout-minutes"], 360)
        self.assertNotIn("with", caller)
        self.assertNotIn("EMULEBB_WORKSPACE_OUTPUT_ROOT", preflight["env"])
        self.assertEqual(preflight["needs"], "contracts")
        for step in preflight["steps"]:
            if step.get("run", "").startswith("python tools/"):
                self.assertEqual(step["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"], "${{ runner.temp }}/emulebb-rust-out")
                self.assertEqual(step["env"]["CARGO_TARGET_DIR"], "${{ runner.temp }}/emulebb-rust-out/builds/rust/target")
        for repository, variable in (("emulebb-miniupnp", "MINIUPNP"), ("emulebb-libpcpnatpmp", "PCPNATPMP")):
            checkout = next(step for step in preflight["steps"]
                            if step.get("with", {}).get("repository") == "emulebb/" + repository)
            ref = checkout["with"]["ref"]
            self.assertRegex(ref, r"^[0-9a-f]{40}$")
            self.assertEqual(ref, workflow["env"][variable + "_REF"])
            self.assertEqual(preflight["env"][variable + "_ROOT"], "${{ github.workspace }}/.ci/" + repository)
        for prefix in ("dtolnay/rust-toolchain@", "actions/setup-python@", "actions/setup-node@"):
            first = next(step for step in preflight["steps"] if step.get("uses", "").startswith(prefix))
            existing = next(step for step in jobs["quality"]["steps"] if step.get("uses", "").startswith(prefix))
            self.assertEqual(first["uses"], existing["uses"])
            self.assertEqual(first["with"], existing["with"])
        for name in ("build-linux", "build-test", "build-musl"):
            self.assertIn("preflight", jobs[name]["needs"])
            self.assertIn("needs.preflight.result == 'success'", jobs[name]["if"])
        self.assertIn("github.event.pull_request.draft == true", jobs["build-test"]["if"])
        self.assertNotIn("needs.preflight.result == 'skipped'", jobs["build-linux"]["if"])
        self.assertNotIn("needs.preflight.result == 'skipped'", jobs["build-musl"]["if"])
        self.assertIn("preflight", jobs["required-ci"]["needs"])
        self.assertEqual(jobs["required-ci"]["steps"][0]["env"]["PREFLIGHT_RESULT"], "${{ needs.preflight.result }}")
        for name in ("quality", "extra-platforms"):
            self.assertIn("preflight", jobs[name]["needs"])
            self.assertIn("needs.preflight.result == 'success'", jobs[name]["if"])
            self.assertIn("needs.change-scope.outputs.docs_validated == 'true'", jobs[name]["if"])

    def test_shared_preflight_checks_pinned_rest_before_native_setup(self):
        callers = yaml.safe_load((ROOT / ".github/workflows/ci-preflight.yml").read_text(encoding="utf-8"))["jobs"]
        self.assertEqual(callers["contracts"]["uses"], "./.github/workflows/ci-contracts.yml")
        self.assertEqual(callers["contracts"]["with"], {"expected_source_sha": "${{ github.sha }}"})
        self.assertEqual(callers["preflight"]["needs"], "contracts")
        steps = yaml.safe_load((ROOT / callers["contracts"]["uses"]).read_bytes())["jobs"]["contracts"]["steps"]
        self.assertIn("python tools/check_rust_client_policy.py", [step.get("run") for step in steps])
        pins = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))["inputs"]
        check = next(index for index, step in enumerate(steps)
                     if step.get("run", "").startswith("python -B tools/check_rest_contract.py check "))
        for repository in ("emulebb-build-tests", "emulebb-tooling"):
            checkout = next(index for index, step in enumerate(steps)
                            if step.get("with", {}).get("repository") == "emulebb/" + repository)
            self.assertLess(checkout, check)
            self.assertEqual(steps[checkout]["with"]["ref"], pins[repository])
            self.assertRegex(steps[checkout]["with"]["ref"], r"^[0-9a-f]{40}$")
            self.assertIs(steps[checkout]["with"]["persist-credentials"], False)
            self.assertNotIn("if", steps[checkout])
        self.assertNotIn("if", steps[check])
        self.assertNotIn("continue-on-error", steps[check])
        for step in steps:
            self.assertFalse(step.get("uses", "").startswith(("dtolnay/rust-toolchain@", "actions/setup-node@")))
            self.assertNotIn(step.get("with", {}).get("repository"), {"emulebb/emulebb-miniupnp", "emulebb/emulebb-libpcpnatpmp"})
        optional = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8"))
        self.assertEqual(optional["jobs"]["preflight"]["uses"], "./.github/workflows/ci-preflight.yml")

    def test_branch_workflow_dispatches_the_shared_light_gate(self):
        jobs = yaml.safe_load((ROOT / ".github/workflows/branch-check.yml").read_text(encoding="utf-8"))["jobs"]
        self.assertTrue(any(step.get("run") == "python tools/rust_quality_gate.py branch-ci" for step in jobs["check"]["steps"]))

    def test_branch_lock_checks_run_before_other_toolchain_setup(self):
        steps = yaml.safe_load((ROOT / ".github/workflows/branch-check.yml").read_text(encoding="utf-8"))["jobs"]["check"]["steps"]
        scope = next(i for i, step in enumerate(steps) if step.get("id") == "cargo-locks")
        rust = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("dtolnay/rust-toolchain@"))
        other_tools = next(i for i, step in enumerate(steps) if step.get("uses", "").startswith("actions/setup-go@"))
        commands = (
            ("workspace", "cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu > /dev/null"),
            ("fuzz", "cargo metadata --manifest-path fuzz/Cargo.toml --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu > /dev/null"),
        )
        with patch.object(LOCAL_LOCKS.subprocess, "run") as run:
            LOCAL_LOCKS.check_locks(["crates/emulebb-kad-net/Cargo.toml"])
            self.assertEqual(run.call_args_list, [
                call(shlex.split(command.removesuffix(" > /dev/null")), stdout=subprocess.DEVNULL, check=True)
                for _, command in commands
            ])
        self.assertLess(scope, rust)
        self.assertEqual(steps[scope]["env"]["BEFORE_SHA"], "${{ github.event.before }}")
        for key, command in commands:
            with self.subTest(key=key):
                index = next(i for i, step in enumerate(steps) if step.get("run") == command)
                self.assertLess(rust, index)
                self.assertLess(index, other_tools)
                self.assertEqual(steps[index]["if"], f"steps.cargo-locks.outputs.{key} == 'true'")
                self.assertNotIn("continue-on-error", steps[index])

    def test_local_lock_checks_only_run_affected_resolution_and_propagate_failures(self):
        with patch.object(LOCAL_LOCKS.subprocess, "run") as run:
            LOCAL_LOCKS.check_locks(["README.md", "crates/emulebb-core/src/lib.rs"])
            run.assert_not_called()
            LOCAL_LOCKS.check_locks(["Cargo.lock"])
            self.assertEqual(run.call_count, 1)
            self.assertNotIn("--manifest-path", run.call_args.args[0])
            run.reset_mock()
            run.side_effect = subprocess.CalledProcessError(101, "cargo metadata")
            with self.assertRaises(subprocess.CalledProcessError):
                LOCAL_LOCKS.check_locks(["fuzz/Cargo.lock"])
            self.assertEqual(run.call_count, 1)
            self.assertIn("fuzz/Cargo.toml", run.call_args.args[0])
            with self.assertRaises(ValueError):
                LOCAL_LOCKS.check_locks({"unexpected": "shape"})

    def test_branch_lock_scope_checks_both_workspaces_for_shared_manifest_changes(self):
        cases = (
            (["README.md", "crates/emulebb-daemon/src/main.rs"], (False, False)),
            (["Cargo.lock"], (True, False)),
            (["fuzz/Cargo.lock"], (False, True)),
            (["fuzz/Cargo.toml"], (False, True)),
            (["Cargo.toml", "fuzz/Cargo.lock"], (True, True)),
            (["crates/emulebb-ed2k/Cargo.toml"], (True, True)),
            ([".cargo/config.toml"], (True, True)),
            (["rust-toolchain.toml"], (True, True)),
            (["tools/check_local_cargo_locks.py"], (True, True)),
        )
        for changes, expected in cases:
            with self.subTest(changes=changes):
                self.assertEqual(LOCK_SCOPE.lock_scope(changes), expected)

    def test_fuzz_compile_selects_only_an_existing_regular_lockfile_modified_in_the_complete_push(self):
        def record(path, status="M", old_mode="100644", new_mode="100644"):
            return f":{old_mode} {new_mode} {'a' * 40} {'b' * 40} {status}\0{path}\0".encode()

        lock = record("fuzz/Cargo.lock")
        cases = (
            (lock, True),
            (lock + record("Cargo.toml"), False),
            (lock + record("README.md"), False),
            (record("fuzz/Cargo.lock", "A", old_mode="000000"), False),
            (record("fuzz/Cargo.lock", "D", new_mode="000000"), False),
            (record("fuzz/Cargo.lock", "T", new_mode="120000"), False),
            (record("fuzz/Cargo.lock", new_mode="100755"), False),
            (record("fuzz/other.lock"), False),
            (b"", False),
            (lock[:-1], False),
            (None, False),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                changes = None if raw is None else LOCK_SCOPE.parse_push_diff(raw)
                self.assertEqual(LOCK_SCOPE.is_fuzz_lock_only(changes), expected)

    def test_branch_push_invokes_only_the_reusable_compile_for_its_exact_fuzz_selection(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/branch-check.yml").read_text(encoding="utf-8"))
        self.assertEqual(workflow[True], {"push": {"branches": ["feature/**", "fix/**", "chore/**"]}})
        check, compile_ = (workflow["jobs"][name] for name in ("check", "fuzz-compile"))
        self.assertEqual(check["outputs"]["fuzz_lock_only"], "${{ steps.cargo-locks.outputs.fuzz_lock_only }}")
        self.assertEqual(compile_["needs"], "check")
        self.assertEqual(compile_["if"], "${{ !github.event.deleted && needs.check.outputs.fuzz_lock_only == 'true' }}")
        self.assertEqual(compile_["uses"], "./.github/workflows/fuzz.yml")
        self.assertEqual(compile_["with"], {"compile_only": True})

    def test_native_dispatch_keeps_both_architectures_and_rest_checks(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        self.assertIn("native", workflow[True]["workflow_dispatch"]["inputs"]["lane"]["options"])
        jobs = workflow["jobs"]
        for name in ("build-linux", "build-test"):
            self.assertIn("inputs.lane == 'native'", jobs[name]["if"])
        for name in ("build-musl", "quality", "extra-platforms"):
            self.assertNotIn("inputs.lane == 'native'", jobs[name]["if"])
        self.assertEqual(jobs["rest-openapi"]["needs"], "build-linux")
        self.assertIn("Ad-hoc CI", jobs["required-ci"]["name"])

    def test_optional_platform_dispatch_keeps_full_results_separate(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8"))
        dispatch = workflow[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch["lane"]["options"], ["full", "android", "macos", "macos-shutdown"])
        self.assertEqual(dispatch["lane"]["default"], "full")
        jobs = workflow["jobs"]
        verify = jobs["change-scope"]["steps"][0]
        self.assertIn("inputs.lane != 'full'", verify["if"])
        self.assertIn('test "$EXPECTED_SOURCE_SHA" = "$GITHUB_SHA"', verify["run"])
        report = jobs["optional-platform-ci"]
        for selected, skipped, label in (("macos", "android", "macOS"), ("android", "macos", "Android")):
            only = f"github.event_name == 'workflow_dispatch' && inputs.lane == '{selected}'"
            self.assertIn(f"!({only})", jobs[f"build-{skipped}"]["if"])
            self.assertNotIn(f"!({only})", jobs[f"build-{selected}"]["if"])
            self.assertIn(f"{only} && 'Ad-hoc {label} CI'", report["name"])
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.lane", report["steps"][0]["env"]["MANUAL_LANE"])

    def test_macos_shutdown_dispatch_is_exact_and_has_no_other_platform_jobs(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8"))
        jobs = workflow["jobs"]
        lane = "github.event_name == 'workflow_dispatch' && inputs.lane == 'macos-shutdown'"
        shutdown = jobs["macos-shutdown"]
        self.assertIn(lane, shutdown["if"])
        self.assertEqual(shutdown["runs-on"], "macos-26")
        self.assertNotIn("strategy", shutdown)
        self.assertNotIn("needs", shutdown)
        for name in ("change-scope", "single-active-pr", "optional-platform-ci"):
            self.assertIn(f"!({lane})", jobs[name]["if"])
        steps = shutdown["steps"]
        inputs = next(step for step in steps if step.get("id") == "shutdown-inputs")
        self.assertEqual(inputs["run"], "python -I -B tools/rest_ci_replay.py source-inputs")
        checked = next(step for step in steps if step.get("name") == "Verify exact checked-out inputs")
        smoke = next(step for step in steps if step.get("name") == "Build and stop the exact standalone daemon")
        for repo, pin, field in (
            ("emulebb-build-tests", "SHUTDOWN_HARNESS_REF", "harnessSha"),
            ("emulebb-tooling", "SHUTDOWN_TOOLING_REF", "toolingSha"),
        ):
            checkout = next(step for step in steps if step.get("with", {}).get("repository") == f"emulebb/{repo}")
            self.assertLess(steps.index(inputs), steps.index(checkout))
            expected = "${{ steps.shutdown-inputs.outputs." + field + " }}"
            self.assertEqual(checkout["with"]["ref"], expected)
            self.assertEqual(checked["env"][pin], expected)
            self.assertIn(f'"${pin}"', checked["run"])
        for step in (checked, smoke):
            self.assertEqual(step["env"]["SHUTDOWN_CONTRACT_SHA256"], "${{ steps.shutdown-inputs.outputs.openapiSha256 }}")
            self.assertIn('"$SHUTDOWN_CONTRACT_SHA256"', step["run"])
        script = "\n".join(step.get("run", "") for step in shutdown["steps"])
        self.assertIn('test "$EXPECTED_SOURCE_SHA" = "$GITHUB_SHA"', script)
        self.assertIn("cargo build --locked -p emulebb-daemon --bin emulebb-rust", script)
        self.assertIn('["SIGTERM", "SIGINT"]', script)
        self.assertEqual(shutdown["steps"][-1]["with"]["path"], "${{ runner.temp }}/emulebb-shutdown/runtime/result.json")

    def test_persistence_harness_override_is_direct_dispatch_only(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/persistence-qualification.yml").read_text(encoding="utf-8"))
        self.assertIn("harness_sha", workflow[True]["workflow_dispatch"]["inputs"])
        self.assertNotIn("harness_sha", workflow[True]["workflow_call"]["inputs"])
        package = workflow["jobs"]["package"]
        self.assertEqual(package["outputs"]["harness_sha"], "${{ steps.source.outputs.harness_sha }}")
        self.assertEqual(package["steps"][0]["env"]["PROPOSED_HARNESS_SHA"],
                         "${{ github.event_name == 'workflow_dispatch' && inputs.harness_sha || '' }}")
        self.assertIn('[[ "$selected_harness" =~ ^[0-9a-f]{40}$ ]]', package["steps"][0]["run"])
        guard = package["steps"][0]["run"]
        self.assertIn('test "$GITHUB_REF" != "refs/heads/$DEFAULT_BRANCH"', guard)
        self.assertIn('compare/$selected_harness...$harness_head?per_page=1', guard)
        self.assertIn('test "$ancestor" = "$selected_harness"', guard)
        producer_steps = {step["name"]: step for step in package["steps"]}
        self.assertEqual(producer_steps["Checkout selected Harness before building"]["with"]["ref"],
                         "${{ env.HARNESS_REF }}")
        producer_override = producer_steps["Checkout admitted topic Harness before building"]
        self.assertEqual(producer_override["env"]["EXPECTED_HARNESS_SHA"], "${{ steps.source.outputs.harness_sha }}")
        self.assertNotIn("uses", producer_override)
        self.assertIn('git merge-base --is-ancestor "$EXPECTED_HARNESS_SHA" FETCH_HEAD', producer_override["run"])
        self.assertIn("github.ref != format('refs/heads/{0}', github.event.repository.default_branch)",
                      producer_override["if"])
        campaign = workflow["jobs"]["campaign"]
        checkout = next(step for step in campaign["steps"] if step["name"] == "Checkout pinned Harness")
        self.assertEqual(checkout["with"]["ref"], "${{ env.HARNESS_REF }}")
        campaign_override = next(step for step in campaign["steps"] if step["name"] == "Checkout admitted topic Harness")
        self.assertEqual(campaign_override["env"]["EXPECTED_HARNESS_SHA"], "${{ needs.package.outputs.harness_sha }}")
        self.assertEqual(campaign_override["run"], producer_override["run"])
        self.assertIn("github.ref != format('refs/heads/{0}', github.event.repository.default_branch)",
                      campaign_override["if"])

    def test_persistence_campaign_uses_hosted_runtime_ceiling_and_retains_evidence(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/persistence-qualification.yml").read_text(encoding="utf-8"))
        self.assertNotIn("timeout-minutes", workflow["jobs"]["package"])
        campaign = workflow["jobs"]["campaign"]
        self.assertNotIn("timeout-minutes", campaign)
        self.assertFalse(campaign["strategy"]["fail-fast"])
        run = next(step for step in campaign["steps"] if step["name"] == "Check the measured envelope and exercise the library")
        self.assertNotIn("timeout-minutes", run)
        upload = next(step for step in campaign["steps"] if step["name"] == "Retain campaign evidence")
        self.assertEqual(upload["if"], "always()")
        for name in ("hosted-disk-admission.json", "image.log", "initialize.log", "runtime-inputs.log"):
            self.assertIn(f"/reports/linux-containers/library/**/{name}", upload["with"]["path"])

    def test_persistence_adaptive_only_is_an_explicit_direct_dispatch(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/persistence-qualification.yml").read_text(encoding="utf-8"))
        dispatch = workflow[True]["workflow_dispatch"]["inputs"]
        self.assertEqual(dispatch["adaptive_only"]["type"], "boolean")
        self.assertFalse(dispatch["adaptive_only"]["default"])
        self.assertNotIn("adaptive_only", workflow[True]["workflow_call"]["inputs"])
        campaign = workflow["jobs"]["campaign"]
        self.assertEqual(
            campaign["strategy"]["matrix"]["policy"],
            "${{ fromJSON(github.event_name == 'workflow_dispatch' && inputs.adaptive_only"
            " && '[\"adaptive\"]' || '[\"fixed\",\"adaptive\"]') }}",
        )

    def test_persistence_can_share_one_producer_across_both_capacities(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/persistence-qualification.yml").read_text(encoding="utf-8"))
        sizes = workflow[True]["workflow_dispatch"]["inputs"]["library_files"]
        self.assertEqual(sizes["options"], ["50000", "100000", "both", "arm64-256"])
        self.assertEqual(sizes["default"], "50000")
        producer = workflow["jobs"]["package"]
        self.assertNotIn("strategy", producer)
        self.assertIn('"$LIBRARY_FILES" = both', producer["steps"][0]["run"])
        campaign = workflow["jobs"]["campaign"]
        self.assertEqual(campaign["needs"], "package")
        self.assertEqual(campaign["env"]["LIBRARY_FILES"], "${{ matrix.library_files }}")
        self.assertEqual(
            campaign["strategy"]["matrix"]["library_files"],
            "${{ fromJSON(inputs.library_files == 'both' && '[\"50000\",\"100000\"]'"
            " || inputs.library_files == '100000' && '[\"100000\"]' || '[\"50000\"]') }}",
        )

    def test_arm64_regression_runs_on_the_native_package_worker(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/persistence-qualification.yml").read_text(encoding="utf-8"))
        package = workflow["jobs"]["package"]
        self.assertIn("'arm64-256' && 'ubuntu-24.04-arm'", package["runs-on"])
        self.assertIn('test "$RUNNER_ARCH" = ARM64', package["steps"][0]["run"])
        self.assertIn('test "$GITHUB_EVENT_NAME" = workflow_dispatch', package["steps"][0]["run"])
        steps = {step["name"]: step for step in package["steps"]}
        build = steps["Build exact GNU ARM64 package for regression"]
        self.assertEqual(build["env"]["RELEASE_CHANNEL"], "development")
        self.assertIn('--libc gnu --architecture arm64 --release-version "$version"', build["run"])
        self.assertIn('sbom="${archive%.tar.zst}.sbom.spdx.json"', build["run"])
        run = steps["Measure the native ARM64 256 MiB workload and low-disk recovery"]
        self.assertIn("!inputs.package_only", run["if"])
        self.assertIn('--archive "$ARM64_ARCHIVE" --resource-profile regression-256', run["run"])
        self.assertIn("inputs.library_files != 'arm64-256'", workflow["jobs"]["campaign"]["if"])

    def test_fuzz_source_override_only_qualifies_the_exact_compile_input(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/fuzz.yml").read_text(encoding="utf-8"))
        self.assertEqual(workflow[True]["workflow_dispatch"]["inputs"]["source_sha"]["type"], "string")
        self.assertEqual(workflow[True]["workflow_call"]["inputs"]["compile_only"], {"type": "boolean", "required": True})
        self.assertIn("schedule", workflow[True])
        steps = {step["name"]: step for step in workflow["jobs"]["parser-fuzz"]["steps"]}
        guard = steps["Admit exact Rust source"]["run"]
        push_guard = guard.split("push)", 1)[1].split(";;", 1)[0]
        self.assertIn('test "$GITHUB_WORKFLOW_REF" = "$GITHUB_REPOSITORY/.github/workflows/branch-check.yml@$GITHUB_REF"', push_guard)
        self.assertIn('test "$COMPILE_ONLY" = true', push_guard)
        self.assertIn('test -z "$SOURCE_SHA"', push_guard)
        self.assertIn('test "$GITHUB_EVENT_NAME" = workflow_dispatch', guard)
        self.assertIn('test "$COMPILE_ONLY" = true', guard)
        self.assertIn('[[ "$SOURCE_SHA" =~ ^[0-9a-f]{40}$ ]]', guard)
        self.assertIn('test "$GITHUB_REF" != "refs/heads/$DEFAULT_BRANCH"', guard)
        self.assertIn('compare/$SOURCE_SHA...$GITHUB_SHA?per_page=1', guard)
        self.assertIn('test "$ancestor" = "$SOURCE_SHA"', guard)
        self.assertIn('"$RUNNER_TEMP" >> "$GITHUB_ENV"', guard)
        checkout = steps["Checkout emulebb-rust"]["with"]
        self.assertEqual(checkout["ref"], "${{ github.sha }}")
        self.assertFalse(checkout["persist-credentials"])
        override = steps["Checkout admitted topic Rust revision"]
        self.assertEqual(override["env"]["EXPECTED_SHA"], "${{ steps.source.outputs.sha }}")
        self.assertNotIn("uses", override)
        self.assertIn('git merge-base --is-ancestor "$EXPECTED_SHA" "$GITHUB_SHA"', override["run"])
        self.assertIn("github.ref != format('refs/heads/{0}', github.event.repository.default_branch)",
                      override["if"])
        compile_step = steps["Check the standalone fuzz workspace"]
        self.assertEqual(compile_step["if"], "inputs.compile_only")
        self.assertIn("check --manifest-path fuzz/Cargo.toml --locked --bins", compile_step["run"])
        self.assertEqual(steps["Run bounded parser fuzz targets"]["if"], "${{ !inputs.compile_only }}")

        routing = steps["Exercise seeded Kad routing sequences"]
        self.assertEqual(routing["if"], "${{ !inputs.compile_only }}")
        self.assertEqual(routing["env"]["EMULEBB_ROUTING_SEED"], "${{ github.run_id }}")
        self.assertNotIn("timeout-minutes", routing)
        self.assertIn("cargo test --locked -p emulebb-kad-routing --test routing_model", routing["run"])
        self.assertIn('grep -q "^routing-budget seed=$EMULEBB_ROUTING_SEED cases=12 "', routing["run"])
        self.assertIn('/fuzz/reports/', steps["Retain fuzz logs and crashing inputs"]["with"]["path"])

    def test_persistence_verifies_provider_checkouts_before_expensive_work(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/persistence-qualification.yml").read_text(encoding="utf-8"))
        for name, guard, subsequent in (
            ("package", "Verify producer checkouts before provisioning tools", "Set up Python"),
            ("campaign", "Verify campaign checkouts before downloading the archive", "Fetch the exact producer archive"),
        ):
            steps = {step["name"]: step for step in workflow["jobs"][name]["steps"]}
            self.assertLess(list(steps).index(guard), list(steps).index(subsequent))
            for repo, pin in (("emulebb-rust", "GITHUB_SHA"), ("emulebb-build", "BUILDER_REF"),
                              ("emulebb-tooling", "TOOLING_REF")):
                self.assertIn(f'test "$(git -C repos/{repo} rev-parse HEAD)" = "${pin}"', steps[guard]["run"])
