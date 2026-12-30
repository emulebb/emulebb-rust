from __future__ import annotations

import importlib.util
import tempfile
import unittest
import sys
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "rust_quality_gate.py"
sys.path.insert(0, str(SCRIPT_PATH.parent))
SPEC = importlib.util.spec_from_file_location("rust_quality_gate", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
QUALITY_GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(QUALITY_GATE)


class TestDiagnosticsGate(unittest.TestCase):
    def test_registered_selection_changes_only_runtime_build_and_rest_wiring(self):
        from unittest import mock
        import webui_workspace

        with tempfile.TemporaryDirectory() as directory:
            workspace, output = Path(directory) / "workspace", Path(directory) / "output"
            source = workspace / "workspaces/agents/sample/emulebb-rust"
            harness = workspace / "workspaces/agents/sample/emulebb-build-tests/scripts/rust-rest-openapi-ci.py"
            contract = workspace / "workspaces/agents/sample/emulebb-tooling/REST-API-OPENAPI.yaml"
            source.mkdir(parents=True)
            for path in (harness, contract):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("synthetic", encoding="utf-8")
            env = {"EMULEBB_WORKSPACE_ROOT": str(workspace), "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output),
                   "CARGO_TARGET_DIR": str(output / "builds/rust/target")}
            with (mock.patch.object(QUALITY_GATE, "ROOT", source),
                  mock.patch.object(QUALITY_GATE, "uuid4", return_value=mock.Mock(hex="fixed-report")),
                  mock.patch.object(webui_workspace, "webui_dist_path", return_value=output / "built-ui")):
                legacy = QUALITY_GATE.commands_for_gate("pre-push", env, rest_harness_script=harness,
                                                         rest_openapi_contract=contract)
                owned = QUALITY_GATE.commands_for_gate("pre-push", env, rest_harness_script=harness,
                                                        rest_openapi_contract=contract, registered_stage=True)
            self.assertEqual([label for label, _ in owned], [label for label, _ in legacy])
            changed = []
            for (label, command), (_, previous) in zip(owned, legacy):
                if command != previous:
                    changed.append(label)
                    self.assertIn("--registered-stage", command)
                    if label == "fresh debug/release workspace builds":
                        self.assertNotIn("--stage-bin-dir", command)
                    else:
                        self.assertIn(str(source), command)
            self.assertEqual(changed, ["fresh debug/release workspace builds", "live REST/OpenAPI conformance"])
            self.assertEqual(env["CARGO_TARGET_DIR"], str(output / "builds/rust/target"))

    def test_explicit_rest_sources_reach_harness_without_environment_changes(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            rust = workspace / "workspaces/agents/sample/emulebb-rust"
            harness = workspace / "workspaces/agents/sample/emulebb-build-tests/scripts/rust-rest-openapi-ci.py"
            contract = workspace / "workspaces/agents/sample/emulebb-tooling/REST-API-OPENAPI.yaml"
            rust.mkdir(parents=True)
            for path in (harness, contract):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("synthetic")
            from unittest.mock import patch
            env = {"EMULEBB_WORKSPACE_ROOT": str(workspace)}
            with patch.object(QUALITY_GATE, "ROOT", rust):
                _, command = QUALITY_GATE.rest_openapi_step(env, harness_script=harness, openapi_contract=contract)
            self.assertEqual(command[-4:], ["--rust-repo", str(rust), "--openapi-contract", str(contract)])
            self.assertEqual(env, {"EMULEBB_WORKSPACE_ROOT": str(workspace)})

    def test_explicit_rest_source_outside_workspace_is_rejected(self):
        env = self.build_env_fixture()
        with self.assertRaisesRegex(RuntimeError, "workspace source boundaries"):
            QUALITY_GATE.rest_openapi_step(env, harness_script=Path(__file__))

    def test_release_documents_fail_locally_before_expensive_build_checks(self):
        env = self.build_env_fixture()
        steps = QUALITY_GATE.commands_for_gate("pre-push", env)
        labels = [label for label, _ in steps]
        index = labels.index("release document preflight")
        self.assertLess(index, labels.index("clippy"))
        self.assertLess(index, labels.index("fresh debug/release workspace builds"))
        command = steps[index][1]
        self.assertIn("release-preflight", command)
        self.assertTrue(Path(command[-1]).is_relative_to(Path(env["EMULEBB_WORKSPACE_OUTPUT_ROOT"])))

    def test_composite_reuses_only_a_bundle_produced_by_its_earlier_ui_check(self):
        env = self.build_env_fixture()
        for gate in ("ci", "pre-push"):
            steps = QUALITY_GATE.commands_for_gate(gate, env)
            labels = [label for label, _ in steps]
            build_index = labels.index("fresh debug/release workspace builds")
            self.assertLess(labels.index("WebUI SPA tests"), build_index)
            self.assertIn("--webui-dist", steps[build_index][1])
        for gate in ("build", "ci-test"):
            command = next(command for label, command in QUALITY_GATE.commands_for_gate(gate, env) if label == "fresh debug/release workspace builds")
            self.assertNotIn("--webui-dist", command)

    def build_env_fixture(self) -> dict[str, str]:
        output_root = Path(tempfile.gettempdir()) / "emulebb-out"
        return {
            "EMULEBB_WORKSPACE_ROOT": str(QUALITY_GATE.ROOT),
            "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output_root),
            "CARGO_TARGET_DIR": str(output_root / "builds" / "rust" / "target"),
        }

    def test_builds_only_the_named_diagnostics_feature(self) -> None:
        label, command = QUALITY_GATE.diagnostics_step()
        self.assertEqual(label, "packet diagnostics binary")
        self.assertIn("emulebb-rust-diagnostics", command)
        self.assertIn("packet-diagnostics", command)
        self.assertNotIn("--all-features", command)
        self.assertNotIn("egress-audit", command)
        self.assertIn("--locked", command)

    def test_diagnostics_compiles_the_gated_protocol_tests(self) -> None:
        _, command = QUALITY_GATE.diagnostics_step()
        self.assertEqual(command[:2], ["cargo", "check"])
        self.assertIn("--tests", command)
        self.assertEqual(command[command.index("--bin") + 1], "emulebb-rust-diagnostics")
        packages = {command[i + 1] for i, argument in enumerate(command) if argument == "-p"}
        self.assertEqual(packages, {
            "emulebb-daemon", "emulebb-ed2k", "emulebb-core", "emulebb-rest",
            "emulebb-kad-net", "emulebb-kad-dht", "emulebb-diagnostics",
        })

    def test_quick_gate_includes_diagnostics(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("quick")]
        self.assertIn("packet diagnostics binary", labels)

    def test_webui_test_gate_is_individually_addressable(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("webui-test")]
        self.assertEqual(labels, ["WebUI SPA tests"])

    def test_quick_gate_includes_webui_tests(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("quick")]
        self.assertIn("WebUI SPA tests", labels)

    def test_ci_test_gate_keeps_webui_out_of_multi_os_rust_tests(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("ci-test")]
        self.assertNotIn("WebUI SPA tests", labels)
        self.assertIn("clippy", labels)
        self.assertIn("packet diagnostics binary", labels)

    def test_ci_quality_keeps_target_compilation_in_the_native_matrix(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("ci-quality")]
        self.assertIn("WebUI SPA tests", labels)
        self.assertNotIn("clippy", labels)
        self.assertNotIn("packet diagnostics binary", labels)

    def test_only_ci_quality_and_docs_scope_their_environment_inventory(self) -> None:
        for gate in ("ci-quality", "ci-docs"):
            quality = [command for _, command in QUALITY_GATE.commands_for_gate(gate, self.build_env_fixture()) if "tools/ci_environment.py" in command]
            self.assertEqual(quality, [[sys.executable, "tools/ci_environment.py", "--scope", "quality"]])
        self.assertEqual(QUALITY_GATE.GATES["ci-docs"], ("environment", "release-docs", "policy", "policy-tests", "fmt"))
        for gate in ("pre-push", "environment", "ci", "branch-ci"):
            with self.subTest(gate=gate):
                command = next(command for _, command in QUALITY_GATE.commands_for_gate(gate, self.build_env_fixture()) if "tools/ci_environment.py" in command)
                self.assertEqual(command, [sys.executable, "tools/ci_environment.py"])

    def test_workspace_gate_includes_local_kad_swarm(self) -> None:
        label, command = QUALITY_GATE.test_workspace_step()
        self.assertEqual(label, "workspace tests")
        self.assertEqual(command, ["cargo", "test", "--workspace", "--locked", "--no-fail-fast"])

    def test_composite_gates_do_not_duplicate_kad_swarm(self) -> None:
        for gate in ("ci", "ci-test"):
            with self.subTest(gate=gate):
                labels = [label for label, _ in QUALITY_GATE.commands_for_gate(gate)]
                self.assertEqual(labels.count("workspace tests"), 1)
                self.assertNotIn("focused kad_swarm tests", labels)

    def test_hosted_workspace_tests_gate_release_staging(self) -> None:
        steps = QUALITY_GATE.commands_for_gate("ci-test", self.build_env_fixture())
        labels = [label for label, _ in steps]
        self.assertLess(labels.index("workspace tests"), labels.index("fresh debug/release workspace builds"))

    def test_kad_swarm_gate_remains_individually_addressable(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("test-kad-swarm")]
        self.assertEqual(labels, ["focused kad_swarm tests"])

    def test_clippy_uses_the_committed_lockfile(self) -> None:
        _, command = QUALITY_GATE.clippy_step()
        self.assertIn("--locked", command)

    def test_vpn_leak_gate_is_individually_addressable(self) -> None:
        labels = [label for label, _ in QUALITY_GATE.commands_for_gate("test-vpn-leak")]
        self.assertEqual(labels, ["vpn leak-test (observed egress)"])

    def test_observed_egress_requires_three_actual_named_successes(self) -> None:
        import json
        import subprocess
        from unittest import mock

        commands = QUALITY_GATE.commands_for_gate("test-vpn-leak")
        _, command = commands[0]
        self.assertEqual(command[command.index("--") + 1:], ["--test-threads=1", "--format=pretty", "--color=never"])
        up, down, pulled = QUALITY_GATE.EGRESS_SCENARIOS
        passed = [(up, "ok"), (down, "ok"), (pulled, "ok")]
        for case, rows, code in (
            ("pass", passed, 0),
            ("duplicate", [*passed[:2], (down, "ok")], 0),
            ("ignored", [(name, "ignored, fixture") for name, _ in passed], 0),
            ("empty", [], 0),
            ("failure", [*passed[:2], (pulled, "FAILED")], 101),
            ("bad outcome", [*passed[:2], (pulled, "FAILED")], 0),
            ("cargo failure", passed, 101),
            ("truncated", passed, 0),
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                env = {"EMULEBB_WORKSPACE_OUTPUT_ROOT": directory, "GITHUB_SHA": "a" * 40}
                output = [f"running {len(rows)} tests", *(f"test {name} ... {state}" for name, state in rows)]
                if case != "truncated":
                    count = sum(state == "ok" for _, state in rows)
                    failed = int(case == "failure")
                    outcome = "FAILED" if failed else "ok"
                    output.append(f"test result: {outcome}. {count} passed; {failed} failed; "
                                  f"{len(rows) - count - failed} ignored; 0 measured; 0 filtered out; finished in 0.01s")
                process = subprocess.CompletedProcess(command, code, "\r\n".join(output))
                with (mock.patch("ci_environment.prepare_command", return_value=command),
                      mock.patch("ci_environment.input_state", return_value={"observed": "a" * 40, "dirty": False}),
                      mock.patch.object(QUALITY_GATE.subprocess, "run", return_value=process) as run,
                      mock.patch("builtins.print")):
                    if case == "pass":
                        QUALITY_GATE.execute_gate("test-vpn-leak", commands, env)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "vpn_leak_egress failed"):
                            QUALITY_GATE.execute_gate("test-vpn-leak", commands, env)
                    self.assertIs(run.call_args.kwargs["stdout"], subprocess.PIPE)
                report = json.loads(next(Path(directory).rglob("results.json")).read_text(encoding="utf-8"))
                self.assertEqual(report["status"], "passed" if case == "pass" else "failed")
                self.assertEqual(report["checks"][0]["status"], report["status"])
                proof = report["checks"][0]["egress"]
                self.assertEqual(proof["revision"], "a" * 40)
                self.assertEqual(proof["platform"], sys.platform)
                self.assertEqual(proof["returncode"], code)
                self.assertEqual(proof["scenarios"], {
                    name: [state.split(",")[0] for test, state in rows if test == name]
                    for name in (up, down, pulled)
                })

    def test_build_gate_uses_fresh_build_helper(self) -> None:
        env = self.build_env_fixture()
        label, command = QUALITY_GATE.build_step(env)
        self.assertEqual(label, "fresh debug/release workspace builds")
        self.assertIn("tools/fresh_rust_build.py", command)
        self.assertIn("--stage-bin-dir", command)
        self.assertIn("emulebb-rust", command[-1])
        self.assertNotIn("--force-rebuild", command)

    def test_build_gate_can_force_rebuild_explicitly(self) -> None:
        env = self.build_env_fixture()
        _, command = QUALITY_GATE.build_step(env, force_rebuild=True)
        self.assertIn("--force-rebuild", command)

    def test_release_stage_bin_dir_uses_output_root(self) -> None:
        env = self.build_env_fixture()
        output_root = Path(env["EMULEBB_WORKSPACE_OUTPUT_ROOT"]).resolve()
        self.assertEqual(
            QUALITY_GATE.release_stage_bin_dir(env),
            output_root / "tools" / "emulebb-rust" / "bin",
        )

    def test_gate_owns_unique_runs_and_cleans_only_successful_scratch(self) -> None:
        import json
        from unittest import mock

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()
            env = {"EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output)}
            runs = []

            def check(label, command, child):
                scratch = Path(child["EMULEBB_RUST_TEST_SCRATCH"])
                runs.append(scratch)
                self.assertEqual(scratch.parent, output / "tmp/rust-unit")
                for variable in ("TEMP", "TMP", "TMPDIR"):
                    self.assertEqual(child[variable], str(scratch))
                self.assertEqual(child["PYTHONPYCACHEPREFIX"], str(scratch / "pycache"))
                self.assertEqual(json.loads((scratch / ".run.json").read_text())["status"], "running")
                (scratch / "payload").touch()
                if label == "interrupt":
                    raise KeyboardInterrupt

            with mock.patch.object(QUALITY_GATE, "run_step", side_effect=check):
                with self.assertRaises(KeyboardInterrupt):
                    QUALITY_GATE.execute_gate("gate", [("interrupt", [])], env)
                report = QUALITY_GATE.execute_gate("gate", [("pass", [])], env)
            self.assertNotEqual(*runs)
            self.assertTrue((runs[0] / "payload").exists())
            self.assertEqual(json.loads((runs[0] / ".run.json").read_text())["status"], "failed")
            self.assertFalse(runs[1].exists())
            self.assertFalse((output / "cache/tmp").exists())
            self.assertNotIn("EMULEBB_RUST_TEST_SCRATCH", env)
            self.assertEqual(json.loads(report.read_text())["scratch"], runs[1].relative_to(output).as_posix())

    def test_failure_preserves_changed_marker_and_original_error(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()
            env = {"EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output)}

            def check(label, command, child):
                marker = Path(child["TEMP"]) / ".run.json"
                marker.write_text("{}", encoding="utf-8")
                raise RuntimeError("step failed")

            with mock.patch.object(QUALITY_GATE, "run_step", side_effect=check):
                with self.assertRaisesRegex(RuntimeError, "step failed"):
                    QUALITY_GATE.execute_gate("gate", [("replace", [])], env)
            self.assertEqual([p.read_text() for p in output.rglob(".run.json")], ["{}"])

    def test_gate_honors_nested_retention_and_detects_replacement(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()
            env = {"EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output)}

            def check(label, command, child):
                scratch = Path(child["TEMP"])
                if label == "replace":
                    scratch.rename(output / "original")
                    scratch.mkdir()
                    (scratch / "unowned").touch()
                else:
                    (scratch / "nested").mkdir()
                    (scratch / "nested/.retain").touch()

            with mock.patch.object(QUALITY_GATE, "run_step", side_effect=check):
                QUALITY_GATE.execute_gate("gate", [("hold", [])], env)
                self.assertEqual(len(list(output.rglob(".retain"))), 1)
                with self.assertRaisesRegex(RuntimeError, "Replaced"):
                    QUALITY_GATE.execute_gate("gate", [("replace", [])], env)
                self.assertEqual(len(list(output.rglob("unowned"))), 1)

    def test_gate_refuses_redirected_scratch_parent(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve()
            other = output / "other"
            other.mkdir()
            try:
                (output / "tmp").symlink_to(other, target_is_directory=True)
            except OSError:
                self.skipTest("Directory symlinks unavailable")
            with self.assertRaisesRegex(RuntimeError, "Redirected"):
                QUALITY_GATE.execute_gate("gate", [], {"EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output)})
            self.assertEqual(list(other.iterdir()), [])

    def test_missing_path_env_fails_instead_of_deriving(self) -> None:
        with self.assertRaises(SystemExit):
            QUALITY_GATE.require_path_env({}, "EMULEBB_WORKSPACE_OUTPUT_ROOT")


if __name__ == "__main__":
    unittest.main()
