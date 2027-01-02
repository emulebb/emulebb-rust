"""Toolchain differences and unverified tool archives must fail visibly."""
import json
import hashlib
import io
import ntpath
import os
from pathlib import Path
import posixpath
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import call, patch
import urllib.error
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import ci_environment as ENV
import yaml


class CiEnvironmentTests(unittest.TestCase):
    def test_macos_binds_every_kad_peer_before_compiling(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_bytes())
        steps = workflow["jobs"]["build-macos"]["steps"]
        setup = next(i for i, step in enumerate(steps) if "--check-kad-peers" in step.get("run", ""))
        build = next(i for i, step in enumerate(steps) if "rust_quality_gate.py clippy" in step.get("run", ""))
        self.assertLess(setup, build)
        commands = steps[setup]["run"].strip().splitlines()
        self.assertEqual(commands[-1], "python -B tools/ci_environment.py --check-kad-peers")
        for peer in ("127.0.0.2", "127.0.0.3"):
            self.assertIn(f"sudo /sbin/ifconfig lo0 inet {peer} netmask 255.255.255.255 alias", commands[:-1])

    def test_kad_peer_check_cannot_replace_preflight(self):
        command = [sys.executable, "-B", str(ROOT / "tools/ci_environment.py"),
                   "--require-native-inputs", "--check-kad-peers"]
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 2)
        self.assertIn("--check-kad-peers", result.stderr)
        self.assertIn("--require-native-inputs", result.stderr)

    def test_incomplete_kad_peer_setup_names_the_missing_address(self):
        with patch.object(ENV.socket, "socket") as socket:
            bind = socket.return_value.__enter__.return_value.bind
            bind.side_effect = [None, None, OSError("address unavailable")]
            with self.assertRaisesRegex(RuntimeError, r"UDP on 127\.0\.0\.3"):
                ENV.check_kad_peers()
            self.assertEqual(bind.call_args_list, [call((f"127.0.0.{n}", 0)) for n in (1, 2, 3)])
            self.assertEqual(socket.return_value.__exit__.call_count, 3)

    def test_rust_cache_resolves_to_the_external_cargo_target(self):
        for paths, workspace, target in (
            (ntpath, r"D:\a\emulebb-rust\emulebb-rust", r"d:\a\_temp\out with spaces\target"),
            (posixpath, "/runner/linux/work/repo/repo", "/runner/linux/work/_temp/out/target"),
            (posixpath, "/runner/macos/work/repo/repo", "/runner/macos/work/_temp/out/target"),
        ):
            with self.subTest(workspace=workspace):
                root, directory = ENV.rust_cache_workspaces(workspace, target, paths=paths).split(" -> ")
                self.assertEqual(root, ".")
                self.assertFalse(paths.isabs(directory))
                resolved = paths.normcase(paths.normpath(paths.join(workspace, directory)))
                self.assertEqual(resolved, paths.normcase(paths.normpath(target)))

    def test_rust_cache_cross_volume_disables_only_the_optimization(self):
        self.assertEqual(ENV.rust_cache_workspaces(r"D:\a\repo\repo", r"C:\temp\target", paths=ntpath), "")

    def test_rust_cache_rejects_ambiguous_mapping(self):
        for target in ("relative/target", "/runner/out/target\nnew=output", "/runner/out/target->cache"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                ENV.rust_cache_workspaces("/runner/work/repo", target, paths=posixpath)

    def test_rust_cache_checks_cargo_before_restore(self):
        workspace = Path.cwd()
        target = workspace.parent / "_temp/out/builds/rust/target"
        env = {"GITHUB_WORKSPACE": str(workspace), "CARGO_TARGET_DIR": str(target)}
        metadata = {"workspace_root": str(workspace), "target_directory": str(target)}
        with patch.object(ENV.subprocess, "check_output", return_value=json.dumps(metadata)):
            self.assertEqual(ENV.checked_cache_mapping(env), ENV.rust_cache_workspaces(str(workspace), str(target)))
        for key in metadata:
            wrong = dict(metadata, **{key: str(workspace / "target")})
            with self.subTest(key=key), patch.object(ENV.subprocess, "check_output", return_value=json.dumps(wrong)), \
                    self.assertRaises(ValueError):
                ENV.checked_cache_mapping(env)

    def test_branch_rust_setup_installs_every_repository_declared_component(self):
        declared = ENV.tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["components"]
        workflow = yaml.safe_load((ROOT / ".github/workflows/branch-check.yml").read_text())
        setup = [step for step in workflow["jobs"]["check"]["steps"]
                 if step.get("uses", "").startswith("dtolnay/rust-toolchain@")]
        self.assertEqual(len(setup), 1)
        installed = {name.strip() for name in setup[0]["with"]["components"].split(",")}
        self.assertEqual(installed, set(declared))

    def test_cargo_commands_reject_mixed_toolchains(self):
        version = ENV.tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        for command in (["cargo", "check"], ["cargo", "deny", "check"]):
            with self.subTest(command=command), \
                    patch.object(ENV, "command_version", side_effect=[version, "0.1.0"]), \
                    self.assertRaisesRegex(RuntimeError, "Cargo version mismatch"):
                ENV.prepare_command(command, {})

    def test_release_target_and_overrides_use_the_workspace_toolchain(self):
        channel = ENV.tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
        steps = [step for job in workflow["jobs"].values() for step in job.get("steps", ())]
        overrides = {step["env"]["RUSTUP_TOOLCHAIN"] for step in steps if "RUSTUP_TOOLCHAIN" in step.get("env", {})}
        self.assertEqual(overrides, {channel})
        installs = [line.split() for step in steps for line in step.get("run", "").splitlines()
                    if "rustup target add --toolchain" in line]
        self.assertIn(["rustup", "target", "add", "--toolchain", channel, "i686-pc-windows-msvc"], installs)


    def test_failed_version_child_preserves_exit_code_and_both_output_streams(self):
        command = [sys.executable, "-c",
                   "import sys; print('probing toolchain', flush=True); "
                   "print('missing clippy component', file=sys.stderr); sys.exit(23)"]
        with self.assertRaises(RuntimeError) as failure:
            ENV.command_version(command, r"fixture-version (\S+)")
        self.assertIn("exit 23", str(failure.exception))
        self.assertIn("probing toolchain", str(failure.exception))
        self.assertIn("missing clippy component", str(failure.exception))

    def test_failed_version_probe_sanitizes_before_bounding_the_diagnostic_tail(self):
        secret = "synthetic-environment-secret"
        output = ("padding " * 2000 + "\nAuthorization: Bearer synthetic-header\n"
                  "https://fixture-user:fixture-password@fixture.invalid/component?token=synthetic-query#private\n"
                  "ACCESS_TOKEN=synthetic-assignment\n" + secret + "\nmissing clippy component")
        error = subprocess.CalledProcessError(7, ["cargo", "deny", "--version"], output=output)
        with patch.dict(os.environ, {"FIXTURE_SECRET": secret}), \
                patch.object(ENV.subprocess, "check_output", side_effect=error), \
                self.assertRaises(RuntimeError) as failure:
            ENV.command_version(["cargo", "deny", "--version"], r"cargo-deny (\S+)")
        diagnostic = str(failure.exception).split(":\n", 1)[1]
        self.assertLessEqual(len(diagnostic.encode("utf-8")), ENV.VERSION_PROBE_DIAGNOSTIC_BYTES)
        self.assertIn("truncated diagnostic tail", diagnostic)
        self.assertIn("missing clippy component", diagnostic)
        self.assertIn("https://fixture.invalid/component", diagnostic)
        for sensitive in (secret, "synthetic-header", "fixture-password", "synthetic-query", "synthetic-assignment", "#private"):
            self.assertNotIn(sensitive, diagnostic)

    def test_version_probe_timeout_preserves_partial_byte_output(self):
        error = subprocess.TimeoutExpired(["cargo", "deny", "--version"], 30,
                                         output=b"waiting for toolchain component")
        with patch.object(ENV.subprocess, "check_output", side_effect=error), \
                self.assertRaises(RuntimeError) as failure:
            ENV.command_version(["cargo", "deny", "--version"], r"cargo-deny (\S+)")
        self.assertIn("timed out after 30s", str(failure.exception))
        self.assertIn("waiting for toolchain component", str(failure.exception))

    def test_successful_probe_keeps_version_parsing_and_bounds_unrecognized_output(self):
        with patch.object(ENV.subprocess, "check_output", return_value="cargo-deny 0.20.2\n"):
            self.assertEqual(ENV.command_version(["cargo", "deny", "--version"], r"cargo-deny (\S+)"), "0.20.2")
        with patch.object(ENV.subprocess, "check_output", return_value="\u2603" * 10000), \
                self.assertRaises(RuntimeError) as failure:
            ENV.command_version(["cargo", "deny", "--version"], r"cargo-deny (\S+)")
        self.assertLess(len(str(failure.exception).encode("utf-8")), ENV.VERSION_PROBE_DIAGNOSTIC_BYTES + 100)

    def test_hosted_cargo_cache_explicitly_excludes_workspace_crates(self):
        for filename, expected in (("ci.yml", 2), ("optional-platforms.yml", 2)):
            with self.subTest(workflow=filename):
                workflow = yaml.safe_load((ROOT / ".github/workflows" / filename).read_text(encoding="utf-8"))
                caches = [step for job in workflow["jobs"].values() for step in job.get("steps", [])
                          if step.get("uses", "").startswith("Swatinem/rust-cache@")]
                self.assertEqual(len(caches), expected)
                for step in caches:
                    self.assertIs(step["with"]["cache-workspace-crates"], False)

    def test_native_sources_are_stable_across_canonical_and_worktree_checkouts(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            env = {"EMULEBB_WORKSPACE_ROOT": str(workspace)}
            for checkout in (workspace / "repos/emulebb-rust",
                             workspace / "workspaces/agents/sample/emulebb-rust"):
                for name in ("emulebb-miniupnp", "emulebb-libpcpnatpmp"):
                    with self.subTest(checkout=checkout, source=name), patch.object(ENV, "ROOT", checkout):
                        self.assertEqual(ENV.native_source_root(name, env),
                                         workspace.resolve() / "repos/third_party" / name)

    def test_native_source_overrides_keep_precedence_over_workspace_discovery(self):
        for name, variable in (("emulebb-miniupnp", "MINIUPNP_ROOT"),
                               ("emulebb-libpcpnatpmp", "PCPNATPMP_ROOT")):
            with self.subTest(source=name):
                env = {variable: "explicit-native-fixture", "EMULEBB_WORKSPACE_ROOT": "invalid"}
                self.assertEqual(ENV.native_source_root(name, env), Path("explicit-native-fixture"))

    def test_native_discovery_without_workspace_environment_preserves_ci_layout(self):
        with patch.object(ENV, "ROOT", Path("fixture-repos/emulebb-rust")):
            for name in ("emulebb-miniupnp", "emulebb-libpcpnatpmp"):
                self.assertEqual(ENV.native_source_root(name, {}), Path("fixture-repos/third_party") / name)

    def test_invalid_native_workspace_roots_fail_without_falling_back(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            invalid_roots = ("", "relative-workspace", str(root / "missing"))
            for value in invalid_roots:
                with self.subTest(root=value), self.assertRaisesRegex(RuntimeError, "absolute workspace root"):
                    ENV.native_source_root("emulebb-miniupnp", {"EMULEBB_WORKSPACE_ROOT": value})
            with patch.object(ENV, "ROOT", root / "outside/emulebb-rust"):
                elsewhere = root / "other-workspace"
                elsewhere.mkdir()
                with self.assertRaisesRegex(RuntimeError, "contain this checkout"):
                    ENV.native_source_root("emulebb-miniupnp", {"EMULEBB_WORKSPACE_ROOT": str(elsewhere)})

    def test_native_pin_check_reports_only_mismatched_local_libraries(self):
        expected = {"emulebb-miniupnp": "MINIUPNP_ROOT", "emulebb-libpcpnatpmp": "PCPNATPMP_ROOT"}
        self.assertEqual(ENV.NATIVE_ROOTS, expected)
        clean = {name: {"status": "matching"} for name in expected}
        env = {"GITHUB_ACTIONS": "false"}
        for name, variable in expected.items():
            for problem in (None, "missing", "different"):
                with self.subTest(library=name, problem=problem), \
                        patch("sys.stderr", new_callable=io.StringIO) as err, \
                        patch("sys.stdout", new_callable=io.StringIO) as out, \
                        patch.object(ENV, "report_inputs") as inspect:
                    inputs = dict(clean)
                    if problem is None:
                        del inputs[name]
                    else:
                        inputs[name] = {"status": problem}
                    inspect.return_value = inputs
                    self.assertEqual(ENV.check_native_pins(env), 1)
                    inspect.assert_called_once_with(env, expected)
                    self.assertEqual(json.loads(out.getvalue()), inputs)
                    self.assertEqual(err.getvalue().splitlines(),
                                     [f"Check {variable} for {name}. Use a clean checkout at the pinned revision."])
        with patch.object(ENV, "report_inputs", return_value=clean), \
                patch("sys.stdout", new_callable=io.StringIO), \
                patch("sys.stderr", new_callable=io.StringIO) as err:
            self.assertEqual(ENV.check_native_pins(env), 0)
            self.assertFalse(err.getvalue())

    def test_native_provenance_reports_the_sources_selected_by_workspace_discovery(self):
        with tempfile.TemporaryDirectory() as directory:
            workspace = Path(directory)
            names = ("emulebb-miniupnp", "emulebb-libpcpnatpmp")
            config = {"inputs": {name: "1" * 40 for name in names}}
            env = {"EMULEBB_WORKSPACE_ROOT": str(workspace)}
            with patch.object(ENV, "ROOT", workspace / "workspaces/agents/sample/emulebb-rust"), \
                    patch.object(ENV, "TOOLCHAIN", config), \
                    patch("rust_quality_gate.require_workspace_root_env", return_value=workspace), \
                    patch.object(ENV, "input_state", return_value={"status": "matching"}) as inspect:
                self.assertEqual(set(ENV.report_inputs(env, names)), set(names))
                self.assertEqual(inspect.call_args_list,
                                 [call(workspace.resolve() / "repos/third_party" / name, "1" * 40)
                                  for name in names])

    def test_release_documents_are_preflighted_before_packaging_and_downloaded_before_assembly(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
        prepare = workflow["jobs"]["prepare"]["steps"]
        source = next(step for step in prepare if step.get("with", {}).get("path") == ".ci/candidate")
        self.assertEqual(source["with"]["fetch-depth"], 0)
        generate = next(step for step in prepare if "nightly_release.py release-docs" in step.get("run", ""))
        self.assertIn('--source-sha "$SOURCE_SHA"', generate["run"])
        self.assertEqual(generate["env"]["SOURCE_SHA"], "${{ steps.source.outputs.sha }}")
        upload = next(step for step in prepare if step.get("with", {}).get("name") == "emulebb-rust-release-documents")
        self.assertLess(prepare.index(generate), prepare.index(upload))
        assembly = workflow["jobs"]["assemble-candidate"]["steps"]
        download = next(step for step in assembly if step.get("with", {}).get("name") == "emulebb-rust-release-documents")
        checksum = next(step for step in assembly if "assemble-emulebb-rust-release-ci" in step.get("run", ""))
        self.assertLess(assembly.index(download), assembly.index(checksum))
        self.assertFalse(any('cp "emulebb-tooling/docs/' in step.get("run", "") for step in assembly))

    def test_android_ci_uses_both_local_abis_and_immutable_orchestration(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/optional-platforms.yml").read_text())
        android = workflow["jobs"]["build-android"]
        self.assertEqual(set(android["strategy"]["matrix"]["abi"]), {"arm64-v8a", "x86_64"})
        self.assertFalse(android["strategy"]["fail-fast"])
        self.assertRegex(workflow["env"]["EMULEBB_ANDROID_BUILD_REF"], r"^[0-9a-f]{40}$")
        checkout = next(step for step in android["steps"]
                        if step.get("with", {}).get("repository") == "emulebb/emulebb-build")
        self.assertEqual(checkout["with"]["ref"], "${{ env.EMULEBB_ANDROID_BUILD_REF }}")
        compile_step = next(step for step in android["steps"]
                            if "validate-rust-android-ci" in step.get("run", ""))
        self.assertIn("--abi ${{ matrix.abi }}", compile_step["run"])
        self.assertIn("--use-ci-image-mirrors", compile_step["run"].split())
        self.assertEqual(compile_step["working-directory"], checkout["with"]["path"])
        self.assertIn('mkdir -p "$CARGO_TARGET_DIR"', compile_step["run"])
        self.assertEqual(compile_step["env"]["EMULEBB_WORKSPACE_OUTPUT_ROOT"],
                         "${{ runner.temp }}/emulebb-rust-out")
        self.assertIn("build-android", workflow["jobs"]["optional-platform-ci"]["needs"])

    def test_source_contracts_and_release_use_the_same_pinned_preflight_environment(self):
        requirements = "tools/requirements-release-preflight.txt"
        lines = (ROOT / requirements).read_text(encoding="utf-8").splitlines()
        self.assertIn("-r requirements-ci.txt", lines)
        for dependency in ("pydantic", "click", "psutil", "pytest"):
            self.assertEqual(sum(line.startswith(dependency + "==") for line in lines), 1)
        for filename, job in (("release.yml", "verify-source"), ("ci-contracts.yml", "contracts")):
            with self.subTest(filename=filename):
                workflow = yaml.safe_load((ROOT / ".github/workflows" / filename).read_bytes())
                steps = workflow["jobs"][job]["steps"]
                checks = [index for index, step in enumerate(steps)
                          if "tools/check_rust_client_policy.py" in step.get("run", "")]
                self.assertEqual(len(checks), 1, "Preflight must check production feature policy once")
                self.assertTrue(any(step.get("run") == f"python -m pip install -r {requirements}"
                                    and "if" not in step and not step.get("continue-on-error")
                                    for step in steps[:checks[0]]),
                                "Fresh runners must install the canonical policy and validator dependencies first")

    def test_minimal_builder_installs_include_the_preflight_lock_dependencies(self):
        # The CLI imports psutil lazily when claiming the workspace lock.
        pins = (ROOT / "tools/requirements-release-preflight.txt").read_text(encoding="utf-8").splitlines()
        required = {pin for pin in pins if pin.startswith(("click==", "pydantic==", "psutil=="))}
        self.assertEqual(len(required), 3)
        checked = set()
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if "click==" in line or "pydantic==" in line:
                    with self.subTest(workflow=path.name, install=line.strip()):
                        self.assertEqual(required.difference(line.split()), set())
                    checked.add(path.name)
        self.assertTrue({"release.yml", "ci.yml", "optional-platforms.yml"}.issubset(checked))

    def test_release_packaging_declares_workspace_root_for_webui_builds(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text())
        for job in ("native-package", "musl-package"):
            with self.subTest(job=job):
                self.assertEqual(workflow["jobs"][job].get("env", {}).get("EMULEBB_WORKSPACE_ROOT"),
                                 "${{ github.workspace }}")

    def test_version_mismatch_is_not_silently_accepted(self):
        with self.assertRaisesRegex(RuntimeError, "version mismatch"):
            ENV.require_version("fixture", "1.0", "2.0")

    def _report_for_scope(self, scope):
        rust = ENV.tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        packages = dict(line.split("==") for line in (ROOT / "tools/requirements-ci.txt").read_text().splitlines() if "==" in line)
        commands = []
        def version(command, pattern):
            commands.append(command)
            if command == ["cargo", "deny", "--version"]:
                return ENV.TOOLCHAIN["cargo_deny"]
            return {"rustc": rust, "go": ENV.TOOLCHAIN["go"], "cargo": rust}[command[0]]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(ENV, "command_version", side_effect=version), patch.object(ENV, "ensure_shellcheck", return_value=Path("fixture-shellcheck")) as shellcheck, patch.object(ENV, "node_versions", return_value={"node": ENV.TOOLCHAIN["node"], "npm": ENV.TOOLCHAIN["npm"]}), patch.object(ENV, "report_inputs", return_value={"fixture": {"status": "matching"}}), patch.object(ENV.platform, "python_version", return_value=ENV.TOOLCHAIN["python"]), patch.object(ENV.importlib.metadata, "version", side_effect=packages.__getitem__):
                report = ENV.environment_report({"EMULEBB_WORKSPACE_OUTPUT_ROOT": directory}, scope=scope)
                retained = json.loads((Path(directory) / "reports/ci-environment/latest.json").read_text())
                self.assertEqual(retained, report)
                return report, commands, shellcheck.call_count

    def test_quality_environment_never_downloads_or_executes_unrelated_tools(self):
        report, commands, downloads = self._report_for_scope("quality")
        self.assertEqual(commands, [["rustc", "--version"], ["cargo", "--version"]])
        self.assertEqual(downloads, 0)
        self.assertEqual(set(report["tools"]), {"python", "rust", "cargo", "node", "npm", "python_packages"})
        self.assertEqual(report["tools"]["cargo"], report["tools"]["rust"])
        self.assertEqual(report["scope"], "quality")
        self.assertIsNone(report["shellcheck"])
        self.assertEqual(report["inputs"]["fixture"]["status"], "matching")

    def test_unknown_environment_scope_cannot_silently_skip_tool_checks(self):
        with patch.object(ENV, "ensure_shellcheck") as download, patch.object(ENV, "command_version") as execute:
            with self.assertRaisesRegex(ValueError, "scope"):
                ENV.environment_report({}, scope="misspelled")
            download.assert_not_called()
            execute.assert_not_called()

    def test_preflight_requires_clean_hosted_source_and_both_native_inputs(self):
        rust = ENV.tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        packages = dict(line.split("==") for line in (ROOT / "tools/requirements-ci.txt").read_text().splitlines() if "==" in line)
        for fault in (None, "miniupnp", "pcpnatpmp", "source", "hosted-context"):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory:
                env = {"EMULEBB_WORKSPACE_OUTPUT_ROOT": directory, "GITHUB_ACTIONS": "true", "GITHUB_SHA": "a" * 40}
                inputs = {name: {"status": "matching", "observed": ENV.TOOLCHAIN["inputs"][name], "dirty": False}
                          for name in ("emulebb-miniupnp", "emulebb-libpcpnatpmp")}
                source = {"expected": "a" * 40, "observed": "a" * 40, "dirty": False, "status": "matching"}
                if fault in {"miniupnp", "pcpnatpmp"}:
                    inputs["emulebb-" + ("miniupnp" if fault == "miniupnp" else "libpcpnatpmp")]["status"] = "different"
                elif fault == "source":
                    source.update(observed="b" * 40, status="different")
                elif fault == "hosted-context":
                    env["GITHUB_ACTIONS"] = "false"
                with patch.object(ENV.platform, "python_version", return_value=ENV.TOOLCHAIN["python"]), \
                        patch.object(ENV, "command_version", return_value=rust), \
                        patch.object(ENV, "node_versions", return_value={"node":ENV.TOOLCHAIN["node"], "npm":ENV.TOOLCHAIN["npm"]}), \
                        patch.object(ENV.importlib.metadata, "version", side_effect=packages.__getitem__), \
                        patch.object(ENV, "report_inputs", return_value=inputs), \
                        patch.object(ENV, "input_state", return_value=source) as source_check:
                    if fault:
                        with self.assertRaisesRegex(RuntimeError, "CI preflight"):
                            ENV.environment_report(env, scope="quality", require_native_inputs=True)
                    else:
                        report = ENV.environment_report(env, scope="quality", require_native_inputs=True)
                        self.assertTrue(report["preflightInputsMatch"])
                    path = Path(directory) / "reports/ci-environment/latest.json"
                    if fault == "hosted-context":
                        source_check.assert_not_called()
                        self.assertFalse(path.exists())
                    else:
                        source_check.assert_called_once_with(ENV.ROOT, "a" * 40)
                        retained = json.loads(path.read_text())
                        self.assertEqual(retained["source"], source)
                        self.assertEqual(retained["preflightInputsMatch"], fault is None)

    def test_full_local_environment_keeps_all_tool_version_checks(self):
        report, commands, downloads = self._report_for_scope("full")
        self.assertEqual(commands, [["go", "version"], ["cargo", "deny", "--version"],
                                    ["rustc", "--version"], ["cargo", "--version"]])
        self.assertEqual(report["tools"]["cargo"], report["tools"]["rust"])
        self.assertEqual(downloads, 1)
        self.assertEqual(report["tools"]["go"], ENV.TOOLCHAIN["go"])
        self.assertEqual(report["tools"]["cargo_deny"], ENV.TOOLCHAIN["cargo_deny"])
        self.assertEqual(report["tools"]["shellcheck"], ENV.TOOLCHAIN["shellcheck"]["version"])
        self.assertEqual(report["tools"]["actionlint"], ENV.TOOLCHAIN["actionlint"])
        self.assertEqual(report["shellcheck"], "fixture-shellcheck")

    def _shellcheck_archive_fixture(self):
        stream = io.BytesIO()
        executable = "shellcheck.exe" if ENV.os.name == "nt" else "shellcheck"
        with zipfile.ZipFile(stream, "w") as archive:
            archive.writestr(executable, b"fixture binary, never executed")
        content = stream.getvalue()
        config = {"shellcheck": {"version": "0.11.0", "assets": {"windows-x86_64": ["fixture.zip", hashlib.sha256(content).hexdigest()]}}}
        return content, config

    def test_shellcheck_retries_transient_download_failure_then_verifies_bytes(self):
        for error in (TimeoutError("fixture"), ConnectionResetError("fixture"), urllib.error.HTTPError("https://fixture.invalid", 504, "fixture", None, None)):
            with self.subTest(error=type(error).__name__), tempfile.TemporaryDirectory() as directory:
                content, config = self._shellcheck_archive_fixture()
                with patch.object(ENV, "TOOLCHAIN", config), patch.object(ENV.platform, "system", return_value="Windows"), patch.object(ENV.platform, "machine", return_value="AMD64"), patch.object(ENV.urllib.request, "urlopen", side_effect=[error, io.BytesIO(content)]) as download, patch.object(ENV.time, "sleep") as sleep, patch.object(ENV, "command_version", return_value="0.11.0"):
                    target = ENV.ensure_shellcheck(Path(directory))
                    self.assertTrue(target.is_file())
                    self.assertEqual(download.call_count, 2)
                    sleep.assert_called_once_with(1)
                    self.assertEqual((Path(directory) / "cache/ci-tools/fixture.zip").read_bytes(), content)

    def test_shellcheck_download_retries_are_bounded_and_do_not_execute_partial_bytes(self):
        content, config = self._shellcheck_archive_fixture()
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(ENV, "TOOLCHAIN", config), patch.object(ENV.platform, "system", return_value="Windows"), patch.object(ENV.platform, "machine", return_value="AMD64"), patch.object(ENV.urllib.request, "urlopen", side_effect=TimeoutError("fixture")) as download, patch.object(ENV.time, "sleep") as sleep, patch.object(ENV, "command_version") as execute:
                with self.assertRaises(TimeoutError):
                    ENV.ensure_shellcheck(Path(directory))
                self.assertEqual(download.call_count, 3)
                self.assertEqual(sleep.call_args_list, [call(1), call(2)])
                execute.assert_not_called()
                self.assertEqual(list((Path(directory) / "cache/ci-tools").iterdir()), [])

    def test_shellcheck_retry_discards_bytes_from_an_interrupted_response(self):
        class InterruptedDownload(io.BytesIO):
            def read(self, size=-1):
                if self.tell():
                    raise ConnectionResetError("fixture interrupted after a partial write")
                return super().read(size)
        content, config = self._shellcheck_archive_fixture()
        responses = [InterruptedDownload(b"unverified partial content" * 10000), io.BytesIO(content)]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(ENV, "TOOLCHAIN", config), patch.object(ENV.platform, "system", return_value="Windows"), patch.object(ENV.platform, "machine", return_value="AMD64"), patch.object(ENV.urllib.request, "urlopen", side_effect=responses) as download, patch.object(ENV.time, "sleep"), patch.object(ENV, "command_version", return_value="0.11.0"):
                ENV.ensure_shellcheck(Path(directory))
                self.assertEqual(download.call_count, 2)
                self.assertEqual((Path(directory) / "cache/ci-tools/fixture.zip").read_bytes(), content)

    def test_shellcheck_permanent_download_error_and_bad_hash_are_not_retried(self):
        content, config = self._shellcheck_archive_fixture()
        for failure in ("not-found", "bad-hash"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                error = urllib.error.HTTPError("https://fixture.invalid", 404, "fixture", None, None)
                with patch.object(ENV, "TOOLCHAIN", config), patch.object(ENV.platform, "system", return_value="Windows"), patch.object(ENV.platform, "machine", return_value="AMD64"), patch.object(ENV.urllib.request, "urlopen", side_effect=error if failure == "not-found" else None, return_value=io.BytesIO(b"unverified fixture")) as download, patch.object(ENV.time, "sleep") as sleep, patch.object(ENV, "command_version") as execute:
                    with self.assertRaises(urllib.error.HTTPError if failure == "not-found" else RuntimeError):
                        ENV.ensure_shellcheck(Path(directory))
                    download.assert_called_once()
                    sleep.assert_not_called()
                    execute.assert_not_called()
                    self.assertEqual(list((Path(directory) / "cache/ci-tools").iterdir()), [])

    def test_workflow_lint_always_passes_an_explicit_shellcheck(self):
        with patch.object(ENV, "command_version", return_value=ENV.TOOLCHAIN["go"]), patch.object(ENV, "ensure_shellcheck", return_value=Path("fixture-shellcheck")):
            command = ENV.prepare_command(["go", "run", "fixture-actionlint"], {"EMULEBB_WORKSPACE_OUTPUT_ROOT": "fixture-output"})
            self.assertEqual(command[-1], "-shellcheck=fixture-shellcheck")

    def test_corrupted_cached_archive_is_rejected_before_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            cache = output / "cache" / "ci-tools"
            cache.mkdir(parents=True)
            (cache / "fixture.zip").write_bytes(b"corrupted fixture")
            config = {"shellcheck": {"version": "0.11.0", "assets": {"windows-x86_64": ["fixture.zip", "0" * 64]}}}
            with patch.object(ENV, "TOOLCHAIN", config), patch.object(ENV.platform, "system", return_value="Windows"), patch.object(ENV.platform, "machine", return_value="AMD64"), patch.object(ENV, "command_version") as execute:
                with self.assertRaisesRegex(RuntimeError, "checksum mismatch"):
                    ENV.ensure_shellcheck(output)
                execute.assert_not_called()

    def test_archive_members_are_read_without_extracting_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / "fixture.zip"
            escaped = f"{Path(directory).name}-outside.txt"
            with zipfile.ZipFile(archive, "w") as source:
                source.writestr(f"../{escaped}", "unrelated fixture")
                source.writestr("release/shellcheck.exe", b"expected fixture binary")
            self.assertEqual(ENV.archive_binary(archive, "shellcheck.exe"), b"expected fixture binary")
            self.assertFalse((Path(directory).parent / escaped).exists())

    def test_contract_override_is_fingerprinted_and_differences_are_visible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            contract = root / "fixture.yaml"
            contract.write_bytes(b"synthetic contract")
            config = {"inputs": {"emulebb-tooling": "1" * 40}, "openapi_sha256": hashlib.sha256(contract.read_bytes()).hexdigest()}
            with patch.object(ENV, "TOOLCHAIN", config), patch("rust_quality_gate.require_workspace_root_env", return_value=root):
                env = {"EMULEBB_REST_OPENAPI_CONTRACT_PATH": str(contract)}
                result = ENV.report_inputs(env, ("emulebb-tooling",))["REST-API-OPENAPI.yaml"]
                self.assertTrue(result["override"])
                self.assertEqual(result["status"], "matching")
                contract.write_bytes(b"changed synthetic contract")
                self.assertEqual(ENV.report_inputs(env, ("emulebb-tooling",))["REST-API-OPENAPI.yaml"]["status"], "different")

    def test_setup_versions_match_the_declared_toolchain(self):
        builder_jobs = {
            "ci.yml": {"build-musl": (".ci/emulebb-build",)},
            "nightly.yml": {"apk-diagnostic": (".ci/emulebb-build",)},
            "optional-platforms.yml": {"build-android": (".ci/emulebb-build",)},
            "release.yml": {
                "native-package": (".ci/emulebb-build",),
                "optional-windows-x86-package": (".ci/emulebb-build",),
                "optional-macos-package": (".ci/emulebb-build",),
                "musl-package": (".ci/emulebb-build",),
                "native-nas-package": (".ci/nas-builder",),
                "android-package": (".ci/emulebb-build",),
                "android-apk-package": (".ci/emulebb-build",),
                "android-apk-qualification": (".ci/emulebb-build",),
                "android-apk-profile-upgrade": (".ci/emulebb-build",),
                "assemble-android-api28-candidate": (".ci/emulebb-build",),
                "image-candidate": (".ci/emulebb-build",),
                "image-native-validation": (".ci/emulebb-build",),
                "assemble-candidate": ("emulebb-build", "emulebb-oci-build", "emulebb-apk-build"),
                "seal-distributions": ("emulebb-build",),
            },
        }
        for path in (ROOT / ".github/workflows").glob("*.yml"):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for variable, name in (("MINIUPNP_REF", "emulebb-miniupnp"), ("PCPNATPMP_REF", "emulebb-libpcpnatpmp")):
                if variable in workflow.get("env", {}):
                    self.assertEqual(workflow["env"][variable], ENV.TOOLCHAIN["inputs"][name])
            for job_name, job in workflow["jobs"].items():
                builder_paths = builder_jobs.get(path.name, {}).get(job_name, ())
                label = f"{path.name}: {job_name}"
                builder_checkouts = set()
                selected_version_files = []
                for step in job.get("steps", []):
                    action = step.get("uses", "")
                    inputs = step.get("with", {})
                    if action.startswith("actions/checkout@") and inputs.get("repository") == "emulebb/emulebb-build":
                        builder_checkouts.add(inputs.get("path"))
                    if action.startswith("actions/setup-python@"):
                        if not builder_paths:
                            self.assertNotIn("python-version-file", inputs, label)
                            self.assertEqual(str(inputs["python-version"]), ENV.TOOLCHAIN["python"], label)
                        else:
                            self.assertNotIn("python-version", inputs, label)
                            version_file = inputs["python-version-file"]
                            self.assertIn(version_file, {f"{checkout}/.python-version" for checkout in builder_checkouts}, label)
                            selected_version_files.append(version_file)
                    if action.startswith("actions/setup-go@"):
                        self.assertEqual(str(inputs["go-version"]), ENV.TOOLCHAIN["go"], str(path))
                    if action.startswith("actions/setup-node@"):
                        self.assertEqual(str(inputs["node-version"]), ENV.TOOLCHAIN["node"], str(path))
                        self.assertTrue(any(step.get("run") == f"npm install --global npm@{ENV.TOOLCHAIN['npm']}" for step in job["steps"]))
                    if action.startswith("taiki-e/install-action@"):
                        self.assertEqual(inputs["tool"], f"cargo-deny@{ENV.TOOLCHAIN['cargo_deny']}")
                self.assertEqual(selected_version_files, [f"{checkout}/.python-version" for checkout in builder_paths], label)

    def test_conformance_inputs_match_the_workflow_checkouts(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        shared_pins = {
            "emulebb-build-tests": "EMULEBB_BUILD_TESTS_REF",
            "emulebb-tooling": "EMULEBB_TOOLING_REF",
        }
        selected = {}
        for step in workflow["jobs"]["rest-openapi"]["steps"]:
            inputs = step.get("with", {})
            name = inputs.get("repository", "").removeprefix("emulebb/")
            if name in shared_pins:
                variable = shared_pins[name]
                self.assertEqual(inputs["ref"], f"${{{{ env.{variable} }}}}")
                selected[name] = workflow["env"][variable]
        self.assertEqual(selected, {name: ENV.TOOLCHAIN["inputs"][name] for name in shared_pins})

    def test_other_openapi_workflows_select_the_toolchain_contract(self):
        expected = ENV.TOOLCHAIN["inputs"]["emulebb-tooling"]
        for filename, variable in (
            ("release.yml", "EMULEBB_TOOLING_REF"),
            ("optional-platforms.yml", "EMULEBB_TOOLING_REF"),
            ("persistence-qualification.yml", "TOOLING_REF"),
        ):
            with self.subTest(workflow=filename):
                workflow = yaml.safe_load((ROOT / ".github/workflows" / filename).read_text(encoding="utf-8"))
                self.assertEqual(workflow["env"][variable], expected)
