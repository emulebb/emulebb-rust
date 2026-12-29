from __future__ import annotations

import importlib.util
import os
import sys
import tempfile
import unittest
import subprocess
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, patch
from pathlib import Path


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "webui_workspace.py"
SPEC = importlib.util.spec_from_file_location("webui_workspace", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
WEBUI_WORKSPACE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = WEBUI_WORKSPACE
SPEC.loader.exec_module(WEBUI_WORKSPACE)

TEST_SPEC = importlib.util.spec_from_file_location("webui_test_owner", SCRIPT_PATH.with_name("test_webui.py"))
WEBUI_TEST = importlib.util.module_from_spec(TEST_SPEC)
TEST_SPEC.loader.exec_module(WEBUI_TEST)


class TestWebUiExecutionModes(unittest.TestCase):
    def exercise(self, arguments, *, failure=None, platform="win32", system_dependencies_ready=False):
        workspace = SimpleNamespace(run_environment=lambda: nullcontext(SimpleNamespace(dist=Path("synthetic-dist"))))
        pinned = Mock()
        with patch.dict(sys.modules, {"ci_environment": SimpleNamespace(prepare_command=pinned)}), \
                patch.dict(os.environ, {"EMULEBB_WEBUI_SYSTEM_DEPS_READY": "1" if system_dependencies_ready else "0"}), \
                patch.object(WEBUI_TEST.sys, "platform", platform), \
                patch.object(WEBUI_TEST, "npm_command", return_value="pinned-npm"), \
                patch.object(WEBUI_TEST, "prepare_webui_workspace", return_value=workspace) as stage, \
                patch.object(WEBUI_TEST, "run", side_effect=failure) as run, \
                patch.object(WEBUI_TEST, "install_webui_dependencies",
                             side_effect=lambda npm, staged: run([npm, "install-locked"], staged)):
            if failure:
                with self.assertRaises(subprocess.CalledProcessError):
                    WEBUI_TEST.main(arguments)
            else:
                self.assertEqual(WEBUI_TEST.main(arguments), 0)
        return pinned, stage, [call.args[0] for call in run.call_args_list]

    def test_default_keeps_complete_test_browser_and_build_sequence(self):
        for platform in ("win32", "linux", "darwin"):
            with self.subTest(platform=platform):
                pinned, stage, commands = self.exercise([], platform=platform)
                pinned.assert_not_called()
                stage.assert_called_once_with("webui-test")
                dependencies = ["--with-deps"] if platform == "linux" else []
                self.assertEqual(commands, [
                    ["pinned-npm", "install-locked"],
                    ["pinned-npm", "run", "test:unit"],
                    ["pinned-npm", "exec", "--", "playwright", "install", *dependencies, "chromium", "webkit"],
                    ["pinned-npm", "run", "test:e2e"],
                    ["pinned-npm", "run", "build", "--", "--outDir", "synthetic-dist", "--emptyOutDir"],
                ])

    def test_linux_system_dependency_setup_is_separate_from_browser_tests(self):
        _, _, setup = self.exercise(["--install-system-deps"], platform="linux")
        self.assertEqual(setup, [
            ["pinned-npm", "install-locked"],
            ["pinned-npm", "exec", "--", "playwright", "install-deps", "chromium", "webkit"],
        ])
        _, _, commands = self.exercise([], platform="linux", system_dependencies_ready=True)
        self.assertEqual(commands[2], ["pinned-npm", "exec", "--", "playwright", "install", "chromium", "webkit"])

    def test_failed_browser_dependencies_prevent_browser_tests_and_build(self):
        for platform in ("win32", "linux"):
            with self.subTest(platform=platform):
                _, _, commands = self.exercise([], platform=platform,
                    failure=[None, None, subprocess.CalledProcessError(1, "synthetic-browser-install")])
                self.assertEqual(len(commands), 3)
                self.assertEqual(commands[-1][4], "install")

    def test_typecheck_only_uses_separate_stage_pins_and_locked_install(self):
        pinned, stage, commands = self.exercise(["--typecheck-only"])
        pinned.assert_called_once()
        self.assertEqual(pinned.call_args.args[0], [sys.executable, str(SCRIPT_PATH.with_name("test_webui.py"))])
        stage.assert_called_once_with("webui-typecheck")
        self.assertEqual(commands, [["pinned-npm", "install-locked"], ["pinned-npm", "run", "typecheck"]])

    def test_unit_only_runs_locked_type_and_unit_checks_without_browsers(self):
        pinned, stage, commands = self.exercise(["--unit-only"])
        pinned.assert_called_once()
        stage.assert_called_once_with("webui-unit")
        self.assertEqual(commands, [
            ["pinned-npm", "install-locked"],
            ["pinned-npm", "run", "typecheck"],
            ["pinned-npm", "run", "test:unit"],
        ])

    def test_failed_install_or_typecheck_cannot_execute_later_work(self):
        for failing in (0, 1):
            with self.subTest(failing=failing):
                failure = [None] * failing + [subprocess.CalledProcessError(1, "synthetic")]
                _, _, commands = self.exercise(["--typecheck-only"], failure=failure)
                self.assertEqual(len(commands), failing + 1)

    def test_tool_mismatch_fails_before_staging_or_install(self):
        with patch.dict(sys.modules, {"ci_environment": SimpleNamespace(
                prepare_command=Mock(side_effect=RuntimeError("pinned tool mismatch")))}), \
                patch.object(WEBUI_TEST, "prepare_webui_workspace") as stage, \
                patch.object(WEBUI_TEST, "run") as run:
            with self.assertRaisesRegex(RuntimeError, "pinned tool mismatch"):
                WEBUI_TEST.main(["--typecheck-only"])
        stage.assert_not_called()
        run.assert_not_called()


class TestWebUiWorkspace(unittest.TestCase):
    def test_install_retries_only_missing_native_typescript_with_a_fresh_cache(self):
        install = ["pinned-npm", "ci", "--ignore-scripts", "--include=optional"]
        probe = ["node", "node_modules/typescript/lib/tsc.js", "--version"]
        optional_missing = "Error: Unable to resolve @typescript/typescript-darwin-x64. Missing package\n"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / "cache"
            cache.mkdir()
            workspace = WEBUI_WORKSPACE.WebUiWorkspace(root, root / "dist", {"NPM_CONFIG_CACHE": str(cache)}, root)
            for first_error, last_error in [(optional_missing, ""), (optional_missing, optional_missing),
                                            ("Error: compiler failed\n", None)]:
                with self.subTest(first_error=first_error, last_error=last_error):
                    first = subprocess.CompletedProcess(probe, 1, "", first_error)
                    responses = [None, first]
                    if last_error is not None:
                        responses += [None, subprocess.CompletedProcess(probe, bool(last_error), "7.0.2", last_error)]
                    with patch.object(WEBUI_WORKSPACE.subprocess, "run", side_effect=responses) as run, \
                            patch("builtins.print"):
                        if last_error == "":
                            WEBUI_WORKSPACE.install_webui_dependencies("pinned-npm", workspace)
                        else:
                            with self.assertRaises(subprocess.CalledProcessError):
                                WEBUI_WORKSPACE.install_webui_dependencies("pinned-npm", workspace)
                    commands = [call.args[0] for call in run.call_args_list]
                    self.assertEqual(commands[:2], [install, probe])
                    self.assertEqual(len(commands), 2 if last_error is None else 4)
                    if last_error is not None:
                        self.assertEqual(commands[2][:-1], [*install, "--cache"])
                        self.assertEqual(Path(commands[2][-1]).parent, cache)

    def test_child_environment_drops_only_inherited_exec_call_without_mutating_parent(self) -> None:
        inherited = {
            "npm_config_call": "outer command", "NPM_CONFIG_CALL": "outer command",
            "NpM_CoNfIg_CaLl": "outer command", "npm_config_cache": "synthetic-cache",
            "npm_config_proxy": "https://proxy.example.invalid", "NPM_TOKEN": "synthetic-private-token",
            "EMULEBB_WORKSPACE_ROOT": "synthetic-workspace", "EMULEBB_WORKSPACE_OUTPUT_ROOT": "synthetic-output",
            "EMULEBB_SYNTHETIC_SETTING": "keep", "CARGO_TARGET_DIR": "synthetic-target", "X_LOCAL_IP": "192.0.2.1",
        }
        before = dict(inherited)
        child = WEBUI_WORKSPACE.npm_child_environment(inherited)
        self.assertEqual(inherited, before)
        self.assertIsNot(child, inherited)
        self.assertFalse(any(name.casefold() == "npm_config_call" for name in child))
        for name, value in before.items():
            if name.casefold() != "npm_config_call":
                self.assertEqual(child[name], value)

    def test_stages_source_and_generated_outputs_below_output_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_root = Path(temp_dir)
            workspace_root = temp_root / "workspace"
            repo_root = workspace_root / "repos" / "emulebb-rust"
            webui_root = repo_root / "webui"
            output_root = temp_root / "output"
            webui_root.mkdir(parents=True)
            (webui_root / "package.json").write_text("{}\n", encoding="utf-8")
            fixture = repo_root / WEBUI_WORKSPACE.SETTINGS_FIXTURE
            fixture.parent.mkdir(parents=True)
            fixture.write_text('{"name":"settings"}\n', encoding="utf-8")
            for name in WEBUI_WORKSPACE.GENERATED_DIRECTORY_NAMES:
                generated = webui_root / name
                generated.mkdir()
                (generated / "generated.txt").write_text("generated\n", encoding="utf-8")

            original_root = WEBUI_WORKSPACE.ROOT
            original_webui_root = WEBUI_WORKSPACE.WEBUI_ROOT
            WEBUI_WORKSPACE.ROOT = repo_root
            WEBUI_WORKSPACE.WEBUI_ROOT = webui_root
            try:
                staged = WEBUI_WORKSPACE.prepare_webui_workspace(
                    "webui-test",
                    {
                        "EMULEBB_WORKSPACE_ROOT": str(workspace_root),
                        "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(output_root),
                        "npm_config_call": "synthetic outer command",
                    },
                )
            finally:
                WEBUI_WORKSPACE.ROOT = original_root
                WEBUI_WORKSPACE.WEBUI_ROOT = original_webui_root

            # Staging resolves the output root, including drive-letter case on
            # Windows and symlinked temporary roots on macOS.
            output_root = output_root.resolve(strict=True)
            self.assertEqual(staged.source, output_root / "builds" / "rust" / "webui-test-source" / "webui")
            self.assertNotIn("npm_config_call", staged.env)
            self.assertEqual(staged.dist, output_root / "builds" / "rust" / "webui-test-dist")
            self.assertTrue((staged.source / "package.json").is_file())
            self.assertEqual(
                (staged.source.parent / WEBUI_WORKSPACE.SETTINGS_FIXTURE).read_bytes(),
                fixture.read_bytes(),
            )
            for name in WEBUI_WORKSPACE.GENERATED_DIRECTORY_NAMES:
                self.assertFalse((staged.source / name).exists())
            self.assertEqual(staged.env["NPM_CONFIG_CACHE"], str(output_root / "cache" / "npm"))
            self.assertEqual(staged.env["PYTHONPYCACHEPREFIX"], str(output_root / "cache" / "pycache"))
            self.assertEqual(
                staged.env["PLAYWRIGHT_BROWSERS_PATH"],
                str(output_root / "cache" / "ms-playwright"),
            )
            with self.assertRaises(InterruptedError), staged.run_environment() as run:
                scratch = Path(run.env["TEMP"])
                self.assertEqual(scratch.parent, staged.source.parent)
                for variable in ("TMP", "TMPDIR"):
                    self.assertEqual(run.env[variable], str(scratch))
                (scratch / "test.log").touch()
                raise InterruptedError
            self.assertFalse(scratch.exists())
            self.assertFalse((output_root / "cache/tmp").exists())
            self.assertEqual(
                staged.env["PYTHONPYCACHEPREFIX"],
                str(output_root / "cache" / "pycache"),
            )

    def test_rejects_output_root_inside_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            workspace_root = Path(temp_dir) / "workspace"
            repo_root = workspace_root / "repos" / "emulebb-rust"
            webui_root = repo_root / "webui"
            webui_root.mkdir(parents=True)

            original_root = WEBUI_WORKSPACE.ROOT
            original_webui_root = WEBUI_WORKSPACE.WEBUI_ROOT
            WEBUI_WORKSPACE.ROOT = repo_root
            WEBUI_WORKSPACE.WEBUI_ROOT = webui_root
            try:
                with self.assertRaises(SystemExit):
                    WEBUI_WORKSPACE.prepare_webui_workspace(
                        "webui-test",
                        {
                            "EMULEBB_WORKSPACE_ROOT": str(workspace_root),
                            "EMULEBB_WORKSPACE_OUTPUT_ROOT": str(workspace_root / "output"),
                        },
                    )
            finally:
                WEBUI_WORKSPACE.ROOT = original_root
                WEBUI_WORKSPACE.WEBUI_ROOT = original_webui_root

    def test_explicit_output_stages_the_same_source_and_settings_without_workspace_variables(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir).resolve()
            managed = root / "workspace"
            source = managed / "repo"
            webui = source / "webui"
            webui.mkdir(parents=True)
            (webui / "package-lock.json").write_text("{}\n", encoding="utf-8")
            fixture = source / WEBUI_WORKSPACE.SETTINGS_FIXTURE
            fixture.parent.mkdir(parents=True)
            fixture.write_text("{}\n", encoding="utf-8")
            inherited = {"npm_config_call": "outer", "OTHER": "retained"}
            with patch.object(WEBUI_WORKSPACE, "ROOT", source), patch.object(WEBUI_WORKSPACE, "WEBUI_ROOT", webui):
                selected = WEBUI_WORKSPACE.prepare_webui_workspace_at("webui-build", root / "output", inherited)
                with self.assertRaisesRegex(SystemExit, "overlaps WebUI working path"):
                    WEBUI_WORKSPACE.prepare_webui_workspace_at("webui-build", source / "in-tree", inherited)
                with self.assertRaisesRegex(SystemExit, "overlaps WebUI working path"):
                    WEBUI_WORKSPACE.prepare_webui_workspace_at("webui-build", root, inherited)
                with self.assertRaisesRegex(SystemExit, "overlaps WebUI working path"):
                    WEBUI_WORKSPACE.prepare_webui_workspace_at(
                        "webui-build", managed / "sibling-repo",
                        {**inherited, "EMULEBB_WORKSPACE_ROOT": str(managed)},
                    )
            self.assertEqual((selected.source / "package-lock.json").read_bytes(), (webui / "package-lock.json").read_bytes())
            self.assertEqual((selected.source.parent / WEBUI_WORKSPACE.SETTINGS_FIXTURE).read_bytes(), fixture.read_bytes())
            self.assertEqual(selected.env["OTHER"], "retained")
            self.assertNotIn("npm_config_call", selected.env)
            self.assertEqual(inherited, {"npm_config_call": "outer", "OTHER": "retained"})

    def test_stage_destination_must_be_below_output_root(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_root = Path(temp_dir)
            output_root = temp_root / "output"
            allowed = WEBUI_WORKSPACE.require_output_path(output_root / "tools" / "webui", output_root, "stage")
            self.assertEqual(allowed, (output_root / "tools" / "webui").resolve())
            with self.assertRaises(SystemExit):
                WEBUI_WORKSPACE.require_output_path(temp_root / "elsewhere", output_root, "stage")
            with self.assertRaises(SystemExit):
                WEBUI_WORKSPACE.require_output_path(output_root, output_root, "stage")

    def test_stage_destination_cannot_overlap_working_paths(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output_root = Path(temp_dir) / "output"
            source = output_root / "builds" / "rust" / "webui-build-source"
            dist = output_root / "builds" / "rust" / "webui-build-dist"
            WEBUI_WORKSPACE.assert_paths_do_not_overlap(
                output_root / "tools" / "emulebb-rust" / "webui",
                (source, dist),
                "stage",
            )
            with self.assertRaises(SystemExit):
                WEBUI_WORKSPACE.assert_paths_do_not_overlap(
                    output_root / "builds",
                    (source, dist),
                    "stage",
                )


if __name__ == "__main__":
    unittest.main()
