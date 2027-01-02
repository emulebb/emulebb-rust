from __future__ import annotations

from functools import partial
import importlib.util
import re
import unittest
from pathlib import Path
from unittest.mock import patch

import yaml


CHECKER_PATH = Path(__file__).resolve().parents[1] / "check_rust_client_policy.py"
SPEC = importlib.util.spec_from_file_location("check_rust_client_policy", CHECKER_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)
dump_workflow = partial(yaml.dump, Dumper=getattr(yaml, "CSafeDumper", yaml.SafeDumper))


class TestWorkflowParsing(unittest.TestCase):
    def test_workflow_values_match_portable_safe_yaml(self) -> None:
        paths = sorted((CHECKER.ROOT / ".github/workflows").glob("*.y*ml"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(workflow=path.name):
                source = path.read_bytes()
                parsed = CHECKER.load_workflow_yaml(source)
                self.assertEqual(parsed, yaml.safe_load(source))
                self.assertEqual(CHECKER.load_workflow_yaml(dump_workflow(parsed)), parsed)

    def test_nonstandard_tags_remain_unsupported(self) -> None:
        with self.assertRaises(yaml.constructor.ConstructorError):
            CHECKER.load_workflow_yaml("jobs: !unsupported {}")


class TestBehaviorAuthority(unittest.TestCase):
    def test_accepts_stock_wire_and_mfc_operational_authority(self) -> None:
        policy = {"behavior_authority": dict(CHECKER.EXPECTED_BEHAVIOR_AUTHORITY)}

        self.assertEqual(CHECKER.check_behavior_authority(policy), [])

    def test_rejects_missing_or_changed_authority(self) -> None:
        policy = {
            "behavior_authority": {
                **CHECKER.EXPECTED_BEHAVIOR_AUTHORITY,
                "operational_limits": "stock-community-emule",
                "extra": "unsupported",
            }
        }
        del policy["behavior_authority"]["io_behavior"]

        errors = CHECKER.check_behavior_authority(policy)

        self.assertTrue(any("operational_limits" in error for error in errors))
        self.assertTrue(any("io_behavior" in error for error in errors))
        self.assertTrue(any("unsupported fields: extra" in error for error in errors))


class TestMaintainabilityAdvisories(unittest.TestCase):
    def test_toolchain_covers_the_exact_bsd_compiler_at_the_workspace_minimum(self) -> None:
        matches = CHECKER.toolchain_versions_match
        self.assertTrue(matches("1.98.1", "1.98", "1.98.1"))
        self.assertTrue(matches("1.101.0", "1.98", "1.98.1"))
        self.assertFalse(matches("stable", "1.98", "1.98.1"))
        self.assertFalse(matches("1.98.0", "1.98", "1.98.1"))
        self.assertFalse(matches("1.101.0", "1.101", "1.98.1"))
        self.assertFalse(matches("1.101.0", "1.98", "1.98"))
        self.assertFalse(matches("1.101.0", "1.98", ""))

    def test_test_path_classification_covers_supported_layouts(self) -> None:
        self.assertTrue(CHECKER.is_test_path("crates/example/tests/scenario.rs"))
        self.assertTrue(CHECKER.is_test_path("crates/example/src/tests.rs"))
        self.assertTrue(CHECKER.is_test_path("crates/example/src/codec_tests.rs"))
        self.assertFalse(CHECKER.is_test_path("crates/example/src/codec.rs"))

    def test_inline_test_module_counts_only_braced_inline_modules(self) -> None:
        text = """\
fn production() {}

#[cfg(test)]
mod external_tests;

#[cfg(test)]
mod tests {
    #[test]
    fn works() {
        assert!(true);
    }
}
"""
        self.assertEqual(CHECKER.inline_test_module_line_counts(text), [7])

    def test_ranked_advisories_are_non_mutating_and_limited(self) -> None:
        files = [(f"src/file_{index}.rs", index) for index in range(10)]
        advisories = CHECKER.ranked_file_advisories("production", files)
        self.assertEqual(len(advisories), CHECKER.LARGEST_FILES_REPORTED_PER_KIND)
        self.assertIn("src/file_9.rs (9 lines)", advisories[0])

    def test_changed_files_are_prioritized_and_limited(self) -> None:
        files = [(f"src/file_{index}.rs", index) for index in range(25)]
        changed = {path for path, _ in files}
        advisories = CHECKER.changed_file_advisories("production", files, changed)
        self.assertEqual(len(advisories), CHECKER.CHANGED_FILES_REPORTED)
        self.assertIn("changed production file: src/file_24.rs", advisories[0])


class TestUnsafeBoundaries(unittest.TestCase):
    def test_new_libraries_and_programs_require_the_guard(self) -> None:
        for target in ("src/lib.rs", "src/main.rs", "src/bin/run.rs", "src/bin/run/main.rs", "build.rs"):
            with self.subTest(target=target):
                self.assertTrue(CHECKER.requires_unsafe_guard(f"crates/example/{target}"))

    def test_a_native_library_does_not_exempt_its_other_targets(self) -> None:
        self.assertFalse(CHECKER.requires_unsafe_guard(r"crates\emulebb-ed2k\src\lib.rs"))
        self.assertTrue(CHECKER.requires_unsafe_guard("crates/emulebb-ed2k/build.rs"))
        self.assertTrue(CHECKER.requires_unsafe_guard("crates/emulebb-ed2k/src/bin/probe.rs"))
        self.assertFalse(CHECKER.requires_unsafe_guard("crates/emulebb-ed2k/src/bin/probe/parse.rs"))
        self.assertFalse(CHECKER.requires_unsafe_guard("crates/emulebb-index/tests/fixture.rs"))

    def test_compiler_ban_must_be_active_at_the_crate_root(self) -> None:
        target = "crates/example/src/lib.rs"
        guard = "#![forbid(unsafe_code)]"
        expected = [f"{target} must start with {guard}"]
        with patch.object(CHECKER, "tracked_files", return_value=[target]):
            for source in ("pub fn ok() {}", f"// {guard}", "#![cfg_attr(test, forbid(unsafe_code))]"):
                with self.subTest(source=source), patch.object(Path, "read_text", return_value=source + "\n"):
                    self.assertEqual(CHECKER.check_lint_suppressions(), expected)
            with patch.object(Path, "read_text", return_value=f"{guard}\n\npub fn ok() {{}}\n"):
                self.assertEqual(CHECKER.check_lint_suppressions(), [])


class TestLintSuppressions(unittest.TestCase):
    def test_rejects_direct_and_conditional_broad_allows(self) -> None:
        self.assertTrue(CHECKER.contains_permanent_lint_allow("#[allow(dead_code)]"))
        self.assertTrue(
            CHECKER.contains_permanent_lint_allow(
                '#![cfg_attr(not(feature = "trace"), allow(dead_code, unused_imports))]'
            )
        )

    def test_accepts_reasoned_expectations_and_unrelated_allows(self) -> None:
        self.assertFalse(
            CHECKER.contains_permanent_lint_allow(
                '#[expect(dead_code, reason = "feature-disabled seam")]'
            )
        )
        self.assertFalse(CHECKER.contains_permanent_lint_allow("#[allow(non_snake_case)]"))


class TestCurrentOnlyMetadataSchema(unittest.TestCase):
    def test_forbids_retired_nat_settings_repair_bridge(self) -> None:
        self.assertEqual(
            CHECKER.FORBIDDEN_RUST_NATIVE_SURFACE["reset_legacy_nat_backend_order"],
            "retired NAT settings repair bridge",
        )

    def test_rejects_rust_side_schema_repair_patterns(self) -> None:
        errors = CHECKER.check_current_only_metadata_schema(
            {
                "crates/emulebb-metadata/src/store.rs": """
fn reset_schema(&mut self) {}
fn open() {
    self.reset_schema()?;
    tx.execute_batch("DROP TABLE old");
    tx.execute_batch("ALTER TABLE files ADD COLUMN old INTEGER");
}
""",
            }
        )

        self.assertGreaterEqual(len(errors), 4)
        self.assertTrue(any("reset helper" in error for error in errors))
        self.assertTrue(any("daemon upgrade path" in error for error in errors))
        self.assertTrue(any("ALTER TABLE" in error for error in errors))
        self.assertFalse(any("Python" in error for error in errors))

    def test_rejects_retired_recursive_schema_field(self) -> None:
        errors = CHECKER.check_current_only_metadata_schema(
            {
                "crates/emulebb-metadata/src/schema.sql": """
CREATE TABLE shared_directory_roots (
    id INTEGER PRIMARY KEY,
    recursive INTEGER NOT NULL DEFAULT 0
);
""",
            }
        )

        self.assertEqual(len(errors), 1)
        self.assertIn("shared_directory_roots.recursive", errors[0])

    def test_damage_fixtures_do_not_hide_production_schema_repairs(self) -> None:
        production = "crates/emulebb-metadata/src/store.rs"
        damage = 'conn.execute_batch("ALTER TABLE files ADD COLUMN obsolete INTEGER; DROP TRIGGER guard");'
        errors = CHECKER.check_current_only_metadata_schema(
            {
                "crates/emulebb-metadata/src/schema/tests.rs": damage,
                "crates/emulebb-metadata/src/tests/damaged_schema.rs": damage,
                r"crates\emulebb-metadata\src\schema_tests.rs": damage,
                production: 'conn.execute_batch("ALTER TABLE files ADD COLUMN obsolete INTEGER");',
            }
        )

        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith(production))
        self.assertIn("ALTER TABLE", errors[0])

    def test_accepts_current_schema_open_path(self) -> None:
        errors = CHECKER.check_current_only_metadata_schema(
            {
                "crates/emulebb-metadata/src/store.rs": """
fn ensure_schema(&mut self) -> Result<()> {
    ensure!(stored_version == SCHEMA_VERSION, "not current");
    Ok(())
}
""",
                "crates/emulebb-metadata/src/schema.sql": """
CREATE TABLE shared_directory_roots (
    id INTEGER PRIMARY KEY,
    path_id INTEGER NOT NULL
);
""",
            }
        )

        self.assertEqual(errors, [])


class TestActionPins(unittest.TestCase):
    def test_accepts_only_full_lowercase_commit_ids(self) -> None:
        self.assertTrue(CHECKER.action_ref_is_immutable("a" * 40))
        self.assertFalse(CHECKER.action_ref_is_immutable("v4"))
        self.assertFalse(CHECKER.action_ref_is_immutable("A" * 40))
        self.assertFalse(CHECKER.action_ref_is_immutable("a" * 39))


class TestPackageVersions(unittest.TestCase):
    def test_docker_version_must_match_cargo_and_precede_all_stages(self) -> None:
        version = "0.1.2"
        global_arg = f"ARG VERSION={version}\n"
        stages = "FROM example\nARG VERSION\nFROM example\nARG VERSION\n"
        for filename in ("Dockerfile", "Dockerfile.alpine"):
            self.assertEqual(CHECKER.check_docker_version(global_arg + stages, version, filename), [])
            for recipe in (stages, stages + global_arg, global_arg + stages + global_arg,
                           "ARG VERSION=0.1.0\n" + stages):
                with self.subTest(filename=filename, recipe=recipe):
                    error, = CHECKER.check_docker_version(recipe, version, filename)
                    self.assertIn(filename, error)
                    self.assertIn(version, error)

    def test_webui_version_checks_only_root_package(self) -> None:
        version = "0.1.2"
        manifest = {"version": version}
        lock = {"version": version, "packages": {"": manifest, "node_modules/example": {"version": "0.1.1"}}}
        check = CHECKER.check_webui_package_versions
        self.assertEqual(check(version, manifest, lock), [])
        for package, metadata, source in (
            ({"version": "0.1.1"}, lock, "webui/package.json"),
            (manifest, {**lock, "version": "0.1.1"}, "webui/package-lock.json"),
            (manifest, {**lock, "packages": {"": {"version": "0.1.1"}}}, "packages['']"),
            (manifest, {"version": version}, "packages['']"),
        ):
            with self.subTest(source=source):
                error, = check(version, package, metadata)
                self.assertIn(source, error)
                self.assertIn(version, error)


class TestSecurityPolicy(unittest.TestCase):
    def test_current_security_policy_has_private_intake_and_support_boundary(self) -> None:
        self.assertEqual(CHECKER.check_security_policy(), [])

    def test_rejects_public_or_ambiguous_security_intake(self) -> None:
        errors = CHECKER.check_security_policy("Report security bugs in an issue.\n")

        self.assertEqual(len(errors), 6)
        self.assertTrue(any("private vulnerability" in error for error in errors))
        self.assertTrue(any("response boundary" in error for error in errors))
        self.assertTrue(any("supported release" in error for error in errors))


class TestDependencyUpdateCoverage(unittest.TestCase):
    def test_current_dependabot_covers_every_dependency_authority(self) -> None:
        self.assertEqual(CHECKER.check_dependency_update_coverage(), [])

    def test_rejects_missing_ecosystem_directories(self) -> None:
        errors = CHECKER.check_dependency_update_coverage(
            "  - package-ecosystem: cargo\n    directory: /\n"
        )

        self.assertEqual(len(errors), 5)
        self.assertTrue(any("cargo dependencies in /fuzz" in error for error in errors))
        self.assertTrue(any("npm dependencies in /webui" in error for error in errors))
        self.assertTrue(any("docker dependencies" in error for error in errors))


class TestCodeScanningCi(unittest.TestCase):
    def test_current_workflow_scans_release_relevant_sources(self) -> None:
        self.assertEqual(CHECKER.check_code_scanning_ci(), [])

    def test_rejects_missing_languages_permissions_and_immutable_actions(self) -> None:
        workflow = """
schedule:
workflow_dispatch:
security-events: read
- language: rust
  build-mode: autobuild
uses: github/codeql-action/init@v4
uses: github/codeql-action/analyze@v4
"""

        errors = CHECKER.check_code_scanning_ci(workflow)

        self.assertEqual(len(errors), 9)
        self.assertTrue(any("security event upload permission" in error for error in errors))
        self.assertTrue(any("stable per-language check name" in error for error in errors))
        self.assertTrue(any("actions with build-mode none" in error for error in errors))
        self.assertTrue(any("rust with build-mode none" in error for error in errors))
        self.assertTrue(any("full commit SHA" in error for error in errors))

    def test_rejects_mixed_codeql_action_revisions(self) -> None:
        workflow = f"""
schedule:
workflow_dispatch:
security-events: write
name: CodeQL (${{{{ matrix.language }}}})
queries: security-extended
category: /language:${{{{ matrix.language }}}}
- language: actions
  build-mode: none
- language: javascript-typescript
  build-mode: none
- language: python
  build-mode: none
- language: rust
  build-mode: none
uses: github/codeql-action/init@{'a' * 40}
uses: github/codeql-action/analyze@{'b' * 40}
"""

        errors = CHECKER.check_code_scanning_ci(workflow)

        self.assertEqual(
            errors,
            [".github/workflows/codeql.yml must use one CodeQL action revision"],
        )


class TestWorkflowLintCi(unittest.TestCase):
    def test_current_ci_lints_workflows(self) -> None:
        self.assertEqual(CHECKER.check_workflow_lint_ci(), [])

    def test_accepts_immutable_workflow_tooling(self) -> None:
        workflow = f"""
workflow-lint:
  name: GitHub Actions workflow lint
  uses: actions/setup-go@{'a' * 40}
  go-version: "1.27.5"
  cache: false
  run: python tools/rust_quality_gate.py workflow-lint
"""

        self.assertEqual(CHECKER.check_workflow_lint_ci(workflow), [])

    def test_rejects_missing_job_and_mutable_tooling(self) -> None:
        workflow = """
uses: actions/setup-go@v7
run: go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.12
"""

        errors = CHECKER.check_workflow_lint_ci(workflow)

        self.assertEqual(len(errors), 6)
        self.assertTrue(any("workflow lint job" in error for error in errors))
        self.assertTrue(any("setup-go" in error for error in errors))
        self.assertTrue(any("actionlint" in error for error in errors))


class TestRequiredCiGates(unittest.TestCase):
    def test_expensive_jobs_cannot_start_before_workflow_lint(self) -> None:
        path = CHECKER.ROOT / ".github/workflows/ci.yml"
        ci = CHECKER.load_workflow_yaml(path.read_text(encoding="utf-8"))
        ci["jobs"]["quality"]["needs"] = "single-active-pr"
        errors = CHECKER.check_required_ci_gates(dump_workflow(ci))
        self.assertTrue(any("quality must wait for workflow-lint" in error for error in errors))

    def test_current_workflows_expose_stable_aggregate_checks(self) -> None:
        self.assertEqual(CHECKER.check_required_ci_gates(), [])

    def test_rejects_incomplete_aggregate_checks(self) -> None:
        errors = CHECKER.check_required_ci_gates("jobs: {}\n", "jobs: {}\n")

        self.assertGreater(len(errors), 20)
        self.assertTrue(any("single-active-PR job" in error for error in errors))
        self.assertTrue(any("workflow-lint fail-fast" in error for error in errors))
        self.assertTrue(any("complete CI aggregate dependency" in error for error in errors))
        self.assertTrue(any("complete CodeQL matrix dependency" in error for error in errors))

    def test_linux_build_cannot_be_omitted_from_aggregate(self) -> None:
        ci = (CHECKER.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        errors = CHECKER.check_required_ci_gates(ci.replace('"$BUILD_LINUX_RESULT"', '"success"'))
        self.assertTrue(any("Linux build result verification" in error for error in errors))

    def test_contract_checks_cannot_be_decoupled_from_the_selected_revisions(self) -> None:
        workflows = CHECKER.ROOT / ".github/workflows"
        for fault, expected in (
            ("missing-gate", "compilation must depend"), ("other-branch", "source contracts at the caller SHA"),
            ("forced-success", "read-only and unconditional"), ("write", "read-only and unconditional"),
            ("floating-pin", "release.yml validator"), ("unchecked-manual", "requested SHA"),
            ("rest-skipped", "check_rest_contract"), ("no-history", "release.yml validator"),
            ("missing-workspace", "hosted Harness workspace"),
            ("missing-validator-deps", "requirements-release-preflight.txt"),
            ("missing-profile-test", "pinned profile suite"), ("missing-pytest-config", "pinned profile suite"),
        ):
            with self.subTest(fault=fault):
                gates = CHECKER.load_workflow_yaml((workflows / "ci-preflight.yml").read_bytes())
                contracts = CHECKER.load_workflow_yaml((workflows / "ci-contracts.yml").read_bytes())
                steps = contracts["jobs"]["contracts"]["steps"]
                if fault == "missing-gate":
                    del gates["jobs"]["preflight"]["needs"]
                elif fault == "other-branch":
                    gates["jobs"]["contracts"]["with"]["expected_source_sha"] = "a" * 40
                elif fault == "forced-success":
                    steps[-1]["continue-on-error"] = True
                elif fault == "write":
                    contracts["permissions"]["contents"] = "write"
                elif fault == "floating-pin":
                    steps[-2]["with"]["ref"] = "main"
                elif fault == "unchecked-manual":
                    steps[0]["run"] = "true"
                elif fault == "rest-skipped":
                    steps.remove(next(step for step in steps if "check_rest_contract.py" in step.get("run", "")))
                elif fault == "no-history":
                    del steps[-2]["with"]["fetch-depth"]
                elif fault == "missing-workspace":
                    del contracts["jobs"]["contracts"]["env"]["EMULEBB_WORKSPACE_ROOT"]
                elif fault in ("missing-profile-test", "missing-pytest-config"):
                    files = next(step["with"] for step in steps
                                 if step.get("with", {}).get("repository") == "emulebb/emulebb-build-tests")
                    name = "/pyproject.toml" if fault == "missing-pytest-config" else "/tests/python/test_profile_import_job.py"
                    files["sparse-checkout"] = files["sparse-checkout"].replace(name, "")
                elif fault == "missing-validator-deps":
                    install = next(step for step in steps if "pip install" in step.get("run", ""))
                    install["run"] = "python -m pip install -r tools/requirements-ci.txt"
                errors = CHECKER.check_required_ci_gates(preflight_text=dump_workflow(gates),
                                                         contracts_text=dump_workflow(contracts))
                self.assertTrue(any(expected in error for error in errors), errors)

    def test_preflight_cannot_be_skipped_waived_or_bypassed_by_fanout(self) -> None:
        path = CHECKER.ROOT / ".github/workflows/ci.yml"
        preflight_path = CHECKER.ROOT / ".github/workflows/ci-preflight.yml"
        for fault in ("missing-needs", "always-fanout", "waived-check", "conditional-check", "late-lock", "missing-aggregate",
                      "wrong-pin", "dynamic-pin", "caller-input", "missing-optional-edge", "draft-protected-name"):
            with self.subTest(fault=fault):
                ci = CHECKER.load_workflow_yaml(path.read_text(encoding="utf-8"))
                preflight = CHECKER.load_workflow_yaml(preflight_path.read_text(encoding="utf-8"))
                jobs = ci["jobs"]
                if fault == "missing-needs":
                    jobs["build-test"]["needs"].remove("preflight")
                    expected = "explicit successful preflight"
                elif fault == "always-fanout":
                    jobs["build-musl"]["if"] = "${{ always() }}"
                    expected = "explicit successful preflight"
                elif fault in {"waived-check", "conditional-check"}:
                    clippy = next(step for step in preflight["jobs"]["preflight"]["steps"]
                                  if step.get("run") == "python tools/rust_quality_gate.py clippy")
                    clippy["continue-on-error" if fault == "waived-check" else "if"] = True
                    expected = "must not waive" if fault == "waived-check" else "unconditional source fences"
                elif fault == "late-lock":
                    steps = preflight["jobs"]["preflight"]["steps"]
                    lock = next(step for step in steps if step["name"] == "Verify locked workspace resolution before WebUI setup")
                    steps.remove(lock)
                    node = next(index for index, step in enumerate(steps) if step["name"] == "Set up Node.js")
                    steps.insert(node + 1, lock)
                    expected = "locked workspace before Node setup"
                elif fault == "missing-aggregate":
                    jobs["required-ci"]["steps"][0]["env"]["PREFLIGHT_RESULT"] = "success"
                    expected = "actual preflight result"
                elif fault in {"wrong-pin", "dynamic-pin"}:
                    checkout = next(step for step in preflight["jobs"]["preflight"]["steps"]
                                    if step.get("with", {}).get("repository") == "emulebb/emulebb-miniupnp")
                    checkout["with"]["ref"] = "b" * 40 if fault == "wrong-pin" else "${{ inputs.miniupnp_ref }}"
                    expected = "same literal native pins"
                elif fault == "caller-input":
                    jobs["preflight"]["with"] = {"miniupnp_ref": "b" * 40}
                    expected = "without passing checkout inputs"
                elif fault == "missing-optional-edge":
                    jobs["extra-platforms"]["needs"].remove("preflight")
                    expected = "Ready PR macOS and Android"
                else:
                    jobs["required-ci"]["name"] = "Required CI"
                    expected = "keep draft feedback out"
                errors = CHECKER.check_required_ci_gates(dump_workflow(ci), preflight_text=dump_workflow(preflight))
                self.assertTrue(any(expected in error for error in errors), errors)

    def test_android_failure_cannot_be_omitted_from_optional_outcomes(self) -> None:
        optional = (CHECKER.ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8")
        errors = CHECKER.check_required_ci_gates(optional_text=optional.replace('"$ANDROID_RESULT"', '"success"'))
        self.assertTrue(any("Android build result verification" in error for error in errors))

    def test_manual_macos_shutdown_cannot_replace_ordinary_platform_checks(self) -> None:
        optional = CHECKER.load_workflow_yaml((CHECKER.ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8"))
        jobs = optional["jobs"]
        jobs["macos-shutdown"]["if"] = "${{ inputs.lane == 'macos-shutdown' }}"
        jobs["change-scope"]["if"] = "${{ false }}"
        jobs["optional-platform-ci"]["if"] = "${{ false }}"
        errors = CHECKER.check_required_ci_gates(optional_text=dump_workflow(optional))
        self.assertTrue(any("one isolated native ARM64 job" in error for error in errors), errors)
        self.assertTrue(any("retain read-only trusted classification" in error for error in errors), errors)
        self.assertTrue(any("aggregate must always evaluate trusted classification" in error for error in errors), errors)

    def test_native_arm64_cannot_move_from_mandatory_to_optional_ci(self) -> None:
        ci = CHECKER.load_workflow_yaml((CHECKER.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
        optional = CHECKER.load_workflow_yaml(
            (CHECKER.ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8")
        )
        matrix = ci["jobs"]["build-test"]["strategy"]["matrix"]
        matrix["runner"] = matrix["runner"].replace(',"windows-11-arm"', "")
        optional["jobs"]["build-macos"]["strategy"]["matrix"]["runner"].append("windows-11-arm")
        errors = CHECKER.check_required_ci_gates(dump_workflow(ci), optional_text=dump_workflow(optional))
        self.assertTrue(any("mandatory CI must preserve native Windows/Linux" in error for error in errors))


class TestDefaultBranchPolicy(unittest.TestCase):
    def test_current_policy_is_single_maintainer_safe_and_fail_closed(self) -> None:
        self.assertEqual(CHECKER.check_default_branch_policy(), [])

    def test_rejects_ruleset_drift_and_undocumented_break_glass(self) -> None:
        errors = CHECKER.check_default_branch_policy("{}\n", "policy\n")

        self.assertEqual(len(errors), 8)
        self.assertTrue(any("no-bypass" in error for error in errors))
        self.assertTrue(any("break-glass" in error for error in errors))


class TestWorkflowJobTimeouts(unittest.TestCase):
    def test_current_workflows_allow_runner_limits(self) -> None:
        self.assertEqual(CHECKER.check_workflow_job_timeouts(), [])

    def test_macos_build_rejects_a_shorter_budget_than_the_hosted_limit(self) -> None:
        text = (CHECKER.ROOT / ".github/workflows/optional-platforms.yml").read_text(encoding="utf-8")
        changed = text.replace("timeout-minutes: 360", "timeout-minutes: 120", 1)
        errors = CHECKER.check_workflow_job_timeouts({"optional-platforms.yml": changed})
        self.assertEqual(len(errors), 1)
        self.assertIn("optional-platforms.yml job build-macos", errors[0])

    def test_self_hosted_guest_requires_explicit_five_day_limit(self) -> None:
        text = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        changed = text.replace("    timeout-minutes: 7200\n", "")
        errors = CHECKER.check_workflow_job_timeouts({"release.yml": changed})
        self.assertEqual(len(errors), 1)
        self.assertIn("release.yml job windows-x86-guest", errors[0])
        self.assertIn("7200", errors[0])

    def test_new_workflows_cannot_shorten_jobs_or_cap_steps(self) -> None:
        workflow = """jobs:
  sample:
    runs-on: ubuntu-24.04
    timeout-minutes: ${{ inputs.diagnostic && 30 || 360 }}
    steps:
      - run: cargo build
        timeout-minutes: 60
  guest:
    runs-on: [self-hosted, linux]
    timeout-minutes: 360
"""
        errors = CHECKER.check_workflow_job_timeouts({"diagnostic.yaml": workflow})
        self.assertEqual(len(errors), 3)
        self.assertTrue(any("job sample must allow the full 360" in error for error in errors))
        self.assertTrue(any("job sample step 1" in error for error in errors))
        self.assertTrue(any("job guest must allow the full 7200" in error for error in errors))

    def test_missing_required_jobs_still_fail(self) -> None:
        errors = CHECKER.check_workflow_job_timeouts({"ci.yml": "jobs: {}\n", "release.yml": "jobs: {}\n"})
        self.assertTrue(any("ci.yml job build-test" in error for error in errors))
        self.assertTrue(any("release.yml job publish-native" in error for error in errors))


class TestCiLinuxRunnerPin(unittest.TestCase):
    def test_current_ci_pins_linux_runners(self) -> None:
        self.assertEqual(CHECKER.check_ci_linux_runner_pin(), [])

    def test_rejects_mutable_or_incomplete_linux_runner_pins(self) -> None:
        workflow = "ubuntu-latest\nubuntu-24.04\n"

        self.assertEqual(len(CHECKER.check_ci_linux_runner_pin(workflow)), 2)


class TestScheduledFuzzCi(unittest.TestCase):
    def test_current_ci_fuzzes_all_protocol_parsers(self) -> None:
        self.assertEqual(CHECKER.check_scheduled_fuzz_ci(), [])

    def test_rejects_missing_schedule_targets_and_bounds(self) -> None:
        errors = CHECKER.check_scheduled_fuzz_ci("name: incomplete fuzzing\n")

        self.assertGreaterEqual(len(errors), 18)
        self.assertTrue(any("weekly schedule" in error for error in errors))
        self.assertTrue(any("ed2k_server_parsers" in error for error in errors))
        self.assertTrue(any("kad_packet_parser" in error for error in errors))
        self.assertTrue(any("native source revisions" in error for error in errors))


class TestLiveRestOpenApiCi(unittest.TestCase):
    def test_current_workflow_keeps_live_openapi_gate(self) -> None:
        self.assertEqual(CHECKER.check_live_rest_openapi_ci(), [])

    def test_rejects_an_immutable_ref_different_from_the_toolchain(self) -> None:
        current = (CHECKER.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        workflow = re.sub(r"(?m)^(  EMULEBB_TOOLING_REF: )\w+$", lambda match: match[1] + "a" * 40, current)
        errors = CHECKER.check_live_rest_openapi_ci(workflow)
        self.assertTrue(any("EMULEBB_TOOLING_REF must match" in error for error in errors))

    def test_rejects_a_separate_live_checkout_pin(self) -> None:
        current = (CHECKER.ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        workflow = current.replace("ref: ${{ env.EMULEBB_TOOLING_REF }}", "ref: " + "a" * 40)
        errors = CHECKER.check_live_rest_openapi_ci(workflow)
        self.assertTrue(any("must use the shared EMULEBB_TOOLING_REF" in error for error in errors))

    def test_rejects_missing_gate_and_mutable_support_refs(self) -> None:
        workflow = """
repository: emulebb/emulebb-build-tests
ref: main
repository: emulebb/emulebb-tooling
ref: main
"""
        errors = CHECKER.check_live_rest_openapi_ci(workflow)

        self.assertGreaterEqual(len(errors), 8)
        self.assertTrue(any("live REST/OpenAPI job" in error for error in errors))
        self.assertTrue(any("must use the shared EMULEBB_BUILD_TESTS_REF" in error for error in errors))


class TestReleaseCiGate(unittest.TestCase):
    def test_managed_release_workflow_launch_and_checkout_must_match_the_validator(self) -> None:
        text = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertEqual(CHECKER.check_release_input_preflight(text), [])
        for name, (filename, argument) in CHECKER.RELEASE_BUILDER_LAUNCHES.items():
            for mutation in ("workflow", "checkout", "both"):
                with self.subTest(job=name, mutation=mutation):
                    workflow = CHECKER.load_workflow_yaml(text)
                    job = workflow["jobs"][name]
                    other = "a" * 40
                    if mutation in {"workflow", "both"}:
                        job["uses"] = f"emulebb/emulebb-build/.github/workflows/{filename}@{other}"
                    if mutation in {"checkout", "both"}:
                        job["with"][argument] = other
                    self.assertIn(f"{name} must launch and check out the pinned release validator revision",
                                  CHECKER.check_release_input_preflight(dump_workflow(workflow)))

    def test_release_inputs_cannot_use_the_wrong_roles_or_bypass_preflight(self) -> None:
        text = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertEqual(CHECKER.check_release_input_preflight(text), [])
        for mutation in ("wrong-checkout", "wrong-image", "missing-edge", "waived-policy", "inputs-after-source",
                         "media-disabled", "media-wrong-token", "media-after-checks", "appstream-disabled",
                         "appstream-after-inputs", "shallow-validator", "missing-port-mode", "fixtures-disabled",
                         "fixtures-wrong-builder", "fixtures-before-checkout", "fixtures-after-checks",
                         "fixtures-missing-version"):
            with self.subTest(mutation=mutation):
                workflow = CHECKER.load_workflow_yaml(text)
                steps = workflow["jobs"]["verify-source"]["steps"]
                gate = next(step for step in steps if "tools/check_release_preflight.py" in step.get("run", ""))
                media = next(step for step in steps if "tools/check_release_access.py" in step.get("run", ""))
                if mutation == "wrong-checkout":
                    checkout = next(step for step in steps if step.get("with", {}).get("path") == ".ci/emulebb-build")
                    checkout["with"]["ref"] = "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}"
                elif mutation == "wrong-image":
                    gate["run"] = gate["run"].replace("$EMULEBB_LINUX_PREPARED_IMAGE", "$EMULEBB_OTHER_IMAGE")
                elif mutation == "missing-edge":
                    workflow["jobs"]["musl-package"]["needs"].remove("verify-source")
                elif mutation == "waived-policy":
                    policy = next(step for step in steps if "tools/check_rust_client_policy.py" in step.get("run", ""))
                    policy["continue-on-error"] = True
                elif mutation == "shallow-validator":
                    checkout = next(step for step in steps
                                    if step.get("with", {}).get("path") == ".ci/emulebb-release-validator")
                    checkout["with"].pop("fetch-depth")
                elif mutation == "missing-port-mode":
                    gate["env"].pop("PORT_MODE")
                elif mutation == "media-disabled":
                    media["if"] = False
                elif mutation == "media-wrong-token":
                    media["env"]["GH_TOKEN"] = "${{ secrets.GITHUB_TOKEN }}"
                elif mutation == "media-after-checks":
                    steps.remove(media)
                    steps.append(media)
                elif mutation in {"appstream-disabled", "appstream-after-inputs"}:
                    appstream = next(step for step in steps if step.get("name") == "Provide the AppStream validator for Stable preflight")
                    if mutation == "appstream-disabled":
                        appstream["if"] = False
                    else:
                        steps.remove(appstream)
                        steps.append(appstream)
                elif mutation.startswith("fixtures-"):
                    fixtures = next(step for step in steps if "verify-profile-upgrade-fixtures" in step.get("run", ""))
                    if mutation == "fixtures-disabled":
                        fixtures["if"] = False
                    elif mutation == "fixtures-wrong-builder":
                        fixtures["run"] = fixtures["run"].replace(".ci/emulebb-apk-builder", ".ci/emulebb-build")
                    elif mutation == "fixtures-missing-version":
                        del fixtures["env"]["RELEASE_VERSION"]
                    elif mutation == "fixtures-before-checkout":
                        checkout = next(step for step in steps
                                        if step.get("with", {}).get("path") == ".ci/emulebb-apk-builder")
                        steps.remove(fixtures)
                        steps.insert(steps.index(checkout), fixtures)
                    else:
                        steps.remove(fixtures)
                        steps.append(fixtures)
                else:
                    steps.remove(gate)
                    steps.append(gate)
                self.assertTrue(CHECKER.check_release_input_preflight(dump_workflow(workflow)))

    def test_current_workflow_requires_all_green_source_checks(self) -> None:
        self.assertEqual(CHECKER.check_release_ci_gate(), [])

    def test_release_source_binding_cannot_be_removed(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        errors = CHECKER.check_release_ci_gate(
            workflow.replace("release_publish.py workflow-source", "release_publish.py other"),
        )
        self.assertEqual(len(errors), 1)
        self.assertIn("workflow-bound immutable source resolution", errors[0])

    def test_rejects_release_packaging_without_exact_source_gate(self) -> None:
        errors = CHECKER.check_release_ci_gate(
            f"""
env:
  EMULEBB_BUILD_REF: {'a' * 40}
  EMULEBB_BUILD_TESTS_REF: {'b' * 40}
  EMULEBB_TOOLING_REF: {'c' * 40}
native-package:
  runs-on: ubuntu-latest
  repository: emulebb/emulebb-build
  ref: ${{{{ env.EMULEBB_BUILD_REF }}}}
  repository: emulebb/emulebb-build-tests
  ref: ${{{{ env.EMULEBB_BUILD_TESTS_REF }}}}
  repository: emulebb/emulebb-tooling
  ref: ${{{{ env.EMULEBB_TOOLING_REF }}}}
""",
            "  package:\n    permissions:\n      actions: read\n",
        )

        self.assertEqual(len(errors), 6)
        self.assertTrue(any("source-check verification job" in error for error in errors))
        self.assertTrue(any("packaging dependency" in error for error in errors))

    def test_rejects_mutable_release_support_ref(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        workflow, replacements = re.subn(
            r"(?m)^  EMULEBB_BUILD_REF: [0-9a-f]{40}$",
            "  EMULEBB_BUILD_REF: main",
            workflow,
        )
        self.assertEqual(replacements, 1)

        errors = CHECKER.check_release_ci_gate(workflow)

        self.assertTrue(any("must pin EMULEBB_BUILD_REF" in error for error in errors))

    def test_rejects_nightly_caller_without_actions_permission(self) -> None:
        for permission in ("contents: write", "checks: read"):
            with self.subTest(permission=permission):
                errors = CHECKER.check_release_ci_gate(
                    nightly_text=f"  package:\n    permissions:\n      {permission}\n"
                )
                self.assertEqual(len(errors), 1)
                self.assertIn("grant actions: read", errors[0])

    def test_rejects_source_gate_without_stable_aggregate_checks(self) -> None:
        errors = CHECKER.check_release_ci_gate(helper_text="REQUIRED_SOURCE_CHECKS = ()\n")

        self.assertEqual(len(errors), 2)
        self.assertTrue(any("Required CI" in error for error in errors))
        self.assertTrue(any("Required CodeQL" in error for error in errors))


class TestReleaseControlTrust(unittest.TestCase):
    def test_current_helpers_use_workflow_revision(self) -> None:
        self.assertEqual(CHECKER.check_release_control_trust(), [])

    def test_candidate_checkout_cannot_supply_control_helpers(self) -> None:
        for filename, keyword, jobs in (
            ("release.yml", "workflow_text", ("prepare", "verify-source", "native-package", "musl-package", "android-package",
                                             "image-candidate", "native-package-smoke", "linux-profile-upgrade",
                                             "image-native-validation", "assemble-candidate", "seal-distributions",
                                             "hold-stable-candidate", "verify-publication-release", "publish-image",
                                             "publish-native", "publish-nightly-channel", "cleanup-nightlies")),
            ("nightly.yml", "nightly_text", ("prepare", "verify-source")),
        ):
            text = (CHECKER.ROOT / ".github" / "workflows" / filename).read_text(encoding="utf-8")
            for job in jobs:
                with self.subTest(filename=filename, job=job):
                    before, body = text.split(f"  {job}:\n", 1)
                    changed = before + f"  {job}:\n" + body.replace(
                        "ref: ${{ github.workflow_sha }}", "ref: ${{ inputs.source_ref }}", 1
                    )
                    errors = CHECKER.check_release_control_trust(**{keyword: changed})
                    self.assertEqual(len(errors), 1)
                    self.assertIn(f"{filename} {job}", errors[0])

    def test_candidate_data_checkout_cannot_bypass_the_control_checkout(self) -> None:
        text = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        for job in ("native-package-smoke", "image-native-validation"):
            with self.subTest(job=job):
                before, body = text.split(f"  {job}:\n", 1)
                control, candidate = body.split("ref: ${{ github.workflow_sha }}", 1)
                changed = before + f"  {job}:\n" + control + "ref: ${{ github.workflow_sha }}" + candidate.replace(
                    "ref: ${{ github.workflow_sha }}", "ref: ${{ inputs.source_ref }}", 1,
                )
                errors = CHECKER.check_release_control_trust(workflow_text=changed)
                self.assertEqual(len(errors), 1)
                self.assertIn(f"release.yml {job}", errors[0])


class TestNightlyCoordination(unittest.TestCase):
    def test_current_workflow_requires_manual_green_main_publication(self) -> None:
        self.assertEqual(CHECKER.check_nightly_coordination(), [])

    def test_rejects_reusing_a_global_queue_for_build_only_runs_or_cancelling_progress(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/nightly.yml").read_text(encoding="utf-8")
        expected = "Nightly build-only runs must have source-specific concurrency without cancelling active work"
        for original, replacement in (("format('rust-nightly-build-{0}', github.sha)", "'rust-nightly'"),
                                      ("cancel-in-progress: false", "cancel-in-progress: true")):
            with self.subTest(replacement=replacement):
                self.assertIn(expected, CHECKER.check_nightly_coordination(
                    workflow_text=workflow.replace(original, replacement, 1),
                ))

    def test_rejects_scheduled_or_implicitly_published_nightlies(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/nightly.yml").read_text(encoding="utf-8")
        scheduled = workflow.replace("  workflow_dispatch:\n", "  schedule:\n    - cron: '0 0 * * *'\n  workflow_dispatch:\n", 1)
        self.assertIn("Nightly must run only on manual workflow_dispatch",
                      CHECKER.check_nightly_coordination(workflow_text=scheduled))
        implicit = workflow.replace("publish: ${{ inputs.publish }}", "publish: true", 1)
        self.assertIn("Nightly publication must be explicitly requested on main",
                      CHECKER.check_nightly_coordination(workflow_text=implicit))

    def test_api28_requires_exact_caller_permission_ceiling(self) -> None:

        workflow = CHECKER.load_workflow_yaml((CHECKER.ROOT / ".github/workflows/nightly.yml").read_text(encoding="utf-8"))
        permissions = workflow["jobs"]["android-api28-candidate"]["permissions"]
        for scope, access in (("packages", "read"), ("actions", "write"), ("issues", "write")):
            with self.subTest(scope=scope):
                original = permissions.copy()
                permissions[scope] = access
                errors = CHECKER.check_nightly_coordination(workflow_text=dump_workflow(workflow))
                self.assertTrue(any("exact reusable permission ceiling" in error for error in errors))
                permissions.clear()
                permissions.update(original)

    def test_rejects_unwired_or_unbounded_nightly_coordination(self) -> None:
        errors = CHECKER.check_nightly_coordination(
            workflow_text="name: Nightly\n",
            helper_text="def metadata(): pass\n",
        )

        self.assertTrue(any("workflow revision selection" in error for error in errors))
        self.assertTrue(any("existing-version publication rejection" in error for error in errors))


class TestStableTagGate(unittest.TestCase):
    def test_current_approval_path(self) -> None:
        self.assertEqual(CHECKER.check_stable_tag_gate(), [])

    def test_cannot_bypass_approval_or_substitute_other_evidence(self) -> None:
        text = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        for section, old, new in (
            ("await_stable_tag", "default: false", "default: true"),
            ("prepare", "stable_tag_gate.py absent", "stable_tag_gate.py confirm"),
            ("prepare", "AWAIT_STABLE_TAG: ${{ inputs.await_stable_tag || false }}", "AWAIT_STABLE_TAG: false"),
            ("hold-stable-candidate", "contents: read", "contents: write"),
            ("hold-stable-candidate", "timeout-minutes: 150", "timeout-minutes: 360"),
            ("hold-stable-candidate", "needs: [prepare, seal-distributions]", "needs: [prepare]"),
            ("hold-stable-candidate", "needs.seal-distributions.result == 'success'", "always()"),
            ("hold-stable-candidate", "needs.seal-distributions.outputs", "needs.assemble-candidate.outputs"),
            ("hold-stable-candidate", "run: python -I", "continue-on-error: true\n        run: python -I"),
            ("verify-publication-release", "needs.hold-stable-candidate.result == 'success'", "true"),
            ("verify-publication-release", "!inputs.await_stable_tag && ", ""),
            ("verify-publication-release", "stable_tag_gate.py confirm", "stable_tag_gate.py absent"),
            ("publish-image", "needs.verify-publication-release.result == 'success'", "always()"),
            ("publish-image", "- *confirm-sealed-tag", "- run: echo skipped"),
            ("publish-native", "needs.publish-image.result == 'success'", "always()"),
            ("publish-native", "VERIFIED_CANDIDATE_SHA: ${{ needs.publish-image.outputs", "VERIFIED_CANDIDATE_SHA: ${{ inputs"),
            ("publish-native", " CANDIDATE_SHA: ${{ needs.publish-image.outputs", " CANDIDATE_SHA: ${{ inputs"),
            ("publish-image", "ASSEMBLED_CANDIDATE_SHA: ${{ (", "ASSEMBLED_CANDIDATE_SHA: ${{ false || ("),
            ("verify-publication-release", ", hold-stable-candidate]", "]"),
            ("publish-native", "- *confirm-published-image-tag", "- run: echo skipped"),
        ):
            with self.subTest(section=section, old=old):
                before, after = text.split(section + ":\n", 1)
                mutated = before + section + ":\n" + after.replace(old, new, 1)
                self.assertNotEqual(text, mutated)
                self.assertTrue(CHECKER.check_stable_tag_gate(mutated))


class TestReleaseImagePromotion(unittest.TestCase):
    def test_current_workflow_promotes_smoke_tested_archive(self) -> None:
        self.assertEqual(CHECKER.check_release_image_promotion(), [])

    def test_rejects_image_publication_before_complete_candidate_validation(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        workflow = workflow.replace("needs: [prepare, image-candidate, assemble-candidate, seal-distributions, verify-publication-release]",
                                    "needs: [prepare, image-candidate]", 1)
        errors = CHECKER.check_release_image_promotion(workflow)
        self.assertTrue(any("complete-candidate-before-image-publication" in error for error in errors))

    def test_rejects_image_publication_after_failed_release_readback(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        workflow = workflow.replace(" && needs.verify-publication-release.result == 'success'", "", 1)
        errors = CHECKER.check_release_image_promotion(workflow)
        self.assertTrue(any("successful GitHub release readback" in error for error in errors))

    def test_rejects_rebuilding_the_image_for_publication(self) -> None:
        workflow = f"""
  publish-image:
    steps:
      - uses: regclient/actions/regctl-installer@{'a' * 40}
        with:
          release: v0.11.6
      - run: python -m emule_workspace package-emulebb-rust-image-ci --push
      - uses: docker/setup-buildx-action@{'b' * 40}
      - with:
          pattern: emulebb-rust-package-*
"""

        errors = CHECKER.check_release_image_promotion(workflow)

        self.assertGreaterEqual(len(errors), 7)
        self.assertTrue(any("exact OCI archive import" in error for error in errors))
        self.assertTrue(any("rebuilds the image" in error for error in errors))

    def test_rejects_mutable_registry_client_action_ref(self) -> None:
        workflow = """
  publish-image:
    steps:
      - name: Download image
        with:
          name: emulebb-rust-image-candidate
      - uses: regclient/actions/regctl-installer@v0
        with:
          release: v0.11.6
      - run: |
          regctl image import "$VERSIONED_IMAGE" "$OCI_ARCHIVE"
          regctl image copy "$VERSIONED_IMAGE" "$CHANNEL_IMAGE"
          regctl image digest "$CHANNEL_IMAGE"
"""

        errors = CHECKER.check_release_image_promotion(workflow)

        self.assertTrue(any("full commit SHA" in error for error in errors))

    def test_rejects_release_assets_that_are_not_draft_first_and_write_once(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        workflow = workflow.replace("          draft: true\n", "          draft: false\n", 1)
        workflow = workflow.replace(
            "          overwrite_files: false\n",
            "          overwrite_files: true\n",
            1,
        )

        errors = CHECKER.check_release_image_promotion(workflow)

        self.assertTrue(any("draft-first" in error for error in errors))
        self.assertTrue(any("write-once" in error for error in errors))

    def test_rejects_concurrent_latest_selection_by_numbered_releases(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        workflow = workflow.replace(
            "group: rust-native-release-${{ needs.prepare.outputs.channel == 'stable' && 'stable' "
            "|| needs.prepare.outputs.release_version }}",
            "group: rust-native-release-${{ needs.prepare.outputs.release_version }}",
        )

        errors = CHECKER.check_release_image_promotion(workflow)
        self.assertTrue(any("serialization of stable Latest updates" in error for error in errors))

    def test_rejects_advancing_channel_before_release(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        workflow = workflow.replace(
            "  publish-native:\n",
            '      - run: regctl image copy "$VERSIONED_IMAGE" "$CHANNEL_IMAGE"\n\n'
            "  publish-native:\n",
            1,
        )

        errors = CHECKER.check_release_image_promotion(workflow)

        self.assertTrue(any("bypasses the tested publication helper" in error for error in errors))

    def test_rejects_fatal_post_publication_cleanup(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        ).replace(
            "      - name: Prune superseded nightly releases\n        continue-on-error: true",
            "      - name: Prune superseded nightly releases\n        continue-on-error: false",
        )

        errors = CHECKER.check_release_image_promotion(workflow)

        self.assertTrue(any("non-fatal retention cleanup" in error for error in errors))


class TestReleaseImageSecurity(unittest.TestCase):
    def test_current_release_image_is_pinned_inventoried_and_scanned(self) -> None:
        self.assertEqual(CHECKER.check_release_image_security(), [])

    def test_rejects_mutable_unscanned_image(self) -> None:
        errors = CHECKER.check_release_image_security(
            "  image-candidate:\n    steps: []\n  publish-native:\n    steps: []\n",
            "FROM lscr.io/linuxserver/baseimage-ubuntu:noble\n",
            "version: 2\nupdates: []\n",
        )

        self.assertGreaterEqual(len(errors), 13)
        self.assertTrue(any("SPDX JSON" in error for error in errors))
        self.assertTrue(any("high and critical" in error for error in errors))
        self.assertTrue(any("pin the LinuxServer" in error for error in errors))
        self.assertTrue(any("dependabot" in error.lower() for error in errors))

    def test_rejects_a_floating_shared_image_security_owner(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        workflow, count = re.subn(
            r"(?m)^  EMULEBB_OCI_BUILD_REF: [0-9a-f]{40}$", "  EMULEBB_OCI_BUILD_REF: main", workflow
        )
        self.assertEqual(count, 1)
        errors = CHECKER.check_release_image_security(workflow)
        self.assertEqual(len(errors), 1)
        self.assertIn("full commit SHA", errors[0])

    def test_rejects_different_oci_and_native_package_builder_revisions(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        workflow, count = re.subn(
            r"(?m)^  EMULEBB_OCI_BUILD_REF: [0-9a-f]{40}$",
            "  EMULEBB_OCI_BUILD_REF: " + "a" * 40,
            workflow,
        )
        self.assertEqual(count, 1)
        errors = CHECKER.check_release_image_security(workflow)
        self.assertEqual(len(errors), 1)
        self.assertIn("same Builder revision for OCI and native packages", errors[0])

    def test_native_proof_cannot_enable_cpu_emulation(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        before, body = workflow.split("  image-native-validation:\n", 1)
        workflow = before + "  image-native-validation:\n" + body.replace(
            "    steps:\n", "    steps:\n      - uses: docker/setup-qemu-action@synthetic\n", 1
        )
        errors = CHECKER.check_release_image_security(workflow)
        self.assertTrue(any("must not install CPU emulation" in error for error in errors))

    def test_rejects_an_alpine_runtime_without_a_digest(self) -> None:
        errors = CHECKER.check_release_image_security(alpine_text="FROM ghcr.io/linuxserver/baseimage-alpine:3.25\n")
        self.assertEqual(len(errors), 1)
        self.assertIn("Alpine 3.25", errors[0])

    def test_final_checksum_cannot_precede_image_evidence(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        workflow = workflow.replace("assemble-emulebb-rust-image-evidence-ci", "TEMPORARY_IMAGE_OWNER")
        workflow = workflow.replace("assemble-emulebb-rust-release-ci", "assemble-emulebb-rust-image-evidence-ci")
        workflow = workflow.replace("TEMPORARY_IMAGE_OWNER", "assemble-emulebb-rust-release-ci")
        errors = CHECKER.check_release_image_security(workflow)
        self.assertTrue(any("checksum the final evidence" in error for error in errors))


class TestContainerHealthContract(unittest.TestCase):
    def test_current_container_has_bounded_readiness_probe(self) -> None:
        self.assertEqual(CHECKER.check_container_health_contract(), [])

    def test_rejects_authenticated_or_unbounded_probe(self) -> None:
        errors = CHECKER.check_container_health_contract("", "", "")

        self.assertEqual(len(errors), 14)
        self.assertTrue(any("outside API-key" in error for error in errors))
        self.assertTrue(any("bounded Docker" in error for error in errors))
        self.assertTrue(any("receipt-selected" in error for error in errors))
        self.assertTrue(any("stale receipt" in error for error in errors))

    def test_receipt_identity_and_address_checks_are_required(self) -> None:
        probe = (CHECKER.ROOT / "packaging/docker/root/usr/local/bin/emulebb-rust-healthcheck").read_text(encoding="utf-8")
        for fragment, diagnostic in [
            ('[[ $actual_instance == "$expected_instance" ]]', "stale receipt"),
            ('test("^[0-9a-f]{32}$")', "bounded receipt identity"),
            (".probePort >= 1 and .probePort <= 65535", "bounded listener port"),
        ]:
            with self.subTest(diagnostic=diagnostic):
                errors = CHECKER.check_container_health_contract(probe_text=probe.replace(fragment, ""))
                self.assertTrue(any(diagnostic in error for error in errors))


class TestReleaseBuildIdentity(unittest.TestCase):
    def test_current_workflow_injects_exact_runtime_identity(self) -> None:
        self.assertEqual(CHECKER.check_release_build_identity(), [])

    def test_rejects_release_without_runtime_identity(self) -> None:
        errors = CHECKER.check_release_build_identity("jobs: {}\n")

        self.assertEqual(len(errors), 14)
        self.assertTrue(any("distribution version" in error for error in errors))
        self.assertTrue(any("source revision" in error for error in errors))
        self.assertTrue(any("candidate-verified release body" in error for error in errors))
        self.assertTrue(any("standalone GitHub release body" in error for error in errors))
        self.assertTrue(any("immutable release tag convention" in error for error in errors))
        self.assertTrue(any("display title propagation" in error for error in errors))

    def test_rejects_hardcoded_release_version_fallback(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        ).replace(
            "env:\n",
            "env:\n  RELEASE_VERSION: ${{ inputs.release_version || '0.1.0-beta.2' }}\n",
            1,
        )

        errors = CHECKER.check_release_build_identity(workflow)

        self.assertEqual(len(errors), 1)
        self.assertIn("hardcoded release-version fallback", errors[0])


class TestOmissionRegistry(unittest.TestCase):
    def test_active_registry_rejects_fixed_entries(self) -> None:
        policy = {"protocol": {"omission_registry": "policy/rust-client-omissions.toml"}}
        omissions = {
            "omissions": [
                {
                    "id": "already-fixed",
                    "area": "ed2k",
                    "stock_behavior": "stock",
                    "rust_behavior": "rust",
                    "reason": "done",
                    "compatibility": "compatible",
                    "disposition": "fixed",
                    "owner": "core-protocol",
                    "target": "implemented",
                    "beta_blocker": False,
                }
            ]
        }

        errors = CHECKER.check_omission_registry(policy, omissions)

        self.assertTrue(any("unsupported disposition: fixed" in error for error in errors))

    def test_active_registry_rejects_contradictory_review_disposition(self) -> None:
        policy = {"protocol": {"omission_registry": "policy/rust-client-omissions.toml"}}
        omissions = {
            "omissions": [
                {
                    "id": "preview",
                    "area": "ed2k",
                    "stock_behavior": "stock",
                    "rust_behavior": "rust",
                    "reason": "drop",
                    "compatibility": "compatible",
                    "disposition": "protocol_drop_approved",
                    "review_disposition": "defer",
                    "owner": "operator",
                    "target": "beta",
                    "beta_blocker": False,
                }
            ]
        }

        errors = CHECKER.check_omission_registry(policy, omissions)

        self.assertTrue(any("contradicts disposition" in error for error in errors))

    def test_resolved_history_rejects_active_overlap(self) -> None:
        omissions = {
            "omissions": [
                {
                    "id": "same-id",
                    "area": "ed2k",
                    "stock_behavior": "stock",
                    "rust_behavior": "rust",
                    "reason": "defer",
                    "compatibility": "compatible",
                    "disposition": "protocol_defer",
                    "owner": "core-protocol",
                    "target": "post-beta",
                    "beta_blocker": False,
                }
            ]
        }
        history = {
            "resolved_omissions": [
                {
                    "id": "same-id",
                    "disposition": "fixed",
                }
            ]
        }

        errors = CHECKER.check_omission_history(omissions, history)

        self.assertTrue(any("also appears in active registry" in error for error in errors))


class TestHostedPackageSmokeInputs(unittest.TestCase):
    def setUp(self) -> None:
        path = CHECKER.ROOT / ".github/workflows/release.yml"
        self.workflow = CHECKER.load_workflow_yaml(path.read_text(encoding="utf-8"))

    def errors(self) -> list[str]:
        return CHECKER.check_hosted_package_smoke_inputs(dump_workflow(self.workflow))

    def test_current_release_binds_the_actual_smoke_inputs(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_missing_openapi_binding_fails_every_shared_consumer(self) -> None:
        steps = self.workflow["jobs"]["native-package-smoke"]["steps"]
        collect = next(step for step in steps if "pytest" in step.get("run", "") and "--junitxml" in step["run"])
        del collect["env"]["EMULEBB_REST_OPENAPI_CONTRACT_PATH"]
        errors = self.errors()
        for job in ("native-package-smoke", "optional-macos-smoke"):
            self.assertTrue(any(job in error and "must use the pinned OpenAPI contract" in error for error in errors))

    def test_linux_smoke_rejects_late_or_moving_checkout_and_wrong_directory(self) -> None:
        steps = self.workflow["jobs"]["linux-profile-upgrade"]["steps"]
        harness = next(step for step in steps if step.get("with", {}).get("path") == ".ci/emulebb-build-tests")
        steps.remove(harness)
        steps.append(harness)
        tooling = next(step for step in steps if step.get("with", {}).get("path") == ".ci/emulebb-tooling")
        tooling["with"]["ref"] = "main"
        smoke = next(step for step in steps if "smoke-rust-release-package.py" in step.get("run", ""))
        smoke["working-directory"] = ".ci/candidate"
        errors = self.errors()
        self.assertTrue(any("linux-profile-upgrade must check out pinned emulebb/emulebb-build-tests" in error for error in errors))
        self.assertTrue(any("linux-profile-upgrade must check out pinned emulebb/emulebb-tooling" in error for error in errors))
        self.assertTrue(any("linux-profile-upgrade" in error and "must run from the directory" in error for error in errors))


class TestReleaseOutputPaths(unittest.TestCase):
    def test_current_workflow_keeps_release_outputs_external(self) -> None:
        self.assertEqual(CHECKER.check_release_output_paths(), [])

    def test_accepts_external_release_paths(self) -> None:
        workflow = """
EMULEBB_WORKSPACE_ROOT: ${{ github.workspace }}
EMULEBB_WORKSPACE_OUTPUT_ROOT: ${{ runner.temp }}/emulebb-rust-out
CARGO_TARGET_DIR: ${{ runner.temp }}/emulebb-rust-out/builds/rust/target
path: .ci/emulebb-tooling
working-directory: .ci/emulebb-build
  native-package:
    steps: []
  native-package-smoke:
    needs: [prepare, native-package]
    env:
      PACKAGE_SMOKE_PREFIX: emulebb-rust-package-smoke
    steps:
      - ref: ${{ github.workflow_sha }}
      - run: smoke-rust-release-package.py --rust-repo . --report-path "${{ runner.temp }}/emulebb-rust-out/evidence/emulebb-rust-v${{ env.RELEASE_VERSION }}-package-smoke-${{ matrix.slug }}.json" --render-webui
      - name: ${{ env.PACKAGE_SMOKE_PREFIX }}-${{ matrix.slug }}
      - pattern: emulebb-rust-package-smoke-*
package-emulebb-rust-ci --release-version 0.1.0-beta.2 --target-os ${{ matrix.os }} --platform ${{ matrix.arch }}
validate-emulebb-rust-image-ci
path: ${{ runner.temp }}/emulebb-rust-out/release/rust-v0.1.0-beta.2
assemble-emulebb-rust-release-ci
needs: [prepare, native-package-smoke, musl-package, linux-profile-upgrade, native-nas-package, image-native-validation, android-package, android-apk-package, android-apk-admission, android-apk-qualification, android-apk-profile-upgrade]
needs: [prepare, assemble-candidate, gluetun-controlled, optional-distributions, optional-fedora, optional-nas, optional-compose, optional-scoop, optional-windows-x86-package, windows-x86-guest, ibm-z-guest, loongarch-guest, gnu-armv7-guest, gnu-riscv64-guest, gnu-ppc64le-guest, gnu-i686-guest, bsd-packages]
needs.bsd-packages.result == 'success' && needs.optional-windows-x86-package.result == 'success'
needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.openbsd_arm64 == 'true'
Unexpected OpenBSD ARM64 artifact or invalid release selection.
test "$(printf '%s\\n' "${ids[@]}" | sort -u | wc -l)" -eq "${#ids[@]}"
--native-bsd-artifacts
stage-rust-gnu-port-distribution-ci
needs.gluetun-controlled.result == 'success'
stage-rust-windows-x86-distribution-ci
python -B emulebb-rust/tools/release_publish.py extend-candidate
assemble-candidate:
ref: ${{ github.workflow_sha }}
candidate-manifest
name: emulebb-rust-release-candidate
needs: [prepare, assemble-candidate, publish-image]
tools/nightly_release.py release-docs
name: emulebb-rust-release-documents
--source-root .ci/candidate
"""
        self.assertEqual(CHECKER.check_release_output_paths(workflow), [])

    def test_requires_native_bsd_qualification_for_stable_sealing(self) -> None:
        workflow = (CHECKER.ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        weakened = workflow.replace("needs.bsd-packages.result == 'success'", "true")
        errors = CHECKER.check_release_output_paths(weakened)
        self.assertTrue(any("Stable sealing requires native BSD qualification and a Windows x86 build" in error
                            for error in errors))

    def test_rejects_duplicate_package_smoke_runs(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )

        errors = CHECKER.check_release_output_paths(
            workflow + "\nsmoke-rust-release-package.py\n"
        )

        self.assertTrue(any("exactly once" in error for error in errors))

    def test_rejects_release_dependency_on_ed2k_server(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )

        errors = CHECKER.check_release_output_paths(
            workflow + "\nrepository: andrey23127/ed2k-server\n"
        )

        self.assertTrue(any("must not reference ed2k-server" in error for error in errors))

    def test_requires_package_lifecycle_evidence(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )

        errors = CHECKER.check_release_output_paths(
            workflow.replace(" --report-path ", " --omitted-report-path ")
        )

        self.assertTrue(any("lifecycle report output" in error for error in errors))

    def test_requires_isolated_trusted_package_smoke(self) -> None:
        workflow = (CHECKER.ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )

        errors = CHECKER.check_release_output_paths(
            workflow.replace(
                "  native-package-smoke:\n",
                "  native-package-smoke-renamed:\n",
                1,
            )
        )

        self.assertTrue(any("isolate packaged lifecycle execution" in error for error in errors))

    def test_reports_in_checkout_release_paths(self) -> None:
        errors = CHECKER.check_release_output_paths(
            "python tools/package_release_zip.py --target-dir target/release --out dist"
        )
        self.assertGreaterEqual(len(errors), 19)


if __name__ == "__main__":
    unittest.main()
