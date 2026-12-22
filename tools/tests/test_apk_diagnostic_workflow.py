"""Keep original-byte diagnostic replay isolated from the Nightly release graph."""
from __future__ import annotations

import ast
import os
from pathlib import Path
import re
import subprocess
import sys
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
FIELDS = ("diagnostic_run_id", "diagnostic_source_sha", "diagnostic_manifest_sha256", "diagnostic_image")
VALID = dict(zip(FIELDS, ("43524927475", "a" * 40, "b" * 64, "apk34")))


class TestRetainedArm64SourceTrust(unittest.TestCase):
    def test_dispatch_inputs_never_select_the_initial_checkout(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/arm64-package-replay.yml").read_text(encoding="utf-8"))
        self.assertEqual(workflow["permissions"], {"actions": "read", "contents": "read"})
        replay = workflow["jobs"]["replay"]
        self.assertEqual(replay["if"], "github.ref == 'refs/heads/main'")
        checkouts = [step["with"]["ref"] for step in replay["steps"]
                     if step.get("uses", "").startswith("actions/checkout@")]
        self.assertEqual(checkouts.count("refs/heads/main"), 3)
        self.assertTrue(all(ref == "refs/heads/main" or re.fullmatch(r"[0-9a-f]{40}", ref) for ref in checkouts))
        self.assertEqual(sum('"merge-base", "--is-ancestor"' in step.get("run", "")
                             for step in replay["steps"]), 2)


def evaluate(expression, values, event="workflow_dispatch", sha="1" * 40):
    """Evaluate only the boolean/string subset used by the actual routing guards."""
    source = expression.removeprefix("${{").removesuffix("}}").strip()
    source = source.replace("github.event_name", repr(event))
    source = source.replace("github.ref", repr("refs/heads/fix/android-delivery-diagnostics"))
    source = source.replace("github.sha", repr(sha))
    source = re.sub(r"inputs\.([a-z0-9_]+)", lambda match: repr(values.get(match[1], "")), source)
    source = re.sub(r"!(?!=)", " not ", source).replace("&&", " and ").replace("||", " or ")

    def visit(node):
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Name) and node.id in {"false", "true"}:
            return node.id == "true"
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not visit(node.operand)
        if isinstance(node, ast.BoolOp):
            result = visit(node.values[0])
            for value in node.values[1:]:
                if (isinstance(node.op, ast.And) and result) or (isinstance(node.op, ast.Or) and not result):
                    result = visit(value)
            return result
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = visit(node.left), visit(node.comparators[0])
            if isinstance(node.ops[0], ast.Eq):
                return left == right
            if isinstance(node.ops[0], ast.NotEq):
                return left != right
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "format":
            template, *arguments = [visit(argument) for argument in node.args]
            return template.format(*arguments)
        raise AssertionError("Unsupported routing expression")

    return visit(ast.parse("(" + source.strip() + ")", mode="eval").body)


def selected(expression, values, event="workflow_dispatch"):
    return bool(evaluate(expression, values, event))


class ApkDiagnosticWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.workflow = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text(encoding="utf-8"))
        self.jobs = self.workflow["jobs"]
        self.diagnostic = self.jobs["apk-diagnostic"]

    def test_absent_inputs_preserve_normal_manual_and_scheduled_nightlies(self):
        for event in ("schedule", "workflow_dispatch"):
            for values in ({}, {"diagnostic_image": "none"}):
                with self.subTest(event=event, values=values):
                    self.assertTrue(selected(self.jobs["prepare"]["if"], values, event))
                    self.assertFalse(selected(self.diagnostic["if"], values, event))
        self.assertEqual(self.jobs["verify-source"]["needs"], "prepare")
        self.assertEqual(self.jobs["package"]["needs"], ["prepare", "verify-source"])
        self.assertEqual(self.jobs["package"]["if"],
                         "${{ !inputs.android_api28_candidate && needs.prepare.outputs.should_build == 'true' && needs.verify-source.result == 'success' }}")
        self.assertEqual(self.jobs["package"]["uses"], "./.github/workflows/release.yml")

    def test_diagnostics_do_not_hold_the_normal_publication_concurrency_lock(self):
        concurrency = self.workflow["concurrency"]
        self.assertIs(concurrency["cancel-in-progress"], False)
        for event in ("schedule", "workflow_dispatch"):
            self.assertEqual(evaluate(concurrency["group"], {"publish": True}, event), "rust-nightly")
        for field in FIELDS:
            self.assertEqual(evaluate(concurrency["group"], {field: VALID[field]}),
                             "rust-nightly-android-diagnostic-refs/heads/fix/android-delivery-diagnostics-" +
                             (VALID[field] if field == "diagnostic_image" else ""))
        self.assertNotEqual(evaluate(concurrency["group"], {**VALID, "diagnostic_image": "apk35"}),
                            evaluate(concurrency["group"], {**VALID, "diagnostic_image": "apk36"}))

    def test_a_new_build_only_source_uses_a_distinct_pending_queue(self):
        group = self.workflow["concurrency"]["group"]
        for sha in ("1" * 40, "2" * 40):
            with self.subTest(sha=sha):
                for values in ({}, {"diagnostic_image": "none"}, {"publish": False}):
                    self.assertEqual(evaluate(group, values, sha=sha), f"rust-nightly-build-{sha}")
                self.assertEqual(evaluate(group, {"publish": True}, sha=sha), "rust-nightly")

    def test_every_diagnostic_field_routes_partial_requests_away_from_publication(self):
        for field in FIELDS:
            for publish in (False, True):
                values = {field: VALID[field], "publish": publish}
                with self.subTest(field=field, publish=publish):
                    self.assertFalse(selected(self.jobs["prepare"]["if"], values))
                    self.assertTrue(selected(self.diagnostic["if"], values))
        self.assertFalse(selected(self.jobs["prepare"]["if"], VALID))
        self.assertTrue(selected(self.diagnostic["if"], VALID))

    def run_guard(self, values, publish="false"):
        first = self.diagnostic["steps"][0]
        self.assertEqual(first["shell"], "python")
        self.assertEqual(first["env"], {
            "DIAGNOSTIC_PUBLISH": "${{ inputs.publish }}", "PRODUCER_RUN_ID": "${{ inputs.diagnostic_run_id }}",
            "PRODUCER_SOURCE_SHA": "${{ inputs.diagnostic_source_sha }}",
            "APK_MANIFEST_SHA256": "${{ inputs.diagnostic_manifest_sha256 }}",
            "DIAGNOSTIC_IMAGE": "${{ inputs.diagnostic_image }}",
        })
        names = {"DIAGNOSTIC_PUBLISH": publish, "PRODUCER_RUN_ID": values.get(FIELDS[0], ""),
                 "PRODUCER_SOURCE_SHA": values.get(FIELDS[1], ""), "APK_MANIFEST_SHA256": values.get(FIELDS[2], ""),
                 "DIAGNOSTIC_IMAGE": values.get(FIELDS[3], "")}
        return subprocess.run([sys.executable, "-c", first["run"]], env={**os.environ, **names},
                              capture_output=True, text=True, timeout=10)

    def test_actual_first_step_rejects_publication_partial_and_malformed_requests(self):
        for api in (31, 32, 33, 34, 35, 36, 37):
            self.assertEqual(self.run_guard({**VALID, FIELDS[3]: f"apk{api}"}).returncode, 0)
        self.assertNotEqual(self.run_guard(VALID, publish="true").returncode, 0)
        for field in FIELDS:
            with self.subTest(missing=field):
                self.assertNotEqual(self.run_guard({key: value for key, value in VALID.items() if key != field}).returncode, 0)
        for field, value in ((FIELDS[0], "0"), (FIELDS[0], "12;echo unsafe"), (FIELDS[1], "refs/heads/main"),
                             (FIELDS[1], "A" * 40), (FIELDS[2], "b" * 63), (FIELDS[3], "none"), (FIELDS[3], "current"),
                             (FIELDS[3], "apk30"), (FIELDS[3], "apk38")):
            with self.subTest(field=field, value=value):
                self.assertNotEqual(self.run_guard({**VALID, field: value}).returncode, 0)

    def test_replay_has_only_read_permissions_and_no_publication_dependency(self):
        self.assertEqual(self.diagnostic["permissions"], {"actions": "read", "contents": "read"})
        self.assertNotIn("needs", self.diagnostic)
        self.assertNotIn("secrets", self.diagnostic)
        self.assertNotIn("uses", self.diagnostic)
        self.assertEqual(set(self.jobs), {"prepare", "verify-source", "package", "android-api28-candidate",
                                         "apk-diagnostic", "fedora-retained-diagnostic"})
        for step in self.diagnostic["steps"]:
            self.assertNotIn("continue-on-error", step)
            self.assertNotIn("EMULEBB_ANDROID_KEYSTORE", str(step))
            self.assertNotIn("secrets.", str(step))
        # Existing release jobs depend solely on the original prepare/source gates.
        self.assertNotIn("apk-diagnostic", str(self.jobs["package"]))

    def test_retained_fedora_diagnostic_closes_other_paths_and_rejects_conflicts(self):
        name = "fedora_retained_diagnostic"
        job = self.jobs["fedora-retained-diagnostic"]
        self.assertEqual(job["permissions"], {"actions": "read", "contents": "read"})
        self.assertNotIn("secrets", job)
        self.assertTrue(selected(job["if"], {name: True}))
        self.assertFalse(selected(job["if"], {name: True}, "schedule"))
        self.assertFalse(selected(job["if"], {}))
        self.assertNotEqual(evaluate(self.workflow["concurrency"]["group"], {name: True}), "rust-nightly")
        self.assertFalse(selected(job["with"]["diagnostic_conflict"], {name: True, "diagnostic_image": "none"}))
        for mode in (*FIELDS, "publish", "rehearse_optional_distributions", "android_api28_candidate"):
            values = {name: True, mode: VALID.get(mode, True)}
            with self.subTest(mode=mode):
                self.assertFalse(selected(self.jobs["prepare"]["if"], values))
                self.assertFalse(selected(self.diagnostic["if"], values))
                self.assertTrue(selected(job["with"]["diagnostic_conflict"], values))
        fedora = yaml.safe_load((ROOT / ".github/workflows/release-fedora.yml").read_text(encoding="utf-8"))["jobs"]
        self.assertTrue(selected(fedora["installed-rpm"]["if"], {}))
        self.assertFalse(selected(fedora["installed-rpm"]["if"], {"retained_diagnostic": True}))
        production_smoke = next(step for step in fedora["installed-rpm"]["steps"] if "Build and exercise" in step["name"])
        self.assertTrue(any(step is production_smoke for step in fedora["retained-diagnostic"]["steps"]))
        self.assertEqual(fedora["installed-rpm"]["needs"], "resolve-actions")
        self.assertEqual(fedora["retained-diagnostic"]["needs"], "resolve-actions")
        self.assertIn('git/commits/$revision', fedora["resolve-actions"]["steps"][1]["run"])
        self.assertIn('test -w "$EMULEBB_WORKSPACE_OUTPUT_ROOT"', production_smoke["run"])
        self.assertIn('realpath -m -- "$report"', production_smoke["run"])


    def test_api28_candidate_has_a_distinct_gate_and_admits_no_publication(self):
        requested = {"android_api28_candidate": True, **VALID}
        self.assertTrue(selected(self.jobs["prepare"]["if"], requested))
        self.assertFalse(selected(self.diagnostic["if"], requested))
        self.assertNotEqual(evaluate(self.workflow["concurrency"]["group"], requested), "rust-nightly")
        job = self.jobs["android-api28-candidate"]
        self.assertEqual(job["needs"], ["prepare", "verify-source"])
        self.assertEqual(job["permissions"], self.jobs["package"]["permissions"])
        release = yaml.safe_load((ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8"))
        self.assertEqual(release["permissions"], {"contents": "read"})
        levels = {"none": 0, "read": 1, "write": 2}
        for child in release["jobs"].values():
            for scope, level in child.get("permissions", release["permissions"]).items():
                self.assertGreaterEqual(levels[job["permissions"].get(scope, "none")], levels[level])
        for name in ("verify-source", "android-package", "android-apk-package", "android-apk-admission",
                     "android-apk-qualification", "assemble-android-api28-candidate"):
            permissions = release["jobs"][name].get("permissions", release["permissions"])
            self.assertTrue(set(permissions) <= {"contents", "actions"})
            self.assertTrue(all(level == "read" for level in permissions.values()))
        self.assertIs(job["with"]["publish"], False)
        self.assertIs(job["with"]["android_api28_candidate"], True)
        gate = self.jobs["prepare"]["steps"][0]
        conflict = gate["env"]["CONFLICTING_MODE"]
        self.assertFalse(selected(conflict, {"diagnostic_image": "none"}))
        for name in (*FIELDS, "publish", "rehearse_optional_distributions"):
            self.assertTrue(selected(conflict, {name: VALID.get(name, True)}))

    def test_executor_and_original_source_authorities_are_separate(self):
        constants = self.workflow["env"]
        for name in ("EMULEBB_APK_DIAGNOSTIC_BUILD_REF", "EMULEBB_APK_DIAGNOSTIC_HARNESS_REF"):
            self.assertRegex(constants[name], r"^[0-9a-f]{40}$")
        self.assertRegex(constants["EMULEBB_APK_DIAGNOSTIC_SIGNER_SHA256"], r"^[0-9a-f]{64}$")
        checkouts = {step["with"]["path"]: step["with"] for step in self.diagnostic["steps"]
                     if step.get("uses", "").startswith("actions/checkout@")}
        expected = {
            ".ci/emulebb-build": ("emulebb/emulebb-build", "${{ env.EMULEBB_APK_DIAGNOSTIC_BUILD_REF }}"),
            ".ci/emulebb-build-tests": ("emulebb/emulebb-build-tests", "${{ env.EMULEBB_APK_DIAGNOSTIC_HARNESS_REF }}"),
            ".ci/emulebb-tooling": ("emulebb/emulebb-tooling", "${{ steps.producer.outputs.tooling }}"),
            ".ci/emulebb-miniupnp": ("emulebb/emulebb-miniupnp", "${{ steps.producer.outputs.miniupnp }}"),
            ".ci/emulebb-libpcpnatpmp": ("emulebb/emulebb-libpcpnatpmp", "${{ steps.producer.outputs.pcpnatpmp }}"),
        }
        self.assertEqual(len(checkouts), sum(step.get("uses", "").startswith("actions/checkout@")
                                             for step in self.diagnostic["steps"]))
        self.assertEqual(checkouts, {path: {"path": path, "repository": repo, "ref": ref, "persist-credentials": False}
                                     for path, (repo, ref) in expected.items()})
        self.assertNotIn("EMULEBB_RUST_REPO", self.diagnostic["env"])
        replay = next(step for step in self.diagnostic["steps"] if step.get("id") == "replay")
        self.assertIn("diagnose-rust-android-apk-ci", replay["run"])
        for flag in ("--producer-run-id", "--producer-source-sha", "--apk-manifest-sha256", "--image",
                     "--diagnostic-build-ref", "--diagnostic-harness-ref", "--expected-cert-sha256"):
            self.assertIn(flag, replay["run"])
        self.assertEqual(replay["env"]["GH_TOKEN"], "${{ github.token }}")

    def test_producer_commit_is_only_data_for_the_pinned_executor(self):
        steps = self.diagnostic["steps"]
        replay = next(step for step in steps if step.get("id") == "replay")
        self.assertEqual(steps[-2], replay)
        self.assertEqual(replay["working-directory"], ".ci/emulebb-build")
        self.assertNotIn("uses", replay)
        self.assertIn('--producer-source-sha "$PRODUCER_SOURCE_SHA"', replay["run"])
        self.assertEqual(replay["env"]["PRODUCER_SOURCE_SHA"], "${{ inputs.diagnostic_source_sha }}")
        self.assertTrue(steps[-1]["uses"].startswith("actions/upload-artifact@"))
        producer, = (step for step in steps if step.get("id") == "producer")
        self.assertEqual(producer["working-directory"], ".ci/emulebb-build")
        self.assertEqual(producer["env"], {
            "GH_TOKEN": "${{ github.token }}", "PRODUCER_RUN_ID": "${{ inputs.diagnostic_run_id }}",
            "PRODUCER_SOURCE_SHA": "${{ inputs.diagnostic_source_sha }}"})
        self.assertEqual(producer["run"].replace("\\\n", "").split(), [
            "python", "-B", "-m", "emule_workspace", "read-rust-android-replay-pins-ci",
            "--producer-run-id", '"$PRODUCER_RUN_ID"', "--producer-source-sha", '"$PRODUCER_SOURCE_SHA"',
            "--github-output", '"$GITHUB_OUTPUT"'])
        for index, step in enumerate(steps[1:-2], start=1):
            if step is producer:
                continue
            if "steps.producer.outputs." in str(step) or step.get("uses", "").startswith("docker/"):
                self.assertLess(steps.index(producer), index)
            if step.get("with", {}).get("path") in {".ci/emulebb-build", ".ci/emulebb-build-tests"}:
                self.assertLess(index, steps.index(producer))
            self.assertNotIn("diagnostic_source_sha", str(step))
            self.assertNotIn("PRODUCER_SOURCE_SHA", str(step))

    def test_retained_evidence_is_only_the_ineligible_outer_public_projection(self):
        upload = self.diagnostic["steps"][-1]
        self.assertTrue(upload["uses"].startswith("actions/upload-artifact@"))
        self.assertEqual(upload["if"], "always()")
        self.assertEqual(upload["with"]["path"],
                         "${{ runner.temp }}/emulebb-rust-out/reports/android-emulator-boot/*/validation.json")
        self.assertIn("diagnostic", upload["with"]["name"])
        self.assertEqual(upload["with"]["if-no-files-found"], "warn")


if __name__ == "__main__":
    unittest.main()
