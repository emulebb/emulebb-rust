"""Coverage for the compile-free, exact-source release contract check."""

from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_release_contract as checker


class ReleaseContractTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.source = Path(tmp.name)
        self.workflows = self.source / ".github/workflows"
        self.workflows.mkdir(parents=True)
        self.pins = {"EMULEBB_RELEASE_VALIDATOR_REF": "a" * 40, "EMULEBB_APK_BUILD_REF": "a" * 40,
                     "EMULEBB_APK_BUILD_TESTS_REF": "b" * 40, "EMULEBB_BUILD_REF": "c" * 40}
        self.write_pins()
        (self.workflows / "nightly.yml").write_text("jobs: {}", encoding="utf-8")
        self.version("0.1.1")

    def write_pins(self):
        (self.workflows / "release.yml").write_text(yaml.safe_dump({"env": self.pins}), encoding="utf-8")

    def version(self, version):
        (self.source / "Cargo.toml").write_text(f'[workspace.package]\nversion="{version}"\n', encoding="utf-8")

    def test_output_only_accepts_a_single_full_validator_sha_from_the_selected_source(self):
        with patch.object(sys, "argv", ["check", "--source-sha", "d" * 40, "--print-validator"]), \
                patch.object(checker, "checked_checkout", return_value=self.source) as checked, \
                redirect_stdout(io.StringIO()) as output:
            checker.main()
        checked.assert_called_once_with(checker.ROOT, "d" * 40, label="Release contract source")
        self.assertEqual(output.getvalue(), "validator=" + "a" * 40 + "\n")
        for value in ("main", "F" * 40, None, 33, "a" * 40 + "\nother=1"):
            with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, "EMULEBB_RELEASE_VALIDATOR_REF"):
                self.pins["EMULEBB_RELEASE_VALIDATOR_REF"] = value
                self.write_pins()
                checker.release_pins(self.source)

    def test_validator_must_be_clean_and_integrated_before_loading_its_code(self):
        with patch.object(checker, "checked_checkout") as checkout, \
                patch.object(checker, "check_canonical_builder_workflows") as provenance, \
                patch.object(checker, "builder_module") as load:
            checkout.side_effect = RuntimeError("moved validator")
            with self.assertRaisesRegex(RuntimeError, "moved validator"):
                checker.check_contract(self.source, self.source)
            provenance.assert_not_called()
            checkout.side_effect = None
            provenance.side_effect = RuntimeError("unmerged validator")
            with self.assertRaisesRegex(RuntimeError, "unmerged validator"):
                checker.check_contract(self.source, self.source)
            load.assert_not_called()

    def test_contract_uses_validator_not_image_pin_and_only_checks_stable_inventory_for_numbered_versions(self):
        validator = self.source / "validator"
        with patch.object(checker, "checked_checkout", return_value=validator) as checkout, \
                patch.object(checker, "check_canonical_builder_workflows", return_value="e" * 40) as provenance, \
                patch.object(checker, "builder_module") as load, \
                patch.object(checker, "check_stable_inventory", return_value=["package"]) as inventory:
            result = checker.check_contract(self.source, validator)
            self.assertIn("0.1.1", result)
            checkout.assert_called_once_with(validator, "a" * 40, label="Release validator")
            provenance.assert_called_once_with(validator, "a" * 40)
            load.assert_called_once_with(validator, "release_workflow_contract")
            load.return_value.check_workflow.assert_called_once()
            load.return_value.check_nightly.assert_called_once()
            inventory.assert_called_once_with(self.source, validator, "0.1.1", "a" * 40, "b" * 40)
            inventory.reset_mock()
            self.pins["EMULEBB_APK_BUILD_REF"] = "c" * 40
            self.write_pins()
            with self.assertRaisesRegex(RuntimeError, "APK Builder"):
                checker.check_contract(self.source, validator)
            self.version("0.1.2-beta.1")
            self.assertIn("Skipped Stable inventory", checker.check_contract(self.source, validator))
            inventory.assert_not_called()
