"""Keep GitHub intake aligned with the public backlog and release gates."""

from pathlib import Path
import unittest

import yaml


GITHUB = Path(__file__).resolve().parents[2] / ".github"
DELIVERY = (
    "https://github.com/emulebb/emulebb-tooling/blob/main/docs/reference/"
    "DELIVERY-POLICY.md#pull-requests-and-completion"
)
PRIVATE_REPORT = "https://github.com/emulebb/emulebb-rust/security/advisories/new"


class IssueTemplates(unittest.TestCase):
    def test_forms_request_evidence_without_a_preallocated_id(self):
        names = set()
        for name, kind in (("bug", "Bug"), ("feature", "Feature"), ("audit", "Task"), ("release", "Task")):
            with self.subTest(name=name):
                path = GITHUB / "ISSUE_TEMPLATE" / f"{name}.yml"
                form = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertEqual(form["type"], kind)
                self.assertTrue(form["name"].strip() and form["description"].strip())
                self.assertNotIn(form["name"], names)
                names.add(form["name"])
                self.assertNotIn("RUST-", form.get("title", ""))
                intro, *questions = form["body"]
                self.assertEqual(intro["type"], "markdown")
                instructions = intro["attributes"]["value"]
                self.assertIn(PRIVATE_REPORT, instructions)
                self.assertIn("redact", instructions.lower())
                fields = {field["id"]: field for field in questions}
                self.assertEqual(len(fields), len(questions))
                for key, field in fields.items():
                    self.assertRegex(key, r"^[a-z][a-z0-9_-]*$")
                    self.assertIn(field["type"], ("input", "textarea"))
                    self.assertTrue(field["attributes"]["label"].strip())
                for key, label in (("summary", "Summary"), ("acceptance", "Acceptance"),
                                   ("evidence", "Validation and evidence")):
                    self.assertEqual(fields[key]["attributes"]["label"], label)
                    self.assertIs(fields[key]["validations"]["required"], True)
                self.assertFalse(fields["references"].get("validations", {}).get("required"))
                self.assertIn("issue or specification", fields["references"]["attributes"]["label"])
                if name == "release":
                    self.assertIn(DELIVERY, instructions)
                    self.assertEqual(fields["handoff"]["attributes"]["label"], "Operator handoff")
                    self.assertIn("unpublished Stable rehearsal", fields["evidence"]["attributes"]["description"])

    def test_pr_prompts_link_ownership_compatibility_and_delivery(self):
        template = (GITHUB / "pull_request_template.md").read_text(encoding="utf-8")
        for prompt in ("owning issue", "wire behavior", "Credit contributors",
                       "Validation and evidence", "Redact", "companion PRs", "one PR per affected repository",
                       "DEFAULT_BRANCH_POLICY.md", DELIVERY):
            with self.subTest(prompt=prompt):
                self.assertIn(prompt, template)
