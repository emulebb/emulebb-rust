from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "nightly_release.py"
# Resolve the same sibling modules when this file runs without the rest of the suite.
sys.path.insert(0, str(SCRIPT_PATH.parent))
SPEC = importlib.util.spec_from_file_location("nightly_release", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
NIGHTLY = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = NIGHTLY
SPEC.loader.exec_module(NIGHTLY)


class TestNightlyMetadata(unittest.TestCase):
    def test_metadata_schema_version_requires_one_exact_declaration(self) -> None:
        self.assertEqual(
            NIGHTLY.metadata_schema_version("pub const SCHEMA_VERSION: i64 = 25;\n"),
            25,
        )
        with self.assertRaisesRegex(RuntimeError, "exactly one"):
            NIGHTLY.metadata_schema_version("const SCHEMA_VERSION: u32 = 25;\n")

    def test_version_is_derived_from_promoted_beta(self) -> None:
        self.assertEqual(
            NIGHTLY.nightly_version("0.1.0-beta.2", "20261003", "9E43EA5E"),
            "0.1.0-beta.2.nightly.20261003.g9e43ea5e",
        )

    def test_version_rejects_unprefixed_or_short_hash(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid source commit"):
            NIGHTLY.nightly_version("0.1.0-beta.2", "20261003", "123")

    def test_version_derived_from_numbered_base_keeps_numeric_hashes_semver_safe(self) -> None:
        version = NIGHTLY.nightly_version("1.2.4", "20261211", "00123456")
        self.assertEqual(version, "1.2.4-nightly.20261211.g00123456")
        valid = f"rust-v{version}"
        tags = ["rust-v1.2.4.nightly.20261211.g00123456", "rust-v1.2.4", valid,
                "rust-v1.2.4-beta.1.nightly.20261211.g00123456"]
        self.assertEqual(NIGHTLY.latest_nightly_tag("1.2.4", tags), valid)
        self.assertTrue(NIGHTLY.published_nightly_for_date("1.2.4", "20261211", [{
            "tagName": valid, "publishedAt": "2026-12-11T12:00:00Z", "isPrerelease": True, "isDraft": False,
        }]))

    def test_first_nightly_for_next_version_uses_an_existing_release_ancestor(self) -> None:
        source, ancestor = "a" * 40, "b" * 40
        no_such_tag = subprocess.CalledProcessError(1, ["git", "merge-base"])
        with (mock.patch.object(NIGHTLY, "workspace_version_at_ref", return_value="1.2.4"),
              mock.patch.object(NIGHTLY, "github_releases", return_value=[]),
              mock.patch.object(NIGHTLY, "run", side_effect=no_such_tag),
              mock.patch.object(NIGHTLY, "git_output", side_effect=[source, "", ancestor]),
              mock.patch.object(NIGHTLY, "metadata_schema_version_at_ref", return_value=150),
              mock.patch.object(NIGHTLY, "release_notes_baseline", return_value=("rust-v1.2.3", ancestor))):
            result = NIGHTLY.metadata(date="20261211", force=True)
        self.assertEqual(result["previous_ref"], "rust-v1.2.3")
        self.assertEqual(result["version"], "1.2.4-nightly.20261211.gaaaaaaaa")

    def test_latest_tag_is_scoped_to_beta_and_uses_newest_first_order(self) -> None:
        tags = [
            "rust-v0.1.0-beta.2.nightly.20261003.g2222222",
            "rust-v0.1.0-beta.1.nightly.20261005.gbbbbbbb",
            "rust-v0.1.0-beta.2.nightly.20261002.g1111111",
            "rust-v0.1.0-beta.2.nightly.20261003.g9999999",
            "rust-v0.1.0-beta.2",
            "rust-v0.1.0-beta.2.nightly.bad.g3333333",
        ]
        self.assertEqual(
            NIGHTLY.latest_nightly_tag("0.1.0-beta.2", tags),
            "rust-v0.1.0-beta.2.nightly.20261003.g2222222",
        )

    def test_github_output_contains_only_scalars(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "github-output"
            NIGHTLY.write_github_output(output, {"version": "0.1.0", "should_build": "true"})
            self.assertEqual(output.read_text(encoding="utf-8"), "version=0.1.0\nshould_build=true\n")

    def test_published_nightly_is_scoped_to_beta_and_date(self) -> None:
        releases = [
            {
                "tagName": "rust-v0.1.0-beta.2.nightly.20261005.g1111111",
                "publishedAt": "2026-10-05T09:00:00Z",
                "isPrerelease": True,
                "isDraft": False,
            },
            {
                "tagName": "rust-v0.1.0-beta.1.nightly.20261006.g2222222",
                "publishedAt": "2026-10-06T09:00:00Z",
                "isPrerelease": True,
                "isDraft": False,
            },
            {
                "tagName": "rust-v0.1.0-beta.2.nightly.20261006.g3333333",
                "publishedAt": "2026-10-06T09:00:00Z",
                "isPrerelease": True,
                "isDraft": True,
            },
        ]
        self.assertTrue(
            NIGHTLY.published_nightly_for_date("0.1.0-beta.2", "20261005", releases)
        )
        self.assertFalse(
            NIGHTLY.published_nightly_for_date("0.1.0-beta.2", "20261006", releases)
        )

    def test_scheduled_retry_stops_after_one_published_nightly_per_date(self) -> None:
        self.assertFalse(
            NIGHTLY.should_build_nightly(
                force=False,
                publish=True,
                scheduled=True,
                tag_exists=False,
                published_for_date=True,
                source_changed=True,
                version="0.1.0-beta.2.nightly.20261006.g1111111",
            )
        )

    def test_manual_force_can_rebuild_candidate_but_not_republish_version(self) -> None:
        arguments = {
            "force": True,
            "scheduled": False,
            "tag_exists": True,
            "published_for_date": True,
            "source_changed": False,
            "version": "0.1.0-beta.2.nightly.20261006.g1111111",
        }
        self.assertTrue(NIGHTLY.should_build_nightly(publish=False, **arguments))
        with self.assertRaisesRegex(RuntimeError, "refusing to republish"):
            NIGHTLY.should_build_nightly(publish=True, **arguments)


class TestScheduledWorkflowSource(unittest.TestCase):
    def metadata(self, *, scheduled=True, qualification_error=None, force=False, publish=True, tags="", releases=(), live=None):
        source, previous = "a" * 40, "b" * 40

        def git(*arguments, **_kwargs):
            if arguments == ("rev-parse", "HEAD"):
                return source
            if arguments[0] == "tag":
                return tags
            if arguments == ("ls-remote", "--exit-code", "origin", "refs/heads/main"):
                return f"{live or source}\trefs/heads/main"
            if arguments == ("rev-parse", "rust-v0.1.0-beta.2^{commit}"):
                return previous
            self.fail(f"Unexpected metadata Git read: {arguments}")

        with (
            mock.patch.object(NIGHTLY, "git_output", side_effect=git),
            mock.patch.object(NIGHTLY, "workspace_version_at_ref", return_value="0.1.0-beta.2") as version,
            mock.patch.object(NIGHTLY, "github_releases", return_value=list(releases)),
            mock.patch.object(NIGHTLY, "metadata_schema_version_at_ref", return_value=25),
            mock.patch.object(NIGHTLY, "run", return_value=subprocess.CompletedProcess([], 0, "")),
            mock.patch.object(NIGHTLY, "verify_source_checks", side_effect=qualification_error) as verify,
        ):
            values = NIGHTLY.metadata(date="20261109", scheduled=scheduled, force=force, publish=publish)
        return values, verify, version

    def test_scheduled_nightly_qualifies_its_own_checkout(self):
        values, verify, version = self.metadata()
        self.assertEqual(values["sha"], "a" * 40)
        self.assertEqual(values["should_build"], "true")
        self.assertEqual(values["skip_reason"], "")
        verify.assert_called_once_with(
            "emulebb/emulebb-rust", "a" * 40, platform_profile="full", allow_pr_platform_checks=False, branch_diagnostic=False, poll_all=True,
        )
        version.assert_called_once_with("a" * 40)

    def test_scheduled_nightly_skips_if_main_moves_during_qualification(self):
        values, verify, _ = self.metadata(live="f" * 40)
        self.assertEqual(values["sha"], "a" * 40)
        self.assertEqual(values["should_build"], "false")
        self.assertIn("no longer the live main", values["skip_reason"])
        verify.assert_called_once()

    def test_scheduled_nightly_can_admit_a_long_running_source(self):
        with mock.patch.object(NIGHTLY.time, "monotonic", side_effect=[0, 1800]), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            values, verify, _ = self.metadata(qualification_error=[NIGHTLY.SourceChecksActive("running"), {}])
        self.assertEqual(values["should_build"], "true")
        self.assertEqual(verify.call_count, 2)
        sleep.assert_called_once_with(30)

    def test_unqualified_checkout_skips_without_selecting_an_older_source(self):
        reason = "Required CI latest workflow attempt must complete successfully"
        values, verify, version = self.metadata(qualification_error=NIGHTLY.SourceChecksNotReady(reason))
        self.assertEqual(values["sha"], "a" * 40)
        self.assertEqual(values["should_build"], "false")
        self.assertEqual(values["skip_reason"], reason)
        verify.assert_called_once_with(
            "emulebb/emulebb-rust", "a" * 40, platform_profile="full", allow_pr_platform_checks=False, branch_diagnostic=False, poll_all=True,
        )
        version.assert_called_once_with("a" * 40)

    def test_source_inventory_and_transport_errors_are_not_normal_skips(self):
        for error in (RuntimeError("Invalid Required CI workflow identity"),
                      json.JSONDecodeError("invalid inventory", "", 0),
                      subprocess.CalledProcessError(1, ["gh", "api"])):
            with self.subTest(error=type(error).__name__):
                with self.assertRaises(type(error)):
                    self.metadata(qualification_error=error)

    def test_manual_nonpublishing_force_does_not_require_ready_source_metadata(self):
        values, verify, _ = self.metadata(
            scheduled=False, force=True, publish=False,
            qualification_error=AssertionError("manual metadata must not query source qualification"),
        )
        self.assertEqual(values["sha"], "a" * 40)
        self.assertEqual(values["should_build"], "true")
        verify.assert_not_called()

    def test_manual_publication_cannot_republish_an_existing_tag(self):
        with self.assertRaisesRegex(RuntimeError, "refusing to republish existing nightly version"):
            self.metadata(scheduled=False, force=True, tags="rust-v0.1.0-beta.2.nightly.20261109.gaaaaaaaa")


class TestNightlyNotes(unittest.TestCase):
    def test_git_reads_use_the_selected_source_directory(self) -> None:
        candidate = Path("candidate-history")
        with mock.patch.object(NIGHTLY, "run") as run:
            run.return_value.stdout = "  source-value\n"
            self.assertEqual(NIGHTLY.git_output("rev-parse", "HEAD", root=candidate), "source-value")
        run.assert_called_once_with(("git", "rev-parse", "HEAD"), cwd=candidate)

    def test_notes_command_reads_all_history_and_schemas_from_candidate(self) -> None:
        candidate = Path("candidate-history")
        output = Path("notes-output.md")
        source_sha = "a" * 40
        responses = (
            source_sha,
            "b" * 40 + "\tfix: preserve verified data",
            "pub const SCHEMA_VERSION: i64 = 25;",
            "pub const SCHEMA_VERSION: i64 = 24;",
        )
        with (
            mock.patch.object(NIGHTLY, "git_output", side_effect=responses) as git,
            mock.patch.object(Path, "mkdir"),
            mock.patch.object(Path, "write_text") as write,
        ):
            self.assertEqual(NIGHTLY.main([
                "notes", "--version", "0.1.0-beta.2.nightly.20261108.gaaaaaaaa",
                "--previous-ref", "rust-v0.1.0-beta.2", "--source-root", str(candidate),
                "--output", str(output),
            ]), 0)
        self.assertEqual(git.call_args_list, [
            mock.call("rev-parse", "HEAD", root=candidate),
            mock.call("log", "--reverse", "--format=%H%x09%s", f"rust-v0.1.0-beta.2..{source_sha}", root=candidate),
            mock.call("show", f"{source_sha}:{NIGHTLY.METADATA_SCHEMA_PATH}", root=candidate),
            mock.call("show", f"rust-v0.1.0-beta.2:{NIGHTLY.METADATA_SCHEMA_PATH}", root=candidate),
        ])
        rendered = write.call_args.args[0]
        self.assertIn("changed from `24`", rendered)
        self.assertIn(source_sha, rendered)
        self.assertIn("Preserve verified data", rendered)

    def test_commit_subjects_are_grouped_and_linked(self) -> None:
        log = "\n".join(
            (
                "1" * 40 + "\tRUST-FEAT-037 feat: add PCP-first NAT traversal",
                "2" * 40 + "\tRUST-BUG-101 fix: preserve delayed Kad results",
                "3" * 40 + "\tINBOX: coalesce shared-directory watcher updates",
                "4" * 40 + "\tci: retain nightly packages",
            )
        )
        changes = NIGHTLY.changes_from_log(log)
        rendered = NIGHTLY.render_notes(
            version="0.1.0-beta.2.nightly.20261003.g9e43ea5e",
            previous_ref="rust-v0.1.0-beta.2",
            source_sha="9" * 40,
            schema_version=25,
            previous_schema_version=24,
            changes=changes,
        )
        self.assertIn("## Added", rendered)
        self.assertIn("RUST-FEAT-037: Add PCP-first NAT traversal.", rendered)
        self.assertIn("## Fixed", rendered)
        self.assertIn("## Changed", rendered)
        self.assertIn("## Engineering", rendered)
        self.assertIn("the universal eMule daemon", rendered)
        self.assertIn("long-running downloads and seeding from large libraries", rendered)
        self.assertIn("nightly beta was built from the verified source commit", rendered)
        self.assertIn("Metadata schema: `25` (changed from `24`", rendered)
        self.assertIn("Profile schema status: incompatible", rendered)
        self.assertIn("does not migrate, repair, or reset", rendered)
        self.assertIn("compare/rust-v0.1.0-beta.2...", rendered)
        self.assertNotIn("experimental profile", rendered)

    def test_unchanged_schema_is_explicit(self) -> None:
        rendered = NIGHTLY.render_notes(
            version="0.1.0-beta.2.nightly.20261003.g9e43ea5e",
            previous_ref="rust-v0.1.0-beta.2",
            source_sha="9" * 40,
            schema_version=25,
            previous_schema_version=25,
            changes=(),
        )

        self.assertIn("Metadata schema: `25` (unchanged", rendered)
        self.assertIn("Profile schema status: unchanged", rendered)
        self.assertIn("testing this nightly beta", rendered)
        self.assertNotIn("incompatible with the previous build", rendered)
        self.assertNotIn("experimental profile", rendered)

    def test_readme_matches_the_migration_registry_and_rejects_stale_ranges(self) -> None:
        NIGHTLY.verify_profile_guidance(NIGHTLY.ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in (
                (NIGHTLY.METADATA_SCHEMA_PATH, "pub const SCHEMA_VERSION: i64 = 205;"),
                (NIGHTLY.PROFILE_MIGRATION_PATH, "pub(super) const MIN_SUPPORTED_SCHEMA: i64 = 190;"),
            ):
                path = root / name
                path.parent.mkdir(parents=True)
                path.write_text(text, encoding="utf-8")
            readme = root / "README.md"
            valid = "Schema 205 opens directly. For schemas\n190–204, a backup is required."
            readme.write_text(valid, encoding="utf-8")
            NIGHTLY.verify_profile_guidance(root)
            for stale in (valid.replace("205", "204"), valid.replace("190", "191"),
                          valid.replace("204", "203"), valid + " " + valid, ""):
                with self.subTest(stale=stale), self.assertRaisesRegex(RuntimeError, "README.md"):
                    readme.write_text(stale, encoding="utf-8")
                    NIGHTLY.verify_profile_guidance(root)

    def test_numbered_highlights_stay_with_their_stable_release(self) -> None:
        for channel, version in (("stable", "0.1.2"), ("candidate", "0.1.2"), ("stable", "0.1.3")):
            with self.subTest(channel=channel, version=version):
                notes = NIGHTLY.render_notes(
                    version=version, channel=channel, previous_ref="rust-v0.1.1",
                    source_sha="9" * 40, schema_version=154, previous_schema_version=152,
                    minimum_upgrade_schema=147, changes=(),
                )
                current = (channel, version) == ("stable", "0.1.2")
                for marker in (
                    "Windows-1252 conversion", "recently confirmed peers with useful parts",
                    "**Shared addresses.**", "independent Buddy or server callback",
                    "automatic UPnP port", "previously verified port", "TCP and UDP leases",
                    "stops requesting new mappings", "recheck HighID", "learn the new ID",
                    "UDP replies use the current network binding",
                ):
                    self.assertEqual(marker in notes, current, marker)
                if current:
                    self.assertLess(notes.index("Retry delivery"), notes.index("## Profile compatibility"))
                    self.assertIn("**Sources**", notes)
                    self.assertIn("**Minimum complete sources**", notes)
                    self.assertIn("**Reported by peer**", notes)
                    self.assertIn("**Reported file names**", notes)
                    self.assertIn("Universal2 disk image returns", notes)
                    self.assertIn('(alpha OR beta) AND "red pine"', notes)
                    self.assertIn("without using a result slot", notes)
                    self.assertIn("at least a second after a reply", notes)
                    self.assertIn("Classic HighID file offers", notes)
                    self.assertIn("publication limits", notes)
                    self.assertIn("**Reload IP filter**", notes)
                    self.assertIn("**Loaded SHA-256**", notes)
                    self.assertIn("previous index stays active", notes)
                    self.assertIn("**Reported metadata**", notes)
                    self.assertIn("A conflicting tag still excludes that reply", notes)
                    self.assertIn("A full keyword cache keeps live records", notes)
                    self.assertIn("no current publisher", notes)
                    self.assertIn("Files omitted during a library change need a fresh attempt", notes)
                    self.assertIn("Kad publication window completed", notes)
                    self.assertIn("**Maximum Kad Buddy slots**", notes)
                    self.assertIn("a second copy", notes)
                    self.assertIn("https://github.com/emulebb/emulebb-rust/issues/231", notes)
                    self.assertIn("https://github.com/emulebb/emulebb-rust/issues/720", notes)
                    self.assertIn("source replies", notes)
                    self.assertIn("Global server searches stream results", notes)
                    self.assertIn("limit optional file verification hints", notes)
                    self.assertIn("without advertising unconfirmed parts", notes)
                    self.assertIn("public IP change", notes)
                    self.assertIn("retries the scan", notes)
                    self.assertIn("pasted links or files from a peer", notes)
                    self.assertIn("retrying unresolved items", notes)
                    self.assertIn("which link was interrupted and which links were skipped", notes)
                    self.assertIn("check **Downloads** before pasting", notes)
                    self.assertIn("another eligible copy", notes)
                    self.assertIn("New upload requests recheck", notes)
                    self.assertIn("Hidden WebUI tabs pause routine reads", notes)
                    self.assertIn("expired source request history", notes)
                    self.assertIn("package index on the release page", notes)
                    self.assertNotIn("package index below", notes)
                    self.assertIn("On Android, automatic list downloads are off by default.", notes)
                    self.assertIn("Fetch initial discovery lists automatically", notes)
                    for marker in ("LowID recovery", "VPN port", "check-backup", "Kad", "support report"):
                        self.assertIn(marker, notes)
                else:
                    self.assertNotIn("What changed in 0.1.2", notes)
                    self.assertNotIn("Universal2 disk image returns", notes)
                    self.assertNotIn("**Server connections.**", notes)
                    self.assertNotIn("**Reload IP filter**", notes)
                    self.assertNotIn("**Media searches.**", notes)
                    self.assertNotIn("**Kad cache.**", notes)
                    self.assertNotIn("Kad publication window completed", notes)

    def test_preflight_notes_defer_platform_claims_until_inventory_is_verified(self) -> None:
        for channel in ("nightly", "candidate", "beta"):
            version = "0.1.0-beta.2" + (".nightly.20261003.g9e43ea5e" if channel == "nightly" else "")
            with self.subTest(channel=channel):
                rendered = NIGHTLY.render_notes(
                    version=version, channel=channel, previous_ref="rust-v0.1.0-beta.1",
                    source_sha="9" * 40, schema_version=25, previous_schema_version=25,
                    changes=(),
                )
                self.assertNotIn("Android developer archives", rendered)
                self.assertNotIn("experimental CLI", rendered)
                self.assertNotIn("## Downloads", rendered)


class TestReleaseDocuments(unittest.TestCase):
    def test_upgrade_floor_comes_from_the_immutable_source(self):
        revision = "a" * 40
        root = Path("candidate")
        with mock.patch.object(NIGHTLY, "git_output", side_effect=[
            NIGHTLY.PROFILE_MIGRATION_PATH, "pub(super) const MIN_SUPPORTED_SCHEMA: i64 = 149;",
        ]) as git:
            self.assertEqual(NIGHTLY.minimum_upgrade_schema_at_ref(revision, root=root), 149)
            self.assertEqual(git.call_args_list[-1], mock.call(
                "show", f"{revision}:{NIGHTLY.PROFILE_MIGRATION_PATH}", root=root,
            ))

    def test_default_baseline_ignores_nightlies_and_resolves_a_tag_only_once(self):
        source, baseline = "a" * 40, "b" * 40
        root = Path("candidate-history")
        responses = ["rust-v0.1.0-beta.9.nightly.20261108.gaaaaaaaa\nrust-v0.1.0-beta.2\nrust-v0.1.0-beta.1",
                     source, baseline, ""]
        with mock.patch.object(NIGHTLY, "git_output", side_effect=responses) as git:
            self.assertEqual(NIGHTLY.release_notes_baseline(source, "", root=root),
                             ("rust-v0.1.0-beta.1", baseline))
        resolves = [call for call in git.call_args_list if call.args[:2] == ("rev-parse", "--verify")]
        self.assertEqual(len(resolves), 2)
        self.assertEqual(git.call_args_list[-1], mock.call("merge-base", "--is-ancestor", baseline, source, root=root))

    def test_no_formal_ancestor_fails_instead_of_inventing_release_notes(self):
        with mock.patch.object(NIGHTLY, "git_output", return_value=""):
            with self.assertRaisesRegex(RuntimeError, "earlier numbered or beta release ancestor"):
                NIGHTLY.release_notes_baseline("a" * 40, "", root=Path("candidate"))

    def test_stable_baseline_prefers_a_numbered_ancestor_and_keeps_the_launch_fallback(self):
        source, baseline = "a" * 40, "b" * 40
        stable, beta = "rust-v0.1.0", "rust-v0.1.0-beta.2"
        tags = f"{beta}\n{stable}\nrust-v0.0.9"
        root = Path("candidate-history")
        for previous_ref, tag_list, resolutions, selected in (
            ("", tags, [baseline], stable),
            ("", f"{beta}\n{stable}", [source, baseline], beta),
            (beta, None, [baseline], beta),
        ):
            with self.subTest(previous_ref=previous_ref, selected=selected):
                responses = [] if tag_list is None else [tag_list]
                responses += [*resolutions, ""]
                with mock.patch.object(NIGHTLY, "git_output", side_effect=responses) as git:
                    self.assertEqual(NIGHTLY.release_notes_baseline(source, previous_ref, root=root,
                                                                    prefer_stable=True),
                                     (selected, baseline))
                if previous_ref:
                    self.assertEqual(git.call_args_list[0],
                                     mock.call("rev-parse", "--verify", f"{previous_ref}^{{commit}}", root=root))

    def test_non_ancestor_baseline_is_rejected(self):
        failure = subprocess.CalledProcessError(1, ["git", "merge-base"])
        with mock.patch.object(NIGHTLY, "git_output", side_effect=["b" * 40, failure]):
            with self.assertRaisesRegex(RuntimeError, "must be an ancestor"):
                NIGHTLY.release_notes_baseline("a" * 40, "rust-v0.1.0-beta.2", root=Path("candidate"))

    def test_source_mismatch_fails_before_creating_any_documents(self):
        with mock.patch.object(NIGHTLY, "git_output", return_value="b" * 40), mock.patch.object(Path, "mkdir") as mkdir:
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                NIGHTLY.write_release_documents(version="0.1.0-beta.2", channel="candidate", source_sha="a" * 40,
                                                source_root=Path("candidate"), previous_ref="", output_dir=Path("documents"))
            mkdir.assert_not_called()

    def test_each_channel_has_truthful_documents_from_immutable_candidate_objects(self):
        source, baseline = "a" * 40, "b" * 40
        candidate = Path("candidate-history")
        for channel in ("candidate", "beta", "nightly", "stable"):
            with self.subTest(channel=channel), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / "documents"
                version = "0.1.0-beta.2" + (".nightly.20261109.gaaaaaaaa" if channel == "nightly" else "")
                if channel == "stable":
                    version = "1.0.0"
                responses = [source, "c" * 40 + "\tfix: preserve verified data",
                             "pub const SCHEMA_VERSION: i64 = 25;", "pub const SCHEMA_VERSION: i64 = 24;"]
                with (mock.patch.object(NIGHTLY, "release_notes_baseline",
                                        return_value=("rust-v0.1.0-beta.1", baseline)) as select_baseline,
                      mock.patch.object(NIGHTLY, "minimum_upgrade_schema_at_ref",
                                        return_value=24 if channel in {"stable", "nightly"} else None),
                      mock.patch.object(NIGHTLY, "git_output", side_effect=responses) as git):
                    NIGHTLY.write_release_documents(version=version, channel=channel, source_sha=source,
                                                    source_root=candidate, previous_ref="rust-v0.1.0-beta.1", output_dir=output)
                select_baseline.assert_called_once_with(source, "rust-v0.1.0-beta.1", root=candidate,
                                                        prefer_stable=channel == "stable")
                notes = (output / f"RELEASE-{version}-NOTES.md").read_text()
                changelog = (output / f"RELEASE-{version}-CHANGELOG.md").read_text()
                self.assertIn("Preserve verified data", changelog)
                self.assertIn(f"compare/{baseline}...{source}", notes)
                if channel == "stable":
                    self.assertIn("uses metadata schema `25`", notes)
                    self.assertIn("Supported profile schemas range from `24` to `25`", notes)
                    self.assertIn("backs up the database and any existing bootstrap TOML", notes)
                elif channel == "nightly":
                    self.assertIn("upgrades the previous profile after taking a backup", notes)
                    self.assertIn("Supported source schemas start at `24`", notes)
                else:
                    self.assertIn("does not migrate, repair, or reset", notes)
                if channel == "nightly":
                    self.assertIn("manual recovery requires direct access to private app storage", notes)
                self.assertEqual(len(list(output.iterdir())), 2)
                if channel in {"beta", "nightly", "stable"}:
                    self.assertNotIn("Preserve verified data", notes)
                    self.assertIn("## Profile compatibility", changelog)
                if channel == "candidate":
                    self.assertIn("Validation candidate", notes)
                    self.assertNotIn("from `main`", notes)
                self.assertTrue(all(call.kwargs.get("root") == candidate for call in git.call_args_list))
                self.assertEqual(git.call_args_list[1].args[-1], f"{baseline}..{source}")
                self.assertEqual(git.call_args_list[-1].args[-1], f"{baseline}:{NIGHTLY.METADATA_SCHEMA_PATH}")

    def test_stable_note_uses_the_upgrade_floor_even_with_an_earlier_comparison_baseline(self):
        notes = NIGHTLY.render_notes(
            version="0.0.0", channel="stable", previous_ref="rust-v0.1.0-beta.2", source_sha="a" * 40,
            schema_version=150, previous_schema_version=22, minimum_upgrade_schema=147, changes=(),
        )
        self.assertIn("Comparison baseline: `rust-v0.1.0-beta.2`", notes)
        self.assertIn("Supported profile schemas range from `147` to `150`", notes)
        self.assertIn("For profiles older than schema `147`, start with a fresh profile", notes)
        self.assertNotIn("incompatible with the previous build", notes)

    def test_large_stable_history_keeps_the_page_compact_and_retains_every_commit(self):
        source, baseline = "a" * 40, "b" * 40
        history = "\n".join(f"{index:040x}\tfix: keep transfer {index} after an upgrade" for index in range(1, 1501))
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "documents"
            responses = [source, history, "pub const SCHEMA_VERSION: i64 = 150;", "pub const SCHEMA_VERSION: i64 = 147;"]
            with (mock.patch.object(NIGHTLY, "release_notes_baseline", return_value=("rust-v0.1.0-beta.2", baseline)),
                  mock.patch.object(NIGHTLY, "minimum_upgrade_schema_at_ref", return_value=147),
                  mock.patch.object(NIGHTLY, "git_output", side_effect=responses)):
                NIGHTLY.write_release_documents(version="0.1.0", channel="stable", source_sha=source,
                                                source_root=Path("candidate"), previous_ref="", output_dir=output)
            notes = (output / "RELEASE-0.1.0-NOTES.md").read_text(encoding="utf-8")
            changelog = (output / "RELEASE-0.1.0-CHANGELOG.md").read_text(encoding="utf-8")
        self.assertNotIn("Keep transfer ", notes)
        self.assertIn("## Profile compatibility", changelog)
        self.assertIn("Keep transfer 1500 after an upgrade", changelog)
        self.assertEqual(changelog.count("Keep transfer "), 1500)
        self.assertIn("Keep transfer 1 after an upgrade", changelog)

    def test_nightly_from_a_numbered_baseline_keeps_its_release_body_compact(self):
        history = "\n".join(f"{index:040x}\tfix: keep transfer {index} after an upgrade" for index in range(1, 1501))
        notes = NIGHTLY.render_notes(
            version="0.1.0-nightly.20261214.gaaaaaaaa", channel="nightly", previous_ref="rust-v0.1.0-beta.2",
            source_sha="a" * 40, previous_sha="b" * 40, schema_version=150, previous_schema_version=147,
            minimum_upgrade_schema=147, changes=NIGHTLY.changes_from_log(history),
        )
        self.assertEqual(notes.count("- Keep transfer "), 12)
        self.assertIn("Latest 12 of 1500 changes.", notes)
        self.assertIn("Keep transfer 1500 after an upgrade", notes)
        self.assertIn(f"compare/{'b' * 40}...{'a' * 40}", notes)
        self.assertLess(len(notes), 125_000)

    def test_nightly_cannot_silently_pick_a_different_baseline(self):
        with mock.patch.object(NIGHTLY, "git_output", return_value="a" * 40):
            with self.assertRaisesRegex(RuntimeError, "selected previous release ref"):
                NIGHTLY.write_release_documents(version="0.1.0-beta.2.nightly.20261109.gaaaaaaaa", channel="nightly",
                                                source_sha="a" * 40, source_root=Path("candidate"), previous_ref="",
                                                output_dir=Path("documents"))


class TestNightlyGatesAndRetention(unittest.TestCase):
    def test_required_checks_use_stable_aggregate_names(self) -> None:
        self.assertEqual(
            NIGHTLY.REQUIRED_SOURCE_CHECKS,
            ("Required CI", "Required CodeQL"),
        )

    def test_pruning_never_selects_formal_or_non_prerelease_tags(self) -> None:
        releases = [
            {
                "tagName": f"rust-v0.1.0-beta.2.nightly.202610{day:02d}.g{day:07x}",
                "createdAt": f"2026-10-{day:02d}T02:17:00Z",
                "isPrerelease": True,
            }
            for day in range(1, 5)
        ]
        releases.extend(
            (
                {"tagName": NIGHTLY.PROFILE_UPGRADE_NIGHTLY_TAG, "createdAt": "2026-09-30T00:00:00Z",
                 "isPrerelease": True},
                {"tagName": "rust-v0.1.0-beta.2", "createdAt": "2026-10-05T00:00:00Z", "isPrerelease": True},
                {
                    "tagName": "rust-v0.1.0-beta.2.nightly.20261006.gabcdef0",
                    "createdAt": "2026-10-06T00:00:00Z",
                    "isPrerelease": False,
                },
            )
        )
        self.assertEqual(
            NIGHTLY.nightly_tags_to_prune(releases, keep=2),
            [
                "rust-v0.1.0-beta.2.nightly.20261002.g0000002",
                "rust-v0.1.0-beta.2.nightly.20261001.g0000001",
            ],
        )

    def test_stable_desktop_always_uses_the_numbered_profile_baseline(self) -> None:
        pins = NIGHTLY.stable_profile_baseline()
        candidate = NIGHTLY.workspace_version().split("-", 1)[0]
        series, patch = candidate.rsplit(".", 1)
        for version in (candidate, f"{series}.{int(patch) + 1}"):
            stable = NIGHTLY.desktop_baseline_outputs("stable", version)
            self.assertEqual(stable["desktop_baseline"], "stable")
            self.assertEqual(stable["desktop_baseline_version"], pins["version"])
            self.assertEqual(stable["desktop_baseline_schema"], str(pins["schema"]))
            self.assertEqual(stable["desktop_baseline_source"], pins["sourceSha"])
            self.assertEqual(stable["desktop_baseline_windows_sha256"], pins["desktop"]["windows-x64"])
            self.assertEqual(stable["desktop_baseline_linux_sha256"], pins["desktop"]["linux-amd64-musl"])
        with self.assertRaisesRegex(RuntimeError, "precede"):
            NIGHTLY.desktop_baseline_outputs("stable", pins["version"])
        self.assertEqual(NIGHTLY.desktop_baseline_outputs("nightly", candidate)["desktop_baseline"], "nightly")

    def test_stable_profile_baseline_must_be_previous_published_stable(self) -> None:
        def release(tag, **overrides):
            return {"tag_name": f"rust-v{tag}", "draft": False, "prerelease": False,
                    "published_at": "2026-12-17T00:00:00Z", **overrides}
        rows = [release("0.1.10"), release("0.1.2"), release("0.1.1"), release("0.1.0"),
                release("0.1.9", draft=True), release("0.1.8", prerelease=True)]
        with mock.patch.dict(sys.modules, {"release_publish": mock.Mock(gh_rows=mock.Mock(return_value=rows))}):
            NIGHTLY.verify_preceding_stable("0.1.1", "0.1.2")
            with self.assertRaisesRegex(RuntimeError, "preceding published"):
                NIGHTLY.verify_preceding_stable("0.1.0", "0.1.2")
            NIGHTLY.verify_preceding_stable("0.1.2", "0.1.10")
            with self.assertRaisesRegex(RuntimeError, "preceding published"):
                NIGHTLY.verify_preceding_stable("0.1.0", "0.1.10")

    def test_published_stable_profile_assets_require_owner_version_and_byte_identity(self) -> None:
        pins = NIGHTLY.stable_profile_baseline()
        tag = "rust-v" + pins["version"]
        source = pins["sourceSha"]
        expected = dict(NIGHTLY._desktop_fixtures(pins).values())
        release = {"tag_name": tag, "draft": False, "prerelease": False, "id": 11}
        assets = [{"name": f"emulebb-{tag}-{suffix}", "state": "uploaded", "size": 10,
                   "digest": f"sha256:{digest}"} for suffix, digest in expected.items()]
        for rows, metadata, commit, error in (
            (assets, release, source, None),
            (assets, release, "b" * 40, "tag differs"),
            (assets, {**release, "prerelease": True}, source, "exact published release"),
            ([{**assets[0], "digest": "sha256:" + "d" * 64}, assets[1]], release, source, "metadata differs"),
        ):
            with self.subTest(error=error):
                responses = [subprocess.CompletedProcess("gh api", 0, stdout=value)
                             for value in (commit, json.dumps(metadata))]
                publisher = mock.Mock(gh_rows=mock.Mock(return_value=rows))
                with (mock.patch.dict(sys.modules, {"release_publish": publisher}),
                      mock.patch.object(NIGHTLY, "run", side_effect=responses)):
                    if error:
                        with self.assertRaisesRegex(RuntimeError, error):
                            NIGHTLY.verify_published_profile_assets(tag, source, expected, prerelease=False)
                    else:
                        receipt = NIGHTLY.verify_published_profile_assets(tag, source, expected, prerelease=False)
                        self.assertEqual(len(receipt["assets"]), 2)

    def test_stable_profile_download_waits_for_verified_bytes_on_both_platforms(self) -> None:
        payload = b"complete previous stable package"
        pins = NIGHTLY.stable_profile_baseline()
        tag = "rust-v" + pins["version"]

        def download(command, **kwargs):
            self.assertEqual(command[:4], ["gh", "release", "download", tag])
            self.assertTrue(kwargs["check"])
            self.assertIsNone(kwargs.get("timeout"))
            Path(command[-1]).write_bytes(payload)

        for platform in ("windows-x64", "linux-amd64-musl"):
            with (self.subTest(platform=platform), tempfile.TemporaryDirectory() as directory,
                  mock.patch.dict(pins["desktop"], {platform: hashlib.sha256(payload).hexdigest()}),
                  mock.patch.object(NIGHTLY, "stable_profile_baseline", return_value=pins),
                  mock.patch.object(NIGHTLY.subprocess, "run", side_effect=download)):
                output = Path(directory) / "fixture"
                NIGHTLY.download_profile_upgrade_fixture(output, platform, baseline="stable")
                self.assertEqual(output.read_bytes(), payload)

    def test_windows_import_matrix_rejects_duplicates_extras_and_wrong_names(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder)
            schema = source / NIGHTLY.METADATA_SCHEMA_PATH
            schema.parent.mkdir(parents=True)
            schema.write_text("pub const SCHEMA_VERSION: i64 = 155;\n", encoding="utf-8")
            cases = sorted(NIGHTLY.required_windows_profile_import_cases(155))
            self.assertEqual(len(cases), 16)
            NIGHTLY.verify_windows_profile_import_cases(source, cases)
            for actual, detail in (([*cases, cases[0]], "duplicates"),
                                   ([*cases, "extra"], "unexpected"),
                                   ([*cases[:-1], "wrong-name"], "unexpected"),
                                   ([*cases[:-1], cases[0]], "duplicates")):
                with self.subTest(actual=actual), self.assertRaisesRegex(RuntimeError, detail + r" \['"):
                    NIGHTLY.verify_windows_profile_import_cases(source, actual)
            with self.assertRaisesRegex(RuntimeError, "schema 150 or newer"):
                NIGHTLY.required_windows_profile_import_cases(149)

    def test_windows_profile_evidence_must_cover_both_flavors_and_every_schema(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            schema = root / NIGHTLY.METADATA_SCHEMA_PATH
            schema.parent.mkdir(parents=True)
            schema.write_text("pub const SCHEMA_VERSION: i64 = 151;\n", encoding="utf-8")
            report = root / "imports.xml"
            profiles = ("published-nightly", "schema-149", "schema-150", "current")
            names = [f"test_operator_import_reuses_shareddir_hashes_with_existing_profile[{profile}-{flavor}]"
                     for profile in profiles for flavor in ("stock", "mfc")]
            valid = ('<testsuites><testsuite tests="8" skipped="0" failures="0" errors="0">'
                     + "".join(f'<testcase name="{name}"/>' for name in names)
                     + '</testsuite></testsuites>')
            report.write_text(valid, encoding="utf-8")
            self.assertEqual(NIGHTLY.main(["verify-windows-profile-imports", "--source-root", folder,
                                           "--report", str(report)]), 0)
            for fault in (valid.replace('skipped="0"', 'skipped="1"'),
                          valid.replace('/>', '><skipped/></testcase>', 1),
                          valid.replace('/>', '><failure/></testcase>', 1),
                          valid.replace('/>', '><error/></testcase>', 1),
                          valid.replace('tests="8"', 'tests="9"'),
                          valid.replace(f'name="{names[1]}"', ""),
                          valid.replace(names[0], names[1]), valid.replace(names[3], names[2]),
                          valid.replace(f'<testcase name="{names[-1]}"/>', "")):
                with self.subTest(fault=fault), self.assertRaises(RuntimeError):
                    report.write_text(fault, encoding="utf-8")
                    NIGHTLY.verify_windows_profile_imports(report, root)
            report.write_text(valid, encoding="utf-8")
            schema.write_text("pub const SCHEMA_VERSION: i64 = 152;\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Incomplete Windows import matrix"):
                NIGHTLY.verify_windows_profile_imports(report, root)

    def test_profile_upgrade_fixture_rejects_substituted_bytes(self) -> None:
        def download(command, **kwargs):
            self.assertIn(NIGHTLY.PROFILE_UPGRADE_NIGHTLY_TAG, command)
            self.assertIsNone(kwargs.get("timeout"))
            Path(command[-1]).write_bytes(b"different zip bytes")

        with tempfile.TemporaryDirectory() as directory, mock.patch.object(NIGHTLY, "run", side_effect=download):
            output = Path(directory) / "fixture.zip"
            with self.assertRaisesRegex(RuntimeError, "pinned SHA-256"):
                NIGHTLY.download_profile_upgrade_fixture(output)
            self.assertFalse(output.exists())

    def test_profile_upgrade_inventory_rejects_changed_published_inputs_before_download(self) -> None:
        tag = NIGHTLY.PROFILE_UPGRADE_NIGHTLY_TAG
        source = "808e0c0191e73ca32bcb9abedbdd37c747152968"
        builder_sha = "b" * 40
        release = {"tag_name": tag, "draft": False, "prerelease": True, "id": 10}
        suffixes = list(NIGHTLY.PROFILE_UPGRADE_FIXTURES.values())
        assets = [{"name": f"emulebb-{tag}-{suffix}", "state": "uploaded", "size": 10,
                   "digest": f"sha256:{digest}"} for suffix, digest in suffixes]
        with tempfile.TemporaryDirectory() as directory:
            builder = Path(directory)
            publisher = mock.Mock()
            publisher.checked_checkout.return_value = builder
            with mock.patch.dict(sys.modules, {"release_publish": publisher}):
                for rows, github_release, commit, error in (
                    (assets, release, source, None),
                    (assets[1:], release, source, "Missing or repeated"),
                    ([*assets, assets[0]], release, source, "Missing or repeated"),
                    ([{**assets[0], "digest": "sha256:" + "d" * 64}, *assets[1:]], release, source, "metadata differs"),
                    ([{**assets[0], "state": "starter"}, *assets[1:]], release, source, "metadata differs"),
                    (assets, {**release, "draft": True}, source, "exact published"),
                    (assets, release, "d" * 40, "tag differs"),
                ):
                    responses = [subprocess.CompletedProcess("gh api", 0, stdout=value)
                                 for value in (commit, json.dumps(github_release))]
                    with (self.subTest(error=error, asset_count=len(rows)),
                          mock.patch.object(publisher, "gh_rows", return_value=rows) as list_assets,
                          mock.patch.object(NIGHTLY, "run", side_effect=responses) as query):
                        if error:
                            with self.assertRaisesRegex(RuntimeError, error):
                                NIGHTLY.verify_profile_upgrade_fixtures(builder, builder_sha)
                        else:
                            receipt = NIGHTLY.verify_profile_upgrade_fixtures(builder, builder_sha)
                            self.assertEqual((receipt["tag"], receipt["sourceSha"]), (tag, source))
                            self.assertEqual(len(receipt["assets"]), 2)
                            list_assets.assert_called_once_with("repos/emulebb/emulebb-rust/releases/10/assets?per_page=100")
                        self.assertTrue(all(call.args[0][:2] == ("gh", "api") for call in query.call_args_list))
                pins = NIGHTLY.stable_profile_baseline()
                stable_tag = "rust-v" + pins["version"]
                stable_expected = dict(NIGHTLY._desktop_fixtures(pins).values())
                stable_expected.update({
                    "android-universal.apk": pins["android"]["apkSha256"],
                    "android-universal.apk.manifest.json": pins["android"]["manifestSha256"],
                })
                legacy_receipt, stable_receipt = {"tag": tag}, {"tag": stable_tag}
                candidate = NIGHTLY.workspace_version().split("-", 1)[0]
                with (mock.patch.object(NIGHTLY, "verify_preceding_stable") as previous,
                      mock.patch.object(NIGHTLY, "verify_published_profile_assets",
                                        side_effect=(legacy_receipt, stable_receipt)) as verify_assets):
                    receipt = NIGHTLY.verify_profile_upgrade_fixtures(
                        builder, builder_sha, desktop_baseline="stable", candidate_version=candidate,
                    )
                previous.assert_called_once_with(pins["version"], candidate)
                self.assertEqual(verify_assets.call_args_list, [
                    mock.call(tag, source, dict(NIGHTLY.PROFILE_UPGRADE_FIXTURES.values()), prerelease=True),
                    mock.call(stable_tag, pins["sourceSha"], stable_expected, prerelease=False),
                ])
                self.assertIs(receipt["stableBaseline"], stable_receipt)
            publisher.checked_checkout.assert_called_with(builder, builder_sha, label="Profile-upgrade Builder")


class TestSourceWorkflowEligibility(unittest.TestCase):
    def setUp(self) -> None:
        self.sha = "a" * 40
        self.ci = {"id": 20, "run_number": 8, "run_attempt": 2, "head_sha": self.sha, "path": ".github/workflows/ci.yml", "event": "push",
                   "status": "completed", "conclusion": "success"}
        self.codeql = {**self.ci, "id": 30, "run_number": 15, "run_attempt": 1, "path": ".github/workflows/codeql.yml"}
        self.optional = {**self.ci, "id": 40, "run_number": 4, "run_attempt": 1, "path": ".github/workflows/optional-platforms.yml"}
        self.runs = {"ci.yml": [{**self.ci, "id": 10, "run_number": 7, "conclusion": "failure"}, self.ci],
                     "codeql.yml": [self.codeql], "optional-platforms.yml": [self.optional]}
        self.jobs = {"ci.yml": [{"id": 200, "run_id": 20, "run_attempt": 2, "head_sha": self.sha,
                                 "name": "Required CI", "status": "completed", "conclusion": "success"}],
                     "codeql.yml": [{"id": 300, "run_id": 30, "run_attempt": 1, "head_sha": self.sha,
                                     "name": "Required CodeQL", "status": "completed", "conclusion": "success"}],
                     "optional-platforms.yml": [{"id": 400, "run_id": 40, "run_attempt": 1, "head_sha": self.sha,
                                                 "name": "Optional Platform CI", "status": "completed", "conclusion": "success"}]}
        self.calls = []
        patcher = mock.patch.object(NIGHTLY, "run", side_effect=self.respond)
        patcher.start()
        self.addCleanup(patcher.stop)

    def respond(self, command, **_kwargs):
        self.calls.append(command)
        self.assertEqual(command[:4], ("gh", "api", "--paginate", "--slurp"))
        endpoint = command[-1]
        for workflow, run_id, attempt in (("ci.yml", 20, 2), ("codeql.yml", 30, 1), ("optional-platforms.yml", 40, 1)):
            if f"/workflows/{workflow}/runs?" in endpoint:
                self.assertIn(f"head_sha={self.sha}", endpoint)
                pages = [{"workflow_runs": self.runs[workflow][:1]}, {"workflow_runs": self.runs[workflow][1:]}]
                break
            if f"/runs/{run_id}/attempts/{attempt}/jobs?" in endpoint:
                pages = [{"jobs": []}, {"jobs": self.jobs[workflow]}]
                break
        else:
            self.fail(f"Unexpected eligibility request: {endpoint}")
        return subprocess.CompletedProcess(command, 0, json.dumps(pages))

    def verify(self):
        return NIGHTLY.verify_source_checks("example/project", self.sha)

    def test_latest_success_and_exact_attempt_aggregate_are_required_across_all_pages(self) -> None:
        self.runs["ci.yml"].reverse()
        self.assertEqual(self.verify(), {
            "Required CI": {"runId": 20, "runNumber": 8, "runAttempt": 2, "jobId": 200},
            "Required CodeQL": {"runId": 30, "runNumber": 15, "runAttempt": 1, "jobId": 300},
            "Optional Platform CI": {"runId": 40, "runNumber": 4, "runAttempt": 1, "jobId": 400},
        })
        self.assertEqual(len(self.calls), 6)

    def test_branch_diagnostic_requires_the_exact_full_dispatch_and_cannot_qualify_a_release(self):
        self.runs["ci.yml"] = [{**self.ci, "event": "workflow_dispatch"}]
        self.jobs["ci.yml"][0]["name"] = "Ad-hoc CI (full)"
        evidence = NIGHTLY.verify_source_checks("example/project", self.sha, platform_profile="windows-linux",
                                              branch_diagnostic=True)
        self.assertEqual(set(evidence), {"Ad-hoc CI (full)", "Required CodeQL"})
        with self.assertRaises(NIGHTLY.SourceChecksPending):
            NIGHTLY.verify_source_checks("example/project", self.sha, platform_profile="windows-linux")
        with self.assertRaisesRegex(RuntimeError, "unpublished Windows and Linux profile"):
            NIGHTLY.verify_source_checks("example/project", self.sha, branch_diagnostic=True)
        self.jobs["ci.yml"][0]["name"] = "Ad-hoc CI (preflight)"
        with self.assertRaisesRegex(RuntimeError, r"Ad-hoc CI \(full\).*aggregate job"):
            NIGHTLY.verify_source_checks("example/project", self.sha, platform_profile="windows-linux",
                                         branch_diagnostic=True)

    def test_optional_platform_failure_blocks_full_but_not_explicit_scoped_qualification(self):
        self.runs["optional-platforms.yml"] = [{**self.optional, "conclusion": "failure"}]
        with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "Optional Platform CI latest"):
            self.verify()
        self.calls.clear()
        evidence = NIGHTLY.verify_source_checks("example/project", self.sha, platform_profile="windows-linux")
        self.assertEqual(set(evidence), {"Required CI", "Required CodeQL"})
        self.assertFalse(any("optional-platforms" in call[-1] for call in self.calls))

    def test_unpublished_pr_candidate_reuses_the_exact_nested_platform_check(self):
        self.ci["event"] = "pull_request"
        self.runs["optional-platforms.yml"] = []
        nested = {**self.jobs["ci.yml"][0], "id": 201, "name": "extra-platforms / Optional Platform CI"}
        self.jobs["ci.yml"].append(nested)
        evidence = NIGHTLY.verify_source_checks("example/project", self.sha, allow_pr_platform_checks=True)
        self.assertEqual(evidence["Optional Platform CI"], {"runId": 20, "runNumber": 8, "runAttempt": 2, "jobId": 201})
        self.assertFalse(any("optional-platforms" in call[-1] for call in self.calls))
        with self.assertRaises(NIGHTLY.SourceChecksPending):
            self.verify()
        nested["run_attempt"] = 1
        with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "exact ready PR workflow attempt"):
            NIGHTLY.verify_source_checks("example/project", self.sha, allow_pr_platform_checks=True)

    def test_scoped_qualification_cannot_ignore_shared_ci_or_codeql_failure(self):
        for workflow in ("ci.yml", "codeql.yml"):
            original = self.runs[workflow]
            self.runs[workflow] = [{**original[-1], "conclusion": "failure"}]
            with self.assertRaises(NIGHTLY.SourceChecksNotReady):
                NIGHTLY.verify_source_checks("example/project", self.sha, platform_profile="windows-linux")
            self.runs[workflow] = original

    def test_full_requires_optional_aggregate_in_exact_latest_attempt(self):
        self.jobs["optional-platforms.yml"][0]["run_attempt"] = 2
        with self.assertRaisesRegex(RuntimeError, "exact latest"):
            self.verify()

    def test_optional_older_success_cannot_mask_new_pending_or_failed_invocation(self):
        for status, conclusion in (("in_progress", None), ("completed", "failure")):
            with self.subTest(status=status):
                self.runs["optional-platforms.yml"] = [self.optional,
                    {**self.optional, "id": 41, "run_number": 5, "status": status, "conclusion": conclusion}]
                with self.assertRaises(NIGHTLY.SourceChecksNotReady):
                    self.verify()

    def test_old_success_never_masks_new_pending_failed_cancelled_or_skipped_workflow(self) -> None:
        for status, conclusion in (("queued", None), ("in_progress", None), ("completed", "failure"),
                                   ("completed", "cancelled"), ("completed", "skipped")):
            with self.subTest(status=status, conclusion=conclusion):
                self.runs["ci.yml"] = [{**self.ci, "id": 10, "run_number": 7, "conclusion": "success"},
                                       {**self.ci, "status": status, "conclusion": conclusion},
                                       {**self.ci, "id": 21, "run_number": 9, "event": "workflow_dispatch"}]
                with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "latest workflow attempt"):
                    self.verify()

    def test_ad_hoc_dispatch_does_not_supersede_required_ci(self) -> None:
        self.ci["event"] = "pull_request"
        dispatch = {**self.ci, "id": 21, "run_number": 9, "event": "workflow_dispatch"}
        self.runs["ci.yml"].append(dispatch)
        self.assertEqual(self.verify()["Required CI"]["runId"], self.ci["id"])
        self.runs["ci.yml"] = [dispatch]
        with self.assertRaisesRegex(NIGHTLY.SourceChecksPending, "No Required CI workflow invocation"):
            self.verify()

    def test_missing_source_workflow_is_not_ready(self) -> None:
        self.runs["ci.yml"] = []
        with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "No Required CI workflow invocation"):
            self.verify()

    def test_queued_then_running_workflow_can_finish_after_both_old_cutoffs(self):
        now = 0
        self.ci.update(status="queued", conclusion=None)

        def advance(seconds):
            nonlocal now
            self.assertEqual(seconds, 30)
            now += 1800
            if now == 1800:
                self.ci.update(status="in_progress")
            elif now == 3600:
                self.ci.update(status="completed", conclusion="success")
            else:
                self.fail("polled after successful checks")

        with mock.patch.object(NIGHTLY.time, "monotonic", side_effect=lambda: now), \
                mock.patch.object(NIGHTLY.time, "sleep", side_effect=advance), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as log:
            evidence = NIGHTLY.wait_for_source_checks("example/project", self.sha)
        self.assertEqual(evidence["Required CI"]["runAttempt"], 2)
        self.assertEqual(now, 3600)
        self.assertIn("queued", log.getvalue())
        self.assertIn("in_progress", log.getvalue())

    def test_active_ci_cannot_hide_failed_cancelled_or_missing_siblings(self):
        self.ci.update(status="in_progress", conclusion=None)
        for conclusion in ("failure", "cancelled", None):
            self.runs["codeql.yml"] = [{**self.codeql, "conclusion": conclusion}] if conclusion else []
            with self.subTest(conclusion=conclusion), mock.patch.object(NIGHTLY.time, "sleep") as sleep:
                with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "Required CodeQL"):
                    NIGHTLY.wait_for_source_checks("example/project", self.sha, discovery_seconds=0)
                sleep.assert_not_called()

    def test_active_pr_waits_for_nested_optional_proof(self):
        self.ci.update(event="pull_request", status="in_progress", conclusion=None)
        self.runs["optional-platforms.yml"] = []
        self.jobs["ci.yml"].append({**self.jobs["ci.yml"][0], "id": 201, "name": "extra-platforms / Optional Platform CI"})
        with mock.patch.object(NIGHTLY.time, "sleep", side_effect=lambda _: self.ci.update(
                status="completed", conclusion="success")) as sleep:
            evidence = NIGHTLY.wait_for_source_checks("example/project", self.sha, allow_pr_platform_checks=True,
                                                      discovery_seconds=0)
        sleep.assert_called_once_with(30)
        self.assertEqual(evidence["Optional Platform CI"]["jobId"], 201)
        self.assertFalse(any("optional-platforms" in call[-1] for call in self.calls))

    def test_invalid_workflow_state_is_an_error_instead_of_a_normal_skip(self) -> None:
        for change in ({"status": None}, {"status": "unknown"}, {"status": []},
                       {"conclusion": None}, {"conclusion": True}, {"conclusion": {}},
                       {"status": "queued", "conclusion": "success"}):
            with self.subTest(change=change):
                self.runs["ci.yml"] = [{**self.ci, **change}]
                with self.assertRaisesRegex(RuntimeError, "Invalid Required CI latest workflow state") as caught:
                    self.verify()
                self.assertNotIsInstance(caught.exception, NIGHTLY.SourceChecksNotReady)

    def test_rerunning_old_invocation_does_not_supersede_newer_failed_invocation(self) -> None:
        self.runs["ci.yml"] = [{**self.ci, "id": 999, "run_number": 7, "run_attempt": 99}, {**self.ci, "conclusion": "failure"}]
        with self.assertRaisesRegex(RuntimeError, "latest workflow attempt"):
            self.verify()

    def test_new_attempt_of_same_workflow_blocks_older_success_before_aggregate_starts(self) -> None:
        self.runs["ci.yml"] = [self.ci, {**self.ci, "run_attempt": 3, "status": "queued", "conclusion": None}]
        with self.assertRaisesRegex(RuntimeError, "latest workflow attempt"):
            self.verify()

    def test_inconsistent_latest_snapshot_fails_closed(self) -> None:
        self.runs["ci.yml"] = [self.ci, {**self.ci, "status": "in_progress", "conclusion": None}]
        with self.assertRaisesRegex(RuntimeError, "inconsistent"):
            self.verify()

    def test_codeql_is_required_even_when_ci_passed(self) -> None:
        self.runs["codeql.yml"] = [{**self.codeql, "conclusion": "failure"}]
        with self.assertRaisesRegex(RuntimeError, "Required CodeQL latest"):
            self.verify()

    def test_other_source_or_workflow_cannot_satisfy_gate(self) -> None:
        invalid_rows = (
            {},
            {key: value for key, value in self.ci.items() if key != "head_sha"},
            {key: value for key, value in self.ci.items() if key != "event"},
            {**self.ci, "event": "unknown"},
            {**self.ci, "head_sha": "b" * 40},
            {**self.ci, "path": ".github/workflows/branch-check.yml"},
        )
        for row in invalid_rows:
            for inventory in ([row], [self.ci, row]):
                with self.subTest(inventory=inventory):
                    self.runs["ci.yml"] = inventory
                    with self.assertRaisesRegex(RuntimeError, "Invalid Required CI workflow identity") as caught:
                        self.verify()
                    self.assertNotIsInstance(caught.exception, NIGHTLY.SourceChecksNotReady)

    def test_invalid_source_inventory_propagates_through_scheduled_metadata(self) -> None:
        def metadata_command(command, **kwargs):
            if command[:3] == ("git", "merge-base", "--is-ancestor"):
                return subprocess.CompletedProcess(command, 0, "")
            return self.respond(command, **kwargs)

        for row in ({}, {key: value for key, value in self.ci.items() if key != "head_sha"},
                    {**self.ci, "head_sha": "b" * 40}):
            with self.subTest(row=row):
                self.runs["ci.yml"] = [row]
                with (
                    mock.patch.object(NIGHTLY, "git_output", side_effect=[self.sha, "", "b" * 40]),
                    mock.patch.object(NIGHTLY, "workspace_version_at_ref", return_value="0.1.0-beta.2"),
                    mock.patch.object(NIGHTLY, "github_releases", return_value=[]),
                    mock.patch.object(NIGHTLY, "metadata_schema_version_at_ref", return_value=25),
                    mock.patch.object(NIGHTLY, "run", side_effect=metadata_command),
                ):
                    with self.assertRaisesRegex(RuntimeError, "Invalid Required CI workflow identity") as caught:
                        NIGHTLY.metadata(date="20261109", scheduled=True, publish=True)
                    self.assertNotIsInstance(caught.exception, NIGHTLY.SourceChecksNotReady)

    def test_missing_duplicate_or_unrelated_aggregate_cannot_satisfy_gate(self) -> None:
        good = self.jobs["ci.yml"][0]
        for jobs in ([], [good, good], [{**good, "name": "another workflow aggregate"}]):
            with self.subTest(jobs=jobs):
                self.jobs["ci.yml"] = jobs
                with self.assertRaisesRegex(RuntimeError, "exactly one"):
                    self.verify()

    def test_aggregate_must_match_source_attempt_and_success(self) -> None:
        good = self.jobs["ci.yml"][0]
        for change in ({"run_id": 10}, {"run_attempt": 1}, {"run_attempt": True}, {"head_sha": "b" * 40},
                       {"id": True}, {"status": "queued"}, {"conclusion": "skipped"}, {"conclusion": "failure"}):
            with self.subTest(change=change):
                self.jobs["ci.yml"] = [{**good, **change}]
                with self.assertRaisesRegex(RuntimeError, "exact latest source workflow attempt"):
                    self.verify()

    def test_malformed_identity_cannot_fall_back_to_old_green(self) -> None:
        for change in ({"id": True}, {"id": 0}, {"run_number": True}, {"run_number": 0},
                       {"run_attempt": "2"}, {"run_attempt": 0}):
            with self.subTest(change=change):
                self.runs["ci.yml"] = [self.ci, {**self.ci, **change}]
                with self.assertRaisesRegex(RuntimeError, "identity"):
                    self.verify()

    def test_malformed_or_missing_pages_fail_closed(self) -> None:
        for pages in ({"workflow_runs": []}, [], [{"jobs": []}], [{"workflow_runs": [None]}]):
            with self.subTest(pages=pages), mock.patch.object(NIGHTLY, "run", return_value=
                    subprocess.CompletedProcess([], 0, json.dumps(pages))):
                with self.assertRaises(RuntimeError):
                    self.verify()

    def test_mutable_source_ref_is_rejected_before_api_calls(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "full lowercase source SHA"):
            NIGHTLY.verify_source_checks("example/project", "main")
        self.assertFalse(self.calls)

    def pr_nightly_command(self, *snapshots, branch_sha=None, merge_base_sha=None, compare_error=None,
                           main_moves=False):
        """Run the real CLI using only exact read-only GitHub responses."""
        repository = NIGHTLY.DEFAULT_REPOSITORY
        main_sha = "c" * 40
        pr = {"number": 528, "state": "open", "draft": False,
              "base": {"ref": "main", "sha": "d" * 40, "repo": {"full_name": repository}},
              "head": {"ref": "fix/release", "sha": self.sha, "repo": {"full_name": repository}}}
        pr_rows = iter(snapshots or (pr, pr))
        main_rows = iter((main_sha, "e" * 40 if main_moves else main_sha))

        def respond(command, **kwargs):
            if command[:4] != ("gh", "api", "--method", "GET"):
                return self.respond(command, **kwargs)
            self.calls.append(command)
            endpoint = command[-1]
            if endpoint == f"repos/{repository}/pulls/528":
                response = next(pr_rows)
                row = {**pr, **response}
            elif endpoint == f"repos/{repository}/git/ref/heads/main":
                row = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": next(main_rows)}}
            elif endpoint == f"repos/{repository}/compare/{main_sha}...{self.sha}?per_page=1":
                if compare_error is not None:
                    raise subprocess.CalledProcessError(1, command, stderr=f"gh: request failed (HTTP {compare_error})")
                row = {"merge_base_commit": {"sha": merge_base_sha or main_sha}}
            elif endpoint == f"repos/{repository}/git/ref/heads/fix/release":
                row = {"ref": "refs/heads/fix/release", "object": {"type": "commit", "sha": branch_sha or self.sha}}
            else:
                self.fail(f"Unexpected PR preflight request: {endpoint}")
            return subprocess.CompletedProcess(command, 0, json.dumps(row))

        with mock.patch.object(NIGHTLY, "run", side_effect=respond):
            return NIGHTLY.main(["verify-pr-nightly-dispatch", "--pr", "528", "--sha", self.sha])

    def test_pr_nightly_preflight_emits_only_the_exact_unpublished_payload(self) -> None:
        self.ci["event"] = "pull_request"
        self.jobs["ci.yml"].append({**self.jobs["ci.yml"][0], "id": 201, "name": "extra-platforms / Optional Platform CI"})
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(self.pr_nightly_command(), 0)
        evidence = json.loads(stdout.getvalue())
        self.assertEqual(evidence["sourceSha"], self.sha)
        self.assertEqual(evidence["baseSha"], "c" * 40)
        self.assertEqual(evidence["dispatchPayload"], {"ref": "fix/release", "inputs": {"publish": False, "force": True}})
        self.assertEqual(evidence["sourceChecks"]["Optional Platform CI"]["jobId"], 201)
        self.assertTrue(self.calls[1][-1].endswith("/git/ref/heads/main"))
        self.assertIn(f"/compare/{'c' * 40}...{self.sha}", self.calls[2][-1])
        self.assertTrue(self.calls[-3][-1].endswith("/pulls/528"))
        self.assertTrue(self.calls[-2][-1].endswith("/git/ref/heads/main"))
        self.assertTrue(self.calls[-1][-1].endswith("/git/ref/heads/fix/release"))

    def test_pr_nightly_preflight_emits_nothing_when_newer_ci_is_pending_or_failed(self) -> None:
        for state, conclusion, error in (("queued", None, NIGHTLY.SourceChecksPending),
                                         ("completed", "failure", NIGHTLY.SourceChecksNotReady)):
            with self.subTest(state=state):
                self.calls.clear()
                self.runs["ci.yml"] = [self.ci, {**self.ci, "id": 21, "run_number": 9,
                                                 "status": state, "conclusion": conclusion}]
                with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout, self.assertRaises(error):
                    self.pr_nightly_command()
                self.assertEqual(stdout.getvalue(), "")
                self.assertEqual(len(self.calls), 4)

    def test_pr_nightly_preflight_rejects_stale_pr_base_or_failed_comparison_before_waiting_for_ci(self) -> None:
        for options, message in (({"merge_base_sha": "d" * 40}, "must contain the current main commit"),
                                 ({"compare_error": 502}, "HTTP 502")):
            with self.subTest(options=options), mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
                self.calls.clear()
                with self.assertRaisesRegex(RuntimeError, message):
                    self.pr_nightly_command(**options)
                self.assertEqual(len(self.calls), 3)
                self.assertEqual(stdout.getvalue(), "")

    def test_pr_nightly_preflight_rejects_main_advancing_during_source_checks(self) -> None:
        with mock.patch("sys.stdout", new_callable=io.StringIO) as stdout:
            with self.assertRaisesRegex(RuntimeError, "Canonical main moved"):
                self.pr_nightly_command(main_moves=True)
        self.assertEqual(stdout.getvalue(), "")
        self.assertTrue(self.calls[-1][-1].endswith("/git/ref/heads/main"))

    def test_pr_nightly_preflight_rejects_draft_fork_and_changed_head(self) -> None:
        fork = {"head": {"ref": "fix/release", "sha": self.sha, "repo": {"full_name": "someone/emulebb-rust"}}}
        changed = {"head": {"ref": "fix/release", "sha": "b" * 40, "repo": {"full_name": NIGHTLY.DEFAULT_REPOSITORY}}}
        for snapshots in (({"draft": True},), (fork,), ({}, changed)):
            with self.subTest(snapshots=snapshots), self.assertRaisesRegex(RuntimeError, "open and ready"):
                self.pr_nightly_command(*snapshots)
        with self.assertRaisesRegex(RuntimeError, "branch no longer points"):
            self.pr_nightly_command(branch_sha="b" * 40)


class TestSourceQualificationWait(unittest.TestCase):
    def test_pending_then_success_rechecks_the_same_source_without_real_sleep(self):
        expected = {"Required CI": {"runId": 20}}
        with mock.patch.object(NIGHTLY, "verify_source_checks", side_effect=[
            NIGHTLY.SourceChecksActive("Optional Platform CI pending"), expected,
        ]) as verify, \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            self.assertEqual(NIGHTLY.wait_for_source_checks("example/project", "a" * 40), expected)
        self.assertEqual(verify.call_args_list, [mock.call(
            "example/project", "a" * 40, platform_profile="full", allow_pr_platform_checks=False, branch_diagnostic=False, poll_all=True,
        )] * 2)
        sleep.assert_called_once_with(30)

    def test_pending_then_terminal_failure_does_not_wait_or_choose_an_older_success(self):
        with mock.patch.object(NIGHTLY, "verify_source_checks", side_effect=[
            NIGHTLY.SourceChecksActive("pending"), NIGHTLY.SourceChecksNotReady("new attempt failed"),
        ]), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "new attempt failed"):
                NIGHTLY.wait_for_source_checks("example/project", "a" * 40)
        sleep.assert_called_once_with(30)

    def test_missing_run_discovery_is_bounded_and_explicit(self):
        with mock.patch.object(NIGHTLY, "verify_source_checks", side_effect=NIGHTLY.SourceChecksPending("missing")), \
                mock.patch.object(NIGHTLY.time, "monotonic", side_effect=[0, 481]), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "timed out"):
                NIGHTLY.wait_for_source_checks("example/project", "a" * 40)
        sleep.assert_called_once_with(30)

    def test_inventory_errors_do_not_become_pending_retries(self):
        with mock.patch.object(NIGHTLY, "verify_source_checks", side_effect=RuntimeError("invalid inventory")), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "invalid inventory"):
                NIGHTLY.wait_for_source_checks("example/project", "a" * 40)
        sleep.assert_not_called()

    def test_actions_request_uses_only_the_remaining_budget(self):
        response = subprocess.CompletedProcess([], 0, stdout='[{"workflow_runs": []}]')
        with mock.patch.object(NIGHTLY.time, "monotonic", side_effect=[0, 43]), \
                mock.patch.object(NIGHTLY, "run", return_value=response) as run:
            self.assertEqual(NIGHTLY._action_rows("synthetic", "workflow_runs"), [])
        self.assertEqual(run.call_args.kwargs["timeout"], 2)

    def test_actions_timeout_returns_to_bounded_discovery_after_request_retries(self):
        with mock.patch.object(NIGHTLY, "run", side_effect=subprocess.TimeoutExpired("gh", 15)) as run, \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            with self.assertRaisesRegex(NIGHTLY.SourceChecksPending, "Actions request timed out"):
                NIGHTLY._action_rows("synthetic", "workflow_runs")
        self.assertEqual(run.call_count, 3)
        self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_rate_limit_retries_and_reads_all_success_pages(self):
        throttled = subprocess.CalledProcessError(
            1, "gh", output="Retry-After: 3\nX-GitHub-Request-Id: 123:ABC\n",
            stderr="gh: secondary rate limit (HTTP 403)",
        )
        payload = '[HTTP/2.0 200 OK\nHeader: value\n\n{"jobs":[{"id":1}]},HTTP/2.0 200 OK\n\n{"jobs":[{"id":2}]}]'
        response = subprocess.CompletedProcess([], 0, stdout=payload)
        with mock.patch.object(NIGHTLY, "run", side_effect=[throttled, response]), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            self.assertEqual(NIGHTLY._action_rows("synthetic", "jobs"), [{"id": 1}, {"id": 2}])
        sleep.assert_called_once_with(3)

    def test_forbidden_reports_safe_context_without_retry(self):
        forbidden = subprocess.CalledProcessError(
            1, "gh", output="Authorization: secret\nX-GitHub-Request-Id: 123:ABC\n",
            stderr="gh: Resource not accessible (HTTP 403)",
        )
        with mock.patch.object(NIGHTLY, "run", side_effect=forbidden) as run, \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "HTTP 403 .*123:ABC.*synthetic") as error:
                NIGHTLY._action_rows("synthetic", "jobs")
        self.assertNotIn("secret", str(error.exception))
        run.assert_called_once()
        sleep.assert_not_called()

    def test_interrupted_transport_retries_without_printing_cli_diagnostics(self):
        interrupted = subprocess.CalledProcessError(1, "gh", stderr="connection reset by peer: private context")
        response = subprocess.CompletedProcess([], 0, stdout='[{"jobs":[]}]')
        with mock.patch.object(NIGHTLY, "run", side_effect=[interrupted, response]), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep, \
                mock.patch("sys.stderr", new_callable=io.StringIO) as log:
            self.assertEqual(NIGHTLY._action_rows("synthetic", "jobs"), [])
        sleep.assert_called_once_with(1)
        self.assertIn("transport interruption", log.getvalue())
        self.assertNotIn("private context", log.getvalue())

    def test_confirmed_run_ends_discovery_and_later_inventory_loss_stays_bounded(self):
        with mock.patch.object(NIGHTLY, "verify_source_checks", side_effect=[
            NIGHTLY.SourceChecksPending("missing"), NIGHTLY.SourceChecksActive("running"),
            NIGHTLY.SourceChecksPending("unavailable"), NIGHTLY.SourceChecksPending("unavailable"),
        ]), mock.patch.object(NIGHTLY.time, "monotonic", side_effect=[0, 1800, 2280]), \
                mock.patch.object(NIGHTLY.time, "sleep") as sleep:
            with self.assertRaisesRegex(NIGHTLY.SourceChecksNotReady, "discovery timed out: unavailable"):
                NIGHTLY.wait_for_source_checks("example/project", "a" * 40)
        self.assertEqual(sleep.call_args_list, [mock.call(30)] * 3)


if __name__ == "__main__":
    unittest.main()
