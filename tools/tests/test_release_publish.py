from __future__ import annotations

import argparse
import hashlib
import importlib.util
import io
import json
import os
import sys
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager
from types import SimpleNamespace
import unittest
from pathlib import Path
from unittest import mock


SCRIPT_PATH = Path(__file__).resolve().parents[1] / "release_publish.py"
SPEC = importlib.util.spec_from_file_location("release_publish", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
PUBLISH = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = PUBLISH
SPEC.loader.exec_module(PUBLISH)


@contextmanager
def release_fixture():
    # Finalization locks and rollback notes are siblings of the candidate.
    # Own their parent, including when a simulated interruption leaves evidence.
    with tempfile.TemporaryDirectory() as temporary:
        candidate = Path(temporary).resolve() / "candidate"
        candidate.mkdir()
        yield candidate


def add_bytes(archive: tarfile.TarFile, name: str, value: bytes) -> None:
    member = tarfile.TarInfo(name)
    member.size = len(value)
    archive.addfile(member, io.BytesIO(value))


def write_oci_archive(path: Path, blob: bytes, *, digest: str, manifests: int = 1) -> None:
    descriptors = [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": digest}]
    index = {"schemaVersion": 2, "manifests": descriptors * manifests}
    with tarfile.open(path, mode="w") as archive:
        add_bytes(archive, "index.json", json.dumps(index).encode("utf-8"))
        add_bytes(archive, f"blobs/sha256/{digest.removeprefix('sha256:')}", blob)


class TestWorkflowSource(unittest.TestCase):
    def test_default_and_matching_assertions_use_the_workflow_revision(self) -> None:
        sha = "a" * 40
        self.assertEqual(PUBLISH.resolve_workflow_source(sha), sha)
        self.assertEqual(
            PUBLISH.resolve_workflow_source(sha, source_ref=sha, candidate_ref=sha), sha,
        )

    def test_each_input_independently_rejects_another_revision(self) -> None:
        sha = "a" * 40
        for requested in (
            {"source_ref": "b" * 40},
            {"candidate_ref": "b" * 40},
            {"source_ref": sha, "candidate_ref": "b" * 40},
        ):
            with self.subTest(requested=requested):
                with self.assertRaisesRegex(RuntimeError, "must match the workflow revision"):
                    PUBLISH.resolve_workflow_source(sha, **requested)

    def test_only_full_lowercase_commit_assertions_are_accepted(self) -> None:
        for value in ("", "main", "a" * 39, "A" * 40, "a" * 40 + "\n"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(RuntimeError, "full lowercase commit SHA"):
                    PUBLISH.resolve_workflow_source(value)
                if value:
                    with self.assertRaisesRegex(RuntimeError, "full lowercase commit SHA"):
                        PUBLISH.resolve_workflow_source("a" * 40, candidate_ref=value)

    def test_rejected_source_cannot_write_a_success_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            output.write_text("existing=value\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "must match the workflow revision"):
                PUBLISH.main([
                    "workflow-source", "--workflow-sha", "a" * 40,
                    "--candidate-ref", "b" * 40, "--github-output", str(output),
                ])
            self.assertEqual(output.read_text(encoding="utf-8"), "existing=value\n")

    def test_command_records_only_the_verified_workflow_revision(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output"
            sha = "a" * 40
            self.assertEqual(PUBLISH.main([
                "workflow-source", "--workflow-sha", sha,
                "--source-ref", sha, "--github-output", str(output),
            ]), 0)
            self.assertEqual(output.read_text(encoding="utf-8"), f"sha={sha}\n")


class TestReleaseIdentity(unittest.TestCase):
    def test_workflow_stable_rehearsal_and_publication_on_main_use_the_same_inventory(self) -> None:
        options = dict(event_name="workflow_dispatch", ref_type="branch", ref_name="main",
                       requested_channel="", requested_version="", publish=False, stable_rehearsal=True,
                       rehearse_distributions=False, cargo_version="1.2.3")
        rehearsal = PUBLISH.resolve_workflow_release(**options)
        self.assertEqual(rehearsal, {"version": "1.2.3", "title": "eMuleBB Rust 1.2.3",
                                     "channel": "stable", "publish": "false",
                                     "android": "true", "distributions": "true"})
        publication = options | {"stable_tag": "rust-v1.2.3", "stable_rehearsal": False}
        self.assertEqual(PUBLISH.resolve_workflow_release(**publication), rehearsal | {"publish": "true"})
        for changes in ({"ref_name": "feature/stable"}, {"event_name": "push"}, {"stable_rehearsal": True},
                        {"stable_tag": "rust-v1.2.4"}, {"stable_tag": "rust-v1.2.3-beta.1"},
                        {"stable_tag": "", "ref_type": "tag", "ref_name": "rust-v1.2.3"}):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                PUBLISH.resolve_workflow_release(**(publication | changes))
        for changes in ({"publish": True}, {"requested_channel": "nightly"}, {"event_name": "push"},
                        {"cargo_version": "1.2.3-beta.2"}, {"requested_version": "1.2.4"}):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                PUBLISH.resolve_workflow_release(**(options | changes))

    def test_workflow_allows_nightly_publication_from_main_and_rejects_beta_tags(self) -> None:
        nightly = dict(event_name="workflow_dispatch", ref_type="branch", ref_name="main",
                       requested_channel="nightly", requested_version="1.2.3-beta.1.nightly.20261211.g00123456",
                       publish=True, stable_rehearsal=False, rehearse_distributions=False, cargo_version="1.2.3-beta.1")
        self.assertEqual(PUBLISH.resolve_workflow_release(**nightly)["distributions"], "true")
        self.assertEqual(PUBLISH.resolve_workflow_release(**nightly)["title"],
                         "eMuleBB Rust Nightly · 2026-12-11 · 00123456")
        numbered = nightly | {"cargo_version": "1.2.3", "requested_version": "1.2.3-nightly.20261211.g00123456"}
        self.assertEqual(PUBLISH.resolve_workflow_release(**numbered)["title"],
                         "eMuleBB Rust Nightly · 2026-12-11 · 00123456")
        self.assertEqual(PUBLISH.resolve_workflow_release(**(nightly | {"publish": False}))["distributions"], "false")
        for changes in ({"ref_name": "feature/nightly"}, {"requested_channel": "stable"},
                        {"requested_channel": "candidate"}, {"rehearse_distributions": True}):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                PUBLISH.resolve_workflow_release(**(nightly | changes))
        beta = nightly | {"event_name": "push", "ref_type": "tag", "ref_name": "rust-v1.2.3-beta.1",
                          "requested_channel": "", "requested_version": "", "publish": False}
        with self.assertRaisesRegex(RuntimeError, "Historical Beta"):
            PUBLISH.resolve_workflow_release(**beta)

    def test_stable_version_is_an_exact_numbered_tag(self) -> None:
        options = dict(requested_version="", channel="stable", ref_name="rust-v1.2.3",
                       ref_type="tag", cargo_version="1.2.3")
        self.assertEqual(PUBLISH.resolve_release_version(**options), "1.2.3")
        for changes in (
            {"ref_type": "branch"},
            {"channel": "beta"},
            {"ref_name": "rust-v1.2.3-beta.2"},
            {"ref_name": "rust-v1.2.3+other"},
            {"cargo_version": "1.2.4"},
            {"requested_version": "1.2.4"},
        ):
            with self.subTest(changes=changes), self.assertRaises(RuntimeError):
                PUBLISH.resolve_release_version(**(options | changes))

    def test_post_stable_nightly_is_derived_from_the_numbered_cargo_version(self) -> None:
        options = dict(channel="nightly", ref_name="main", ref_type="branch", cargo_version="1.2.4")
        version = "1.2.4-nightly.20261211.g00123456"
        self.assertEqual(PUBLISH.resolve_release_version(requested_version=version, **options), version)
        with self.assertRaisesRegex(RuntimeError, "not derived from Cargo version"):
            PUBLISH.resolve_release_version(requested_version="1.2.3-nightly.20261211.g00123456", **options)

    def test_formal_release_is_derived_from_tag_and_matches_cargo(self) -> None:
        self.assertEqual(
            PUBLISH.resolve_release_version(
                requested_version="",
                channel="beta",
                ref_name="rust-v0.1.0-beta.2",
                ref_type="tag",
                cargo_version="0.1.0-beta.2",
            ),
            "0.1.0-beta.2",
        )

    def test_formal_release_rejects_tag_cargo_mismatch(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "does not match Cargo version"):
            PUBLISH.resolve_release_version(
                requested_version="",
                channel="beta",
                ref_name="rust-v0.1.0-beta.3",
                ref_type="tag",
                cargo_version="0.1.0-beta.2",
            )

    def test_nightly_must_be_derived_from_cargo_beta(self) -> None:
        version = "0.1.0-beta.2.nightly.20261007.g0123abcd"
        self.assertEqual(
            PUBLISH.resolve_release_version(
                requested_version=version,
                channel="nightly",
                ref_name="main",
                ref_type="branch",
                cargo_version="0.1.0-beta.2",
            ),
            version,
        )
        with self.assertRaisesRegex(RuntimeError, "not derived from Cargo version"):
            PUBLISH.resolve_release_version(
                requested_version="0.1.0-beta.1.nightly.20261007.g0123abcd",
                channel="nightly",
                ref_name="main",
                ref_type="branch",
                cargo_version="0.1.0-beta.2",
            )

    def test_candidate_defaults_to_exact_cargo_version(self) -> None:
        self.assertEqual(
            PUBLISH.resolve_release_version(
                requested_version="",
                channel="candidate",
                ref_name="main",
                ref_type="branch",
                cargo_version="0.1.0-beta.2",
            ),
            "0.1.0-beta.2",
        )
        with self.assertRaisesRegex(RuntimeError, "does not match Cargo version"):
            PUBLISH.resolve_release_version(
                requested_version="0.1.0-beta.1",
                channel="candidate",
                ref_name="main",
                ref_type="branch",
                cargo_version="0.1.0-beta.2",
            )

    def test_command_writes_prepared_version(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "github-output"

            self.assertEqual(
                PUBLISH.main(
                    [
                        "release-identity",
                        "--channel",
                        "candidate",
                        "--ref-name",
                        "main",
                        "--ref-type",
                        "branch",
                        "--github-output",
                        str(output),
                    ]
                ),
                0,
            )
            self.assertEqual(output.read_text(encoding="utf-8"), f"version={PUBLISH.workspace_version()}\n")

    def test_command_reads_candidate_metadata_without_executing_candidate_helpers(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            candidate = Path(temp_dir) / "candidate"
            candidate.mkdir()
            (candidate / "Cargo.toml").write_text(
                '[workspace.package]\nversion = "2.3.4-beta.5"\n', encoding="utf-8"
            )
            (candidate / "tools").mkdir()
            (candidate / "tools" / "release_publish.py").write_text(
                'raise AssertionError("candidate code must not run")\n', encoding="utf-8"
            )
            output = Path(temp_dir) / "github-output"
            self.assertEqual(PUBLISH.main([
                "release-identity", "--channel", "candidate", "--ref-name", "topic",
                "--ref-type", "branch", "--github-output", str(output),
                "--source-root", str(candidate),
            ]), 0)
            self.assertEqual(output.read_text(encoding="utf-8"), "version=2.3.4-beta.5\n")


class TestOciArchiveDigest(unittest.TestCase):
    def test_oversized_manifest_is_rejected_before_reading_the_blob(self) -> None:
        blob = b"x" * (PUBLISH.MAX_INDEX_BYTES + 1)
        digest = "sha256:" + hashlib.sha256(blob).hexdigest()
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "oversized.oci.tar"
            write_oci_archive(archive, blob, digest=digest)
            with self.assertRaisesRegex(RuntimeError, "exceeds"):
                PUBLISH.oci_archive_digest(archive)

    def test_returns_digest_after_verifying_referenced_blob(self) -> None:
        blob = b'{"schemaVersion":2,"manifests":[]}'
        digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "candidate.oci.tar"
            write_oci_archive(archive, blob, digest=digest)

            self.assertEqual(PUBLISH.oci_archive_digest(archive), digest)

    def test_rejects_tampered_manifest_blob(self) -> None:
        expected_blob = b"expected"
        digest = f"sha256:{hashlib.sha256(expected_blob).hexdigest()}"
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "candidate.oci.tar"
            write_oci_archive(archive, b"tampered", digest=digest)

            with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
                PUBLISH.oci_archive_digest(archive)

    def test_rejects_ambiguous_manifest_descriptor(self) -> None:
        blob = b"manifest"
        digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "candidate.oci.tar"
            write_oci_archive(archive, blob, digest=digest, manifests=2)

            with self.assertRaisesRegex(RuntimeError, "exactly one manifest"):
                PUBLISH.oci_archive_digest(archive)

    def test_command_writes_verified_digest(self) -> None:
        blob = b"manifest"
        digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
        with tempfile.TemporaryDirectory() as temp_dir:
            archive = Path(temp_dir) / "candidate.oci.tar"
            output = Path(temp_dir) / "candidate.digest"
            write_oci_archive(archive, blob, digest=digest)

            self.assertEqual(
                PUBLISH.main(
                    ["oci-digest", "--archive", str(archive), "--output", str(output)]
                ),
                0,
            )
            self.assertEqual(output.read_text(encoding="utf-8"), f"{digest}\n")


class TestDraftAssetValidation(unittest.TestCase):
    def setUp(self) -> None:
        self.source = "1" * 40
        self.tag = "rust-v0.1.0-beta.2"
        self.notes_body = "## Release notes\n\nCafé\n"
        self.release = {"id": 42, "draft": True, "prerelease": True,
                        "tag_name": self.tag, "target_commitish": self.source, "body": self.notes_body}
        self.expected = [{"name": "alpha.zip", "sha256": "a" * 64, "sizeBytes": 1},
                         {"name": "beta.json", "sha256": "b" * 64, "sizeBytes": 5}]
        self.assets = [{"name": row["name"], "size": row["sizeBytes"], "digest": "sha256:" + row["sha256"],
                        "state": "uploaded"} for row in self.expected]

    def validate(self, **changes):
        return PUBLISH.validate_release_assets(**{
            "release": self.release, "assets": self.assets, "expected": self.expected,
            "tag": self.tag, "source_sha": self.source, "prerelease": True, "complete": False,
            "notes_body": self.notes_body, **changes,
        })

    def write_notes(self, candidate: Path, version: str) -> None:
        candidate.with_name(f"RELEASE-{version}-NOTES.md").write_bytes(self.notes_body.encode("utf-8"))

    def test_numbered_draft_must_have_stable_release_metadata(self) -> None:
        tag = "rust-v1.0.0"
        numbered = {**self.release, "tag_name": tag, "prerelease": False}
        self.assertEqual(self.validate(release=numbered, tag=tag, prerelease=False, complete=True), 42)
        with self.assertRaisesRegex(RuntimeError, "outside the expected source-bound"):
            self.validate(release={**numbered, "prerelease": True}, tag=tag, prerelease=False)

    def test_matching_subset_can_resume_but_cannot_be_finalized(self) -> None:
        self.assertEqual(self.validate(assets=self.assets[:1]), 42)
        with self.assertRaisesRegex(RuntimeError, "complete verified candidate"):
            self.validate(assets=self.assets[:1], complete=True)
        self.assertEqual(self.validate(complete=True, release_id="42"), 42)

    def test_absent_release_is_allowed_only_before_upload(self) -> None:
        self.assertIsNone(self.validate(release=None, assets=[]))
        with self.assertRaisesRegex(RuntimeError, "draft release is missing"):
            self.validate(release=None, assets=[], complete=True)

    def test_published_wrong_source_or_non_prerelease_version_cannot_be_rewritten(self) -> None:
        for field, value in (("draft", False), ("prerelease", False), ("target_commitish", "2" * 40),
                             ("tag_name", "rust-v9.9.9-beta.1"), ("id", True)):
            with self.subTest(field=field):
                with self.assertRaisesRegex(RuntimeError, "outside the expected source-bound"):
                    self.validate(release={**self.release, field: value})

    def test_existing_asset_must_match_size_digest_and_completed_upload_state(self) -> None:
        for field, value in (("size", True), ("size", 2), ("digest", None),
                             ("digest", "sha256:" + "c" * 64), ("state", "starter")):
            with self.subTest(field=field, value=value):
                assets = [{**self.assets[0], field: value}, self.assets[1]]
                with self.assertRaisesRegex(RuntimeError, "asset bytes differ"):
                    self.validate(assets=assets)

    def test_unknown_duplicate_or_missing_assets_fail_closed(self) -> None:
        for assets in ([*self.assets, {**self.assets[0], "name": "unexpected.key"}],
                       [*self.assets, self.assets[0]]):
            with self.subTest(assets=assets):
                with self.assertRaisesRegex(RuntimeError, "unexpected or repeated"):
                    self.validate(assets=assets)
        with self.assertRaisesRegex(RuntimeError, "complete verified candidate"):
            self.validate(assets=[], complete=True)

    def test_finalization_requires_the_same_numeric_release_id(self) -> None:
        for value in ("43", "0", "main", "42\n"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(RuntimeError, "identity changed"):
                    self.validate(complete=True, release_id=value)

    def test_interrupted_publisher_recovers_only_the_same_complete_draft(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            candidate = Path(temp_dir) / "candidate.json"
            candidate.write_bytes(b"candidate")
            output = Path(temp_dir) / "github-output"
            candidate_asset = {"name": candidate.name, "size": candidate.stat().st_size,
                               "digest": "sha256:" + hashlib.sha256(b"candidate").hexdigest(), "state": "uploaded"}
            assets = [*self.assets, candidate_asset]
            args = argparse.Namespace(release_version=self.tag.removeprefix("rust-v"), repository="example/project",
                                      source_sha=self.source, phase="after-upload", release_id="42",
                                      github_output=output)
            self.write_notes(candidate, args.release_version)
            data = {"artifacts": self.expected, "channel": "beta"}
            with mock.patch.object(PUBLISH, "gh_rows", side_effect=[[self.release], assets] * 3) as rows, \
                    mock.patch.object(PUBLISH, "require_publication_source",
                                      side_effect=[RuntimeError("source gate interrupted"), None, None]) as gate:
                with self.assertRaisesRegex(RuntimeError, "source gate interrupted"):
                    PUBLISH.verify_release_assets(args, data, candidate)
                self.assertFalse(output.exists())
                args.phase, args.release_id = "before-upload", None
                PUBLISH.verify_release_assets(args, data, candidate)
                self.assertEqual(output.read_text(encoding="utf-8"), "prerelease=true\ncomplete_draft_id=42\n")
                args.phase, args.release_id = "after-upload", "42"
                PUBLISH.verify_release_assets(args, data, candidate)
                self.assertEqual(gate.call_args_list, [mock.call(args.repository, self.source)] * 3)
                self.assertEqual([call.args[0] for call in rows.call_args_list[1::2]],
                                 ["repos/example/project/releases/42/assets?per_page=100"] * 3)
            corrupted = {**candidate_asset, "digest": "sha256:" + "0" * 64}
            with mock.patch.object(PUBLISH, "gh_rows", side_effect=[[self.release], [*self.assets, corrupted]]), \
                    mock.patch.object(PUBLISH, "require_publication_source") as gate:
                with self.assertRaisesRegex(RuntimeError, "Release asset bytes differ"):
                    PUBLISH.verify_release_assets(args, data, candidate)
                gate.assert_not_called()

    def test_indexed_candidate_uses_a_separate_body_for_upload_and_draft_readback(self) -> None:
        version = self.tag.removeprefix("rust-v")
        names = [f"RELEASE-{version}-{kind}.md" for kind in ("NOTES", "CHANGELOG", "PACKAGE-INDEX")]
        data = {"channel": "beta", "releaseVersion": version, "workflow": {"repository": "example/project"},
                "packageIndex": names[-1], "artifacts": [
                    {"name": name, "sha256": "a" * 64, "sizeBytes": 1} for name in names
                ]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release_dir = root / "uploaded"
            release_dir.mkdir()
            candidate = release_dir / "candidate.json"
            candidate.write_bytes(b"candidate")
            self.write_notes(candidate, version)
            args = argparse.Namespace(
                release_version=version, repository="example/project", source_sha=self.source,
                phase="before-upload", release_id=None, github_output=None, body_output=root / "body.md",
            )
            with mock.patch.object(PUBLISH, "gh_rows", return_value=[]), \
                    mock.patch.object(PUBLISH, "require_publication_source"):
                PUBLISH.verify_release_assets(args, data, candidate, layout={})
            body = args.body_output.read_bytes().decode("utf-8")
            self.assertIn("Complete package index", body)
            self.assertIn("Full changelog", body)
            self.assertNotIn(self.notes_body, body)
            self.assertEqual(candidate.with_name(names[0]).read_bytes(), self.notes_body.encode("utf-8"))
            self.assertFalse((release_dir / "body.md").exists())
            assets = [{"name": item["name"], "size": item["sizeBytes"], "digest": "sha256:" + item["sha256"],
                       "state": "uploaded"} for item in data["artifacts"]]
            assets.append({"name": candidate.name, "size": candidate.stat().st_size,
                           "digest": "sha256:" + hashlib.sha256(b"candidate").hexdigest(), "state": "uploaded"})
            args.phase, args.release_id, args.body_output = "after-upload", "42", None
            with mock.patch.object(PUBLISH, "gh_rows", side_effect=[[{**self.release, "body": body}], assets]), \
                    mock.patch.object(PUBLISH, "require_publication_source"):
                PUBLISH.verify_release_assets(args, data, candidate, layout={})

    def test_complete_draft_with_stale_notes_must_reenter_uploader_and_recheck(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "candidate.json"
            candidate.write_bytes(b"candidate")
            version = self.tag.removeprefix("rust-v")
            self.write_notes(candidate, version)
            candidate_asset = {"name": candidate.name, "size": candidate.stat().st_size,
                               "digest": "sha256:" + hashlib.sha256(b"candidate").hexdigest(), "state": "uploaded"}
            args = argparse.Namespace(release_version=version, repository="example/project",
                                      source_sha=self.source, phase="before-upload", release_id=None,
                                      github_output=Path(directory) / "github-output")
            data = {"artifacts": self.expected, "channel": "beta"}
            stale_release = {**self.release, "body": self.notes_body.rstrip()}
            assets = [*self.assets, candidate_asset]
            with (mock.patch.object(PUBLISH, "gh_rows", side_effect=[[stale_release], assets] * 2),
                  mock.patch.object(PUBLISH, "require_publication_source") as source_gate):
                PUBLISH.verify_release_assets(args, data, candidate)
                self.assertEqual(args.github_output.read_text(encoding="utf-8"), "prerelease=true\n")
                args.phase, args.release_id = "after-upload", "42"
                with self.assertRaisesRegex(RuntimeError, "body differs from the verified candidate notes"):
                    PUBLISH.verify_release_assets(args, data, candidate)
                source_gate.assert_called_once_with(args.repository, self.source)

    def test_only_highest_published_stable_version_selects_latest(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            candidate = Path(temp_dir) / "candidate.json"
            candidate.write_bytes(b"candidate")
            candidate_asset = {"name": candidate.name, "size": candidate.stat().st_size,
                               "digest": "sha256:" + hashlib.sha256(b"candidate").hexdigest(), "state": "uploaded"}
            published = [
                {"tag_name": "rust-v1.2.10", "draft": False, "prerelease": False},
                {"tag_name": "rust-v1.3.0", "draft": True, "prerelease": False},
                {"tag_name": "rust-v2.0.0-nightly.20261211.g00123456", "draft": False, "prerelease": True},
                {"tag_name": "rust-v3.0.0", "draft": False, "prerelease": True},
                {"tag_name": "v4.0.0", "draft": False, "prerelease": False},
            ]
            for channel, version, latest in (
                ("stable", "1.2.11", True),
                ("stable", "1.2.9", False),
                ("beta", "0.1.0-beta.2", False),
                ("nightly", "1.2.11-nightly.20261211.g00123456", False),
            ):
                with self.subTest(channel=channel, version=version):
                    self.write_notes(candidate, version)
                    release = {**self.release, "tag_name": f"rust-v{version}", "prerelease": channel != "stable"}
                    args = argparse.Namespace(release_version=version, repository="example/project",
                                              source_sha=self.source, phase="after-upload", release_id="42",
                                              github_output=Path(temp_dir) / f"{version}-output")
                    data = {"artifacts": self.expected, "channel": channel}
                    with (mock.patch.object(PUBLISH, "gh_rows", side_effect=[[release, *published], [*self.assets, candidate_asset]]),
                          mock.patch.object(PUBLISH, "require_published_tag") as require_tag,
                          mock.patch.object(PUBLISH, "require_publication_source") as require_source):
                        PUBLISH.verify_release_assets(args, data, candidate)
                    if channel == "stable":
                        require_tag.assert_called_once_with(args.repository, f"rust-v{version}", self.source)
                    else:
                        require_tag.assert_not_called()
                    require_source.assert_called_once_with(args.repository, self.source)
                    self.assertEqual(args.github_output.read_text(encoding="utf-8"),
                                     f"verified_release_id=42\nmake_latest={str(latest).lower()}\n")

    def test_retry_accepts_published_release_only_with_exact_assets_and_public_tag(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            candidate = Path(directory) / "candidate.json"
            candidate.write_bytes(b"candidate")
            candidate_asset = {"name": candidate.name, "size": candidate.stat().st_size,
                               "digest": "sha256:" + hashlib.sha256(b"candidate").hexdigest(), "state": "uploaded"}
            version = "1.2.3"
            self.write_notes(candidate, version)
            release = {**self.release, "tag_name": f"rust-v{version}", "draft": False,
                       "prerelease": False, "target_commitish": "main"}
            args = argparse.Namespace(release_version=version, repository="example/project",
                                      source_sha=self.source, phase="before-upload", release_id=None,
                                      github_output=Path(directory) / "github-output")
            data = {"artifacts": self.expected, "channel": "stable"}
            assets = [*self.assets, candidate_asset]
            cases = (
                (release, assets, self.source, None),
                (release, assets[:-1], self.source, "complete verified candidate"),
                (release, assets, "2" * 40, "tag differs from the verified candidate source"),
                ({**release, "body": "Stale notes"}, assets, self.source, "body differs from the verified candidate notes"),
            )
            for existing, uploaded, tag_sha, error in cases:
                with (self.subTest(error=error),
                      mock.patch.object(PUBLISH, "gh_rows", side_effect=[[existing], uploaded]),
                      mock.patch.object(PUBLISH, "require_publication_source") as source_gate,
                      mock.patch.object(PUBLISH.subprocess, "check_output", return_value=tag_sha + "\n") as tag_query):
                    if error:
                        with self.assertRaisesRegex(RuntimeError, error):
                            PUBLISH.verify_release_assets(args, data, candidate)
                        self.assertFalse(args.github_output.exists())
                        source_gate.assert_not_called()
                    else:
                        PUBLISH.verify_release_assets(args, data, candidate)
                        self.assertEqual(args.github_output.read_text(encoding="utf-8"),
                                         "prerelease=false\npublished_release_id=42\n")
                        args.github_output.unlink()
                        source_gate.assert_called_once_with(args.repository, self.source)
                        tag_query.assert_called_once_with(
                            ["gh", "api", f"repos/{args.repository}/commits/refs/tags/rust-v{version}", "--jq", ".sha"],
                            text=True, timeout=120,
                        )


class TestGitHubReleaseRows(unittest.TestCase):
    def test_nightly_aliases_cannot_move_back_to_an_older_public_release_on_retry(self) -> None:
        older = "1.2.3-beta.2.nightly.20261209.gabcdef10"
        newer = "1.2.4-nightly.20261210.gabcdef10"
        nightly = {"draft": False, "prerelease": True}
        releases = [
            {**nightly, "tag_name": f"rust-v{older}", "published_at": "2026-12-09T01:00:00Z", "id": 42},
            {**nightly, "tag_name": f"rust-v{newer}", "published_at": "2026-12-10T01:00:00Z", "id": 43},
            {**nightly, "tag_name": "rust-v1.2.4-nightly.20261211.gabcdef10", "draft": True},
            {**nightly, "tag_name": "rust-v1.2.4", "prerelease": False},
        ]
        self.assertFalse(PUBLISH.nightly_release_is_latest(older, releases))
        self.assertTrue(PUBLISH.nightly_release_is_latest(newer, releases))
        with self.assertRaisesRegex(RuntimeError, "requires a published GitHub release"):
            PUBLISH.nightly_release_is_latest("1.2.4-nightly.20261211.gabcdef10", releases)

        sha = "abcdef10" * 5
        environment = {
            "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "example/project", "GITHUB_WORKFLOW_SHA": sha,
            "EMULEBB_SOURCE_REVISION": sha, "DEBIAN_DIGEST": "sha256:" + "a" * 64,
            "ALPINE_DIGEST": "sha256:" + "b" * 64,
        }
        with (mock.patch.dict(os.environ, environment),
              mock.patch.object(PUBLISH, "checked_checkout"),
              mock.patch.object(PUBLISH, "require_publication_source"),
              mock.patch.object(PUBLISH, "require_published_tag") as source_tag,
              mock.patch.object(PUBLISH, "gh_rows", return_value=releases),
              mock.patch.object(PUBLISH, "promote_nightly") as promote):
            self.assertEqual(PUBLISH.main(["promote-nightly", "--release-version", older]), 0)
            promote.assert_not_called()
            source_tag.assert_not_called()
            self.assertEqual(PUBLISH.main(["promote-nightly", "--release-version", newer]), 0)
            source_tag.assert_called_once_with(environment["GITHUB_REPOSITORY"], f"rust-v{newer}", sha)
            promote.assert_called_once()

    def test_all_pages_are_read_and_errors_are_not_interpreted_as_absence(self) -> None:
        pages = [[], [{"id": 1}], [{"id": 2}]]
        with mock.patch.object(PUBLISH.subprocess, "check_output", return_value=json.dumps(pages)) as query:
            self.assertEqual(PUBLISH.gh_rows("repos/example/project/releases?per_page=100"), [{"id": 1}, {"id": 2}])
        query.assert_called_once_with(
            ["gh", "api", "--paginate", "--slurp", "repos/example/project/releases?per_page=100"],
            text=True, timeout=120,
        )
        with mock.patch.object(PUBLISH.subprocess, "check_output", side_effect=subprocess.CalledProcessError(1, "gh")):
            with self.assertRaises(subprocess.CalledProcessError):
                PUBLISH.gh_rows("repos/example/project/releases?per_page=100")

    def test_malformed_pages_are_rejected(self) -> None:
        for payload in ('{"pages":[]}', '[{}]', '[["not-an-asset"]]', "not JSON"):
            with self.subTest(payload=payload):
                with mock.patch.object(PUBLISH.subprocess, "check_output", return_value=payload):
                    with self.assertRaisesRegex(RuntimeError, "malformed release metadata"):
                        PUBLISH.gh_rows("repos/example/project/releases")


class TestRegistryPublication(unittest.TestCase):
    def setUp(self) -> None:
        self.repository = "registry.invalid/example/image"
        self.version = "0.1.0-beta.2"
        self.digests = {"debian": "sha256:" + "a" * 64, "alpine": "sha256:" + "b" * 64}
        self.archives = {variant: Path(variant + ".oci.tar") for variant in self.digests}
        self.references = {}
        self.calls = []
        self.writes = []

    def client(self, *arguments):
        self.calls.append(arguments)
        operation = arguments[:2]
        if operation == ("tag", "ls"):
            return "\n".join(reference.removeprefix(self.repository + ":") for reference in self.references)
        if operation == ("image", "digest"):
            return self.references[arguments[2]]
        if operation == ("image", "import"):
            self.writes.append(arguments)
            variant = "alpine" if arguments[2].endswith("-alpine") else "debian"
            self.references[arguments[2]] = self.digests[variant]
            return ""
        if operation == ("image", "copy"):
            self.writes.append(arguments)
            source, target = arguments[2:]
            self.assertTrue(source.startswith(self.repository + "@sha256:"))
            self.references[target] = source.split("@", 1)[1]
            return ""
        raise AssertionError(f"unexpected registry operation: {arguments}")

    def seed_versions(self) -> None:
        self.references = {self.repository + ":" + self.version + "-" + variant: digest
                           for variant, digest in self.digests.items()}
        self.references[self.repository + ":" + self.version] = self.digests["debian"]

    def publish(self, **changes) -> None:
        PUBLISH.publish_verified_images(**{
            "repository": self.repository, "version": self.version, "digests": self.digests,
            "archives": self.archives, "client": self.client, **changes,
        })

    def promote(self, **changes) -> None:
        PUBLISH.promote_nightly(**{
            "repository": self.repository, "version": self.version, "digests": self.digests,
            "client": self.client, **changes,
        })

    def test_only_metadata_requests_use_a_local_timeout(self) -> None:
        operations = (
            ("image", "import", self.repository + ":test", str(self.archives["debian"])),
            ("image", "copy", self.repository + "@" + self.digests["debian"], self.repository + ":test"),
        )
        with (mock.patch.object(PUBLISH.subprocess, "run") as transfer,
              mock.patch.object(PUBLISH.subprocess, "check_output", side_effect=["test\n", self.digests["debian"] + "\n"]) as metadata):
            for operation in operations:
                self.assertEqual(PUBLISH.registry(*operation), "")
            self.assertEqual(PUBLISH.registry("tag", "ls", self.repository), "test")
            self.assertEqual(PUBLISH.registry("image", "digest", self.repository + ":test"), self.digests["debian"])
        self.assertEqual(transfer.call_args_list, [mock.call(["regctl", *operation], check=True) for operation in operations])
        self.assertEqual(metadata.call_args_list, [
            mock.call(["regctl", "tag", "ls", self.repository], text=True, timeout=600),
            mock.call(["regctl", "image", "digest", self.repository + ":test"], text=True, timeout=600),
        ])

    def test_both_imports_and_default_alias_use_only_bound_digests(self) -> None:
        self.publish()
        self.assertEqual([row[:2] for row in self.writes], [("image", "import"), ("image", "import"), ("image", "copy")])
        self.assertEqual(self.references[self.repository + ":" + self.version], self.digests["debian"])
        self.assertEqual(self.references[self.repository + ":" + self.version + "-alpine"], self.digests["alpine"])
        self.assertEqual(self.calls.count(("tag", "ls", self.repository)), 1)

    def test_conflict_in_any_immutable_tag_blocks_every_write(self) -> None:
        for suffix in ("-debian", "-alpine", ""):
            with self.subTest(suffix=suffix):
                self.seed_versions()
                self.calls.clear()
                self.writes.clear()
                self.references[self.repository + ":" + self.version + suffix] = "sha256:" + "c" * 64
                with self.assertRaisesRegex(RuntimeError, "Immutable image tag conflicts"):
                    self.publish()
                self.assertFalse(self.writes)

    def test_existing_matching_versions_are_never_reimported_or_overwritten(self) -> None:
        self.seed_versions()
        self.publish()
        self.assertFalse(self.writes)

    def test_partial_import_retry_keeps_the_already_verified_debian_tag(self) -> None:
        self.references[self.repository + ":" + self.version + "-debian"] = self.digests["debian"]
        self.publish()
        self.assertEqual([row[:2] for row in self.writes], [("image", "import"), ("image", "copy")])
        self.assertTrue(self.writes[0][2].endswith("-alpine"))

    def test_registry_transport_failure_is_never_treated_as_an_absent_tag(self) -> None:
        with self.assertRaises(subprocess.CalledProcessError):
            self.publish(client=mock.Mock(side_effect=subprocess.CalledProcessError(1, "regctl")))
        self.assertFalse(self.writes)

    def test_wrong_imported_digest_blocks_the_other_variant_and_default_alias(self) -> None:
        def broken(*arguments):
            value = self.client(*arguments)
            if arguments[:2] == ("image", "import"):
                self.references[arguments[2]] = "sha256:" + "c" * 64
            return value

        with self.assertRaisesRegex(RuntimeError, "Imported image differs"):
            self.publish(client=broken)
        self.assertEqual(len(self.writes), 1)

    def test_nightly_checks_all_versions_before_any_alias_change(self) -> None:
        for suffix in ("-debian", "-alpine", ""):
            with self.subTest(suffix=suffix):
                self.seed_versions()
                self.writes.clear()
                self.references[self.repository + ":" + self.version + suffix] = "sha256:" + "c" * 64
                with self.assertRaisesRegex(RuntimeError, "changed before nightly promotion"):
                    self.promote()
                self.assertFalse(self.writes)

    def test_every_nightly_alias_copies_a_digest_and_is_verified_after_copy(self) -> None:
        self.seed_versions()
        historical = {self.repository + ":" + tag: "sha256:" + "c" * 64
                      for tag in ("nightly-ubuntu", "0.1.0-beta.1-ubuntu", "0.1.0-beta.1")}
        self.references.update(historical)
        self.promote()
        self.assertEqual(len(self.writes), 3)
        for tag, digest in (("nightly-debian", self.digests["debian"]),
                            ("nightly-alpine", self.digests["alpine"]), ("nightly", self.digests["debian"])):
            self.assertEqual(self.references[self.repository + ":" + tag], digest)
        self.assertEqual({reference: self.references[reference] for reference in historical}, historical)
        self.assertEqual(self.calls[-1], ("image", "digest", self.repository + ":nightly"))

    def test_invalid_or_missing_digest_is_rejected_before_registry_access(self) -> None:
        for value in ({"debian": self.digests["debian"]}, {"debian": "latest", "alpine": self.digests["alpine"]}):
            with self.subTest(digests=value):
                with self.assertRaisesRegex(RuntimeError, "both bound OCI digests"):
                    self.publish(digests=value)
                self.assertFalse(self.calls)


class TestReleaseDownloadGuidance(unittest.TestCase):
    version = "0.1.0-beta.2.nightly.20261111.gaaaaaaaa"

    def inventory(self, suffixes: tuple[str, ...]) -> dict:
        return {
            "formatVersion": 5,
            "releaseVersion": self.version,
            "workflow": {"repository": "example/project", "runId": "101", "runAttempt": "2"},
            "artifacts": [{"name": f"emulebb-rust-v{self.version}-{suffix}"} for suffix in suffixes],
            "images": {},
        }

    def public_inventory(self, suffixes: tuple[str, ...], channel: str = "nightly") -> dict:
        data = self.inventory(suffixes)
        data["channel"] = channel
        data["artifacts"].append({"name": f"RELEASE-{self.version}-CHANGELOG.md"})
        return data

    def test_downloads_and_supporting_links_use_present_inventory_and_actual_digests(self) -> None:
        data = self.inventory(("windows-x64.zip", "linux-amd64-musl.tar.zst",
                               "android-arm64-v8a.tar.zst", "android-universal.apk", "windows-x64.sbom.spdx.json"))
        data["artifacts"].append({"name": "SHA256SUMS"})
        stem = f"emulebb-rust-v{self.version}-"
        data["androidNativePackages"] = [{"abi": "arm64-v8a", "asset": stem + "android-arm64-v8a.tar.zst"}]
        data["androidApk"] = {"asset": stem + "android-universal.apk",
                              "runtimeExecution": "executed", "deviceQualification": "emulator-only"}
        digest = "sha256:" + "a" * 64
        data["images"] = {"debian": {"ociManifestDigest": digest, "archiveSha256": "b" * 64,
                                     "platforms": {"linux/amd64": {}, "linux/arm64": {}}}}
        layout = {"windows-x64": (stem + "windows-x64.zip",),
                  "linux-x64-musl": (stem + "linux-amd64-musl.tar.zst",)}
        candidate = stem + "candidate-manifest.json"
        rendered = PUBLISH.release_download_guidance(data, layout, candidate)
        for heading in ("Native packages", "Portable Linux musl", "Android application", "Android native shell archives",
                        "Container images", "Verification and supporting files"):
            self.assertIn("### " + heading, rendered)
        for artifact in data["artifacts"]:
            self.assertIn(f"/releases/download/rust-v{self.version}/{artifact['name']}", rendered)
        self.assertIn(f"ghcr.io/example/project@{digest}", rendered)
        self.assertNotIn("b" * 64, rendered)
        self.assertIn(candidate, rendered)
        self.assertIn("/actions/runs/101/attempts/2", rendered)
        self.assertIn("compilation and ELF checks", rendered)
        self.assertIn("Runtime qualification is recorded separately for the APK", rendered)
        self.assertIn("Signed universal APK", rendered)
        self.assertIn("manual", rendered)
        self.assertIn("emulator runtime qualification", rendered)
        self.assertNotIn("experimental", rendered.lower())
        self.assertNotIn("android-x86_64", rendered)
        self.assertNotIn("Alpine", rendered)

    def test_pinned_builder_inventory_links_android_from_verified_artifact_names(self) -> None:
        data = self.public_inventory(("android-universal.apk", "android-arm64-v8a.tar.zst"))
        data["formatVersion"] = 4
        data["channel"] = "nightly"
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        self.assertIn("### Quick downloads", rendered)
        self.assertIn("Signed universal APK", rendered)
        self.assertIn("### Android native shell archives", rendered)
        self.assertIn("| arm64-v8a |", rendered)
        self.assertIn(f"/RELEASE-{self.version}-CHANGELOG.md)", rendered)

    def test_nightly_quick_downloads_label_formats_and_only_link_present_sections(self) -> None:
        suffixes = ("windows-x64.zip", "linux-amd64.deb", "linux-x86_64.AppImage",
                    "macos-arm64.dmg", "android-universal.apk")
        data = self.public_inventory(suffixes)
        stem = f"emulebb-rust-v{self.version}-"
        layout = {"windows-x64": (stem + suffixes[0],),
                  "linux-x64": (stem + suffixes[1], stem + suffixes[2]),
                  "macos-arm64": (stem + suffixes[3],)}
        rendered = PUBLISH.release_download_guidance(data, layout, "candidate-manifest.json")
        self.assertTrue(rendered.startswith("## Downloads\n"))
        for platform, label in (("Windows x64", "ZIP"), ("Linux x64 GNU", "DEB (Debian/Ubuntu)"),
                                ("macOS Apple Silicon", "DMG"), ("Android 12+", "Signed universal APK")):
            row = next(line for line in rendered.splitlines() if line.startswith(f"| {platform}"))
            self.assertIn(f"[{label}](", row)
        self.assertIn(" · [AppImage](", rendered)
        for suffix in suffixes:
            self.assertEqual(rendered.count(f"/{stem}{suffix})"), 1)
        for unavailable in ("#container-images", "#portable-linux-musl", "#android-native-shell-archives",
                            "#additional-packages", "Windows ARM64"):
            self.assertNotIn(unavailable, rendered)

    def test_nightly_excludes_supporting_files_and_requires_the_changelog(self) -> None:
        data = self.public_inventory(("windows-x64.zip", "windows-x64.sbom.spdx.json"))
        windows = f"emulebb-rust-v{self.version}-windows-x64.zip"
        layout = {"windows-x64": (windows,)}
        rendered = PUBLISH.release_download_guidance(data, layout, "candidate-manifest.json")
        self.assertIn(f"/{windows})", rendered)
        self.assertIn(f"/RELEASE-{self.version}-CHANGELOG.md)", rendered)
        for value in ("sbom", "candidate-manifest", "/actions/runs/", "SHA256SUMS"):
            self.assertNotIn(value, rendered)
        data["artifacts"].pop()
        with self.assertRaisesRegex(RuntimeError, "missing its changelog"):
            PUBLISH.release_download_guidance(data, layout, "candidate-manifest.json")

    def test_stable_download_page_contains_packages_and_changelog(self) -> None:
        data = self.public_inventory(("windows-x64.zip", "android-universal.apk"), "stable")
        data["apkUniversalApi28"] = True
        windows = f"emulebb-rust-v{self.version}-windows-x64.zip"
        rendered = PUBLISH.release_download_guidance(data, {"windows-x64": (windows,)}, "candidate-manifest.json")
        self.assertIn("| Windows x64 | [ZIP]", rendered)
        self.assertIn("| Android 9+ · ARMv7, ARM64 and x86_64 | [Signed universal APK]", rendered)
        self.assertIn("[Full changelog]", rendered)
        self.assertEqual(rendered.count("](https://"), 3)

    def test_standalone_downloads_include_each_size_and_the_universal_fallback(self) -> None:
        abis = ("arm64-v8a", "armeabi-v7a", "x86_64", "universal")
        for channel in ("nightly", "stable"):
            data = self.public_inventory(tuple(f"android-{abi}.apk" for abi in abis), channel)
            data["apkUniversalApi28"] = True
            for i, item in enumerate(data["artifacts"]):
                item["sizeBytes"] = (i + 1) * 1_250_000
            rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json", quick_only=True)
            for i, abi in enumerate(abis):
                row, = [line for line in rendered.splitlines() if line.endswith(f"({(i + 1) * 1.25:.1f} MB) |")]
                self.assertIn(f"-android-{abi}.apk)", row)
                self.assertIn("Android 9+", row)
            self.assertIn("unsure which to choose?", rendered)
            for missing in abis:
                broken = {**data, "artifacts": [item for item in data["artifacts"]
                                               if not item["name"].endswith(f"-android-{missing}.apk")]}
                with self.assertRaisesRegex(RuntimeError, "all three"):
                    PUBLISH.release_download_guidance(broken, {}, "candidate-manifest.json")

    def test_nightly_android_api28_and_optional_download_labels_describe_qualified_targets(self) -> None:
        data = self.public_inventory(("android-universal.apk", "scoop.json", "nas-compose.zip"))
        data.update(channel="nightly", apkUniversalApi28=True, optionalDistributions={"scoop": {}, "nas": {}})
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        for text in ("Android 9+ · ARMv7, ARM64 and x86_64", "Windows Scoop", "NAS Docker Compose"):
            self.assertIn(text, rendered)

    def test_stable_native_nas_links_identify_vendor_and_cpu(self) -> None:
        suffixes = ("synology-dsm-amd64.spk", "synology-dsm-arm64.spk", "qnap-qts-amd64.qpkg", "qnap-qts-arm64.qpkg")
        data = self.public_inventory(suffixes, "stable")
        stem = f"emulebb-rust-v{data['releaseVersion']}-"
        data.update(channel="stable", nativeNasPackages={
            suffix.rsplit(".", 1)[0]: {"asset": stem + suffix} for suffix in suffixes
        })
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        for vendor in ("Synology DSM", "QNAP QTS"):
            for cpu in ("x86-64", "ARM64"):
                self.assertIn(f"| {vendor} {cpu} |", rendered)

    def test_stable_lists_only_admitted_optional_gnu_archives(self) -> None:
        for cpu, label in (("armv7", "ARMv7 hard-float"), ("riscv64", "RISC-V 64-bit"),
                           ("ppc64le", "PowerPC64 little-endian"), ("i686", "x86 32-bit")):
            with self.subTest(cpu=cpu):
                archive = f"linux-{cpu}-gnu.tar.zst"
                data = self.public_inventory((archive,), "stable")
                data["optionalDistributions"] = {f"gnu-{cpu}": {}}
                page = PUBLISH.release_download_guidance(data, {}, "candidate.json")
                self.assertIn(label, page)
                self.assertEqual(page.count(f"/emulebb-rust-v{self.version}-{archive})"), 1)
                data["artifacts"] = data["artifacts"][1:]
                with self.assertRaisesRegex(RuntimeError, "missing its download"):
                    PUBLISH.release_download_guidance(data, {}, "candidate.json")

    def test_nightly_lists_each_admitted_package_above_supporting_files(self) -> None:
        packages = {
            "alpine-x86_64": ("linux-x86_64-alpine.apk",), "alpine-aarch64": ("linux-aarch64-alpine.apk",),
            "arch": ("linux-x86_64-arch.pkg.tar.zst",), "arch-arm": ("linux-aarch64-arch.pkg.tar.zst",),
            "fedora-x86_64": ("linux-x86_64.rpm",), "fedora-aarch64": ("linux-aarch64.rpm",),
            "macos-universal2": ("macos-universal2.dmg",), "nas": ("nas-compose.zip",), "compose": ("compose.zip",),
            "gluetun": ("gluetun-compose.zip",), "openwrt": ("linux-x86_64-openwrt.apk",),
            "openwrt-arm64": ("linux-aarch64-openwrt.apk",), "scoop": ("scoop.json",),
            "windows-x86": ("windows-x86.zip",),
            "gnu-s390x": ("linux-s390x-gnu.tar.zst",),
            "gnu-loong64": ("linux-loong64-gnu.tar.zst",),
        }
        suffixes = tuple(name for names in packages.values() for name in names)
        data = self.public_inventory(suffixes)
        data.update(channel="nightly", optionalDistributions=dict.fromkeys(packages, {}))
        data["artifacts"].extend({"name": f"emulebb-rust-{lane}.rsa.pub"} for lane in ("alpine-x86_64", "alpine-aarch64"))
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        downloads = rendered
        rows = {line for line in downloads.splitlines() if line.startswith("| ")}
        for suffix in suffixes:
            with self.subTest(suffix=suffix):
                self.assertEqual(sum(f"/emulebb-rust-v{self.version}-{suffix})" in row for row in rows), 1)
        self.assertIn("Windows 10 32-bit (x86)", downloads)
        self.assertIn("IBM Z (s390x)", downloads)
        self.assertIn("LoongArch64", downloads)
        self.assertIn("Docker Compose with Gluetun", downloads)

    def test_nightly_omits_windows_x86_and_gluetun_until_their_proofs_are_admitted(self) -> None:
        data = self.public_inventory(("windows-x64.zip",))
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        self.assertNotIn("Windows 10 32-bit", rendered)
        self.assertNotIn("Gluetun", rendered)
        for lane in ("windows-x86", "gnu-s390x", "gnu-loong64", "gluetun"):
            with self.subTest(lane=lane):
                data["optionalDistributions"] = {lane: {}}
                with self.assertRaisesRegex(RuntimeError, "missing its download"):
                    PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")

    def test_stable_openbsd_arm64_deferral_is_disclosed_and_version_bound(self) -> None:
        name = "emulebb-rust-v0.1.0-openbsd-x64.tgz"
        data = self.inventory(())
        data.update(releaseVersion="0.1.0", channel="stable",
                    artifacts=[{"name": name}, {"name": "RELEASE-0.1.0-CHANGELOG.md"}],
                    nativeBsdPackages={
                        "packages": {"openbsd-x64": {"asset": {"name": name}}},
                        "deferred": {"openbsd-arm64": "native-build-hosted-runtime-limit"},
                    })
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        self.assertIn(name, rendered)
        self.assertNotIn("openbsd-arm64.tgz", rendered)
        for scope in ({"releaseVersion": "0.1.1"}, {"channel": "nightly"}):
            with self.subTest(scope=scope), self.assertRaisesRegex(RuntimeError, "Unexpected native BSD"):
                PUBLISH.release_download_guidance({**data, **scope}, {}, "candidate-manifest.json")

    def test_stable_011_links_both_verified_openbsd_packages(self) -> None:
        version = "0.1.1"
        names = {f"openbsd-{cpu}": f"emulebb-rust-v{version}-openbsd-{cpu}.tgz"
                 for cpu in ("x64", "arm64")}
        data = self.inventory(())
        data.update(
            releaseVersion=version, channel="stable",
            artifacts=[{"name": name} for name in names.values()] + [{"name": f"RELEASE-{version}-CHANGELOG.md"}],
            nativeBsdPackages={
                "packages": {lane: {"asset": {"name": name}} for lane, name in names.items()},
            },
        )
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        for name in names.values():
            self.assertIn(name, rendered)
        self.assertIn("[Full changelog]", rendered)
        data["nativeBsdPackages"]["deferred"] = {"openbsd-arm64": "pending-independent-native-qualification"}
        with self.assertRaisesRegex(RuntimeError, "Unexpected native BSD"):
            PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")

    def test_stable_011_private_base_renders_without_the_later_bsd_receipt(self) -> None:
        version = "0.1.1"
        windows = f"emulebb-rust-v{version}-windows-x64.zip"
        changelog = f"RELEASE-{version}-CHANGELOG.md"
        data = self.inventory(())
        data.update(releaseVersion=version, channel="stable",
                    artifacts=[{"name": windows}, {"name": changelog}])
        rendered = PUBLISH.release_download_guidance(data, {"windows-x64": (windows,)}, "candidate.json")
        self.assertIn(windows, rendered)
        self.assertIn(changelog, rendered)
        owner = mock.Mock()
        owner.candidate_manifest.return_value = data
        arm64 = f"emulebb-rust-v{version}-openbsd-arm64.tgz"
        with tempfile.TemporaryDirectory() as temporary, mock.patch.object(PUBLISH, "stable_inventory", return_value={arm64}):
            root = Path(temporary)
            owner.candidate_path.return_value = root / "candidate.json"
            with self.assertRaisesRegex(RuntimeError, "missing mandatory public assets: .*openbsd-arm64"):
                PUBLISH._finalize_release_candidate(
                    owner, release_dir=root, context=mock.Mock(version=version), archives_dir=root / "archives",
                    archive_identity=object(), sealed_stable=True,
                )
        owner.write_candidate.assert_not_called()
        data["nativeBsdPackages"] = {"packages": {"openbsd-arm64": {"asset": {"name": arm64}}}}
        with self.assertRaisesRegex(RuntimeError, "missing its download: .*openbsd-arm64"):
            PUBLISH.release_download_guidance(data, {}, "candidate.json")

    def test_qualified_extra_packages_are_direct_release_downloads(self) -> None:
        suffixes = ("linux-x86_64.rpm", "linux-aarch64.rpm", "linux-x86_64-arch.pkg.tar.zst",
                    "linux-aarch64-alpine.apk", "macos-universal2.dmg", "linux-aarch64-openwrt.apk", "scoop.json")
        data = self.public_inventory(suffixes)
        data.update(channel="nightly", optionalDistributions={
            "alpine-aarch64": {}, "arch": {}, "fedora": {}, "macos-universal2": {}, "openwrt-arm64": {}, "scoop": {},
        })
        data["artifacts"].append({"name": "emulebb-rust-alpine-aarch64.rsa.pub"})
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        self.assertIn("### Additional packages", rendered)
        self.assertIn("| OpenWrt aarch64 |", rendered)
        self.assertNotIn("OpenWrt x86_64", rendered)
        for suffix in suffixes:
            self.assertEqual(rendered.count(f"/emulebb-rust-v{self.version}-{suffix})"), 1)
        self.assertNotIn("nas-compose.zip", rendered)
        self.assertNotIn("/emulebb-rust-alpine-aarch64.rsa.pub)", rendered)
        data["artifacts"].pop()
        with self.assertRaisesRegex(RuntimeError, "missing its signing key"):
            PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        data["artifacts"].append({"name": "emulebb-rust-alpine-aarch64.rsa.pub"})
        data["artifacts"] = [asset for asset in data["artifacts"] if not asset["name"].endswith("-scoop.json")]
        with self.assertRaisesRegex(RuntimeError, "missing its download"):
            PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")

    def test_one_qualified_fedora_architecture_can_publish_independently(self) -> None:
        data = self.public_inventory(("linux-aarch64.rpm",))
        data.update(channel="nightly", optionalDistributions={"fedora-aarch64": {}})
        rendered = PUBLISH.release_download_guidance(data, {}, "candidate-manifest.json")
        self.assertIn("Fedora aarch64", rendered)
        self.assertNotIn("Fedora x86_64", rendered)

    def test_unpublished_candidate_uses_exact_local_urls_without_hosted_provenance(self) -> None:
        data = self.inventory(("windows-x64.zip", "android-universal.apk", "debian-multiarch.oci.tar"))
        data.update(origin="local-development", workflow=None, publicationEligible=False, channel="nightly")
        data["artifacts"].append({"name": "SHA256SUMS"})
        windows, _apk, oci, _checksums = (item["name"] for item in data["artifacts"])
        data["images"] = {"debian": {"archiveName": oci, "ociManifestDigest": "sha256:" + "a" * 64,
                                     "platforms": {"linux/amd64": {}, "linux/arm64": {}}}}
        manifest = "candidate-inventory.json"
        urls = {item["name"]: f"../../verified/{item['name']}" for item in data["artifacts"]}
        urls[manifest] = manifest
        rendered = PUBLISH.release_download_guidance(data, {"windows-x64": (windows,)}, manifest, local_asset_urls=urls)
        for target in urls.values():
            self.assertEqual(rendered.count(f"]({target})"), 1)
        self.assertIn("Unpublished release candidate.", rendered)
        self.assertIn("passed local emulator runtime qualification", rendered)
        self.assertNotIn("https://github.com", rendered)
        self.assertNotIn("ghcr.io", rendered)
        with self.assertRaisesRegex(RuntimeError, "exact artifact links"):
            PUBLISH.release_download_guidance(data, {}, manifest, local_asset_urls={})
        data["publicationEligible"] = True
        with self.assertRaisesRegex(RuntimeError, "unpublished inventory"):
            PUBLISH.release_download_guidance(data, {}, manifest, local_asset_urls=urls)

    def test_absent_platforms_and_empty_groups_are_omitted(self) -> None:
        data = self.inventory(("windows-x64.zip",))
        stem = f"emulebb-rust-v{self.version}-"
        layout = {"windows-x64": (stem + "windows-x64.zip",),
                  "windows-arm64": (stem + "windows-arm64.zip",),
                  "linux-x64-musl": (stem + "linux-amd64-musl.tar.zst",)}
        data["androidNativePackages"] = [{"abi": "x86_64", "asset": stem + "android-x86_64.tar.zst"}]
        rendered = PUBLISH.release_download_guidance(data, layout, stem + "candidate-manifest.json")
        self.assertIn("Windows x64", rendered)
        for fragment in ("Windows ARM64", "Portable Linux musl", "Android", "Container images",
                         "SHA256SUMS", "SBOMs", "ghcr.io"):
            self.assertNotIn(fragment, rendered)

    def test_format5_full_and_reduced_profiles_only_claim_their_verified_inventory(self) -> None:
        suffixes = {"windows-x64": "windows-x64.zip", "windows-arm64": "windows-arm64.zip",
                    "linux-x64": "linux-amd64.deb", "linux-arm64": "linux-arm64.deb",
                    "macos-x64": "macos-x64.dmg", "macos-arm64": "macos-arm64.dmg"}
        for profile in ("full", "windows-linux"):
            with self.subTest(profile=profile):
                version = self.version if profile == "full" else "0.1.0-beta.3"
                stem = f"emulebb-rust-v{version}-"
                # Reuse the actual Rust profile owner instead of duplicating
                # which native platforms belong to the selected inventory.
                layout = {row["slug"]: (stem + suffixes[row["slug"]],)
                          for row in PUBLISH.native_matrix(profile)}
                layout["linux-x64-musl"] = (stem + "linux-amd64-musl.tar.zst",)
                layout["linux-arm64-musl"] = (stem + "linux-arm64-musl.tar.zst",)
                data = self.inventory(())
                data.update(formatVersion=5, platformProfile=profile, releaseVersion=version,
                            channel="nightly" if profile == "full" else "candidate")
                data["artifacts"] = [{"name": name} for names in layout.values() for name in names]
                if profile == "full":
                    data["artifacts"].append({"name": f"RELEASE-{version}-CHANGELOG.md"})
                    data["androidNativePackages"] = [
                        {"abi": abi, "asset": stem + f"android-{abi}.tar.zst"}
                        for abi in ("arm64-v8a", "x86_64")
                    ]
                    data["artifacts"].extend({"name": item["asset"]} for item in data["androidNativePackages"])
                rendered = PUBLISH.release_download_guidance(data, layout, stem + "candidate-manifest.json")
                for label in ("Windows x64", "Windows ARM64", "Linux x64 GNU", "Linux ARM64 GNU", "musl"):
                    self.assertIn(label, rendered)
                if profile == "full":
                    for label in ("macOS Intel", "macOS Apple Silicon", "arm64-v8a", "android-x86_64"):
                        self.assertIn(label, rendered)
                else:
                    for absent in ("macOS", "macos-", "Android", "android-", "APK"):
                        self.assertNotIn(absent, rendered)

    def indexed_owner(self, root: Path, suffixes: tuple[str, ...] = ()) -> mock.Mock:
        owner = mock.Mock()
        owner.package_index_name.return_value = f"RELEASE-{self.version}-PACKAGE-INDEX.md"
        owner.render_package_index.return_value = "# Verified package index\n"
        owner.candidate_path.return_value = root / f"emulebb-rust-v{self.version}-candidate-manifest.json"
        owner.package_layout.return_value = {}
        data = self.public_inventory(suffixes)
        for name in (f"RELEASE-{self.version}-NOTES.md", "SHA256SUMS"):
            data["artifacts"].append({"name": name})
        changelog = root / f"RELEASE-{self.version}-CHANGELOG.md"
        changelog.write_bytes(b"# Complete changelog\n")
        owner.candidate_manifest.return_value = data
        return owner

    def test_finalization_preserves_full_notes_and_checksums_the_index(self) -> None:
        with release_fixture() as root:
            notes = root / f"RELEASE-{self.version}-NOTES.md"
            original = ("# Full notes\n" + "Details\n" * 20000).encode("utf-8")
            notes.write_bytes(original)
            sums = root / "SHA256SUMS"
            sums.write_bytes(b"original checksums\n")
            owner = self.indexed_owner(root, ("windows-x64.zip",))
            asset = root / f"emulebb-rust-v{self.version}-windows-x64.zip"
            asset.write_bytes(b"synthetic package")
            owner.package_layout.return_value = {"windows-x64": (asset.name,)}
            owner._sha256sums_text.side_effect = lambda _, members: "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in members
            )
            owner.write_candidate.side_effect = lambda **kwargs: owner.candidate_path.return_value.write_bytes(b"sealed")
            PUBLISH.finalize_release_candidate(
                owner, release_dir=root, context=mock.Mock(version=self.version), archives_dir=root / "archives",
                archive_identity=object(),
            )
            self.assertEqual(notes.read_bytes(), original)
            index = root / owner.package_index_name.return_value
            self.assertEqual(index.read_text(encoding="utf-8"), owner.render_package_index.return_value)
            for member in (index, notes, root / f"RELEASE-{self.version}-CHANGELOG.md"):
                self.assertIn(f"{hashlib.sha256(member.read_bytes()).hexdigest()}  {member.name}\n", sums.read_text())
            self.assertTrue(owner.write_candidate.call_args.kwargs["indexed"])

    def test_candidate_seals_its_original_downloads_and_notes_without_a_public_index(self) -> None:
        with release_fixture() as root:
            notes = root / f"RELEASE-{self.version}-NOTES.md"
            notes.write_text("# Candidate\n\n## Compatibility\n\nUse a disposable profile.\n", encoding="utf-8")
            sums = root / "SHA256SUMS"
            sums.write_bytes(b"original checksums\n")
            owner = self.indexed_owner(root, ("windows-x64.zip",))
            data = owner.candidate_manifest.return_value
            data["channel"] = "candidate"
            asset = root / f"emulebb-rust-v{self.version}-windows-x64.zip"
            asset.write_bytes(b"synthetic candidate")
            owner.package_layout.return_value = {"windows-x64": (asset.name,)}
            owner._sha256sums_text.side_effect = lambda _, members: "".join(
                f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in members
            )
            PUBLISH.finalize_release_candidate(
                owner, release_dir=root, context=SimpleNamespace(version=self.version, channel="candidate"),
                archives_dir=root / "archives", archive_identity=object(),
            )
            rendered = notes.read_text(encoding="utf-8")
            self.assertIn("<!-- emulebb-release-downloads:start -->", rendered)
            self.assertLess(rendered.index("## Downloads"), rendered.index("## Compatibility"))
            self.assertIn(asset.name, rendered)
            self.assertIn("https://github.com/example/project/actions/runs/101/attempts/2", rendered)
            self.assertIn(f"{hashlib.sha256(notes.read_bytes()).hexdigest()}  {notes.name}\n", sums.read_text())
            self.assertFalse(owner.write_candidate.call_args.kwargs["indexed"])
            self.assertFalse((root / owner.package_index_name.return_value).exists())
            owner.render_package_index.assert_not_called()

    def test_oversized_compact_page_leaves_verified_inputs_intact(self) -> None:
        with release_fixture() as root:
            notes = root / f"RELEASE-{self.version}-NOTES.md"
            notes.write_bytes(b"full notes\n")
            sums = root / "SHA256SUMS"
            sums.write_bytes(b"verified checksums\n")
            owner = self.indexed_owner(root)
            with mock.patch.object(PUBLISH, "release_download_guidance", return_value="x" * 125_001):
                with self.assertRaisesRegex(RuntimeError, "release body limit of 125000"):
                    PUBLISH._finalize_release_candidate(
                        owner, release_dir=root, context=mock.Mock(version=self.version),
                        archives_dir=root / "archives", archive_identity=object(), sealed_stable=False,
                    )
            self.assertEqual(notes.read_bytes(), b"full notes\n")
            self.assertEqual(sums.read_bytes(), b"verified checksums\n")
            owner.write_candidate.assert_not_called()

    def test_stable_seal_rejects_missing_compose_files_from_verified_inventory(self) -> None:
        owner, context = mock.Mock(), mock.Mock()
        with release_fixture() as root:
            manifest = root / "candidate.json"
            owner.candidate_path.return_value = manifest
            owner.candidate_manifest.return_value = {"artifacts": [{"name": "SHA256SUMS"}]}
            (root / "compose.zip").touch()
            with mock.patch.object(PUBLISH, "stable_inventory", return_value={"candidate.json", "compose.zip"}):
                with self.assertRaisesRegex(RuntimeError, "missing mandatory public assets: compose.zip"):
                    PUBLISH._finalize_release_candidate(
                        owner, release_dir=root, context=context, archives_dir=root / "archives",
                        archive_identity=object(), sealed_stable=True,
                    )
            owner.write_candidate.assert_not_called()

    def test_stable_requires_previously_shipped_distributions_and_their_evidence(self) -> None:
        baseline = {"arch-arm", "gnu-loong64", "gnu-s390x", "windows-x86", "nas", "compose"}
        added = {"alpine-aarch64", "alpine-x86_64", "arch", "fedora-aarch64", "fedora-x86_64",
                 "macos-universal2", "openwrt", "openwrt-arm64", "scoop"}
        for version in ("0.1.0", "0.1.1"):
            self.assertEqual(PUBLISH.stable_distributions(version), baseline)
        for version in ("0.1.2", "0.1.3"):
            self.assertTrue((baseline | added) <= PUBLISH.stable_distributions(version))

        def distribution_files(_, lane):
            files = {lane + ".package"}
            if lane == "macos-universal2":
                files = {lane + suffix for suffix in (".dmg", ".dmg.manifest.json", "-x64-smoke.json",
                                                       "-arm64-smoke.json")}
            if lane.startswith("alpine-"):
                files.add(lane + ".rsa.pub")
            if lane.startswith("fedora-"):
                files.add(lane + "-smoke.json")
            return lane + ".json", ("x64", "arm64"), files

        owner = SimpleNamespace(
            public_names=lambda _: {"base.zip"},
            candidate_path=lambda root, _: root / "candidate.json",
            _distribution_files=distribution_files,
            _distribution_smoke_name=lambda _, lane, cpu: f"{lane}-{cpu}-smoke.json",
        )
        bsd = SimpleNamespace(
            _receipt_name=lambda _: "bsd.json", native_bsd_release_lanes=lambda _: {},
            native_bsd_deferred=lambda _: {},
        )
        context = SimpleNamespace(version="0.1.2")
        with mock.patch.object(PUBLISH.importlib, "import_module", return_value=bsd):
            names = PUBLISH.stable_inventory(owner, context)
            receipt, _, mac = distribution_files(context, "macos-universal2")
            self.assertLessEqual(mac | {receipt}, names)
            win_receipt, _, windows = distribution_files(context, "windows-x86")
            partial = names - windows - {win_receipt}
            PUBLISH.require_stable_inventory(owner, context, partial, branch_rehearsal="with-loongarch")
            for name in mac | {receipt}:
                with self.subTest(branch_missing=name), self.assertRaisesRegex(RuntimeError, name):
                    PUBLISH.require_stable_inventory(owner, context, partial - {name}, branch_rehearsal="with-loongarch")
            self.assertNotIn("gluetun.package", names)
            self.assertNotIn("fedora-x86_64-x64-smoke.json", names)
            for lane in added:
                receipt, _, files = distribution_files(context, lane)
                if lane == "scoop":
                    files.update({"scoop-x64-smoke.json", "scoop-arm64-smoke.json"})
                for name in files | {receipt}:
                    with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, name):
                        PUBLISH.require_stable_inventory(owner, context, names - {name})

    def test_stable_gnu_opt_ins_require_the_exact_receipts_and_all_public_files(self) -> None:
        def distribution_files(_, lane):
            return lane + ".json", {}, {lane + suffix for suffix in (".tar.zst", ".manifest", ".sbom", ".guest")}

        owner = SimpleNamespace(_distribution_files=distribution_files)
        context = SimpleNamespace(version="0.1.2")
        data = {"artifacts": [], "optionalDistributions": {}}
        selections = {}
        PUBLISH.require_selected_gnu_ports(owner, context, data, selections)
        for cpu in ("armv7", "riscv64", "ppc64le", "i686"):
            lane = f"gnu-{cpu}"
            self.assertNotIn(lane, PUBLISH.stable_distributions(context.version))
            key = f"EMULEBB_STABLE_GNU_{cpu.upper()}"
            selections[key] = "true"
            with self.assertRaisesRegex(RuntimeError, lane):
                PUBLISH.require_selected_gnu_ports(owner, context, data, selections)
            data["optionalDistributions"][lane] = {}
            receipt, _, names = distribution_files(context, lane)
            data["artifacts"].extend({"name": name} for name in names | {receipt})
            PUBLISH.require_selected_gnu_ports(owner, context, data, selections)
            for value in ("false", "", "yes"):
                with self.subTest(value=value), self.assertRaisesRegex(RuntimeError, lane):
                    PUBLISH.require_selected_gnu_ports(owner, context, data, selections | {key: value})
            for missing in names | {receipt}:
                incomplete = [item for item in data["artifacts"] if item["name"] != missing]
                with self.subTest(missing=missing), self.assertRaisesRegex(RuntimeError, missing):
                    PUBLISH.require_selected_gnu_ports(owner, context, data | {"artifacts": incomplete}, selections)

    def test_branch_stable_inventory_defers_only_the_restricted_guest_and_unrequested_loongarch(self) -> None:
        owner = mock.Mock()
        context = SimpleNamespace(version="0.1.1")
        names = {"base.zip", "bsd.tgz", "ibm-z.tgz"}
        x86 = {"windows-x86.zip", "windows-x86.json"}
        loong = {"loongarch.tgz", "loongarch.json"}
        owner._distribution_files.side_effect = lambda _, lane: (
            ("windows-x86.json", (), {"windows-x86.zip"}) if lane == "windows-x86" else
            ("loongarch.json", (), {"loongarch.tgz"})
        )
        with mock.patch.object(PUBLISH, "stable_inventory", return_value=names | x86 | loong):
            PUBLISH.require_stable_inventory(owner, context, names, branch_rehearsal="without-loongarch")
            PUBLISH.require_stable_inventory(owner, context, names | loong, branch_rehearsal="with-loongarch")
            PUBLISH.require_stable_inventory(owner, context, names | x86 | loong)
            with self.assertRaisesRegex(RuntimeError, "loongarch.tgz"):
                PUBLISH.require_stable_inventory(owner, context, names, branch_rehearsal="with-loongarch")
            with self.assertRaisesRegex(RuntimeError, "windows-x86.zip"):
                PUBLISH.require_stable_inventory(owner, context, names | loong)
            with self.assertRaisesRegex(RuntimeError, "bsd.tgz"):
                PUBLISH.require_stable_inventory(owner, context, names - {"bsd.tgz"},
                                                 branch_rehearsal="without-loongarch")

    def test_extension_uses_exact_base_and_exposes_only_a_successful_final_candidate(self) -> None:
        with release_fixture() as root:
            base = root / "base"
            base.mkdir()
            original = b'{"base":true}\n'
            manifest = "candidate.json"
            (base / manifest).write_bytes(original)
            index = f"RELEASE-{self.version}-PACKAGE-INDEX.md"
            (base / index).write_bytes(b"base index\n")
            (base / "SHA256SUMS").write_bytes(b"base checksums\n")
            final = root / "release"
            proof = root / "proof"
            owner = mock.Mock()
            context, archive_identity = mock.Mock(channel="nightly"), object()
            owner.candidate_path.side_effect = lambda directory, _: directory / manifest
            owner.package_index_name.return_value = index
            owner._sha256sums_text.return_value = "core checksums\n"
            digest = hashlib.sha256(original).hexdigest()

            def verify(**arguments):
                staged = arguments["release_dir"]
                self.assertNotEqual(staged, base)
                self.assertEqual((staged / manifest).read_bytes(), original)
                self.assertFalse(final.exists())
                return {"packageIndex": index, "artifacts": [{"name": index}, {"name": "SHA256SUMS"}]}

            def seal(_owner, **arguments):
                staged = arguments["release_dir"]
                self.assertFalse((staged / manifest).exists())
                self.assertFalse((staged / index).exists())
                self.assertEqual((staged / "SHA256SUMS").read_bytes(), b"core checksums\n")
                self.assertEqual(arguments["base_manifest_sha256"], digest)
                self.assertEqual(arguments["qualified_distributions_dir"], proof)
                self.assertFalse(final.exists())
                (staged / manifest).write_bytes(b'{"final":true}\n')
                (staged / index).write_bytes(b"extended index\n")

            owner.verify_candidate.side_effect = verify
            arguments = dict(owner=owner, base_release_dir=base, qualified_distributions_dir=proof, release_dir=final,
                             context=context, archives_dir=root / "archives", archive_identity=archive_identity)
            with mock.patch.object(PUBLISH, "finalize_release_candidate", side_effect=seal) as finalize:
                with self.assertRaisesRegex(RuntimeError, "differs from the assembled manifest"):
                    PUBLISH.extend_release_candidate(**arguments, base_manifest_sha256="0" * 64)
                owner.verify_candidate.assert_not_called()
                finalize.side_effect = RuntimeError("sealing failed")
                with self.assertRaisesRegex(RuntimeError, "sealing failed"):
                    PUBLISH.extend_release_candidate(**arguments, base_manifest_sha256=digest)
                self.assertFalse(final.exists())
                finalize.side_effect = seal
                PUBLISH.extend_release_candidate(**arguments, base_manifest_sha256=digest)
            self.assertEqual((base / manifest).read_bytes(), original)
            self.assertEqual((base / index).read_bytes(), b"base index\n")
            self.assertEqual((base / "SHA256SUMS").read_bytes(), b"base checksums\n")
            self.assertEqual((final / manifest).read_bytes(), b'{"final":true}\n')
            self.assertEqual((final / index).read_bytes(), b"extended index\n")

    def test_write_and_pre_candidate_failures_restore_original_pair_for_retry(self) -> None:
        for fault in ("index-replace", "checksum-write", "checksum-replace", "pre-candidate", "partial-candidate",
                      "index-post-replace-cancel", "checksum-post-replace-cancel"):
            with self.subTest(fault=fault), release_fixture() as root:
                notes = root / f"RELEASE-{self.version}-NOTES.md"
                sums = root / "SHA256SUMS"
                notes.write_text("# Current nightly\n\n## Profile compatibility\n\nUse a test profile.\n", encoding="utf-8")
                sums.write_bytes(b"original sums\n")
                original = notes.read_bytes(), sums.read_bytes()
                owner = self.indexed_owner(root)
                candidate = root / f"emulebb-rust-v{self.version}-candidate-manifest.json"
                owner.candidate_path.return_value = candidate
                owner.package_layout.return_value = {}
                data = owner.candidate_manifest.return_value
                index = root / owner.package_index_name.return_value

                def verify_original(**_kwargs):
                    self.assertEqual((notes.read_bytes(), sums.read_bytes()), original)
                    return data

                def format_sums(_directory, members):
                    return "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in members)

                replace, write_text = Path.replace, Path.write_text

                def replace_with_failure(path, target):
                    if ((fault == "index-replace" and path.name == "package-index")
                            or (fault == "checksum-replace" and path.name == "updated-checksums")):
                        raise OSError("synthetic replacement failure")
                    result = replace(path, target)
                    if ((fault == "index-post-replace-cancel" and path.name == "package-index")
                            or (fault == "checksum-post-replace-cancel" and path.name == "updated-checksums")):
                        raise KeyboardInterrupt("synthetic cancellation after successful replacement")
                    return result

                def write_with_failure(path, *args, **kwargs):
                    if fault == "checksum-write" and path.name == "updated-checksums":
                        raise OSError("synthetic checksum failure")
                    return write_text(path, *args, **kwargs)

                def fail_candidate(**_kwargs):
                    if fault == "partial-candidate":
                        candidate.write_bytes(b"partial candidate")
                    raise OSError("synthetic candidate failure")

                owner.candidate_manifest.side_effect = verify_original
                owner._sha256sums_text.side_effect = format_sums
                owner.write_candidate.side_effect = fail_candidate
                common = {"release_dir": root, "context": mock.Mock(version=self.version),
                          "archives_dir": root / "archives", "archive_identity": object()}
                with (mock.patch.object(Path, "replace", new=replace_with_failure),
                      mock.patch.object(Path, "write_text", new=write_with_failure)):
                    failure_type = KeyboardInterrupt if fault.endswith("post-replace-cancel") else OSError
                    with self.assertRaisesRegex(failure_type, "synthetic"):
                        PUBLISH.finalize_release_candidate(owner, **common)
                self.assertEqual((notes.read_bytes(), sums.read_bytes()), original)
                self.assertFalse(candidate.exists())
                self.assertFalse(index.exists())
                owner.write_candidate.side_effect = lambda **_kwargs: candidate.write_bytes(b"complete candidate")
                PUBLISH.finalize_release_candidate(owner, **common)
                self.assertEqual(notes.read_bytes(), original[0])
                self.assertTrue(index.exists())
                self.assertIn(hashlib.sha256(notes.read_bytes()).hexdigest(), sums.read_text())
                self.assertEqual(candidate.read_bytes(), b"complete candidate")

    def test_input_integrity_failure_preserves_notes_and_checksums(self) -> None:
        with release_fixture() as root:
            notes = root / f"RELEASE-{self.version}-NOTES.md"
            notes.write_bytes(b"original notes")
            sums = root / "SHA256SUMS"
            sums.write_bytes(b"original checksums")
            owner = mock.Mock()
            owner.candidate_path.return_value = root / f"emulebb-rust-v{self.version}-candidate-manifest.json"
            owner.candidate_manifest.side_effect = RuntimeError("input integrity failed")
            with self.assertRaisesRegex(RuntimeError, "input integrity failed"):
                PUBLISH.finalize_release_candidate(
                    owner, release_dir=root, context=mock.Mock(version=self.version),
                    archives_dir=root / "archives", archive_identity=object(),
                )
            self.assertEqual(notes.read_bytes(), b"original notes")
            self.assertEqual(sums.read_bytes(), b"original checksums")
            owner._sha256sums_text.assert_not_called()

    def test_postcommit_backup_cleanup_failure_preserves_bound_bytes_and_interrupts(self) -> None:
        for fault in (OSError("synthetic cleanup failure"), KeyboardInterrupt()):
            with self.subTest(fault=type(fault).__name__), release_fixture() as root:
                notes = root / f"RELEASE-{self.version}-NOTES.md"
                notes.write_text("# Current nightly\n\n## Profile compatibility\n\nUse a test profile.\n", encoding="utf-8")
                sums = root / "SHA256SUMS"
                sums.write_bytes(b"original sums\n")
                originals = notes.read_bytes(), sums.read_bytes()
                candidate = root / f"emulebb-rust-v{self.version}-candidate-manifest.json"
                owner = self.indexed_owner(root)
                owner.candidate_path.return_value = candidate
                owner.package_layout.return_value = {}
                owner._sha256sums_text.side_effect = lambda _directory, members: "".join(
                    f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in members)

                def commit(**_kwargs):
                    candidate.write_text(json.dumps({
                        "notesSha256": hashlib.sha256(notes.read_bytes()).hexdigest(),
                        "checksumsSha256": hashlib.sha256(sums.read_bytes()).hexdigest(),
                    }), encoding="utf-8")

                owner.write_candidate.side_effect = commit
                stderr = io.StringIO()
                with (mock.patch.object(PUBLISH.shutil, "rmtree", side_effect=fault) as cleanup,
                      mock.patch.object(PUBLISH.sys, "stderr", stderr)):
                    arguments = {"release_dir": root, "context": mock.Mock(version=self.version, channel="nightly"),
                                 "archives_dir": root / "archives", "archive_identity": object()}
                    if isinstance(fault, KeyboardInterrupt):
                        with self.assertRaises(KeyboardInterrupt):
                            PUBLISH.finalize_release_candidate(owner, **arguments)
                    else:
                        PUBLISH.finalize_release_candidate(owner, **arguments)
                backup = cleanup.call_args.args[0]
                self.assertEqual((notes.read_bytes(), (backup / sums.name).read_bytes()), originals)
                committed = json.loads(candidate.read_text(encoding="utf-8"))
                self.assertEqual(committed["notesSha256"], hashlib.sha256(notes.read_bytes()).hexdigest())
                self.assertEqual(committed["checksumsSha256"], hashlib.sha256(sums.read_bytes()).hexdigest())
                self.assertEqual(notes.read_bytes(), originals[0])
                self.assertIn(hashlib.sha256(notes.read_bytes()).hexdigest(), sums.read_text(encoding="ascii"))
                if isinstance(fault, OSError):
                    self.assertIn("Warning: Release candidate committed", stderr.getvalue())
                    self.assertIn(str(backup), stderr.getvalue())
                else:
                    self.assertEqual(stderr.getvalue(), "")

    def test_competing_process_cannot_mutate_or_rollback_the_winners_bound_bytes(self) -> None:
        with release_fixture() as root:
            notes = root / f"RELEASE-{self.version}-NOTES.md"
            sums = root / "SHA256SUMS"
            notes.write_text("# Current nightly\n\n## Profile compatibility\n\nUse a test profile.\n", encoding="utf-8")
            sums.write_bytes(b"original sums\n")
            original = notes.read_bytes(), sums.read_bytes()
            owner = self.indexed_owner(root)
            candidate = root / f"emulebb-rust-v{self.version}-candidate-manifest.json"
            owner.candidate_path.return_value = candidate
            owner.package_layout.return_value = {}
            data = owner.candidate_manifest.return_value
            contender = (
                "import runpy,sys; from pathlib import Path; "
                "runpy.run_path(sys.argv[1])['finalize_release_candidate']("
                "None,release_dir=Path(sys.argv[2]),context=None,"
                "archives_dir=Path(sys.argv[2]),archive_identity=None)"
            )

            def verify_original(**_kwargs):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", contender, str(SCRIPT_PATH), str(root)],
                    capture_output=True, text=True, timeout=10,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Release candidate finalization is already in progress", result.stderr)
                self.assertEqual((notes.read_bytes(), sums.read_bytes()), original)
                self.assertFalse(candidate.exists())
                return data

            def format_sums(_directory, members):
                return "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n" for path in members)

            def commit_candidate(**_kwargs):
                candidate.write_text(json.dumps({
                    "notesSha256": hashlib.sha256(notes.read_bytes()).hexdigest(),
                    "checksumsSha256": hashlib.sha256(sums.read_bytes()).hexdigest(),
                }), encoding="utf-8")

            owner.candidate_manifest.side_effect = verify_original
            owner._sha256sums_text.side_effect = format_sums
            owner.write_candidate.side_effect = commit_candidate
            common = {"release_dir": root, "context": mock.Mock(version=self.version),
                      "archives_dir": root / "archives", "archive_identity": object()}
            PUBLISH.finalize_release_candidate(owner, **common)
            committed = notes.read_bytes(), sums.read_bytes(), candidate.read_bytes()
            second = mock.Mock()
            second.candidate_path.return_value = candidate
            with self.assertRaisesRegex(RuntimeError, "already exists"):
                PUBLISH.finalize_release_candidate(second, **common)
            self.assertEqual((notes.read_bytes(), sums.read_bytes(), candidate.read_bytes()), committed)
            identity = json.loads(candidate.read_text(encoding="utf-8"))
            self.assertEqual(identity["notesSha256"], hashlib.sha256(notes.read_bytes()).hexdigest())
            self.assertEqual(identity["checksumsSha256"], hashlib.sha256(sums.read_bytes()).hexdigest())
            second.candidate_manifest.assert_not_called()
            second.write_candidate.assert_not_called()


class TestCandidateControl(unittest.TestCase):
    def test_registry_writes_require_actual_archive_verification_and_current_source_checks(self) -> None:
        for fault in ("archive", "assembly-hash", "source"):
            with self.subTest(fault=fault), release_fixture() as root:
                path = root / "emulebb-rust-v0.1.0-beta.2-candidate-manifest.json"
                data = {"images": {variant: {"archive": variant + ".oci.tar",
                                             "ociManifestDigest": "sha256:" + character * 64}
                                   for variant, character in (("debian", "a"), ("alpine", "b"))}}
                path.write_text(json.dumps(data), encoding="utf-8")
                owner = mock.Mock()
                owner.candidate_path.return_value = path
                owner.verify_candidate.return_value = data
                if fault == "archive":
                    owner.verify_candidate.side_effect = RuntimeError("actual archive changed")
                digest = "f" * 64 if fault == "assembly-hash" else hashlib.sha256(path.read_bytes()).hexdigest()
                with (
                    mock.patch.object(PUBLISH, "candidate_owner", return_value=owner),
                    mock.patch.object(PUBLISH, "candidate_context", return_value=object()),
                    mock.patch.object(PUBLISH, "archive_identity_reader", return_value=object()),
                    mock.patch.object(PUBLISH, "require_publication_source") as source,
                    mock.patch.object(PUBLISH, "publish_verified_images") as publish,
                ):
                    if fault == "source":
                        source.side_effect = RuntimeError("latest source workflow is not green")
                    with self.assertRaises(RuntimeError):
                        PUBLISH.main([
                            "publish-images", *self.common(root), "--archives-dir", str(root / "archives"),
                            "--harness-repo", str(root / "harness"), "--assembled-candidate-sha256", digest,
                        ])
                publish.assert_not_called()
                if fault != "source":
                    source.assert_not_called()

    def test_android_code_uses_utc_seconds_across_entrypoints_and_rejects_bounds(self):
        from datetime import UTC, datetime, timedelta
        epoch = datetime(2020, 1, 1, tzinfo=UTC)
        self.assertEqual(PUBLISH.android_version_code(epoch + timedelta(seconds=216_000_001)), 216_000_001)
        self.assertEqual(PUBLISH.android_version_code(epoch + timedelta(seconds=2_100_000_000)), 2_100_000_000)
        for seconds in (0, -1, 2_100_000_001):
            with self.subTest(seconds=seconds), self.assertRaises(RuntimeError):
                PUBLISH.android_version_code(epoch + timedelta(seconds=seconds))

    def test_apk_authorities_are_independent_of_native_sources_and_reader(self):
        with release_fixture() as root:
            with mock.patch.dict(os.environ, {"EMULEBB_APK_UNIVERSAL_API28": "true"}):
                args = PUBLISH.build_parser().parse_args([
                    "verify-public-candidate", *self.common(root), "--verified-candidate-sha256", "a" * 64,
                    "--apk-build-ref", "9" * 40, "--apk-harness-ref", "a" * 40,
                    "--apk-signer-sha256", "b" * 64, "--apk-version-code", "216000001",
                    "--apk-harness-repo", str(root / "apk-harness"),
                ])
            args.channel = "nightly"
            owner = mock.Mock()
            with mock.patch.object(PUBLISH, "checked_checkout", return_value=root / "apk-harness") as checked:
                PUBLISH.candidate_context(args, owner)
            checked.assert_called_once_with(root / "apk-harness", "a" * 40, label="APK Harness")
            values = owner.CandidateContext.call_args.kwargs
            self.assertEqual(values["source"]["emulebbBuild"], "2" * 40)
            self.assertEqual(values["release_validator_build_sha"], "8" * 40)
            self.assertEqual(values["oci_builder_sha"], "c" * 40)
            owner.ApkSourceContext.assert_called_once_with("9" * 40, "a" * 40)
            self.assertEqual(values["apk_version_code"], 216000001)
            self.assertEqual(values["apk_signer_sha256"], "b" * 64)
            self.assertIs(values["apk_universal_api28"], True)
            args.apk_harness_ref = ""
            with self.assertRaisesRegex(RuntimeError, "explicit source"):
                PUBLISH.candidate_context(args, owner)

    def test_expected_identities_can_come_from_the_workflow_environment(self) -> None:
        environment = {
            "RELEASE_VERSION": "0.1.0-beta.2", "RELEASE_CHANNEL": "candidate",
            "EMULEBB_SOURCE_REVISION": "1" * 40, "EMULEBB_BUILD_REF": "2" * 40,
            "EMULEBB_BUILD_TESTS_REF": "3" * 40, "EMULEBB_TOOLING_REF": "4" * 40,
            "EMULEBB_RELEASE_VALIDATOR_REF": "8" * 40, "EMULEBB_OCI_BUILD_REF": "c" * 40,
            "MINIUPNP_REF": "5" * 40, "PCPNATPMP_REF": "6" * 40,
            "GITHUB_REPOSITORY": "example/project", "GITHUB_RUN_ID": "101",
            "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW_SHA": "7" * 40,
        }
        with mock.patch.dict(PUBLISH.os.environ, environment):
            args = PUBLISH.build_parser().parse_args([
                "verify-public-candidate", "--release-dir", "synthetic", "--build-repo", "build",
                "--verified-candidate-sha256", "a" * 64,
            ])
        self.assertEqual(args.source_sha, "1" * 40)
        self.assertEqual(args.emulebb_build_ref, "2" * 40)
        self.assertEqual(args.oci_builder_ref, "c" * 40)
        self.assertEqual(args.emulebb_build_tests_ref, "3" * 40)
        self.assertEqual(args.workflow_sha, "7" * 40)
        self.assertEqual((args.repository, args.run_id, args.run_attempt), ("example/project", "101", "2"))

    @staticmethod
    def common(root: Path) -> list[str]:
        return [
            "--release-dir", str(root), "--release-version", "0.1.0-beta.2", "--channel", "candidate",
            "--source-sha", "1" * 40, "--emulebb-build-ref", "2" * 40,
            "--release-validator-build-ref", "8" * 40, "--oci-builder-ref", "c" * 40,
            "--emulebb-build-tests-ref", "3" * 40, "--emulebb-tooling-ref", "4" * 40,
            "--emulebb-miniupnp-ref", "5" * 40, "--emulebb-libpcpnatpmp-ref", "6" * 40,
            "--repository", "example/project", "--run-id", "101", "--run-attempt", "2",
            "--workflow-sha", "7" * 40, "--build-repo", str(root / "build"),
        ]

    def test_assembly_and_verification_delegate_to_the_checked_packaging_owner(self) -> None:
        for command in ("candidate-manifest", "verify-candidate", "verify-public-candidate"):
            with self.subTest(command=command), release_fixture() as root:
                path = root / "emulebb-rust-v0.1.0-beta.2-candidate-manifest.json"
                data = {"images": {"debian": {"ociManifestDigest": "sha256:" + "a" * 64},
                                   "alpine": {"ociManifestDigest": "sha256:" + "b" * 64}}}
                path.write_text(json.dumps(data), encoding="utf-8")
                owner = mock.Mock()
                owner.candidate_path.return_value = path
                owner.verify_candidate.return_value = data
                owner.verify_public_candidate.return_value = data
                context, reader = object(), object()
                extra = ["--github-output", str(root / "github-output")]
                if command == "candidate-manifest":
                    extra += ["--output", str(path)]
                    path.unlink()
                if command in {"candidate-manifest", "verify-candidate"}:
                    extra += ["--archives-dir", str(root / "archives"), "--harness-repo", str(root / "harness")]
                else:
                    extra += ["--verified-candidate-sha256", "c" * 64]
                with (
                    mock.patch.object(PUBLISH, "candidate_owner", return_value=owner),
                    mock.patch.object(PUBLISH, "candidate_context", return_value=context),
                    mock.patch.object(PUBLISH, "archive_identity_reader", return_value=reader) as load_reader,
                    mock.patch.object(PUBLISH, "finalize_release_candidate") as finalize,
                ):
                    if command == "candidate-manifest":
                        finalize.side_effect = lambda *_args, **_kwargs: path.write_text(json.dumps(data), encoding="utf-8")
                    self.assertEqual(PUBLISH.main([command, *self.common(root), *extra]), 0)
                if command == "candidate-manifest":
                    finalize.assert_called_once_with(
                        owner, release_dir=root, context=context, archives_dir=root / "archives", archive_identity=reader,
                    )
                    owner.write_candidate.assert_not_called()
                elif command == "verify-candidate":
                    finalize.assert_not_called()
                    owner.verify_candidate.assert_called_once_with(
                        release_dir=root, context=context, archives_dir=root / "archives", archive_identity=reader,
                    )
                else:
                    finalize.assert_not_called()
                    load_reader.assert_not_called()
                    owner.verify_public_candidate.assert_called_once_with(
                        release_dir=root, context=context, verified_candidate_sha256="c" * 64,
                    )
                outputs = (root / "github-output").read_text(encoding="utf-8")
                self.assertIn("candidate_sha256=" + hashlib.sha256(path.read_bytes()).hexdigest(), outputs)
                self.assertIn("debian_digest=sha256:" + "a" * 64, outputs)
                self.assertIn("alpine_digest=sha256:" + "b" * 64, outputs)

    def test_existing_candidate_cannot_trigger_notes_or_checksum_rewrites(self) -> None:
        with release_fixture() as root:
            path = root / "emulebb-rust-v0.1.0-beta.2-candidate-manifest.json"
            path.write_bytes(b"immutable candidate")
            owner = mock.Mock()
            owner.candidate_path.return_value = path
            with (
                mock.patch.object(PUBLISH, "candidate_owner", return_value=owner),
                mock.patch.object(PUBLISH, "candidate_context", return_value=object()),
                mock.patch.object(PUBLISH, "archive_identity_reader", return_value=object()),
            ):
                with self.assertRaisesRegex(RuntimeError, "already exists"):
                    PUBLISH.main([
                        "candidate-manifest", *self.common(root), "--output", str(path),
                        "--archives-dir", str(root / "archives"), "--harness-repo", str(root / "harness"),
                    ])
            self.assertEqual(path.read_bytes(), b"immutable candidate")
            owner.candidate_manifest.assert_not_called()
            owner.write_candidate.assert_not_called()

    def test_local_calls_fail_before_checkout_or_import(self) -> None:
        args = PUBLISH.build_parser().parse_args([
            "verify-public-candidate", *self.common(Path("synthetic")),
            "--verified-candidate-sha256", "a" * 64,
        ])
        with (
            mock.patch.dict(PUBLISH.os.environ, {"GITHUB_ACTIONS": "false"}),
            mock.patch.object(PUBLISH, "checked_checkout") as checkout,
            mock.patch.object(PUBLISH.importlib, "import_module") as load,
        ):
            with self.assertRaisesRegex(RuntimeError, "actual GitHub run"):
                PUBLISH.candidate_owner(args)
        checkout.assert_not_called()
        load.assert_not_called()

    def test_dirty_packaging_owner_is_never_imported(self) -> None:
        args = PUBLISH.build_parser().parse_args([
            "verify-public-candidate", *self.common(Path("synthetic")),
            "--verified-candidate-sha256", "a" * 64,
        ])
        environment = {"GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY": "example/project",
                       "GITHUB_RUN_ID": "101", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_WORKFLOW_SHA": "7" * 40}
        with (
            mock.patch.dict(PUBLISH.os.environ, environment),
            mock.patch.object(PUBLISH, "checked_checkout", side_effect=[PUBLISH.ROOT, RuntimeError("dirty owner")]),
            mock.patch.object(PUBLISH.importlib, "import_module") as load,
        ):
            with self.assertRaisesRegex(RuntimeError, "dirty owner"):
                PUBLISH.candidate_owner(args)
        load.assert_not_called()


class ReleasePageBudgetTests(unittest.TestCase):
    def test_candidate_preflight_keeps_legacy_notes_and_skips_public_index_links(self) -> None:
        version = "1.0.0"
        stem = f"emulebb-rust-v{version}"
        asset = f"{stem}-windows-x64.zip"
        layout = {"windows-x64": (asset,)}
        names = {asset, f"RELEASE-{version}-NOTES.md", f"RELEASE-{version}-CHANGELOG.md", "SHA256SUMS"}
        context = SimpleNamespace(
            channel="candidate", version=version, stem=stem, source={},
            workflow={"repository": "example/project", "runId": "101", "runAttempt": "2"},
            apk_universal_api28=False,
        )
        owner = SimpleNamespace(
            candidate_path=lambda root, _context: root / f"{stem}-candidate-manifest.json",
            package_layout=lambda _: layout, public_names=lambda _: set(names), IMAGE_VARIANTS=("debian",),
        )
        notes = "# Candidate\n\n## Compatibility\n\nUse a disposable profile.\n"
        guidance, count = PUBLISH.planned_release_guidance(owner, context, distributions=False)
        self.assertIn("## Downloads", guidance)
        self.assertIn("actions/runs/101/attempts/2", guidance)
        self.assertNotIn("PACKAGE-INDEX.md", guidance)
        result = PUBLISH.check_planned_release_pages(owner, context, distributions=False, notes=notes)
        self.assertEqual(result, {"requiredAssets": count,
                                  "requiredCharacters": len(PUBLISH.render_candidate_notes(notes, guidance))})

    def test_optional_downloads_must_fit_before_packages_build(self) -> None:
        required = "## Downloads\n[Required archive](required.tar.gz)\n[Full changelog](RELEASE-0.1.0-CHANGELOG.md)"
        optional = "\n[Optional archive](optional.tar.gz)"
        limit = PUBLISH.GITHUB_RELEASE_BODY_CHAR_LIMIT
        projected = required + optional
        projected += "x" * (limit - len(projected))
        owner, context = object(), SimpleNamespace(channel="stable")

        with mock.patch.object(PUBLISH, "planned_release_guidance", side_effect=[
            (required, 136), (projected, 177),
            (required, 136), (projected + "x", 177),
            (required, 136),
        ]) as plan:
            result = PUBLISH.check_planned_release_pages(owner, context, distributions=True)
            self.assertEqual(result, {
                "requiredAssets": 136, "requiredCharacters": len(required),
                "projectedAssets": 177, "projectedCharacters": limit,
            })
            with self.assertRaisesRegex(RuntimeError, "125001 characters"):
                PUBLISH.check_planned_release_pages(owner, context, distributions=True)
            result = PUBLISH.check_planned_release_pages(owner, context, distributions=False)
            self.assertNotIn("projectedCharacters", result)
        self.assertEqual(plan.call_args_list[-1], mock.call(owner, context, distributions=False))

    def test_full_page_switches_to_quick_links_at_the_soft_boundary(self) -> None:
        version = "1.0.0"
        stem = f"emulebb-rust-v{version}-"
        index = f"RELEASE-{version}-PACKAGE-INDEX.md"
        names = [f"RELEASE-{version}-{kind}.md" for kind in ("NOTES", "CHANGELOG", "PACKAGE-INDEX")]
        names.extend((stem + "windows-x64.zip", stem + "linux-riscv64-gnu.tar.zst", stem + "windows-x64.zip.manifest.json"))
        data = {"channel": "stable", "releaseVersion": version, "workflow": {"repository": "example/project"},
                "packageIndex": index, "artifacts": [{"name": name} for name in names]}
        layout = {"windows-x64": (stem + "windows-x64.zip",)}
        page = PUBLISH.render_indexed_release_page(data, layout, stem + "candidate-manifest.json")
        self.assertIn("### Windows", page)
        self.assertIn(stem + "linux-riscv64-gnu.tar.zst", page)
        self.assertNotIn(".manifest.json", page)
        with mock.patch.object(PUBLISH, "GITHUB_RELEASE_BODY_SOFT_LIMIT", len(page)):
            compact = PUBLISH.render_indexed_release_page(data, layout, stem + "candidate-manifest.json")
        self.assertIn("### Quick downloads", compact)
        self.assertNotIn("riscv64", compact)
        self.assertIn(index, compact)
        for omitted in names[:3]:
            invalid = {**data, "artifacts": [item for item in data["artifacts"] if item["name"] != omitted]}
            with self.assertRaisesRegex(RuntimeError, "missing"):
                PUBLISH.render_indexed_release_page(invalid, layout, "candidate.json")
        broken = page.replace("linux-riscv64-gnu.tar.zst)", "omitted.tar.zst)")
        with mock.patch.object(PUBLISH, "release_download_guidance", return_value=broken):
            with self.assertRaisesRegex(RuntimeError, "unverified asset links"):
                PUBLISH.render_indexed_release_page(data, layout, "candidate.json")


if __name__ == "__main__":
    unittest.main()
