from __future__ import annotations

import base64
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from check_release_access import (  # noqa: E402
    MEDIA_WORKFLOW, WINDOWS_WORKFLOW, verify_media, verify_media_access, verify_windows_runner,
)


class TestMediaAccess(unittest.TestCase):
    def setUp(self):
        self.run = {
            "id": 1, "path": MEDIA_WORKFLOW, "event": "workflow_dispatch", "head_branch": "main",
            "repository": {"full_name": "emulebb/emulebb-build"},
            "head_repository": {"full_name": "emulebb/emulebb-build"},
            "status": "completed", "conclusion": "success", "head_sha": "1" * 40, "run_attempt": 2,
        }
        self.artifact = {
            "id": 2, "name": "loongarch-debian-media-2", "digest": "sha256:" + "2" * 64,
            "size_in_bytes": 700, "expired": False,
            "workflow_run": {"id": 1, "head_sha": "1" * 40, "head_branch": "main"},
        }

    def test_checks_download_only_after_matching_metadata(self):
        download = Mock()
        verify_media("1", "2", "2" * 64, Mock(side_effect=[self.run, self.artifact]), download)
        download.assert_called_once_with("repos/emulebb/emulebb-build/actions/artifacts/2/zip")

    def test_rejects_expired_or_altered_artifacts_before_download(self):
        for change, message in [({"expired": True}, "expired"), ({"digest": ""}, "identity")]:
            with self.subTest(change=change):
                download = Mock()
                with self.assertRaisesRegex(RuntimeError, message):
                    verify_media("1", "2", "2" * 64,
                                 Mock(side_effect=[self.run, {**self.artifact, **change}]), download)
                download.assert_not_called()

    def test_selectors_must_match_the_exact_intake_before_download(self):
        iso, checksums = "3" * 64, "4" * 64
        source = f"    'debian-testing-loong64-netinst.iso' = '{iso}'\n    'SHA256SUMS' = '{checksums}'\n"
        workflow = {"path": MEDIA_WORKFLOW, "encoding": "base64",
                    "content": base64.b64encode(source.encode()).decode()}
        for selectors, mismatch in (((iso, checksums), ""), (("5" * 64, checksums), "netinst.iso"),
                                    ((iso, "6" * 64), "SHA256SUMS")):
            with self.subTest(mismatch=mismatch):
                get_json = Mock(side_effect=[self.run, self.artifact, workflow])
                download = Mock()
                if mismatch:
                    with self.assertRaisesRegex(RuntimeError, mismatch):
                        verify_media("1", "2", "2" * 64, get_json, download, selectors=selectors)
                    download.assert_not_called()
                else:
                    verify_media("1", "2", "2" * 64, get_json, download, selectors=selectors)
                    download.assert_called_once()
                get_json.assert_called_with(
                    f"repos/emulebb/emulebb-build/contents/{MEDIA_WORKFLOW}?ref={self.run['head_sha']}")

    def test_fails_clearly_without_secret_or_download_access(self):
        with self.assertRaisesRegex(RuntimeError, "EMULEBB_LOONGARCH_MEDIA_READ_TOKEN"):
            verify_media_access("1", "2", "2" * 64, "")
        for code in (401, 403, 404):
            with self.subTest(code=code), patch("check_release_access.build_opener") as opener, \
                    patch("check_release_access.json.load", side_effect=[self.run, self.artifact]):
                opener.return_value.open.side_effect = [
                    MagicMock(), MagicMock(), HTTPError("https://api.github.com", code, "denied", {}, None),
                ]
                with self.assertRaisesRegex(RuntimeError, f"HTTP {code}.*Builder Actions read access"):
                    verify_media_access("1", "2", "2" * 64, "synthetic-token")

    def test_redirect_is_checked_without_downloading_the_archive(self):
        with patch("check_release_access.build_opener") as opener, \
                patch("check_release_access.json.load", side_effect=[self.run, self.artifact]):
            opener.return_value.open.side_effect = [
                MagicMock(), MagicMock(), HTTPError("https://api.github.com", 302, "redirect",
                                                   {"Location": "https://assets.invalid/archive"}, None),
            ]
            verify_media_access("1", "2", "2" * 64, "synthetic-token")
        self.assertEqual(opener.return_value.open.call_count, 3)


class TestWindowsRunner(unittest.TestCase):
    def setUp(self):
        self.group = {
            "id": 3, "name": "rust-release-x86", "visibility": "selected",
            "allows_public_repositories": True, "restricted_to_workflows": True,
            "selected_workflows": [WINDOWS_WORKFLOW],
        }
        self.runner = {
            "status": "online", "busy": False,
            "labels": [{"name": label} for label in ("self-hosted", "Windows", "X64")],
        }

    def verify(self, *, group=None, runner=None, repos=None):
        verify_windows_runner(Mock(side_effect=[
            [self.group if group is None else group],
            [{"full_name": "emulebb/emulebb-rust"}] if repos is None else repos,
            [self.runner if runner is None else runner],
        ]))

    def test_requires_a_restricted_idle_runner(self):
        self.verify()
        for changes in ({"status": "offline"}, {"busy": True}, {"labels": []}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "no idle online"):
                self.verify(runner={**self.runner, **changes})

    def test_rejects_broader_workflow_or_repository_allowlists(self):
        group = copy.deepcopy(self.group)
        group["selected_workflows"].append("unexpected")
        with self.assertRaisesRegex(RuntimeError, "trusted Rust release workflow"):
            self.verify(group=group)
        with self.assertRaisesRegex(RuntimeError, "only the Rust repository"):
            self.verify(repos=[{"full_name": "emulebb/emulebb-build"}])


if __name__ == "__main__":
    unittest.main()
