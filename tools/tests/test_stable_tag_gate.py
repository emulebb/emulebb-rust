"""Offline checks for the read-only Stable tag gate."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import stable_tag_gate as gate  # noqa: E402

SOURCE = "a" * 40
OBJECT = "b" * 40
DIGEST = "c" * 64
TAG = "rust-v1.0.2"
ENV = {
    "GITHUB_REPOSITORY": "emulebb/emulebb-rust", "GITHUB_EVENT_NAME": "workflow_dispatch",
    "GITHUB_REF": "refs/heads/main", "SOURCE_SHA": SOURCE, "GITHUB_SHA": SOURCE,
    "GITHUB_WORKFLOW_SHA": SOURCE, "GITHUB_RUN_ID": "42", "STABLE_TAG": TAG, "CANDIDATE_SHA": DIGEST,
}
COMMIT = {"type": "commit", "sha": SOURCE}
MAIN = {"ref": "refs/heads/main", "object": COMMIT}
REF = {"ref": f"refs/tags/{TAG}", "object": {"type": "tag", "sha": OBJECT}}
PREFIX = {**REF, "ref": f"refs/tags/{TAG}0"}
MESSAGE = f"Approve {TAG} from emulebb/emulebb-rust run 42\nSource {SOURCE}\nCandidate SHA-256 {DIGEST}"
ANNOTATION = {"sha": OBJECT, "tag": TAG, "object": COMMIT, "message": MESSAGE}


def response(data):
    body = data if isinstance(data, bytes) else json.dumps(data).encode()
    return subprocess.CompletedProcess([], 0, stdout=body)


class StableTagTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(ENV)
        self.enterContext(patch.object(gate, "os")).environ = self.env
        self.run = self.enterContext(patch.object(gate.subprocess, "run"))
        self.clock = self.enterContext(patch.object(gate, "time"))
        self.clock.monotonic.return_value = 0

    def replies(self, *data):
        self.run.side_effect = [response(item) for item in data]

    def test_bad_or_missing_dispatch_inputs_never_reach_github(self):
        for key in ENV:
            with self.subTest(key=key), self.assertRaises(gate.GateError):
                self.env.pop(key)
                try:
                    gate.check("confirm")
                finally:
                    self.env[key] = ENV[key]
        for key, values in {
            "GITHUB_REPOSITORY": ["example/fork"], "GITHUB_EVENT_NAME": ["push"],
            "GITHUB_REF": ["refs/tags/main"], "GITHUB_SHA": [OBJECT], "GITHUB_WORKFLOW_SHA": [OBJECT],
            "GITHUB_RUN_ID": ["0", "01", "-1", "\uff14\uff12"], "CANDIDATE_SHA": [DIGEST.upper(), SOURCE],
            "STABLE_TAG": ["rust-v01.2.3", "rust-v1.00.2", "rust-v1.2.03", TAG + "-rc", TAG + "\n"],
        }.items():
            for value in values:
                with self.subTest(key=key, value=value), patch.dict(self.env, {key: value}):
                    with self.assertRaises(gate.GateError):
                        gate.check("await")
        for key in ("SOURCE_SHA", "GITHUB_SHA", "GITHUB_WORKFLOW_SHA"):
            self.env[key] = SOURCE.upper()
        with self.assertRaises(gate.GateError):
            gate.check("absent")
        self.run.assert_not_called()

    def test_absence_requires_successful_listing_without_exact_tag(self):
        self.env.pop("CANDIDATE_SHA")
        for listing in ([[]], [[PREFIX]]):
            self.replies(listing, MAIN)
            gate.check("absent")
        for listing in ([[PREFIX], [REF]], [[REF]], [], {}, [None], [[{}]], [[MAIN]],
                        b"\xff", b"[", b'[[{"ref":"a","ref":"b"}]]'):
            self.replies(listing, MAIN)
            with self.subTest(listing=listing), self.assertRaises(gate.GateError):
                gate.check("absent")
        for error in (subprocess.CalledProcessError(1, [], stderr=b"HTTP 404\n::warning::untrusted"),
                      subprocess.TimeoutExpired([], 30), OSError()):
            self.run.side_effect = error
            with self.assertRaisesRegex(gate.GateError, "^Cannot read Stable GitHub evidence$"):
                gate.check("absent")

    def test_transient_failures_retry_only_the_interrupted_read(self):
        for status in (502, 503, 504):
            with self.subTest(status=status):
                self.run.reset_mock()
                self.clock.sleep.reset_mock()
                transient = subprocess.CalledProcessError(1, [], output=b"[[]]", stderr=f"gh: Gateway (HTTP {status})".encode())
                self.run.side_effect = [
                    transient, response([[REF]]), subprocess.TimeoutExpired([], 30),
                    transient, response(ANNOTATION), response(MAIN),
                ]
                gate.check("confirm")
                endpoints = [call.args[0][-1] for call in self.run.call_args_list]
                self.assertEqual(endpoints[0], endpoints[1])
                self.assertEqual(endpoints[2:5], [endpoints[2]] * 3)
                self.assertTrue(endpoints[-1].endswith("/ref/heads/main"))
                self.assertEqual([call.args[0] for call in self.clock.sleep.call_args_list], [2, 2, 5])

    def test_failed_reads_never_establish_absence(self):
        for error, attempts in (
            (subprocess.CalledProcessError(1, [], stderr=b"HTTP 502"), 3),
            (subprocess.TimeoutExpired([], 30), 3),
            (subprocess.CalledProcessError(1, [], stderr=b"HTTP 403"), 1),
            (subprocess.CalledProcessError(1, [], stderr=b"HTTP 404"), 1),
            (subprocess.CalledProcessError(1, [], stderr=b"HTTP 5020"), 1),
            (subprocess.CalledProcessError(1, [], stderr=b"HTTP 403\ngh: HTTP 502"), 1),
            (subprocess.CalledProcessError(1, []), 1),
        ):
            with self.subTest(error=error):
                self.run.reset_mock()
                self.clock.sleep.reset_mock()
                self.run.side_effect = error
                with self.assertRaisesRegex(gate.GateError, "^Cannot read Stable GitHub evidence$"):
                    gate.check("absent")
                self.assertEqual(self.run.call_count, attempts)
                self.assertEqual(self.clock.sleep.call_count, attempts - 1)

    def test_transient_retries_share_the_original_deadline(self):
        self.clock.monotonic.side_effect = [0, 7198, 7199, 7200]
        self.run.side_effect = subprocess.TimeoutExpired([], 2)
        with self.assertRaisesRegex(gate.GateError, "deadline"):
            gate.check("await")
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.kwargs["timeout"], 2)
        self.clock.sleep.assert_called_once_with(1)

    def test_wait_then_read_exact_annotation_and_recheck_main(self):
        self.replies([[]], MAIN, [[PREFIX], [REF]], ANNOTATION, MAIN)
        gate.check("await")
        self.clock.sleep.assert_called_once_with(60)
        root = "repos/emulebb/emulebb-rust/git/"
        listing = ["--paginate", "--slurp", root + "matching-refs/tags/" + TAG]
        main = [root + "ref/heads/main"]
        expected = [listing, main, listing, [root + "tags/" + OBJECT], main]
        self.assertEqual([call.args[0] for call in self.run.call_args_list], [
            ["gh", "api", "--hostname", "github.com", "--method", "GET", *args] for args in expected
        ])
        for call in self.run.call_args_list:
            self.assertEqual(call.kwargs, {"check": True, "capture_output": True, "timeout": 30})

    def test_confirm_does_not_wait(self):
        self.replies([[REF]], {**ANNOTATION, "message": MESSAGE + "\n"}, MAIN)
        gate.check("confirm")
        self.replies([[PREFIX]], MAIN)
        with self.assertRaisesRegex(gate.GateError, "missing"):
            gate.check("confirm")
        self.clock.sleep.assert_not_called()

    def test_reject_duplicate_lightweight_and_inconsistent_objects(self):
        for rows in ([[REF], [REF]], [[{**REF, "object": COMMIT}]], [[{**REF, "object": {}}]]):
            self.replies(rows, ANNOTATION, MAIN)
            with self.assertRaises(gate.GateError):
                gate.check("await")
        for change in ({"sha": SOURCE}, {"tag": TAG + "0"}, {"object": REF["object"]},
                       {"object": {**COMMIT, "sha": OBJECT}}, {"message": None}):
            self.replies([[REF]], {**ANNOTATION, **change}, MAIN)
            with self.subTest(change=change), self.assertRaises(gate.GateError):
                gate.check("confirm")

    def test_approval_is_exact(self):
        for message in (MESSAGE.replace("42", "43"), MESSAGE.replace(DIGEST, "d" * 64),
                        MESSAGE.replace(SOURCE, OBJECT), MESSAGE.replace(TAG, TAG + "0"),
                        MESSAGE + "\n\n", MESSAGE + " ", MESSAGE.replace("\n", "\r\n")):
            self.replies([[REF]], {**ANNOTATION, "message": message}, MAIN)
            with self.subTest(message=message), self.assertRaises(gate.GateError):
                gate.check("await")
        self.clock.sleep.assert_not_called()

    def test_main_must_still_match(self):
        moved = {**MAIN, "object": {**COMMIT, "sha": OBJECT}}
        for phase, data in (("absent", [[[]], moved]), ("await", [[[]], MAIN, [[]], moved]),
                            ("confirm", [[[REF]], ANNOTATION, moved])):
            self.replies(*data)
            with self.subTest(phase=phase), self.assertRaisesRegex(gate.GateError, "main"):
                gate.check(phase)

    def test_deadline_and_cancellation(self):
        self.replies([[]], MAIN)
        self.clock.monotonic.side_effect = [0, 0, 0, 7199, 7200]
        with self.assertRaisesRegex(gate.GateError, "deadline"):
            gate.check("await")
        self.clock.sleep.assert_called_once_with(1)
        self.clock.monotonic.side_effect = None
        self.clock.sleep.side_effect = KeyboardInterrupt
        self.replies([[]], MAIN)
        with self.assertRaises(KeyboardInterrupt):
            gate.check("await")


if __name__ == "__main__":
    unittest.main()
