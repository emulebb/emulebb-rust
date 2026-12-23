"""Regression tests for interruptions in optional Stable jobs before sealing."""
from __future__ import annotations

import json
from pathlib import Path
from subprocess import CompletedProcess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_stable_jobs as guard  # noqa: E402

SHA = "a" * 40


def job(identifier, name, attempt=1, result="success"):
    return {
        "name": name, "id": identifier, "run_id": 24, "run_attempt": attempt,
        "head_sha": SHA, "status": "completed", "conclusion": result,
        "created_at": "2026-12-23T06:00:00Z", "started_at": "2026-12-23T06:01:01Z",
        "steps": [{"name": "Build", "conclusion": result}] if result in ("success", "failure") else [],
    }


class StableJobsTests(unittest.TestCase):
    def setUp(self):
        self.peers = [job(i, caller + " / package") for i, caller in enumerate(sorted(guard.OPTIONAL_CALLERS), 1)]
        self.mac = job(19, guard.COMBINED_MAC, result="cancelled")

    def test_skipped_callers_before_assembly_and_independent_optional_failures(self):
        earlier = [job(i, caller, result="skipped") for i, caller in enumerate(guard.OPTIONAL_CALLERS, 50)]
        later = [{**peer, "run_attempt": 2} for peer in self.peers]
        later[0]["conclusion"] = "failure"
        guard.check_optional_jobs([
            *earlier, *later, job(20, guard.COMBINED_MAC, 2, "skipped"),
            job(21, "Other workflow / macos-universal2", 2, "cancelled"),
            {**job(22, "Seal base candidate and qualified optional packages", 2), "status": "in_progress"},
        ])

    def test_cancelled_job_cannot_be_hidden_by_seal_only_retry_or_skip(self):
        for later in ([], [job(21, guard.COMBINED_MAC, 2, "skipped")],
                      [job(22, guard.COMBINED_MAC + "-native-smoke", 2)],
                      [{**job(23, guard.COMBINED_MAC, 2), "steps": []}],
                      [{**job(24, guard.COMBINED_MAC, 2), "started_at": "2026-12-22T00:00:00Z"}]):
            with self.subTest(later=later), self.assertRaisesRegex(ValueError, "Interrupted optional jobs 19"):
                guard.check_optional_jobs([*self.peers, *later, self.mac])

    def test_actual_targeted_rerun_replaces_the_same_cancelled_job_only(self):
        recovered = job(101, guard.COMBINED_MAC, 2)
        guard.check_optional_jobs([recovered, *self.peers, self.mac])
        guard.check_optional_jobs([{**recovered, "conclusion": "failure"}, *self.peers, self.mac])
        interrupted = job(202, guard.DISTRIBUTIONS + " / recipes (arch)", 2, "timed_out")
        with self.assertRaisesRegex(ValueError, "Interrupted optional jobs 202"):
            guard.check_optional_jobs([*self.peers, self.mac, interrupted, recovered])

    def test_missing_malformed_duplicate_or_unfinished_lane_cannot_pass(self):
        for rows in (self.peers, [*self.peers[1:], job(30, guard.COMBINED_MAC)],
                     [*self.peers, self.mac, job(31, guard.COMBINED_MAC)],
                     [*self.peers, {**self.mac, "status": "queued"}],
                     [*self.peers, {**self.mac, "conclusion": None}]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                guard.check_optional_jobs(rows)

    def test_github_page_order_and_complete_attempt_history(self):
        pages = [{"total_count": 2, "jobs": [job(10, guard.COMBINED_MAC, 2)]},
                 {"total_count": 2, "jobs": [self.mac]}]
        with patch.object(guard, "PAGE_SIZE", 1), patch.object(guard, "read_page", side_effect=pages) as read:
            jobs = guard.run_jobs(24, 2, SHA)
        self.assertEqual([row["id"] for row in jobs], [10, 19])
        self.assertEqual([c.args[0] for c in read.call_args_list], [
            f"repos/emulebb/emulebb-rust/actions/runs/24/jobs?filter=all&per_page=1&page={page}" for page in (1, 2)
        ])

    def test_partial_inventory_or_changed_run_fails_closed(self):
        for page in ({}, {"total_count": 0, "jobs": []}, {"total_count": 2, "jobs": [self.mac]},
                     {"total_count": 2, "jobs": [self.mac, self.mac]},
                     *({"total_count": 1, "jobs": [{**self.mac, **change}]} for change in (
                         {"head_sha": "b" * 40}, {"run_id": 18}, {"run_attempt": 3}, {"id": False},
                     ))):
            with (self.subTest(page=page), patch.object(guard, "read_page", return_value=page),
                  self.assertRaises(ValueError)):
                guard.run_jobs(24, 1, SHA)
        with (patch.object(guard, "read_page", return_value={"total_count": 1, "jobs": [self.mac]}),
              self.assertRaisesRegex(ValueError, "attempt history")):
            guard.run_jobs(24, 2, SHA)

    def test_gateway_retry_repeats_only_the_get_and_omits_raw_error_text(self):
        transient = CompletedProcess([], 1, b"", b"gh: Server Error (HTTP 502)")
        ok = CompletedProcess([], 0, json.dumps({"jobs": []}).encode(), b"")
        with (patch.object(guard.subprocess, "run", side_effect=[transient, ok]) as client,
              patch.object(guard.time, "sleep") as wait):
            self.assertEqual(guard.read_page("endpoint"), {"jobs": []})
        wait.assert_called_once_with(2)
        self.assertEqual([c.args[0] for c in client.call_args_list], [["gh", "api", "--method", "GET", "endpoint"]] * 2)
        denied = CompletedProcess([], 1, b"", b"private detail (HTTP 403)")
        with (patch.object(guard.subprocess, "run", return_value=denied) as client,
              self.assertRaisesRegex(RuntimeError, "^GitHub Actions job inventory unavailable$")):
            guard.read_page("endpoint")
        client.assert_called_once()


if __name__ == "__main__":
    unittest.main()
