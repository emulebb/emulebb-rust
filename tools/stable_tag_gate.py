#!/usr/bin/env python3
"""Check the numbered Stable approval tag without creating or changing refs."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

REPOSITORY = "emulebb/emulebb-rust"
TAG = re.compile(r"rust-v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}")
SHA = re.compile(r"[0-9a-f]{40}")


class GateError(Exception):
    """A fixed diagnostic safe for workflow logs."""


def remaining(deadline: float) -> float:
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise GateError("Stable approval deadline expired")
    return seconds


def unique_fields(pairs: list) -> dict:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise GateError("Duplicate GitHub response field")
    return fields


def read(endpoint: str, deadline: float, *, pages: bool = False):
    """Read complete JSON from GitHub, keeping API content out of workflow logs."""
    command = ["gh", "api", "--hostname", "github.com", "--method", "GET"]
    if pages:
        command.extend(["--paginate", "--slurp"])
    command.append(f"repos/{REPOSITORY}/git/{endpoint}")
    # Only retry the interrupted GET. Discard any partial pages and keep the
    # original approval deadline even during a prolonged gateway outage.
    for pause in (2, 5, None):
        try:
            result = subprocess.run(command, check=True, capture_output=True, timeout=min(30, remaining(deadline)))
            return json.loads(result.stdout.decode("utf-8"), object_pairs_hook=unique_fields)
        except subprocess.TimeoutExpired:
            pass
        except subprocess.CalledProcessError as error:
            statuses = re.findall(rb"\bHTTP ([0-9]{3})\b", error.stderr or b"")
            if len(statuses) != 1 or statuses[0] not in (b"502", b"503", b"504"):
                break
        except (OSError, subprocess.SubprocessError, ValueError, RecursionError):
            break
        if pause is not None:
            time.sleep(min(pause, remaining(deadline)))
    raise GateError("Cannot read Stable GitHub evidence")


def target(record: dict, kind: str) -> str:
    obj = record.get("object")
    if (not isinstance(obj, dict) or obj.get("type") != kind
            or not isinstance(obj.get("sha"), str) or not SHA.fullmatch(obj["sha"])):
        raise GateError(f"Expected a direct {kind} object")
    return obj["sha"]


def find_tag(tag: str, deadline: float) -> dict | None:
    # WHY: A failed exact lookup (including a masked 404) cannot prove absence.
    # Require a successful prefix listing and compare full names across all pages.
    pages = read(f"matching-refs/tags/{tag}", deadline, pages=True)
    if not isinstance(pages, list) or not pages:
        raise GateError("Missing Stable tag listing")
    name = f"refs/tags/{tag}"
    match = None
    for page in pages:
        if not isinstance(page, list):
            raise GateError("Malformed Stable tag listing")
        for row in page:
            if (not isinstance(row, dict) or not isinstance(row.get("ref"), str)
                    or not row["ref"].startswith(name)):
                raise GateError("Malformed Stable tag ref")
            if row["ref"] == name:
                if match is not None:
                    raise GateError("Duplicate Stable tag ref")
                match = row
    return match


def check(phase: str) -> None:
    """Check absence before qualification or exact approval of a sealed candidate."""
    env = os.environ
    source = env.get("SOURCE_SHA", "")
    tag = env.get("STABLE_TAG", "")
    run = env.get("GITHUB_RUN_ID", "")
    if (phase not in ("absent", "await", "confirm")
            or env.get("GITHUB_REPOSITORY") != REPOSITORY
            or env.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or env.get("GITHUB_REF") != "refs/heads/main"
            or not SHA.fullmatch(source) or env.get("GITHUB_SHA") != source
            or env.get("GITHUB_WORKFLOW_SHA") != source
            or not TAG.fullmatch(tag) or not re.fullmatch(r"[1-9][0-9]*", run)):
        raise GateError("Invalid Stable dispatch identity")
    digest = env.get("CANDIDATE_SHA", "")
    if phase != "absent" and not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise GateError("Invalid sealed candidate digest")
    message = f"Approve {tag} from {REPOSITORY} run {run}\nSource {source}\nCandidate SHA-256 {digest}"

    deadline = time.monotonic() + 7200
    while True:
        ref = find_tag(tag, deadline)
        if ref is not None:
            if phase == "absent":
                raise GateError("Stable tag already exists")
            sha = target(ref, "tag")
            annotation = read(f"tags/{sha}", deadline)
            if (not isinstance(annotation, dict) or annotation.get("sha") != sha
                    or annotation.get("tag") != tag or target(annotation, "commit") != source
                    or annotation.get("message") not in (message, message + "\n")):
                raise GateError("Stable annotation does not approve this candidate")
        main = read("ref/heads/main", deadline)
        if (not isinstance(main, dict) or main.get("ref") != "refs/heads/main"
                or target(main, "commit") != source):
            raise GateError("Stable source is no longer main")
        seconds = remaining(deadline)
        if phase == "absent" or ref is not None:
            return
        if phase == "confirm":
            raise GateError("Stable approval tag missing")
        time.sleep(min(60, seconds))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: stable_tag_gate.py absent|await|confirm")
    try:
        check(sys.argv[1])
    except GateError as error:
        sys.exit(str(error))
