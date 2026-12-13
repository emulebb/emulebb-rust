#!/usr/bin/env python3
"""Check hosted release access before starting expensive qualification jobs."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


BUILDER = "repos/emulebb/emulebb-build"
MEDIA_WORKFLOW = ".github/workflows/rust-loongarch-media-intake.yml"
WINDOWS_GROUP = "rust-release-x86"
WINDOWS_WORKFLOW = "emulebb/emulebb-rust/.github/workflows/release.yml@refs/heads/main"
WINDOWS_LABELS = {"self-hosted", "windows", "x64"}
API = "https://api.github.com/"


class NoRedirect(HTTPRedirectHandler):
    """Confirm download authorization without retrieving or logging its signed URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def verify_media(run_id: str, artifact_id: str, digest: str, get_json, allows_download, *,
                 selectors: tuple[str, str] | None = None) -> None:
    """Require a retained artifact from a successful, exact Builder intake."""
    if (not all(re.fullmatch(r"[1-9][0-9]*", value) for value in (run_id, artifact_id))
            or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise RuntimeError("LoongArch media needs numeric intake and artifact IDs and a SHA-256 digest")
    run = get_json(f"{BUILDER}/actions/runs/{run_id}")
    head, attempt = run.get("head_sha", ""), run.get("run_attempt", 0)
    if (run.get("id") != int(run_id) or run.get("path") != MEDIA_WORKFLOW
            or run.get("event") != "workflow_dispatch" or run.get("head_branch") != "main"
            or run.get("status") != "completed" or run.get("conclusion") != "success"
            or any(run.get(key, {}).get("full_name") != "emulebb/emulebb-build"
                   for key in ("repository", "head_repository"))
            or not re.fullmatch(r"[0-9a-f]{40}", head) or not isinstance(attempt, int) or attempt < 1):
        raise RuntimeError("LoongArch media requires a successful Builder main intake run")
    endpoint = f"{BUILDER}/actions/artifacts/{artifact_id}"
    artifact = get_json(endpoint)
    if artifact.get("expired") is not False:
        raise RuntimeError("LoongArch media artifact expired; intake must produce a fresh artifact")
    origin = artifact.get("workflow_run", {})
    size = artifact.get("size_in_bytes", 0)
    if (artifact.get("id") != int(artifact_id) or artifact.get("name") != f"loongarch-debian-media-{attempt}"
            or artifact.get("digest") != f"sha256:{digest}" or origin.get("id") != int(run_id)
            or origin.get("head_sha") != head or origin.get("head_branch") != "main"
            or not isinstance(size, int) or not 0 < size <= 1024**3):
        raise RuntimeError("LoongArch media artifact identity, digest or size did not match the intake")
    if selectors is not None:
        verify_intake_selectors(head, selectors, get_json)
    allows_download(f"{endpoint}/zip")


def verify_intake_selectors(head: str, selectors: tuple[str, str], get_json) -> None:
    """Bind the requested media hashes to the workflow that admitted the ZIP."""
    workflow = get_json(f"{BUILDER}/contents/{MEDIA_WORKFLOW}?ref={head}")
    contents = workflow.get("content")
    if (workflow.get("path") != MEDIA_WORKFLOW or workflow.get("encoding") != "base64"
            or not isinstance(contents, str)):
        raise RuntimeError("Could not read the exact LoongArch intake workflow")
    source = base64.b64decode("".join(contents.split()), validate=True).decode("utf-8")
    # WHY: an authentic archive can still be paired with stale ISO or checksum
    # selectors. Read the protected intake's literal pins before any build.
    for name, selector in zip(("debian-testing-loong64-netinst.iso", "SHA256SUMS"), selectors, strict=True):
        pattern = rf"(?m)^\s*'{re.escape(name)}'\s*=\s*'([0-9a-f]{{64}})'[ \t]*$"
        if re.findall(pattern, source) != [selector]:
            raise RuntimeError(f"LoongArch selector for {name} differs from the protected intake")


def verify_media_access(run_id: str, artifact_id: str, digest: str, token: str, *,
                        selectors: tuple[str, str] | None = None) -> None:
    if not token:
        raise RuntimeError("LoongArch media needs the Rust Actions secret EMULEBB_LOONGARCH_MEDIA_READ_TOKEN")
    opener = build_opener(NoRedirect())

    def request(endpoint):
        return opener.open(Request(API + endpoint, headers={
            "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }), timeout=30)

    def get_json(endpoint):
        with request(endpoint) as response:
            return json.load(response)

    def verify_download(endpoint):
        try:
            with request(endpoint):
                raise RuntimeError("LoongArch media download did not return the expected GitHub redirect")
        except HTTPError as error:
            if error.code != 302:
                raise
            with error:
                destination = urlsplit(error.headers.get("Location", ""))
            if destination.scheme != "https" or not destination.hostname:
                raise RuntimeError("LoongArch media download did not return an HTTPS destination") from None

    try:
        verify_media(run_id, artifact_id, digest, get_json, verify_download, selectors=selectors)
    except HTTPError as error:
        raise RuntimeError(f"LoongArch media access returned HTTP {error.code}; check intake expiry and "
                           "EMULEBB_LOONGARCH_MEDIA_READ_TOKEN Builder Actions read access") from None
    except (URLError, TimeoutError):
        raise RuntimeError("Could not reach GitHub to verify LoongArch media access") from None


def gh_rows(endpoint: str, key: str) -> list[dict]:
    """Read all organization API pages using the operator's existing CLI login."""
    result = subprocess.run(["gh", "api", "--paginate", "--slurp", endpoint],
                            check=False, capture_output=True, text=True, timeout=45)
    if result.returncode:
        raise RuntimeError("GitHub runner-group access failed; check the operator CLI organization permissions "
                           f"for {endpoint}")
    return [row for page in json.loads(result.stdout) for row in page[key]]


def verify_windows_runner(rows=gh_rows) -> None:
    """Require one idle, matching runner in the protected Rust release group."""
    root = "orgs/emulebb/actions/runner-groups"
    groups = [group for group in rows(root, "runner_groups") if group["name"] == WINDOWS_GROUP]
    if len(groups) != 1:
        raise RuntimeError(f"Windows x86 publication requires the {WINDOWS_GROUP} runner group")
    group = groups[0]
    if (group.get("visibility") != "selected" or group.get("allows_public_repositories") is not True
            or group.get("restricted_to_workflows") is not True
            or group.get("selected_workflows") != [WINDOWS_WORKFLOW]):
        raise RuntimeError(f"{WINDOWS_GROUP} must allow only the trusted Rust release workflow on main")
    group_path = f"{root}/{int(group['id'])}"
    repos = rows(f"{group_path}/repositories", "repositories")
    if [repo.get("full_name") for repo in repos] != ["emulebb/emulebb-rust"]:
        raise RuntimeError(f"{WINDOWS_GROUP} must allow only the Rust repository")
    runners = rows(f"{group_path}/runners", "runners")
    if not any(runner.get("status") == "online" and runner.get("busy") is False
               and WINDOWS_LABELS <= {label["name"].lower() for label in runner.get("labels", [])}
               for runner in runners):
        raise RuntimeError(f"{WINDOWS_GROUP} has no idle online Windows x64 runner; start the protected worker")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--loongarch-media", nargs=3, metavar=("RUN_ID", "ARTIFACT_ID", "DIGEST"))
    mode.add_argument("--windows-x86-runner", action="store_true")
    parser.add_argument("--loongarch-selectors", nargs=2, metavar=("ISO_SHA256", "CHECKSUMS_SHA256"))
    args = parser.parse_args()
    if args.loongarch_selectors and not args.loongarch_media:
        parser.error("--loongarch-selectors requires --loongarch-media")
    try:
        if args.loongarch_media:
            selectors = tuple(args.loongarch_selectors) if args.loongarch_selectors else None
            verify_media_access(*args.loongarch_media, os.environ.get("GH_TOKEN", ""), selectors=selectors)
            print("LoongArch retained media download access verified")
        else:
            verify_windows_runner()
            print("Protected Windows x86 qualification runner verified")
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Release access preflight failed: {error}\n")


if __name__ == "__main__":
    main()
