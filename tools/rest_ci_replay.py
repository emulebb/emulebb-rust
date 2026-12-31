"""Bind a hosted REST replay to a tested native Linux daemon and its inputs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from zipfile import ZipFile


REPO = Path(__file__).resolve().parents[1]
RECEIPT_NAME = "rest-replay-producer.json"
SCHEMA = "emulebb.rest-ci-producer/1"
ARCHIVE_LIMIT = 256 * 1024 * 1024
RECEIPT_LIMIT = 16 * 1024
PRODUCER_JOB = "build+test (ubuntu-24.04)"


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def sha(value: str, length: int) -> str:
    require(isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{length}}}", value) is not None,
            f"Expected a full lowercase hexadecimal digest of length {length}")
    return value


def positive_integer(value: str) -> int:
    require(re.fullmatch("[1-9][0-9]*", value) is not None, "Expected a positive numeric GitHub identifier")
    return int(value)


def file_sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def producer_name(source: str, attempt: int) -> str:
    return f"emulebb-rust-Linux-X64-{source}-{attempt}"


def source_inputs(source_repo: Path) -> dict[str, str]:
    manifest = json.loads((source_repo / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
    return {
        "harnessSha": sha(manifest["inputs"]["emulebb-build-tests"], 40),
        "toolingSha": sha(manifest["inputs"]["emulebb-tooling"], 40),
        "openapiSha256": sha(manifest["openapi_sha256"], 64),
    }


def source_head(path: Path) -> str:
    return subprocess.check_output(["git", "-C", str(path), "rev-parse", "HEAD"], text=True, timeout=30).strip()


def stage(output: Path) -> Path:
    return output / "tools/emulebb-rust/bin/emulebb-rust"


def produce() -> None:
    source = sha(os.environ["GITHUB_SHA"], 40)
    attempt = positive_integer(os.environ["GITHUB_RUN_ATTEMPT"])
    run = positive_integer(os.environ["GITHUB_RUN_ID"])
    require(source_head(REPO) == source, "Producer checkout differs from GitHub event source")
    daemon = stage(Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"]))
    pins = source_inputs(REPO)
    require(pins["harnessSha"] == os.environ["EMULEBB_BUILD_TESTS_REF"]
            and pins["toolingSha"] == os.environ["EMULEBB_TOOLING_REF"],
            "Producer workflow and source manifest pin different REST inputs")
    receipt = {
        "schema": SCHEMA, "sourceSha": source, "runId": run, "attempt": attempt,
        "builderSha": sha(os.environ["EMULEBB_BUILD_REF"], 40),
        "binarySha256": file_sha256(daemon), **pins,
    }
    daemon.with_name(RECEIPT_NAME).write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        print(f"name={producer_name(source, attempt)}", file=stream)


def github_json(endpoint: str) -> dict:
    text = subprocess.check_output(["gh", "api", endpoint], timeout=30)
    return json.loads(text)


def verify_producer(run: dict, jobs: dict, asset: dict, *, repo: str, branch: str,
                    source: str, run_id: int, attempt: int, asset_id: int, archive_sha: str) -> None:
    require(
        run.get("id") == run_id and run.get("run_attempt") == attempt
        and run.get("head_sha") == source and run.get("head_branch") == branch
        and run.get("head_repository", {}).get("full_name") == repo
        and run.get("path", "").split("@", 1)[0] == ".github/workflows/ci.yml"
        and run.get("event") in {"workflow_dispatch", "push"},
        "Producer run does not match the selected CI source and attempt",
    )
    matching = [job for job in jobs["jobs"] if job.get("name") == PRODUCER_JOB]
    require(
        len(matching) == 1 and matching[0].get("conclusion") == "success"
        and matching[0].get("run_id") == run_id and matching[0].get("run_attempt") == attempt
        and matching[0].get("head_sha") == source,
        "Selected attempt has no successful native Linux x64 producer job",
    )
    origin = asset.get("workflow_run", {})
    require(
        asset.get("id") == asset_id and asset.get("name") == producer_name(source, attempt)
        and asset.get("expired") is False and asset.get("digest") == f"sha256:{archive_sha}"
        and 0 < asset.get("size_in_bytes", 0) <= ARCHIVE_LIMIT
        and origin.get("id") == run_id and origin.get("head_sha") == source
        and origin.get("head_branch") == branch
        and origin.get("repository_id") == origin.get("head_repository_id") is not None,
        "Artifact metadata does not match the selected CI producer",
    )


def stage_archive(archive: Path, destination: Path, *, archive_sha: str, source: str, run_id: int,
                  attempt: int, pins: dict[str, str]) -> dict:
    require(archive.stat().st_size <= ARCHIVE_LIMIT and file_sha256(archive) == archive_sha,
            "Downloaded archive digest differs from the admitted artifact")
    with ZipFile(archive) as bundle:
        require(sorted(bundle.namelist()) == [destination.name, RECEIPT_NAME],
                "Replay archive must contain exactly the native daemon and producer receipt")
        require(bundle.getinfo(RECEIPT_NAME).file_size <= RECEIPT_LIMIT
                and 0 < bundle.getinfo(destination.name).file_size <= ARCHIVE_LIMIT,
                "Replay archive member exceeds its size bound")
        receipt = json.loads(bundle.read(RECEIPT_NAME))
        expected = {"schema": SCHEMA, "sourceSha": source, "runId": run_id, "attempt": attempt, **pins}
        require(all(receipt.get(key) == value for key, value in expected.items()),
                "Producer receipt differs from the source or expected REST inputs")
        binary_digest = sha(receipt["binarySha256"], 64)
        sha(receipt["builderSha"], 40)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with bundle.open(destination.name) as src, destination.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        require(file_sha256(destination) == binary_digest, "Staged daemon digest differs from producer receipt")
        destination.chmod(0o700)
    return receipt


def replay(source_repo: Path) -> None:
    source = sha(os.environ["SOURCE_SHA"], 40)
    run_id = positive_integer(os.environ["PRODUCER_RUN_ID"])
    attempt = positive_integer(os.environ["PRODUCER_ATTEMPT"])
    asset_id = positive_integer(os.environ["PRODUCER_ARTIFACT_ID"])
    archive_sha = sha(os.environ["PRODUCER_ARTIFACT_SHA256"].removeprefix("sha256:"), 64)
    repo, branch = os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_REF_NAME"]
    workflow_sha = sha(os.environ["GITHUB_SHA"], 40)
    scope = os.environ["REPLAY_SCOPE"]
    require(scope in {"full", "category-reopen"}, "Unexpected REST replay scope")
    require(source_head(source_repo) == source, "Replay checkout differs from selected Rust source")
    require(source_head(REPO) == workflow_sha, "Replay workflow checkout differs from GitHub event source")
    subprocess.run(["git", "merge-base", "--is-ancestor", source, workflow_sha],
                   cwd=REPO, check=True, timeout=30)
    api = f"repos/{repo}/actions"
    attempt_api = f"{api}/runs/{run_id}/attempts/{attempt}"
    asset_api = f"{api}/artifacts/{asset_id}"
    verify_producer(github_json(attempt_api), github_json(f"{attempt_api}/jobs?per_page=100"),
                    github_json(asset_api), repo=repo, branch=branch, source=source, run_id=run_id,
                    attempt=attempt, asset_id=asset_id, archive_sha=archive_sha)
    output = Path(os.environ["EMULEBB_WORKSPACE_OUTPUT_ROOT"])
    output.mkdir(parents=True, exist_ok=False)
    archive = output / "producer.zip"
    with archive.open("xb") as stream:
        subprocess.run(["gh", "api", f"{asset_api}/zip"], stdout=stream, check=True, timeout=90)
    pins = source_inputs(source_repo)
    receipt = stage_archive(archive, stage(output), archive_sha=archive_sha, source=source,
                            run_id=run_id, attempt=attempt, pins=pins)
    # Focused diagnostics can use the dispatched workflow revision's reviewed
    # observers against an older exact binary. A full replay repeats producer inputs.
    replay_inputs = source_inputs(REPO) if scope == "category-reopen" else pins
    evidence = output / "evidence"
    evidence.mkdir()
    (evidence / "admission.json").write_text(json.dumps({
        **receipt, "schema": "emulebb.rest-ci-replay-admission/1", "artifactId": asset_id,
        "artifactSha256": archive_sha, "scope": scope, "workflowSourceSha": workflow_sha,
        "replayInputs": replay_inputs,
        "replayRunId": positive_integer(os.environ["GITHUB_RUN_ID"]),
        "replayAttempt": positive_integer(os.environ["GITHUB_RUN_ATTEMPT"]),
    }, indent=2) + "\n", encoding="utf-8")
    write_source_inputs(replay_inputs)


def write_source_inputs(inputs: dict[str, str]) -> None:
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as stream:
        for key, value in inputs.items():
            print(f"{key}={value}", file=stream)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("produce", "replay", "source-inputs"))
    parser.add_argument("--source-repo", type=Path)
    args = parser.parse_args()
    if args.mode == "source-inputs":
        if args.source_repo is not None:
            parser.error("source-inputs only reads the checked-out manifest")
        write_source_inputs(source_inputs(REPO))
    elif args.mode == "produce":
        produce()
    elif args.source_repo is not None:
        replay(args.source_repo.resolve())
    else:
        parser.error("replay requires --source-repo")


if __name__ == "__main__":
    main()
