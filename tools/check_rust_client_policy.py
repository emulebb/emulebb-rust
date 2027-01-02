#!/usr/bin/env python3
"""Check local Rust-client policy guardrails."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

import yaml


def load_workflow_yaml(text: str | bytes) -> dict | None:
    """Use the safe LibYAML parser where available, with the same pure Python fallback."""
    return yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))


ROOT = Path(__file__).resolve().parents[1]
POLICY_PATH = ROOT / "policy" / "rust-client.toml"
OMISSIONS_PATH = ROOT / "policy" / "rust-client-omissions.toml"
OMISSIONS_HISTORY_PATH = ROOT / "policy" / "rust-client-omissions-history.toml"
TOOLCHAIN_PATH = ROOT / "rust-toolchain.toml"
WINDOWS_PROFILE_IMPORT_TEST = (
    "tests/python/test_profile_import_job.py::test_operator_import_reuses_shareddir_hashes_with_existing_profile"
)
RELEASE_BUILDER_LAUNCHES = {
    "optional-distributions": ("rust-distribution-qualification.yml", "builder_ref"),
    "optional-nas": ("rust-nas-candidate.yml", "builder_ref"),
    "optional-compose": ("rust-nas-candidate.yml", "builder_ref"),
    "gluetun-controlled": ("rust-nas-candidate.yml", "builder_ref"),
    "optional-scoop": ("release-scoop.yml", "builder_ref"),
    "ibm-z-guest": ("rust-ibm-z-diagnostic.yml", "builder_sha"),
    "loongarch-guest": ("rust-loongarch-install.yml", "builder_sha"),
    **{f"gnu-{cpu}-guest": ("rust-gnu-port-guest.yml", "builder_sha")
       for cpu in ("armv7", "riscv64", "ppc64le", "i686")},
    "bsd-packages": ("rust-bsd-stable-candidates.yml", "builder_sha"),
}
OMISSION_DISPOSITIONS = {
    "protocol_defer",
    "protocol_drop_approved",
    "protocol_fix",
    "rust_native_remove",
    "rust_native_replace",
}
RESOLVED_OMISSION_DISPOSITIONS = {
    "fixed",
    "rust_native_remove",
    "rust_native_replace",
}
REVIEW_DISPOSITION_BY_DISPOSITION = {
    "protocol_defer": "defer",
    "protocol_drop_approved": "permanent-drop",
    "protocol_fix": "fix",
    "rust_native_remove": "remove",
    "rust_native_replace": "replace",
}
NON_GAP_DISPOSITIONS = {"fixed", "protocol_drop_approved", "rust_native_remove"}
FORBIDDEN_RUST_NATIVE_SURFACE = {
    "newAutoUp": "legacy GUI preference field",
    "newAutoDown": "legacy GUI preference field",
    "downloadAutoBroadbandIo": "legacy GUI preference toggle; broadband-optimized IO is not a compatibility switch",
    "/api/v1/transfers/{hash}/operations/preview": "fake transfer preview REST operation",
    "operations/preview": "fake transfer preview REST operation",
    "preview_transfer": "fake transfer preview implementation",
    "transfer_preview": "fake transfer preview handler",
    "reset_legacy_nat_backend_order": "retired NAT settings repair bridge",
}
P2P_BIND_FAIL_CLOSED_BOUNDARIES = (
    "crates/emulebb-core/src/lib.rs",
    "crates/emulebb-core/src/kad_hello.rs",
    "crates/emulebb-core/src/network_api.rs",
    "crates/emulebb-ed2k/src/ed2k_tcp/transport.rs",
    "crates/emulebb-ed2k/src/ed2k_tcp/listener/mod.rs",
    "crates/emulebb-ed2k/src/ed2k_server/session.rs",
    "crates/emulebb-ed2k/src/ed2k_server/udp_runtime.rs",
    "crates/emulebb-ed2k/src/stun.rs",
)
LARGEST_FILES_REPORTED_PER_KIND = 5
INLINE_TEST_MODULES_REPORTED = 10
INLINE_TEST_ADVISORY_LINES = 200
CHANGED_FILES_REPORTED = 20
EXPECTED_BEHAVIOR_AUTHORITY = {
    "wire_protocol": "stock-community-emule",
    "operational_limits": "emulebb-mfc",
    "io_behavior": "emulebb-mfc",
    "implementation_model": "rust-native-async",
    "conflict_precedence": "stock-wire-protocol",
}


def main() -> int:
    policy = read_toml(POLICY_PATH)
    omissions = read_toml(OMISSIONS_PATH)
    omission_history = read_toml(OMISSIONS_HISTORY_PATH)
    errors: list[str] = []
    errors.extend(check_behavior_authority(policy))
    errors.extend(check_omission_registry(policy, omissions))
    errors.extend(check_omission_history(omissions, omission_history))
    errors.extend(check_review_reporting(policy, omissions))
    errors.extend(check_toolchain_pin())
    errors.extend(check_package_metadata())
    errors.extend(check_workspace_dependencies())
    errors.extend(check_tokio_features())
    errors.extend(check_logging_policy())
    errors.extend(check_supply_chain_policy())
    errors.extend(check_dependency_update_coverage())
    errors.extend(check_security_policy())
    errors.extend(check_github_action_pins())
    errors.extend(check_code_scanning_ci())
    errors.extend(check_workflow_lint_ci())
    errors.extend(check_required_ci_gates())
    errors.extend(check_default_branch_policy())
    errors.extend(check_workflow_job_timeouts())
    errors.extend(check_ci_linux_runner_pin())
    errors.extend(check_scheduled_fuzz_ci())
    errors.extend(check_live_rest_openapi_ci())
    errors.extend(check_release_ci_gate())
    errors.extend(check_release_input_preflight())
    errors.extend(check_release_control_trust())
    errors.extend(check_nightly_coordination())
    errors.extend(check_release_build_identity())
    errors.extend(check_stable_tag_gate())
    errors.extend(check_release_image_promotion())
    errors.extend(check_release_image_security())
    errors.extend(check_container_health_contract())
    errors.extend(check_lint_suppressions())
    errors.extend(check_release_output_paths())
    errors.extend(check_hosted_package_smoke_inputs())
    errors.extend(check_release_android_packages())
    errors.extend(check_ipv4_only(policy))
    errors.extend(check_p2p_bind_fail_closed_boundaries())
    errors.extend(check_egress_audit_is_test_only())
    errors.extend(check_no_legacy_rust_native_surface())
    errors.extend(check_current_only_metadata_schema())
    if errors:
        print("rust client policy check failed:", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("rust client policy check passed")
    advisories = maintainability_advisories()
    if advisories:
        print("maintainability advisories (non-failing):")
        for advisory in advisories:
            print(f"- {advisory}")
    return 0


def read_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def tracked_files(pattern: str) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", pattern],
        cwd=ROOT,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
    )
    files = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    # `git ls-files` retains paths deleted in the working tree until the deletion
    # is staged. Policy checks must support validating an intentional removal.
    return [rel for rel in files if (ROOT / rel).is_file()]


def count_lines(path: Path) -> int:
    with path.open("r", encoding="utf-8") as handle:
        return sum(1 for _ in handle)


def check_behavior_authority(policy: dict) -> list[str]:
    """Keep the stock-wire/MFC-operations authority split explicit."""
    authority = policy.get("behavior_authority", {})
    errors = []
    for key, expected in EXPECTED_BEHAVIOR_AUTHORITY.items():
        actual = authority.get(key)
        if actual != expected:
            errors.append(
                f"behavior_authority.{key} is {actual!r}; expected {expected!r}"
            )
    unknown = sorted(set(authority).difference(EXPECTED_BEHAVIOR_AUTHORITY))
    if unknown:
        errors.append(
            "behavior_authority contains unsupported fields: " + ", ".join(unknown)
        )
    return errors


def check_omission_registry(policy: dict, omissions: dict) -> list[str]:
    expected = policy["protocol"]["omission_registry"].replace("\\", "/")
    actual = str(OMISSIONS_PATH.relative_to(ROOT)).replace("\\", "/")
    errors = []
    if expected != actual:
        errors.append(f"protocol.omission_registry points to {expected}, expected {actual}")
    required_fields = {
        "id",
        "area",
        "stock_behavior",
        "rust_behavior",
        "reason",
        "compatibility",
        "disposition",
        "owner",
        "target",
        "beta_blocker",
    }
    seen_ids: set[str] = set()
    for index, entry in enumerate(omissions.get("omissions", []), start=1):
        missing = sorted(required_fields.difference(entry))
        if missing:
            errors.append(f"omission #{index} is missing fields: {', '.join(missing)}")
        entry_id = entry.get("id")
        if entry_id in seen_ids:
            errors.append(f"duplicate omission id: {entry_id}")
        if entry_id:
            seen_ids.add(entry_id)
        disposition = entry.get("disposition")
        if disposition is not None and disposition not in OMISSION_DISPOSITIONS:
            errors.append(
                f"omission {entry_id or f'#{index}'} has unsupported disposition: {disposition}"
            )
        review_disposition = entry.get("review_disposition")
        expected_review = REVIEW_DISPOSITION_BY_DISPOSITION.get(str(disposition))
        if review_disposition is not None and review_disposition != expected_review:
            errors.append(
                f"omission {entry_id or f'#{index}'} review_disposition "
                f"{review_disposition!r} contradicts disposition {disposition!r}; "
                f"expected {expected_review!r}"
            )
        if "beta_blocker" in entry and not isinstance(entry["beta_blocker"], bool):
            errors.append(f"omission {entry_id or f'#{index}'} beta_blocker must be boolean")
        for field in ("owner", "target"):
            if field in entry and not str(entry[field]).strip():
                errors.append(f"omission {entry_id or f'#{index}'} {field} must not be empty")
    if not seen_ids:
        errors.append("omission registry must contain at least one entry")
    return errors


def check_omission_history(omissions: dict, history: dict) -> list[str]:
    """Keep resolved audit records outside the active beta omission board."""
    active_ids = {
        entry.get("id")
        for entry in omissions.get("omissions", [])
        if entry.get("id")
    }
    errors = []
    seen_ids: set[str] = set()
    for index, entry in enumerate(history.get("resolved_omissions", []), start=1):
        entry_id = entry.get("id")
        if not entry_id:
            errors.append(f"resolved omission #{index} is missing id")
            continue
        if entry_id in seen_ids:
            errors.append(f"duplicate resolved omission id: {entry_id}")
        seen_ids.add(entry_id)
        if entry_id in active_ids:
            errors.append(f"resolved omission {entry_id} also appears in active registry")
        disposition = entry.get("disposition")
        if disposition not in RESOLVED_OMISSION_DISPOSITIONS:
            errors.append(
                f"resolved omission {entry_id} has unresolved disposition: {disposition}"
            )
    return errors


def check_review_reporting(policy: dict, omissions: dict) -> list[str]:
    reporting = policy.get("review_reporting", {})
    excluded = set(reporting.get("excluded_surface_ids", []))
    omission_ids = {entry.get("id") for entry in omissions.get("omissions", []) if entry.get("id")}
    errors = []
    missing = sorted(excluded.difference(omission_ids))
    for entry_id in missing:
        errors.append(f"review_reporting excluded surface is not in omission registry: {entry_id}")
    by_id = {entry["id"]: entry for entry in omissions.get("omissions", []) if entry.get("id")}
    for entry_id in sorted(excluded.intersection(omission_ids)):
        disposition = by_id[entry_id].get("disposition")
        if disposition not in NON_GAP_DISPOSITIONS:
            errors.append(
                f"review_reporting excluded surface {entry_id} has disposition "
                f"{disposition!r}; expected one of {sorted(NON_GAP_DISPOSITIONS)}"
            )
    if reporting.get("intentional_omissions_are_not_gaps") and not excluded:
        errors.append("review_reporting excludes no surfaces while intentional omissions are not gaps")
    return errors


def check_no_legacy_rust_native_surface() -> list[str]:
    """Keep non-protocol Rust REST/settings/UI surface free of old GUI residue."""
    errors = []
    checked_roots = (
        "crates/emulebb-settings",
        "crates/emulebb-rest",
        "crates/emulebb-core",
    )
    files = [
        rel
        for root in checked_roots
        for rel in tracked_files(f"{root}/*")
        if rel.endswith((".rs", ".slint", ".toml", ".md", ".yaml", ".yml"))
    ]
    for rel in sorted(set(files)):
        text = (ROOT / rel).read_text(encoding="utf-8")
        normalized = rel.replace("\\", "/")
        for needle, reason in FORBIDDEN_RUST_NATIVE_SURFACE.items():
            if needle in text:
                errors.append(f"{normalized} contains {reason}: {needle}")
    return errors


METADATA_SCHEMA_FORBIDDEN_PATTERNS = (
    (
        re.compile(r"\bfn\s+reset_schema\b"),
        "Rust metadata reset helper outside the daemon upgrade path",
    ),
    (
        re.compile(r"\breset_schema\s*\("),
        "Rust metadata schema reset call that could erase a profile",
    ),
    (
        re.compile(r"\bALTER\s+TABLE\b", re.IGNORECASE),
        "Rust metadata ALTER TABLE migration outside the daemon upgrade path",
    ),
    (
        re.compile(r"\bDROP\s+(?:TABLE|VIEW|TRIGGER)\b", re.IGNORECASE),
        "Rust metadata drop/recreate migration outside the daemon upgrade path",
    ),
)


def check_current_only_metadata_schema(file_texts: dict[str, str] | None = None) -> list[str]:
    """The daemon upgrades profiles before the metadata store opens the current schema."""

    if file_texts is None:
        files = {
            rel.replace("\\", "/"): (ROOT / rel).read_text(encoding="utf-8")
            for rel in tracked_files("crates/emulebb-metadata/src/*")
            if rel.endswith((".rs", ".sql"))
        }
    else:
        files = {rel.replace("\\", "/"): text for rel, text in file_texts.items()}

    errors: list[str] = []
    for rel, text in files.items():
        # WHY: corruption fixtures deliberately damage schema objects to prove
        # that the metadata store rejects them after the daemon upgrade stage.
        if is_test_path(rel):
            continue
        if rel.endswith("schema.sql") and re.search(
            r"CREATE\s+TABLE\s+shared_directory_roots\b.*\brecursive\b",
            text,
            re.IGNORECASE | re.DOTALL,
        ):
            errors.append(
                f"{rel} contains retired shared_directory_roots.recursive; "
                "metadata schema must be current-only"
            )
        if not rel.endswith(".rs"):
            continue
        for pattern, reason in METADATA_SCHEMA_FORBIDDEN_PATTERNS:
            if pattern.search(text):
                errors.append(f"{rel} contains {reason}")
    return errors


def check_toolchain_pin() -> list[str]:
    toolchain = read_toml(TOOLCHAIN_PATH).get("toolchain", {})
    channel = str(toolchain.get("channel", ""))
    components = set(toolchain.get("components", []))
    workspace = read_toml(ROOT / "Cargo.toml").get("workspace", {})
    rust_version = str(workspace.get("package", {}).get("rust-version", ""))
    pins = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
    bsd_package = str(pins.get("bsd_package_rust", ""))
    errors = []
    if not toolchain_versions_match(channel, rust_version, bsd_package):
        errors.append(
            f"Rust toolchain {channel!r} must cover the exact BSD package compiler "
            f"{bsd_package!r} at the workspace rust-version {rust_version!r}"
        )
    missing_components = sorted({"clippy", "rustfmt"}.difference(components))
    if missing_components:
        errors.append(
            "rust-toolchain is missing required components: " + ", ".join(missing_components)
        )
    for manifest_path in sorted(ROOT.glob("crates/*/Cargo.toml")):
        package = read_toml(manifest_path).get("package", {})
        if package.get("rust-version", {}).get("workspace") is not True:
            rel = manifest_path.relative_to(ROOT).as_posix()
            errors.append(f"{rel} must inherit package.rust-version from the workspace")
    for workflow in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        rel = workflow.relative_to(ROOT).as_posix()
        toolchain_lines = [line for line in text.splitlines() if "dtolnay/rust-toolchain@" in line]
        for line in toolchain_lines:
            match = re.search(
                r"dtolnay/rust-toolchain@([0-9a-f]{40})\s+#\s*([^\s]+)", line
            )
            if match is None or match.group(2) != channel:
                errors.append(
                    f"{rel} must pin dtolnay/rust-toolchain by commit and annotate # {channel}"
                )
    return errors


def check_webui_package_versions(version: str, manifest: dict, lock: dict) -> list[str]:
    """Match only the WebUI package itself to Cargo, leaving dependencies independent."""
    packages = lock.get("packages") if isinstance(lock, dict) else None
    root = packages.get("") if isinstance(packages, dict) else None
    fields = (
        ("webui/package.json", manifest),
        ("webui/package-lock.json", lock),
        ("webui/package-lock.json packages['']", root),
    )
    return [
        f"{name} must match Cargo workspace version {version}"
        for name, package in fields
        if not isinstance(package, dict) or package.get("version") != version
    ]


def check_docker_version(recipe: str, version: str, filename: str) -> list[str]:
    """Keep manual builds on the same archive as Cargo while permitting CI overrides."""
    defaults = re.findall(r"(?im)^[ \t]*ARG[ \t]+VERSION=(.*)$", recipe)
    before_from = re.split(r"(?im)^[ \t]*FROM[ \t]+", recipe, maxsplit=1)[0]
    if defaults == [version] and f"ARG VERSION={version}" in before_from.splitlines():
        return []
    return [f"packaging/docker/{filename} must default VERSION to Cargo workspace version {version} before FROM"]


def check_package_metadata() -> list[str]:
    workspace = read_toml(ROOT / "Cargo.toml").get("workspace", {})
    workspace_package = workspace.get("package", {})
    errors = check_webui_package_versions(
        workspace_package["version"],
        json.loads((ROOT / "webui/package.json").read_text(encoding="utf-8")),
        json.loads((ROOT / "webui/package-lock.json").read_text(encoding="utf-8")),
    )
    for filename in ("Dockerfile", "Dockerfile.alpine"):
        recipe = (ROOT / "packaging/docker" / filename).read_text(encoding="utf-8")
        errors.extend(check_docker_version(recipe, workspace_package["version"], filename))
    if workspace_package.get("license") != "GPL-2.0-only":
        errors.append("workspace package license must be GPL-2.0-only")
    if workspace_package.get("publish") is not False:
        errors.append("workspace package publish must be false")
    if workspace.get("lints", {}).get("rust", {}).get("unsafe_op_in_unsafe_fn") != "deny":
        errors.append("workspace rust lint unsafe_op_in_unsafe_fn must be deny")
    if (
        workspace.get("lints", {}).get("clippy", {}).get("undocumented_unsafe_blocks")
        != "deny"
    ):
        errors.append("workspace Clippy lint undocumented_unsafe_blocks must be deny")
    for manifest_path in sorted(ROOT.glob("crates/*/Cargo.toml")):
        manifest = read_toml(manifest_path)
        package = manifest.get("package", {})
        rel = manifest_path.relative_to(ROOT).as_posix()
        if package.get("version") != {"workspace": True}:
            errors.append(f"{rel} must inherit package.version from the workspace")
        if package.get("license", {}).get("workspace") is not True:
            errors.append(f"{rel} must inherit package.license from the workspace")
        if package.get("publish", {}).get("workspace") is not True:
            errors.append(f"{rel} must inherit package.publish from the workspace")
        if manifest.get("lints", {}).get("workspace") is not True:
            errors.append(f"{rel} must inherit workspace lints")
    return errors


def check_workspace_dependencies() -> list[str]:
    """Require registry dependency versions to have one workspace authority."""
    errors = []
    section_names = ("dependencies", "dev-dependencies", "build-dependencies")
    for manifest_path in sorted(ROOT.glob("crates/*/Cargo.toml")):
        manifest = read_toml(manifest_path)
        rel = manifest_path.relative_to(ROOT).as_posix()
        dependency_tables = [
            (section, manifest.get(section, {})) for section in section_names
        ]
        for target, target_config in manifest.get("target", {}).items():
            dependency_tables.extend(
                (f"target.{target}.{section}", target_config.get(section, {}))
                for section in section_names
            )
        for section, dependencies in dependency_tables:
            for name, declaration in dependencies.items():
                directly_versioned = isinstance(declaration, str) or (
                    isinstance(declaration, dict) and "version" in declaration
                )
                if directly_versioned:
                    errors.append(
                        f"{rel} {section}.{name} must inherit its registry version "
                        "from [workspace.dependencies]"
                    )
    return errors


def check_tokio_features() -> list[str]:
    """Prevent a broad Tokio feature set from silently returning."""
    errors = []
    manifests = [ROOT / "Cargo.toml", *sorted(ROOT.glob("crates/*/Cargo.toml"))]
    section_names = ("dependencies", "dev-dependencies", "build-dependencies")
    for manifest_path in manifests:
        manifest = read_toml(manifest_path)
        tables = [manifest.get("workspace", {}).get("dependencies", {})]
        tables.extend(manifest.get(section, {}) for section in section_names)
        tables.extend(
            target_config.get(section, {})
            for target_config in manifest.get("target", {}).values()
            for section in section_names
        )
        for dependencies in tables:
            declaration = dependencies.get("tokio", {})
            features = declaration.get("features", []) if isinstance(declaration, dict) else []
            if "full" in features:
                rel = manifest_path.relative_to(ROOT).as_posix()
                errors.append(f"{rel} must declare only the Tokio features it uses, not 'full'")
    return errors


def check_logging_policy() -> list[str]:
    """Keep regular-daemon logging useful, bounded, and consistent by default."""
    errors = []
    workspace = read_toml(ROOT / "Cargo.toml")["workspace"]["dependencies"]
    daemon = read_toml(ROOT / "crates" / "emulebb-daemon" / "Cargo.toml")
    subscriber = workspace.get("tracing-subscriber", {})
    subscriber_features = set(subscriber.get("features", []))
    if not {"env-filter", "json"}.issubset(subscriber_features):
        errors.append(
            "tracing-subscriber must enable env-filter and json for regular logging"
        )
    if "tracing-appender" not in workspace:
        errors.append("workspace dependencies must include tracing-appender")
    if daemon.get("dependencies", {}).get("tracing-appender", {}).get("workspace") is not True:
        errors.append("emulebb-daemon must inherit tracing-appender from the workspace")

    daemon_source = ROOT / "crates" / "emulebb-daemon" / "src"
    source = (daemon_source / "logging.rs").read_text(encoding="utf-8")
    daily_file = (daemon_source / "logging" / "daily_file.rs").read_text(encoding="utf-8")
    required_fragments = {
        "INFO default": "const DEFAULT_LOG_LEVEL: LevelFilter = LevelFilter::INFO;",
        "daily file writer": "DailyFile::open(&directory, OffsetDateTime::now_utc().date())",
        "eight-file retention": "const RETAINED_LOG_FILES: usize = 8;",
        "bounded writer queue": "const FILE_BUFFERED_LINES: usize = 8192;",
        "non-blocking lossy writer": ".lossy(true)",
        "profile-local log directory": "profile_dir.join(LOG_DIRECTORY_NAME)",
    }
    for policy, fragment in required_fragments.items():
        if fragment not in source:
            errors.append(f"regular logging must retain its {policy}")
    for policy, fragment in {
        "UTC daily rotation": "self.write_at(OffsetDateTime::now_utc().date(), buffer)",
        "JSONL suffix": 'const SUFFIX: &str = ".jsonl";',
        "owned-name pruning": "name.to_str().and_then(regular_log_date)",
        "active-file protection": "day != active",
    }.items():
        if fragment not in daily_file:
            errors.append(f"regular logging must retain its {policy}")
    if source.count(".with_filter(build_filter(&filter_spec))") != 3:
        errors.append("console, REST, and file logging must use the same RUST_LOG filter")

    rest_source = (ROOT / "crates" / "emulebb-rest" / "src" / "log_buffer.rs").read_text(
        encoding="utf-8"
    )
    if "const LOG_CAPACITY: usize = 2000;" not in rest_source:
        errors.append("REST recent logs must retain the 2000-entry bound")
    if "const MAX_LOG_MESSAGE_BYTES: usize = 4096;" not in rest_source:
        errors.append("REST recent log messages must retain the 4 KiB bound")
    return errors


def check_supply_chain_policy() -> list[str]:
    """Keep the audited cargo-deny gates enabled and immutable in CI."""
    deny = read_toml(ROOT / "deny.toml")
    errors = []
    for key in ("unknown-registry", "unknown-git"):
        if deny.get("sources", {}).get(key) != "deny":
            errors.append(f"deny.toml sources.{key} must be 'deny'")
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    toolchain = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
    if f"tool: cargo-deny@{toolchain['cargo_deny']}" not in workflow:
        errors.append(".github/workflows/ci.yml must install the declared cargo-deny version")
    if "run: python tools/rust_quality_gate.py supply-chain" not in workflow:
        errors.append(".github/workflows/ci.yml must dispatch the shared supply-chain gate")
    return errors


def check_dependency_update_coverage(dependabot_text: str | None = None) -> list[str]:
    """Require update coverage for every committed dependency authority."""

    path = ROOT / ".github" / "dependabot.yml"
    text = path.read_text(encoding="utf-8") if dependabot_text is None else dependabot_text
    required = (
        ("cargo", "/"),
        ("cargo", "/fuzz"),
        ("npm", "/webui"),
        ("github-actions", "/"),
        ("docker", "/packaging/docker"),
        ("pip", "/tools"),
    )
    errors = []
    for ecosystem, directory in required:
        entry = re.search(
            rf"(?m)^  - package-ecosystem:\s*{re.escape(ecosystem)}\s*$\n"
            rf"^    directory:\s*{re.escape(directory)}\s*$",
            text,
        )
        if entry is None:
            errors.append(
                f".github/dependabot.yml must monitor {ecosystem} dependencies in {directory}"
            )
    if dependabot_text is None:
        lockfile = ROOT / "fuzz" / "Cargo.lock"
        tracked_lockfiles = tracked_files("fuzz/Cargo.lock")
        if not lockfile.is_file() or "fuzz/Cargo.lock" not in tracked_lockfiles:
            errors.append(
                "fuzz/Cargo.lock must be committed for reproducible sanitizer runs"
            )
    return errors


def check_security_policy(policy_text: str | None = None) -> list[str]:
    """Keep a private vulnerability path and honest support boundary public."""

    path = ROOT / "SECURITY.md"
    if policy_text is None and not path.is_file():
        return ["SECURITY.md is missing"]
    text = path.read_text(encoding="utf-8") if policy_text is None else policy_text
    version = read_toml(ROOT / "Cargo.toml")["workspace"]["package"]["version"]
    required = {
        f"| `{version}` | Supported from Stable publication |": "current supported release",
        "0.1.0-beta.1` and older": "unsupported older-release boundary",
        "https://github.com/emulebb/emulebb-rust/security/advisories/new":
            "private vulnerability reporting link",
        "Do not open a public issue": "public-disclosure warning",
        "no guaranteed response SLA": "honest response boundary",
        "forward upgrades": "supported profile upgrade guidance",
    }
    return [
        f"SECURITY.md is missing {description}"
        for fragment, description in required.items()
        if fragment not in text
    ]


def check_github_action_pins() -> list[str]:
    """Require every external workflow action to use an immutable commit SHA."""
    errors = []
    for workflow in sorted((ROOT / ".github" / "workflows").glob("*.yml")):
        text = workflow.read_text(encoding="utf-8")
        rel = workflow.relative_to(ROOT).as_posix()
        for action, reference in re.findall(r"uses:\s*([^@\s]+)@([^\s#]+)", text):
            if not action_ref_is_immutable(reference):
                errors.append(f"{rel} uses mutable action ref {action}@{reference}")
    return errors


def action_ref_is_immutable(reference: str) -> bool:
    return re.fullmatch(r"[0-9a-f]{40}", reference) is not None


def check_code_scanning_ci(workflow_text: str | None = None) -> list[str]:
    """Keep all release-relevant source surfaces under CodeQL analysis."""

    workflow = ROOT / ".github" / "workflows" / "codeql.yml"
    if workflow_text is None and not workflow.is_file():
        return [".github/workflows/codeql.yml is missing"]
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    required = {
        "schedule:": "weekly schedule",
        "workflow_dispatch:": "manual dispatch",
        "security-events: write": "security event upload permission",
        "name: CodeQL (${{ matrix.language }})": "stable per-language check name",
        "queries: security-extended": "extended security query suite",
        "category: /language:${{ matrix.language }}": "per-language result category",
    }
    errors = [
        f".github/workflows/codeql.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    for language in ("actions", "javascript-typescript", "python", "rust"):
        entry = re.compile(
            rf"- language:\s*{re.escape(language)}\s+build-mode:\s*none",
            re.MULTILINE,
        )
        if entry.search(text) is None:
            errors.append(
                ".github/workflows/codeql.yml must scan "
                f"{language} with build-mode none"
            )
    action_refs = re.findall(
        r"github/codeql-action/(?:init|analyze)@([^\s#]+)", text
    )
    if len(action_refs) != 2 or any(
        not action_ref_is_immutable(reference) for reference in action_refs
    ):
        errors.append(
            ".github/workflows/codeql.yml must pin CodeQL init and analyze "
            "by full commit SHA"
        )
    elif len(set(action_refs)) != 1:
        errors.append(
            ".github/workflows/codeql.yml must use one CodeQL action revision"
        )
    return errors


def check_workflow_lint_ci(workflow_text: str | None = None) -> list[str]:
    """Require GitHub-aware workflow validation in normal CI."""

    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    toolchain = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
    required = {
        "workflow-lint:": "workflow lint job",
        "name: GitHub Actions workflow lint": "named workflow lint check",
        f'go-version: "{toolchain["go"]}"': "pinned Go toolchain",
        "cache: false": "disabled Go cache for the tool-only job",
    }
    errors = [
        f".github/workflows/ci.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    setup_go = re.search(r"actions/setup-go@([^\s#]+)", text)
    if setup_go is None or not action_ref_is_immutable(setup_go.group(1)):
        errors.append(
            ".github/workflows/ci.yml must pin actions/setup-go by full commit SHA"
        )
    if "run: python tools/rust_quality_gate.py workflow-lint" not in text:
        errors.append(".github/workflows/ci.yml must dispatch pinned actionlint through the workflow-lint gate")
    return errors


def check_source_contracts(preflight_jobs: dict, contracts_text: str | None) -> list[str]:
    """Keep manual diagnostics and normal CI on the same compile-free checks."""
    errors = []
    caller = preflight_jobs.get("contracts", {})
    compiler = preflight_jobs.get("preflight", {})
    if (compiler.get("needs") != "contracts" or "if" in compiler or "if" in caller
            or caller.get("uses") != "./.github/workflows/ci-contracts.yml"
            or caller.get("with") != {"expected_source_sha": "${{ github.sha }}"}):
        errors.append("compilation must depend on successful source contracts at the caller SHA")

    if contracts_text is None:
        contracts_text = (ROOT / ".github/workflows/ci-contracts.yml").read_text(encoding="utf-8")
    workflow = load_workflow_yaml(contracts_text) or {}
    job = workflow.get("jobs", {}).get("contracts", {})
    steps = job.get("steps", [])
    if job.get("env", {}).get("EMULEBB_WORKSPACE_ROOT") != "${{ github.workspace }}":
        errors.append("source contracts must retain the hosted Harness workspace")
    if (workflow.get("permissions") != {"contents": "read"} or "permissions" in job
            or "if" in job or job.get("continue-on-error")
            or any("if" in step or step.get("continue-on-error") for step in steps)):
        errors.append("source contracts must be read-only and unconditional")

    commands = [step.get("run") for step in steps]
    for command in ("python -m pip install -r tools/requirements-release-preflight.txt",
                    "python tools/check_rust_client_policy.py",
                    "python -B tools/check_rest_contract.py check --harness .ci/emulebb-build-tests --tooling .ci/emulebb-tooling"):
        if commands.count(command) != 1:
            errors.append(f"source contracts must run {command}")

    select = 'python -B tools/check_release_contract.py --source-sha "$GITHUB_SHA" --print-validator >> "$GITHUB_OUTPUT"'
    validate = 'python -B tools/check_release_contract.py --source-sha "$GITHUB_SHA" --validator-repo .ci/emulebb-release-validator'
    checkouts = [step for step in steps if step.get("uses", "").startswith("actions/checkout@")]
    validator = [step for step in checkouts if step.get("with", {}).get("repository") == "emulebb/emulebb-build"]
    if (not steps or commands[0] != 'test "$GITHUB_SHA" = "$EXPECTED_SOURCE_SHA"'
            or steps[0].get("env", {}).get("EXPECTED_SOURCE_SHA") != "${{ inputs.expected_source_sha }}"
            or commands.count(select) != 1 or commands.count(validate) != 1 or len(validator) != 1
            or steps[commands.index(select)].get("id") != "release-pins"
            or not commands.index(select) < steps.index(validator[0]) < commands.index(validate)
            or validator[0].get("with") != {
                "repository": "emulebb/emulebb-build", "ref": "${{ steps.release-pins.outputs.validator }}",
                "fetch-depth": 0, "path": ".ci/emulebb-release-validator", "persist-credentials": False}):
        errors.append("source contracts must bind the requested SHA and the release.yml validator before compiling")

    pins = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))["inputs"]
    for repo in ("emulebb-build-tests", "emulebb-tooling"):
        refs = [step["with"].get("ref") for step in checkouts if step.get("with", {}).get("repository") == f"emulebb/{repo}"]
        if refs != [pins[repo]] or not isinstance(refs[0], str) or not re.fullmatch(r"[0-9a-f]{40}", refs[0]):
            errors.append(f"shared preflight must use literal checkout refs matching the Rust REST manifest pins for {repo}")
    harness = next((step["with"] for step in checkouts
                    if step.get("with", {}).get("repository") == "emulebb/emulebb-build-tests"), {})
    profile_files = {"/pyproject.toml", "/emule_test_harness/", "/" + WINDOWS_PROFILE_IMPORT_TEST.split("::")[0]}
    selected = harness.get("sparse-checkout")
    if (not isinstance(selected, str) or not profile_files.issubset(selected.splitlines())
            or harness.get("sparse-checkout-cone-mode") is not False):
        errors.append("shared preflight must check out the pinned profile suite and its pytest configuration")
    return errors


def check_required_ci_gates(
    ci_text: str | None = None,
    codeql_text: str | None = None,
    optional_text: str | None = None,
    preflight_text: str | None = None,
    contracts_text: str | None = None,
) -> list[str]:
    """Require stable aggregate checks for default-branch and release gates."""

    ci_path = ROOT / ".github" / "workflows" / "ci.yml"
    ci = ci_path.read_text(encoding="utf-8") if ci_text is None else ci_text
    optional_path = ROOT / ".github/workflows/optional-platforms.yml"
    optional = optional_path.read_text(encoding="utf-8") if optional_text is None else optional_text
    preflight_path = ROOT / ".github/workflows/ci-preflight.yml"
    preflight_source = preflight_path.read_text(encoding="utf-8") if preflight_text is None else preflight_text
    codeql_path = ROOT / ".github" / "workflows" / "codeql.yml"
    codeql = (
        codeql_path.read_text(encoding="utf-8")
        if codeql_text is None
        else codeql_text
    )
    required = {
        "single-active-pr:": (ci, "single-active-PR job"),
        "name: Single active PR": (ci, "stable single-active-PR check name"),
        "pull-requests: read": (ci, "read-only pull-request policy permission"),
        'const exceptionLabel = "parallel-approved";': (
            ci,
            "maintainer-approved parallel-work label",
        ),
        "required-ci:": (ci, "CI aggregate job"),
        "needs: [change-scope, single-active-pr, workflow-lint, preflight, build-linux, build-test, build-musl, rest-openapi, quality, supply-chain, extra-platforms]": (
            ci,
            "complete CI aggregate dependency set",
        ),
        'test "$result" = success': (ci, "strict CI result verification"),
        '"$BUILD_LINUX_RESULT"': (ci, "Linux build result verification"),
        '"$PREFLIGHT_RESULT"': (ci, "preflight result verification"),
        '"$BUILD_MUSL_RESULT"': (ci, "musl build result verification"),
        "optional-platform-ci:": (optional, "independent optional platform aggregate"),
        "needs: [change-scope, single-active-pr, workflow-lint, preflight, build-macos, build-android]": (optional, "complete optional platform dependency set"),
        '"$ANDROID_RESULT"': (optional, "Android build result verification"),
        '"$MACOS_RESULT"': (optional, "macOS build result verification"),
        "required-codeql:": (codeql, "CodeQL aggregate job"),
        "needs: [change-scope, analyze]": (codeql, "complete CodeQL matrix dependency"),
        '"$ANALYZE_RESULT"': (
            codeql,
            "strict CodeQL result verification",
        ),
    }
    errors = [
        f"required branch gate is missing {description}"
        for fragment, (source, description) in required.items()
        if fragment not in source
    ]
    ci_config = load_workflow_yaml(ci) or {}
    jobs = ci_config.get("jobs", {})
    optional_config = load_workflow_yaml(optional) or {}
    optional_jobs = optional_config.get("jobs", {})
    ready = "(github.event_name != 'pull_request' || github.event.pull_request.draft == false)"
    draft = "(github.event_name == 'pull_request' && github.event.pull_request.draft == true)"
    manual_lanes = {
        "build-linux": " || inputs.lane == 'native' || inputs.lane == 'linux-rest'",
        "build-test": " || inputs.lane == 'native' || inputs.lane == 'windows'",
        "build-musl": " || inputs.lane == 'musl'",
        "quality": "",
    }
    manual_selection = {
        job: "(github.event_name != 'workflow_dispatch' || inputs.lane == 'full'" + lane + ")"
        for job, lane in manual_lanes.items()
    }
    normal_ci = (
        "github.event_name != 'workflow_dispatch' || "
        "(inputs.lane != 'ci-contracts' && inputs.lane != 'rest-replay' && inputs.lane != 'persistence-qualification')"
    )
    if jobs.get("single-active-pr", {}).get("if") != f"${{{{ {normal_ci} }}}}":
        errors.append("CI PR coordination may only be skipped for isolated manual diagnostic lanes")
    for lane in ("ci-contracts", "rest-replay", "persistence-qualification"):
        diagnostic = jobs.get(lane, {})
        name = "rest-openapi-replay" if lane == "rest-replay" else lane
        if (diagnostic.get("if") != f"${{{{ github.event_name == 'workflow_dispatch' && inputs.lane == '{lane}' }}}}"
                or diagnostic.get("uses") != f"./.github/workflows/{name}.yml"
                or diagnostic.get("with", {}).get("expected_source_sha") != "${{ inputs.expected_source_sha }}"):
            errors.append(f"CI {lane} must be an isolated reusable job bound to the requested manual SHA")
    native_fanout = "needs.preflight.result == 'success' && needs.change-scope.outputs.scope == 'full'"
    prerequisites = ("!cancelled() && needs.single-active-pr.result == 'success' && "
                     "needs.workflow-lint.result == 'success' && needs.change-scope.result == 'success'")
    docs_or_preflight = ("(needs.preflight.result == 'success' || (needs.change-scope.outputs.scope == 'docs' && "
                         "needs.change-scope.outputs.docs_validated == 'true' && needs.preflight.result == 'skipped'))")
    draft_fanout = (
        f"${{{{ {prerequisites} && needs.change-scope.outputs.scope == 'full'"
        f" && (needs.preflight.result == 'success' || ({draft} && needs.preflight.result == 'skipped'))"
        f" && {manual_selection['build-test']} }}}}"
    )
    for job in ("workflow-lint", "preflight", "build-linux", "build-test", "build-musl", "quality", "supply-chain"):
        needs = jobs.get(job, {}).get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        if "single-active-pr" not in needs:
            errors.append(
                f"required branch gate is missing {job} fail-fast PR policy dependency"
            )
        elif job in {"preflight", "build-linux", "build-test", "build-musl", "quality"} and "workflow-lint" not in needs:
            errors.append(f"{job} must wait for workflow-lint before expensive validation")
        if job in {"build-linux", "build-test", "build-musl"}:
            expected = draft_fanout if job == "build-test" else (
                f"${{{{ {native_fanout} && {manual_selection[job]} }}}}"
            )
            if "preflight" not in needs or jobs[job].get("if") != expected:
                errors.append(f"{job} must require explicit successful preflight before platform fanout")
    for caller in (jobs.get("preflight", {}), optional_jobs.get("preflight", {})):
        if (caller.get("uses") != "./.github/workflows/ci-preflight.yml"
                or set(caller.get("needs", [])) != {"single-active-pr", "workflow-lint", "change-scope"}
                or caller.get("with")):
            errors.append("CI must call the shared preflight without passing checkout inputs")
    preflight_jobs = (load_workflow_yaml(preflight_source) or {}).get("jobs", {})
    preflight = preflight_jobs.get("preflight", {})
    errors.extend(check_source_contracts(preflight_jobs, contracts_text))
    steps = preflight.get("steps", [])
    native_refs = {
        step["with"]["repository"]: step["with"].get("ref")
        for step in steps if step.get("uses", "").startswith("actions/checkout@") and step.get("with", {}).get("repository")
    }
    native_inputs = {"emulebb/emulebb-miniupnp": "MINIUPNP_REF",
                     "emulebb/emulebb-libpcpnatpmp": "PCPNATPMP_REF"}
    if (native_refs.keys() != native_inputs.keys()
            or any(not isinstance(ref, str) or not re.fullmatch(r"[0-9a-f]{40}", ref) for ref in native_refs.values())
            or any(native_refs[repository] != config.get("env", {}).get(pin)
                   for config in (ci_config, optional_config) for repository, pin in native_inputs.items())):
        errors.append("shared preflight must check out the same literal native pins as CI producers")
    if preflight.get("continue-on-error") or any(step.get("continue-on-error") for step in steps):
        errors.append("preflight must not waive failed checks")
    source_check = "python tools/ci_environment.py --scope quality --require-native-inputs"
    lock_check = "cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu > /dev/null"
    commands = [step.get("run") for step in steps if step.get("if") is None]
    checks = (lock_check, source_check, "python tools/test_webui.py --typecheck-only", "python tools/rust_quality_gate.py clippy",
              source_check)
    selected = [command for command in commands if command in checks]
    if selected != list(checks):
        errors.append("preflight must retain unconditional source fences, locked workspace resolution, "
                      "locked WebUI typecheck and workspace Clippy")
    node_setup = next((index for index, step in enumerate(steps)
                       if step.get("uses", "").startswith("actions/setup-node@")), len(steps))
    if not any(step.get("run") == lock_check for step in steps[:node_setup]):
        errors.append("preflight must check the locked workspace before Node setup")
    aggregate_steps = jobs.get("required-ci", {}).get("steps", [])
    aggregate = aggregate_steps[0] if aggregate_steps else {}
    if aggregate.get("env", {}).get("PREFLIGHT_RESULT") != "${{ needs.preflight.result }}":
        errors.append("Required CI must verify the actual preflight result")
    if ('test "$result" = success' not in optional
            or 'false) test "$PREFLIGHT_RESULT" = "$expected"' not in optional
            or 'PREFLIGHT_RESULT: ${{ needs.preflight.result }}' not in optional):
        errors.append("optional platform aggregate must fail on unsuccessful outcomes")
    optional_condition = (
        f"${{{{ {prerequisites} && needs.change-scope.outputs.scope == 'full' && (needs.preflight.result == 'success'"
        " || (github.event_name == 'pull_request' && needs.preflight.result == 'skipped')) }}"
    )
    android_only = "github.event_name == 'workflow_dispatch' && inputs.lane == 'android'"
    macos_only = "github.event_name == 'workflow_dispatch' && inputs.lane == 'macos'"
    expected_optional_name = (
        f"${{{{ {android_only} && 'Ad-hoc Android CI' || {macos_only} && 'Ad-hoc macOS CI' || 'Optional Platform CI' }}}}"
    )
    if optional_jobs.get("optional-platform-ci", {}).get("name") != expected_optional_name:
        errors.append("scoped platform diagnostics must keep distinct results from full optional platform CI")
    optional_conditions = {
        name: optional_condition.replace("!cancelled() && ", f"!cancelled() && !({excluded}) && ", 1)
        for name, excluded in (("build-macos", android_only), ("build-android", macos_only))
    }
    for name, condition in optional_conditions.items():
        job = optional_jobs.get(name, {})
        if (set(job.get("needs", [])) != {"single-active-pr", "workflow-lint", "change-scope", "preflight"}
                or job.get("if") != condition):
            errors.append(f"optional {name} must require scope, coordination, lint and successful standalone preflight")
        if job.get("continue-on-error") or any(step.get("continue-on-error") for step in job.get("steps", [])):
            errors.append(f"optional {name} must report failures without continue-on-error")
    matrix = jobs.get("build-test", {}).get("strategy", {}).get("matrix", {}).get("runner")
    expected_matrix = ("${{ fromJSON(" + draft + " && '[\"windows-latest\"]'"
                       " || (github.event_name == 'workflow_dispatch' && inputs.lane == 'windows')"
                       " && '[\"windows-latest\",\"windows-11-arm\"]'"
                       " || '[\"ubuntu-24.04-arm\",\"windows-latest\",\"windows-11-arm\"]') }}")
    if matrix != expected_matrix or jobs.get("build-linux", {}).get("runs-on") != "ubuntu-24.04":
        errors.append("mandatory CI must preserve native Windows/Linux x64 and ARM64 targets")
    extra = jobs.get("extra-platforms", {})
    extra_condition = (f"${{{{ {prerequisites} && github.event_name == 'pull_request' && "
                       f"github.event.pull_request.draft == false && {docs_or_preflight} }}}}")
    if (extra.get("uses") != "./.github/workflows/optional-platforms.yml"
            or set(extra.get("needs", [])) != {"single-active-pr", "workflow-lint", "change-scope", "preflight"}
            or extra.get("if") != extra_condition
            or aggregate.get("env", {}).get("EXTRA_PLATFORMS_RESULT") != "${{ needs.extra-platforms.result }}"
            or 'test "$EXTRA_PLATFORMS_RESULT" = success' not in aggregate.get("run", "")):
        errors.append("Required CI must verify the Ready PR macOS and Android workflow")
    quality = jobs.get("quality", {})
    if ("preflight" not in quality.get("needs", [])
            or quality.get("if") != (
                f"${{{{ {prerequisites} && {ready} && {docs_or_preflight} && {manual_selection['quality']} }}}}"
            )):
        errors.append("CI quality must wait for successful preflight or validated documentation scope")
    optional_native = set(optional_jobs.get("build-macos", {}).get("strategy", {}).get("matrix", {}).get("runner", []))
    if optional_native != {"macos-15-intel", "macos-26"}:
        errors.append("optional CI must preserve both native macOS targets")
    macos_shutdown_dispatch = "github.event_name == 'workflow_dispatch' && inputs.lane == 'macos-shutdown'"
    normal_optional = f"!({macos_shutdown_dispatch})"
    shutdown = optional_jobs.get("macos-shutdown", {})
    if (shutdown.get("if") != f"${{{{ {macos_shutdown_dispatch} }}}}" or shutdown.get("runs-on") != "macos-26"
            or shutdown.get("needs") or shutdown.get("strategy")
            or optional_jobs.get("single-active-pr", {}).get("if") != f"${{{{ {normal_optional} }}}}"):
        errors.append("manual macOS shutdown must use one isolated native ARM64 job and preserve ordinary CI")
    bootstrap_commands = []
    codeql_jobs = (load_workflow_yaml(codeql) or {}).get("jobs", {})
    full_condition = "${{ needs.change-scope.outputs.scope == 'full' }}"
    for filename, workflow_jobs, aggregate_name, heavy in (
        ("ci.yml", jobs, "required-ci", ("preflight",)),
        ("codeql.yml", codeql_jobs, "required-codeql", ("analyze",)),
        ("optional-platforms.yml", optional_jobs, "optional-platform-ci", ("build-macos", "build-android")),
    ):
        scope = workflow_jobs.get("change-scope", {})
        normal_selection = {"ci.yml": normal_ci, "optional-platforms.yml": normal_optional}.get(filename)
        scope_selection = f"${{{{ {normal_selection} }}}}" if normal_selection is not None else None
        if (scope.get("permissions") != {"contents": "read"} or scope.get("if") != scope_selection
                or scope.get("continue-on-error")):
            errors.append(f"{filename} must retain read-only trusted classification for protected and ordinary CI")
        classify = next((step for step in scope.get("steps", []) if step.get("id") == "classify"), {})
        command = classify.get("run", "")
        bootstrap_commands.append(command)
        for fragment in ("python -I -B -", '"ls-tree", base', '"cat-file", "blob", blob',
                         'sys.executable, "-I", "-B", str(trusted)', '"scope=full\\ndocs_validated=false'):
            if fragment not in command:
                errors.append(f"{filename} must execute only the immutable base classifier with full bootstrap fallback")
                break
        aggregate = workflow_jobs.get(aggregate_name, {})
        if filename in {"ci.yml", "codeql.yml"}:
            draft_name, protected_name = (
                ("Draft CI feedback", "Required CI") if filename == "ci.yml"
                else ("Draft CodeQL scope", "Required CodeQL")
            )
            manual_name = (
                "github.event_name == 'workflow_dispatch' && format('Ad-hoc CI ({0})', inputs.lane) || "
                if filename == "ci.yml" else ""
            )
            expected_name = ("${{ " + manual_name + "github.event_name == 'pull_request' && github.event.pull_request.draft && "
                             f"'{draft_name}' || '{protected_name}' }}}}")
            if aggregate.get("name") != expected_name:
                errors.append(f"{filename} must keep draft feedback out of the {protected_name} context")
        needs = aggregate.get("needs", [])
        needs = [needs] if isinstance(needs, str) else needs
        aggregate_conditions = {"ci.yml": f"({normal_ci})", "optional-platforms.yml": normal_optional}
        aggregate_condition = aggregate_conditions.get(filename)
        aggregate_selection = (f"${{{{ always() && {aggregate_condition} }}}}"
                               if aggregate_condition is not None else "${{ always() }}")
        if aggregate.get("if") != aggregate_selection or "change-scope" not in needs:
            errors.append(f"{filename} aggregate must always evaluate trusted classification")
        steps = aggregate.get("steps", [])
        aggregate_command = steps[0].get("run", "") if steps else ""
        if filename in {"ci.yml", "codeql.yml"} and (not steps or steps[0].get("env", {}).get("DRAFT_PR")
                != "${{ github.event_name == 'pull_request' && github.event.pull_request.draft }}"):
            errors.append(f"{filename} aggregate must read the actual draft state")
        result_checks = {
            "ci.yml": ('test "$BUILD_TEST_RESULT" = "$expected"', 'test "$result" = "$main_result"'),
            "codeql.yml": ('test "$ANALYZE_RESULT" = "$expected"',),
            "optional-platforms.yml": ('macos="$expected" android="$expected"', 'android) macos=skipped',
                                       'macos) android=skipped', 'test "$ANDROID_RESULT" = "$android"',
                                       'test "$MACOS_RESULT" = "$macos"'),
        }
        for fragment in ('test "$SCOPE_RESULT" = success', 'test "$CLASSIFIED_TESTED_SHA" = "$EXPECTED_TESTED_SHA"',
                         'full) test "$DOCS_VALIDATED" = false; expected=success',
                         'test "$DOCS_VALIDATED" = true', '[[ "$CLASSIFIER_BLOB" =~ ^[0-9a-f]{40}$ ]]',
                         "expected=skipped", "*) exit 1", *result_checks[filename]):
            if fragment not in aggregate_command:
                errors.append(f"{filename} aggregate must distinguish validated docs skips from full successful results")
                break
        for name in heavy:
            job = workflow_jobs.get(name, {})
            job_needs = job.get("needs", [])
            job_needs = [job_needs] if isinstance(job_needs, str) else job_needs
            if filename == "optional-platforms.yml":
                condition = optional_conditions[name]
            else:
                condition = full_condition[:-3] + " && " + ready + " }}"
            if "change-scope" not in job_needs or job.get("if") != condition:
                errors.append(f"{filename} {name} must require full trusted scope")
    optional_preflight = optional_jobs.get("preflight", {})
    if optional_preflight.get("if") != full_condition[:-3] + " && github.event_name != 'pull_request' }}":
        errors.append("optional CI must run full-scope preflight in standalone runs")
    if len(set(bootstrap_commands)) != 1:
        errors.append("all CI workflows must use the identical trusted-base bootstrap")
    quality_steps = jobs.get("quality", {}).get("steps", [])
    for gate, condition in (
        ("ci-quality", full_condition),
        ("ci-docs", "${{ needs.change-scope.outputs.scope == 'docs' && needs.change-scope.outputs.docs_validated == 'true' }}"),
    ):
        step = next((step for step in quality_steps if step.get("run") == f"python tools/rust_quality_gate.py {gate}"), {})
        if step.get("if") != condition or step.get("continue-on-error"):
            errors.append(f"quality must retain its strict {gate} validation path")
    return errors


def check_default_branch_policy(
    ruleset_text: str | None = None,
    policy_text: str | None = None,
) -> list[str]:
    """Keep the reviewed default-branch ruleset and operator policy in sync."""

    ruleset_path = ROOT / ".github" / "rulesets" / "main.json"
    raw_ruleset = (
        ruleset_path.read_text(encoding="utf-8")
        if ruleset_text is None
        else ruleset_text
    )
    try:
        ruleset = json.loads(raw_ruleset)
    except json.JSONDecodeError as error:
        return [f".github/rulesets/main.json is invalid JSON: {error}"]

    expected = {
        "name": "Default branch policy",
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": {
            "ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}
        },
        "rules": [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {"type": "required_linear_history"},
            {
                "type": "pull_request",
                "parameters": {
                    "allowed_merge_methods": ["squash", "rebase"],
                    "dismiss_stale_reviews_on_push": False,
                    "require_code_owner_review": False,
                    "require_last_push_approval": False,
                    "required_approving_review_count": 0,
                    "required_review_thread_resolution": True,
                },
            },
            {
                "type": "required_status_checks",
                "parameters": {
                    "do_not_enforce_on_create": False,
                    "required_status_checks": [
                        {"context": "Single active PR", "integration_id": 15368},
                        {"context": "Required CI", "integration_id": 15368},
                        {"context": "Required CodeQL", "integration_id": 15368},
                    ],
                    "strict_required_status_checks_policy": True,
                },
            },
        ],
    }
    errors = []
    if ruleset != expected:
        errors.append(
            ".github/rulesets/main.json must retain the reviewed pull-request, "
            "linear-history, no-bypass, and stable-check policy"
        )

    policy_path = ROOT / ".github" / "DEFAULT_BRANCH_POLICY.md"
    policy = policy_path.read_text(encoding="utf-8") if policy_text is None else policy_text
    normalized_policy = " ".join(policy.split())
    for fragment, description in {
        "zero approvals": "single-maintainer review policy",
        "There are no standing bypass actors": "normal bypass policy",
        "emergency security update": "break-glass procedure",
        "Restore active enforcement immediately": "enforcement restoration step",
        "Single active PR": "required PR policy check documentation",
        "Required CI": "required CI check documentation",
        "Required CodeQL": "required CodeQL check documentation",
    }.items():
        if fragment not in normalized_policy:
            errors.append(
                f".github/DEFAULT_BRANCH_POLICY.md is missing {description}"
            )
    return errors


def check_workflow_job_timeouts(
    workflow_texts: dict[str, str] | None = None,
) -> list[str]:
    """Keep jobs runnable for their full runner limit, except the bounded approval wait."""

    required = {
        "arm64-package-replay.yml": {"replay"},
        "branch-check.yml": {"check"},
        "ci.yml": {
            "single-active-pr", "change-scope", "workflow-lint", "build-linux", "build-test",
            "build-musl", "rest-openapi", "quality", "supply-chain", "required-ci",
        },
        "ci-contracts.yml": {"contracts"},
        "ci-preflight.yml": {"preflight"},
        "optional-platforms.yml": {
            "single-active-pr", "workflow-lint", "change-scope", "build-macos",
            "macos-shutdown", "build-android", "optional-platform-ci",
        },
        "codeql.yml": {"change-scope", "analyze", "required-codeql"},
        "fuzz.yml": {"parser-fuzz"},
        "nightly.yml": {"prepare", "verify-source", "apk-diagnostic"},
        "persistence-qualification.yml": {"package", "campaign"},
        "release-fedora.yml": {"resolve-actions", "installed-rpm", "retained-diagnostic"},
        "release.yml": {
            "prepare", "verify-source", "native-package", "native-package-smoke",
            "optional-windows-x86-package", "windows-x86-guest", "optional-macos-package",
            "optional-macos-smoke", "optional-release-platforms", "musl-package",
            "linux-profile-upgrade", "native-nas-package", "android-package",
            "android-apk-package", "android-apk-admission", "android-apk-qualification",
            "android-apk-profile-upgrade", "image-candidate", "image-native-validation",
            "assemble-candidate", "seal-distributions", "assemble-android-api28-candidate",
            "hold-stable-candidate", "verify-publication-release", "publish-image", "publish-native",
            "publish-nightly-channel", "cleanup-nightlies",
        },
        "rest-openapi-replay.yml": {"replay"},
    }
    texts = {
        path.name: path.read_text(encoding="utf-8")
        for path in (ROOT / ".github/workflows").iterdir()
        if path.suffix in {".yml", ".yaml"}
    }
    if workflow_texts is not None:
        texts.update(workflow_texts)

    errors = []
    for filename in sorted(required.keys() | texts.keys()):
        workflow = load_workflow_yaml(texts.get(filename, "")) or {}
        jobs = workflow.get("jobs", {})
        runnable = {name: job for name, job in jobs.items() if job and job.get("runs-on")}
        for name in sorted(required.get(filename, set()) - runnable.keys()):
            errors.append(f".github/workflows/{filename} job {name} must run on a runner")
        for name, job in runnable.items():
            context = f".github/workflows/{filename} job {name}"
            runner = job["runs-on"]
            labels = runner.get("labels", []) if isinstance(runner, dict) else runner
            self_hosted = "self-hosted" in (labels if isinstance(labels, list) else [labels])
            # WHY: Actions defaults to six hours on both runner types, cutting a
            # healthy self-hosted guest short of its five-day execution limit.
            limit = 7200 if self_hosted else 360
            if (filename, name) == ("release.yml", "hold-stable-candidate"):
                limit = 150
            if job.get("timeout-minutes", 360) != limit:
                errors.append(f"{context} must allow the full {limit} minutes")
            for index, step in enumerate(job.get("steps", []), start=1):
                if "timeout-minutes" in step:
                    errors.append(f"{context} step {index} must not set timeout-minutes")
    return errors


def check_ci_linux_runner_pin(workflow_text: str | None = None) -> list[str]:
    """Keep normal Linux CI on the repository's reviewed Ubuntu image."""

    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    errors = []
    if "ubuntu-latest" in text:
        errors.append(
            ".github/workflows/ci.yml must not use the mutable ubuntu-latest runner"
        )
    if text.count("ubuntu-24.04") < 6:
        errors.append(
            ".github/workflows/ci.yml must pin every Linux matrix and job runner to ubuntu-24.04"
        )
    return errors


def check_scheduled_fuzz_ci(workflow_text: str | None = None) -> list[str]:
    """Keep every untrusted protocol parser under bounded scheduled fuzzing."""

    workflow = ROOT / ".github" / "workflows" / "fuzz.yml"
    if workflow_text is None and not workflow.is_file():
        return [".github/workflows/fuzz.yml is missing"]
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    required = {
        "schedule:": "weekly schedule",
        "workflow_dispatch:": "manual dispatch",
        "FUZZ_TOOLCHAIN: nightly-2026-07-15": "pinned nightly toolchain",
        "cargo-fuzz --version 0.13.2 --locked": "pinned cargo-fuzz install",
        "CARGO_TARGET_DIR: ${{ runner.temp }}/": "external Cargo target",
        "FUZZ_OUTPUT: ${{ runner.temp }}/": "external fuzz output root",
        "-max_total_time=60": "bounded per-target runtime",
        "-timeout=10": "per-input timeout",
        '-artifact_prefix="$artifacts/"': "external crash artifact path",
        "if: always()": "failure evidence retention",
        "name: parser-fuzz-${{ github.sha }}": "commit-specific evidence artifact",
    }
    errors = [
        f".github/workflows/fuzz.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    for target in (
        "ed2k_server_parsers",
        "ed2k_peer_tcp_parsers",
        "ed2k_client_udp_parser",
        "kad_packet_parser",
    ):
        if target not in text:
            errors.append(f".github/workflows/fuzz.yml is missing target {target}")
    for repository in ("emulebb/emulebb-miniupnp", "emulebb/emulebb-libpcpnatpmp"):
        checkout = re.compile(
            rf"repository:\s*{re.escape(repository)}\s+ref:\s*\$\{{\{{\s*env\.([A-Z]+)_REF\s*\}}\}}",
            re.MULTILINE,
        ).search(text)
        if checkout is None:
            errors.append(
                f".github/workflows/fuzz.yml must check out pinned {repository} source"
            )
    refs = re.findall(r"(?m)^\s+(?:MINIUPNP|PCPNATPMP)_REF:\s*([^\s]+)\s*$", text)
    if len(refs) != 2 or any(not action_ref_is_immutable(ref) for ref in refs):
        errors.append(
            ".github/workflows/fuzz.yml must pin both native source revisions by full commit SHA"
        )
    return errors


def check_live_rest_openapi_ci(workflow_text: str | None = None) -> list[str]:
    """Keep live conformance and the Linux producer on the same immutable inputs."""

    workflow = ROOT / ".github" / "workflows" / "ci.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    required = {
        "rest-openapi:": "live REST/OpenAPI job",
        "needs: build-linux": "dependency on the tested Linux build",
        "name: ${{ needs.build-linux.outputs.daemon_artifact_name }}": "tested Linux daemon artifact",
        "EMULEBB_WORKSPACE_OUTPUT_ROOT: ${{ runner.temp }}/emulebb-rust-out": "external output root",
        "python repos/emulebb-rust/tools/rust_quality_gate.py rest-openapi": "live response conformance command",
        "name: rust-rest-openapi-${{ github.sha }}": "retained conformance evidence",
    }
    errors = [
        f".github/workflows/ci.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    workflow_config = load_workflow_yaml(text) or {}
    live = workflow_config.get("jobs", {}).get("rest-openapi", {})
    env = workflow_config.get("env", {})
    inputs = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))["inputs"]
    for name, variable in (
        ("emulebb-build-tests", "EMULEBB_BUILD_TESTS_REF"),
        ("emulebb-tooling", "EMULEBB_TOOLING_REF"),
    ):
        repository = f"emulebb/{name}"
        pin = env.get(variable)
        if not isinstance(pin, str) or not action_ref_is_immutable(pin) or pin != inputs[name]:
            errors.append(f".github/workflows/ci.yml {variable} must match the pinned CI toolchain input")
        checkouts = [
            step for step in live.get("steps", [])
            if step.get("uses", "").startswith("actions/checkout@")
            and step.get("with", {}).get("repository") == repository
        ]
        if (
            len(checkouts) != 1
            or checkouts[0]["with"].get("ref") != f"${{{{ env.{variable} }}}}"
            or variable in live.get("env", {})
            or variable in checkouts[0].get("env", {})
        ):
            errors.append(
                f".github/workflows/ci.yml live conformance must use the shared {variable} for {repository}"
            )
    return errors


def check_release_ci_gate(
    workflow_text: str | None = None,
    nightly_text: str | None = None,
    helper_text: str | None = None,
) -> list[str]:
    """Require release packaging to depend on all source checks for the exact commit."""

    workflow = ROOT / ".github" / "workflows" / "release.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    required = {
        "verify-source:": "source-check verification job",
        "name: Require green source checks": "named release source gate",
        "actions: read": "workflow-run read permission",
        "release_publish.py workflow-source": "workflow-bound immutable source resolution",
        'python tools/nightly_release.py verify-source --sha "${{ needs.prepare.outputs.source_sha }}"':
            "exact-source verification command",
        "needs: [prepare, verify-source]": "packaging dependency on the release source gate",
    }
    errors = [
        f".github/workflows/release.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    support_repositories = {
        "emulebb/emulebb-build": "EMULEBB_BUILD_REF",
        "emulebb/emulebb-build-tests": "EMULEBB_BUILD_TESTS_REF",
        "emulebb/emulebb-tooling": "EMULEBB_TOOLING_REF",
    }
    for repository, variable in support_repositories.items():
        checkout = re.compile(
            rf"repository:\s*{re.escape(repository)}\s+ref:\s*"
            rf"\$\{{\{{\s*env\.{variable}\s*\}}\}}",
            re.MULTILINE,
        ).search(text)
        if checkout is None:
            errors.append(
                ".github/workflows/release.yml must use "
                f"{variable} for {repository} checkouts"
            )
        value = re.search(rf"(?m)^\s+{variable}:\s*([^\s]+)\s*$", text)
        if value is None or not action_ref_is_immutable(value.group(1)):
            errors.append(
                f".github/workflows/release.yml must pin {variable} by full commit SHA"
            )
    nightly = ROOT / ".github" / "workflows" / "nightly.yml"
    nightly_source = (
        nightly.read_text(encoding="utf-8") if nightly_text is None else nightly_text
    )
    package_job = re.search(
        r"(?ms)^  package:\s*$\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)",
        nightly_source,
    )
    if package_job is None or not re.search(
        r"(?m)^      actions:\s*read\s*$",
        package_job.group("body"),
    ):
        errors.append(
            ".github/workflows/nightly.yml reusable release caller must grant actions: read"
        )
    helper_path = ROOT / "tools" / "nightly_release.py"
    helper = helper_path.read_text(encoding="utf-8") if helper_text is None else helper_text
    for name in ("Required CI", "Required CodeQL"):
        check_name = f'"{name}"'
        if check_name not in helper:
            errors.append(
                "tools/nightly_release.py must require the exact-source "
                f"{name} aggregate check"
            )
    return errors


def check_release_control_trust(
    workflow_text: str | None = None,
    nightly_text: str | None = None,
) -> list[str]:
    """Keep eligibility and write-capable helpers on the workflow's own revision."""
    errors = []
    for filename, supplied, jobs in (
        ("release.yml", workflow_text, ("prepare", "verify-source", "native-package", "musl-package", "android-package",
                                       "image-candidate", "native-package-smoke", "linux-profile-upgrade",
                                       "image-native-validation", "assemble-candidate", "seal-distributions",
                                       "hold-stable-candidate", "verify-publication-release", "publish-image",
                                       "publish-native", "publish-nightly-channel", "cleanup-nightlies")),
        ("nightly.yml", nightly_text, ("prepare", "verify-source")),
    ):
        text = supplied if supplied is not None else (
            ROOT / ".github" / "workflows" / filename
        ).read_text(encoding="utf-8")
        for job in jobs:
            body = re.search(
                rf"(?ms)^  {re.escape(job)}:\s*$\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)", text
            )
            checkouts = [] if body is None else list(re.finditer(
                r"(?ms)^      - name: [^\n]*\n        uses: actions/checkout@[^\n]*\n(?P<options>.*?)(?=^      - |\Z)",
                body.group("body"),
            ))
            own_checkouts = [
                checkout.group("options") for checkout in checkouts
                if not re.search(r"(?m)^\s+repository:", checkout.group("options"))
            ]
            if job == "linux-profile-upgrade":
                baseline = [options for options in own_checkouts if re.search(
                    r"(?m)^\s+path: \.ci/linux-upgrade-baseline\s*$", options)]
                if (len(baseline) != 1 or "ref: ${{ needs.prepare.outputs.desktop_baseline_source }}" not in baseline[0]
                        or "persist-credentials: false" not in baseline[0]):
                    errors.append("release.yml Linux profile baseline must be an immutable checkout without credentials")
                own_checkouts = [options for options in own_checkouts if options not in baseline]
            if not own_checkouts or any(
                not all(fragment in options for fragment in (
                    "ref: ${{ github.workflow_sha }}", "persist-credentials: false",
                )) for options in own_checkouts
            ):
                errors.append(f"{filename} {job} must check out trusted release-control code without persisted credentials")
    return errors


def check_release_input_preflight(workflow_text: str | None = None) -> list[str]:
    """Keep deterministic input checks on the common, fail-closed producer edge."""
    workflow = ROOT / ".github/workflows/release.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    release = load_workflow_yaml(text) or {}
    jobs = release.get("jobs", {})
    gate = jobs.get("verify-source", {})
    errors = []
    validator = release.get("env", {}).get("EMULEBB_RELEASE_VALIDATOR_REF", "")
    builder_prefix = "emulebb/emulebb-build/.github/workflows/"
    managed_launches = {name for name, job in jobs.items()
                        if job.get("uses", "").startswith(builder_prefix)}
    if managed_launches != RELEASE_BUILDER_LAUNCHES.keys():
        errors.append("Release must declare the exact managed Builder workflow launches")
    for name, (filename, argument) in RELEASE_BUILDER_LAUNCHES.items():
        job = jobs.get(name, {})
        if (not re.fullmatch(r"[0-9a-f]{40}", str(validator))
                or job.get("uses") != f"{builder_prefix}{filename}@{validator}"
                or job.get("with", {}).get(argument) != validator):
            errors.append(f"{name} must launch and check out the pinned release validator revision")
    if (gate.get("needs") != "prepare" or gate.get("if") or gate.get("continue-on-error")
            or gate.get("permissions") != {"contents": "read", "actions": "read"}):
        errors.append("Release input preflight must be unconditional and read-only after release preparation")
    producers = {
        "native-package": "${{ !inputs.android_api28_candidate && !inputs.android_profile_upgrade }}",
        "optional-macos-package": "${{ needs.prepare.outputs.platform_profile == 'windows-linux' }}",
        "musl-package": "${{ !inputs.android_api28_candidate && !inputs.android_profile_upgrade }}",
        "android-package": "${{ needs.prepare.outputs.android == 'true' }}",
        "android-apk-package": "${{ needs.prepare.outputs.android == 'true' }}",
    }
    for job, condition in producers.items():
        producer = jobs.get(job, {})
        if producer.get("needs") != ["prepare", "verify-source"] or producer.get("if") != condition:
            errors.append(f"{job} must require successful release input preflight")
    steps = gate.get("steps", [])
    checkout_refs = {
        step.get("with", {}).get("path"): step["with"]
        for step in steps if step.get("uses", "").startswith("actions/checkout@")
        and step.get("with", {}).get("repository")
    }
    repositories = {
        ".ci/emulebb-build": ("emulebb-build", "EMULEBB_BUILD_REF"),
        ".ci/emulebb-build-tests": ("emulebb-build-tests", "EMULEBB_BUILD_TESTS_REF"),
        ".ci/emulebb-tooling": ("emulebb-tooling", "EMULEBB_TOOLING_REF"),
        ".ci/emulebb-apk-builder": ("emulebb-build", "EMULEBB_APK_BUILD_REF"),
        ".ci/emulebb-apk-harness": ("emulebb-build-tests", "EMULEBB_APK_BUILD_TESTS_REF"),
        ".ci/emulebb-release-validator": ("emulebb-build", "EMULEBB_RELEASE_VALIDATOR_REF"),
    }
    expected_checkouts = {
        path: {"repository": f"emulebb/{repo}", "ref": f"${{{{ env.{pin} }}}}",
               "path": path, "persist-credentials": False}
        for path, (repo, pin) in repositories.items()
    }
    expected_checkouts[".ci/emulebb-release-validator"]["fetch-depth"] = 0
    if checkout_refs != expected_checkouts:
        errors.append("Release input preflight must check out the exact native and signed APK source roles")
    commands = [step.get("run", "") for step in steps]
    preflight = next((step for step in steps if "tools/check_release_preflight.py" in step.get("run", "")), {})
    media = [step for step in steps if "tools/check_release_access.py" in step.get("run", "")]
    fixtures = [step for step in steps if "tools/nightly_release.py verify-profile-upgrade-fixtures" in step.get("run", "")]
    documents = [step for step in steps if step.get("name") == "Download the release documents for page preflight"]
    appstream = [step for step in steps if step.get("name") == "Provide the AppStream validator for Stable preflight"]
    docs_condition = "!inputs.android_api28_candidate && needs.prepare.outputs.branch_diagnostic != 'true'"
    if (len(documents) != 1 or documents[0].get("if") != "${{ " + docs_condition + " }}"
            or not re.fullmatch(r"actions/download-artifact@[0-9a-f]{40}", documents[0].get("uses", ""))
            or documents[0].get("with") != {"name": "emulebb-rust-release-documents",
                                           "path": "${{ runner.temp }}/emulebb-rust-out/page-preflight"}
            or preflight not in steps or steps.index(documents[0]) >= steps.index(preflight)):
        errors.append("Release page preflight must use the immutable documents from this run before packaging")
    if (len(appstream) != 1 or appstream[0].get("if") != "${{ env.RELEASE_CHANNEL == 'stable' }}"
            or "sudo apt-get \"${apt_sources[@]}\" install -y --no-install-recommends appstream" not in appstream[0].get("run", "")
            or preflight not in steps or steps.index(appstream[0]) >= steps.index(preflight)):
        errors.append("Stable release input preflight must prepare the AppStream validator before packaging")
    if (len(fixtures) != 1 or fixtures[0].get("if") != "${{ env.RELEASE_CHANNEL == 'stable' }}"
            or not any(step.get("with", {}).get("path") == ".ci/emulebb-apk-builder"
                       for step in steps[:steps.index(fixtures[0])])
            or fixtures[0].get("env") != {
                "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
                "APK_BUILD_REF": "${{ needs.prepare.outputs.apk_build_ref }}",
                "DESKTOP_BASELINE": "${{ needs.prepare.outputs.desktop_baseline }}",
                "RELEASE_VERSION": "${{ needs.prepare.outputs.release_version }}",
            } or " ".join(fixtures[0].get("run", "").split()) !=
            'python -B tools/nightly_release.py verify-profile-upgrade-fixtures '
            '--builder-repo .ci/emulebb-apk-builder --builder-sha "$APK_BUILD_REF" '
            '--desktop-baseline "$DESKTOP_BASELINE" --candidate-version "$RELEASE_VERSION"'):
        errors.append("Stable must verify the published upgrade fixtures against the exact APK Builder before packaging")
    if (len(media) != 1 or media[0].get("if") != "${{ needs.prepare.outputs.loongarch_media_artifact_id != '' }}"
            or media[0].get("env") != {
                "GH_TOKEN": "${{ secrets.EMULEBB_LOONGARCH_MEDIA_READ_TOKEN || github.token }}",
                "MEDIA_RUN_ID": "${{ needs.prepare.outputs.loongarch_media_run_id }}",
                "MEDIA_ARTIFACT_ID": "${{ needs.prepare.outputs.loongarch_media_artifact_id }}",
                "MEDIA_ARTIFACT_DIGEST": "${{ needs.prepare.outputs.loongarch_media_artifact_digest }}",
                "ISO_SHA256": "${{ needs.prepare.outputs.loongarch_iso_sha256 }}",
                "CHECKSUMS_SHA256": "${{ needs.prepare.outputs.loongarch_checksums_sha256 }}",
            } or " ".join(media[0].get("run", "").split()) !=
            'python -B tools/check_release_access.py --loongarch-media '
            '"$MEDIA_RUN_ID" "$MEDIA_ARTIFACT_ID" "$MEDIA_ARTIFACT_DIGEST" '
            '--loongarch-selectors "$ISO_SHA256" "$CHECKSUMS_SHA256"'):
        errors.append("Release media access preflight must use the exact retained artifact and read secret")
    sequence = (
        "tools/check_release_access.py", "pip install -r tools/requirements-release-preflight.txt", "tools/check_rust_client_policy.py",
        "tools/nightly_release.py verify-profile-upgrade-fixtures",
        "tools/check_release_preflight.py", "tools/nightly_release.py verify-source",
    )
    actual = [marker for command in commands for marker in sequence if marker in command]
    conditional_steps = media + documents + appstream + fixtures
    if (actual != list(sequence) or any("continue-on-error" in step or ("if" in step and step not in conditional_steps)
                                       for step in steps)
            or any(fragment not in preflight.get("run", "") for fragment in (
                '--source-sha "$EXPECTED_SOURCE_SHA"', '--builder-repo .ci/emulebb-build --builder-sha "$EMULEBB_BUILD_REF"',
                '--harness-repo .ci/emulebb-build-tests --harness-sha "$EMULEBB_BUILD_TESTS_REF"',
                '--tooling-repo .ci/emulebb-tooling --tooling-sha "$EMULEBB_TOOLING_REF"',
                '--prepared-image "$EMULEBB_LINUX_PREPARED_IMAGE"',
                '--apk-builder-repo .ci/emulebb-apk-builder --apk-builder-sha "$APK_BUILD_REF"',
                '--apk-harness-repo .ci/emulebb-apk-harness --apk-harness-sha "$APK_HARNESS_REF"',
                '--validator-repo .ci/emulebb-release-validator --validator-sha "$EMULEBB_RELEASE_VALIDATOR_REF"',
                '--channel "$RELEASE_CHANNEL"',
            )) or preflight.get("env") != {
                "EXPECTED_SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}",
                "EMULEBB_WORKSPACE_ROOT": "${{ github.workspace }}",
                "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
                "APK_BUILD_REF": "${{ needs.prepare.outputs.apk_build_ref }}",
                "APK_HARNESS_REF": "${{ needs.prepare.outputs.apk_harness_ref }}",
                "RELEASE_VERSION": "${{ needs.prepare.outputs.release_version }}",
                "PLATFORM_PROFILE": "${{ needs.prepare.outputs.platform_profile }}",
                "DISTRIBUTIONS": "${{ needs.prepare.outputs.distributions }}",
                "PORT_MODE": "${{ needs.prepare.outputs.port_mode }}",
                "REPORT_GNU_ADMISSION": "${{ !inputs.android_api28_candidate && !inputs.android_profile_upgrade }}",
                "RELEASE_DOCS": "${{ (" + docs_condition + ") && format('{0}/emulebb-rust-out/page-preflight', runner.temp) || '' }}",
            }):
        errors.append("Release input preflight must verify policy and pinned inputs before waiting for source checks")
    return errors


def check_nightly_coordination(
    workflow_text: str | None = None,
    helper_text: str | None = None,
) -> list[str]:
    """Keep Nightly manual and require explicit publication from main."""

    workflow_path = ROOT / ".github" / "workflows" / "nightly.yml"
    workflow = (
        workflow_path.read_text(encoding="utf-8")
        if workflow_text is None
        else workflow_text
    )
    helper_path = ROOT / "tools" / "nightly_release.py"
    helper = helper_path.read_text(encoding="utf-8") if helper_text is None else helper_text
    required = {
        "actions: read": (workflow, "workflow-run read permission"),
        '--publish "${{ inputs.publish }}"': (
            workflow,
            "publication-aware metadata mode",
        ),
        'source_sha = git_output("rev-parse", "HEAD").lower()': (
            helper, "checked-out workflow revision selection",
        ),
        "refusing to republish existing nightly version": (
            helper,
            "existing-version publication rejection",
        ),
    }
    errors = [
        f"nightly coordination is missing {description}"
        for fragment, (source, description) in required.items()
        if fragment not in source
    ]
    nightly = load_workflow_yaml(workflow)
    triggers = nightly.get(True, nightly.get("on", {}))
    if not isinstance(triggers, dict) or set(triggers) != {"workflow_dispatch"}:
        errors.append("Nightly must run only on manual workflow_dispatch")
    concurrency = nightly.get("concurrency")
    group = concurrency.get("group") if isinstance(concurrency, dict) else None
    if (not isinstance(group, str) or concurrency.get("cancel-in-progress") is not False
            or not " ".join(group.split()).endswith(
                "|| inputs.publish && 'rust-nightly' || format('rust-nightly-build-{0}', github.sha) }}")):
        errors.append("Nightly build-only runs must have source-specific concurrency without cancelling active work")
    jobs = nightly.get("jobs", {})
    package = jobs.get("package", {})
    steps = jobs.get("prepare", {}).get("steps", [])
    main_guard = next((step for step in steps if step.get("name") == "Require main for Nightly publication"), {})
    dispatch = (triggers.get("workflow_dispatch") or {}) if isinstance(triggers, dict) else {}
    if (dispatch.get("inputs", {}).get("publish", {}).get("default") is not False
            or package.get("with", {}).get("publish") != "${{ inputs.publish }}"
            or main_guard.get("if") != "${{ inputs.publish }}"
            or '"$GITHUB_REF" != refs/heads/main' not in main_guard.get("run", "")):
        errors.append("Nightly publication must be explicitly requested on main")
    apk = jobs.get("android-api28-candidate", {})
    guard = next((step for step in steps
                  if step.get("name") == "Require an exclusively unpublished APK candidate request"), {})
    expected = "needs.prepare.outputs.should_build == 'true' && needs.verify-source.result == 'success'"
    # GitHub validates the full reusable job graph's ceiling before applying guards.
    caller_ceiling = {"contents": "write", "actions": "read", "packages": "write",
                      "attestations": "write", "id-token": "write"}
    if (jobs.get("package", {}).get("if") != f"${{{{ !inputs.android_api28_candidate && {expected} }}}}"
            or apk.get("if") != f"${{{{ inputs.android_api28_candidate && {expected} }}}}"
            or apk.get("needs") != ["prepare", "verify-source"] or apk.get("uses") != "./.github/workflows/release.yml"
            or apk.get("permissions") != caller_ceiling
            or apk.get("with") != {"release_version": "${{ needs.prepare.outputs.version }}",
                                  "source_ref": "${{ needs.prepare.outputs.sha }}", "channel": "nightly",
                                  "publish": False, "android_api28_candidate": True}
            or guard.get("if") != "${{ inputs.android_api28_candidate }}" or "continue-on-error" in guard
            or 'test "$CONFLICTING_MODE" = false' not in guard.get("run", "")
            or apk.get("secrets") != {key: f"${{{{ secrets.{key} }}}}" for key in (
                "EMULEBB_ANDROID_KEYSTORE_BASE64", "EMULEBB_ANDROID_KEY_ALIAS",
                "EMULEBB_ANDROID_KEYSTORE_PASSWORD", "EMULEBB_ANDROID_KEY_PASSWORD",
            )}):
        errors.append("Nightly API 28 APK qualification must use the isolated unpublished release call and exact reusable permission ceiling")
    return errors


def check_stable_tag_gate(workflow_text: str | None = None) -> list[str]:
    """Require opt-in, same-run approval before publication and every Stable write."""
    if workflow_text is None:
        workflow_text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    workflow = load_workflow_yaml(workflow_text) or {}
    events = workflow.get(True, {})
    option = events.get("workflow_dispatch", {}).get("inputs", {}).get("await_stable_tag", {})
    jobs = workflow.get("jobs", {})
    errors = []
    if (option.get("type") != "boolean" or option.get("default") is not False
            or "await_stable_tag" in events.get("workflow_call", {}).get("inputs", {})):
        errors.append("Stable tag wait must be an opt-in dispatch boolean")

    common = {
        "GH_TOKEN": "${{ secrets.GITHUB_TOKEN }}",
        "GITHUB_WORKFLOW_SHA": "${{ github.workflow_sha }}",
        "STABLE_TAG": "${{ inputs.publish_stable }}",
    }
    ports = next((step for step in jobs.get("prepare", {}).get("steps", []) if step.get("id") == "ports"), {})
    required = {
        **common, "SOURCE_SHA": "${{ steps.source.outputs.sha }}", "APPROVED_SOURCE": "${{ inputs.ref }}",
        "AWAIT_STABLE_TAG": "${{ inputs.await_stable_tag || false }}",
    }
    if (not required.items() <= ports.get("env", {}).items()
            or 'if [[ "$AWAIT_STABLE_TAG" == true ]]; then\n      python -I -B tools/stable_tag_gate.py absent\n    else'
            not in ports.get("run", "") or ports.get("continue-on-error", False)):
        errors.append("Stable preparation must require an absent tag only for the approval wait")

    sealed = {
        **common, "SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}",
        "CANDIDATE_SHA": "${{ needs.seal-distributions.outputs.candidate_sha256 }}",
    }
    hold = jobs.get("hold-stable-candidate", {})
    steps = hold.get("steps", [])
    if (hold.get("name") != "Hold the sealed Stable candidate for an approved tag"
            or hold.get("needs") != ["prepare", "seal-distributions"]
            or hold.get("permissions") != {"contents": "read"} or hold.get("runs-on") != "ubuntu-24.04"
            or hold.get("timeout-minutes") != 150 or hold.get("continue-on-error", False)
            or len(steps) != 2 or not steps[0].get("uses", "").startswith("actions/checkout@")
            or steps[0].get("with") != {"ref": "${{ github.workflow_sha }}", "persist-credentials": False}
            or steps[1] != {"name": "Wait for the bound Stable tag", "env": sealed,
                            "run": "python -I -B tools/stable_tag_gate.py await"}):
        errors.append("Stable hold must wait read-only for approval of the sealed manifest")

    # WHY: skipped dependencies are normal for other channels. A permissive OR
    # or always() on a publisher could silently admit a failed or skipped hold.
    publish = "${{ !cancelled() && needs.prepare.outputs.publish == 'true' && "
    assembled = "needs.prepare.result == 'success' && needs.assemble-candidate.result == 'success' && "
    distributions = (
        "((needs.prepare.outputs.distributions == 'true' && needs.seal-distributions.result == 'success') || "
        "(needs.prepare.outputs.distributions == 'false' && needs.seal-distributions.result == 'skipped')) }}"
    )
    conditions = {
        "hold-stable-candidate": (
            "${{ !cancelled() && inputs.await_stable_tag && github.event_name == 'workflow_dispatch' && "
            "github.ref == 'refs/heads/main' && needs.prepare.result == 'success' && "
            "needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.publish == 'true' && "
            "needs.prepare.outputs.platform_profile == 'full' && needs.seal-distributions.result == 'success' }}"
        ),
        "verify-publication-release": (
            publish + "((inputs.await_stable_tag && needs.hold-stable-candidate.result == 'success') || "
            "(!inputs.await_stable_tag && needs.hold-stable-candidate.result == 'skipped')) && "
            + assembled + distributions
        ),
        "publish-image": (
            publish + "needs.prepare.result == 'success' && needs.image-candidate.result == 'success' && "
            "needs.assemble-candidate.result == 'success' && needs.verify-publication-release.result == 'success' && "
            + distributions
        ),
        "publish-native": publish + assembled + "needs.publish-image.result == 'success' }}",
    }
    for name, expected in conditions.items():
        job = jobs.get(name, {})
        if " ".join(str(job.get("if", "")).split()) != expected or job.get("continue-on-error", False):
            errors.append(f"{name} must require successful Stable approval dependencies")

    if "hold-stable-candidate" not in jobs.get("verify-publication-release", {}).get("needs", []):
        errors.append("Publication readback must depend on the Stable hold")
    assembled_digest = (
        "${{ (needs.prepare.outputs.distributions == 'false' && needs.assemble-candidate.outputs.candidate_sha256) "
        "|| needs.seal-distributions.outputs.candidate_sha256 }}"
    )
    for name, boundaries in {
        "verify-publication-release": ("Verify source eligibility and existing release bytes",),
        "publish-image": ("Verify candidate bytes, preflight immutable tags and publish both variants",
                          "Attest the published Debian digest", "Attest the published Alpine digest"),
        "publish-native": ("Attest the exact native release candidate", "Upload immutable assets to a draft release",
                           "Finalize the verified release"),
    }.items():
        env = sealed if name != "publish-native" else {
            **sealed, "CANDIDATE_SHA": "${{ needs.publish-image.outputs.candidate_sha256 }}",
        }
        confirm = {
            "name": "Confirm the approved Stable candidate", "if": "${{ inputs.await_stable_tag }}",
            "env": env, "run": "python -I -B emulebb-rust/tools/stable_tag_gate.py confirm",
        }
        job = jobs.get(name, {})
        steps = job.get("steps", [])
        if name == "publish-native":
            if job.get("env", {}).get("VERIFIED_CANDIDATE_SHA") != env["CANDIDATE_SHA"]:
                errors.append("Native publication must use the image publisher's verified digest")
        else:
            digests = [step.get("env", {}).get("ASSEMBLED_CANDIDATE_SHA") for step in steps
                       if step.get("name") == boundaries[0]]
            if digests != [assembled_digest]:
                errors.append(f"{name} must use the sealed digest for Stable")
        for boundary in boundaries:
            indexes = [i for i, step in enumerate(steps) if step.get("name") == boundary]
            if len(indexes) != 1 or not indexes[0] or steps[indexes[0] - 1] != confirm:
                errors.append(f"{name} must confirm the approved candidate immediately before {boundary}")
    return errors


def check_release_image_promotion(workflow_text: str | None = None) -> list[str]:
    """Keep mutation in the tested, workflow-pinned publication helper."""
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8") if workflow_text is None else workflow_text
    errors: list[str] = []

    def job_body(name: str) -> str | None:
        match = re.search(
            rf"(?ms)^  {re.escape(name)}:\s*$\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)", text
        )
        return None if match is None else match.group("body")

    requirements = {
        "image-candidate": {
            "variant: [debian, alpine]": "both container variant builds",
            "package-emulebb-rust-image-ci": "canonical provenance-bearing OCI production",
            "--control-rust-repo": "trusted OCI reader",
            "name: emulebb-rust-image-archive-": "separate exact OCI archive retention",
        },
        "verify-publication-release": {
            "needs: [prepare, assemble-candidate, seal-distributions, hold-stable-candidate]": "preflight of the complete sealed candidate",
            "needs.prepare.outputs.publish == 'true'": "validated publication intent",
            "needs.prepare.outputs.distributions == 'true' && needs.seal-distributions.result == 'success'":
                "preflight of the required distribution seal",
            "needs.seal-distributions.outputs.candidate_sha256": "readback of the sealed manifest",
            "name: emulebb-rust-release-candidate": "final public candidate download",
            "release_publish.py release-assets": "readback against the verified candidate",
            '--verified-candidate-sha256 "$ASSEMBLED_CANDIDATE_SHA" --phase before-upload':
                "exact verified release readback before registry publication",
        },
        "publish-image": {
            "needs: [prepare, image-candidate, assemble-candidate, seal-distributions, verify-publication-release]":
                "complete-candidate-before-image-publication ordering",
            "needs.verify-publication-release.result == 'success'": "successful GitHub release readback before registry writes",
            "needs.prepare.outputs.distributions == 'true' && needs.seal-distributions.result == 'success'": "publication requires sealing for the selected distribution inventory",
            "needs.seal-distributions.outputs.candidate_sha256": "image publication binds the sealed release manifest",
            "needs.prepare.outputs.publish == 'true'": "validated publication intent",
            "name: emulebb-rust-release-candidate": "final public candidate download",
            "pattern: emulebb-rust-image-archive-*": "both tested OCI archives",
            "release_publish.py publish-images": "exact OCI archive import through the verified publication helper",
            "--assembled-candidate-sha256": "assembly-to-publication candidate binding",
            "--archives-dir": "actual OCI archive byte verification",
            "--harness-repo": "pinned OCI platform identity reader",
            "candidate_sha256:": "verified public candidate output",
            "debian_digest:": "verified Debian digest output",
            "alpine_digest:": "verified Alpine digest output",
            "subject-digest: ${{ steps.published.outputs.debian_digest }}": "Debian digest attestation",
            "subject-digest: ${{ steps.published.outputs.alpine_digest }}": "Alpine digest attestation",
            "push-to-registry: true": "registry provenance retention",
        },
        "publish-native": {
            "needs: [prepare, assemble-candidate, publish-image]": "candidate-and-image-before-release ordering",
            "group: rust-native-release-${{ needs.prepare.outputs.channel == 'stable' && 'stable' || needs.prepare.outputs.release_version }}":
                "serialization of stable Latest updates",
            "VERIFIED_CANDIDATE_SHA: ${{ needs.publish-image.outputs.candidate_sha256 }}": "image-publisher candidate binding",
            "needs.prepare.outputs.publish == 'true'": "validated publication intent",
            "release_publish.py release-assets": "verified draft asset preflight",
            "--phase before-upload": "existing draft byte comparison before upload",
            "id: draft-preflight": "verified draft recovery preflight output",
            "if: steps.draft-preflight.outputs.published_release_id == '' && steps.draft-preflight.outputs.complete_draft_id == ''":
                "skip upload for a fully verified public release or draft",
            "name: Finalize the verified release\n        if: steps.draft-preflight.outputs.published_release_id == ''":
                "skip publication changes after exact public release readback",
            "RELEASE_ID: ${{ steps.draft-preflight.outputs.complete_draft_id || steps.draft-release.outputs.id }}": "finalize the same verified release ID",
            "--phase after-upload --release-id": "complete uploaded byte comparison before finalization",
            "id: draft-release": "draft release output",
            "draft: true": "draft-first release creation",
            "prerelease: ${{ steps.draft-preflight.outputs.prerelease == 'true' }}": "verified candidate release channel",
            "overwrite_files: false": "write-once release assets",
            "RELEASE_ID: ${{ steps.verified-draft.outputs.verified_release_id }}": "uploaded-byte verified release ID",
            "MAKE_LATEST: ${{ steps.verified-draft.outputs.make_latest }}": "verified Latest selection",
            "gh api --method PATCH": "explicit release finalization",
            "-F draft=false": "draft finalization after asset upload",
            '-f "make_latest=$MAKE_LATEST"': "Latest selection in the verified finalization request",
        },
        "publish-nightly-channel": {
            "needs: [prepare, publish-image, publish-native]": "release-before-channel ordering",
            "inputs.channel == 'nightly'": "nightly-only channel gate",
            "release_publish.py promote-nightly": "bound-digest floating-channel promotion",
            "needs.publish-image.outputs.debian_digest": "verified Debian channel input",
            "needs.publish-image.outputs.alpine_digest": "verified Alpine channel input",
        },
        "cleanup-nightlies": {
            "needs: [publish-native, publish-nightly-channel]": "publication-before-cleanup ordering",
            "always()": "post-publication cleanup evaluation",
            "continue-on-error: true": "non-fatal retention cleanup",
            "nightly_release.py prune --keep 14": "bounded nightly retention",
        },
    }
    for job, required in requirements.items():
        body = job_body(job)
        if body is None:
            errors.append(f".github/workflows/release.yml is missing the {job} job")
            continue
        errors.extend(f".github/workflows/release.yml {job} is missing {description}"
                      for fragment, description in required.items() if fragment not in body)
        if job in {"publish-image", "publish-nightly-channel"}:
            installer = re.search(r"regclient/actions/regctl-installer@([^\s#]+)", body)
            if installer is None or not action_ref_is_immutable(installer.group(1)):
                errors.append(f".github/workflows/release.yml {job} must pin the registry installer by full commit SHA")
            if "release: v0.11.6" not in body:
                errors.append(f".github/workflows/release.yml {job} must pin the registry client release")
            if re.search(r"\bregctl\s+image\s+(?:copy|import)\b", body):
                errors.append(f".github/workflows/release.yml {job} bypasses the tested publication helper")
        if job in {"publish-image", "publish-native"} and re.search(r"(?m)^    strategy:", body):
            errors.append(f".github/workflows/release.yml {job} must use one publisher for the complete candidate")
        if job == "publish-image":
            for fragment, description in {
                "package-emulebb-rust-image-ci": "rebuilds the image after validation",
                "docker/setup-buildx-action": "sets up an unnecessary publishing rebuild",
                "pattern: emulebb-rust-package-*": "downloads native inputs instead of the tested image",
            }.items():
                if fragment in body:
                    errors.append(f".github/workflows/release.yml publish-image {description}")
        if job == "publish-native":
            before, upload, after, finalize = (
                body.find("--phase before-upload"), body.find("uses: softprops/action-gh-release@"),
                body.find("--phase after-upload"), body.find("gh api --method PATCH"),
            )
            if min(before, upload, after, finalize) >= 0 and not before < upload < after < finalize:
                errors.append(".github/workflows/release.yml must verify draft bytes before upload and before finalization")
            if re.search(r"(?m)^\s*cp\s", body):
                errors.append(".github/workflows/release.yml must not add public files after candidate assembly")
    return errors


def check_release_image_security(
    workflow_text: str | None = None,
    dockerfile_text: str | None = None,
    dependabot_text: str | None = None,
    alpine_text: str | None = None,
) -> list[str]:
    """Require both native image CPUs through the pinned shared security owner."""
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8") if workflow_text is None else workflow_text
    errors: list[str] = []

    def job_body(name: str) -> str:
        match = re.search(
            rf"(?ms)^  {re.escape(name)}:\s*$\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)", text
        )
        return "" if match is None else match.group("body")

    oci_checkout = "ref: ${{ env.EMULEBB_OCI_BUILD_REF }}"
    image_build = job_body("image-candidate")
    if oci_checkout not in image_build or '--package-builder-sha "$EMULEBB_BUILD_REF"' not in image_build:
        errors.append(".github/workflows/release.yml must bind the OCI producer and native package Builder separately")
    native = job_body("image-native-validation")
    required = {
        "variant: [debian, alpine]": "both image variants",
        "architecture: [amd64, arm64]": "both image CPUs",
        "architecture: amd64, runner: ubuntu-24.04}": "native AMD64 runner",
        "architecture: arm64, runner: ubuntu-24.04-arm}": "native ARM64 runner",
        "validate-emulebb-rust-image-ci": "pinned native SPDX JSON and high and critical vulnerability gate",
        "--architecture ${{ matrix.architecture }}": "explicit native CPU selection",
        "--control-rust-repo": "trusted OCI control code",
        oci_checkout: "pinned OCI security owner checkout",
        "name: emulebb-rust-image-native-proof-": "retained native image evidence",
    }
    errors.extend(f".github/workflows/release.yml image-native-validation is missing {description}"
                  for fragment, description in required.items() if fragment not in native)
    if "setup-qemu-action" in native:
        errors.append(".github/workflows/release.yml image-native-validation must not install CPU emulation")
    oci_ref = re.search(r"(?m)^  EMULEBB_OCI_BUILD_REF:\s*([^\s]+)\s*$", text)
    package_ref = re.search(r"(?m)^  EMULEBB_BUILD_REF:\s*([^\s]+)\s*$", text)
    if oci_ref is None or not action_ref_is_immutable(oci_ref.group(1)):
        errors.append(".github/workflows/release.yml must pin the image security owner by full commit SHA")
    elif package_ref is None or package_ref.group(1) != oci_ref.group(1):
        errors.append(".github/workflows/release.yml must use the same Builder revision for OCI and native packages")
    musl = job_body("musl-package")
    for fragment, description in {
        "architecture: amd64, slug: linux-x64-musl, runner: ubuntu-24.04}": "native AMD64 musl producer",
        "architecture: arm64, slug: linux-arm64-musl, runner: ubuntu-24.04-arm}": "native ARM64 musl producer",
        "--test-scope full --smoke": "full native musl workspace and lifecycle tests",
        "--smoke-report-path": "explicit musl lifecycle receipt",
    }.items():
        if fragment not in musl:
            errors.append(f".github/workflows/release.yml musl-package is missing {description}")
    assemble = job_body("assemble-candidate")
    if oci_checkout not in assemble or "working-directory: emulebb-oci-build" not in assemble:
        errors.append(".github/workflows/release.yml must assemble image evidence with the pinned OCI Builder")
    for fragment in ("assemble-emulebb-rust-image-evidence-ci",
                     "pattern: emulebb-rust-image-native-proof-debian-*",
                     "pattern: emulebb-rust-image-native-proof-alpine-*"):
        if fragment not in assemble:
            errors.append(".github/workflows/release.yml must carry both native image security sets through candidate assembly")
    if "name: emulebb-rust-release-candidate" not in job_body("publish-native"):
        errors.append(".github/workflows/release.yml must publish the assembled image security evidence")
    positions = [assemble.find(fragment) for fragment in (
        "assemble-emulebb-rust-image-evidence-ci", "name: emulebb-rust-release-documents",
        "assemble-emulebb-rust-release-ci", "release_publish.py candidate-manifest",
    )]
    if min(positions) < 0 or not max(positions[:2]) < positions[2] < positions[3]:
        errors.append(".github/workflows/release.yml must checksum the final evidence and documentation before writing the candidate")
    for supplied, filename, pattern, label in (
        (dockerfile_text, "Dockerfile", r"ghcr\.io/linuxserver/baseimage-debian:trixie", "Debian 13 (Trixie)"),
        (alpine_text, "Dockerfile.alpine", r"ghcr\.io/linuxserver/baseimage-alpine:3\.25", "Alpine 3.25"),
    ):
        recipe = supplied if supplied is not None else (ROOT / "packaging/docker" / filename).read_text(encoding="utf-8")
        if not re.search(rf"(?m)^FROM\s+{pattern}@sha256:[0-9a-f]{{64}}\s*$", recipe):
            errors.append(f"packaging/docker/{filename} must pin the LinuxServer {label} GHCR base by digest")
    dependabot = dependabot_text if dependabot_text is not None else (
        ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    if not re.search(r"(?ms)- package-ecosystem:\s*docker\s+directory:\s*/packaging/docker\b", dependabot):
        errors.append(".github/dependabot.yml must monitor the packaging/docker base images")
    return errors


def check_container_health_contract(
    routes_text: str | None = None,
    dockerfile_text: str | None = None,
    probe_text: str | None = None,
) -> list[str]:
    """Keep the image readiness probe minimal, unauthenticated, and bounded."""

    routes = ROOT / "crates" / "emulebb-rest" / "src" / "routes.rs"
    routes_source = routes.read_text(encoding="utf-8") if routes_text is None else routes_text
    dockerfile = ROOT / "packaging" / "docker" / "Dockerfile"
    dockerfile_source = (
        dockerfile.read_text(encoding="utf-8")
        if dockerfile_text is None
        else dockerfile_text
    )
    probe = ROOT / "packaging" / "docker" / "root" / "usr" / "local" / "bin" / "emulebb-rust-healthcheck"
    probe_source = probe.read_text(encoding="utf-8") if probe_text is None else probe_text
    required = {
        '.route("/healthz", get(health))': (routes_source, "unauthenticated health route"),
        "api_router.merge(health_router)": (routes_source, "health route outside API-key middleware"),
        "StatusCode::NO_CONTENT": (routes_source, "ready response"),
        "StatusCode::SERVICE_UNAVAILABLE": (routes_source, "shutdown response"),
        "HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3":
            (dockerfile_source, "bounded Docker healthcheck"),
        'CMD ["/usr/local/bin/emulebb-rust-healthcheck"]':
            (dockerfile_source, "exec-form healthcheck command"),
        ".emulebb-rest-listener.json": (probe_source, "runtime listener receipt"),
        '/dev/tcp/"$host"/"$port"': (probe_source, "receipt-selected listener probe"),
        '"x-emulebb-instance"': (routes_source, "listener instance response identity"),
        'test("^[0-9a-f]{32}$")': (probe_source, "bounded receipt identity"),
        ".probePort >= 1 and .probePort <= 65535": (probe_source, "bounded listener port"),
        '[[ $actual_instance == "$expected_instance" ]]': (probe_source, "stale receipt refusal"),
        "GET /healthz HTTP/1.1": (probe_source, "health endpoint request"),
        "HTTP/1.1 204 No Content": (probe_source, "strict ready-status check"),
    }
    return [
        f"container health contract is missing {description}"
        for fragment, (source, description) in required.items()
        if fragment not in source
    ]


def check_release_build_identity(workflow_text: str | None = None) -> list[str]:
    """Require one validated release identity to feed every build stage."""

    workflow = ROOT / ".github" / "workflows" / "release.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    required = {
        "RELEASE_CHANNEL: ${{ inputs.channel ||": "derived release channel",
        "name: Prepare release identity": "release identity preparation job",
        "source_sha: ${{ steps.source.outputs.sha }}": "resolved source output",
        "release_version: ${{ steps.identity.outputs.version }}": "prepared version output",
        "release_title: ${{ steps.identity.outputs.title }}": "prepared display title output",
        "release_publish.py workflow-identity": "Cargo-backed release mode and version validation",
        "RELEASE_VERSION: ${{ needs.prepare.outputs.release_version }}":
            "prepared version propagation",
        "EMULEBB_RELEASE_VERSION: ${{ env.RELEASE_VERSION }}": "runtime distribution version",
        "EMULEBB_RELEASE_CHANNEL: ${{ env.RELEASE_CHANNEL }}": "runtime release channel",
        "EMULEBB_SOURCE_REVISION: ${{ needs.prepare.outputs.source_sha }}":
            "runtime source revision",
        '--body-output "$RUNNER_TEMP/emulebb-rust-release-body.md"': "candidate-verified release body",
        "body_path: ${{ runner.temp }}/emulebb-rust-release-body.md": "standalone GitHub release body",
        "tag_name: rust-v${{ env.RELEASE_VERSION }}": "immutable release tag convention",
        "name: ${{ needs.prepare.outputs.release_title }}": "prepared display title propagation",
    }
    errors = [
        f".github/workflows/release.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    if "RELEASE_VERSION: ${{ inputs.release_version ||" in text:
        errors.append(
            ".github/workflows/release.yml must not use a hardcoded release-version fallback"
        )
    return errors


# Native gateway providers, OS facilities and the application host own these
# interfaces. Their build scripts and any new binaries are still Rust-only.
NATIVE_LIBRARIES = {
    "emulebb-android",  # JNI application host
    "emulebb-core",  # resource and disk discovery
    "emulebb-ed2k",  # filesystem, sockets, routes and Windows strings
    "emulebb-kad-net",  # socket options
    "emulebb-kad-proto",  # Windows string conversion
    "emulebb-miniupnpc",
    "emulebb-miniupnpc-sys",
    "emulebb-pcpnatpmp",
    "emulebb-pcpnatpmp-sys",
    "emulebb-rest",  # process accounting
}


def requires_unsafe_guard(rel: str) -> bool:
    """Default new production crate roots to the compiler's unsafe-code ban."""
    path = PurePosixPath(rel.replace("\\", "/"))
    if len(path.parts) < 3 or path.parts[0] != "crates":
        return False
    match path.parts[2:]:
        case ("src", "lib.rs"):
            return path.parts[1] not in NATIVE_LIBRARIES
        case ("build.rs",) | ("src", "main.rs") | ("src", "bin", _, "main.rs"):
            return True
        case ("src", "bin", name):
            return name.endswith(".rs")
        case _:
            return False


def check_lint_suppressions() -> list[str]:
    """Verify crate root safety and reject broad Rust and Clippy suppressions."""
    errors = []
    for rel in tracked_files("*.rs"):
        text = (ROOT / rel).read_text(encoding="utf-8")
        if requires_unsafe_guard(rel) and not text.startswith("#![forbid(unsafe_code)]\n"):
            errors.append(f"{rel} must start with #![forbid(unsafe_code)]")
        if contains_permanent_lint_allow(text):
            errors.append(
                f"{rel.replace('\\', '/')} uses a permanent broad lint allow; "
                "use a scoped #[expect(..., reason = ...)] or fix the warning"
            )
    return errors


def contains_permanent_lint_allow(text: str) -> bool:
    """Match direct and conditional broad lint allows inside one attribute."""
    suppression = re.compile(
        r"#\s*!?\s*\[[^\]]*\ballow\s*\(\s*"
        r"(?:clippy::|dead_code\b|unused(?:_\w+)?\b)"
    )
    return suppression.search(text) is not None


def toolchain_versions_match(channel: str, rust_version: str, bsd_package: str) -> bool:
    """Keep Cargo's minimum aligned with the oldest supported native compiler."""
    if not all(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", pin) for pin in (channel, bsd_package)):
        return False
    return (bsd_package.rsplit(".", 1)[0] == rust_version
            and tuple(map(int, channel.split("."))) >= tuple(map(int, bsd_package.split("."))))


def check_release_android_packages(workflow_text: str | None = None) -> list[str]:
    """Require source-bound Android packages for both full release channels."""
    text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8") \
        if workflow_text is None else workflow_text
    workflow = load_workflow_yaml(text)
    jobs = workflow.get("jobs", {})
    android = jobs.get("android-package", {})
    assemble = jobs.get("assemble-candidate", {})
    errors = []
    android_required = "${{ needs.prepare.outputs.android == 'true' }}"
    if android.get("if") != android_required:
        errors.append("Android developer packaging must follow the validated Android inventory")
    if android.get("needs") != ["prepare", "verify-source"]:
        errors.append("Android developer packaging must require exact-source qualification")
    if android.get("strategy", {}).get("matrix") != {"abi": ["arm64-v8a", "x86_64"]}:
        errors.append("Android developer packaging must cover exactly both declared ABIs")
    steps = android.get("steps", [])
    commands = [step for step in steps if "package-rust-android-ci" in step.get("run", "")]
    if len(commands) != 1:
        errors.append("Android developer packaging must use the single shared packaging owner")
    else:
        command = commands[0]
        for fragment in ("--abi ${{ matrix.abi }}", '--release-version "$RELEASE_VERSION"',
                         '--channel "$RELEASE_CHANNEL"', '--expected-source-sha "$EXPECTED_SOURCE_SHA"'):
            if fragment not in command["run"]:
                errors.append(f"Android developer packaging is missing {fragment}")
        if command.get("env", {}).get("EXPECTED_SOURCE_SHA") != "${{ needs.prepare.outputs.source_sha }}":
            errors.append("Android developer packaging must bind the qualified source SHA")
    if "continue-on-error" in android:
        errors.append("Android developer packaging must not waive failures")
    if any("continue-on-error" in step for step in steps):
        errors.append("Android developer packaging steps must not waive failures")
    shell_authority = "${{ needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.apk_build_ref || env.EMULEBB_BUILD_REF }}"
    if not any(step.get("with", {}).get("path") == ".ci/emulebb-build"
               and step["with"].get("ref") == shell_authority for step in steps):
        errors.append("Android shell packaging must preserve the selected channel's Builder authority")
    expected_needs = ["prepare", "native-package-smoke", "musl-package", "linux-profile-upgrade", "native-nas-package", "image-native-validation", "android-package",
                      "android-apk-package", "android-apk-admission", "android-apk-qualification", "android-apk-profile-upgrade"]
    if assemble.get("needs") != expected_needs:
        errors.append("Candidate assembly must retain every native/image/Android prerequisite")
    expected_condition = """${{ !cancelled() && !inputs.android_api28_candidate && needs.prepare.result == 'success' &&
        needs.prepare.outputs.branch_diagnostic != 'true' &&
        needs.native-package-smoke.result == 'success' && needs.musl-package.result == 'success' &&
        (needs.prepare.outputs.channel != 'stable' || needs.linux-profile-upgrade.result == 'success') &&
        (needs.prepare.outputs.channel != 'stable' || needs.native-nas-package.result == 'success') &&
        needs.image-native-validation.result == 'success' &&
        (needs.android-package.result == 'success' ||
         (needs.prepare.outputs.android == 'false' && needs.android-package.result == 'skipped')) &&
        (needs.android-apk-package.result == 'success' ||
         (needs.prepare.outputs.android == 'false' && needs.android-apk-package.result == 'skipped')) &&
        (needs.android-apk-admission.result == 'success' ||
         (needs.prepare.outputs.android == 'false' && needs.android-apk-admission.result == 'skipped')) &&
        (needs.android-apk-qualification.result == 'success' ||
         (needs.prepare.outputs.android == 'false' && needs.android-apk-qualification.result == 'skipped')) &&
        (needs.android-apk-profile-upgrade.result == 'success' ||
         (needs.prepare.outputs.channel != 'stable' && needs.android-apk-profile-upgrade.result == 'skipped')) }}"""
    if " ".join(assemble.get("if", "").split()) != " ".join(expected_condition.split()):
        errors.append("Candidate assembly must require its release proofs and exclude branch diagnostics")
    downloads = [step for step in assemble.get("steps", [])
                 if step.get("with", {}).get("pattern") == "emulebb-rust-android-developer-payload-*"]
    if len(downloads) != 1 or downloads[0].get("if") != android_required:
        errors.append("Candidate assembly must download Android developer bundles for the validated Android inventory")
    authorities = workflow.get("env", {})
    for key in ("EMULEBB_RELEASE_VALIDATOR_REF", "EMULEBB_APK_BUILD_REF", "EMULEBB_APK_BUILD_TESTS_REF"):
        if re.fullmatch(r"[0-9a-f]{40}", str(authorities.get(key, ""))) is None:
            errors.append(f"APK release requires explicit immutable {key}")
    if authorities.get("EMULEBB_APK_UNIVERSAL_API28") != (
            "${{ (inputs.channel == 'nightly' || inputs.stable_rehearsal || inputs.publish_stable) && 'true' || 'false' }}"):
        errors.append("Candidate readers must require the API 28 APK contract for Nightly and stable")
    if re.fullmatch(r"[0-9a-f]{64}", str(authorities.get("EMULEBB_ANDROID_SIGNER_SHA256", ""))) is None:
        errors.append("APK release requires explicit trusted signer identity")
    package = jobs.get("android-apk-package", {})
    admission = jobs.get("android-apk-admission", {})
    qualify = jobs.get("android-apk-qualification", {})
    if package.get("needs") != ["prepare", "verify-source"]:
        errors.append("Signed APK packaging must require exact-source qualification")
    if (admission.get("needs") != ["prepare", "android-apk-package", "android-package"]
            or admission.get("permissions") != {"contents": "read"}):
        errors.append("APK admission must require the signed payload and native peer with read-only access")
    if "secrets." in json.dumps(admission):
        errors.append("APK admission must not receive secrets")
    admission_steps = admission.get("steps", [])
    checkout_refs = {
        step.get("with", {}).get("path"): step["with"]
        for step in admission_steps if step.get("uses", "").startswith("actions/checkout@") and "with" in step
    }
    if checkout_refs != {
        ".ci/release-control": {"ref": "${{ github.workflow_sha }}", "path": ".ci/release-control", "persist-credentials": False},
        ".ci/emulebb-build-tests": {"repository": "emulebb/emulebb-build-tests", "ref": "${{ env.EMULEBB_APK_BUILD_TESTS_REF }}",
                                    "path": ".ci/emulebb-build-tests", "persist-credentials": False},
    }:
        errors.append("APK admission must use the exact clean release-control and pinned runtime Harness checkouts")
    if qualify.get("needs") != ["prepare", "android-apk-package", "android-apk-admission", "android-package"]:
        errors.append("APK runtime qualification must require admission of the same signed APK and source-matched CLI")
    if package.get("outputs") != {
        "manifest_sha256": "${{ steps.apk.outputs.manifest_sha256 }}", "apk_sha256": "${{ steps.apk.outputs.apk_sha256 }}",
        "producer_attempt": "${{ steps.apk.outputs.producer_attempt }}", "artifact_id": "${{ steps.payload.outputs.artifact-id }}",
    }:
        errors.append("Signed APK producer must expose exact package digests, upload ID and producing attempt")
    uploads = [step.get("with", {}) for step in package.get("steps", [])
               if step.get("id") == "payload" and step.get("uses", "").startswith("actions/upload-artifact@")]
    outputs = ("apk_path", "arm64_v8a_apk_path", "armeabi_v7a_apk_path", "x86_64_apk_path",
               "manifest_path", "sbom_path")
    if (len(uploads) != 1 or uploads[0].get("if-no-files-found") != "error"
            or str(uploads[0].get("path", "")).splitlines() != ["${{ steps.apk.outputs." + key + " }}" for key in outputs]):
        errors.append("Signed APK upload must contain the universal APK, three standalones, manifest and SBOM")
    api28_assemble = jobs.get("assemble-android-api28-candidate", {})
    for name in ("prepare", "verify-source", "android-package", "android-apk-package", "android-apk-admission",
                 "android-apk-qualification", "assemble-android-api28-candidate"):
        # A job's explicit permissions replace the workflow defaults.
        permissions = jobs.get(name, {}).get("permissions", workflow.get("permissions"))
        if permissions not in ({"contents": "read"}, {"contents": "read", "actions": "read"}):
            errors.append(f"API 28 release job {name} must have only read-only contents and optional actions access")
    for job in (admission, qualify, assemble, api28_assemble):
        downloads = [step.get("with", {}) for step in job.get("steps", [])
                     if step.get("uses", "").startswith("actions/download-artifact@")]
        exact = "${{ needs.android-apk-package.outputs.artifact_id }}"
        if sum(step.get("artifact-ids") == exact and step.get("merge-multiple") is True
               and not {"name", "pattern", "github-token", "repository", "run-id"} & set(step) for step in downloads) != 1:
            errors.append("APK admission, runtime and assembly must each download the single exact producer artifact ID")
    admission_peers = [step for step in admission_steps if step.get("with", {}).get("name") ==
                       "emulebb-rust-android-developer-payload-x86_64"]
    if (len(admission_peers) != 1 or admission_peers[0].get("if") or not
            admission_peers[0].get("uses", "").startswith("actions/download-artifact@")
            or admission_peers[0]["with"] != {
                "name": "emulebb-rust-android-developer-payload-x86_64",
                "path": "${{ runner.temp }}/emulebb-rust-out/peer-input",
            }):
        errors.append("APK admission must download the exact same-run x86_64 peer before emulator fan-out")
    admission_commands = [step for step in admission_steps if "tools/check_release_apk.py" in step.get("run", "")]
    expected_admission_env = {
        "PEER_PAYLOAD": "${{ runner.temp }}/emulebb-rust-out/peer-input",
        "APK_MANIFEST_SHA256": "${{ needs.android-apk-package.outputs.manifest_sha256 }}",
        "APK_SHA256": "${{ needs.android-apk-package.outputs.apk_sha256 }}",
        "APK_PRODUCER_ATTEMPT": "${{ needs.android-apk-package.outputs.producer_attempt }}",
        "EXPECTED_SOURCE_SHA": "${{ needs.prepare.outputs.source_sha }}",
        "RELEASE_VERSION": "${{ needs.prepare.outputs.release_version }}",
        "EMULEBB_ANDROID_VERSION_CODE": "${{ needs.prepare.outputs.apk_version_code }}",
        "APK_BUILD_REF": "${{ needs.prepare.outputs.apk_build_ref }}",
        "APK_HARNESS_REF": "${{ needs.prepare.outputs.apk_harness_ref }}",
        "PEER_BUILD_REF": shell_authority,
    }
    if (len(admission_commands) != 1 or admission_commands[0].get("if")
            or any(admission_commands[0].get("env", {}).get(name) != value for name, value in expected_admission_env.items())):
        errors.append("APK admission must verify independent producer and prepared release inputs")
    if qualify.get("strategy", {}).get("matrix") != {"image": [f"apk{api}" for api in range(28, 38)]}:
        errors.append("APK runtime qualification must cover exactly APIs 28–37")
    authorities_step = next((step for step in jobs.get("prepare", {}).get("steps", []) if step.get("id") == "apk-authority"), {})
    prepared = jobs.get("prepare", {}).get("outputs", {})
    if (authorities_step.get("env") != {
        "APK_BUILD_REF": "${{ env.EMULEBB_APK_BUILD_REF }}",
        "APK_HARNESS_REF": "${{ env.EMULEBB_APK_BUILD_TESTS_REF }}",
    } or prepared.get("apk_build_ref") != "${{ steps.apk-authority.outputs.build_ref }}"
            or prepared.get("apk_harness_ref") != "${{ steps.apk-authority.outputs.harness_ref }}"
            or "continue-on-error" in authorities_step or "if" in authorities_step
            or '''printf 'build_ref=%s\\nharness_ref=%s\\n' "$APK_BUILD_REF" "$APK_HARNESS_REF" >> "$GITHUB_OUTPUT"'''
            not in authorities_step.get("run", "")):
        errors.append("APK sources must use the same exact pins for ordinary Nightly and the standalone diagnostic")
    guard = next((step for step in jobs.get("prepare", {}).get("steps", [])
                  if step.get("name") == "Scope API 28 APK qualification to unpublished manual Nightly runs"), {})
    if (guard.get("if") != "${{ inputs.android_api28_candidate }}" or "continue-on-error" in guard
            or guard.get("env") != {"CONFLICTING_MODE": "${{ inputs.publish || inputs.rehearse_optional_distributions || false }}"}
            or any(fragment not in guard.get("run", "") for fragment in (
                'test "$GITHUB_EVENT_NAME" = workflow_dispatch', 'test "$GITHUB_REF_TYPE" = branch',
                'test "$RELEASE_CHANNEL" = nightly', 'test "$RELEASE_PLATFORM_PROFILE" = full',
                'test "$CONFLICTING_MODE" = false',
            ))):
        errors.append("The reusable release must refuse API 28 qualification outside an unpublished manual Nightly")
    api28_steps = api28_assemble.get("steps", [])
    if (api28_assemble.get("if") != "${{ inputs.android_api28_candidate }}"
            or api28_assemble.get("needs") != ["prepare", "android-apk-package", "android-apk-admission", "android-apk-qualification"]
            or api28_assemble.get("permissions") != {"contents": "read"}
            or "continue-on-error" in api28_assemble
            or any("continue-on-error" in step for step in api28_steps)
            or any("assemble-android-api28-candidate" in job.get("needs", ()) for job in jobs.values())
            or not any("assemble-rust-android-apk-evidence-ci --universal-api28" in step.get("run", "") for step in api28_steps)
            or not any(step.get("with", {}).get("name") == "emulebb-rust-android-api28-candidate"
                       and step["with"].get("if-no-files-found") == "error" for step in api28_steps)):
        errors.append("Unpublished Android assembly must retain only its own exact signed APK and complete guest evidence")
    peer_downloads = [step for step in qualify.get("steps", []) if step.get("with", {}).get("name") ==
                      "emulebb-rust-android-developer-payload-x86_64"]
    if len(peer_downloads) != 1 or peer_downloads[0].get("if") != "${{ !contains(fromJSON('[\"apk28\",\"apk29\",\"apk30\"]'), matrix.image) }}":
        errors.append("Only modern APK guests may consume the same-source x86_64 peer")
    profile_upgrade = jobs.get("android-apk-profile-upgrade", {})
    for job, condition in ((package, android_required), (admission, android_required),
                           (qualify, "${{ needs.prepare.outputs.android == 'true' && !inputs.android_profile_upgrade }}"),
                           (profile_upgrade, "${{ needs.prepare.outputs.android == 'true' && (inputs.android_profile_upgrade || needs.prepare.outputs.channel == 'stable') }}")):
        if job.get("if") != condition or "continue-on-error" in job:
            errors.append("APK jobs must follow validated Android inventory without failure waivers")
        if any("continue-on-error" in step for step in job.get("steps", [])):
            errors.append("APK steps must not waive failures")
    for job, command, fragments in (
        (profile_upgrade, "qualify-rust-android-apk-ci --image apk34 --universal-api28 --profile-upgrade", (
            '--apk-manifest-sha256 "$APK_MANIFEST_SHA256" --apk-source-sha "$EXPECTED_SOURCE_SHA"',
            '--expected-cert-sha256 "$EMULEBB_ANDROID_SIGNER_SHA256" --apk-version-code "$EMULEBB_ANDROID_VERSION_CODE"',
            '--apk-build-ref "$APK_BUILD_REF" --apk-harness-ref "$APK_HARNESS_REF"',
        )),
        (package, "package-rust-android-apk-ci", ('--expected-source-sha "$EXPECTED_SOURCE_SHA"',
            '--expected-cert-sha256 "$EMULEBB_ANDROID_SIGNER_SHA256"',
            '--version-code "$EMULEBB_ANDROID_VERSION_CODE"', '--channel "$RELEASE_CHANNEL"',
            '"$GITHUB_OUTPUT" --universal-api28',
            'printf \'producer_attempt=%s\\n\' "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"')),
        (admission, "tools/check_release_apk.py", ('--source-sha "$EXPECTED_SOURCE_SHA"',
            '--payload "$APK_PAYLOAD"', '--harness-repo .ci/emulebb-build-tests',
            '--peer-payload "$PEER_PAYLOAD" --peer-builder-sha "$PEER_BUILD_REF"',
            '--harness-sha "$APK_HARNESS_REF"', '--signer-sha256 "$EMULEBB_ANDROID_SIGNER_SHA256"',
            '--builder-sha "$APK_BUILD_REF"', '--tooling-sha "$EMULEBB_TOOLING_REF"',
            '--miniupnp-sha "$MINIUPNP_REF"', '--pcpnatpmp-sha "$PCPNATPMP_REF"',
            '--manifest-sha256 "$APK_MANIFEST_SHA256"', '--apk-sha256 "$APK_SHA256"',
            '--version-code "$EMULEBB_ANDROID_VERSION_CODE"', '--release-version "$RELEASE_VERSION"',
            '--producer-attempt "$APK_PRODUCER_ATTEMPT"',
            '--channel "$RELEASE_CHANNEL" --universal-api28')),
        (qualify, "qualify-rust-android-apk-ci", ('--apk-source-sha "$EXPECTED_SOURCE_SHA"',
            '--apk-manifest-sha256 "$APK_MANIFEST_SHA256"',
            '--expected-cert-sha256 "$EMULEBB_ANDROID_SIGNER_SHA256"',
            '--apk-version-code "$EMULEBB_ANDROID_VERSION_CODE"',
            '--apk-build-ref "$APK_BUILD_REF"', '--apk-harness-ref "$APK_HARNESS_REF"',
            'options=(--universal-api28)',
            'options+=(--channel stable)',
            'apk28|apk29|apk30) ;;',
            '--peer-artifacts "$EMULEBB_WORKSPACE_OUTPUT_ROOT/peer-input" --peer-build-ref "$PEER_BUILD_REF" --soak-seconds 60')),
    ):
        commands = [step for step in job.get("steps", []) if command in step.get("run", "")]
        if len(commands) != 1 or any(fragment not in commands[0]["run"] for fragment in fragments):
            errors.append(f"{command} must bind all trusted APK authorities")
        elif commands[0].get("env", {}).get("EXPECTED_SOURCE_SHA") != "${{ needs.prepare.outputs.source_sha }}":
            errors.append(f"{command} must use the qualified source")
        elif job is qualify and commands[0].get("env", {}).get("PEER_BUILD_REF") != shell_authority:
            errors.append("APK qualification must use the selected shell peer Builder")
    if qualify.get("env", {}).get("EMULEBB_ANDROID_VERSION_CODE") != "${{ needs.prepare.outputs.apk_version_code }}":
        errors.append("APK runtime qualification must use the single prepared version code")
    assembly_steps = assemble.get("steps", [])
    apk_assembly = [step for step in assembly_steps if "assemble-rust-android-apk-evidence-ci" in step.get("run", "")]
    apk_producer = [step for step in assembly_steps if step.get("with", {}).get("path") == "emulebb-apk-build"]
    # WHY: runtime receipt assembly verifies the executing Builder against the
    # signed APK producer. Candidate validation has its own pinned reader.
    if (len(apk_producer) != 1 or len(apk_assembly) != 1
            or not apk_producer[0].get("uses", "").startswith("actions/checkout@")
            or apk_producer[0].get("with") != {
                "repository": "emulebb/emulebb-build", "ref": "${{ env.EMULEBB_APK_BUILD_REF }}",
                "path": "emulebb-apk-build", "persist-credentials": False,
            }
            or apk_producer[0].get("if") != android_required
            or apk_assembly[0].get("if") != android_required
            or apk_assembly[0].get("working-directory") != "emulebb-apk-build"
            or "assemble-rust-android-apk-evidence-ci --universal-api28" not in apk_assembly[0].get("run", "")
            or "needs.prepare.outputs.channel == 'stable' && '--channel stable --profile-upgrade-evidence" not in apk_assembly[0].get("run", "")
            or assembly_steps.index(apk_producer[0]) >= assembly_steps.index(apk_assembly[0])):
        errors.append("APK runtime evidence assembly must run from the exact signed APK producer revision")
    for name in ("assemble-candidate", "seal-distributions", "verify-publication-release", "publish-image", "publish-native"):
        steps = jobs.get(name, {}).get("steps", [])
        readers = [step for step in steps if step.get("with", {}).get("path") == "emulebb-build"]
        if len(readers) != 1 or readers[0]["with"].get("ref") != "${{ env.EMULEBB_RELEASE_VALIDATOR_REF }}":
            errors.append(f"{name} must use independently pinned release reader authority")
        if not any(step.get("with", {}).get("path") == "emulebb-apk-tests" and
                   step["with"].get("ref") == "${{ env.EMULEBB_APK_BUILD_TESTS_REF }}" for step in steps):
            errors.append(f"{name} must separately check out the APK evidence reader")

    return errors


def check_release_output_paths(workflow_text: str | None = None) -> list[str]:
    """Keep release build products and archives outside the source workspace."""
    workflow = ROOT / ".github" / "workflows" / "release.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    required = {
        "EMULEBB_WORKSPACE_ROOT: ${{ github.workspace }}": "explicit workspace root",
        "EMULEBB_WORKSPACE_OUTPUT_ROOT: ${{ runner.temp }}/emulebb-rust-out": "external workspace output root",
        "CARGO_TARGET_DIR: ${{ runner.temp }}/emulebb-rust-out/builds/rust/target": "external Cargo target",
        "path: .ci/emulebb-tooling": "release scope checkout",
        "working-directory: .ci/emulebb-build": "workspace packaging owner",
        "package-emulebb-rust-ci --release-version": "orchestrated native packaging",
        "--target-os ${{ matrix.os }} --platform ${{ matrix.arch }}": "six-target package selection",
        "smoke-rust-release-package.py": "native package and WebUI smoke",
        "--rust-repo .": "package smoke source schema",
        "--report-path \"${{ runner.temp }}/emulebb-rust-out/evidence/emulebb-rust-v${{ env.RELEASE_VERSION }}-package-smoke-${{ matrix.slug }}.json\"": "package lifecycle report output",
        "PACKAGE_SMOKE_PREFIX: emulebb-rust-package-smoke": "primary package lifecycle report namespace",
        "name: ${{ env.PACKAGE_SMOKE_PREFIX }}-${{ matrix.slug }}": "package lifecycle report retention",
        "pattern: emulebb-rust-package-smoke-*": "package lifecycle report assembly",
        "validate-emulebb-rust-image-ci": "native first-run LinuxServer image smoke",
        "${{ runner.temp }}/emulebb-rust-out/release/": "external release assets",
        "assemble-emulebb-rust-release-ci": "verified release assembly",
        "native-package-smoke:": "isolated package lifecycle job",
        "needs: [prepare, native-package-smoke, musl-package, linux-profile-upgrade, native-nas-package, image-native-validation, android-package, android-apk-package, android-apk-admission, android-apk-qualification, android-apk-profile-upgrade]": "base candidate dependency on native lifecycle, Stable profile upgrades, NAS and Android evidence",
        "needs: [prepare, assemble-candidate, gluetun-controlled, optional-distributions, optional-fedora, optional-nas, optional-compose, optional-scoop, optional-windows-x86-package, windows-x86-guest, ibm-z-guest, loongarch-guest, gnu-armv7-guest, gnu-riscv64-guest, gnu-ppc64le-guest, gnu-i686-guest, bsd-packages]": "sealing waits for Gluetun recovery, distribution qualification and native BSD evidence",
        "needs.bsd-packages.result == 'success' && needs.optional-windows-x86-package.result == 'success'": "Stable sealing requires native BSD qualification and a Windows x86 build",
        "needs.prepare.outputs.channel == 'stable' && needs.prepare.outputs.openbsd_arm64 == 'true'": "the exact Stable inventory owns OpenBSD ARM64 downloads",
        "Unexpected OpenBSD ARM64 artifact or invalid release selection.": "rejection of unexpected deferred BSD artifacts",
        "test \"$(printf '%s\\n' \"${ids[@]}\" | sort -u | wc -l)\" -eq \"${#ids[@]}\"": "distinct artifact identifiers for every required BSD lane",
        "--native-bsd-artifacts": "exact native BSD packages and guest evidence must reach the seal",
        "stage-rust-windows-x86-distribution-ci": "sealed x86 package requires its native guest receipt",
        "stage-rust-gnu-port-distribution-ci": "sealed GNU ports require independently verified guest receipts",
        "needs.gluetun-controlled.result == 'success'": "successful Gluetun recovery before sealing",
        "python -B emulebb-rust/tools/release_publish.py extend-candidate": "sealing independently verifies and extends the exact base candidate",
        "assemble-candidate:": "non-publishing candidate assembly job",
        "ref: ${{ github.workflow_sha }}": "trusted release-control checkout",
        "candidate-manifest": "candidate revision and evidence manifest",
        "name: emulebb-rust-release-candidate": "retained assembled candidate artifact",
        "needs: [prepare, assemble-candidate, publish-image]": "publication dependency on candidate assembly",
        "tools/nightly_release.py release-docs": "shared release documentation preflight",
        "name: emulebb-rust-release-documents": "preflighted versioned release documents",
        "--source-root .ci/candidate": "candidate history as release notes data",
    }
    errors = [
        f".github/workflows/release.yml is missing {description} configuration"
        for fragment, description in required.items()
        if fragment not in text
    ]
    script = "smoke-rust-release-package.py"
    # The matrix still expands the regular package smoke once per selected CPU.
    upgrade_calls = [text.count(option) for option in ("--upgrade-from-windows-zip", "--upgrade-from-linux-archive")]
    if any(count > 1 for count in upgrade_calls) or text.count(script) - sum(upgrade_calls) != 1:
        errors.append(
            ".github/workflows/release.yml must run smoke-rust-release-package.py "
            "exactly once per native matrix target"
        )
    if "ed2k-server" in text.lower():
        errors.append(".github/workflows/release.yml must not reference ed2k-server")
    smoke_job = re.search(
        r"(?ms)^  native-package-smoke:\s*$\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)",
        text,
    )
    if smoke_job is None:
        errors.append(
            ".github/workflows/release.yml must isolate packaged lifecycle execution"
        )
    else:
        smoke_body = smoke_job.group("body")
        if workflow_text is None:
            steps = load_workflow_yaml(text)["jobs"]["native-package-smoke"]["steps"]
            upgrades = [step for step in steps if script in step.get("run", "")
                        and "--upgrade-from-windows-zip" in step["run"]]
            upgrade_guard = (
                "${{ matrix.slug == 'windows-x64' && (needs.prepare.outputs.channel == 'stable' || "
                "(inputs.windows_profile_upgrade && needs.prepare.outputs.publish == 'false')) }}"
            )
            if (len(upgrades) != 1 or upgrades[0].get("if") != upgrade_guard or "continue-on-error" in upgrades[0]):
                errors.append(".github/workflows/release.yml must require one Windows x64 ZIP upgrade witness for Stable")
        smoke_requirements = {
            "needs: [prepare, native-package]": "depend only on completed native packages",
            "ref: ${{ github.workflow_sha }}": "use trusted release-control source",
            "smoke-rust-release-package.py": "run the pinned package smoke harness",
        }
        errors.extend(
            ".github/workflows/release.yml native-package-smoke must " + description
            for fragment, description in smoke_requirements.items()
            if fragment not in smoke_body
        )
    native_job = re.search(
        r"(?ms)^  native-package:\s*$\n(?P<body>.*?)(?=^  [A-Za-z0-9_-]+:\s*$|\Z)",
        text,
    )
    if native_job is not None and "smoke-rust-release-package.py" in native_job.group("body"):
        errors.append(
            ".github/workflows/release.yml must not execute packaged lifecycle smoke "
            "after the selectable candidate checkout"
        )
    return errors


def check_hosted_package_smoke_inputs(workflow_text: str | None = None) -> list[str]:
    """Check the actual consumers, after expanding shared release steps."""
    workflow = ROOT / ".github/workflows/release.yml"
    text = workflow.read_text(encoding="utf-8") if workflow_text is None else workflow_text
    workflow_data = load_workflow_yaml(text)
    jobs = workflow_data["jobs"]
    package_smoke = ".ci/emulebb-build-tests/scripts/smoke-rust-release-package.py"
    contract = "${{ github.workspace }}/.ci/emulebb-tooling/docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml"
    checkout_pins = {
        "emulebb/emulebb-build-tests": (".ci/emulebb-build-tests", "${{ env.EMULEBB_BUILD_TESTS_REF }}"),
        "emulebb/emulebb-tooling": (".ci/emulebb-tooling", "${{ env.EMULEBB_TOOLING_REF }}"),
    }
    errors = []
    for job_name in ("native-package-smoke", "optional-macos-smoke", "linux-profile-upgrade"):
        job = jobs.get(job_name, {})
        steps = job.get("steps", [])
        consumers = [(index, step) for index, step in enumerate(steps)
                     if any(command in step.get("run", "") for command in (package_smoke, WINDOWS_PROFILE_IMPORT_TEST))]
        if not any(package_smoke in step["run"] for _, step in consumers):
            errors.append(f"release.yml {job_name} must run the pinned package smoke script")
        if job_name == "native-package-smoke" and not any(WINDOWS_PROFILE_IMPORT_TEST in step["run"] for _, step in consumers):
            errors.append(f"release.yml {job_name} must run the Stable Windows profile imports")
        if consumers:
            for repository, (path, ref) in checkout_pins.items():
                checkouts = [(index, step) for index, step in enumerate(steps)
                             if step.get("uses", "").startswith("actions/checkout@")
                             and step.get("with", {}).get("path") == path]
                if len(checkouts) != 1:
                    errors.append(f"release.yml {job_name} must check out pinned {repository} exactly once")
                    continue
                checkout_index, checkout = checkouts[0]
                checkout_inputs = checkout["with"]
                if (checkout_index >= consumers[0][0] or checkout.get("if") or checkout.get("continue-on-error")
                        or checkout_inputs.get("repository") != repository or checkout_inputs.get("ref") != ref
                        or checkout_inputs.get("persist-credentials") is not False):
                    errors.append(f"release.yml {job_name} must check out pinned {repository} before package smoke")
        defaults = {**workflow_data.get("defaults", {}).get("run", {}), **job.get("defaults", {}).get("run", {})}
        for _, step in consumers:
            label = f"release.yml {job_name} step {step.get('name', 'package smoke')}"
            environment = {**job.get("env", {}), **step.get("env", {})}
            if environment.get("EMULEBB_REST_OPENAPI_CONTRACT_PATH") != contract:
                errors.append(f"{label} must use the pinned OpenAPI contract")
            directory = step.get("working-directory", defaults.get("working-directory", "."))
            permitted = ({".ci/emulebb-build-tests"} if WINDOWS_PROFILE_IMPORT_TEST in step["run"]
                         else {".", "${{ github.workspace }}"})
            if directory not in permitted:
                errors.append(f"{label} must run from the directory that resolves its pinned Harness command")
            if step.get("continue-on-error") or job.get("continue-on-error"):
                errors.append(f"{label} must fail the release job when qualification fails")
    return errors


def maintainability_advisories(
    files: list[str] | None = None,
    changed_files: list[str] | None = None,
) -> list[str]:
    """Report review signals without turning source length into a policy limit."""
    rust_files = tracked_files("*.rs") if files is None else files
    if changed_files is None:
        changed_files = changed_rust_files() if files is None else []
    changed = {path.replace("\\", "/") for path in changed_files}
    production: list[tuple[str, int]] = []
    tests: list[tuple[str, int]] = []
    inline_tests: list[tuple[str, int]] = []
    for rel in rust_files:
        normalized = rel.replace("\\", "/")
        path = ROOT / rel
        lines = count_lines(path)
        target = tests if is_test_path(normalized) else production
        target.append((normalized, lines))
        if target is production:
            text = path.read_text(encoding="utf-8")
            largest_inline = max(inline_test_module_line_counts(text), default=0)
            if largest_inline >= INLINE_TEST_ADVISORY_LINES:
                inline_tests.append((normalized, largest_inline))

    advisories = changed_file_advisories("production", production, changed)
    advisories.extend(changed_file_advisories("test", tests, changed))
    advisories.extend(
        ranked_file_advisories("production", [item for item in production if item[0] not in changed])
    )
    advisories.extend(ranked_file_advisories("test", [item for item in tests if item[0] not in changed]))
    largest_inline_tests = sorted(inline_tests, key=lambda item: (-item[1], item[0]))[
        :INLINE_TEST_MODULES_REPORTED
    ]
    for path, lines in largest_inline_tests:
        advisories.append(
            f"{path} contains an inline test module of about {lines} lines; "
            "review whether it belongs in a sibling test module"
        )
    return advisories


def changed_rust_files() -> list[str]:
    """Return working-tree Rust changes, or the latest commit when clean."""
    commands = (
        ["git", "diff", "--name-only", "--diff-filter=ACMRTUXB"],
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMRTUXB"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    )
    changed: set[str] = set()
    for command in commands:
        result = subprocess.run(command, cwd=ROOT, check=True, text=True, stdout=subprocess.PIPE)
        changed.update(result.stdout.splitlines())
    rust_changes = {
        normalized
        for path in changed
        if (normalized := path.strip().replace("\\", "/")).endswith(".rs")
        and (ROOT / normalized).is_file()
    }
    if not rust_changes:
        result = subprocess.run(
            ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"],
            cwd=ROOT,
            check=True,
            text=True,
            stdout=subprocess.PIPE,
        )
        rust_changes.update(
            normalized
            for path in result.stdout.splitlines()
            if (normalized := path.strip().replace("\\", "/")).endswith(".rs")
            and (ROOT / normalized).is_file()
        )
    return sorted(rust_changes)


def changed_file_advisories(
    kind: str,
    files: list[tuple[str, int]],
    changed: set[str],
) -> list[str]:
    selected = sorted(
        (item for item in files if item[0] in changed),
        key=lambda item: (-item[1], item[0]),
    )[:CHANGED_FILES_REPORTED]
    return [
        f"changed {kind} file: {path} ({lines} lines); review responsibility boundaries"
        for path, lines in selected
    ]


def ranked_file_advisories(kind: str, files: list[tuple[str, int]]) -> list[str]:
    largest = sorted(files, key=lambda item: (-item[1], item[0]))[
        :LARGEST_FILES_REPORTED_PER_KIND
    ]
    return [
        f"large {kind} file: {path} ({lines} lines); review responsibility boundaries when touched"
        for path, lines in largest
    ]


def inline_test_module_line_counts(text: str) -> list[int]:
    """Estimate braced inline #[cfg(test)] module sizes for advisory output."""
    module = re.compile(
        r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*"
        r"(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{",
        re.MULTILINE,
    )
    counts = []
    for match in module.finditer(text):
        open_brace = text.find("{", match.start(), match.end())
        depth = 0
        for cursor in range(open_brace, len(text)):
            if text[cursor] == "{":
                depth += 1
            elif text[cursor] == "}":
                depth -= 1
                if depth == 0:
                    counts.append(text.count("\n", match.start(), cursor + 1) + 1)
                    break
    return counts


def is_test_path(path: str) -> bool:
    normalized = path.replace("\\", "/")
    pure_path = PurePosixPath(normalized)
    return (
        "/tests/" in f"/{normalized}"
        or pure_path.name == "tests.rs"
        or pure_path.stem.endswith("_tests")
    )


def check_ipv4_only(policy: dict) -> list[str]:
    allowed = {
        path.replace("\\", "/")
        for path in policy.get("ipv4_only", {}).get("allowed_ipv6_mentions", [])
    }
    errors = []
    ipv6_true = re.compile(r"\bipv6\s*:\s*true\b")
    enabled_types = re.compile(r"\b(Ipv6Addr|SocketAddrV6)\b")
    for rel in tracked_files("*.rs"):
        normalized = rel.replace("\\", "/")
        text = (ROOT / rel).read_text(encoding="utf-8")
        if ipv6_true.search(text):
            errors.append(f"{normalized} enables IPv6; Rust client policy is IPv4-only")
        if normalized not in allowed and ("IpAddr::V6" in text or "ipv6" in text.lower()):
            errors.append(f"{normalized} mentions IPv6 outside the IPv4-only rejection allowlist")
        if normalized not in allowed and enabled_types.search(text):
            errors.append(f"{normalized} uses IPv6 address types outside the allowlist")
    missing_allowlist = sorted(path for path in allowed if not (ROOT / path).exists())
    for path in missing_allowlist:
        errors.append(f"IPv6 mention allowlist path does not exist: {path}")
    return errors


def check_p2p_bind_fail_closed_boundaries() -> list[str]:
    """Reject optional tunnel pinning in public P2P data-plane boundaries."""
    errors = []
    for rel in P2P_BIND_FAIL_CLOSED_BOUNDARIES:
        path = ROOT / rel
        if not path.exists():
            errors.append(f"P2P bind fail-closed boundary path does not exist: {rel}")
            continue
        text = path.read_text(encoding="utf-8")
        if "resolve_bind_if_index(" in text:
            errors.append(
                f"{rel} uses optional bind ifIndex resolution; use require_bind_if_index "
                "before opening public P2P sockets"
            )
        for call in function_calls(text, "pin_egress_to_interface"):
            if "None" in call:
                errors.append(f"{rel} pins public P2P egress with no interface index")
            if "resolve_bind_if_index(" in call:
                errors.append(f"{rel} pins public P2P egress from optional ifIndex resolution")
    return errors


def function_calls(text: str, name: str) -> list[str]:
    calls = []
    needle = f"{name}("
    start = 0
    while True:
        index = text.find(needle, start)
        if index == -1:
            return calls
        depth = 0
        for cursor in range(index + len(name), len(text)):
            char = text[cursor]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    calls.append(text[index : cursor + 1])
                    start = cursor + 1
                    break
        else:
            calls.append(text[index:])
            return calls


def check_egress_audit_is_test_only() -> list[str]:
    """The `egress-audit` seam (RUST-FEAT-005 leak test) must never reach a
    release build: no crate may put it in a `default` feature set, and the daemon
    binary crate must not reference it at all (nor enable it on a dependency)."""
    errors: list[str] = []
    feature = "egress-audit"
    for cargo in sorted(ROOT.glob("crates/*/Cargo.toml")):
        try:
            manifest = read_toml(cargo)
        except Exception as exc:  # noqa: BLE001 - surface a bad manifest as an error
            errors.append(f"could not parse {cargo.relative_to(ROOT)}: {exc}")
            continue
        rel = str(cargo.relative_to(ROOT)).replace("\\", "/")
        name = manifest.get("package", {}).get("name", "")
        default = manifest.get("features", {}).get("default", [])
        if feature in default:
            errors.append(f"{rel} lists '{feature}' in [features].default (must be test-only)")
        if name == "emulebb-daemon" and feature in cargo.read_text(encoding="utf-8"):
            errors.append(
                f"{rel} references '{feature}'; the daemon binary must never enable the "
                "test-only egress-audit seam"
            )
    return errors


if __name__ == "__main__":
    raise SystemExit(main())
