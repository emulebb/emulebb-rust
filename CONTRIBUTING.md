# Contributing To emulebb-rust

Start with the canonical
[contributor guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-CONTRIBUTING/)
for repository roles, pinned prerequisites, managed workspace setup, supported
checks and subsystem orientation. API users can instead follow the
[API-consumer journey](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/).

## Change Policy

Use the [issue forms](https://github.com/emulebb/emulebb-rust/issues/new/choose)
to describe a reproducible bug, an improvement or a qualification gap. Before
implementation, link the public issue to the
[eMuleBB Roadmap](https://github.com/orgs/emulebb/projects/3) and confirm its
work-item ID. Keep each commit to one coherent change and include the ID in
its subject. Report suspected security defects privately.

Preserve the stock-compatible wire protocol, asynchronous runtime and stable
bootstrap TOML. Coordinate changes to the REST contract with the embedded
WebUI, OpenAPI specification and contract tests.

Stable releases upgrade supported profiles under the exclusive profile lease.
Keep the schema floor at 147. Each schema revision needs a tested forward
migration from the preceding revision. Cover fresh creation, backup, upgrade
and restart with settings, library state and partial downloads intact. See
the [persistence policy](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/PERSISTENCE-POLICY/)
for channel rules and the response to unsupported profiles.

Large refactors, new integrations, and protocol changes remain separately
scoped work. Do not fold unrelated cleanup into a bug fix, documentation
change, test/evidence update, or packaging change.

## Start Here

- Read `README.md` for the product and user/developer entry points.
- Read `AGENTS.md` for repo-local policy, especially Rust API, schema, and build
  output rules.
- Use the public suite board for workflow state:
  <https://github.com/orgs/emulebb/projects/3>
- Confirm the issue's intended compatibility and validation scope before
  implementation, and keep the change within that scope.

## Local Checks

Use `python -B -m emule_workspace` from the supported Builder checkout with the
assigned `--workstream`. The
[contributor guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-CONTRIBUTING/#run-supported-checks)
shows scoped Rust and WebUI commands. Inherit the operator's valid workspace,
output and Cargo variables. Keep build output outside the repository and report
invalid inherited paths.

Normal commit/push hooks and hosted checks remain required. The parent assigns
one worker per checkout, reserves shared files and allocates the single heavy
local owner. Parallel editing does not authorize a competing native/Docker/live
run. Resolve failing checks and qualify each proposed source revision.

## Updating Gateway Libraries

Before local gateway or package qualification, run
`python -B tools/ci_environment.py --check-native-pins` from the Rust checkout.
The shared workspace may select a different library revision for other clients.
If either source differs, use Builder's pinned inputs or a clean, isolated
checkout at the reported revision. Preserve shared branches. This check reads
the two local Git trees without downloading tools or changing the workspace.

When changing a MiniUPnPc or libpcpnatpmp pin, compare the selected C headers
and build defines with the bindings. Both sys crates compile layout checks
with the library's target compiler. They require no host copy of the library
or generated bindings.

- For MiniUPnPc, keep the C and Rust checks for structure sizes, alignment
  and field offsets together. The variable tail of a discovery node belongs
  to C. Rust reads only the fixed prefix.
- For PCP and NAT-PMP, construct socket addresses and read native flow
  arrays in [the IPv4 adapter](crates/emulebb-pcpnatpmp-sys/src/ipv4.c).
  If the result changes, update its checks and the
  [Rust record](crates/emulebb-pcpnatpmp-sys/src/lib.rs) together.
  Keep platform time and socket types inside the adapter.

Run Builder's `test rust-unit` with `--package emulebb-miniupnpc` and
`--package emulebb-pcpnatpmp`. Recheck the mapping lifecycle, route
rejection and affected package builds. A cross-build checks the headers
and layouts. It cannot demonstrate gateway discovery on that network.

## Nightly Release Notes

Automated Nightly builds use commit subjects as their changelog source.
Every commit added to `main` since the previous successful nightly can appear
in the next prerelease notes, with a link to the exact commit and the full
source comparison.

Write a concise, user-readable subject that says what changed. The release-note
generator understands work-item prefixes such as
`RUST-CI-007: publish immutable nightly builds` and conventional prefixes such
as `fix: reject an invalid server address`. It groups entries into `Added`,
`Fixed`, `Changed`, and `Engineering`; contributors do not maintain a separate
nightly changelog.

See [downloads and platforms](README.md#downloads-and-platforms) for current
packages and verification, and the contributor guide for supported delivery.

## Security And Licensing

Use [private vulnerability reporting](SECURITY.md) for suspected security defects.
Keep credentials, private peer data and raw diagnostic bundles out of public
issues. Contributions follow [GPL-2.0-only](LICENSE) and the
[third-party notice requirements](THIRD-PARTY-LICENSES.md).
