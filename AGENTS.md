# Rules

Read
`EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\WORKSPACE-POLICY.md`
once, then read the routed
`EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\products\emulebb-rust\reference\AGENT-POLICY.md`
base. When assigned a registered Tooling companion, use its copy of the
base and routed annexes after reading the canonical core.

eMuleBB Rust is the universal eMule daemon. Keep one headless eD2K/Kad
client behind the embedded WebUI and authenticated REST API.

For wire changes, read `PROTOCOL-POLICY.md` beside the base. Start from
stock eMule v0.72a and the frozen community baseline. Follow official aMule
for interoperability and shared extensions. Check the upstream Rust
`ed2k-server` for the server side of eD2K exchanges. Keep reference sources
unmodified and record the exact revisions used for evidence. Consult
njMule and Ember for implementation ideas without adding either project
to the interoperability requirements. Review
`policy/rust-client.toml` and its omission and extension registries before
changing observable behavior.
