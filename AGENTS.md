# Rules

Read
`EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\WORKSPACE-POLICY.md`
once, then read the routed
`EMULEBB_WORKSPACE_ROOT\repos\emulebb-tooling\docs\products\emulebb-rust\reference\AGENT-POLICY.md`
base. When assigned a registered Tooling companion, use its copy of the
base and routed annexes after reading the canonical core.

eMuleBB Rust is the universal eMule daemon. Keep one headless eD2K/Kad
client behind the embedded WebUI and authenticated REST API. Use
Transmission's daemon model for eD2K and Kad. Prioritize unattended
operation, recovery, resource efficiency and portable packages. Keep
the WebUI an operations console. Evolve it with REST in one change,
without legacy adapters. Automatically upgrade stored settings and
databases between releases. Leave bootstrap TOML unchanged. Modernize
touched Rust code where it improves clarity, correctness or efficiency.

For wire changes, read `PROTOCOL-POLICY.md` beside the base. Start from
stock eMule v0.72a and the frozen community baseline. Follow official aMule
for interoperability and shared extensions. Check the upstream Rust
`ed2k-server` for the server side of eD2K exchanges. Keep reference sources
unmodified. Consult njMule, Ember P2P, eMule Qt, eNode-go and libtorrent
for implementation ideas without adding interoperability requirements.
Review current commits and issues across the maintained projects when starting
or resuming protocol work. Record relevant revisions, decisions and proof. Review
`policy/rust-client.toml` and its omission and extension registries before
changing observable behavior.
