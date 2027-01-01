#![forbid(unsafe_code)]

// Cargo requires distinct paths for the two binary targets. A module lets
// both roots retain their crate attributes and share the same entry point.
#[path = "emulebb-rust.rs"]
mod daemon;

fn main() -> anyhow::Result<()> {
    daemon::main()
}
