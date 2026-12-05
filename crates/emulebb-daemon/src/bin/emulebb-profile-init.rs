//! Package-private first-run provisioning; not a daemon CLI command.

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use std::{env, path::Path};

    let gluetun_dns = env::var_os("EMULEBB_GLUETUN_DNS");
    emulebb_daemon::container_profile::initialize(
        Path::new("/config/emulebb-rust"),
        Path::new("/data/incoming"),
        Path::new("/data/temp"),
        gluetun_dns.as_deref(),
    )
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("The container profile initializer requires Linux.")
}
