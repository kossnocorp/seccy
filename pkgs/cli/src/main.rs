#[path = "mod.rs"]
mod cli;
use anyhow::Result;
use cli::*;

#[cfg(target_os = "macos")]
mod platform {
    pub use seccy_macos_ui::touch_id_available;
    pub const LAUNCHCTL: &str = "/bin/launchctl";
    pub use seccy_macos::{
        MAX_SECRET_BYTES, SecretInfo, SecureEnclave as Store, caller, kem_available,
        notify_managed, piv, wrap_secret_key,
    };
}
#[cfg(target_os = "linux")]
mod platform {
    pub use seccy_linux::{MAX_SECRET_BYTES, Vault as Store, caller};
}

fn main() {
    #[cfg(target_os = "macos")]
    {
        // The prompt calls `w active --path` even on an empty command. Wrapper
        // management is filesystem-only; `w run` execs a fresh CLI for secrets.
        if matches!(
            std::env::args_os()
                .nth(1)
                .as_deref()
                .and_then(|s| s.to_str()),
            Some("w" | "wrappers")
        ) {
            return cli_main();
        }
        seccy_macos_ui::configure_notifications();
        seccy_macos_ui::run(cli_entry);
    }
    #[cfg(not(target_os = "macos"))]
    cli_main();
}

#[cfg(target_os = "macos")]
extern "C" fn cli_entry() {
    // Never unwind across the Swift/C ABI. Normal CLI completion exits explicitly.
    if std::panic::catch_unwind(cli_main).is_err() {
        std::process::exit(1);
    }
}

use seccy_core::config::hostname;
#[cfg(target_os = "linux")]
use seccy_linux::initialize;
#[cfg(not(target_os = "linux"))]
fn initialize(_: Option<&str>, _: bool) -> Result<serde_json::Value> {
    anyhow::bail!("init is only needed on Linux; use provision on macOS")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn machine_prefix() -> Result<String> {
    use anyhow::ensure;
    use std::process::Command;
    fn value(program: &str) -> Result<String> {
        let output = Command::new(program).output()?;
        ensure!(output.status.success(), "{program} failed");
        let value = String::from_utf8(output.stdout)?.trim().to_owned();
        ensure!(!value.is_empty(), "{program} returned an empty value");
        Ok(value)
    }
    Ok(format!(
        "{}@{}/seccy/",
        value("/usr/bin/whoami")?,
        value("/bin/hostname")?
    ))
}
