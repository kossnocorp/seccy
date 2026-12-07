// Separate executable: no stub implementations or runtime fixture switches in seccy.
#[cfg(target_os = "macos")]
#[path = "../../../src/mod.rs"]
mod cli;
#[cfg(target_os = "macos")]
use cli::*;
#[cfg(target_os = "macos")]
use {anyhow::Result, serde_json::json};

#[cfg(target_os = "macos")]
mod platform;

#[cfg(target_os = "macos")]
fn main() {
    let root = std::env::var_os("SECCY_SNAPSHOT_HOME").expect("use snapshots/run.sh");
    assert_eq!(Some(root.clone()), std::env::var_os("HOME"));
    assert!(std::path::Path::new(&root).join(".gallery").is_file());
    cli_main();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("Regenerate the macOS CLI snapshot gallery on macOS.");
    std::process::exit(1);
}

#[cfg(target_os = "macos")]
fn hostname() -> Result<String> {
    Ok("workstation".into())
}
#[cfg(target_os = "macos")]
fn machine_prefix() -> Result<String> {
    Ok("alex@workstation/seccy/".into())
}
#[cfg(target_os = "macos")]
fn initialize(_: Option<&str>, list: bool) -> Result<serde_json::Value> {
    Ok(if list {
        json!({"devices":["/dev/hidraw1", "/dev/hidraw2"]})
    } else {
        json!({"vault":"/home/alex/.local/state/seccy/vault"})
    })
}
