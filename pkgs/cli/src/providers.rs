//! Managed-secrets providers, separate from the machine key inventory.
use super::{Output, ProviderCommand};
use anyhow::{Result, ensure};
use seccy_core::storage::Paths;
use serde::Serialize;
use serde_json::json;

#[derive(Serialize)]
struct Provider {
    name: String,
    kind: &'static str,
    status: &'static str,
    fingerprint: Option<String>,
}

#[cfg(target_os = "macos")]
fn inventory(paths: &Paths, touchid: bool) -> Result<Vec<Provider>> {
    let config = super::Config::load(&paths.config)?;
    let state = seccy_core::state::State::load(paths)?;
    let mut rows = Vec::new();
    if touchid {
        rows.push(Provider {
            name: "touchid".into(),
            kind: "secure-enclave",
            status: "available",
            fingerprint: None,
        });
    }
    for name in config.keys.keys() {
        let policy = config.resolve(name)?;
        if policy.kind != "piv" {
            continue;
        }
        ensure!(
            name != "touchid" && !state.keys.contains_key(name),
            "PIV identity {name} conflicts with a machine identity"
        );
        let fingerprint = config
            .configured_piv_binding(name, &policy)?
            .map(seccy_core::envelope::fingerprint)
            .transpose()?;
        rows.push(Provider {
            name: name.clone(),
            kind: "piv",
            status: if fingerprint.is_some() {
                "provisioned"
            } else {
                "not_provisioned"
            },
            fingerprint,
        });
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(rows)
}

pub(super) fn run(command: &ProviderCommand, _paths: &Paths, output: &Output) -> Result<()> {
    #[cfg(target_os = "macos")]
    let mut rows = inventory(_paths, seccy_macos_ui::touch_id_available())?;
    #[cfg(not(target_os = "macos"))]
    let mut rows: Vec<Provider> = Vec::new();
    if let ProviderCommand::Provision(args) = command {
        if let Some(name) = &args.name {
            rows.retain(|row| &row.name == name);
            ensure!(!rows.is_empty(), "unknown or unavailable provider {name}");
        }
        #[cfg(target_os = "macos")]
        for row in &mut rows {
            if row.status == "not_provisioned" {
                let (_, binding) =
                    super::secret_manager::attach_piv(&row.name, _paths, output, true)?;
                row.fingerprint = Some(seccy_core::envelope::fingerprint(&binding)?);
                row.status = "provisioned";
            }
        }
    }
    let text = std::iter::once("Name\tKind\tStatus".to_string())
        .chain(
            rows.iter()
                .map(|p| format!("{}\t{}\t{}", p.name, p.kind, p.status)),
        )
        .collect::<Vec<_>>()
        .join("\n");
    output.emit(json!({"ok":true,"providers":rows}), &text)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn touchid_availability_is_independent_of_any_registered_key() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::resolve(Some(dir.path()), |_| None).unwrap();
        let providers = inventory(&paths, true).unwrap();
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].name, "touchid");
        assert_eq!(providers[0].status, "available");
        assert!(inventory(&paths, false).unwrap().is_empty());
        assert!(!paths.state.exists());
    }
}
