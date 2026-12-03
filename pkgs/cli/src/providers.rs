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
    if matches!(command, ProviderCommand::Algorithms(_)) {
        return algorithms(output);
    }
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

fn algorithms(output: &Output) -> Result<()> {
    #[cfg(target_os = "macos")]
    let (touchid, kem, piv) = (
        seccy_macos_ui::touch_id_available(),
        seccy_macos::kem_available(),
        match seccy_macos::piv::connected() {
            Ok(bindings) if !bindings.is_empty() => "eligible slot 9d found",
            Ok(_) => "no eligible slot 9d found",
            Err(_) => "could not inspect slot 9d",
        },
    );
    #[cfg(not(target_os = "macos"))]
    let (touchid, kem, piv) = (false, false, "requires macOS");
    let mut rows = Vec::new();
    let mut text = vec![
        "Provider\tAlgorithm\tHardware operations\tSeccy support\tDevice / requirements".into(),
    ];
    let mut row = |provider: &str,
                   algo: &str,
                   operations: &str,
                   implemented: &str,
                   device: &str| {
        rows.push(json!({"provider":provider,"algo":algo,"operations":operations,"seccy":implemented,"device":device}));
        text.push(format!(
            "{provider}\t{algo}\t{operations}\t{implemented}\t{device}"
        ));
    };
    row(
        "secure-enclave",
        "p256",
        "key agreement, signing",
        "secrets, SSH",
        if touchid {
            "Touch ID available"
        } else {
            "Touch ID unavailable"
        },
    );
    for k in seccy_core::kem::Kem::ALL {
        row(
            "secure-enclave",
            k.name(),
            "key encapsulation",
            "secrets",
            if kem {
                "API and enclave available; verified at provisioning"
            } else {
                "requires macOS 26+, compatible build and Secure Enclave"
            },
        );
    }
    for algo in ["ml-dsa-65", "ml-dsa-87"] {
        row(
            "secure-enclave",
            algo,
            "signing",
            "not implemented",
            "requires compatible OS and Secure Enclave",
        );
    }
    row("piv", "p256", "key agreement, signing", "secrets", piv);
    for (algo, ops, req) in [
        ("p384", "key agreement, signing", "YubiKey 5 PIV"),
        ("rsa2048", "decryption, signing", "YubiKey 5 PIV"),
        (
            "rsa3072",
            "decryption, signing",
            "5.7+; subject to FIPS profile",
        ),
        (
            "rsa4096",
            "decryption, signing",
            "5.7+; subject to FIPS profile",
        ),
        ("x25519", "key agreement", "5.7+; not FIPS-approved"),
        ("ed25519", "signing", "5.7+; not FIPS-approved"),
    ] {
        row("piv", algo, ops, "not implemented", req);
    }
    output.emit(json!({"ok":true,"algorithms":rows}), &text.join("\n"))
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
