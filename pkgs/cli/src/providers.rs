//! Provider identities in the selected configuration, not the backend roadmap.
use super::{Config, Output, ProviderCommand, inventory, platform, server};
use anyhow::{Context, Result, ensure};
use seccy_core::{
    Mode,
    config::{KeyConfig, Many, Use},
    state::State,
    storage::Paths,
};
use serde::Serialize;
use serde_json::json;

#[derive(Serialize)]
struct Provider {
    name: String,
    kind: String,
    status: &'static str,
    fingerprint: Option<String>,
}

fn names(config: &Config, state: &State) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for name in config.keys.keys() {
        let policy = config.resolve(name)?;
        if policy.kind == seccy_core::config::platform_kind()
            || (cfg!(target_os = "macos") && policy.kind == "piv")
        {
            names.push(name.clone());
        }
    }
    #[cfg(target_os = "macos")]
    if !config.keys.contains_key("touchid")
        && (state.touchid.is_some()
            || state.keys.contains_key("touchid")
            || seccy_macos_ui::touch_id_available())
    {
        names.push("touchid".into());
    }
    #[cfg(not(target_os = "macos"))]
    let _ = state;
    names.sort();
    Ok(names)
}

fn machine_name<'a>(name: &'a str, state: &'a State) -> &'a str {
    if name == "touchid" && cfg!(target_os = "macos") {
        state.touchid.as_deref().unwrap_or(name)
    } else {
        name
    }
}

fn inspect(config: &Config, state: &State, name: &str) -> Result<Provider> {
    let actual = machine_name(name, state);
    let policy = config
        .keys
        .get(actual)
        .map(|_| config.resolve(actual))
        .transpose()?;
    let kind = policy
        .as_ref()
        .map(|p| p.kind.as_str())
        .unwrap_or("secure-enclave");
    let fingerprint = if let Some(policy) = policy.as_ref().filter(|p| p.kind == "piv") {
        ensure!(
            !state.keys.contains_key(name),
            "PIV identity {name} conflicts with a registered machine key"
        );
        config
            .configured_piv_binding(name, policy)?
            .map(seccy_core::envelope::fingerprint)
            .transpose()?
    } else {
        if let Some(record) = state.keys.get(actual) {
            ensure!(!record.retired, "{actual} is a retired key generation");
            if let Some(policy) = policy.as_ref() {
                ensure!(
                    policy.matches_existing(&record.pinned_policy()),
                    "migration_required: {actual} has a different pinned policy"
                );
            }
        }
        state
            .identity(&platform::Store, actual)?
            .map(|id| id.fingerprint)
    };
    Ok(Provider {
        name: name.into(),
        kind: kind.into(),
        status: if fingerprint.is_some() {
            "provisioned"
        } else {
            "not_provisioned"
        },
        fingerprint,
    })
}

pub(super) fn run(command: &ProviderCommand, paths: &Paths, output: &Output) -> Result<()> {
    let config = Config::load(&paths.config)?;
    let state = State::load(paths)?;
    let mut targets = names(&config, &state)?;
    let provisioning = matches!(command, ProviderCommand::Provision(_));
    if let ProviderCommand::Provision(args) = command
        && let Some(name) = &args.name
    {
        ensure!(
            targets.contains(name),
            "unknown or unavailable configured provider {name}"
        );
        targets = vec![name.clone()];
    }
    let mut rows = Vec::new();
    for name in targets {
        let mut row = inspect(&config, &state, &name)?;
        if provisioning && row.status == "not_provisioned" {
            if row.kind == "piv" {
                #[cfg(target_os = "macos")]
                super::secret_manager::attach_piv(&name, paths, output, true)?;
            } else {
                server::private_dir(&paths.state)?;
                let _lock = server::lock(&paths.state.join("state.lock"))?;
                let mut current = State::load(paths)?;
                let mut scoped = Config::load(&paths.config)?;
                let actual = machine_name(&name, &current).to_owned();
                if name == "touchid" && cfg!(target_os = "macos") {
                    if !scoped.keys.contains_key(&actual) {
                        ensure!(
                            actual == "touchid",
                            "configured Touch ID key {actual} is missing; inspect its registered source"
                        );
                        scoped.keys.insert(
                            actual.clone(),
                            KeyConfig {
                                kind: Some("secure-enclave".into()),
                                mode: Some(Mode::Prompt),
                                uses: Some(Many(vec![Use::Secrets])),
                                ..Default::default()
                            },
                        );
                    }
                    let p = scoped.resolve(&actual)?;
                    ensure!(
                        p.kind == "secure-enclave"
                            && p.mode == Mode::Prompt
                            && p.verify.as_deref() != Some("user-presence"),
                        "touchid requires a biometric Secure Enclave key"
                    );
                }
                inventory::provision(
                    &platform::Store,
                    &scoped,
                    &paths.config,
                    paths,
                    &mut current,
                    Some(&actual),
                )
                .with_context(|| format!("provision provider {name}"))?;
                if name == "touchid" && cfg!(target_os = "macos") {
                    current.touchid = Some(actual);
                    current.save(paths)?;
                }
            }
            row = inspect(&Config::load(&paths.config)?, &State::load(paths)?, &name)?;
        }
        rows.push(row);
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
