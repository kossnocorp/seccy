//! Declarative registration of hardware keys on macOS.
use crate::{AddKeyArgs, Output, inventory, secret_config, secret_manager, server};
use anyhow::{Context, Result, ensure};
use seccy_core::{Config, KeyConfig, KeyStore, state::State, storage::Paths};
use serde_json::json;
use std::{fs, io::Write, path::Path};
use toml_edit::{DocumentMut, Item, Table, value};

fn declaration(args: &AddKeyArgs) -> Result<(Table, KeyConfig)> {
    ensure!(
        seccy_core::config::valid_handle(&args.name) && args.name != "touchid",
        "invalid or reserved key name"
    );
    ensure!(
        !args.piv || args.kind.as_deref().is_none_or(|k| k == "piv"),
        "--piv conflicts with --kind"
    );
    let kind = args.kind.as_deref().or(args.piv.then_some("piv"));
    let mut entry = Table::new();
    for (field, val) in [
        ("kind", kind),
        ("mode", args.mode.as_deref()),
        ("verify", args.verify.as_deref()),
    ] {
        if let Some(val) = val {
            entry[field] = value(val);
        }
    }
    match args.uses.as_slice() {
        [] if kind == Some("piv") => entry["use"] = value("secrets"),
        [] => (),
        [one] => entry["use"] = value(one.as_str()),
        many => {
            entry["use"] = value(
                many.iter()
                    .map(String::as_str)
                    .collect::<toml_edit::Array>(),
            )
        }
    }
    if kind == Some("piv") && args.mode.is_none() {
        entry["mode"] = value("prompt");
    }
    let requested: KeyConfig =
        toml::from_str(&entry.to_string()).context("invalid key specifiers")?;
    Ok((entry, requested))
}

pub(crate) fn add(
    store: &impl KeyStore,
    args: &AddKeyArgs,
    paths: &Paths,
    output: &Output,
) -> Result<()> {
    let (entry, requested) = declaration(args)?;
    secret_config::config_dir(paths.config.parent().context("invalid config path")?)?;
    let _writer = secret_config::writer_lock(&paths.state, &paths.config)?;
    let mut config = Config::load(&paths.config)?;
    let declared = config.keys.contains_key(&args.name);
    config
        .keys
        .entry(args.name.clone())
        .or_insert_with(|| requested.clone());
    config.validate()?;
    let policy = config.resolve(&args.name)?;
    let key = &config.keys[&args.name];
    ensure!(
        requested.kind.as_ref().is_none_or(|k| k == &policy.kind)
            && requested.mode.is_none_or(|m| m == policy.mode)
            && requested
                .uses
                .as_ref()
                .is_none_or(|u| key.uses.as_ref().is_some_and(
                    |old| old.0.len() == u.0.len() && u.0.iter().all(|v| old.0.contains(v))
                )),
        "key {} has a conflicting configuration",
        args.name
    );
    if policy.kind == "piv" {
        ensure!(
            requested.verify.as_deref().is_none_or(|v| v == "pin-touch"),
            "direct PIV requires pin-touch verification"
        );
        config.configured_piv_binding(&args.name, &policy)?;
        let (created, binding) =
            secret_manager::attach_piv_locked(&args.name, paths, output, false)?;
        return output.emit(json!({"ok":true,"name":args.name,"bind":binding,"config":paths.config,"created":created}),
            &format!("Configured PIV identity {}", args.name));
    }
    policy.ensure_available()?;
    let _lock = server::lock(&paths.state.join("state.lock"))?;
    let mut state = State::load(paths)?;
    let effective = if let Some(old) = state.keys.get(&args.name) {
        ensure!(
            declared && !old.retired,
            "name already belongs to a registered key"
        );
        let pinned = old.pinned_policy();
        ensure!(
            policy.matches_existing(&pinned),
            "key {} has a conflicting pinned policy",
            args.name
        );
        pinned
    } else {
        policy.for_creation()
    };
    ensure!(
        requested.verify.is_none() || requested.verify == effective.verify,
        "key {} has a conflicting verification policy",
        args.name
    );
    if !declared {
        store.check_creation_policy(&effective)?;
        edit_config(&paths.config, |doc| insert_key(doc, &args.name, entry))?;
    }
    let result = inventory::provision(
        store,
        &config,
        &paths.config,
        paths,
        &mut state,
        Some(&args.name),
    )
    .with_context(|| {
        format!(
            "{} is configured; provisioning failed (retry with seccy provision {})",
            args.name, args.name
        )
    })?;
    output.emit(
        json!({"ok":true,"keys":result,"config":paths.config}),
        &format!("Provisioned {}", args.name),
    )
}

pub(crate) fn insert_key(doc: &mut DocumentMut, name: &str, entry: Table) -> Result<()> {
    ensure!(
        doc.get("keys")
            .and_then(Item::as_table_like)
            .is_none_or(|keys| !keys.contains_key(name)),
        "key {name} already exists"
    );
    if let Some(inline) = doc.get_mut("keys").and_then(Item::as_inline_table_mut) {
        inline.insert(name, entry.into_inline_table().into());
    } else {
        doc["keys"][name] = Item::Table(entry);
    }
    Ok(())
}

pub(crate) fn edit_config(
    path: &Path,
    edit: impl FnOnce(&mut DocumentMut) -> Result<()>,
) -> Result<()> {
    let original = match fs::symlink_metadata(path) {
        Ok(m) => {
            ensure!(
                m.is_file(),
                "config is not a regular file; use --config with its real path"
            );
            Some(fs::read_to_string(path)?)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let mut doc: DocumentMut = original.as_deref().unwrap_or("").parse()?;
    edit(&mut doc)?;
    let text = doc.to_string();
    ensure!(text.len() <= 1024 * 1024, "configuration exceeds 1 MiB");
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().context("invalid config path")?)?;
    temp.write_all(text.as_bytes())?;
    temp.as_file().sync_all()?;
    match original {
        Some(old) => {
            ensure!(
                fs::read_to_string(path)? == old,
                "config changed during registration; retry"
            );
            temp.persist(path)?;
        }
        None => {
            temp.persist_noclobber(path)?;
        }
    }
    Ok(())
}
