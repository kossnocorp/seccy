use super::*;
use std::{fs, path::Path};
use toml_edit::{DocumentMut, Item, Table, value};

pub(crate) fn register_piv(name: &str, paths: &Paths, output: &Output) -> Result<()> {
    let (created, binding) = attach_piv(name, paths, output, false)?;
    output.emit(
        json!({"ok":true,"name":name,"bind":binding,"config":paths.config,"created":created}),
        &format!("Configured PIV identity {name}"),
    )
}

pub(crate) fn attach_piv(
    name: &str,
    paths: &Paths,
    output: &Output,
    pending_only: bool,
) -> Result<(bool, String)> {
    ensure!(
        seccy_core::config::valid_handle(name) && name != "touchid",
        "invalid or reserved PIV identity name"
    );
    let path = &paths.config;
    let parent = path.parent().context("invalid config path")?;
    crate::secret_config::config_dir(parent)?;
    let _lock = crate::secret_config::writer_lock(&paths.state, path)?;
    let _state_lock = crate::inventory::read_lock(paths)?;
    ensure!(
        !State::load(paths)?.keys.contains_key(name),
        "name already belongs to a registered machine key"
    );
    let config = seccy_core::Config::load(path)?;
    let existing = if config.keys.contains_key(name) {
        let policy = config.resolve(name)?;
        ensure!(
            policy.kind == "piv",
            "key {name} is configured with a different provider"
        );
        config.configured_piv_binding(name, &policy)?
    } else {
        ensure!(!pending_only, "provider {name} is no longer configured");
        None
    };
    let mut cards = loop {
        let mut cards = seccy_macos::piv::setup_cards()?;
        let mut excluded = vec![];
        cards.retain(|card| {
            if let Some(b) = card.binding()
                && let Some((owner, _)) = config
                    .keys
                    .iter()
                    .find(|(n, k)| n.as_str() != name && k.bind.as_deref() == Some(b))
            {
                excluded.push(format!("{} already bound as {owner}", card.label()));
                return false;
            }
            existing.is_none() || existing == card.binding()
        });
        if !cards.is_empty() {
            break cards;
        }
        if !pending_only {
            ensure!(excluded.is_empty(), "{}", excluded.join("; "));
            anyhow::bail!("no matching PIV token for {name}; insert the intended YubiKey");
        }
        super::enroll::insert_key(name, output)?;
    };
    let labels = cards
        .iter()
        .map(|card| -> Result<_> {
            let slot = match card.binding() {
                Some(b) => envelope::fingerprint(b)?,
                None => "empty".into(),
            };
            Ok(format!("{} (slot 9d: {slot})", card.label()))
        })
        .collect::<Result<Vec<_>>>()?;
    let i = if cards.len() == 1 {
        0
    } else {
        crate::selection::choose(&labels, &format!("PIV key for {name}"), output)?
    };
    let card = cards.swap_remove(i);
    ensure!(
        !cards.iter().any(|other| other.label() == card.label()
            || (card.binding().is_some() && card.binding() == other.binding())),
        "ambiguous PIV token; connect only the intended key"
    );
    drop(cards);
    let action = if card.binding().is_some() {
        "Attach existing key"
    } else {
        "Generate and attach a P-256 key (PIN Always, Touch Always)"
    };
    crate::selection::confirm(&format!("{action} on {} for {name}?", labels[i]), output)?;
    let binding = card.finish(crate::selection::setup_secret)?;
    Ok((write_binding(path, name, &binding)?, binding))
}

fn write_binding(path: &Path, name: &str, binding: &str) -> Result<bool> {
    let config = seccy_core::Config::load(path)?;
    let declared = config.keys.contains_key(name);
    if declared {
        let p = config.resolve(name)?;
        ensure!(
            p.kind == "piv",
            "key {name} is already configured with a different provider"
        );
        if let Some(existing) = config.configured_piv_binding(name, &p)? {
            ensure!(
                existing == binding,
                "key {name} is already configured with a different binding"
            );
            return Ok(false);
        }
    }
    ensure!(
        !config
            .keys
            .values()
            .any(|k| k.bind.as_deref() == Some(binding)),
        "this credential already has a configured key name"
    );
    // Keep a machine-local declaration and its binding together. Reading
    // provenance rather than flattening the merged document preserves overlays.
    let prefix = format!("keys.{name}.");
    let path = config
        .sources
        .iter()
        .rev()
        .find(|s| {
            config
                .provenance
                .iter()
                .any(|(k, p)| k.starts_with(&prefix) && p == *s)
        })
        .map(|p| p.as_path())
        .unwrap_or(path);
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
    let mut entry = Table::new();
    for (field, val) in [
        ("kind", "piv"),
        ("use", "secrets"),
        ("mode", "prompt"),
        ("verify", "pin-touch"),
        ("slot", "9d"),
        ("bind", binding),
    ] {
        entry[field] = value(val);
    }
    if declared {
        doc["keys"][name]["bind"] = value(binding);
    } else if let Some(inline) = doc.get_mut("keys").and_then(Item::as_inline_table_mut) {
        inline.insert(name, entry.into_inline_table().into());
    } else {
        doc["keys"][name] = Item::Table(entry);
    }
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
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provision_fills_only_the_binding_in_the_declaring_layer() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let bind = format!(
            "{}{}",
            envelope::PIV_RECIPIENT,
            B64.encode(
                p256::SecretKey::from_slice(&[1; 32])
                    .unwrap()
                    .public_key()
                    .to_encoded_point(false)
            )
        );
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("config.toml");
        let overlay = dir.path().join("config.local.toml");
        fs::write(&base, "# shared\n").unwrap();
        let declaration = "[keys.yubikey1]\nkind = 'piv'\nuse = 'secrets' # keep me\n";
        fs::write(&overlay, declaration).unwrap();
        assert!(write_binding(&base, "yubikey1", &bind).unwrap());
        assert_eq!(fs::read_to_string(base.clone()).unwrap(), "# shared\n");
        assert_eq!(
            fs::read_to_string(overlay).unwrap(),
            format!("{declaration}bind = \"{bind}\"\n")
        );
        assert!(!write_binding(&base, "yubikey1", &bind).unwrap());
    }

    #[test]
    fn register_preserves_config_and_refuses_rebinding() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let bind = |n| {
            format!(
                "{}{}",
                envelope::PIV_RECIPIENT,
                B64.encode(
                    p256::SecretKey::from_slice(&[n; 32])
                        .unwrap()
                        .public_key()
                        .to_encoded_point(false)
                )
            )
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "# personal settings\n[secrets]\ndefault_provider='touchid'\n",
        )
        .unwrap();
        assert!(write_binding(&path, "work", &bind(1)).unwrap());
        let saved = fs::read_to_string(&path).unwrap();
        assert!(saved.contains("# personal settings"));
        assert!(!write_binding(&path, "work", &bind(1)).unwrap());
        assert!(write_binding(&path, "work", &bind(2)).is_err());
        fs::write(
            dir.path().join("config.local.toml"),
            "[keys.backup]\nkind='secure-enclave'\n",
        )
        .unwrap();
        assert!(write_binding(&path, "backup", &bind(2)).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), saved);
    }
}
