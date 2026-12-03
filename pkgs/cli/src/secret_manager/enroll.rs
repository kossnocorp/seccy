use super::*;
use seccy_core::config::{KeyConfig, Many, Use};

pub(super) fn insert_key(label: &str, output: &Output) -> Result<()> {
    ensure!(
        !output.structured() && std::io::stderr().is_terminal(),
        "insert the eligible PIV key for {label} and retry"
    );
    eprintln!("Insert the PIV key for {label}, then press Enter (q to cancel).");
    let mut tty = std::io::BufReader::new(std::fs::File::open("/dev/tty")?);
    let mut line = String::new();
    ensure!(
        std::io::BufRead::read_line(&mut tty, &mut line)? > 0 && line.trim().is_empty(),
        "enrollment cancelled"
    );
    Ok(())
}

fn matching_card(name: &str, expected: &str, output: &Output) -> Result<()> {
    loop {
        let count = seccy_macos::piv::connected()?
            .into_iter()
            .filter(|b| b == expected)
            .count();
        if count == 0 {
            insert_key(name, output)?;
            continue;
        }
        ensure!(
            count == 1,
            "multiple readers match {name}; connect only the intended key"
        );
        return Ok(());
    }
}

fn machine(
    handle: &str,
    keys: &seccy_core::Config,
    state: &mut State,
    paths: &Paths,
) -> Result<seccy_core::Identity> {
    if handle == "touchid" && state.touchid.is_none() && !state.keys.contains_key(handle) {
        ensure!(
            seccy_macos_ui::touch_id_available(),
            "Touch ID is unavailable on this Mac"
        );
        let mut scoped = keys.clone();
        scoped
            .keys
            .entry(handle.into())
            .or_insert_with(|| KeyConfig {
                kind: Some("secure-enclave".into()),
                mode: Some(Mode::Prompt),
                uses: Some(Many(vec![Use::Secrets])),
                ..Default::default()
            });
        check_configured_identity(&scoped, state, handle)?;
        let policy = scoped.resolve(handle)?;
        ensure!(
            policy.kind == "secure-enclave"
                && policy.mode == Mode::Prompt
                && policy.verify.as_deref() != Some("user-presence"),
            "touchid requires a biometric Secure Enclave key"
        );
        crate::inventory::provision(
            &seccy_macos::SecureEnclave,
            &scoped,
            &paths.config,
            paths,
            state,
            Some(handle),
        )?;
    }
    let name = if handle == "touchid" {
        state.touchid.as_deref().unwrap_or(handle)
    } else {
        handle
    };
    check_configured_identity(keys, state, name)?;
    let record = state
        .keys
        .get(name)
        .with_context(|| format!("key {name} is not provisioned; run seccy provision {name}"))?;
    ensure!(
        !record.retired
            && record.mode == Mode::Prompt
            && (handle != "touchid" || biometric(record)),
        "ineligible machine key {name}"
    );
    let identity = state
        .identity(&seccy_macos::SecureEnclave, name)?
        .context("missing machine key")?;
    ensure!(
        identity.permits(Use::Secrets),
        "key use does not permit secrets enrollment"
    );
    seccy_macos::SecureEnclave.crypto_check(&identity)?;
    Ok(identity)
}

pub(super) fn run(
    options: EnrollArgs,
    identity: Option<String>,
    paths: &Paths,
    keys: &seccy_core::Config,
    config: &mut Config,
    output: &Output,
) -> Result<()> {
    crate::server::private_dir(&paths.state)?;
    let _lock = crate::server::lock(&paths.state.join("state.lock"))?;
    let mut state = State::load(paths)?;
    ensure!(
        !matches!((&options.key,&identity),(Some(a),Some(b)) if a!=b),
        "conflicting enrollment identities"
    );
    let targets = if let Some(key) = options.key.or(identity) {
        vec![key]
    } else if let Some(defaults) = &keys.secrets.default_provider {
        defaults.0.clone()
    } else {
        let mut candidates = enrollment_candidates(&state);
        candidates.retain(|k| {
            (k == "touchid" || keys.keys.contains_key(k))
                && check_configured_identity(keys, &state, k).is_ok()
        });
        if seccy_macos_ui::touch_id_available() {
            let actual = state.touchid.as_deref().unwrap_or("touchid");
            candidates.retain(|s| s != actual && s != "touchid");
            candidates.push("touchid".into());
        }
        let mut connected = None;
        for key in keys.keys.keys() {
            if let Some(binding) = keys.configured_piv_binding(key, &keys.resolve(key)?)? {
                let cards = match &connected {
                    Some(c) => c,
                    None => connected.insert(seccy_macos::piv::connected()?),
                };
                if cards.iter().any(|b| b == binding) {
                    candidates.push(key.clone());
                }
            }
        }
        candidates.sort();
        ensure!(
            !candidates.is_empty(),
            "no provisioned provider is available to enroll; run seccy providers provision or connect a configured token"
        );
        crate::selection::choose_many(&candidates, "keys to enroll", output)?
            .into_iter()
            .map(|i| candidates[i].clone())
            .collect()
    };
    ensure!(
        targets.len() == 1 || options.name.is_none(),
        "--name requires a single enrollment target"
    );
    for name in &targets {
        ensure!(
            name == "touchid" || keys.keys.contains_key(name),
            "unconfigured enrollment identity {name}; register it with seccy providers add {name} --piv or configure a machine key first"
        );
    }
    let mut rows = vec![];
    let mut local = vec![];
    let mut used = BTreeSet::new();
    for handle in targets {
        ensure!(
            seccy_core::config::valid_handle(&handle),
            "invalid enrollment handle"
        );
        let expected = if keys.keys.contains_key(&handle) {
            keys.piv_binding(&handle, &keys.resolve(&handle)?)?
        } else {
            None
        };
        let (public, alias) = if let Some(binding) = expected {
            ensure!(
                handle != "touchid" && !state.keys.contains_key(&handle),
                "PIV identity conflicts with machine key {handle}"
            );
            matching_card(&handle, binding, output)?;
            let public = binding.to_owned();
            if let Some(alias) = &options.name {
                ensure!(
                    alias != "touchid" && !state.keys.contains_key(alias),
                    "PIV recipient alias conflicts with a local identity"
                );
                if keys.keys.contains_key(alias) {
                    ensure!(
                        keys.piv_binding(alias, &keys.resolve(alias)?)? == Some(&public),
                        "PIV recipient alias conflicts with configured key {alias}"
                    );
                }
            }
            (
                public,
                options.name.clone().unwrap_or_else(|| handle.clone()),
            )
        } else {
            let id = machine(&handle, keys, &mut state, paths)?;
            local.push(id.name.clone());
            let public = envelope::from_identity(&id)?;
            if handle == "touchid" {
                state.touchid = Some(id.name.clone());
            }
            let alias = options.name.clone().unwrap_or_else(|| {
                if let Some((alias, _)) = config.recipients.iter().find(|(_, b)| **b == public) {
                    alias.clone()
                } else if config.recipients.get(&handle).is_some_and(|b| b != &public) {
                    id.key_id()
                } else {
                    handle.clone()
                }
            });
            (public, alias)
        };
        ensure!(
            used.insert(public.clone()),
            "multiple enrollment targets refer to the same credential"
        );
        ensure!(
            !config
                .recipients
                .iter()
                .any(|(n, b)| n != &alias && b == &public),
            "credential already enrolled under a different name"
        );
        config.put_recipient(&alias, &public)?;
        rows.push(json!({"name":alias,"key":handle,"recipient":public,"fingerprint":envelope::fingerprint(&public)?}));
    }
    if !local.is_empty() {
        for name in local {
            state.keys.get_mut(&name).unwrap().secrets = true;
        }
        state.save(paths)?;
    }
    config.save()?;
    let mut result = if rows.len() == 1 {
        rows[0].clone()
    } else {
        json!({})
    };
    result["ok"] = true.into();
    result["file"] = json!(config.target);
    let text = rows
        .iter()
        .map(|r| {
            format!(
                "Recipient {}: {}",
                r["name"].as_str().unwrap(),
                r["recipient"].as_str().unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    result["recipients"] = rows.into();
    output.emit(result, &text)
}
