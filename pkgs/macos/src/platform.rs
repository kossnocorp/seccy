use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use core_foundation::base::{CFType, TCFType};
use seccy_core::presentation::{Activity, Operation};
use seccy_core::{Caller, Identity, KeyStore, Mode, ProcessInfo};
pub use seccy_macos_ui::SecretInfo;
use seccy_macos_ui::{Authorization, Request};
use security_framework::{
    access_control::{ProtectionMode, SecAccessControl},
    item::{ItemSearchOptions, KeyClass, Location, Reference, SearchResult},
    key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token},
};
use security_framework_sys::access_control::{
    kSecAccessControlBiometryAny, kSecAccessControlBiometryCurrentSet,
    kSecAccessControlPrivateKeyUsage, kSecAccessControlUserPresence,
};
use std::os::{fd::AsRawFd, unix::net::UnixStream};

pub struct SecureEnclave;
type ManagedItem<'a> = (&'a Identity, &'a str, &'a SecretInfo);

const ENCRYPTION_ALGORITHM: Algorithm = Algorithm::ECIESEncryptionCofactorX963SHA256AESGCM;
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
const ENVELOPE_PREFIX: &str = "seccy:v1:";

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    algorithm: String,
    fingerprint: String,
    ciphertext: String,
}

fn decode_envelope(value: &str, expected: &Identity) -> Result<Vec<u8>> {
    if let Some(suite) = expected.kem() {
        return crate::kem::decode(suite, value);
    }
    ensure!(value.len() <= 128 * 1024, "ciphertext is too large");
    let encoded = value
        .strip_prefix(ENVELOPE_PREFIX)
        .context("unsupported seccy ciphertext format")?;
    let envelope: Envelope = serde_json::from_slice(
        &STANDARD
            .decode(encoded)
            .context("invalid ciphertext encoding")?,
    )
    .map_err(|_| anyhow!("invalid ciphertext envelope"))?;
    ensure!(
        envelope.algorithm == "ECIES-P256-X963-SHA256-AESGCM",
        "unsupported encryption algorithm"
    );
    ensure!(
        envelope.fingerprint == expected.fingerprint,
        "ciphertext recipient does not match selected key"
    );
    let ciphertext = STANDARD
        .decode(&envelope.ciphertext)
        .context("invalid encrypted payload encoding")?;
    ensure!(
        ciphertext.len() >= 81 && ciphertext.len() <= MAX_SECRET_BYTES + 256,
        "invalid encrypted payload size"
    );
    Ok(ciphertext)
}

impl SecureEnclave {
    pub fn remove(&self, name: &str) -> Result<()> {
        for mode in [Mode::Prompt, Mode::Notify] {
            if let Some(suite) = crate::kem::storage_suite(name) {
                crate::kem::remove(name, mode, suite)?;
            }
            let result = ItemSearchOptions::new()
                .key_class(KeyClass::private())
                .label(&label(name, mode))
                .case_insensitive(Some(false))
                .ignore_legacy_keychains()
                .delete();
            match result {
                Ok(()) => (),
                Err(e) if e.code() == -25300 => (),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub fn managed_names(&self) -> Result<Vec<String>> {
        let result = ItemSearchOptions::new()
            .key_class(KeyClass::private())
            .ignore_legacy_keychains()
            .load_attributes(true)
            .limit(security_framework::item::Limit::All)
            .search();
        let items = match result {
            Ok(items) => items,
            Err(e) if e.code() == -25300 => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let mut names = crate::kem::names()?;
        for item in items {
            if let Some(attributes) = item.simplify_dict()
                && let Some(label) = attributes.get("labl")
            {
                for prefix in ["seccy.v1.prompt.", "seccy.v1.notify."] {
                    if let Some(name) = label.strip_prefix(prefix)
                        && !name.is_empty()
                        && name.len() <= 64
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    {
                        names.push(name.to_owned());
                    }
                }
            }
        }
        names.sort();
        names.dedup();
        Ok(names)
    }

    pub fn crypto_check(&self, expected: &Identity) -> Result<()> {
        if let Some(suite) = expected.kem() {
            let key = crate::kem::lookup(&expected.storage_id, expected.mode, suite)?
                .context("missing ML-KEM key")?;
            ensure!(key.blob == expected.blob, "key binding changed");
            return Ok(());
        }
        use security_framework_sys::key::{
            SecKeyIsAlgorithmSupported, kSecKeyOperationTypeDecrypt, kSecKeyOperationTypeEncrypt,
        };
        let key = lookup(&expected.storage_id, expected.mode)?.context("key no longer exists")?;
        ensure!(
            identity(&key, &expected.name, expected.mode)?.blob == expected.blob,
            "key changed; restart agent"
        );
        let public = key.public_key().context("read public key")?;
        // SAFETY: live SecKey references; capability queries perform no private operation.
        let supported = unsafe {
            SecKeyIsAlgorithmSupported(
                key.as_concrete_TypeRef(),
                kSecKeyOperationTypeDecrypt,
                ENCRYPTION_ALGORITHM.into(),
            ) != 0
                && SecKeyIsAlgorithmSupported(
                    public.as_concrete_TypeRef(),
                    kSecKeyOperationTypeEncrypt,
                    ENCRYPTION_ALGORITHM.into(),
                ) != 0
        };
        ensure!(
            supported,
            "key does not support ECIES encryption/decryption"
        );
        Ok(())
    }

    /// Public-key encryption requires no biometric authorization.
    pub fn encrypt(&self, expected: &Identity, plaintext: &[u8]) -> Result<String> {
        ensure!(plaintext.len() <= MAX_SECRET_BYTES, "secret exceeds 64 KiB");
        if let Some(suite) = expected.kem() {
            return crate::kem::wrap(suite, std::str::from_utf8(&expected.blob)?, plaintext);
        }
        let key = lookup(&expected.storage_id, expected.mode)?.context("key no longer exists")?;
        ensure!(
            identity(&key, &expected.name, expected.mode)?.blob == expected.blob,
            "key changed; restart agent"
        );
        let public = key.public_key().context("read public key")?;
        encrypt_envelope(&public, expected, plaintext)
    }

    pub fn decrypt(&self, expected: &Identity, value: &str, caller: &Caller) -> Result<Vec<u8>> {
        self.decrypt_secret(expected, value, caller, None)
    }

    /// Share authorization only within this explicitly named batch, never across requests.
    pub fn decrypt_secrets(
        &self,
        items: &[ManagedItem<'_>],
        caller: &Caller,
    ) -> Result<Vec<zeroize::Zeroizing<Vec<u8>>>> {
        unwrap_batch(
            items,
            |prompts| {
                let details = caller.managed_secrets_description(
                    &prompts
                        .iter()
                        .map(|(_, _, info)| info.name.as_str())
                        .collect::<Vec<_>>(),
                    &prompts
                        .iter()
                        .map(|(key, _, _)| key.name.as_str())
                        .collect::<Vec<_>>(),
                );
                authentication_context(
                    Mode::Prompt,
                    &details,
                    &prompts.iter().map(|(key, _, _)| *key).collect::<Vec<_>>(),
                    caller,
                    &caller.activity(
                        &prompts
                            .iter()
                            .map(|(key, _, _)| key.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", "),
                        Operation::Secrets {
                            names: prompts
                                .iter()
                                .map(|(_, _, info)| info.name.clone())
                                .collect(),
                        },
                    ),
                    None,
                    prompts.iter().map(|(_, _, info)| (*info).clone()).collect(),
                )?
                .context("missing prompt authorization")
            },
            |expected, ciphertext, context| {
                if let Some(suite) = expected.kem() {
                    return crate::kem::open(expected, suite, ciphertext, context);
                }
                let key = lookup_with_context(
                    &expected.storage_id,
                    expected.mode,
                    as_cf_context(context),
                )?
                .context("key no longer exists")?;
                ensure!(
                    identity(&key, &expected.name, expected.mode)?.blob == expected.blob,
                    "key changed; restart agent"
                );
                key.decrypt_data(ENCRYPTION_ALGORITHM, ciphertext)
                    .map_err(|e| private_operation_error(expected, "decryption", &e))
            },
        )
    }

    /// Name is display context only; managed envelopes authenticate it separately.
    pub fn decrypt_secret(
        &self,
        expected: &Identity,
        value: &str,
        caller: &Caller,
        info: Option<&SecretInfo>,
    ) -> Result<Vec<u8>> {
        let ciphertext = decode_envelope(value, expected)?;
        let name = info.map(|info| info.name.as_str());
        let details = if let Some(name) = name {
            ensure!(
                seccy_core::envelope::valid_name(name),
                "invalid secret name"
            );
            expected.managed_secret_description(name, caller)
        } else {
            expected.decrypt_description(
                expected
                    .kem()
                    .map_or("ECIES P-256/SHA-256/AES-GCM", |k| k.name()),
                caller,
            )
        };
        let activity = caller.activity(
            &expected.name,
            Operation::Secret {
                name: name.map(str::to_owned),
            },
        );
        let context = authentication_context(
            expected.mode,
            &details,
            &[expected],
            caller,
            &activity,
            None,
            info.into_iter().cloned().collect(),
        )?;
        let plaintext = if let Some(suite) = expected.kem() {
            crate::kem::open(expected, suite, &ciphertext, context.as_ref())?
        } else {
            let key = lookup_with_context(
                &expected.storage_id,
                expected.mode,
                as_cf_context(context.as_ref()),
            )?
            .context("key no longer exists")?;
            ensure!(
                identity(&key, &expected.name, expected.mode)?.blob == expected.blob,
                "key changed; restart agent"
            );
            tracing::info!(event = "decrypt_requested", key = %expected.name, fingerprint = %expected.fingerprint,
            caller_json = %serde_json::to_string(caller)?);
            key.decrypt_data(ENCRYPTION_ALGORITHM, &ciphertext)
                .map_err(|e| private_operation_error(expected, "decryption", &e))?
        };
        ensure!(
            plaintext.len() <= MAX_SECRET_BYTES,
            "decrypted secret exceeds 64 KiB"
        );
        if expected.mode == Mode::Notify && info.is_none() {
            let notification = activity.notification();
            notify(&notification.title, &notification.body)?;
            tracing::info!(event = "notification_submitted");
        }
        tracing::info!(event = "secret_decrypted", key = %expected.name);
        Ok(plaintext)
    }
}

fn unwrap_batch<T>(
    items: &[ManagedItem<'_>],
    authorize: impl FnOnce(&[ManagedItem<'_>]) -> Result<T>,
    mut unwrap: impl FnMut(&Identity, &[u8], Option<&T>) -> Result<Vec<u8>>,
) -> Result<Vec<zeroize::Zeroizing<Vec<u8>>>> {
    ensure!(!items.is_empty(), "empty secrets batch");
    let ciphertexts = items
        .iter()
        .map(|(identity, value, info)| {
            ensure!(
                seccy_core::envelope::valid_name(&info.name),
                "invalid secret name"
            );
            decode_envelope(value, identity)
        })
        .collect::<Result<Vec<_>>>()?;
    let prompts: Vec<_> = items
        .iter()
        .copied()
        .filter(|(key, _, _)| key.mode == Mode::Prompt)
        .collect();
    let context = (!prompts.is_empty())
        .then(|| authorize(&prompts))
        .transpose()?;
    let mut results = vec![zeroize::Zeroizing::new(Vec::new()); items.len()];
    // The native prompt can occur during unwrap itself. Finish prompt operations
    // before using any notify key, even if a notify item came first on the wire.
    for (mode, auth) in [(Mode::Prompt, context.as_ref()), (Mode::Notify, None)] {
        for (i, &(key, _, _)) in items
            .iter()
            .enumerate()
            .filter(|(_, item)| item.0.mode == mode)
        {
            let value = zeroize::Zeroizing::new(unwrap(key, &ciphertexts[i], auth)?);
            ensure!(
                value.len() <= MAX_SECRET_BYTES,
                "decrypted secret exceeds 64 KiB"
            );
            results[i] = value;
        }
    }
    Ok(results)
}

/// Managed success is reported after the caller authenticates the entire payload,
/// not merely after Secure Enclave unwraps a file key.
pub fn notify_managed<'a>(
    caller: &Caller,
    items: impl IntoIterator<Item = (&'a Identity, &'a str)>,
) -> Result<()> {
    let (keys, names): (Vec<_>, Vec<_>) = items
        .into_iter()
        .filter(|(key, _)| key.mode == Mode::Notify)
        .map(|(key, name)| (key.name.as_str(), name.to_owned()))
        .unzip();
    let operation = match names.as_slice() {
        [] => return Ok(()),
        [name] => Operation::Secret {
            name: Some(name.clone()),
        },
        _ => Operation::Secrets { names },
    };
    let notice = caller.activity(&keys.join(", "), operation).notification();
    notify(&notice.title, &notice.body)
}

fn encrypt_envelope(public: &SecKey, expected: &Identity, plaintext: &[u8]) -> Result<String> {
    ensure!(plaintext.len() <= MAX_SECRET_BYTES, "secret exceeds 64 KiB");
    let ciphertext = public
        .encrypt_data(ENCRYPTION_ALGORITHM, plaintext)
        .map_err(|_| anyhow!("ECIES encryption failed; key or algorithm unavailable"))?;
    let envelope = Envelope {
        algorithm: "ECIES-P256-X963-SHA256-AESGCM".into(),
        fingerprint: expected.fingerprint.clone(),
        ciphertext: STANDARD.encode(ciphertext),
    };
    Ok(format!(
        "{ENVELOPE_PREFIX}{}",
        STANDARD.encode(serde_json::to_vec(&envelope)?)
    ))
}

/// Encrypt to a distributed public recipient without querying any local private key.
pub fn wrap_secret_key(recipient: &str, file_key: &[u8]) -> Result<String> {
    if let Some(suite) = seccy_core::kem::Kem::from_recipient(recipient) {
        ensure!(file_key.len() == 32, "invalid payload key");
        return crate::kem::wrap(suite, recipient, file_key);
    }
    if recipient.starts_with(seccy_core::envelope::PIV_RECIPIENT) {
        return crate::piv::wrap(recipient, file_key);
    }
    use core_foundation::{
        data::CFData, dictionary::CFDictionary, error::CFError, string::CFString,
    };
    use security_framework_sys::{
        item::{
            kSecAttrKeyClass, kSecAttrKeyClassPublic, kSecAttrKeyType,
            kSecAttrKeyTypeECSECPrimeRandom,
        },
        key::SecKeyCreateWithData,
    };
    let point = seccy_core::envelope::point(recipient)?;
    let expected = Identity::new("recipient", Mode::Prompt, &point)?;
    // SAFETY: constant attribute strings and CF objects remain live across the call;
    // the returned owned reference is wrapped exactly once.
    let public = unsafe {
        let attributes = CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecAttrKeyType),
                CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrKeyClass),
                CFString::wrap_under_get_rule(kSecAttrKeyClassPublic),
            ),
        ]);
        let data = CFData::from_buffer(&point);
        let mut error = std::ptr::null_mut();
        let key = SecKeyCreateWithData(
            data.as_concrete_TypeRef(),
            attributes.as_concrete_TypeRef(),
            &mut error,
        );
        if !error.is_null() {
            let _error = CFError::wrap_under_create_rule(error);
            bail!("cannot import public recipient");
        }
        ensure!(!key.is_null(), "cannot import public recipient");
        SecKey::wrap_under_create_rule(key)
    };
    encrypt_envelope(&public, &expected, file_key)
}

// Only interpret argv on a Seccy batch-decryption peer. Never scan a shell
// script or re-tokenize an argument that happens to contain spaces or "--".
fn exec_target(args: &[String]) -> Option<(&[String], &[String])> {
    let boundary = args.iter().position(|s| s == "--")?;
    let mut words = args.get(1..boundary)?.iter();
    let mut secrets = false;
    while let Some(word) = words.next() {
        match word.as_str() {
            "s" | "secrets" if !secrets => secrets = true,
            "x" | "exec" => {
                let tail = &args[boundary + 1..];
                return tail
                    .first()
                    .filter(|s| !s.is_empty())
                    .map(|_| (words.as_slice(), tail));
            }
            "-g" | "--global" if secrets => {}
            "-c" | "--c" | "--config" | "--global-secrets" | "--gs" | "-s" | "--secrets"
            | "--file" | "-i" | "--identity" | "-p" | "--profile" => {
                words.next()?;
            }
            s if s.starts_with('-') && s.contains('=') => {}
            _ => return None,
        }
    }
    None
}

fn executable_candidate(program: &str, cwd: Option<&str>) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    use std::path::PathBuf;
    let locate = |p: PathBuf| {
        let path = if p.is_absolute() {
            p
        } else {
            PathBuf::from(cwd?).join(p)
        };
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        (path.is_file() && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0)
            .then(|| path.to_str().map(str::to_owned))
            .flatten()
    };
    if program.contains('/') {
        return locate(program.into());
    }
    let search = std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into());
    std::env::split_paths(&search).find_map(|dir| locate(dir.join(program)))
}

fn authentication_context(
    mode: Mode,
    details: &str,
    keys: &[&Identity],
    caller: &Caller,
    activity: &Activity,
    signing: Option<(&[u8], &seccy_core::payload::Payload)>,
    secret_info: Vec<SecretInfo>,
) -> Result<Option<Authorization>> {
    let capture_directory = std::env::var("SECCY_CAPTURE_DIR")
        .ok()
        .filter(|path| !path.is_empty());
    if mode != Mode::Prompt && capture_directory.is_none() {
        return Ok(None);
    }
    let request = make_request(details, keys, caller, activity, signing, secret_info)?;
    if let Some(directory) = capture_directory
        && let Err(error) = seccy_macos_ui::capture(&request, &directory, mode.as_str())
    {
        tracing::warn!(event = "capture_failed", error = %error, directory);
        eprintln!("Seccy request capture failed: {error:#}");
    }
    if mode == Mode::Prompt {
        let allows_password = !keys.is_empty() && keys.iter().all(|key| key.allows_password);
        seccy_macos_ui::authenticate(&request, allows_password).map(Some)
    } else {
        Ok(None)
    }
}

pub(crate) fn make_request(
    details: &str,
    keys: &[&Identity],
    caller: &Caller,
    activity: &Activity,
    signing: Option<(&[u8], &seccy_core::payload::Payload)>,
    secret_info: Vec<SecretInfo>,
) -> Result<Request> {
    let git_operation = matches!(
        activity.operation,
        Operation::GitCommit
            | Operation::GitTag
            | Operation::GitData
            | Operation::Ssh {
                git_operation: Some(_),
                ..
            }
    );
    let application = caller
        .process
        .iter()
        .chain(&caller.ancestors)
        .find(|process| {
            git_operation
                && process
                    .executable
                    .as_deref()
                    .and_then(|p| p.rsplit('/').next())
                    == Some("git")
        })
        .or(caller.process.as_ref());
    let app_name = application
        .and_then(|process| {
            process.details.applications.iter().find(|app| {
                app.executable.as_deref().is_some_and(|name| {
                    process.executable.as_deref()
                        == Some(format!("{}/Contents/MacOS/{name}", app.bundle_path).as_str())
                })
            })
        })
        .and_then(|app| app.name.as_deref())
        .or_else(|| application.map(|process| process.name.as_str()))
        .unwrap_or_else(|| {
            caller
                .executable
                .rsplit('/')
                .next()
                .unwrap_or(&caller.executable)
        });
    let paths = seccy_core::storage::Paths::from_env().ok();
    let directory = caller
        .process
        .iter()
        .chain(&caller.ancestors)
        .find_map(|p| p.details.working_directory.clone());
    let mut refs = Vec::new();
    if caller.process.is_none() {
        refs.push(seccy_ui::prompt::ProcessRef {
            pid: caller.pid,
            label: caller
                .executable
                .rsplit('/')
                .next()
                .unwrap_or(&caller.executable)
                .to_owned(),
        });
    }
    refs.extend(caller.process.iter().chain(&caller.ancestors).map(|p| {
        let label = match &p.details.command {
            Some(cmd) if cmd.tool == "git" && cmd.subcommand.is_some() => format!(
                "{} {}",
                p.name,
                cmd.subcommand.as_deref().unwrap_or_default()
            ),
            _ => p.name.clone(),
        };
        seccy_ui::prompt::ProcessRef { pid: p.pid, label }
    }));
    let command = caller.process.as_ref().and_then(|p| {
        if !matches!(activity.operation, Operation::Secrets { .. })
            || p.executable.as_deref()?.rsplit('/').next()? != "seccy"
        {
            return None;
        }
        let (specs, args) = exec_target(p.details.arguments.as_deref()?)?;
        let candidate = executable_candidate(&args[0], p.details.working_directory.as_deref());
        // Match against the names in this request; option values are not bindings.
        let mut words = specs.iter();
        let mut bindings = Vec::new();
        while let Some(spec) = words.next() {
            if matches!(
                spec.as_str(),
                "-c" | "--c"
                    | "--config"
                    | "--global-secrets"
                    | "--gs"
                    | "-s"
                    | "--secrets"
                    | "--file"
                    | "-i"
                    | "--identity"
                    | "-p"
                    | "--profile"
                    | "-b"
                    | "--bundle"
                    | "--bundles"
            ) {
                words.next();
                continue;
            }
            let (source, destination) = spec
                .split_once(':')
                .map_or((spec.as_str(), None), |(s, d)| (s, Some(d)));
            if secret_info.iter().any(|s| s.name == source)
                && destination.is_none_or(seccy_core::envelope::valid_name)
            {
                bindings.push(seccy_ui::prompt::SecretBinding {
                    source: source.into(),
                    destination: destination.map(str::to_owned),
                });
            }
        }
        Some(seccy_ui::prompt::PlannedCommand {
            argv: args.to_vec(),
            candidate,
            bindings,
        })
    });
    let request = Request {
        secret_info,
        presentation: seccy_ui::prompt::Prompt::with_command(
            &activity.operation,
            refs,
            directory.as_deref(),
            &keys.iter().map(|k| k.name.clone()).collect::<Vec<_>>(),
            command,
        )
        .with_origin(directory.as_deref().and_then(crate::origin::probe)),
        ancestry_interruption: caller.ancestry_interruption.clone(),
        diagnostics: serde_json::to_string_pretty(&serde_json::json!({
            "peer_pid": caller.pid,
            "peer_uid": caller.peer_uid,
            "peer_gid": caller.peer_gid,
            "executable": caller.executable,
            "details": details,
            "signing": signing.map(|(bytes, payload)| serde_json::json!({
                "byte_count": bytes.len(),
                "decoded": payload,
                "raw_base64": STANDARD.encode(bytes),
                "utf8": std::str::from_utf8(bytes).ok(),
            })),
        }))?,
        details: details.into(),
        content: activity.content(false),
        pid_label: seccy_macos_ui::pid_label(caller.pid),
        key: keys
            .iter()
            .map(|k| k.name.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        fingerprint: keys
            .iter()
            .map(|k| k.fingerprint.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        key_info: keys
            .iter()
            .map(|k| seccy_macos_ui::KeyInfo {
                name: k.name.clone(),
                fingerprint: k.fingerprint.clone(),
                algorithm: k
                    .kem()
                    .map(|s| s.name().to_owned())
                    .or_else(|| k.public_key.split_whitespace().next().map(str::to_owned)),
                public_key_path: paths.as_ref().map(|p| p.public_key(&k.name)),
            })
            .collect(),
        executable: caller.executable.clone(),
        pid: caller.pid,
        header: activity.header(app_name),
        app_pid: application.map_or(caller.pid, |process| process.pid),
        working_directory: directory,
        processes: caller
            .process
            .iter()
            .chain(caller.ancestors.iter())
            .map(|process| seccy_macos_ui::Process {
                limited: process.details.fallback_reason.is_some(),
                diagnostics: serde_json::to_string_pretty(process)
                    .expect("process snapshots serialize as JSON"),
                pid: process.pid,
                pid_label: seccy_macos_ui::pid_label(process.pid),
                name: process.name.clone(),
                executable: process.executable.clone(),
                start_seconds: process.start_time_unix_seconds,
                start_microseconds: process.start_time_microseconds,
                bundle_paths: process
                    .details
                    .applications
                    .iter()
                    .map(|app| app.bundle_path.clone())
                    .collect(),
            })
            .collect(),
    };
    Ok(request)
}

fn as_cf_context(context: Option<&Authorization>) -> Option<CFType> {
    context.map(|authorization| {
        // SAFETY: Security.framework accepts this retained LAContext. It is used
        // only for this operation/batch and invalidated by Authorization::drop.
        unsafe {
            CFType::wrap_under_get_rule(
                (authorization.context() as *const objc2_local_authentication::LAContext).cast(),
            )
        }
    })
}

fn label(name: &str, mode: Mode) -> String {
    format!("seccy.v1.{}.{name}", mode.as_str())
}

fn lookup(name: &str, mode: Mode) -> Result<Option<SecKey>> {
    lookup_with_context(name, mode, None)
}

fn lookup_with_context(name: &str, mode: Mode, context: Option<CFType>) -> Result<Option<SecKey>> {
    let result = ItemSearchOptions::new()
        .local_authentication_context(context)
        .key_class(KeyClass::private())
        .label(&label(name, mode))
        .case_insensitive(Some(false))
        .ignore_legacy_keychains()
        .load_refs(true)
        .search();
    match result {
        Ok(items) => match items.into_iter().next() {
            Some(SearchResult::Ref(Reference::Key(key))) => Ok(Some(key)),
            _ => bail!("keychain returned an unexpected item"),
        },
        Err(error) if error.code() == -25300 => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn identity(key: &SecKey, name: &str, mode: Mode) -> Result<Identity> {
    let public = key.public_key().context("read Secure Enclave public key")?;
    let point = public
        .external_representation()
        .context("export public key")?;
    Identity::new(name, mode, point.bytes())
}

impl KeyStore for SecureEnclave {
    fn check_creation_policy(&self, policy: &seccy_core::config::Resolved) -> Result<()> {
        if policy
            .algorithm
            .as_deref()
            .and_then(seccy_core::kem::Kem::parse)
            .is_some()
        {
            ensure!(
                crate::kem::available(),
                "ML-KEM requires macOS 26+ and a compatible Secure Enclave"
            );
        }
        Ok(())
    }
    fn create_generation(&self, name: &str, mode: Mode) -> Result<Identity> {
        self.create_with_verification(name, mode, "biometry-any")
    }

    fn create_generation_with_policy(
        &self,
        name: &str,
        policy: &seccy_core::config::Resolved,
    ) -> Result<Identity> {
        if let Some(suite) = policy
            .algorithm
            .as_deref()
            .and_then(seccy_core::kem::Kem::parse)
        {
            return crate::kem::create(name, policy, suite);
        }
        self.create_with_verification(
            name,
            policy.mode,
            policy.verify.as_deref().unwrap_or("biometry-any"),
        )
    }

    fn provision(&self, name: &str, mode: Mode) -> Result<(Identity, bool)> {
        if let Some(suite) = crate::kem::storage_suite(name) {
            if let Some(identity) = crate::kem::lookup(name, mode, suite)? {
                return Ok((identity, false));
            }
            ensure!(lookup(name, mode)?.is_some(), "missing ML-KEM generation");
        }
        self.provision_with_verification(name, mode, "biometry-any")
    }

    fn identity(&self, name: &str, mode: Mode) -> Result<Option<Identity>> {
        if let Some(suite) = crate::kem::storage_suite(name)
            && let Some(identity) = crate::kem::lookup(name, mode, suite)?
        {
            return Ok(Some(identity));
        }
        lookup(name, mode)?
            .map(|key| identity(&key, name, mode))
            .transpose()
    }

    fn sign(
        &self,
        expected: &Identity,
        message: &[u8],
        caller: &Caller,
        payload: &seccy_core::payload::Payload,
    ) -> Result<Vec<u8>> {
        let details = expected.sign_description(message.len(), caller, payload);
        // Fresh context for every signature, attached to the actual key operation.
        // Keychain ACLs still enforce the creation-time verification policy; this only customizes UI.
        let activity = caller.signing_activity(&expected.name, payload);
        let context = authentication_context(
            expected.mode,
            &details,
            &[expected],
            caller,
            &activity,
            Some((message, payload)),
            vec![],
        )?;
        let cf_context = as_cf_context(context.as_ref());
        let key = lookup_with_context(&expected.storage_id, expected.mode, cf_context)?
            .context("key no longer exists")?;
        ensure!(
            identity(&key, &expected.name, expected.mode)?.blob == expected.blob,
            "key changed; restart agent"
        );
        let signature = key
            .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, message)
            .map_err(|e| private_operation_error(expected, "signing", &e))?;
        if expected.mode == Mode::Notify {
            let notification = activity.notification();
            notify(&notification.title, &notification.body)?;
            tracing::info!(event = "notification_submitted");
        }
        Ok(signature)
    }
}

// Error -3 is corruptedData, not proof that enrollment changed. Never infer
// biometric changes from a localized error description or a bare numeric code.
fn invalidation_hint(mode: Mode, domain: &str, code: isize) -> Option<&'static str> {
    if mode != Mode::Prompt || domain != "CryptoTokenKit" {
        return None;
    }
    match code {
        -3 => Some(
            "Touch ID enrollment may have changed, or key data is damaged. Adding/removing fingerprints invalidates keys created with biometry-current-set.",
        ),
        -10 => Some(
            "The device key was invalidated. A Touch ID enrollment change can invalidate keys created with biometry-current-set.",
        ),
        _ => None,
    }
}

fn private_operation_error(
    expected: &Identity,
    operation: &str,
    error: &core_foundation::error::CFError,
) -> anyhow::Error {
    let domain = error.domain().to_string();
    let code = error.code();
    let Some(hint) = invalidation_hint(expected.mode, &domain, code) else {
        return anyhow!("Secure Enclave {operation} failed ({domain} {code}): {error}");
    };
    let message = format!(
        "Key {}: {hint} Run seccy rebuild {}. For secrets, check the file for other recipients; reencrypt on a working recipient machine or re-enter values with seccy secrets reset.",
        expected.name, expected.name
    );
    // A failed SSH connection can try the same key many times. Notifications
    // are best effort and must never replace the original operation failure.
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let show = LAST
        .lock()
        .map(|mut last| {
            if last.is_some_and(|at| at.elapsed() < std::time::Duration::from_secs(60)) {
                false
            } else {
                *last = Some(std::time::Instant::now());
                true
            }
        })
        .unwrap_or(false);
    let brief = format!(
        "Key {} is unavailable, possibly after a Touch ID change. Run seccy rebuild {}. For secrets, use another recipient or seccy secrets reset.",
        expected.name, expected.name
    );
    if show && let Err(e) = notify("seccy: key unavailable", &brief) {
        tracing::warn!(event = "key_failure_notification_failed", error = %e);
    }
    anyhow!("Secure Enclave {operation} failed ({domain} {code}): {error}. {message}")
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    #[test]
    fn corrupted_data_is_only_a_hint_and_cancellation_is_not_invalidation() {
        let hint = invalidation_hint(Mode::Prompt, "CryptoTokenKit", -3).unwrap();
        assert!(hint.contains("may have changed"));
        for code in [-4, -5, -9] {
            assert!(invalidation_hint(Mode::Prompt, "CryptoTokenKit", code).is_none());
        }
        assert!(invalidation_hint(Mode::Notify, "CryptoTokenKit", -3).is_none());
        assert!(invalidation_hint(Mode::Prompt, "OtherDomain", -3).is_none());
        assert!(invalidation_hint(Mode::Prompt, "CryptoTokenKit", -10).is_some());
    }
}

fn notify(title: &str, message: &str) -> Result<()> {
    seccy_macos_ui::notify(title, message)
}

pub fn caller(stream: &UnixStream) -> Result<Caller> {
    let fd = stream.as_raw_fd();
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: valid socket and writable uid/gid pointers.
    ensure!(
        unsafe { libc::getpeereid(fd, &mut uid, &mut gid) } == 0,
        "cannot identify socket peer"
    );
    ensure!(
        uid == unsafe { libc::geteuid() },
        "socket peer belongs to another user"
    );
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of_val(&pid) as libc::socklen_t;
    // LOCAL_PEERPID is a kernel-attested PID, not a client-provided agent field.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    ensure!(result == 0 && pid > 0, "cannot identify socket peer PID");
    caller_snapshot(pid, uid, gid)
}

pub(crate) fn caller_snapshot(pid: i32, uid: u32, gid: u32) -> Result<Caller> {
    let executable = executable(pid).context("cannot resolve socket peer executable")?;
    let snapshot = process_info(pid);
    let mut interruption = snapshot
        .as_ref()
        .err()
        .map(|error| format!("PID {pid}: {error:#}"));
    let process = snapshot.ok();
    let mut ancestors = Vec::new();
    let mut parent_pid = process.as_ref().map(|p| p.parent_pid).unwrap_or(0);
    while parent_pid > 0 {
        if ancestors.len() == 16 {
            interruption = Some(format!("PID {parent_pid}: 16-ancestor limit reached"));
            break;
        }
        if parent_pid == pid || ancestors.iter().any(|p: &ProcessInfo| p.pid == parent_pid) {
            interruption = Some(format!("PID {parent_pid}: repeated parent"));
            break;
        }
        let parent = match process_info(parent_pid) {
            Ok(parent) => parent,
            Err(error) => {
                interruption = Some(format!("PID {parent_pid}: {error:#}"));
                break;
            }
        };
        if let Some(child) = ancestors.last().or(process.as_ref())
            && (
                parent.start_time_unix_seconds,
                parent.start_time_microseconds,
            ) > (child.start_time_unix_seconds, child.start_time_microseconds)
        {
            interruption = Some(format!(
                "PID {parent_pid}: parent identity changed (started after child)"
            ));
            break;
        }
        parent_pid = parent.parent_pid;
        ancestors.push(parent);
    }
    Ok(Caller {
        pid,
        executable,
        peer_uid: uid,
        peer_gid: gid,
        process,
        ancestors,
        ancestry_interruption: interruption,
    })
}

fn executable(pid: i32) -> Option<String> {
    let mut path = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: path is a writable buffer of the supplied size.
    let n = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    if n <= 0 {
        return None;
    }
    let end = path.iter().position(|b| *b == 0).unwrap_or(path.len());
    Some(String::from_utf8_lossy(&path[..end]).into_owned())
}

unsafe extern "C" {
    fn seccy_kernel_process(pid: i32, out: *mut libc::proc_bsdinfo) -> i32;
}

fn read_process(pid: i32) -> Result<(libc::proc_bsdinfo, Option<String>)> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: proc_pidinfo writes at most `size` bytes to the allocated struct.
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if read == size {
        return Ok((unsafe { info.assume_init() }, None));
    }
    let reason = if read <= 0 {
        std::io::Error::last_os_error().to_string()
    } else {
        format!("short read {read}/{size}")
    };
    let status = unsafe { seccy_kernel_process(pid, info.as_mut_ptr()) };
    if status != 0 {
        bail!(
            "proc_pidinfo: {reason}; sysctl(KERN_PROC_PID): {}",
            std::io::Error::from_raw_os_error(status)
        );
    }
    Ok((unsafe { info.assume_init() }, Some(reason)))
}

fn process_info(pid: i32) -> Result<ProcessInfo> {
    let (info, fallback) = read_process(pid)?;
    let name: Vec<u8> = info
        .pbi_name
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| *b as u8)
        .collect();
    let path = executable(pid);
    let mut details = crate::process::collect(pid, path.as_deref(), info.e_tdev, info.e_tpgid);
    if let Some(reason) = fallback {
        details.fallback_reason = Some(reason.clone());
        details.source = format!("sysctl(KERN_PROC_PID) identity; {}", details.source);
        details.notes.push(format!(
            "Limited process snapshot: proc_pidinfo: {reason}; continued with kernel process table"
        ));
    }
    // Discard enrichment if the PID was recycled while inspecting it.
    let (after, _) = read_process(pid).context("rechecking process identity")?;
    if (info.pbi_start_tvsec, info.pbi_start_tvusec)
        != (after.pbi_start_tvsec, after.pbi_start_tvusec)
        || path != executable(pid)
    {
        bail!("process identity changed while collecting snapshot");
    }
    Ok(ProcessInfo {
        pid,
        parent_pid: info.pbi_ppid as i32,
        executable: path,
        name: String::from_utf8_lossy(&name).into_owned(),
        uid: info.pbi_uid,
        gid: info.pbi_gid,
        real_uid: info.pbi_ruid,
        real_gid: info.pbi_rgid,
        process_group: info.pbi_pgid,
        start_time_unix_seconds: info.pbi_start_tvsec,
        start_time_microseconds: info.pbi_start_tvusec,
        details,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exec_target_preserves_argv_and_uses_request_directory() {
        let args = [
            "seccy",
            "-c",
            "exec",
            "s",
            "-i",
            "auth",
            "x",
            "A:B",
            "--",
            "./echo",
            "two words",
            "",
            "--",
        ]
        .map(str::to_owned);
        assert_eq!(exec_target(&args), Some((&args[7..8], &args[9..])));
        assert_eq!(
            executable_candidate("./echo", Some("/bin")).as_deref(),
            Some("/bin/./echo")
        );
        assert!(executable_candidate("./echo", None).is_none());
        for tail in [["get", "exec", "--", "echo"], ["exec", "A", "--", ""]] {
            let argv = ["seccy", "secrets"]
                .into_iter()
                .chain(tail)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            assert!(exec_target(&argv).is_none());
        }
    }

    #[test]
    fn kernel_process_fallback_matches_own_process_identity() {
        let pid = std::process::id() as i32;
        let (full, _) = read_process(pid).unwrap();
        let mut raw = std::mem::MaybeUninit::uninit();
        assert_eq!(unsafe { seccy_kernel_process(pid, raw.as_mut_ptr()) }, 0);
        let limited = unsafe { raw.assume_init() };
        assert_eq!(limited.pbi_pid, full.pbi_pid);
        assert_eq!(limited.pbi_ppid, full.pbi_ppid);
        assert_eq!(limited.pbi_uid, full.pbi_uid);
        assert_eq!(limited.pbi_gid, full.pbi_gid);
        assert_eq!(limited.pbi_start_tvsec, full.pbi_start_tvsec);
        assert_eq!(limited.pbi_start_tvusec, full.pbi_start_tvusec);
    }

    // Ephemeral software keys exercise Apple's actual ECIES implementation without
    // creating keychain items or claiming to verify Secure Enclave/Touch ID ACLs.
    fn test_key() -> (SecKey, Identity) {
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256);
        let key = SecKey::new(&options).unwrap();
        let identity = identity(&key, "test", Mode::Prompt).unwrap();
        (key, identity)
    }

    #[test]
    fn notify_and_mixed_batches_preserve_authorization_and_result_order() {
        let (k1, mut low) = test_key();
        low.mode = Mode::Notify;
        let (k2, high) = test_key();
        let v1 = encrypt_envelope(&k1.public_key().unwrap(), &low, b"low").unwrap();
        let v2 = encrypt_envelope(&k2.public_key().unwrap(), &high, b"high").unwrap();
        let info = |name: &str| SecretInfo {
            name: name.into(),
            source: None,
            fingerprint: String::new(),
            recipients: Default::default(),
        };
        let (gh, db) = (info("GH_TOKEN"), info("DATABASE_URL"));
        let items: [ManagedItem; 2] = [(&low, &v1, &gh), (&high, &v2, &db)];
        let unwrap = |id: &Identity, ciphertext: &[u8], auth: Option<&()>| {
            assert_eq!(auth.is_some(), id.mode == Mode::Prompt);
            let key = if auth.is_some() { &k2 } else { &k1 };
            Ok(key.decrypt_data(ENCRYPTION_ALGORITHM, ciphertext).unwrap())
        };
        let values = unwrap_batch(
            &items[..1],
            |_| panic!("notify-only batch must not prompt"),
            unwrap,
        )
        .unwrap();
        assert_eq!(values[0].as_slice(), b"low");
        let values = unwrap_batch(
            &items,
            |prompts| {
                assert_eq!(prompts.len(), 1);
                assert_eq!(prompts[0].2.name, "DATABASE_URL");
                Ok(())
            },
            unwrap,
        )
        .unwrap();
        assert_eq!(values[0].as_slice(), b"low");
        assert_eq!(values[1].as_slice(), b"high");
        let cancelled = unwrap_batch(
            &items,
            |_| Ok(()),
            |id, _, _| {
                assert_eq!(id.mode, Mode::Prompt, "notify key used before approval");
                bail!("cancelled")
            },
        );
        assert_eq!(cancelled.unwrap_err().to_string(), "cancelled");
    }

    #[test]
    fn ecies_round_trip_preserves_bytes_and_randomizes_ciphertext() {
        let (private, identity) = test_key();
        let public = private.public_key().unwrap();
        for plaintext in [
            vec![],
            b"secret\n\n".to_vec(),
            vec![0, 255, 128],
            vec![42; MAX_SECRET_BYTES],
        ] {
            let a = encrypt_envelope(&public, &identity, &plaintext).unwrap();
            let b = encrypt_envelope(&public, &identity, &plaintext).unwrap();
            assert_ne!(a, b);
            let encrypted = decode_envelope(&a, &identity).unwrap();
            assert_eq!(
                private
                    .decrypt_data(ENCRYPTION_ALGORITHM, &encrypted)
                    .unwrap(),
                plaintext
            );
            let mut tampered = encrypted.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(
                private
                    .decrypt_data(ENCRYPTION_ALGORITHM, &tampered)
                    .is_err()
            );
        }
        assert!(encrypt_envelope(&public, &identity, &vec![0; MAX_SECRET_BYTES + 1]).is_err());
    }

    #[test]
    fn envelopes_reject_wrong_key_versions_algorithms_and_malformed_input() {
        let (private, identity) = test_key();
        let (other, other_identity) = test_key();
        let value = encrypt_envelope(&private.public_key().unwrap(), &identity, b"secret").unwrap();
        assert!(decode_envelope(&value, &other_identity).is_err());
        assert!(
            other
                .decrypt_data(
                    ENCRYPTION_ALGORITHM,
                    &decode_envelope(&value, &identity).unwrap()
                )
                .is_err()
        );
        assert!(decode_envelope(&value.replacen("v1", "v2", 1), &identity).is_err());
        for invalid in ["", "seccy:v1:!", "seccy:v1:e30="] {
            assert!(decode_envelope(invalid, &identity).is_err());
        }
        let mut envelope: serde_json::Value = serde_json::from_slice(
            &STANDARD
                .decode(value.strip_prefix(ENVELOPE_PREFIX).unwrap())
                .unwrap(),
        )
        .unwrap();
        envelope["algorithm"] = serde_json::json!("other");
        let invalid = format!(
            "{ENVELOPE_PREFIX}{}",
            STANDARD.encode(serde_json::to_vec(&envelope).unwrap())
        );
        assert!(decode_envelope(&invalid, &identity).is_err());
        envelope["sensitive-untrusted-field"] = serde_json::json!("do-not-log");
        let invalid = format!(
            "{ENVELOPE_PREFIX}{}",
            STANDARD.encode(serde_json::to_vec(&envelope).unwrap())
        );
        let error = decode_envelope(&invalid, &identity).unwrap_err();
        assert!(!format!("{error:#}").contains("sensitive-untrusted-field"));
    }

    #[test]
    fn public_only_multi_recipient_secrets_use_real_apple_ecies() {
        use seccy_core::envelope;
        let (a, ia) = test_key();
        let (b, ib) = test_key();
        let (_, outsider) = test_key();
        let recipients = vec![
            envelope::from_identity(&ia).unwrap(),
            envelope::from_identity(&ib).unwrap(),
        ];
        for bytes in [
            vec![],
            vec![0, 255, 128, 10],
            vec![42; envelope::MAX_SECRET],
        ] {
            let value = envelope::encrypt("TEST", &bytes, &recipients, wrap_secret_key).unwrap();
            let e = envelope::Envelope::parse(&value, "TEST").unwrap();
            e.matches(&recipients).unwrap();
            for (private, identity) in [(&a, &ia), (&b, &ib)] {
                let encrypted =
                    decode_envelope(&e.wrapped[&identity.fingerprint], identity).unwrap();
                let file_key = private
                    .decrypt_data(ENCRYPTION_ALGORITHM, &encrypted)
                    .unwrap();
                assert_eq!(*e.decrypt(&file_key).unwrap(), bytes);
            }
            assert!(!e.wrapped.contains_key(&outsider.fingerprint));
            assert!(e.matches(&recipients[..1]).is_err());
        }
    }

    #[test]
    fn process_snapshot_matches_current_process() {
        let process = process_info(std::process::id() as i32).unwrap();
        assert_eq!(process.pid, std::process::id() as i32);
        assert_eq!(process.parent_pid, unsafe { libc::getppid() });
        assert_eq!(process.uid, unsafe { libc::geteuid() });
        assert_eq!(process.gid, unsafe { libc::getegid() });
        assert!(process.start_time_unix_seconds > 0);
        assert_eq!(
            process.executable.unwrap(),
            std::env::current_exe().unwrap().to_string_lossy()
        );
    }
}

impl SecureEnclave {
    fn create_with_verification(&self, name: &str, mode: Mode, verify: &str) -> Result<Identity> {
        use security_framework::item::{ItemUpdateOptions, update_item};
        // The fingerprint is only known after hardware creation. Keep a unique
        // pending label until it can be rebound; a failure never touches old keys.
        let pending = seccy_core::pending_key_id();
        let (mut identity, created) = self.provision_with_verification(&pending, mode, verify)?;
        ensure!(created, "pending key collision");
        let id = identity.key_id();
        ensure!(
            lookup(&id, mode)?.is_none(),
            "key fingerprint already exists"
        );
        update_item(
            ItemSearchOptions::new()
                .key_class(KeyClass::private())
                .label(&label(&pending, mode))
                .case_insensitive(Some(false))
                .ignore_legacy_keychains(),
            ItemUpdateOptions::new().set_label(label(&id, mode)),
        )?;
        identity.storage_id = id;
        Ok(identity.with_name(name))
    }

    fn provision_with_verification(
        &self,
        name: &str,
        mode: Mode,
        verify: &str,
    ) -> Result<(Identity, bool)> {
        let other = match mode {
            Mode::Prompt => Mode::Notify,
            Mode::Notify => Mode::Prompt,
        };
        ensure!(
            lookup(name, other)?.is_none(),
            "key {name} already exists with another mode; use a new name to rotate it"
        );
        if let Some(key) = lookup(name, mode)? {
            return Ok((identity(&key, name, mode)?, false));
        }
        let mut flags = kSecAccessControlPrivateKeyUsage;
        if mode == Mode::Prompt {
            flags |= match verify {
                "biometry-any" => kSecAccessControlBiometryAny,
                "user-presence" => kSecAccessControlUserPresence,
                "biometry-current-set" => kSecAccessControlBiometryCurrentSet,
                _ => bail!("unsupported verification policy {verify}"),
            };
        }
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            flags,
        )?;
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_label(label(name, mode))
            .set_location(Location::DataProtectionKeychain)
            .set_access_control(access);
        let key = SecKey::new(&options).map_err(|e| anyhow!("create Secure Enclave key: {e}"))?;
        Ok((identity(&key, name, mode)?, true))
    }
}
