use super::{Config, Secret, active_names, decrypt, recipients};
use age::secrecy::SecretString;
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use seccy_core::envelope;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

// Larger than the 16 MiB source config, including the age header and stream tags.
const MAX_ARCHIVE: u64 = 20 * 1024 * 1024;
const MAX_ENTRIES: usize = 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Archive<'a> {
    version: u8,
    #[serde(borrow)]
    secrets: Vec<Entry<'a>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry<'a> {
    name: &'a str,
    value_base64: &'a str,
}

fn passphrase(confirm: bool) -> Result<SecretString> {
    let bytes = seccy_tui::hidden_prompt("Archive passphrase: ", 4096)?;
    ensure!(!bytes.is_empty(), "passphrase must not be empty");
    let text = std::str::from_utf8(&bytes).context("passphrase must be UTF-8")?;
    if confirm {
        let again = seccy_tui::hidden_prompt("Confirm archive passphrase: ", 4096)?;
        ensure!(bytes == again, "passphrases do not match");
    }
    Ok(SecretString::from(text))
}

pub(super) fn export(
    path: &Path,
    config: &Config,
    identity: Option<&str>,
    keys: &seccy_core::Config,
) -> Result<usize> {
    let names = active_names(config);
    ensure!(!names.is_empty(), "no secrets in selected file and profile");
    ensure!(
        !path.try_exists()?,
        "archive already exists: {}",
        path.display()
    );
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    let encryptor = age::Encryptor::with_user_passphrase(passphrase(true)?);
    write_archive(&mut tmp, encryptor, &names, |name| {
        decrypt(name, &config.secrets[name], config, identity, keys)
    })?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .context("publish encrypted archive")?;
    File::open(parent)?.sync_all()?;
    Ok(names.len())
}

fn write_archive(
    out: impl std::io::Write,
    encryptor: age::Encryptor,
    names: &[String],
    mut value: impl FnMut(&str) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<()> {
    let mut values = Zeroizing::new(Vec::with_capacity(names.len()));
    for name in names {
        values.push(B64.encode(&*value(name)?));
    }
    let secrets = names
        .iter()
        .zip(values.iter())
        .map(|(name, value_base64)| Entry { name, value_base64 })
        .collect();
    let mut writer = encryptor.wrap_output(out)?;
    serde_json::to_writer(
        &mut writer,
        &Archive {
            version: 1,
            secrets,
        },
    )?;
    writer.finish()?;
    Ok(())
}

pub(super) fn import(path: &Path, config: &mut Config) -> Result<usize> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("open archive {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "archive must be a regular file");
    ensure!(meta.len() <= MAX_ARCHIVE, "archive exceeds 20 MiB");
    // Limit growth after stat as well; never accept a valid prefix of a larger file.
    let mut encrypted = Vec::with_capacity(meta.len() as usize);
    file.take(MAX_ARCHIVE + 1).read_to_end(&mut encrypted)?;
    ensure!(
        encrypted.len() as u64 <= MAX_ARCHIVE,
        "archive exceeds 20 MiB"
    );
    restore(
        &encrypted,
        || passphrase(false),
        config,
        crate::platform::wrap_secret_key,
    )
}

fn restore(
    encrypted: &[u8],
    prompt: impl FnOnce() -> Result<SecretString>,
    config: &mut Config,
    mut wrap: impl FnMut(&str, &[u8]) -> Result<String>,
) -> Result<usize> {
    let decryptor = age::Decryptor::new_buffered(encrypted)?;
    ensure!(
        decryptor.is_scrypt(),
        "expected a passphrase-encrypted age archive"
    );
    let id = age::scrypt::Identity::new(prompt()?);
    let mut reader = decryptor.decrypt(std::iter::once(&id as _))?;
    // Read through the authenticated final age chunk before using any entries.
    let mut clear = Zeroizing::new(Vec::with_capacity(encrypted.len()));
    reader.read_to_end(&mut clear)?;
    let archive: Archive = serde_json::from_slice(&clear)
        .map_err(|_| anyhow::anyhow!("invalid Seccy secrets archive"))?;
    ensure!(archive.version == 1, "unsupported Seccy archive version");
    let count = archive.secrets.len();
    ensure!(
        (1..=MAX_ENTRIES).contains(&count),
        "invalid archive secret count"
    );
    let mut seen = BTreeSet::new();
    let mut total = config.secrets.len();
    for entry in archive.secrets {
        let name = entry.name;
        ensure!(
            envelope::valid_name(name) && seen.insert(name),
            "invalid or duplicate archive secret name"
        );
        total += usize::from(!config.secrets.contains_key(name));
        ensure!(
            total <= MAX_ENTRIES,
            "too many secrets in destination profile"
        );
        ensure!(
            entry.value_base64.len() <= envelope::MAX_SECRET.div_ceil(3) * 4,
            "archive secret exceeds 64 KiB"
        );
        let value = Zeroizing::new(
            B64.decode(entry.value_base64)
                .context("invalid archive secret encoding")?,
        );
        let (recipients, public) = recipients(config, name)?;
        let value = envelope::encrypt(name, &value, &public, &mut wrap)?;
        config.put_secret(name, &Secret { recipients, value });
    }
    config.save()?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encryptor() -> age::Encryptor {
        let mut recipient = age::scrypt::Recipient::new("test passphrase".into());
        recipient.set_work_factor(2); // cheap fixture only
        age::Encryptor::with_recipients(std::iter::once(&recipient as _)).unwrap()
    }

    #[test]
    fn portable_restore_authenticates_before_writing_and_uses_destination_policy() {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("seccy.toml");
        let load = || Config::load(&file, dir.path(), Some(&file), false).unwrap();
        let mut config = load();
        let point = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        let public = envelope::recipient(point.to_encoded_point(false).as_bytes()).unwrap();
        config.enroll_recipient("dest", &public).unwrap();
        config.save().unwrap();
        let before = std::fs::read(&file).unwrap();

        let mut archive = Vec::new();
        let binary = [0xff, 0, b'\n'].repeat(20_000); // crosses an age chunk after base64 encoding
        write_archive(
            &mut archive,
            encryptor(),
            &["BYTES".into(), "EMPTY".into()],
            |n| {
                Ok(Zeroizing::new(if n == "BYTES" {
                    binary.clone()
                } else {
                    vec![]
                }))
            },
        )
        .unwrap();
        let mut damaged = archive.clone();
        *damaged.last_mut().unwrap() ^= 1;
        for (ciphertext, password) in [
            (&archive[..], "wrong"),
            (&damaged[..], "test passphrase"),
            (&archive[..archive.len() - 1], "test passphrase"),
        ] {
            assert!(
                restore(
                    ciphertext,
                    || Ok(password.into()),
                    &mut load(),
                    |_, _| { panic!("unauthenticated data reached recipient encryption") }
                )
                .is_err()
            );
            assert_eq!(std::fs::read(&file).unwrap(), before);
        }
        let mut wrapped = 0;
        assert!(
            restore(
                &archive,
                || Ok("test passphrase".into()),
                &mut load(),
                |_, k| {
                    wrapped += 1;
                    ensure!(wrapped < 2, "simulated wrap failure");
                    Ok(B64.encode(k))
                }
            )
            .is_err()
        );
        assert_eq!(std::fs::read(&file).unwrap(), before);
        let count = restore(
            &archive,
            || Ok("test passphrase".into()),
            &mut load(),
            |_, k| Ok(B64.encode(k)),
        )
        .unwrap();
        assert_eq!(count, 2);
        for (name, secret) in load().secrets {
            assert_eq!(secret.recipients, ["dest"]);
            let env = envelope::Envelope::parse(&secret.value, &name).unwrap();
            let key = B64
                .decode(&env.wrapped[&envelope::fingerprint(&public).unwrap()])
                .unwrap();
            let clear = env.decrypt(&key).unwrap();
            assert_eq!(
                clear.as_slice(),
                if name == "EMPTY" {
                    &[]
                } else {
                    binary.as_slice()
                }
            );
        }
    }
}
