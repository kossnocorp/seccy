//! Deterministic API fixtures for the gallery binary only. The store contains
//! public points, never private keys. Fixture wrappers are NOT encryption.
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use seccy_core::{Caller, Identity, KeyStore, Mode, envelope, payload::Payload};
use std::{fs, os::unix::net::UnixStream, path::PathBuf};
use zeroize::Zeroizing;

pub use seccy_macos::SecretInfo;
pub const MAX_SECRET_BYTES: usize = 65536;
pub const LAUNCHCTL: &str = "snapshot-launchctl";

fn hardware() -> bool {
    std::env::var("GALLERY_DEVICES").as_deref() == Ok("connected")
}
pub fn touch_id_available() -> bool {
    hardware()
}
pub fn kem_available() -> bool {
    hardware()
}

fn point(index: u8) -> Vec<u8> {
    p256::SecretKey::from_slice(&[index; 32])
        .unwrap()
        .public_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec()
}
pub struct Store;
impl Store {
    fn dir(&self) -> PathBuf {
        PathBuf::from(std::env::var_os("SECCY_SNAPSHOT_HOME").unwrap()).join("devices")
    }
    pub fn managed_names(&self) -> Result<Vec<String>> {
        fs::create_dir_all(self.dir())?;
        fs::read_dir(self.dir())?
            .map(|e| Ok(e?.file_name().into_string().unwrap()))
            .collect()
    }
    pub fn remove(&self, name: &str) -> Result<()> {
        if self.dir().join(name).exists() {
            fs::remove_file(self.dir().join(name))?;
        }
        Ok(())
    }
    pub fn crypto_check(&self, _: &Identity) -> Result<()> {
        Ok(())
    }
    pub fn encrypt(&self, _: &Identity, input: &[u8]) -> Result<String> {
        Ok(format!("fixture:{}", B64.encode(input)))
    }
    pub fn decrypt(&self, _: &Identity, input: &str, _: &Caller) -> Result<Vec<u8>> {
        Ok(B64.decode(
            input
                .strip_prefix("fixture:")
                .context("invalid fixture ciphertext")?,
        )?)
    }
    pub fn decrypt_secret(
        &self,
        id: &Identity,
        s: &str,
        c: &Caller,
        _: Option<&SecretInfo>,
    ) -> Result<Vec<u8>> {
        self.decrypt(id, s, c)
    }
    pub fn decrypt_secrets(
        &self,
        items: &[(&Identity, &str, &SecretInfo)],
        c: &Caller,
    ) -> Result<Vec<Zeroizing<Vec<u8>>>> {
        items
            .iter()
            .map(|(id, s, _)| Ok(Zeroizing::new(self.decrypt(id, s, c)?)))
            .collect()
    }
}
impl KeyStore for Store {
    fn create_generation(&self, name: &str, mode: Mode) -> Result<Identity> {
        let point = point(self.managed_names()?.len() as u8 + 1);
        let mut id = Identity::new(name, mode, &point)?;
        id.storage_id = id.key_id();
        fs::write(self.dir().join(&id.storage_id), point)?;
        Ok(id)
    }
    fn provision(&self, name: &str, mode: Mode) -> Result<(Identity, bool)> {
        if let Some(id) = self.identity(name, mode)? {
            return Ok((id, false));
        }
        let id = self.create_generation(name, mode)?;
        fs::copy(self.dir().join(&id.storage_id), self.dir().join(name))?;
        Ok((id, true))
    }
    fn identity(&self, name: &str, mode: Mode) -> Result<Option<Identity>> {
        let path = self.dir().join(name);
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(Identity::new(name, mode, &fs::read(path)?)?))
    }
    fn sign(&self, _: &Identity, _: &[u8], _: &Caller, _: &Payload) -> Result<Vec<u8>> {
        bail!("signing is not part of the gallery")
    }
}
pub fn wrap_secret_key(_: &str, bytes: &[u8]) -> Result<String> {
    Ok(format!("fixture:{}", B64.encode(bytes)))
}
pub fn notify_managed<'a>(
    _: &Caller,
    _: impl IntoIterator<Item = (&'a Identity, &'a str)>,
) -> Result<()> {
    Ok(())
}
pub fn caller(_: &UnixStream) -> Result<Caller> {
    Ok(Caller {
        pid: 1,
        executable: "/usr/bin/gallery".into(),
        peer_uid: 501,
        peer_gid: 20,
        process: None,
        ancestors: vec![],
        ancestry_interruption: None,
    })
}
pub mod piv {
    use super::*;
    fn binding() -> String {
        format!("{}{}", envelope::PIV_RECIPIENT, B64.encode(point(42)))
    }
    pub fn connected() -> Result<Vec<String>> {
        Ok(if hardware() { vec![binding()] } else { vec![] })
    }
    pub use connected as recipients;
    pub use connected as probe_bindings;
    pub struct Card(String);
    impl Card {
        pub fn binding(&self) -> Option<&str> {
            Some(&self.0)
        }
        pub fn label(&self) -> String {
            "YubiKey 5 (fixture)".into()
        }
        pub fn finish(self, _: impl Fn(&str) -> Result<Zeroizing<Vec<u8>>>) -> Result<String> {
            Ok(self.0)
        }
    }
    pub fn setup_cards() -> Result<Vec<Card>> {
        Ok(connected()?.into_iter().map(Card).collect())
    }
    pub fn decrypt(
        _: &str,
        _: &str,
        _: &envelope::Envelope,
        _: SecretInfo,
    ) -> Result<Zeroizing<Vec<u8>>> {
        bail!("fixture token disconnected")
    }
}
