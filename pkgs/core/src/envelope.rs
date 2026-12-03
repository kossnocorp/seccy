//! Multi-recipient secrets. Public recipients are independent of local key inventory.
//! This is a Seccy format, not an age-compatible wire format.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

pub const MAX_SECRET: usize = 64 * 1024;
pub const MAX_ENVELOPE: usize = 256 * 1024;
pub const MAX_RECIPIENTS: usize = 32;
const PREFIX: &str = "seccy:secrets:v1:";
const V2: &str = "seccy:secrets:v2:";
const RECIPIENT: &str = "seccy-se1:";
pub const PIV_RECIPIENT: &str = "seccy-piv-9d-v1:";
pub const PIV_WRAP: &str = "seccy:piv-wrap:v1:";

pub fn recipient(point: &[u8]) -> Result<String> {
    crate::Identity::new("recipient", crate::Mode::Prompt, point)?;
    Ok(format!("{RECIPIENT}{}", B64.encode(point)))
}
pub fn point(value: &str) -> Result<Vec<u8>> {
    ensure!(value.len() <= 128, "recipient is too long");
    let prefix = if value.starts_with(PIV_RECIPIENT) {
        PIV_RECIPIENT
    } else {
        RECIPIENT
    };
    let bytes = B64
        .decode(
            value
                .strip_prefix(prefix)
                .context("expected a Seccy public recipient, not a fingerprint or private key")?,
        )
        .map_err(|_| anyhow::anyhow!("invalid public recipient encoding"))?;
    crate::Identity::new("recipient", crate::Mode::Prompt, &bytes)?;
    ensure!(
        format!("{prefix}{}", B64.encode(&bytes)) == value,
        "noncanonical public recipient"
    );
    Ok(bytes)
}
pub fn fingerprint(value: &str) -> Result<String> {
    if let Some(kem) = crate::kem::Kem::from_recipient(value) {
        return Ok(kem
            .identity("recipient", crate::Mode::Prompt, &kem.decode(value)?)?
            .fingerprint);
    }
    Ok(crate::Identity::new("recipient", crate::Mode::Prompt, &point(value)?)?.fingerprint)
}
pub fn from_identity(identity: &crate::Identity) -> Result<String> {
    if let Some(kem) = identity.kem() {
        let binding = std::str::from_utf8(&identity.blob)?;
        kem.decode(binding)?;
        return Ok(binding.into());
    }
    // Compare the entire canonical SSH blob; never accept an arbitrary trailing point.
    let bytes = identity
        .blob
        .get(identity.blob.len().saturating_sub(65)..)
        .context("invalid public key")?;
    let canonical = crate::Identity::new("recipient", crate::Mode::Prompt, bytes)?;
    ensure!(
        canonical.blob == identity.blob,
        "invalid P-256 SSH public key"
    );
    recipient(bytes)
}
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    #[serde(skip)]
    v2: bool,
    pub name: String,
    pub wrapped: BTreeMap<String, String>,
    nonce: String,
    ciphertext: String,
}
impl Envelope {
    fn aad(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(&(
            if self.v2 { V2 } else { PREFIX },
            &self.name,
            &self.wrapped,
            &self.nonce,
        ))?)
    }
    pub fn parse(value: &str, name: &str) -> Result<Self> {
        ensure!(
            value.len() <= MAX_ENVELOPE,
            "secret envelope exceeds size limit"
        );
        let data = B64
            .decode(
                value
                    .strip_prefix(PREFIX)
                    .or_else(|| value.strip_prefix(V2))
                    .context("unsupported managed secret format")?,
            )
            .map_err(|_| anyhow::anyhow!("invalid secret envelope"))?;
        let mut envelope: Self = serde_json::from_slice(&data)
            .map_err(|_| anyhow::anyhow!("invalid secret envelope"))?;
        envelope.v2 = value.starts_with(V2);
        ensure!(
            valid_name(name) && envelope.name == name,
            "secret name does not match authenticated envelope"
        );
        ensure!(
            !envelope.wrapped.is_empty() && envelope.wrapped.len() <= MAX_RECIPIENTS,
            "invalid recipient count"
        );
        for (id, wrap) in &envelope.wrapped {
            ensure!(
                id.starts_with("SHA256:") && id.len() == 50 && wrap.len() <= 4096,
                "invalid recipient stanza"
            );
        }
        ensure!(
            B64.decode(&envelope.nonce)?.len() == 12,
            "invalid payload nonce"
        );
        let size = B64.decode(&envelope.ciphertext)?.len();
        ensure!(
            (16..=MAX_SECRET + 16).contains(&size),
            "invalid payload size"
        );
        Ok(envelope)
    }
    pub fn decrypt(&self, key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        ensure!(key.len() == 32, "invalid unwrapped file key");
        let nonce: [u8; 12] = B64
            .decode(&self.nonce)?
            .try_into()
            .map_err(|_| anyhow::anyhow!("invalid nonce"))?;
        let clear = Aes256Gcm::new_from_slice(key)?
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &B64.decode(&self.ciphertext)?,
                    aad: &self.aad()?,
                },
            )
            .map_err(|_| anyhow::anyhow!("secret authentication failed"))?;
        Ok(Zeroizing::new(clear))
    }
    pub fn matches(&self, recipients: &[String]) -> Result<()> {
        ensure!(
            self.v2 == recipients.iter().any(|r| r.starts_with(PIV_RECIPIENT)),
            "recipient provider does not match envelope version"
        );
        let expected = recipients
            .iter()
            .map(|r| fingerprint(r))
            .collect::<Result<BTreeSet<_>>>()?;
        ensure!(
            expected == self.wrapped.keys().cloned().collect(),
            "configured recipients do not match ciphertext; run secrets reencrypt to update recipients"
        );
        for recipient in recipients {
            let stanza = &self.wrapped[&fingerprint(recipient)?];
            ensure!(
                crate::kem::Kem::ALL
                    .into_iter()
                    .all(|k| stanza.starts_with(k.wrapper())
                        == recipient.starts_with(k.recipient_prefix())),
                "ML-KEM wrapper does not match recipient"
            );
            ensure!(
                self.wrapped[&fingerprint(recipient)?].starts_with(PIV_WRAP)
                    == recipient.starts_with(PIV_RECIPIENT),
                "recipient provider does not match ciphertext wrapper"
            );
        }
        Ok(())
    }
}

pub fn encrypt(
    name: &str,
    plaintext: &[u8],
    recipients: &[String],
    mut wrap: impl FnMut(&str, &[u8]) -> Result<String>,
) -> Result<String> {
    ensure!(
        valid_name(name),
        "invalid secret name; use an environment variable name"
    );
    ensure!(plaintext.len() <= MAX_SECRET, "secret exceeds 64 KiB");
    ensure!(
        !recipients.is_empty() && recipients.len() <= MAX_RECIPIENTS,
        "select 1–32 recipients"
    );
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(key.as_mut());
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut wrapped = BTreeMap::new();
    for r in recipients {
        let id = fingerprint(r)?;
        ensure!(!wrapped.contains_key(&id), "duplicate recipient public key");
        wrapped.insert(id, wrap(r, key.as_ref())?);
    }
    let mut envelope = Envelope {
        v2: recipients.iter().any(|r| r.starts_with(PIV_RECIPIENT)),
        name: name.into(),
        wrapped,
        nonce: B64.encode(nonce),
        ciphertext: String::new(),
    };
    let ciphertext = Aes256Gcm::new_from_slice(key.as_ref())?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: plaintext,
                aad: &envelope.aad()?,
            },
        )
        .map_err(|_| anyhow::anyhow!("secret encryption failed"))?;
    envelope.ciphertext = B64.encode(ciphertext);
    let prefix = if envelope.v2 { V2 } else { PREFIX };
    let value = format!("{prefix}{}", B64.encode(serde_json::to_vec(&envelope)?));
    ensure!(
        value.len() <= MAX_ENVELOPE,
        "secret envelope exceeds size limit"
    );
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn public() -> String {
        let point = p256::SecretKey::from_slice(&[1; 32]).unwrap().public_key();
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        recipient(point.to_encoded_point(false).as_bytes()).unwrap()
    }
    #[test]
    fn mixed_recipients_pin_kem_suite_and_reject_substitution() {
        use crate::kem::Kem;
        let mut recipients = vec![public()];
        let mut keys = BTreeMap::new();
        for k in Kem::ALL {
            let id = k
                .identity("test", crate::Mode::Prompt, &vec![0; k.public_len()])
                .unwrap();
            let binding = from_identity(&id).unwrap();
            assert_eq!(fingerprint(&binding).unwrap(), id.fingerprint);
            assert_eq!(
                crate::identity_from_public("test", crate::Mode::Prompt, &id.public_key)
                    .unwrap()
                    .key_id(),
                id.key_id()
            );
            keys.insert(id.fingerprint, k);
            recipients.push(binding);
        }
        let value = encrypt("TEST", b"data", &recipients, |r, _| {
            Ok(Kem::from_recipient(r)
                .map_or("legacy", |k| k.wrapper())
                .into())
        })
        .unwrap();
        let mut env = Envelope::parse(&value, "TEST").unwrap();
        env.matches(&recipients).unwrap();
        let (fp, _) = keys.iter().find(|(_, k)| **k == Kem::Ml768).unwrap();
        env.wrapped.insert(fp.clone(), Kem::Ml1024.wrapper().into());
        assert!(env.matches(&recipients).is_err());
        assert!(
            Kem::Ml768
                .identity("test", crate::Mode::Prompt, &vec![255; 1184])
                .is_err()
        );
    }
    #[test]
    fn binds_name_recipient_stanzas_nonce_and_payload() {
        let r = public();
        let mut key = Vec::new();
        let value = encrypt(
            "TOKEN",
            b"\0binary\xff\n",
            std::slice::from_ref(&r),
            |_, k| {
                key = k.to_vec();
                Ok("test-only-key-wrap".into())
            },
        )
        .unwrap();
        let e = Envelope::parse(&value, "TOKEN").unwrap();
        assert_eq!(&*e.decrypt(&key).unwrap(), b"\0binary\xff\n");
        assert!(Envelope::parse(&value, "OTHER").is_err());
        for field in ["name", "wrapped", "nonce", "ciphertext"] {
            let mut e = Envelope::parse(&value, "TOKEN").unwrap();
            match field {
                "name" => e.name = "OTHER".into(),
                "wrapped" => {
                    e.wrapped
                        .insert("another-recipient".into(), "changed".into());
                }
                "nonce" => e.nonce = B64.encode([0; 12]),
                _ => {
                    let mut c = B64.decode(&e.ciphertext).unwrap();
                    c[0] ^= 1;
                    e.ciphertext = B64.encode(c);
                }
            }
            assert!(e.decrypt(&key).is_err(), "{field}");
        }
        assert!(e.decrypt(&[0; 32]).is_err());
        assert!(encrypt("TOKEN", b"x", &[r.clone(), r], |_, _| Ok("x".into())).is_err());
        assert!(encrypt("1BAD", b"x", &[public()], |_, _| Ok("x".into())).is_err());
        assert!(
            encrypt("TOKEN", &vec![0; MAX_SECRET + 1], &[public()], |_, _| Ok(
                "x".into()
            ))
            .is_err()
        );
        assert!(point("SHA256:fingerprint-is-not-a-public-key").is_err());
        assert!(point(&format!("{RECIPIENT}{}", B64.encode([0; 65]))).is_err());
    }
}
