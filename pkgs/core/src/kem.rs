//! Algorithm-tagged public identities for Secure Enclave secrets (never SSH keys).
use crate::{Identity, Mode};
use anyhow::{Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kem {
    Ml768,
    Ml1024,
}

impl Kem {
    pub const ALL: [Self; 2] = [Self::Ml768, Self::Ml1024];
    pub fn name(self) -> &'static str {
        match self {
            Self::Ml768 => "ml-kem-768",
            Self::Ml1024 => "ml-kem-1024",
        }
    }
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == name)
    }
    pub fn public_len(self) -> usize {
        match self {
            Self::Ml768 => 1184,
            Self::Ml1024 => 1568,
        }
    }
    pub fn ciphertext_len(self) -> usize {
        match self {
            Self::Ml768 => 1088,
            Self::Ml1024 => 1568,
        }
    }
    pub fn recipient_prefix(self) -> &'static str {
        match self {
            Self::Ml768 => "seccy-se-ml-kem-768-v1:",
            Self::Ml1024 => "seccy-se-ml-kem-1024-v1:",
        }
    }
    pub fn wrapper(self) -> &'static str {
        match self {
            Self::Ml768 => "seccy:ml-kem-768:v1:",
            Self::Ml1024 => "seccy:ml-kem-1024:v1:",
        }
    }
    pub fn from_recipient(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|k| value.starts_with(k.recipient_prefix()))
    }
    pub fn identity(self, name: &str, mode: Mode, raw: &[u8]) -> Result<Identity> {
        ensure!(
            raw.len() == self.public_len(),
            "invalid ML-KEM public key length"
        );
        // FIPS 203 encapsulation key modulus check (12-bit coefficients, q=3329).
        ensure!(
            raw[..raw.len() - 32]
                .as_chunks::<3>()
                .0
                .iter()
                .all(|c| (u16::from(c[0]) | (u16::from(c[1] & 15) << 8)) < 3329
                    && (u16::from(c[1] >> 4) | (u16::from(c[2]) << 4)) < 3329),
            "invalid ML-KEM public key"
        );
        let binding = format!("{}{}", self.recipient_prefix(), STANDARD.encode(raw));
        Ok(Identity::from_blob(
            name,
            mode,
            binding.as_bytes().to_vec(),
            &binding,
        ))
    }
    pub fn decode(self, binding: &str) -> Result<Vec<u8>> {
        ensure!(
            binding.len() == self.recipient_prefix().len() + self.public_len().div_ceil(3) * 4,
            "invalid ML-KEM recipient length"
        );
        let raw = STANDARD.decode(
            binding
                .strip_prefix(self.recipient_prefix())
                .ok_or_else(|| anyhow::anyhow!("wrong ML-KEM suite"))?,
        )?;
        self.identity("recipient", Mode::Prompt, &raw)?;
        Ok(raw)
    }
}
