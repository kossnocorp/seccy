//! Direct YubiKey PIV key agreement. The portable binding pins the full public
//! point and slot, not the reader path, serial number or certificate label.
use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use anyhow::{Context as _, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use p256::{PublicKey, ecdh::EphemeralSecret, elliptic_curve::sec1::ToEncodedPoint};
use rand_core::{OsRng, RngCore};
use seccy_core::{
    Identity, Mode,
    envelope::{self, PIV_RECIPIENT},
    presentation::{Activity, Operation},
};
use yubikey::{
    PinPolicy, TouchPolicy, YubiKey,
    piv::{self, AlgorithmId, Origin, SlotAlgorithmId, SlotId},
};
use zeroize::Zeroizing;

const SLOT: SlotId = SlotId::KeyManagement;
const ALG: AlgorithmId = AlgorithmId::EccP256;
use envelope::PIV_WRAP as WRAP;
mod setup;
pub use setup::{SetupCard, setup_cards};

fn public(card: &mut YubiKey) -> Result<String> {
    let metadata = piv::metadata(card, SLOT).context("cannot read PIV slot 9d metadata")?;
    binding_from_metadata(metadata)
}

fn binding_from_metadata(metadata: piv::SlotMetadata) -> Result<String> {
    ensure!(
        matches!(
            metadata.algorithm,
            SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256)
        ) && metadata.origin == Some(Origin::Generated)
            && metadata.policy == Some((PinPolicy::Always, TouchPolicy::Always)),
        "slot 9d requires on-device P-256 generation, PIN Always and Touch Always"
    );
    let spki = metadata.public.context("missing slot public key")?;
    let point = spki
        .subject_public_key
        .as_bytes()
        .context("invalid slot public key")?;
    let binding = format!("{PIV_RECIPIENT}{}", STANDARD.encode(point));
    envelope::point(&binding)?;
    Ok(binding)
}

fn scan() -> Result<Vec<(String, YubiKey)>> {
    let mut context = yubikey::Context::open().context("cannot access macOS smart card readers")?;
    let mut found = Vec::new();
    for reader in context.iter()? {
        if let Ok(mut card) = reader.open()
            && let Ok(binding) = public(&mut card)
        {
            found.push((binding, card));
        }
    }
    Ok(found)
}

/// Discovery is read only: no PIN attempt, key generation, or slot writes.
pub fn recipients() -> Result<Vec<String>> {
    let bindings = connected()?;
    ensure!(
        !bindings.is_empty(),
        "no eligible PIV key: insert a YubiKey with a generated P-256 key in slot 9d, PIN Always and Touch Always (slot metadata required)"
    );
    Ok(bindings)
}

pub fn connected() -> Result<Vec<String>> {
    Ok(scan()?.into_iter().map(|(b, _)| b).collect())
}

/// During ordered fallback an unreadable reader or changed policy is not
/// evidence of absence. Do not silently move on to a different credential.
pub fn probe_bindings() -> Result<Vec<String>> {
    let mut context = yubikey::Context::open()?;
    let mut bindings = Vec::new();
    for reader in context.iter()? {
        match reader.open() {
            Ok(mut card) => {
                // Unrelated readable slots do not block a later candidate.
                // Keep matching public points even if their policy drifted:
                // decrypt reopens and validates the selected card before PIN.
                let slot = piv::metadata(&mut card, SLOT).context("cannot probe PIV slot 9d")?;
                if matches!(
                    slot.algorithm,
                    SlotAlgorithmId::Asymmetric(AlgorithmId::EccP256)
                ) {
                    let key = slot.public.context("missing PIV public key during probe")?;
                    let binding = format!(
                        "{PIV_RECIPIENT}{}",
                        STANDARD.encode(
                            key.subject_public_key
                                .as_bytes()
                                .context("invalid PIV public point")?
                        )
                    );
                    envelope::point(&binding)?;
                    bindings.push(binding);
                }
            }
            Err(yubikey::Error::PcscError {
                inner: Some(pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard),
            }) => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(bindings)
}

fn wrapping_key(shared: &[u8], recipient: &[u8], ephemeral: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(shared.len() == 32, "invalid P-256 agreement result");
    let mut key = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(Some(WRAP.as_bytes()), shared)
        .expand_multi_info(&[recipient, ephemeral], key.as_mut())
        .map_err(|_| anyhow::anyhow!("invalid key derivation"))?;
    Ok(key)
}

pub(crate) fn wrap(binding: &str, file_key: &[u8]) -> Result<String> {
    ensure!(file_key.len() == 32, "invalid payload key");
    let recipient = envelope::point(binding)?;
    let point = PublicKey::from_sec1_bytes(&recipient)?;
    let secret = EphemeralSecret::random(&mut OsRng);
    let ephemeral = secret.public_key().to_encoded_point(false);
    let shared = secret.diffie_hellman(&point);
    let key = wrapping_key(shared.raw_secret_bytes(), &recipient, ephemeral.as_bytes())?;
    let mut nonce = [0; 12];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = Aes256Gcm::new_from_slice(&*key)?
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: file_key,
                aad: binding.as_bytes(),
            },
        )
        .map_err(|_| anyhow::anyhow!("could not wrap payload key"))?;
    Ok(format!(
        "{WRAP}{}",
        STANDARD.encode([ephemeral.as_bytes(), &nonce, &ciphertext].concat())
    ))
}

fn parse_wrap(stanza: &str) -> Result<Vec<u8>> {
    let data = STANDARD.decode(stanza.strip_prefix(WRAP).context("expected PIV wrapper")?)?;
    ensure!(
        data.len() == 65 + 12 + 32 + 16 && data[0] == 4,
        "invalid PIV wrapper"
    );
    PublicKey::from_sec1_bytes(&data[..65])?;
    Ok(data)
}

fn unwrap(binding: &str, data: &[u8], shared: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let key = wrapping_key(shared, &envelope::point(binding)?, &data[..65])?;
    let nonce: [u8; 12] = data[65..77].try_into()?;
    Ok(Zeroizing::new(
        Aes256Gcm::new_from_slice(&*key)?
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &data[77..],
                    aad: binding.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("PIV wrapper authentication failed"))?,
    ))
}

pub fn decrypt(
    handle: &str,
    binding: &str,
    envelope: &envelope::Envelope,
    info: crate::SecretInfo,
) -> Result<Zeroizing<Vec<u8>>> {
    use seccy_macos_ui::PivStatus;
    let identity = Identity::new(handle, Mode::Prompt, &envelope::point(binding)?)?;
    let data = parse_wrap(
        envelope
            .wrapped
            .get(&identity.fingerprint)
            .context("selected PIV key is not a recipient")?,
    )?;
    let mut matching = scan()?.into_iter().filter(|(b, _)| b == binding);
    let (_, mut card) = matching.next().context(
        "insert the PIV key matching the configured binding (slot 9d, PIN Always, Touch Always)",
    )?;
    ensure!(
        matching.next().is_none(),
        "ambiguous PIV binding; connect only the intended key"
    );
    let caller = crate::platform::caller_snapshot(
        std::process::id() as i32,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
    )?;
    let activity = Activity {
        operation: Operation::Secrets {
            names: vec![envelope.name.clone()],
        },
        key: handle.into(),
        chain: caller.executable.clone(),
        directory: None,
        warnings: vec![],
    };
    let mut request = crate::platform::make_request(
        "PIV key agreement (slot 9d)",
        &[&identity],
        &caller,
        &activity,
        None,
        vec![info],
    )?;
    request.key_info[0].public_key_path = None;
    let remaining = match card.get_pin_retries() {
        Ok(n) => n,
        Err(yubikey::Error::PinLocked) => 0,
        Err(e) => return Err(e).context("could not check token PIN retries"),
    };
    let mut clear = None;
    let mut attempt = |pin: &[u8]| -> Result<PivStatus> {
        ensure!(
            (6..=8).contains(&pin.len()) && pin.is_ascii(),
            "PIV PIN must be 6–8 ASCII bytes"
        );
        ensure!(public(&mut card)? == binding, "PIV binding changed");
        match card.verify_pin(pin) {
            Ok(()) => (),
            Err(yubikey::Error::PinLocked | yubikey::Error::WrongPin { tries: 0 }) => {
                return Ok(PivStatus::Blocked);
            }
            Err(yubikey::Error::WrongPin { tries }) => return Ok(PivStatus::Incorrect(tries)),
            Err(e) => return Err(e.into()),
        }
        let shared = piv::decrypt_data(&mut card, &data[..65], ALG, SLOT)?;
        clear = Some(envelope.decrypt(&unwrap(binding, &data, &shared)?)?);
        Ok(PivStatus::Approved)
    };
    seccy_macos_ui::piv_prompt(&request, remaining, |pin| match attempt(pin) {
        Err(e)
            if matches!(
                e.downcast_ref::<yubikey::Error>(),
                Some(yubikey::Error::PcscError {
                    inner: Some(
                        pcsc::Error::NoSmartcard
                            | pcsc::Error::RemovedCard
                            | pcsc::Error::ReaderUnavailable
                    )
                })
            ) =>
        {
            Ok(PivStatus::Removed)
        }
        result => result,
    })?;
    clear.context("PIV operation did not complete")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_attach_imported_or_cached_policy_slots() {
        use p256::pkcs8::EncodePublicKey;
        let point = p256::SecretKey::random(&mut OsRng).public_key();
        let fresh = || piv::SlotMetadata {
            algorithm: SlotAlgorithmId::Asymmetric(ALG),
            origin: Some(Origin::Generated),
            policy: Some((PinPolicy::Always, TouchPolicy::Always)),
            public: Some(
                point
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes()
                    .try_into()
                    .unwrap(),
            ),
            default: None,
            retries: None,
        };
        assert!(binding_from_metadata(fresh()).is_ok());
        for metadata in [
            piv::SlotMetadata {
                origin: Some(Origin::Imported),
                ..fresh()
            },
            piv::SlotMetadata {
                policy: Some((PinPolicy::Once, TouchPolicy::Always)),
                ..fresh()
            },
            piv::SlotMetadata {
                policy: Some((PinPolicy::Always, TouchPolicy::Cached)),
                ..fresh()
            },
            piv::SlotMetadata {
                policy: None,
                ..fresh()
            },
            piv::SlotMetadata {
                public: None,
                ..fresh()
            },
        ] {
            assert!(binding_from_metadata(metadata).is_err());
        }
    }
    #[test]
    fn wrap_round_trip_and_authentication() {
        let private = p256::SecretKey::random(&mut OsRng);
        let point = private.public_key().to_encoded_point(false);
        let binding = format!("{PIV_RECIPIENT}{}", STANDARD.encode(point));
        let mut data = parse_wrap(&wrap(&binding, &[7; 32]).unwrap()).unwrap();
        let ephemeral = PublicKey::from_sec1_bytes(&data[..65]).unwrap();
        let shared = p256::ecdh::diffie_hellman(private.to_nonzero_scalar(), ephemeral.as_affine());
        assert_eq!(
            &**unwrap(&binding, &data, shared.raw_secret_bytes()).unwrap(),
            &[7; 32]
        );
        data[80] ^= 1;
        assert!(unwrap(&binding, &data, shared.raw_secret_bytes()).is_err());
        assert!(parse_wrap("seccy:piv-wrap:v1:AA==").is_err());
    }
}
