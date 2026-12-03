//! Interactive setup only. Discovery/decryption never enter the generation path.
use super::*;
use std::ffi::CString;
use yubikey::{MgmKey, MgmType, piv::ManagementSlotId};

pub struct SetupCard {
    card: YubiKey,
    binding: Option<String>,
}

fn inspect(card: &mut YubiKey) -> Result<Option<String>> {
    match piv::metadata(card, SLOT) {
        Ok(slot) => Ok(Some(binding_from_metadata(slot)?)),
        // The SDK maps precisely SW 6A88 to NotFound for GET METADATA.
        Err(yubikey::Error::NotFound) => Ok(None),
        Err(e) => Err(e).context("cannot determine the state of PIV slot 9d"),
    }
}

pub fn setup_cards() -> Result<Vec<SetupCard>> {
    let mut readers = yubikey::Context::open()?;
    let mut cards = Vec::new();
    let mut issues = Vec::new();
    for reader in readers.iter()? {
        let mut card = match reader.open() {
            Ok(card) => card,
            Err(yubikey::Error::PcscError {
                inner: Some(pcsc::Error::NoSmartcard | pcsc::Error::RemovedCard),
            }) => continue,
            Err(e) => {
                issues.push(format!("cannot open reader {:?}: {e}", reader.name()));
                continue;
            }
        };
        match inspect(&mut card) {
            Ok(binding) => cards.push(SetupCard { card, binding }),
            Err(e) => issues.push(format!("YubiKey {}: {e:#}", card.serial())),
        }
    }
    ensure!(
        !cards.is_empty() || issues.is_empty(),
        "{}",
        issues.join("; ")
    );
    Ok(cards)
}

impl SetupCard {
    pub fn binding(&self) -> Option<&str> {
        self.binding.as_deref()
    }

    pub fn label(&self) -> String {
        format!("YubiKey {}", self.card.serial())
    }

    pub fn finish(mut self, secret: impl Fn(&str) -> Result<Zeroizing<Vec<u8>>>) -> Result<String> {
        ensure!(
            inspect(&mut self.card)? == self.binding,
            "slot 9d changed after selection; retry"
        );
        if let Some(binding) = self.binding {
            return Ok(binding);
        }
        let card = &mut self.card;
        let mgm = match card.config()?.mgm_type {
            MgmType::Protected => {
                let pin = secret("PIV PIN for protected management key: ")?;
                ensure!(
                    (6..=8).contains(&pin.len()) && pin.is_ascii(),
                    "invalid PIN length or encoding"
                );
                card.verify_pin(&pin)?;
                MgmKey::get_protected(card)?
            }
            MgmType::Derived => {
                MgmKey::get_derived(card, &secret("PIV PIN for derived management key: ")?)?
            }
            MgmType::Manual => {
                let meta = piv::metadata(card, SlotId::Management(ManagementSlotId::Management))?;
                let SlotAlgorithmId::Management(alg) = meta.algorithm else {
                    anyhow::bail!("unknown PIV management-key algorithm")
                };
                if meta.default == Some(true) {
                    MgmKey::get_default(card)?
                } else {
                    let input = secret("PIV management key (hex): ")?;
                    let (pairs, remainder) = input.as_chunks::<2>();
                    ensure!(
                        remainder.is_empty() && input.iter().all(u8::is_ascii_hexdigit),
                        "expected a hexadecimal management key"
                    );
                    let mut bytes = Zeroizing::new(Vec::with_capacity(pairs.len()));
                    for pair in pairs {
                        bytes.push(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?);
                    }
                    MgmKey::from_bytes(&bytes[..], Some(alg))?
                }
            }
        };
        card.authenticate(&mgm)
            .context("PIV management authentication failed")?;

        // SDK metadata() and generate() each release their own PC/SC transaction.
        // Use one transaction for the final identity/empty checks and GENERATE.
        // Keep the authenticated card connected; do not reselect the PIV applet.
        let ctx = pcsc::Context::establish(pcsc::Scope::System)?;
        let mut channel = ctx.connect(
            &CString::new(card.name())?,
            pcsc::ShareMode::Shared,
            pcsc::Protocols::T1,
        )?;
        let txn = channel.transaction()?;
        let serial = card.serial().0.to_be_bytes();
        let binding = generate_empty(serial, |cmd| {
            let mut buf = [0; 1024];
            let mut reply = txn.transmit(cmd, &mut buf)?.to_vec();
            // Some readers deliver response data via GET RESPONSE (SW 61xx).
            for _ in 0..8 {
                let [.., 0x61, len] = reply[..] else {
                    return Ok(reply);
                };
                reply.truncate(reply.len() - 2);
                reply.extend_from_slice(txn.transmit(&[0, 0xc0, 0, 0, len], &mut buf)?);
            }
            anyhow::bail!("unexpectedly long PIV response")
        })?;
        Ok(binding)
    }
}

fn generate_empty(
    serial: [u8; 4],
    mut send: impl FnMut(&[u8]) -> Result<Vec<u8>>,
) -> Result<String> {
    const METADATA: &[u8] = &[0, 0xf7, 0, 0x9d, 0];
    const GENERATE: &[u8] = &[
        0, 0x47, 0, 0x9d, 11, 0xac, 9, 0x80, 1, 0x11, 0xaa, 1, 3, 0xab, 1, 2,
    ];
    ensure!(
        send(&[0, 0xf8, 0, 0, 0])? == [serial.as_slice(), &[0x90, 0]].concat(),
        "selected YubiKey changed"
    );
    ensure!(
        send(METADATA)? == [0x6a, 0x88],
        "slot 9d is no longer confirmed empty"
    );
    let result = send(GENERATE)?;
    let point = result
        .strip_suffix(&[0x90, 0])
        .and_then(|r| r.strip_prefix(&[0x7f, 0x49, 0x43, 0x86, 0x41]))
        .context(
            "PIV generation did not return a P-256 public key; inspect slot 9d before retrying",
        )?;
    let generated = format!("{PIV_RECIPIENT}{}", STANDARD.encode(point));
    let meta = send(METADATA)?;
    let data = meta
        .strip_suffix(&[0x90, 0])
        .context("cannot verify generated slot 9d")?;
    let verified = binding_from_metadata(piv::SlotMetadata::try_from(yubikey::Buffer::new(
        data.into(),
    ))?)?;
    ensure!(
        generated == verified,
        "generated public key differs from slot 9d metadata"
    );
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_point_must_match_verified_slot_metadata() {
        let public_point = || {
            p256::SecretKey::random(&mut OsRng)
                .public_key()
                .to_encoded_point(false)
        };
        let key = public_point();
        let other = public_point();
        for stored in [&key, &other] {
            let mut generated = false;
            let result = generate_empty([0, 0, 0, 1], |cmd| {
                Ok(match cmd[1] {
                    0xf8 => vec![0, 0, 0, 1, 0x90, 0],
                    0xf7 if !generated => vec![0x6a, 0x88],
                    0x47 => {
                        generated = true;
                        [&[0x7f, 0x49, 0x43, 0x86, 65], key.as_bytes(), &[0x90, 0]].concat()
                    }
                    0xf7 => [
                        &[1, 1, 0x11, 2, 2, 3, 2, 3, 1, 1, 4, 67, 0x86, 65],
                        stored.as_bytes(),
                        &[0x90, 0],
                    ]
                    .concat(),
                    _ => panic!("unexpected setup command"),
                })
            });
            if stored == &key {
                assert_eq!(
                    result.unwrap(),
                    format!("{PIV_RECIPIENT}{}", STANDARD.encode(key.as_bytes()))
                );
            } else {
                assert!(result.is_err());
            }
        }
    }
    #[test]
    fn only_an_explicit_empty_slot_on_the_same_token_allows_generation() {
        for (serial, status) in [
            (1, vec![0x90, 0]),
            (1, vec![0x6a, 0x82]),
            (1, vec![]),
            (2, vec![0x6a, 0x88]),
        ] {
            assert!(
                generate_empty(1u32.to_be_bytes(), |cmd| match cmd[1] {
                    0xf8 => Ok(vec![0, 0, 0, serial, 0x90, 0]),
                    0xf7 => Ok(status.clone()),
                    _ => panic!("must not generate"),
                })
                .is_err()
            );
        }
    }
}
