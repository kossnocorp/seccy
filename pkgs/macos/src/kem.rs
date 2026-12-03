use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use core_foundation::{
    base::TCFType,
    data::{CFData, CFDataRef},
};
use seccy_core::{Identity, Mode, config::Resolved, kem::Kem};
use seccy_macos_ui::Authorization;
use std::{
    ffi::{CString, c_char, c_void},
    ptr,
};

unsafe extern "C" {
    fn seccy_kem(
        op: i32,
        suite: i32,
        account: *const c_char,
        acl: i32,
        input: CFDataRef,
        public: CFDataRef,
        context: *const c_void,
        status: *mut i32,
    ) -> CFDataRef;
    fn seccy_kem_available() -> bool;
}
pub fn available() -> bool {
    unsafe { seccy_kem_available() }
}

fn call(
    op: i32,
    suite: Kem,
    account: &str,
    acl: i32,
    input: &[u8],
    public: &[u8],
    context: Option<&Authorization>,
) -> Result<Option<Vec<u8>>> {
    let account = CString::new(account)?;
    let input = CFData::from_buffer(input);
    let public = CFData::from_buffer(public);
    let mut status = 0;
    // Swift borrows the buffers and LAContext and returns a retained CFData.
    let result = unsafe {
        seccy_kem(
            op,
            match suite {
                Kem::Ml768 => 768,
                Kem::Ml1024 => 1024,
            },
            account.as_ptr(),
            acl,
            input.as_concrete_TypeRef(),
            public.as_concrete_TypeRef(),
            context.map_or(ptr::null(), |c| ptr::from_ref(c.context()).cast()),
            &mut status,
        )
    };
    if result.is_null() {
        if status == -25300 && matches!(op, 1 | 4 | 5) {
            return Ok(None);
        }
        if status == -34018 {
            bail!(
                "missing Keychain entitlement for {}; run the signed Seccy app (OSStatus {status})",
                suite.name()
            );
        }
        bail!(
            "Secure Enclave {} operation failed (OSStatus {status}); check macOS, hardware availability and authorization",
            suite.name()
        );
    }
    Ok(Some(
        unsafe { CFData::wrap_under_create_rule(result) }
            .bytes()
            .to_vec(),
    ))
}
fn prefix(suite: Kem) -> &'static str {
    match suite {
        Kem::Ml768 => "kem768_",
        Kem::Ml1024 => "kem1024_",
    }
}
pub fn storage_suite(name: &str) -> Option<Kem> {
    Kem::ALL.into_iter().find(|k| {
        name.strip_prefix(prefix(*k)).is_some_and(|s| {
            s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
    })
}
fn account(name: &str, mode: Mode) -> String {
    format!("{}.{name}", mode.as_str())
}
pub fn create(name: &str, policy: &Resolved, suite: Kem) -> Result<Identity> {
    ensure!(
        available(),
        "{} requires macOS 26+ and a compatible Secure Enclave",
        suite.name()
    );
    let acl = match (policy.mode, policy.verify.as_deref()) {
        (Mode::Notify, None) => 0,
        (Mode::Prompt, None | Some("biometry-any")) => 1,
        (Mode::Prompt, Some("biometry-current-set")) => 2,
        (Mode::Prompt, Some("user-presence")) => 3,
        _ => bail!("unsupported ML-KEM authorization policy"),
    };
    let public = call(0, suite, policy.mode.as_str(), acl, &[], &[], None)?
        .context("key creation failed")?;
    let mut identity = suite.identity(name, policy.mode, &public)?;
    identity.storage_id = identity.key_id().replacen("key_", prefix(suite), 1);
    Ok(identity)
}
pub fn lookup(name: &str, mode: Mode, suite: Kem) -> Result<Option<Identity>> {
    call(1, suite, &account(name, mode), 0, &[], &[], None)?
        .map(|p| suite.identity(name, mode, &p))
        .transpose()
}
pub fn remove(name: &str, mode: Mode, suite: Kem) -> Result<()> {
    call(4, suite, &account(name, mode), 0, &[], &[], None)?;
    Ok(())
}
pub fn names() -> Result<Vec<String>> {
    let Some(data) = call(5, Kem::Ml768, "", 0, &[], &[], None)? else {
        return Ok(Vec::new());
    };
    Ok(serde_json::from_slice::<Vec<String>>(&data)?
        .into_iter()
        .filter_map(|s| {
            let (_, id) = s.split_once('.')?;
            storage_suite(id).map(|_| id.to_owned())
        })
        .collect())
}
pub fn wrap(suite: Kem, binding: &str, input: &[u8]) -> Result<String> {
    let data = call(2, suite, "", 0, input, &suite.decode(binding)?, None)?
        .context("encapsulation failed")?;
    Ok(format!("{}{}", suite.wrapper(), STANDARD.encode(data)))
}
pub fn decode(suite: Kem, value: &str) -> Result<Vec<u8>> {
    ensure!(value.len() <= 128 * 1024, "ciphertext is too large");
    let raw = STANDARD.decode(
        value
            .strip_prefix(suite.wrapper())
            .context("ML-KEM wrapper suite mismatch")?,
    )?;
    ensure!(
        (suite.ciphertext_len() + 28..=suite.ciphertext_len() + 28 + super::MAX_SECRET_BYTES)
            .contains(&raw.len()),
        "invalid ML-KEM ciphertext size"
    );
    Ok(raw)
}
pub fn open(
    expected: &Identity,
    suite: Kem,
    raw: &[u8],
    ctx: Option<&Authorization>,
) -> Result<Vec<u8>> {
    let public = suite.decode(std::str::from_utf8(&expected.blob)?)?;
    call(
        3,
        suite,
        &account(&expected.storage_id, expected.mode),
        0,
        raw,
        &public,
        ctx,
    )?
    .context("decapsulation failed")
}
