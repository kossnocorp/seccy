//! Persistent inventory with pinned policies and live permission narrowing.
use crate::{
    Config, Identity, KeyStore, Mode,
    storage::{KeyInfo, Paths},
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub policy: Option<crate::config::Resolved>,
    #[serde(default, rename = "use")]
    pub uses: Option<crate::config::Many<crate::config::Use>>,
    #[serde(default)]
    pub github_roles: Option<Vec<crate::Github>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gitlab_roles: Vec<crate::Github>,
    /// None means a legacy backend item bound directly to its registry name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_id: Option<String>,
    /// Retired generations remain decryptable but are not offered for SSH/Git.
    #[serde(default)]
    pub retired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    /// Explicit local consent to use this key for managed secrets.
    #[serde(default)]
    pub secrets: bool,
    pub mode: Mode,
    pub github: Option<crate::Github>,
    pub config: PathBuf,
    pub email: Option<String>,
    pub public_key: Option<String>,
    pub fingerprint: Option<String>,
}

impl Record {
    pub fn pinned_policy(&self) -> crate::config::Resolved {
        let mut policy = self.policy.clone().unwrap_or(crate::config::Resolved {
            kind: crate::config::platform_kind().into(),
            mode: self.mode,
            auth: None,
            verify: None,
            slot: None,
            algorithm: None,
        });
        policy.algorithm.get_or_insert_with(|| "p256".into());
        if policy.kind == "secure-enclave" && policy.mode == Mode::Prompt {
            policy
                .verify
                .get_or_insert_with(|| "biometry-current-set".into());
        }
        policy
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    /// Machine-local biometric key selected by `secrets enroll touchid`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub touchid: Option<String>,
    #[serde(default)]
    pub keys: BTreeMap<String, Record>,
}

impl State {
    pub fn load(paths: &Paths) -> Result<Self> {
        let text = match fs::read_to_string(paths.state.join("state.toml")) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let state = Self::default();
                tracing::debug!(event = "state_loaded", path = %paths.state.join("state.toml").display(), exists = false,
                    state_json = %serde_json::to_string(&state)?);
                return Ok(state);
            }
            Err(e) => return Err(e.into()),
        };
        let mut state: Self = toml::from_str(&text).context("invalid seccy state.toml")?;
        // Pre-algorithm machine records (including retired ones) always used P-256.
        // This is independent of live config; persist on the next locked save.
        for record in state.keys.values_mut() {
            record.policy = Some(record.pinned_policy());
        }
        ensure!(
            state
                .touchid
                .as_deref()
                .is_none_or(crate::config::valid_handle),
            "invalid local Touch ID handle"
        );
        // Reuse configuration validation for names and emails before filesystem access.
        for (name, record) in &state.keys {
            crate::config::validate_email(record.email.as_deref(), "registry email")?;
            ensure!(
                crate::config::valid_handle(name),
                "invalid registry key name"
            );
            if let Some(policy) = &record.policy {
                ensure!(policy.mode == record.mode, "registry policy/mode mismatch");
                ensure!(
                    policy.kind == crate::config::platform_kind(),
                    "registry provider does not match this platform"
                );
            }
            if let Some(uses) = &record.uses {
                ensure!(!uses.0.is_empty(), "registry use must not be empty");
                ensure!(
                    !record.secrets || uses.0.contains(&crate::config::Use::Secrets),
                    "registry secrets permission mismatch"
                );
            }
            for id in record.storage_id.iter().chain(record.alias.iter()) {
                ensure!(
                    !id.is_empty()
                        && id.len() <= 64
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)),
                    "invalid key binding"
                );
            }
            ensure!(
                !record.retired || record.alias.is_some(),
                "retired key is missing its alias"
            );
            ensure!(
                record.config.is_absolute(),
                "state config path must be absolute"
            );
        }
        tracing::debug!(event = "state_loaded", path = %paths.state.join("state.toml").display(), exists = true,
            state_json = %serde_json::to_string(&state)?);
        Ok(state)
    }

    /// Caller holds the registry's exclusive lock.
    pub fn save(&self, paths: &Paths) -> Result<()> {
        let mut file = tempfile::NamedTempFile::new_in(&paths.state)?;
        file.write_all(toml::to_string_pretty(self)?.as_bytes())?;
        file.as_file().sync_all()?;
        file.persist(paths.state.join("state.toml"))?;
        fs::File::open(&paths.state)?.sync_all()?;
        tracing::debug!(event = "state_saved", path = %paths.state.join("state.toml").display(),
            state_json = %serde_json::to_string(self)?);
        Ok(())
    }

    pub fn overlay(&mut self, config: &Config, source: &Path) -> Result<()> {
        for (name, key) in &config.keys {
            let policy = config.resolve(name)?;
            if policy.kind == "piv" {
                config.configured_piv_binding(name, &policy)?;
                ensure!(
                    !self.keys.contains_key(name),
                    "portable key {name} collides with a registered machine key"
                );
                continue;
            }
            policy.ensure_available()?;
            self.keys.entry(name.clone()).or_insert_with(|| Record {
                display_name: key.name.clone(),
                policy: Some(policy.clone()),
                uses: key.uses.clone(),
                github_roles: Some(key.github_roles()),
                gitlab_roles: key.ssh_roles(crate::config::Forge::Gitlab),
                storage_id: None,
                retired: false,
                alias: None,
                secrets: false,
                mode: policy.mode,
                github: key.github,
                config: source.into(),
                email: config.effective_email(name).map(str::to_owned),
                public_key: None,
                fingerprint: None,
            });
        }
        Ok(())
    }

    pub fn identity(&self, store: &impl KeyStore, name: &str) -> Result<Option<Identity>> {
        let Some(record) = self.keys.get(name) else {
            return Ok(None);
        };
        let config = Config::load(&record.config)?;
        let mut uses = record.uses.clone();
        if let Some(key) = config.keys.get(record.alias.as_deref().unwrap_or(name)) {
            if !record.retired {
                let policy = config.resolve(name)?;
                policy.ensure_available()?;
                ensure!(
                    policy.mode == record.mode && policy.matches_existing(&record.pinned_policy()),
                    "migration_required: provider policy changed for {name}"
                );
            }
            if let Some(requested) = &key.uses {
                uses = Some(crate::config::Many(
                    requested
                        .0
                        .iter()
                        .copied()
                        .filter(|u| record.uses.as_ref().is_none_or(|old| old.0.contains(u)))
                        .collect(),
                ));
            }
        }
        if record.storage_id.is_none()
            && record.fingerprint.is_none()
            && self
                .keys
                .values()
                .any(|r| r.retired && r.storage_id.as_deref() == Some(name))
        {
            return Ok(None);
        }
        let identity = store.identity(record.storage_id.as_deref().unwrap_or(name), record.mode)?;
        if let Some(identity) = &identity {
            ensure!(
                record.pinned_policy().algorithm.as_deref()
                    == Some(identity.kem().map_or("p256", |k| k.name())),
                "hardware key algorithm does not match pinned policy for {name}"
            );
            ensure!(
                record
                    .fingerprint
                    .as_ref()
                    .is_none_or(|f| f == &identity.fingerprint),
                "key binding changed for {name}; refusing to use another key"
            );
        }
        Ok(identity.map(|mut i| {
            i.allows_password = record.pinned_policy().verify.as_deref() == Some("user-presence");
            i.uses = uses;
            i.display_name = record.display_name.clone();
            i.with_name(name).with_email(record.email.as_deref())
        }))
    }

    pub fn info(
        &self,
        store: &impl KeyStore,
        paths: &Paths,
        name: &str,
    ) -> Result<Option<KeyInfo>> {
        let Some(record) = self.keys.get(name) else {
            return Ok(None);
        };
        let identity = self.identity(store, name)?;
        let mut info = KeyInfo::new(name, record.mode, identity.as_ref(), paths)?;
        info.secrets = record.secrets;
        info.provider = Some(record.pinned_policy());
        info.uses = record.uses.clone();
        info.display_name = record.display_name.clone();
        info.retired = record.retired;
        info.alias = record.alias.clone();
        info.config = Some(display_path(&record.config));
        Ok(Some(info))
    }
}

pub fn display_path(path: &Path) -> String {
    if let Some(home) = std::env::var_os("HOME") {
        let home = PathBuf::from(home);
        let canonical = fs::canonicalize(&home).unwrap_or_else(|_| home.clone());
        if let Ok(relative) = path
            .strip_prefix(&home)
            .or_else(|_| path.strip_prefix(&canonical))
        {
            return format!("~/{}", relative.display());
        }
    }
    path.display().to_string()
}
