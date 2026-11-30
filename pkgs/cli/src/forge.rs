use anyhow::{Context, Result, ensure};
use seccy_core::{
    Config, Github,
    config::{Forge, Use},
    state::State,
};
use std::{io::Write, process::Command};

#[derive(Debug)]
pub struct CommandFailed(&'static str);
impl std::fmt::Display for CommandFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} command failed", self.0)
    }
}
impl std::error::Error for CommandFailed {}

pub struct Client {
    program: &'static str,
    words: Vec<String>,
}

impl Client {
    pub fn new(program: &'static str, cmd: &str) -> Result<Self> {
        let words = shell_words::split(cmd).context("invalid --cmd quoting")?;
        ensure!(!words.is_empty(), "--cmd must not be empty");
        Ok(Self { program, words })
    }

    pub fn call(&self, args: &[&str]) -> Result<Vec<u8>> {
        let output = Command::new(&self.words[0])
            .args(&self.words[1..])
            .args(args)
            .output()
            .with_context(|| format!("execute {} command", self.program))?;
        if !output.status.success() {
            std::io::stdout().write_all(&output.stdout)?;
            std::io::stderr().write_all(&output.stderr)?;
            return Err(CommandFailed(self.program).into());
        }
        Ok(output.stdout)
    }
}

pub fn machine_prefix() -> Result<String> {
    fn value(program: &str) -> Result<String> {
        let output = Command::new(program).output()?;
        ensure!(output.status.success(), "{program} failed");
        let value = String::from_utf8(output.stdout)?.trim().to_owned();
        ensure!(!value.is_empty(), "{program} returned an empty value");
        Ok(value)
    }
    Ok(format!(
        "{}@{}/seccy/",
        value("/usr/bin/whoami")?,
        value("/bin/hostname")?
    ))
}

pub fn public_material(key: &str) -> Vec<&str> {
    key.split_whitespace().take(2).collect()
}

pub fn managed(prefix: &str, title: &str) -> bool {
    title
        .strip_prefix(prefix)
        .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

pub struct Selected {
    pub roles: Vec<Github>,
    pub title: String,
    pub key: String,
}

pub fn selected(
    forge: Forge,
    prefix: &str,
    config: &Config,
    state: &State,
) -> Result<Vec<Selected>> {
    let label = match forge {
        Forge::Github => "GitHub",
        Forge::Gitlab => "GitLab",
    };
    let mut keys = Vec::new();
    for (name, record) in &state.keys {
        if record.retired {
            continue;
        }
        let roles = config
            .keys
            .get(name)
            .map(|k| k.ssh_roles(forge))
            .unwrap_or_else(|| match forge {
                Forge::Github => record
                    .github_roles
                    .clone()
                    .unwrap_or_else(|| record.github.into_iter().collect()),
                Forge::Gitlab => record.gitlab_roles.clone(),
            });
        if roles.is_empty() {
            continue;
        }
        let identity = state
            .identity(&crate::platform::Store, name)?
            .with_context(|| {
                format!("{label} key {name} is not provisioned; run seccy provision first")
            })?;
        for role in &roles {
            let usage = match role {
                Github::Auth => Use::SshAuth,
                Github::Signing => Use::SshSign,
            };
            ensure!(
                identity.permits(usage),
                "key use does not permit requested {label} role"
            );
        }
        keys.push(Selected {
            roles,
            title: format!(
                "{prefix}{name}#{:08x}",
                twox_hash::XxHash32::oneshot(0, &identity.blob)
            ),
            key: identity.public_key,
        });
    }
    Ok(keys)
}
