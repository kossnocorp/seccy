use crate::forge::{Client, Selected, machine_prefix, managed, public_material, selected};
use anyhow::{Context, Result, ensure};
use seccy_core::{Config, Github, config::Forge, storage::Paths};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, path::Path};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Usage {
    Auth,
    Signing,
    AuthAndSigning,
}

impl Usage {
    fn name(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Signing => "signing",
            Self::AuthAndSigning => "auth_and_signing",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Key {
    title: String,
    key: String,
    usage_type: Usage,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

impl From<Selected> for Key {
    fn from(key: Selected) -> Self {
        let usage_type = match (
            key.roles.contains(&Github::Auth),
            key.roles.contains(&Github::Signing),
        ) {
            (true, true) => Usage::AuthAndSigning,
            (true, false) => Usage::Auth,
            (false, true) => Usage::Signing,
            (false, false) => unreachable!("only selected SSH keys are published"),
        };
        Self {
            title: key.title,
            key: key.key,
            usage_type,
            expires_at: None,
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Remote {
    id: u64,
    #[serde(flatten)]
    key: Key,
}

#[derive(Default, Serialize)]
struct Plan {
    add: Vec<Key>,
    replace: Vec<Replacement>,
    remove: Vec<Remote>,
}

#[derive(Serialize)]
struct Replacement {
    old: Remote,
    new: Key,
}

fn plan(prefix: &str, desired: Vec<Key>, mut remote: Vec<Remote>) -> Result<Plan> {
    let mut plan = Plan::default();
    let mut titles = BTreeSet::new();
    let mut materials = BTreeSet::new();
    let mut ids = BTreeSet::new();
    ensure!(
        remote.iter().all(|r| ids.insert(r.id)),
        "duplicate GitLab key ID in response; rerun sync"
    );
    for wanted in &desired {
        let material = public_material(&wanted.key);
        ensure!(
            titles.insert(&wanted.title) && materials.insert(material.clone()),
            "duplicate desired GitLab key: {}",
            wanted.title
        );
        for r in &remote {
            let same = public_material(&r.key.key) == material;
            ensure!(
                r.key.title != wanted.title || same,
                "GitLab title hash collision: {}; no changes made",
                wanted.title
            );
            ensure!(
                !same || managed(prefix, &r.key.title),
                "GitLab key {} is already registered as {:?} outside this machine's scope; no changes made",
                wanted.title,
                r.key.title
            );
        }
    }
    for mut wanted in desired {
        let same = |r: &Remote| public_material(&r.key.key) == public_material(&wanted.key);
        if let Some(i) = remote.iter().position(|r| {
            same(r) && r.key.title == wanted.title && r.key.usage_type == wanted.usage_type
        }) {
            remote.remove(i);
        } else if let Some(i) = remote.iter().position(same) {
            let old = remote.remove(i);
            ensure!(
                !remote.iter().any(same),
                "ambiguous duplicate GitLab key material for {}",
                wanted.title
            );
            wanted.expires_at = old.key.expires_at.clone();
            plan.replace.push(Replacement { old, new: wanted });
        } else {
            plan.add.push(wanted);
        }
    }
    plan.remove = remote
        .into_iter()
        .filter(|r| managed(prefix, &r.key.title))
        .collect();
    Ok(plan)
}

struct Api {
    client: Client,
    hostname: Option<String>,
}

impl Api {
    fn list(&self) -> Result<Vec<Remote>> {
        let bytes = self.call(&["user/keys", "--paginate", "--output", "ndjson"])?;
        serde_json::Deserializer::from_slice(&bytes)
            .into_iter::<Remote>()
            .collect::<Result<Vec<_>, _>>()
            .context("invalid glab key list")
    }

    fn call(&self, args: &[&str]) -> Result<Vec<u8>> {
        let mut cmd = vec!["api"];
        cmd.extend_from_slice(args);
        if let Some(host) = &self.hostname {
            cmd.extend(["--hostname", host]);
        }
        self.client.call(&cmd)
    }

    fn add(&self, key: &Key) -> Result<()> {
        let title = format!("title={}", key.title);
        let material = format!("key={}", key.key);
        let usage = format!("usage_type={}", key.usage_type.name());
        let mut args = vec![
            "user/keys",
            "--method",
            "POST",
            "--raw-field",
            &title,
            "--raw-field",
            &material,
            "--raw-field",
            &usage,
        ];
        let expires;
        if let Some(value) = &key.expires_at {
            expires = format!("expires_at={value}");
            args.extend(["--raw-field", &expires]);
        }
        self.call(&args)?;
        Ok(())
    }

    fn remove(&self, old: &Remote) -> Result<()> {
        self.call(&[&format!("user/keys/{}", old.id), "--method", "DELETE"])?;
        Ok(())
    }
}

impl Plan {
    fn apply(&self, api: &Api) -> Result<()> {
        // Keep the old generation usable until its replacement has been accepted.
        for key in &self.add {
            api.add(key)?;
        }
        // Same-material edits cannot coexist: GitLab enforces unique fingerprints.
        for Replacement { old, new: key } in &self.replace {
            api.remove(old)?;
            api.add(key)?;
        }
        for old in &self.remove {
            api.remove(old)?;
        }
        Ok(())
    }
}

pub fn run(
    args: crate::GlabSyncArgs,
    config: &Config,
    source: &Path,
    paths: &Paths,
    output: &crate::Output,
) -> Result<()> {
    let api = Api {
        client: Client::new("glab", &args.cmd)?,
        hostname: args.hostname,
    };
    let prefix = machine_prefix()?;
    let _lock = crate::inventory::read_lock(paths)?;
    let state = crate::inventory::view(paths, config, source)?;
    let desired = selected(Forge::Gitlab, &prefix, config, &state)?
        .into_iter()
        .map(Key::from)
        .collect();
    let plan = plan(&prefix, desired, api.list()?)?;
    for k in &plan.add {
        eprintln!("Add {} key {:?}: {}", k.usage_type.name(), k.title, k.key);
    }
    for Replacement { old, new } in &plan.replace {
        eprintln!(
            "Replace {} key {:?} (ID {}): delete then add as {} {:?}",
            old.key.usage_type.name(),
            old.key.title,
            old.id,
            new.usage_type.name(),
            new.title
        );
    }
    for k in &plan.remove {
        eprintln!(
            "Remove {} key {:?} (ID {})",
            k.key.usage_type.name(),
            k.key.title,
            k.id
        );
    }
    if !(plan.add.is_empty() && plan.replace.is_empty() && plan.remove.is_empty()) {
        crate::inventory::confirm(args.yes, "Apply GitLab key changes?")?;
        plan.apply(&api)?;
    }
    crate::emit(
        output,
        serde_json::json!({"ok": true, "plan": plan}),
        "GitLab keys are synced",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const PREFIX: &str = "me@host/seccy/";

    fn key(name: &str, material: &str, roles: &[Github]) -> Key {
        Selected {
            title: format!("{PREFIX}{name}"),
            key: format!("ssh-type {material}"),
            roles: roles.to_vec(),
        }
        .into()
    }

    #[test]
    fn ignores_comments_and_cleans_only_managed_duplicates() {
        let wanted = key("main#12345678", "AAA", &[Github::Signing]);
        let mut kept = wanted.clone();
        kept.key.push_str(" a different comment");
        let mut other = key("elsewhere", "BBB", &[Github::Auth]);
        other.title = "other@host/seccy/key".into();
        let p = plan(
            PREFIX,
            vec![wanted.clone()],
            vec![
                Remote { id: 1, key: kept },
                Remote { id: 2, key: wanted },
                Remote { id: 3, key: other },
            ],
        )
        .unwrap();
        assert!(p.add.is_empty() && p.replace.is_empty());
        assert_eq!(p.remove.iter().map(|r| r.id).collect::<Vec<_>>(), [2]);
    }

    #[test]
    fn reject_title_collisions_and_foreign_material_before_changes() {
        let desired = key("main#deadbeef", "AAA", &[Github::Auth]);
        for (title, material) in [
            ("me@host/seccy/main#deadbeef", "BBB"),
            ("manual", "AAA"),
            ("me@other/seccy/main", "AAA"),
        ] {
            let mut remote = key("unused", material, &[Github::Signing]);
            remote.title = title.into();
            assert!(
                plan(
                    PREFIX,
                    vec![desired.clone()],
                    vec![Remote { id: 7, key: remote }]
                )
                .is_err()
            );
        }
    }

    #[test]
    fn paginated_sync_rotates_before_deleting_and_replaces_in_place_with_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("fake glab");
        let calls = dir.path().join("calls");
        fs::write(&script, r#"
log=$1; shift
printf '%s\n' "$*" >> "$log"
case "$*" in
  *"--hostname lab.example:8443") ;;
  *) exit 1 ;;
esac
case "$*" in
  *--paginate*) test "$4 $5" = "--output ndjson" || exit 2
    echo '{"id":1,"key":"ssh-type OLD","title":"me@host/seccy/main#00000000","usage_type":"auth"}'
    echo '{"id":2,"key":"ssh-type SAME","title":"me@host/seccy/legacy","usage_type":"auth","expires_at":"2030-01-01"}' ;;
  *"key=ssh-type NEW"*) test ! -f "$log.fail" ;;
esac
"#).unwrap();
        let api = Api {
            client: Client::new(
                "glab",
                &format!("/bin/sh '{}' '{}'", script.display(), calls.display()),
            )
            .unwrap(),
            hostname: Some("lab.example:8443".into()),
        };
        let desired = vec![
            key("main#12345678", "NEW", &[Github::Signing, Github::Auth]),
            key("legacy#abcdef01", "SAME", &[Github::Signing]),
        ];
        let plan = plan(PREFIX, desired, api.list().unwrap()).unwrap();
        fs::write(calls.with_extension("fail"), "").unwrap();
        assert!(plan.apply(&api).is_err());
        assert!(!fs::read_to_string(&calls).unwrap().contains("DELETE"));
        fs::remove_file(calls.with_extension("fail")).unwrap();
        fs::write(&calls, "").unwrap();
        plan.apply(&api).unwrap();
        let log = fs::read_to_string(&calls).unwrap();
        let lines: Vec<_> = log.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("POST") && lines[0].contains("usage_type=auth_and_signing"));
        assert!(lines[1].contains("user/keys/2 --method DELETE"));
        assert!(
            lines[2].contains("usage_type=signing") && lines[2].contains("expires_at=2030-01-01")
        );
        assert!(lines[3].contains("user/keys/1 --method DELETE"));
    }
}
