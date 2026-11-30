use crate::forge::{Client, machine_prefix, managed, public_material, selected};
use anyhow::{Context, Result, ensure};
use seccy_core::{Config, Github, storage::Paths};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::Path;

fn list(client: &Client, kind: Github) -> Result<Vec<Key>> {
    let bytes = client.call(&[
        "api",
        endpoint(kind),
        "--paginate",
        "--jq",
        ".[] | {id, title, key}",
    ])?;
    serde_json::Deserializer::from_slice(&bytes)
        .into_iter::<Remote>()
        .map(|remote| {
            let remote = remote.context("invalid gh key list")?;
            Ok(Key {
                kind,
                title: remote.title,
                key: remote.key,
                id: Some(remote.id),
            })
        })
        .collect()
}

fn endpoint(kind: Github) -> &'static str {
    match kind {
        Github::Auth => "user/keys",
        Github::Signing => "user/ssh_signing_keys",
    }
}

fn kind_name(kind: Github) -> &'static str {
    match kind {
        Github::Auth => "auth",
        Github::Signing => "signing",
    }
}

#[derive(Deserialize)]
struct Remote {
    id: u64,
    title: String,
    key: String,
}

#[derive(Clone, Debug, Serialize)]
struct Key {
    kind: Github,
    title: String,
    key: String,
    id: Option<u64>,
}

#[derive(Default, Debug, Serialize)]
struct Plan {
    remove: Vec<Key>,
    add: Vec<Key>,
}

fn plan(prefix: &str, desired: Vec<Key>, remote: Vec<Key>) -> Result<Plan> {
    // The short title hash is display metadata only. Fail closed on collisions
    // and always reconcile using the complete public key below.
    let mut titles = std::collections::BTreeSet::new();
    for key in &desired {
        ensure!(
            !remote.iter().any(|remote| remote.title == key.title
                && public_material(&remote.key) != public_material(&key.key)),
            "GitHub title hash collision: {}; no changes made",
            key.title
        );
        ensure!(
            titles.insert((key.kind, &key.title)),
            "GitHub title hash collision: {}; no changes made",
            key.title
        );
    }
    let mut plan = Plan {
        add: desired,
        ..Plan::default()
    };
    for key in remote {
        if !managed(prefix, &key.title) {
            continue;
        }
        ensure!(
            !plan.add.iter().any(|wanted| wanted.title == key.title
                && public_material(&wanted.key) != public_material(&key.key)),
            "GitHub title hash collision: {}; no changes made",
            key.title
        );
        if let Some(index) = plan.add.iter().position(|wanted| {
            wanted.title == key.title
                && wanted.kind == key.kind
                && public_material(&wanted.key) == public_material(&key.key)
        }) {
            plan.add.remove(index);
        } else {
            plan.remove.push(key);
        }
    }
    Ok(plan)
}

pub fn run(
    args: crate::GhSyncArgs,
    config: &Config,
    source: &Path,
    paths: &Paths,
    output: &crate::Output,
) -> Result<()> {
    let client = Client::new("gh", &args.cmd)?;
    let prefix = machine_prefix()?;
    let _lock = crate::inventory::read_lock(paths)?;
    let state = crate::inventory::view(paths, config, source)?;
    let mut desired = Vec::new();
    for key in selected(seccy_core::config::Forge::Github, &prefix, config, &state)? {
        for kind in key.roles {
            desired.push(Key {
                kind,
                title: key.title.clone(),
                key: key.key.clone(),
                id: None,
            });
        }
    }
    let mut remote = list(&client, Github::Auth)?;
    remote.extend(list(&client, Github::Signing)?);
    let plan = plan(&prefix, desired, remote)?;
    for key in &plan.remove {
        eprintln!(
            "Remove {} key {:?} (ID {})",
            kind_name(key.kind),
            key.title,
            key.id.unwrap()
        );
    }
    for key in &plan.add {
        eprintln!(
            "Add {} key {:?}: {}",
            kind_name(key.kind),
            key.title,
            key.key
        );
    }
    if !plan.remove.is_empty() || !plan.add.is_empty() {
        crate::inventory::confirm(args.yes, "Apply GitHub key changes?")?;
        for key in &plan.remove {
            client.call(&[
                "api",
                &format!("{}/{}", endpoint(key.kind), key.id.unwrap()),
                "--method",
                "DELETE",
                "--jq",
                ".",
            ])?;
        }
        for key in &plan.add {
            client.call(&[
                "api",
                endpoint(key.kind),
                "--method",
                "POST",
                "--raw-field",
                &format!("title={}", key.title),
                "--raw-field",
                &format!("key={}", key.key),
                "--jq",
                ".",
            ])?;
        }
    }
    crate::emit(
        output,
        json!({"ok": true, "plan": plan}),
        "GitHub keys are synced",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(title: &str, kind: Github, material: &str, id: Option<u64>) -> Key {
        Key {
            title: title.into(),
            kind,
            key: material.into(),
            id,
        }
    }

    #[test]
    fn short_title_collisions_fail_and_full_key_controls_reconciliation() {
        let prefix = "me@host/seccy/";
        let title = "me@host/seccy/auth#deadbeef";
        assert!(
            plan(
                prefix,
                vec![
                    key(title, Github::Auth, "ssh-type AAA", None),
                    key(title, Github::Auth, "ssh-type BBB", None),
                ],
                vec![]
            )
            .is_err()
        );
        assert!(
            plan(
                prefix,
                vec![key(title, Github::Auth, "ssh-type AAA", None)],
                vec![key(title, Github::Auth, "ssh-type BBB", Some(1))],
            )
            .is_err()
        );
        let same = plan(
            prefix,
            vec![key(title, Github::Auth, "ssh-type AAA new-comment", None)],
            vec![key(
                title,
                Github::Auth,
                "ssh-type AAA old-comment",
                Some(1),
            )],
        )
        .unwrap();
        assert!(same.add.is_empty() && same.remove.is_empty());
    }

    #[test]
    fn reconcile_rotation_duplicates_types_and_machine_scope() {
        let prefix = "me@host/seccy/";
        let desired = vec![
            key(
                "me@host/seccy/keep",
                Github::Auth,
                "ssh-type AAA new-comment",
                None,
            ),
            key(
                "me@host/seccy/rotate#01234567",
                Github::Signing,
                "ssh-type NEW",
                None,
            ),
            key("me@host/seccy/type", Github::Signing, "ssh-type BBB", None),
        ];
        let remote = vec![
            key(
                "me@host/seccy/keep",
                Github::Auth,
                "ssh-type AAA old-comment",
                Some(1),
            ),
            key("me@host/seccy/keep", Github::Auth, "ssh-type AAA", Some(2)),
            key(
                "me@host/seccy/rotate",
                Github::Signing,
                "ssh-type OLD",
                Some(3),
            ),
            key("me@host/seccy/type", Github::Auth, "ssh-type BBB", Some(4)),
            key(
                "me@host/seccy/stale",
                Github::Signing,
                "ssh-type CCC",
                Some(5),
            ),
            key(
                "me@other/seccy/stale",
                Github::Auth,
                "ssh-type CCC",
                Some(6),
            ),
            key("unmanaged", Github::Auth, "ssh-type CCC", Some(7)),
        ];
        let plan = plan(prefix, desired, remote).unwrap();
        assert_eq!(
            plan.remove
                .iter()
                .map(|k| k.id.unwrap())
                .collect::<Vec<_>>(),
            [2, 3, 4, 5]
        );
        assert_eq!(plan.add.len(), 2);
    }
}
