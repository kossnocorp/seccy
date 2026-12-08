//! One directory per exposed name, so skipping a wrapper leaves its siblings on PATH.
use super::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsString,
    fs,
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
};

fn digest(value: &impl Serialize) -> Result<String> {
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(value)?)))
}

// Also recognize inherited entries if the child uses a different XDG_STATE_HOME.
fn alias_at(path: &Path) -> Option<&str> {
    let parent = path.parent()?;
    if !parent.parent()?.ends_with("seccy/wrappers") {
        return None;
    }
    let id = parent.file_name()?.as_bytes();
    (id.len() == 64 && id.iter().all(u8::is_ascii_hexdigit)).then_some(())?;
    path.file_name()?.to_str()
}

fn path_with(prepend: Vec<PathBuf>, skip: impl Fn(&str) -> bool) -> Result<OsString> {
    let path = env::var_os("PATH").unwrap_or_default();
    Ok(env::join_paths(prepend.into_iter().chain(
        env::split_paths(&path).filter(|p| !alias_at(p).is_some_and(&skip)),
    ))?)
}

pub(super) fn skip_target(cmd: &mut Command, alias: &str, target: &str) -> Result<()> {
    if env::var_os("PATH").is_none() {
        return Ok(());
    }
    let target_name = Path::new(target).file_name().and_then(|s| s.to_str());
    cmd.env(
        "PATH",
        path_with(vec![], |n| {
            n.eq_ignore_ascii_case(alias) || target_name.is_some_and(|t| n.eq_ignore_ascii_case(t))
        })?,
    );
    Ok(())
}

fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    tmp.write_all(bytes)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.persist(path)?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Index {
    stamp: String,
    names: Vec<String>,
}

pub(super) fn print_path(paths: &Paths, global: &Path, cwd: &Path, state: &State) -> Result<()> {
    let root = paths.state.join("wrappers");
    let files = sc::detected_files(global, cwd)?;
    let mut dirs = Vec::new();
    if !files.is_empty() || !state.is_empty() {
        let exe = env::current_exe()?;
        // Immutable dispatch context: other shells may have different pins for this cwd.
        let context = root.join(digest(&("v1", cwd, &exe, &paths.config, global, state))?);
        for dir in [&paths.state, &root, &context] {
            crate::server::private_dir(dir)?;
        }
        let index_file = context.join("index.json");
        // Changes to the set of existing candidates also catch creation/deletion of overlays.
        let signatures = files
            .iter()
            .map(|p| -> Result<_> {
                let m = fs::metadata(p)?;
                Ok((
                    p,
                    m.dev(),
                    m.ino(),
                    m.len(),
                    m.ctime(),
                    m.ctime_nsec(),
                    m.mtime(),
                    m.mtime_nsec(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let stamp = digest(&signatures)?;
        let cached = match fs::read(&index_file) {
            Ok(bytes) => serde_json::from_slice::<Index>(&bytes)
                .ok()
                .filter(|i| i.stamp == stamp),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let names = if let Some(index) = cached {
            index.names
        } else {
            let mut active = discover(global, cwd)?
                .into_iter()
                .filter_map(|(n, (_, spec))| spec.auto.then_some(n))
                .collect::<std::collections::BTreeSet<_>>();
            for (name, pin) in state {
                if pin.is_some() {
                    active.insert(name.clone());
                } else {
                    active.remove(name);
                }
            }
            let quote = |p: &Path| -> Result<String> {
                Ok(
                    shell_words::quote(p.to_str().context("wrapper paths must be UTF-8")?)
                        .into_owned(),
                )
            };
            let cli = format!(
                "{} w -c {} --global-secrets {}",
                quote(&exe)?,
                quote(&paths.config)?,
                quote(global)?
            );
            let encoded = B64.encode(serde_json::to_vec(state)?);
            let names: Vec<_> = active.into_iter().collect();
            let mut seen = std::collections::BTreeSet::new();
            for name in &names {
                ensure!(
                    seen.insert(name.to_ascii_lowercase()),
                    "ambiguous wrapper names differing only by case: {name}"
                );
            }
            for name in &names {
                let dir = context.join(name);
                crate::server::private_dir(&dir)?;
                let script = format!(
                    "#!/bin/bash\nexport SECCY_WRAPPER_STATE='{encoded}'\nexec {cli} run {name} -- \"$@\"\n"
                );
                atomic_write(&dir.join(name), script.as_bytes(), 0o700)?;
            }
            let index = Index { stamp, names };
            atomic_write(&index_file, &serde_json::to_vec(&index)?, 0o600)?;
            index.names
        };
        for n in names {
            check_name(&n)?;
            dirs.push(context.join(n));
        }
    }
    let path = path_with(dirs, |_| true)?;
    ensure!(
        !path.as_bytes().contains(&b'\n'),
        "wrapper PATH cannot contain a newline"
    );
    std::io::stdout()
        .lock()
        .write_all(path.as_os_str().as_bytes())?;
    Ok(())
}
