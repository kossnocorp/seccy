use std::path::PathBuf;
use usage_rs::{Args as CliArgs, Subcommands};

#[derive(CliArgs)]
pub struct Args {
    #[usage(subcommand)]
    action: Action,
}

#[derive(Subcommands)]
enum Action {
    /// List visible definitions and session overrides
    List(crate::Empty),
    /// Add a wrapper to a secrets file
    Add(Add),
    /// Pin NAME or NAME:ALIAS for this shell
    Activate(Name),
    /// Suppress an exposed command name for this shell
    Deactivate(Name),
    /// Clear this shell's pins and suppressions
    Reset(crate::Empty),
    /// Print active command names for the shell hook
    Active(Active),
    /// Invoke an active wrapper (shell hook)
    Run(Invoke),
}

#[derive(CliArgs)]
struct Active {
    /// Print PATH with an executable directory for each active wrapper (shell hook)
    #[usage(long)]
    path: bool,
}
#[derive(CliArgs)]
struct Name {
    name: String,
}
#[derive(CliArgs)]
struct Invoke {
    name: String,
    args: Vec<String>,
}
#[derive(CliArgs)]
struct Add {
    name: String,
    #[usage(long)]
    cmd: Option<String>,
    #[usage(long)]
    profile: Option<String>,
    #[usage(long, var)]
    secrets: Vec<String>,
    #[usage(long, var)]
    bundles: Vec<String>,
    #[usage(long = "arg", var)]
    args: Vec<String>,
    #[usage(long)]
    no_auto: bool,
    #[usage(long)]
    file: Option<PathBuf>,
    #[usage(short = 'g', long)]
    global: bool,
}

#[cfg(target_os = "macos")]
pub use implementation::{Wrapper, run};

#[cfg(target_os = "macos")]
mod implementation {
    mod shims;
    use super::*;
    use crate::{Output, secret_config as sc};
    use anyhow::{Context, Result, bail, ensure};
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
    use seccy_core::storage::Paths;
    use serde::{Deserialize, Deserializer, Serialize};
    use serde_json::json;
    use std::{
        collections::BTreeMap, env, os::unix::process::CommandExt, path::Path, process::Command,
    };

    fn strings<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Strings {
            One(String),
            Many(Vec<String>),
        }
        Ok(match Strings::deserialize(d)? {
            Strings::One(s) => vec![s],
            Strings::Many(v) => v,
        })
    }
    fn yes() -> bool {
        true
    }
    #[derive(Clone, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct Wrapper {
        command: Option<String>,
        profile: Option<String>,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default, deserialize_with = "strings")]
        secrets: Vec<String>,
        #[serde(default, deserialize_with = "strings")]
        bundles: Vec<String>,
        #[serde(default = "yes")]
        auto: bool,
    }

    fn check_name(n: &str) -> Result<()> {
        ensure!(
            sc::valid_id(n)
                && n.as_bytes()[0].is_ascii_alphabetic()
                && !n.eq_ignore_ascii_case("seccy"),
            "invalid wrapper command name {n:?}"
        );
        Ok(())
    }
    impl Wrapper {
        pub fn validate(&self, name: &str) -> Result<()> {
            check_name(name)?;
            ensure!(
                !self.secrets.is_empty() || !self.bundles.is_empty(),
                "select at least one secret or bundle"
            );
            ensure!(
                self.command
                    .as_ref()
                    .is_none_or(|s| !s.is_empty() && !s.contains('\0')),
                "invalid command"
            );
            ensure!(
                self.profile.as_deref().is_none_or(sc::valid_id)
                    && self.bundles.iter().all(|b| sc::valid_id(b)),
                "invalid profile or bundle name"
            );
            for binding in &self.secrets {
                let (a, b) = binding.split_once(':').unwrap_or((binding, binding));
                ensure!(
                    [a, b].into_iter().all(seccy_core::envelope::valid_name),
                    "invalid secret binding {binding}"
                );
            }
            Ok(())
        }
    }

    #[derive(Clone, Serialize, Deserialize)]
    struct Pin {
        file: PathBuf,
        name: String,
    }
    impl Pin {
        fn load(&self) -> Result<Wrapper> {
            sc::wrappers(&self.file)?
                .remove(&self.name)
                .with_context(|| {
                    format!(
                        "pinned wrapper {} no longer exists in {}",
                        self.name,
                        self.file.display()
                    )
                })
        }
    }
    type State = BTreeMap<String, Option<Pin>>;
    type Definitions = BTreeMap<String, (Pin, Wrapper)>;
    fn discover(global: &Path, cwd: &Path) -> Result<Definitions> {
        let mut defs = Definitions::new();
        for file in sc::detected_files(global, cwd)? {
            for (name, spec) in sc::wrappers(&file)? {
                defs.insert(
                    name.clone(),
                    (
                        Pin {
                            file: file.clone(),
                            name,
                        },
                        spec,
                    ),
                );
            }
        }
        Ok(defs)
    }
    fn add(a: Add, paths: &Paths, global: &Path, cwd: &Path, output: &Output) -> Result<()> {
        ensure!(
            !(a.global && a.file.is_some()),
            "--file conflicts with --global"
        );
        let file = if let Some(p) = a.file {
            cwd.join(p)
        } else if a.global {
            sc::global_files(global)
                .into_iter()
                .rev()
                .find(|p| p.exists())
                .unwrap_or(global.into())
        } else {
            sc::detected_files(global, cwd)?
                .into_iter()
                .rev()
                .find(|p| !sc::global_files(global).contains(p))
                .unwrap_or_else(|| cwd.join("seccy.toml"))
        };
        let spec = Wrapper {
            command: a.cmd,
            profile: a.profile,
            secrets: a.secrets,
            bundles: a.bundles,
            args: a.args,
            auto: !a.no_auto,
        };
        spec.validate(&a.name)?;
        if a.global {
            sc::config_dir(file.parent().context("missing global secrets directory")?)?;
        }
        let _lock = sc::writer_lock(&paths.state, &file)?;
        let mut cfg = sc::Config::load_profile(
            global,
            cwd,
            Some(&file),
            false,
            spec.profile.as_deref().unwrap_or("default"),
        )?;
        let wrappers = sc::section(cfg.target_doc(), "wrappers");
        ensure!(
            !wrappers.contains_key(&a.name),
            "wrapper {} already exists in {}",
            a.name,
            file.display()
        );
        let mut table = toml_edit::Table::new();
        for (k, v) in [("command", spec.command), ("profile", spec.profile)] {
            if let Some(v) = v {
                table[k] = toml_edit::value(v);
            }
        }
        for (k, v) in [
            ("secrets", spec.secrets),
            ("bundles", spec.bundles),
            ("args", spec.args),
        ] {
            if !v.is_empty() {
                table[k] = toml_edit::value(v.into_iter().collect::<toml_edit::Array>());
            }
        }
        if !spec.auto {
            table["auto"] = toml_edit::value(false);
        }
        wrappers.insert(&a.name, toml_edit::Item::Table(table));
        cfg.save()?;
        output.emit(
            json!({"ok":true,"name":a.name,"file":file}),
            &format!("Added {} to {}", a.name, file.display()),
        )
    }

    pub fn run(args: Args, paths: &Paths, global: &Path, output: &Output) -> Result<()> {
        let cwd = env::current_dir()?;
        if let Action::Add(a) = args.action {
            return add(a, paths, global, &cwd, output);
        }
        let mut state: State = match env::var("SECCY_WRAPPER_STATE") {
            Ok(s) if !s.is_empty() => serde_json::from_slice(&B64.decode(s)?)?,
            _ => State::new(),
        };
        for name in state.keys() {
            check_name(name)?;
        }
        match args.action {
            Action::Active(Active { path: true }) => {
                ensure!(!output.structured(), "wrapper PATH requires shell output");
                return shims::print_path(paths, global, &cwd, &state);
            }
            Action::Activate(n) => {
                let (name, alias) = n.name.split_once(':').unwrap_or((&n.name, &n.name));
                check_name(alias)?;
                let defs = discover(global, &cwd)?;
                let (pin, _) = defs
                    .get(name)
                    .with_context(|| format!("unknown wrapper {name}"))?;
                state.insert(alias.into(), Some(pin.clone()));
            }
            Action::Deactivate(n) => {
                check_name(&n.name)?;
                state.insert(n.name, None);
            }
            Action::Reset(_) => state.clear(),
            Action::Run(inv) => {
                let (pin, spec) = match state.get(&inv.name) {
                    Some(Some(pin)) => (pin.clone(), pin.load()?),
                    Some(None) => bail!("wrapper {} is deactivated", inv.name),
                    None => discover(global, &cwd)?
                        .remove(&inv.name)
                        .filter(|(_, s)| s.auto)
                        .context("wrapper is not active")?,
                };
                let profile = spec.profile.as_deref().unwrap_or("default");
                let mut cmd = Command::new(env::current_exe()?);
                cmd.arg("exec")
                    .arg("-c")
                    .arg(&paths.config)
                    .arg("-s")
                    .arg(&pin.file)
                    .arg("-p")
                    .arg(profile);
                for b in spec.bundles {
                    cmd.arg("-b").arg(b);
                }
                let target = spec.command.unwrap_or(pin.name);
                shims::skip_target(&mut cmd, &inv.name, &target)?;
                cmd.args(spec.secrets).arg("--").arg(target).args(spec.args);
                // Use the actual OS arguments after --, as managed exec does.
                cmd.args(env::args_os().skip_while(|a| a != "--").skip(1))
                    .env_remove("SECCY_WRAPPER_STATE");
                return Err(cmd.exec().into());
            }
            Action::Active(_) | Action::List(_) => {
                let defs = discover(global, &cwd)?;
                let names: std::collections::BTreeSet<_> =
                    defs.keys().chain(state.keys()).collect();
                let mut table = seccy_tui::Listing::new(["Alias", "Status", "Command", "File"]);
                let mut items = Vec::new();
                for alias in names {
                    let def = defs.get(alias);
                    let (pin, status) = match state.get(alias) {
                        Some(Some(pin)) => (Some(pin), "forced"),
                        Some(None) => (def.map(|(p, _)| p), "deactivated"),
                        None => {
                            let (p, s) = &defs[alias];
                            (Some(p), if s.auto { "auto" } else { "manual-only" })
                        }
                    };
                    if matches!(args.action, Action::Active(_)) {
                        if matches!(status, "auto" | "forced") {
                            println!("{alias}");
                        }
                        continue;
                    }
                    let spec = if status == "forced" {
                        pin.and_then(|p| p.load().ok())
                    } else {
                        def.map(|(_, s)| s.clone())
                    };
                    let target = spec
                        .as_ref()
                        .and_then(|s| s.command.as_deref())
                        .or_else(|| pin.map(|p| p.name.as_str()));
                    let file = pin.map(|p| &p.file);
                    table.push([
                        alias.clone(),
                        status.into(),
                        target.unwrap_or("-").into(),
                        file.map(|p| p.display().to_string()).unwrap_or_default(),
                    ]);
                    items.push(
                        json!({"alias":alias,"wrapper":pin.map(|p|&p.name),"command":target,"status":status,"file":file}),
                    );
                }
                if matches!(args.action, Action::Active(_)) {
                    return Ok(());
                }
                return output.table(json!({"ok":true,"wrappers":items}), &table, false);
            }
            Action::Add(_) => unreachable!(),
        }
        ensure!(!output.structured(), "session changes require shell output");
        println!("_seccy_apply {}", B64.encode(serde_json::to_vec(&state)?));
        Ok(())
    }
}
