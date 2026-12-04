use anyhow::Result;
use output::Output;
use seccy_core::Config;
use serde_json::json;
use std::path::PathBuf;
use usage_rs::{Args, Cli, Subcommands};

mod activate;
mod fnox;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod forge;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod gh;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod glab;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod inventory;
#[cfg(target_os = "macos")]
mod keys;
mod logging;
mod output;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod providers;
mod secret_args;
#[cfg(target_os = "macos")]
mod secret_config;
#[cfg(target_os = "macos")]
mod secret_manager;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod secrets;
#[cfg(target_os = "macos")]
mod selection;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod server;
#[cfg(target_os = "macos")]
mod service;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod shell;
mod wrappers;

#[cfg(target_os = "linux")]
#[path = "service_linux.rs"]
mod service;

#[cfg(target_os = "macos")]
mod platform {
    pub use seccy_macos::{MAX_SECRET_BYTES, SecureEnclave as Store, caller};
}
#[cfg(target_os = "linux")]
mod platform {
    pub use seccy_linux::{MAX_SECRET_BYTES, Vault as Store, caller};
}

/// Hardware-backed SSH authentication, Git signing, and secret encryption
#[derive(Cli)]
#[usage(bin = "seccy", version)]
struct App {
    /// Emit JSON (agent emits one object per line)
    #[usage(long, global)]
    json: bool,
    /// Filter the JSON response with a jq expression (overrides --json)
    #[usage(long, global)]
    jq: Option<String>,
    /// Filter JSON with jq, printing string results without quotes
    #[usage(long, global)]
    jq_raw: Option<String>,
    /// Filter JSON with jq; exit 1 for false/null, 4 for no results
    #[usage(long, global)]
    jq_exit_status: Option<String>,
    /// Override the global key configuration base (and its .local.toml companion)
    #[usage(short = 'c', long = "config", alias = "c", global)]
    config: Option<PathBuf>,
    /// Override the global secrets base (and its .local.toml companion)
    #[usage(long = "global-secrets", alias = "gs", global)]
    global_secrets: Option<PathBuf>,
    #[usage(subcommand)]
    command: Commands,
}

#[derive(Subcommands)]
enum Commands {
    /// Inspect the effective configuration and provider resolution without hardware access
    Config(ConfigArgs),
    /// Inspect and manage hardware keys
    Keys(KeysArgs),
    /// List and provision configured hardware identities
    Providers(ProviderArgs),
    /// Manage multi-recipient secrets (macOS Secure Enclave and PIV)
    #[usage(alias = "s")]
    Secrets(secret_args::SecretsArgs),
    /// Execute a command with managed secrets (shortcut for secrets exec)
    #[usage(alias = "x")]
    Exec(secret_args::TopExec),
    /// Manage directory-aware command wrappers
    #[usage(alias = "w")]
    Wrappers(wrappers::Args),
    /// Print shell setup for PATH, SSH_AUTH_SOCK and supported wrapper hooks
    Activate(ActivateArgs),
    /// Start a temporary Git/SSH shell with its own foreground agent
    Shell(ShellArgs),
    /// Initialize the Linux TPM/FIDO vault
    Init(InitArgs),
    /// Install or locate the fnox plugin
    Fnox(FnoxArgs),
    /// Idempotently create configured hardware-backed keys
    Provision(ProvisionArgs),
    /// Replace a key generation under the same name; preserve the old decryption key
    Rebuild(RebuildArgs),
    /// Shortcut for keys list
    List(ListArgs),
    /// Show information for a registered or user-config key
    Get(KeyArgs),
    /// Write missing or outdated public-key files
    Sync(Empty),
    /// Run the SSH agent in the foreground
    Agent(AgentArgs),
    /// Encrypt stdin with a configured public key (64 KiB maximum)
    Encrypt(KeyArgs),
    /// Decrypt ciphertext from stdin through the running agent
    Decrypt(SecretArgs),
    /// Check the running agent and selected encryption key without a private operation
    CryptoCheck(CheckArgs),
    /// Delete a key from the registry, public files, and Keychain
    Remove(RemoveArgs),
    /// Delete all seccy keys and registry entries; preserve source configs
    Purge(ConfirmArgs),
    /// Manage the per-user login service
    Service(ServiceArgs),
    /// Manage GitHub SSH keys using gh
    #[usage(alias = "github")]
    Gh(GhArgs),
    /// Manage GitLab SSH keys using glab
    #[usage(alias = "gitlab")]
    Glab(GlabArgs),
}

#[derive(Args)]
struct ConfigArgs {
    #[usage(subcommand)]
    command: ConfigCommand,
}
#[derive(Subcommands)]
enum ConfigCommand {
    Inspect(Empty),
}
#[derive(Args)]
struct ProviderArgs {
    #[usage(subcommand)]
    command: ProviderCommand,
}
#[derive(Subcommands)]
enum ProviderCommand {
    /// List key algorithms, operations, implementation status and device requirements
    Algorithms(Empty),
    /// List configured provider identities and their provisioning status
    List(Empty),
    /// Set up pending PIV identities (or just NAME)
    Provision(PortableProvisionArgs),
}

#[derive(Args)]
struct KeysArgs {
    #[usage(subcommand)]
    command: KeysCommand,
}

#[derive(Subcommands)]
enum KeysCommand {
    /// List active registered and user-config keys with their status and source
    List(ListArgs),
    /// Configure and provision a named hardware key
    Add(AddKeyArgs),
    /// Show a key's status, source, and public information
    Get(KeyArgs),
    /// Provision configured machine keys
    Provision(ProvisionArgs),
    /// Replace a key generation and retain its old decryption key
    Rebuild(RebuildArgs),
    /// Write missing or outdated public-key files
    Sync(Empty),
    /// Delete a key from the registry, public files, and key store
    Remove(RemoveArgs),
    /// Delete all registered keys and public files; preserve source configs
    Purge(ConfirmArgs),
    /// List key algorithms, supported operations, and device requirements
    Algorithms(Empty),
}

#[derive(Args)]
struct AddKeyArgs {
    name: String,
    /// Hardware provider kind (secure-enclave or piv on macOS)
    #[usage(long)]
    kind: Option<String>,
    /// Authorization mode: prompt or notify
    #[usage(long)]
    mode: Option<String>,
    /// Verification policy, such as user-presence or biometry-any
    #[usage(long)]
    verify: Option<String>,
    /// Permitted key use, such as ssh-sign or secrets (repeatable)
    #[usage(long = "use", var)]
    uses: Vec<String>,
    /// Shorthand for --kind piv (macOS PIV secrets key, slot 9d)
    #[usage(long)]
    piv: bool,
}

#[derive(Args)]
struct ActivateArgs {
    /// Shell type: bash, elvish, fish, nu, xonsh, zsh, pwsh, powershell (defaults to SHELL)
    shell_type: Option<String>,
}

#[derive(Args)]
struct ShellArgs {
    /// Provisioned key to use for Git signing and SSH
    name: String,
    /// Shell executable (defaults to SHELL; bash, zsh, or fish)
    #[usage(long)]
    shell: Option<PathBuf>,
    /// Run a command instead of an interactive session
    #[usage(long)]
    command: Option<String>,
    /// Save macOS request snapshots for gallery replay in this directory
    #[usage(long)]
    capture: Option<PathBuf>,
}

#[derive(Args)]
struct InitArgs {
    /// Enumerate connected FIDO authenticators without enrolling
    #[usage(long)]
    list: bool,
    /// Device path selected from init --list (used only during enrollment)
    #[usage(long)]
    device: Option<String>,
}

#[derive(Args)]
struct FnoxArgs {
    #[usage(subcommand)]
    command: FnoxCommand,
}

#[derive(Subcommands)]
enum FnoxCommand {
    /// Install or update the embedded plugin in the user data directory
    Init(Empty),
    /// Show the installed plugin directory and provider file
    Info(Empty),
}

#[derive(Args)]
struct GhArgs {
    #[usage(subcommand)]
    command: GhCommand,
}

#[derive(Args)]
struct GlabArgs {
    #[usage(subcommand)]
    command: GlabCommand,
}

#[derive(Subcommands)]
enum GlabCommand {
    /// Reconcile this machine's GitLab authentication and signing keys
    Sync(GlabSyncArgs),
}

#[derive(Args)]
struct GlabSyncArgs {
    /// Display the plan and apply without confirmation
    #[usage(short = 'y', long)]
    yes: bool,
    /// Command prefix used to invoke glab (shell-style quoting)
    #[usage(long, default = "glab")]
    cmd: String,
    /// GitLab instance to sync (defaults to glab's host selection)
    #[usage(long)]
    hostname: Option<String>,
}

#[derive(Subcommands)]
enum GhCommand {
    /// Reconcile this machine's GitHub authentication and signing keys
    Sync(GhSyncArgs),
}

#[derive(Args)]
struct GhSyncArgs {
    /// Display the plan and apply without confirmation
    #[usage(short = 'y', long)]
    yes: bool,
    /// Command prefix used to invoke gh (shell-style quoting)
    #[usage(long, default = "gh")]
    cmd: String,
}

#[derive(Args)]
struct ListArgs {
    /// Include retired key generations
    #[usage(long)]
    retired: bool,
}

#[derive(Args)]
struct ConfirmArgs {
    /// Skip confirmation
    #[usage(short = 'y', long)]
    yes: bool,
}

#[derive(Args)]
struct RemoveArgs {
    name: String,
    /// Skip confirmation
    #[usage(short = 'y', long)]
    yes: bool,
}

#[derive(Args)]
struct ServiceArgs {
    #[usage(subcommand)]
    command: ServiceCommand,
}

#[derive(Subcommands)]
enum ServiceCommand {
    Install(Empty),
    Uninstall(Empty),
    Status(Empty),
    Restart(Empty),
}

#[derive(Args)]
struct Empty {}

#[derive(Args)]
struct PortableProvisionArgs {
    /// Provision only this configured portable identity
    name: Option<String>,
}

#[derive(Args)]
struct ProvisionArgs {
    /// Provision only this configured key; omit to provision all keys
    name: Option<String>,
    /// Approve individual machine key algorithm rotations without prompting
    #[usage(short = 'y', long)]
    yes: bool,
}

#[derive(Args)]
struct RebuildArgs {
    /// Existing registered key; omit to rebuild all active registered keys
    name: Option<String>,
    /// Explicitly change authorization mode when rebuilding (prompt or notify)
    #[usage(long)]
    mode: Option<String>,
    /// Skip confirmation of alias replacement
    #[usage(short = 'y', long)]
    yes: bool,
}

#[derive(Args)]
struct KeyArgs {
    /// Configured key name
    name: String,
}

#[derive(Args)]
struct AgentArgs {
    /// Socket path; parent directory must be private and owned by you
    #[usage(long)]
    socket: Option<PathBuf>,
}

#[derive(Args)]
struct CheckArgs {
    name: String,
    #[usage(long)]
    socket: Option<PathBuf>,
    /// Perform an encryption/decryption round trip (prompts for Touch ID)
    #[usage(long)]
    verify: bool,
}

#[derive(Args)]
struct SecretArgs {
    /// Configured key name
    name: String,
    /// Secrets socket (defaults to the agent's secrets.sock)
    #[usage(long)]
    socket: Option<PathBuf>,
}

fn emit(output: &Output, value: serde_json::Value, text: &str) -> Result<()> {
    output.emit(value, text)
}

fn main() {
    #[cfg(target_os = "macos")]
    {
        seccy_macos_ui::configure_notifications();
        seccy_macos_ui::run(cli_entry);
    }
    #[cfg(not(target_os = "macos"))]
    cli_main();
}

#[cfg(target_os = "macos")]
extern "C" fn cli_entry() {
    // Never unwind across the Swift/C ABI. Normal CLI completion exits explicitly.
    if std::panic::catch_unwind(cli_main).is_err() {
        std::process::exit(1);
    }
}

fn cli_main() {
    let argv: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let app = match App::embedded_outcome(&argv) {
        usage_rs::embedded::Outcome::Parsed(app) => app,
        usage_rs::embedded::Outcome::Exit(exit) => {
            // The parser may exit for help or malformed commands. Preserve the
            // same output flags for those structured responses as well.
            let mut json = false;
            let mut query = None;
            let mut raw_query = None;
            let mut exit_query = None;
            let mut args = argv.iter();
            while let Some(arg) = args.next() {
                if arg == "--" {
                    break;
                }
                if arg == "--jq-exit-status" {
                    exit_query = args.next().and_then(|s| s.to_str());
                } else if let Some(value) = arg
                    .to_str()
                    .and_then(|s| s.strip_prefix("--jq-exit-status="))
                {
                    exit_query = Some(value);
                } else if arg == "--jq-raw" {
                    raw_query = args.next().and_then(|s| s.to_str());
                } else if let Some(value) = arg.to_str().and_then(|s| s.strip_prefix("--jq-raw=")) {
                    raw_query = Some(value);
                } else if arg == "--jq" {
                    query = args.next().and_then(|s| s.to_str());
                } else if let Some(value) = arg.to_str().and_then(|s| s.strip_prefix("--jq=")) {
                    query = Some(value);
                } else if arg == "--json" {
                    json = true;
                }
            }
            let output = match Output::new(json, query, raw_query, exit_query) {
                Ok(output) => output,
                Err(error) => {
                    eprintln!("{error:#}");
                    std::process::exit(1);
                }
            };
            if output.structured() {
                if let Err(error) = emit(
                    &output,
                    if exit.code == 0 {
                        json!({"ok": true, "text": exit.text})
                    } else {
                        json!({"ok": false, "error": exit.text})
                    },
                    "",
                ) {
                    eprintln!("{error:#}");
                    std::process::exit(1);
                }
            } else if exit.stderr {
                eprint!("{}", exit.text);
            } else {
                print!("{}", exit.text);
            }
            std::process::exit(if exit.code == 0 {
                output.exit_code()
            } else {
                exit.code
            });
        }
    };
    let output = match Output::new(
        app.json,
        app.jq.as_deref(),
        app.jq_raw.as_deref(),
        app.jq_exit_status.as_deref(),
    ) {
        Ok(output) => output,
        Err(error) => {
            eprintln!("{error:#}");
            std::process::exit(1);
        }
    };
    if let Err(error) = run(app, &output) {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        if error.is::<forge::CommandFailed>() {
            std::process::exit(1);
        }
        if error.is::<output::QueryError>() {
            tracing::error!(event = "query_failed");
            eprintln!("{error:#}");
        } else if output.structured() {
            tracing::error!(event = "command_failed", error = %format!("{error:#}"));
            if let Err(error) = emit(
                &output,
                json!({"ok": false, "error": format!("{error:#}")}),
                "",
            ) {
                eprintln!("{error:#}");
            }
        } else {
            tracing::error!(event = "command_failed", error = %format!("{error:#}"));
            eprintln!("error: {error:#}");
        }
        std::process::exit(1);
    }
    std::process::exit(output.exit_code());
}

fn run(mut app: App, output: &Output) -> Result<()> {
    if let Commands::Keys(keys) = app.command {
        app.command = match keys.command {
            KeysCommand::List(args) => Commands::List(args),
            KeysCommand::Get(args) => Commands::Get(args),
            KeysCommand::Provision(args) => Commands::Provision(args),
            KeysCommand::Rebuild(args) => Commands::Rebuild(args),
            KeysCommand::Sync(args) => Commands::Sync(args),
            KeysCommand::Remove(args) => Commands::Remove(args),
            KeysCommand::Purge(args) => Commands::Purge(args),
            KeysCommand::Algorithms(args) => Commands::Providers(ProviderArgs {
                command: ProviderCommand::Algorithms(args),
            }),
            KeysCommand::Add(_) => Commands::Keys(keys),
        };
    }
    if let Commands::Exec(shortcut) = app.command {
        app.command = Commands::Secrets(secret_args::SecretsArgs {
            scope: shortcut.scope,
            command: secret_args::SecretsCommand::Exec(shortcut.exec),
        });
    }
    if let Commands::Activate(args) = &app.command {
        return activate::run(
            args.shell_type.as_deref(),
            app.config.as_deref(),
            app.global_secrets.as_deref(),
            output,
        );
    }
    if let Commands::Shell(args) = &app.command {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        {
            anyhow::ensure!(!output.structured(), "shell does not support JSON output");
            return shell::run(args);
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        anyhow::bail!("shell requires macOS or Linux");
    }
    let mut paths = seccy_core::storage::Paths::from_env()?;
    #[cfg(target_os = "macos")]
    let global_secrets = app
        .global_secrets
        .as_ref()
        .map(std::path::absolute)
        .transpose()?
        .unwrap_or_else(|| paths.config.with_file_name("secrets.toml"));
    if let Some(config) = &app.config {
        paths.config = std::path::absolute(config)?;
    }
    if let Commands::Wrappers(args) = app.command {
        #[cfg(target_os = "macos")]
        return wrappers::run(args, &paths, &global_secrets, output);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = args;
            anyhow::bail!("managed secrets wrappers currently require macOS");
        }
    }
    logging::init(&paths)?;
    if let Commands::Keys(KeysArgs {
        command: KeysCommand::Add(add),
    }) = &app.command
    {
        #[cfg(target_os = "macos")]
        return keys::add(&platform::Store, add, &paths, output);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = add;
            anyhow::bail!("keys add currently requires macOS");
        }
    }
    if let Commands::Providers(args) = &app.command {
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        return providers::run(&args.command, &paths, output);
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        anyhow::bail!("no providers on this platform");
    }
    if let Commands::Config(_) = &app.command {
        let config = Config::load(&paths.config)?;
        let host = seccy_core::config::hostname()?;
        let keys = config.keys.keys().map(|name| {
            match config.resolve_for(name, std::env::consts::OS, &host) {
                Ok(resolved) => {let resolved = resolved.for_creation(); let availability = config.piv_binding(name, &resolved).and_then(|b| if b.is_some() {Ok(())} else {resolved.ensure_available()}).err().map(|e|e.to_string());json!({"name":name,"provider":resolved,"available":availability.is_none(),"error":availability})},
                Err(e) => json!({"name":name,"available":false,"error":format!("{e:#}")}),
            }
        }).collect::<Vec<_>>();
        let value = json!({"ok":true,"config":config,"warnings":config.warnings(),"sources":config.sources,"provenance":config.provenance,"os":std::env::consts::OS,"host":host,"keys":keys});
        return output.emit(value.clone(), &serde_json::to_string_pretty(&value)?);
    }
    if let Commands::Secrets(args) = app.command {
        #[cfg(target_os = "macos")]
        {
            let origin = matches!(args.command, secret_args::SecretsCommand::Exec(_))
                .then(|| {
                    args.scope.file.as_ref().map(|file| {
                        format!(
                            "exec from {} (profile {})",
                            file.display(),
                            args.scope.profile.as_deref().unwrap_or("default")
                        )
                    })
                })
                .flatten();
            let result = secret_manager::run(args, &paths, &global_secrets, output);
            return match origin {
                Some(context) => result.map_err(|e| e.context(context)),
                None => result,
            };
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = args;
            anyhow::bail!("managed secrets currently require macOS");
        }
    }
    if let Commands::Fnox(args) = &app.command {
        return match args.command {
            FnoxCommand::Info(_) => fnox::info(output),
            FnoxCommand::Init(_) => fnox::init(output),
        };
    }
    if let Commands::Init(args) = &app.command {
        #[cfg(target_os = "linux")]
        {
            let result = seccy_linux::initialize(args.device.as_deref(), args.list)?;
            let text = if args.list {
                result["devices"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                format!(
                    "Linux vault ready: {}",
                    result["vault"].as_str().unwrap_or_default()
                )
            };
            return output.emit(result, &text);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (&args.device, args.list);
            anyhow::bail!("init is only needed on Linux; use provision on macOS");
        }
    }
    let command = match &app.command {
        Commands::Config(_) | Commands::Keys(_) | Commands::Providers(_) => unreachable!(),
        Commands::Secrets(_) | Commands::Exec(_) => unreachable!(),
        Commands::Activate(_) | Commands::Wrappers(_) => unreachable!(),
        Commands::Shell(_) => unreachable!(),
        Commands::Init(_) => unreachable!(),
        Commands::Fnox(_) => unreachable!(),
        Commands::Provision(_) => "provision",
        Commands::Rebuild(_) => "rebuild",
        Commands::List(_) => "list",
        Commands::Get(_) => "get",
        Commands::Sync(_) => "sync",
        Commands::Agent(_) => "agent",
        Commands::Encrypt(_) => "encrypt",
        Commands::Decrypt(_) => "decrypt",
        Commands::CryptoCheck(_) => "crypto-check",
        Commands::Remove(_) => "remove",
        Commands::Purge(_) => "purge",
        Commands::Service(_) => "service",
        Commands::Gh(_) => "gh",
        Commands::Glab(_) => "glab",
    };
    tracing::info!(event = "command_started", command, config = %paths.config.display());
    let config = if matches!(
        app.command,
        Commands::Agent(_)
            | Commands::Service(_)
            | Commands::Remove(_)
            | Commands::Purge(_)
            | Commands::Rebuild(_)
            | Commands::Decrypt(_)
            | Commands::CryptoCheck(_)
    ) {
        Config::default()
    } else {
        Config::load(&paths.config)?
    };
    for warning in config.warnings() {
        eprintln!("warning: {warning}");
    }
    run_platform(app, config, &paths, output)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn run_platform(_: App, _: Config, _: &seccy_core::storage::Paths, _: &Output) -> Result<()> {
    anyhow::bail!("Secure Enclave operations require macOS")
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn run_platform(
    app: App,
    config: Config,
    paths: &seccy_core::storage::Paths,
    output: &Output,
) -> Result<()> {
    let store = platform::Store;
    match app.command {
        Commands::Config(_) | Commands::Keys(_) | Commands::Providers(_) => unreachable!(),
        Commands::Secrets(_) | Commands::Exec(_) => unreachable!(),
        Commands::Activate(_) | Commands::Wrappers(_) => unreachable!(),
        Commands::Shell(_) => unreachable!(),
        Commands::Init(_) => unreachable!(),
        Commands::Fnox(_) => unreachable!(),
        command @ (Commands::Provision(_)
        | Commands::Rebuild(_)
        | Commands::List(_)
        | Commands::Get(_)
        | Commands::Sync(_)
        | Commands::Remove(_)
        | Commands::Purge(_)) => {
            inventory::run(command, &config, &paths.config, paths, output)?;
        }
        Commands::Service(args) => service::run(args.command, paths, output)?,
        Commands::Gh(args) => match args.command {
            GhCommand::Sync(args) => gh::run(args, &config, &paths.config, paths, output)?,
        },
        Commands::Glab(args) => match args.command {
            GlabCommand::Sync(args) => glab::run(args, &config, &paths.config, paths, output)?,
        },
        Commands::Agent(args) => server::run(args.socket, output)?,
        Commands::Encrypt(args) => {
            use anyhow::Context;
            let _lock = inventory::read_lock(paths)?;
            let state = inventory::view(paths, &config, &paths.config)?;
            let identity = state
                .identity(&store, &args.name)?
                .context("key is not provisioned")?;
            anyhow::ensure!(
                identity.permits(seccy_core::config::Use::Secrets),
                "key use does not permit secrets"
            );
            let input = secrets::read_stdin(platform::MAX_SECRET_BYTES)?;
            let value = store.encrypt(&identity, &input)?;
            emit(output, json!({"ok": true, "value": value}), &value)?;
        }
        Commands::Decrypt(args) => secrets::decrypt(args, output)?,
        Commands::CryptoCheck(args) => {
            let operation = if args.verify { "verify" } else { "check" };
            let value = secrets::request(args.socket, operation, &args.name, None)?;
            let message = if args.verify {
                "Private-key encryption/decryption verified"
            } else {
                "Agent and encryption capability available; private-key access untested. Use crypto-check <key> --verify."
            };
            emit(output, value, message)?;
        }
    }
    Ok(())
}
