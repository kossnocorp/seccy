# seccy

## Install

```sh
curl -fsSL https://seccy.fyi/install.sh | bash
```

Requires a supported desktop session and hardware; see platform requirements below.
The installer updates the app/binaries and fnox provider, skipping an already
installed version. On macOS it refreshes an existing login service, including when
the version is already installed, so launchd runs the installed app. It never
provisions keys, writes user configuration, or sets up a service for the first
time. Use `--archive PATH` for a locally verified release archive.

For setup instructions, see https://seccy.fyi/install.

Add `eval "$(seccy activate zsh)"` to your Zsh startup file, or
`eval "$(seccy activate bash)"` for Bash. `seccy activate [SHELL_TYPE]` prints
PATH and SSH_AUTH_SOCK setup for bash, elvish, fish, nu, xonsh, zsh, pwsh, or
powershell; when omitted, the shell is detected from `SHELL`. On macOS, Bash,
Zsh and Fish also activate [directory-aware secrets wrappers](docs/secrets.md#directory-aware-command-wrappers).

Prebuilt releases support macOS Apple Silicon and Linux x86_64/ARM64. Intel
macOS requires building and packaging from source.

Both platforms install beneath `$XDG_DATA_HOME/seccy`, defaulting to
`~/.local/share/seccy` when the variable is unset, empty, or relative:

- macOS keeps the complete signed and stapled `Seccy.app` bundle in that directory.
- Linux keeps its `bin/`, `fnox/`, and `system/` payload there.
- Commands are symlinked into `~/.local/bin`, or an absolute `XDG_BIN_HOME`
  (a project convention, not an XDG standard).

Rerun the installer to update. Run `seccy service install` yourself when ready
to set up the login service; macOS updates refresh it automatically once set up.
Configuration, keys, and state are kept
separately from the installed bundle. The per-user installation is writable by
your user: signature/notarization checks do not provide the file-replacement
protection of an administrator-owned installation. macOS verification still uses
`codesign`, `stapler`, and Gatekeeper; the installer does not re-sign the bundle
or remove quarantine.

Maintainers: [step-by-step release, Apple signing, fnox, and website setup](docs/releasing.md).

Linux/GNOME TPM + FIDO2 support: see [Linux setup](docs/linux/README.md) and
[Linux binary signing](docs/linux/bin-signing.md). macOS setup is below.

Config-driven Secure Enclave SSH agent and CLI, written in Rust with [usage](https://usage.jdx.dev/rust/quickstart).

- SSH authentication, including Git over SSH.
- Git commit/tag signing through OpenSSH's SSH signing format.
- `prompt`: hardware-enforced biometric authorization for private-key operations.
- `notify`: no biometric prompt; send a macOS notification identifying the key and local client executable/PID after signing.
- `--json`: machine-readable command results and errors; newline-delimited events for the foreground agent.
- `encrypt` / `decrypt`: authenticated encryption with a selected Secure Enclave key, including a fnox Lua provider.
- `secrets` / `s`: [multi-recipient managed secrets](docs/secrets.md) with profiles, public-only encryption, Secure Enclave (prompt or notify) or portable PIV decryption. `seccy exec` / `seccy x` runs a command with selected secrets or bundles (macOS).

## Build

```sh
mise install
mise run build
mise run check
mise run test
mise run run -- --help
mise run run -- list --json
```

Run `mise ci` to run the same QA checks as GitHub Actions for your platform,
including website type checking and the production build.

Workspace:

| Crate                        | Responsibility                                                                                        |
| ---------------------------- | ----------------------------------------------------------------------------------------------------- |
| `pkgs/core` / `seccy_core`   | Strict TOML config, key-store interface, SSH wire protocol and public-key encoding; portable to Linux |
| `pkgs/macos` / `seccy_macos` | Security.framework Secure Enclave access, biometric ACLs, notifications, socket peer identification   |
| `pkgs/cli` / `seccy_cli`     | `seccy` executable, usage command definitions, JSON output, Unix socket agent                         |
| `pkgs/fnox`                  | fnox Lua encryption provider (not a Rust crate)                                                       |

## Releases

`mise install` installs the release tools, including cargo-release.

- `mise //:version:cli 0.2.0` validates `X.Y.Z`, requires a clean working tree,
  bumps the shared Rust workspace version and lockfile, commits `Bump cli@0.2.0`,
  and creates the local tag `cli@0.2.0`.
- `mise //:release:cli 0.2.0` runs that task, then `git push` and `git push --tags`.
- `mise //:release:version` requires a clean working tree and tags the current
  commit as `website@YYYY-MM-DD.N`. It uses the local date and the highest existing
  local website tag revision for that day, starting at `.1`.
- `mise //:release:website` runs the website version task, then `git push` and
  `git push --tags`.

Fetch remote tags before versioning if another machine has released since your
last fetch. Pushing release tags starts the corresponding GitHub Actions workflow.

## macOS packaging

Requires macOS 12 or later, Xcode to build from source, an Apple Silicon or Secure Enclave-equipped Intel Mac, a logged-in GUI user session, and enrolled Touch ID for `prompt` keys. Keys are non-exportable P-256 (`ecdsa-sha2-nistp256`); there is no software fallback or private-key import.

The data-protection keychain requires a code-signing identity and a provisioning profile authorizing the app identifier and keychain group. A plain `cargo build` is sufficient for tests and commands with an empty config, but is not a deployment build for keychain operations. See [Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).

### Source-installed development shell

To run the signed CLI directly from your checkout, use `mise dev` followed by
the seccy arguments (for example, `mise dev list` or `mise dev glab sync`).
This runs the CLI on every invocation but reuses the signed bundle while the
release binary and packaging inputs are unchanged. If you change signing
credentials via environment variables, run `mise run --force package` to re-sign.

With the repository’s fnox age key available and notarization set up on this Mac:

```sh
mise run macos/install-source
~/.local/bin/seccy shell work
```

To rotate the provisioning profile or signing identity in fnox:

```sh
base64 < /path/to/seccy.provisionprofile | fnox set SECCY_PROFILE_BASE64 --provider age
printf '%s' 'Developer ID Application: Your Name (TEAMID)' | fnox set SECCY_SIGNING_IDENTITY --provider age
```

The `package` and macOS `build:archive` tasks load missing `SECCY_SIGNING_IDENTITY`
and `SECCY_PROFILE_BASE64` values through targeted `fnox exec --only` selections.
`notarize` and `macos/install-source` inherit this through the `package` dependency.
CI-provided variables take precedence and do not require fnox decryption.

`notarize:setup` similarly loads missing `SECCY_APPLE_ID`, `SECCY_TEAM_ID`,
`SECCY_NOTARY_PROFILE`, and `SECCY_APPLE_PASSWORD`. Run it once per machine (or
after rotating credentials) to populate the Keychain:

```sh
mise run notarize:setup
mise run macos/install-source
```

`notarize` and macOS `build:archive` load `SECCY_NOTARY_PROFILE` as needed and use
the credentials stored under that name. They do not need the Apple password in
their environment.

Packaging decodes `SECCY_PROFILE_BASE64` into a private temporary directory,
embeds the profile in the app, and removes the temporary copy on exit.

CI passes `SECCY_PROFILE_BASE64` from the `release-cli` GitHub Actions environment
directly to the build step. To update that secret after rotation:

```sh
fnox get SECCY_PROFILE_BASE64 | gh secret set SECCY_PROFILE_BASE64 --env release-cli
```

Commit the encrypted fnox entry to share it with developers holding its age key.
CI can continue using the GitHub secret without receiving the fnox decryption key.

The task builds, signs, notarizes, and installs into the normal location. It
replaces even an identical version number, but skips login-service refresh and
fnox initialization/linking (`install.sh --force --no-integrate`). It replaces the
shared installed app; it is not a sandbox or a separate development installation.

`seccy shell NAME` uses an **already provisioned** key from the normal inventory.
If needed, configure a key and run `seccy provision` first as described below.
No `seccy activate`, service installation, or persistent Git/SSH integration is
needed. The shell:

- Starts this executable's agent on a private temporary socket, leaving any
  existing agent running. Exiting stops the temporary agent and removes its files.
- Launches `$SHELL` (Fish, Bash, or Zsh), reads its usual non-login startup files,
  then applies the session settings. `--shell /bin/zsh` selects another shell.
- Inherits normal Git configuration and existing environment-based Git settings,
  then overrides SSH signing format/program, signing key, and automatic commit/tag
  signing. Author identity, remotes, and signature verification policy are retained.
- Sets `SSH_AUTH_SOCK`, and puts a session `ssh` wrapper and this `seccy` executable
  first on `PATH`. Git's SSH transport also uses that wrapper. The wrapper forces
  the session agent, supplies the selected public key with `IdentitiesOnly=yes`,
  and disables connection multiplexing so an existing connection cannot bypass
  the test. Other host settings and configured identity files remain inherited.
- Uses a temporary `XDG_RUNTIME_DIR` so Seccy's secrets commands reach the same
  agent. Config, registry, Keychain keys, and persistent logs remain the normal ones.

Startup aliases/functions named `ssh` or `seccy` are removed in this child shell
to keep routing predictable. Explicit executable paths and later manual overrides
can bypass the session settings. Other terminal sessions and configuration files
are unaffected; commits, remote operations, and key-management commands still have
their usual persistent effects. Remote SSH access requires the key to be authorized
on that remote; HTTPS Git remotes do not use an SSH agent.

```sh
# Inside the shell, in a test repository:
git commit --allow-empty -m "Test Seccy"
git tag -s test-seccy -m "Test tag"
ssh -T git@github.com
exit

# Or run one command, returning its exit status:
seccy shell work --command 'git commit --allow-empty -m "Test Seccy"'
```

The launcher prints the temporary directory; `agent.log` there captures startup
and agent output until the shell exits.

#### Capture requests for gallery replay

```sh
seccy shell auth --capture ~/seccy-captures
# Perform the Git/SSH operations to capture, then exit the shell.
mise run macos/ui
```

In the gallery, choose **Open capture…** and select a `request-*.json` file.
Appearance and authorization-state controls work with captured requests; live
Touch ID is disabled for replay. **Back to examples** restores the synthetic
fixtures.

For a live UI review from this checkout, run `mise run :macos/ui:review`.
It installs from source, starts a capture session with key `auth`, and requests
`VERY_SECRET` alone and then `VERY_SECRET` through `VERY_SECRET5` together.
In `~/code/tmp/seccy-test` it appends to `README.md`, commits that change,
pushes and pulls, then pushes from `nested/deeply/another/git/repo`. Both repos
need SSH remotes with upstreams. Override the key or repository paths with
`SECCY_SMOKE_KEY`, `SECCY_SMOKE_REPO`, and `SECCY_SMOKE_NESTED_REPO`.
Captures land in `tmp/captures` in this checkout.

On macOS, captures are saved before authorization/key use, including requests
that are subsequently denied and operations using `notify` keys. The versioned
JSON contains the original Rust→Swift request, full process diagnostics and
arguments, decoded/raw signing payload, timestamp, key mode, and embedded process
icons. Replay uses those icons rather than looking up old PIDs or executable paths.
Git SSH signing still contains a digest, not the original commit/tag contents.

The capture directory persists after shell exit. It is created with permissions
0700 and files are written with permissions 0600; an existing directory must
already be private. Capture failures are reported in the session's `agent.log`
and normal Seccy logs without changing authorization behavior. For a manually
started agent, `SECCY_CAPTURE_DIR=/absolute/private/directory` enables the same
capture path. No debug logging is required.

Captures contain real arguments, paths, and payloads. Review them before sharing
or checking them into the repository as fixtures.

With the fnox age key available and the matching Developer ID signing identity installed in Keychain, package with:

```sh
mise run package
export PATH="$PWD/target/Seccy.app/Contents/MacOS:$PATH"
```

Run the executable **inside** the bundle; retain the bundle and embedded profile together when installing it elsewhere. Keep the same app identifier, keychain group and signing team across upgrades. The package task builds and signs; it does not notarize or distribute the application. It generates the macOS app icon from `assets/icon-macos.png` using the built-in `sips` and `iconutil` tools.

### Notarize for another Mac

Use a Developer ID Application certificate and matching Developer ID profile.
The setup task loads `SECCY_APPLE_ID`, `SECCY_TEAM_ID`, `SECCY_NOTARY_PROFILE`,
and `SECCY_APPLE_PASSWORD` from fnox to register the credentials in Keychain.
Run it once per Mac or after rotating the app-specific password at
[account.apple.com](https://account.apple.com/):

```sh
mise run notarize:setup
```

If that Keychain profile is already configured, skip setup.

For each release:

```sh
mise run notarize
```

This builds and signs the app, submits a snapshot to Apple, waits for acceptance,
staples and validates the ticket, checks Gatekeeper, and produces
**`target/Seccy-notarized.zip`**. Send that archive, rather than the original
`target/Seccy.app`, to the other Mac. The original build bundle isn't stapled;
the archive contains the stapled snapshot.

Submission results are saved in `target/notarization-result.json`; when a
submission fails, the script also attempts to download Apple's diagnostic log
to `target/notarization-log.json`. A failed run does not replace a previously
successful release archive. Notarization requires Apple's network services and
can take several minutes or longer.

## Configure and provision

Create `$XDG_CONFIG_HOME/seccy/config.toml`, or `~/.config/seccy/config.toml`
when `XDG_CONFIG_HOME` is unset, empty, or relative. Create the `seccy` directory
if needed. Its optional `config.local.toml` companion overrides matching fields.
Use `--config PATH` (`-c`) to select a different base file. Key configuration is
independent of the working directory; see [providers and configuration](docs/providers.md).

```toml
log_level = "info"

email = "koss@nocorp.me"

[keys.personal]
mode = "prompt"

[keys.automation]
mode = "notify"
email = "automation@example.com"
```

```sh
seccy keys provision --json
seccy keys list --json       # shorthand: seccy list --json
seccy keys list --retired --json  # include retained old generations
seccy keys get personal --json
seccy keys sync --json
seccy agent --json
```

`seccy keys` groups `add`, `list`, `get`, `provision`, `rebuild`, `sync`,
`remove`, `purge`, and `algorithms`. The existing top-level inventory commands
(such as `seccy get personal`) accept the same arguments as their `keys`
counterparts. `seccy keys algorithms` also works as `seccy providers algorithms`.

Provisioning records keys in `$XDG_STATE_HOME/seccy/state.toml` (default
`~/.local/state/seccy/state.toml`). Each record retains its mode, public identity,
email/comment, and absolute source `config` path. `list`, `get`, `sync`, and
`provision` use this inventory even when the original config is unavailable.
The user `config.toml` contributes additional entries;
registered entries take precedence for identity and metadata. Current source configuration
can narrow permitted operations; provider or mode changes require migration and are rejected.
Missing config files contribute no entries.
Malformed or unreadable configs remain errors for commands that consume them.
With neither registry entries nor config entries, results are empty.

`list` and `get` report `status` (`provisioned` or `not_provisioned`), `mode`, `public_key_path`, `public_key`, `fingerprint`, `synced`, and `config` (also shown in the Config column). Source paths are absolute, shortened to `~/…` when inside home. Provisioned registered keys show their provisioning source. Unprovisioned keys show the current config when it defines them, otherwise their recorded source. Missing key material is reported as null rather than failing the command. Actual keychain access errors remain errors. The agent advertises only provisioned, active registered keys. Retired generations remain available for decryption and are reported with `retired: true` and their original `alias`.

Provisioning is idempotent by key name and mode, within the signed app's keychain group. It creates new configured keys and persists their public files and registry records. Missing hardware for an already recorded identity requires explicit rebuilding. Existing private keys are reused. `sync` writes missing/outdated public files for existing keys without creating private keys; unprovisioned keys are reported and skipped. Public-key comments use the key's `email`, then the top-level `email`, then the key name when neither is set. Both email fields are optional; when present they must be nonempty and contain no whitespace or control characters. The old `[user]` configuration table is rejected.

Provisioning stores each key's resolved email. Changing or removing an override and running `provision` updates the stored comment and public file using those fallback rules, without changing the private key or fingerprint. Until reprovisioning, registry-backed `list`, `get`, `sync`, and the agent retain the stored comments, even if the source config changes or disappears. Identical public files are left untouched; replacements and registry writes are atomic.

Changing a registered key's mode requires explicit replacement:
`seccy rebuild personal --mode prompt` (or `notify`). Update the source config
to match. The logical name stays the same; the old generation is retained.
A failed multi-key provision may have completed earlier keys; rerun it to finish.
Removing an entry from a source config does not remove it from the registry.
If a registered private key is missing, `list` reports `not_provisioned` and
`provision` refuses to silently create a replacement. Use `seccy rebuild NAME`
to create a new generation. It cannot decrypt ciphertext addressed only to the old key. A missing `.pub` file alone is
recreated from the existing private key by `sync` or `provision`.

New physical bindings use full SHA-256 IDs, independent of the reusable name.
Generation public files live in `keys/generations/key_<full-hash>.pub`;
`keys/personal.pub` continues to follow the active generation, preserving SSH/Git
configuration paths. JSON inventory includes `storage_id` and
`generation_public_key_path`. Legacy Keychain/vault bindings remain readable.
`seccy rebuild` asks before replacing **each** active key. Answering `n` skips that key;
interrupting stops the run and keeps completed replacements. Use `--yes` for unattended rotation.
`seccy rebuild personal` targets one key. Each replacement creates a fresh generation, atomically switches the
registry alias, and updates the public files. The prior generation remains in
the registry under its full key ID; it is not advertised for SSH or synced to
GitHub. Retained keys are not automatically deleted, even after re-encryption.
Use `seccy remove <retired-key-id>` only after all ciphertext has been migrated.
If a public-file write fails after the registry switch, `seccy sync` repairs it.

For Touch ID enrollment changes and secret recovery, see
[recovery instructions](docs/secrets.md#touch-id-changes-and-recovery).

For a post-quantum secrets recipient, set `use = "secrets"` and
`algo = "ml-kem-768"` or `"ml-kem-1024"` on a Secure Enclave key.
P-256 remains the default. `seccy providers algorithms` lists Secure Enclave and
YubiKey PIV algorithms, their uses and their Seccy implementation status.
In a terminal, listings wrap to fit and print directly into scrollback. Set
`NO_COLOR=1` for plain text. Redirected listings keep their tab-separated format.
Browse the [CLI output gallery](pkgs/cli/test/system/snapshots/) for examples of
tables, errors, and interactive prompts without running commands.
See [provider configuration](docs/providers.md#secrets-key-algorithms) for requirements and rotation.

```sh
seccy remove personal        # asks for confirmation, default No
seccy remove personal -y     # --yes also skips confirmation
seccy purge                 # asks before deleting all seccy-managed keys
seccy purge --yes
```

Removal deletes private-key material, exported public files, and registry entries.
Purge also discovers orphaned seccy-labelled Keychain keys and exported public
files. Both preserve source configs, logs, and service registration. A key still
in the current config appears as unprovisioned after removal. Non-interactive
invocations require `-y`/`--yes`; prompts go to stderr, preserving JSON stdout.
Mutations take an exclusive registry lock; if a key operation is in flight,
retry after it finishes.

The agent gets keys only from the internal registry and reads `log_level` from
the user configuration at startup. It checks file
metadata before each request and reparses only after changes; provisioning and
removal take effect without restarting, including on existing SSH connections.
Malformed registry updates fail requests rather than serving stale identities.

With `LOG_LEVEL=debug` (or `trace`), inventory commands record the full registry
as JSON, including stored absolute source paths, so it can be compared with the
displayed inventory. Events in the normal JSON log file are:

- `state_loaded`: persisted `state_json` before merging the current config.
- `inventory_view`: merged `state_json`, plus `config_json` and `config_path`.
- `inventory_result`: the command's exact structured output as `result_json`.
- `state_saved`: `state_json` after a successful registry write (including
  provision/remove/purge changes).
- `state_cache_hit`: the agent reused an unchanged parsed registry.

These JSON fields are encoded as strings, like `caller_json`. For example:

```sh
LOG_LEVEL=debug seccy list
jq 'select(.fields.event == "state_loaded") | .fields.state_json | fromjson' \
  "${XDG_STATE_HOME:-$HOME/.local/state}/seccy/logs/seccy.jsonl"
```

Debug records go to the log file, not command stdout. Registry snapshots contain
public identities and configuration metadata, not private keys or secret payloads.

### Query command output

Every command supporting `--json` also accepts global `--jq '<jq expression>'`.
The query overrides `--json` and runs against the same complete JSON response,
using the embedded jaq interpreter and its standard library:

```sh
seccy list --jq '.keys[] | {name, status, config}'
seccy get personal --jq '.key.fingerprint'
seccy get personal --jq-raw '.key.public_key'
seccy service status --jq '.running'
seccy agent --jq 'select(.event == "signed") | .key'
```

Use `--jq-raw '<expression>'` instead of `--jq` for jq-style raw output: string
results are printed without quotes or JSON escaping, followed by a newline.
Other values remain JSON.

Use `--jq-exit-status '<expression>'` for JSON output with jq's `-e` behavior:
exit 0 when the last result is neither `false` nor `null`, 1 for either of those,
or 4 when no results were produced. Empty strings, zero, and empty arrays/objects
count as success. All three query options override `--json` and are mutually exclusive.

```sh
if seccy fnox info --jq-exit-status '.version != null' >/dev/null; then
  echo "Plugin version is known"
fi
```

For agent streams, the last emitted result determines the status when the command
ends normally; an event producing no results leaves the previous status unchanged.

Results from `--jq` use jq-style pretty-printed JSON: strings remain quoted, each result is
written separately, and `empty` / unmatched `select` produce no output. Agent
events are filtered individually. Decryption queries receive `value_base64`,
just like `--json`. Help and command-error JSON responses can also be queried.
Command failures retain their nonzero exit status, even if the query returns true.
With `--jq` and `--jq-raw`, `false`, `null`, or no query results do not themselves
cause failure. Query syntax/compilation errors fail
before the command runs; evaluation errors go to stderr and exit nonzero (earlier
results may already have been written). Queries affect output, not command actions.

### XDG storage

#### Migrating local configuration

Move your existing local configuration to the user `config.toml` location above.
If you have multiple local files, merge their `[keys.<name>]` tables into that
one file. Deduplicate identical names, resolve conflicting settings, preserve
registered keys' modes, and choose a top-level `email` default with per-key
`email` overrides where needed.
Run `seccy provision` to register or reuse those keys and update their recorded
source to the global path. Keys absent from the merged file remain registered.
Key provisioning ignores local `seccy.toml` files, even when malformed; it does not
search the current directory or its parents. The separate `seccy secrets` commands
read those files for managed secrets; see [managed secrets](docs/secrets.md). Remove obsolete fnox `options.config` settings, then run `seccy fnox init` to update the plugin.
Reinstall the login service after changing `XDG_CONFIG_HOME` so it captures the
resolved location.

| Item                | Path                                             | Default                                                                                   |
| ------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------- |
| User configuration  | `$XDG_CONFIG_HOME/seccy/config.toml`             | `~/.config/seccy/config.toml`                                                             |
| Public keys         | `$XDG_STATE_HOME/seccy/keys/<name>.pub`          | `~/.local/state/seccy/keys/<name>.pub`                                                    |
| Agent socket        | `$XDG_RUNTIME_DIR/seccy/agent.sock`              | When unset: `$XDG_STATE_HOME/seccy/agent.sock`, default `~/.local/state/seccy/agent.sock` |
| Key registry        | `$XDG_STATE_HOME/seccy/state.toml`               | `~/.local/state/seccy/state.toml`                                                         |
| Secrets socket      | Alongside the agent socket, named `secrets.sock` | `~/.local/state/seccy/secrets.sock` when runtime/state overrides are unset                |
| Provision/sync lock | `$XDG_STATE_HOME/seccy/provision.lock`           | `~/.local/state/seccy/provision.lock`                                                     |

Empty and relative XDG values are ignored, as required by the XDG specification. Socket and lock directories are owner-only. Existing `~/.seccy` sockets are no longer used. Public files can be regenerated with `sync`; private keys remain in the keychain.

New prompt keys default to `verify = "biometry-any"` plus `privateKeyUsage`, so adding or removing fingerprints does not invalidate them. Set `verify = "user-presence"` to allow system password fallback, or `verify = "biometry-current-set"` to invalidate access when enrolled fingerprints change. Existing keys retain their creation policy; changing it requires `seccy rebuild NAME`. Notification-only keys use `privateKeyUsage`. Both modes require an unlocked device and use device-only keychain protection.

Notifications use native macOS UserNotifications with the Seccy app's identity
and icon. Run the signed bundled executable.
macOS requests permission on the first notification; enable Seccy in System Settings
→ Notifications if denied. Notification settings and Focus can suppress banners.
Failure to authorize or submit a notification causes the agent to withhold the
signature. Successful submission does not prove that a banner was visible.
Agent events also record successful signature responses.

Both notifications and Touch ID's custom authentication reason include the key
name/fingerprint/mode, signature algorithm, payload size, client executable/PID,
socket-peer UID/GID, and available process metadata and ancestry. macOS can
truncate long UI text; the file log contains the complete metadata. Each Touch ID
operation uses a fresh `LAContext` with biometric reuse disabled and the reason
attached to the actual keychain signing operation.

### File logging and payload inspection

Set top-level `log_level` in the user `config.toml` to `off`, `error`, `warn`,
`info` (default), `debug`, or `trace`. `LOG_LEVEL`, when set, overrides it.
Restart the agent (`seccy service restart`) after editing the level; service
definitions do not need to change. For services installed by older versions,
run `seccy service install` once to remove the previously captured `LOG_LEVEL`.
Logs are appended as JSON Lines to:

```text
$XDG_STATE_HOME/seccy/logs/seccy.jsonl
# Default: ~/.local/state/seccy/logs/seccy.jsonl
```

The directory is private (`0700`) and the log file is `0600`. Logs are separate
from CLI stdout, so `--json` keeps its existing contract. The file is append-only
and is not automatically rotated; stop the agent before moving/removing it.

```sh
LOG_LEVEL=debug seccy agent --json
tail -f ~/.local/state/seccy/logs/seccy.jsonl
```

At `info`, signing requests record the key, algorithm, flags, byte count, SHA-256
digest (base64), and `caller_json`: a JSON-encoded snapshot with peer PID/path,
peer UID/GID, process name, effective/real UID/GID, parent PID, process group,
start time, and up to 16 observed ancestors. Missing process details are null or
absent from the ancestor list. The snapshot is refreshed for each request, with
a start-time comparison to detect reuse of a previously observed peer PID.

Each process and ancestor also has a `details` object:

- Working directory from `PROC_PIDVNODEPATHINFO`, controlling terminal device
  number and terminal foreground process group.
- Containing app bundles (including nested helpers), with names, bundle IDs,
  versions, builds, executable and icon filenames from their `Info.plist` files.
  This is filesystem metadata, not a window association or an assertion that
  all bundle resources were validated.
- Dynamic code-signing metadata selected by PID: signing identifier, team ID,
  certificate subject names, code format/flags, ad-hoc and hardened-runtime flags,
  and the code-directory hash. `validation_status` is the OSStatus from default
  dynamic identity validation (zero means success). This is not a notarization
  assessment or proof that the application authorized a request. An ad-hoc
  signature may validate without identifying a developer.
- Conservative interpretations of `git`, `ssh`, and `ssh-keygen` arguments:
  Git subcommand and `-C`/`--git-dir`/`--work-tree` context; SSH destination argument,
  explicit `-l` username and `-p` port; `ssh-keygen -Y` operation.
- Repository candidates discovered from the working directory and `.git`
  directory/worktree markers, or explicit Git directory arguments. These are
  candidates: environment overrides, SSH configuration, aliases, and wrappers
  can change actual behavior. No Git commands or hooks are executed to inspect them.
- Collection source, timestamp, elapsed milliseconds, and notes for unavailable,
  denied, malformed, or oversized data. If the observed process's start time or
  executable changes during inspection, its enriched snapshot is discarded.

On macOS, `details.arguments` contains the complete UTF-8 argv array when available,
independently of logging level, for inspection in the authorization panel. On Linux,
the full array is retained only with `LOG_LEVEL=debug` or `trace`.
The parser stops after the kernel-reported argument
count and never includes trailing process environment entries. Argument arrays
can contain secrets passed on a command line. Non-UTF-8 or oversized argument
buffers are reported as unavailable rather than silently altered.

Collection is read-only, with bounded buffers, file sizes, and ancestry depth;
individual OS/filesystem calls are synchronous, not subject to a hard timeout.
It does not use Accessibility, window enumeration, screenshots, or automation
permissions. Full metadata is in `caller_json`; prompts show the useful observed
context in a scrollable SwiftUI panel on macOS.
The panel includes expandable JSON snapshots for every process and
request diagnostics with decoded signing payload fields, raw signing bytes in
Base64, and UTF-8 when valid. Git SSH signatures contain a content digest, not
the original commit or tag contents. Gallery diagnostics are synthetic examples.

At `debug`/`trace`, a `sign_payload` event additionally contains the **exact bytes
passed to the signing backend**, encoded as base64 in `fields.payload`, and a
UTF-8 representation when valid. This includes requests that are later cancelled
or fail. Private key material is never exported or logged. Debug payloads can
contain authentication/signing context; use `info` to omit the raw bytes.

For example, extract the latest payload using `jq` and macOS `base64`:

```sh
jq -r 'select(.fields.event == "sign_payload") | .fields.payload' \
  ~/.local/state/seccy/logs/seccy.jsonl | tail -n 1 | base64 -D > payload.bin
hexdump -C payload.bin
```

The `sign` span carries `agent_pid` and `request_id` to correlate request,
payload, backend failure, and signature-creation events. `signature_created`
means the backend produced a signature; `signature_delivered` means it was
written to the client socket. Neither proves a server accepted authentication.

### Decoded signing context and known hosts

Prompts, notifications, and the `sign_requested` log's `payload_json` field
include a best-effort decoding of the request:

- **SSH authentication:** remote username, service, method, algorithm, session
  identifier (in logs), and the server host-key algorithm/fingerprint when the
  request uses OpenSSH host-bound authentication.
- **SSH signatures:** namespace (for example, `git`), hash algorithm, and the
  document digest (in logs). The repository, commit message, and document content
  cannot be recovered from that digest.
- **Unknown:** malformed, unsupported, or opaque payloads retain the generic
  signing description. Decoding doesn't change the bytes signed or reject an
  otherwise valid agent signing request.

For host-bound requests, seccy matches the **entire embedded host public key**
against `~/.ssh/known_hosts`, `~/.ssh/known_hosts2`, `/etc/ssh/ssh_known_hosts`, and
`/etc/ssh/ssh_known_hosts2`. Matching names/patterns, source files, and line numbers
are shown. Multiple aliases and `[host]:port` entries are preserved. Hashed-host
entries can be recognized by their public key, but their hostnames cannot be
recovered. `@revoked` matches are explicitly labeled; `@cert-authority` entries
are not treated as direct server-key matches.

These are local **key associations**, not proof of the actual destination:
payloads are client-supplied and one server key may be shared by many hosts.
This lookup does not replace SSH's host-key verification. No DNS or network
lookups are performed, and seccy does not parse `ssh_config` or run its commands.
For custom known-hosts locations, set a colon-separated list of absolute paths:

```sh
SECCY_KNOWN_HOSTS="$HOME/.ssh/known_hosts:/path/to/company_known_hosts" \
  seccy agent
```

This replaces the default list (up to 16 files). Missing files are ignored;
unreadable/non-regular files and files larger than 4 MiB are skipped with lookup
notes. At most 64 key matches are retained. Files are reread for each request.

The macOS authorization panel is built with SwiftUI in
[`pkgs/macos-ui`](pkgs/macos-ui/README.md). It shows a native, live Touch ID
status view, bold key and process identity, selectable text, and scrollable
request details. If your config contains `[experimental]` with `macos_ui = true`
or `false`, remove that section and restart the agent after upgrading.
Cancel, window close, and a
120-second timeout deny the request. Retry never bypasses authentication.
A fresh `LAContext` is passed to the actual key operation, then invalidated on
every return path. Secure Enclave `biometryCurrentSet` ACLs remain enforced.
Approvals apply only to this request (or an explicitly named secrets batch);
remembered process permissions are not implemented.

Run `mise run macos/ui` for the state gallery (`mise run :macos/ui:watch` to rebuild and restart on changes), or open
`pkgs/macos-ui/SeccyUI.xcodeproj` and select **Gallery**. The live Touch ID demo and simulated previews never access
keys. Preview controls and the production-shaped prompt are separate windows.
The gallery defaults to system appearance and offers Light/Dark overrides and a
notification trigger using the production notification sender.

The SwiftUI library is linked into the existing signed `Seccy.app` executable;
keep the whole bundle and embedded profile together. The bundle uses
`LSUIElement` so the background agent can present windows without a permanent
Dock icon. Native notifications use the same bundle icon and never open Script
Editor or Finder. No custom notification actions are registered yet. Logs retain
the complete decoded request information.

## SSH / Git transport

In another terminal:

```sh
if [ -n "$XDG_RUNTIME_DIR" ]; then
    export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/seccy/agent.sock"
else
    export SSH_AUTH_SOCK="${XDG_STATE_HOME:-$HOME/.local/state}/seccy/agent.sock"
fi
ssh-add -L
```

Set `SSH_AUTH_SOCK` to the socket path from the agent's `ready` event. With the default macOS fallback, use `export SSH_AUTH_SOCK="$HOME/.local/state/seccy/agent.sock"`. Register `~/.local/state/seccy/keys/personal.pub` (or its XDG override) with your SSH server or Git hosting provider. Optionally select a particular key in `~/.ssh/config` (these paths assume the default macOS fallback):

```sshconfig
Host github.com
    IdentityAgent ~/.local/state/seccy/agent.sock
    IdentityFile ~/.local/state/seccy/keys/personal.pub
    IdentitiesOnly yes
    ForwardAgent no
```

The agent runs in the foreground until SIGINT/SIGTERM. `--socket` supports another location whose parent is also owner-only. Concurrent agents cannot own the same socket; a stale socket can be recovered on restart.

### Multiple Git identities (personal and AI agent)

One seccy agent can serve separate key pairs for multiple Git hosting accounts
under the same OS user. Select both the SSH authentication key and the Git
signing key for each identity: `user.signingkey` only controls commit/tag signing.
Without explicit SSH key selection, SSH may try another account's key first.
GitHub can authenticate that account successfully, then deny repository access
without trying your other account. Git LFS makes separate SSH connections, so
cancelling the wrong key's prompt is not a reliable workaround.

For example, create `~/.config/seccy/config.toml`:

```toml
[keys.auth]
mode = "prompt"

[keys.signing]
mode = "prompt"

[keys.agent-auth]
mode = "prompt"

[keys.agent-signing]
mode = "prompt"
```

Provision the user configuration:

```sh
seccy provision
```

Register `auth.pub` and `signing.pub` with your personal hosting account as
authentication and signing keys, respectively. Register `agent-auth.pub` and
`agent-signing.pub` with the agent's account in the same way. These files are in
`~/.local/state/seccy/keys/` by default. `github = "auth"` / `"signing"` classify
keys for sync; they do not select an account. `seccy gh sync` targets the account
authenticated by its GitHub CLI invocation, so do not sync both accounts' keys
together to one account.

Put personal identity settings in `~/.config/git/shared_user.config`:

```gitconfig
[user]
    name = Your Name
    email = you@example.com
    signingkey = ~/.local/state/seccy/keys/signing.pub
[core]
    sshCommand = "ssh -o IdentitiesOnly=yes -i ~/.local/state/seccy/keys/auth.pub"
```

Put agent identity settings in `~/.config/git/agent_user.config`:

```gitconfig
[user]
    name = Your Agent
    email = agent@example.com
    signingkey = ~/.local/state/seccy/keys/agent-signing.pub
[core]
    sshCommand = "ssh -o IdentitiesOnly=yes -i ~/.local/state/seccy/keys/agent-auth.pub"
```

Use `~/.config/git/config` for the normal shell:

```gitconfig
[include]
    path = ./shared_user.config
[gpg]
    format = ssh
[commit]
    gpgsign = true
```

Use `~/.config/git/agent.config` for the agent shell:

```gitconfig
[include]
    path = ./agent_user.config
[gpg]
    format = ssh
[commit]
    gpgsign = true
```

Merge these settings into existing configs, retaining shared includes as needed.
Start a shell with the agent identity using:

```sh
AGENT=true GIT_CONFIG_GLOBAL="$HOME/.config/git/agent.config" "$SHELL"
```

`GIT_CONFIG_GLOBAL` selects the Git config; `AGENT` is only a convention for your
tools and does not select keys in seccy. Both shells use the same agent socket
configured above. `-i` selects a public key whose private key stays in seccy;
`IdentitiesOnly=yes` prevents SSH from offering unrelated agent keys. Avoid
additional `IdentityFile` entries for the same host in SSH config, since those
also count as explicitly selected identities. Adjust public-key paths if using
`XDG_STATE_HOME`.

For remote/forwarded-agent shells, include the corresponding identity file in
each remote Git config too, and make its public-key files available at the
configured paths on the remote host. SSH must use the forwarded agent socket.

Check the effective settings inside each shell:

```sh
git config --show-origin --get core.sshCommand
git config --show-origin --get user.signingkey
git ls-remote origin
```

Repository-local settings can override these global settings, and
`GIT_SSH_COMMAND` overrides `core.sshCommand`. Key selection applies to Git SSH
transport, including Git LFS; a standalone `ssh -T git@github.com` does not read
Git's `core.sshCommand`.

### Start automatically at login

Place the complete signed app at a permanent location (for example,
`~/.local/share/seccy/Seccy.app`, the installer's default), provision your configs,
then run (adjust for an absolute `XDG_DATA_HOME` override):

```sh
"$HOME/.local/share/seccy/Seccy.app/Contents/MacOS/seccy" service install
seccy service status
seccy service restart
seccy service uninstall
```

Installation writes `~/Library/LaunchAgents/fyi.seccy.agent.plist` and starts the
agent in your GUI login session. launchd starts it at subsequent logins and
restarts it on exit, throttled to avoid rapid restart loops. Stop a manually
running agent before installing the service. Installation must run from the
bundled executable; keep the app at that location or reinstall the service after
moving it. No source config is needed by the service.

The plist captures the resolved configuration/storage/socket paths
and `SECCY_KNOWN_HOSTS` values at installation. Reinstall to change these settings;
launchd does not inherit shell startup files. Bootstrap stdout/stderr are in
`~/.local/state/seccy/logs/service.{stdout,stderr}.log` alongside normal JSON logs
(respecting `XDG_STATE_HOME`). Configure `SSH_AUTH_SOCK` or `IdentityAgent` in your
clients as above. Uninstall stops the service and removes its plist, retaining
keys and state. These commands also support `--json`.

## GitHub key sync

Mark keys for GitHub authentication or signing in your config:

```toml
[keys.personal]
mode = "prompt"
github = "signing"

[keys.work]
mode = "notify"
github = "auth"
```

Authenticate the GitHub CLI with SSH as the Git protocol, skip SSH key generation,
and authorize management of both authentication and signing keys:

```sh
gh auth login \
    --hostname github.com \
    --git-protocol ssh \
    --skip-ssh-key \
    --scopes admin:public_key,admin:ssh_signing_key
```

If already authenticated, add the required permissions:

```sh
gh auth refresh -h github.com -s admin:public_key
gh auth refresh -h github.com -s admin:ssh_signing_key
```

Both scopes are required because sync lists and reconciles both key types.
Missing scopes can produce `404 Not Found` responses from these endpoints.
Provision your keys, then run:

```sh
seccy gh sync
seccy gh sync --yes
seccy gh sync --cmd 'mise x gh@latest --' -y
```

Sync lists both GitHub key types and manages titles matching
`<whoami>@<hostname>/seccy/<key>#<xxhash32>`, with an eight-character hex xxHash32
of the full SSH public-key blob (seed zero). The short hash is only a title suffix:
reconciliation compares complete public keys, and a title collision aborts before
remote changes. Legacy titles without the suffix are migrated on sync.
It removes stale, duplicate, changed, or
wrong-type entries and adds missing keys. Public-key comments do not affect
matching. The plan is printed before confirmation, including with `-y`/`--yes`.
An unprovisioned selected key stops sync before remote changes.

Only keys with `github = "signing"` or `github = "auth"` are selected. The current
config's GitHub settings override registered settings; provisioning persists them
for use when the source config is unavailable. `--cmd` accepts a shell-quoted
command prefix, without shell expansion. Successful gh stdout is captured;
failed gh stdout and stderr are forwarded verbatim and the command exits nonzero.
The command also supports seccy's `--json` and `--jq`; plans go to stderr.

## GitLab key sync

Select which SSH keys to publish and what GitLab may use them for:

```toml
[keys.work]
use = ["ssh-auth", "ssh-sign"]
forge = "gitlab" # or ["github", "gitlab"]
```

Authenticate `glab` to the account that should receive these keys, then sync:

```sh
glab auth login --hostname gitlab.com
seccy provision
seccy glab sync --hostname gitlab.com
```

For a self-managed instance, use its hostname in both commands. If you omit
`--hostname` from sync, `glab` selects the host using its normal repository,
environment, and configuration settings. `forge` selects keys, not accounts.
Use a `glab` version supporting `api --paginate --output ndjson`.
For a classic personal access token, use `api` (`read_api` cannot apply changes).
On instances supporting [fine-grained tokens](https://docs.gitlab.com/auth/tokens/fine_grained_access_tokens_rest/),
the [user key endpoints](https://docs.gitlab.com/api/user_keys/) need User → SSH Key →
Read, Create, and Delete. No instance administrator access is required.

The two SSH uses together create **one** GitLab record (`auth_and_signing`);
either use alone creates `auth` or `signing`. As with GitHub, sync uses
`<user>@<machine>/seccy/<name>#<xxhash32>` titles and compares full public keys,
ignoring comments. A matching fingerprint under an unmanaged or other machine's
title is reported as a conflict. For rotation, sync uploads new material before
removing stale registrations. A title or usage change for the *same* material
requires deleting and re-adding it; the plan shows this and retains its expiry.
Sync does not renew expiring keys.

The plan goes to stderr before confirmation. Use `--yes`/`-y` for automation,
`--json` or `--jq` for results, and `--cmd 'mise x glab@latest --'` for a wrapper.
A failed `glab` invocation stops sync and forwards its stdout and stderr verbatim.
Current key configuration overrides provisioned roles; run `seccy provision`
with the config present to record roles for later config-less sync.

## Git commit signing

Requires Git 2.34+ and OpenSSH with SSH signing support. Register the public key as a **signing key** with your Git hosting provider too.

```sh
export SSH_AUTH_SOCK="$HOME/.local/state/seccy/agent.sock" # or your XDG runtime socket
git config --global gpg.format ssh
git config --global user.signingkey "${XDG_STATE_HOME:-$HOME/.local/state}/seccy/keys/personal.pub"
git config --global commit.gpgsign true
git commit -m 'Signed with Secure Enclave'
```

For local verification, create an allowed-signers file containing `your@email.example` followed by the full public-key line, then:

```sh
git config --global gpg.ssh.allowedSignersFile /absolute/path/to/allowed_signers
git verify-commit HEAD
```

## Encryption and fnox

seccy uses Apple's **ECIES P-256 / X9.63 SHA-256 / AES-GCM** implementation.
Encryption uses the public key without Touch ID. Decryption uses the private key
in the Secure Enclave, with the same `prompt` or `notify` policy as signing.
Existing keys can be selected; a dedicated key makes secret-key rotation independent
of SSH key rotation:

```toml
# Add to ~/.config/seccy/config.toml (or $XDG_CONFIG_HOME/seccy/config.toml)
[keys.secrets]
mode = "prompt"
```

Build/package the updated signed application as described above, then provision
and start its agent (or use the login service above):

```sh
seccy provision
seccy agent
```

The agent opens both SSH and secrets sockets. Private-key operations share one
lock, so SSH and decryption prompts are serialized. `--socket` on `agent` selects
the SSH socket; the secrets socket is always `secrets.sock` in the same directory.
Its path is included as `secrets_socket` in the JSON `ready` event.

### CLI

```sh
seccy encrypt secrets < secret.txt > secret.enc
seccy decrypt secrets < secret.enc > recovered.txt
seccy crypto-check secrets --json
```

`encrypt` reads up to 64 KiB of arbitrary bytes from stdin and emits one versioned
`seccy:v1:...` ciphertext string. It requires the configured, provisioned key but
does not require a running agent. `decrypt` reads ciphertext from stdin and writes
the exact plaintext bytes without adding a newline. It uses the running agent's
registered keys. Both
`decrypt` and `crypto-check` accept `--socket /absolute/path/to/secrets.sock`.

`crypto-check` verifies agent connectivity, key presence, and ECIES capability
without decrypting or prompting; it reports `private_key_verified: false`.
Use `seccy crypto-check secrets --verify` for a real encryption/decryption round
trip through the agent, with fresh authorization. Success reports
`private_key_verified: true`. This tests access now, not future recoverability.

JSON encryption returns `{"ok":true,"value":"seccy:v1:..."}`. JSON decryption
returns `{"ok":true,"value_base64":"..."}` to preserve binary data and trailing
newlines. Ciphertext includes its recipient fingerprint: a replacement key with
the same name cannot decrypt old values.

### fnox setup

Use **fnox 1.47.0 or newer**, with the Lua provider API described in the
[fnox documentation](https://fnox.jdx.dev/providers/lua.html). Install the plugin
from the source embedded in the Rust binary, then link it in place:

```sh
seccy fnox init
fnox plugin link seccy "$(seccy fnox info --jq-raw .plugin_dir)"
```

`init` writes `provider.lua` to `~/.local/share/seccy/fnox`, or
`$XDG_DATA_HOME/seccy/fnox` when `XDG_DATA_HOME` is absolute. It works with a
standalone binary and needs no source checkout or app resources. Run it again
after upgrading seccy to replace the installed plugin with the embedded version.
Installation also writes `metadata.json` beside `provider.lua`, recording the
version from the CLI crate’s Cargo manifest (embedded at compile time).

`seccy fnox info` first checks for the installed provider in that directory,
then falls back to `Seccy.app/Contents/Resources/fnox`. Bundle paths are resolved
from the running executable, including symlink invocation. If neither copy
exists, it reports an error suggesting `seccy fnox init`.

Both commands support `--json`, `--jq`, and `--jq-raw`; JSON contains `ok`,
`plugin_dir`, `provider_path`, `version` (the selected plugin), and `binary_version`
(the running CLI). Installed plugin versions are read from `metadata.json`;
older installations without metadata report `version: null` until `init` is run
again. The bundled plugin uses the binary’s version. Malformed metadata reports
an error with instructions to repair it using `init`. Neither command requires
a secrets configuration.
When linking the in-app copy without running `init`, keep the app at a stable
location or link again after moving it.

For local development, link the source checkout instead:

```sh
fnox plugin link seccy /absolute/path/to/seccy/pkgs/fnox
```

Add this to `fnox.toml` (replace paths with your actual installation paths):

```toml
default_provider = "seccy"
if_missing = "error"
env = "exec"

[providers.seccy]
type = "lua"
plugin = "seccy"
daemon_cache = false

[providers.seccy.options]
key = "secrets"
bin = "/absolute/path/to/Seccy.app/Contents/MacOS/seccy"
# Optional, when the agent uses a custom secrets socket:
# socket = "/absolute/path/to/secrets.sock"
```

Alternatively set `plugin = "/absolute/path/to/Seccy.app/Contents/Resources/fnox"`
directly, using the directory printed by `seccy fnox info --jq-raw .plugin_dir`.
The provider uses the same XDG user configuration as the CLI.
`bin` defaults to `seccy` on PATH. Use absolute `bin` and `socket` option
paths: Lua option paths do not receive fnox's config-relative path resolution or
shell `~` expansion. The executable must stay inside its signed app bundle.

```sh
fnox provider test seccy
fnox set API_TOKEN --provider seccy --from-file /path/to/token.txt
fnox exec -- ./your-app
```

fnox stores ciphertext in its config. The plugin passes data through stdin and
JSON stdout, never shell interpolation or secret-bearing command arguments.
Batch reads run sequentially; **each secret decryption requires its own Touch ID
authorization** for `prompt` keys. Keep `daemon_cache = false` to prevent later
commands receiving cached plaintext without a fresh key operation. Avoid fallback
defaults for secrets that must fail when authorization fails.

Decryption audit events include the key and local caller metadata, never plaintext
or encryption keys, even at debug/trace. fnox and the launched program necessarily
receive plaintext after authorization. Notification-only keys retain their existing
same-user access model. The immediate socket client is seccy; fnox appears in
best-effort process ancestry.

**Recovery:** this initial format has a single recipient. Loss of the Mac/key or
invalidation by biometric enrollment changes makes its ciphertext unrecoverable.
Keep a separate source of truth for secrets, and reencrypt while the old key is
still usable when rotating. There is no private-key export or recovery recipient.

Adapter tests can be run with `lua pkgs/fnox/test.lua` (or `luajit`). Rust tests
exercise ECIES with ephemeral software test keys; Secure Enclave ACLs, Touch ID,
and notification delivery must also be checked with the signed app on hardware.

## JSON contract

`--json` works before or after a subcommand. Successes have `"ok":true`; failures have `"ok":false` and `"error"`. Command results are a single JSON object on stdout. Exit status is 0 for success, 1 for operational errors, 2 for CLI parse errors. Help/version requests in JSON mode return a `text` field.

```json
{
  "ok": true,
  "keys": [
    {
      "name": "personal",
      "mode": "prompt",
      "status": "not_provisioned",
      "public_key_path": "/Users/you/.local/share/seccy/keys/personal.pub",
      "public_key": null,
      "fingerprint": null,
      "synced": false
    }
  ]
}
```

Agent stdout is JSON Lines with `ready`, `signed`, and `request_error` events; SSH protocol bytes travel only over the socket. A `signed` event includes the local client's executable and PID. It means a signature was returned, not that a remote server accepted it.

## Scope and verification

The kernel identifies the immediate local socket client, usually `ssh` for authentication and `ssh-keygen` for commit signing. Process ancestry is a best-effort OS snapshot, not proof that a parent terminal or IDE authorized the request; processes may exit, reparent, or exec. Names/paths, code-signing observations, argument-derived context, and repository candidates are reported separately with their sources. Neither ancestry nor a focused application establishes a remote destination or forwarded application's identity. A forwarded agent connection can only be attributed to its local forwarding process. Forwarding constraints and session-binding extensions are not implemented.

The agent accepts same-user clients, advertises only registered provisioned keys, bounds frames/connections, serializes signing prompts, and rejects key mutation requests over its sockets. A process running as your user can request signatures from notification-only keys; this mode is notification, not per-application authorization.

Tests cover config rejection, malformed/truncated/oversized requests, signing flags, unknown keys, CLI JSON errors, and real `ssh-add` plus a Git signed commit verified by OpenSSH. Protocol tests use an isolated software **test** key. Secure Enclave persistence, repeated Touch ID prompts/cancellation, notification delivery, and signed packaging must also be checked interactively on provisioned hardware; the automated tests do not establish those behaviors.
