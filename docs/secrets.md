# Managed secrets

`seccy secrets` (alias `seccy s`) manages encrypted values using multiple public
recipients. This initial implementation is available only on macOS. Decryption
uses a provisioned Secure Enclave key through the running, signed Seccy agent,
or an explicitly selected [portable PIV key](providers/piv.md) without an agent.
Encryption needs only public recipients, not a local private key or running agent.

## Start

Provision a `mode = "prompt"` key with the normal Seccy configuration and start
or restart the agent using the newly built/signed application. Enroll that key:

```sh
seccy s enroll personal
seccy s set DATABASE_URL
seccy s list
seccy s get DATABASE_URL
seccy s get -g DATABASE_URL                 # ignore project definitions
seccy s get -s ~/code/project/seccy.toml DATABASE_URL
seccy s exec DATABASE_URL -- ./application
```

`enroll` without a key enrolls every key in your root-level `identity` setting in order. With
no defaults it offers eligible configured keys and built-in Touch ID: one is
selected automatically; for several, toggle choices with Space and confirm
with Enter. Register each PIV identity once with `seccy keys add yubikey1
--piv`, then use `seccy s enroll yubikey1` per project. A connected token or
an alias already present in a secrets file cannot by itself authorize enrollment. Insert each selected
token when requested; enrollment saves the recipient file once after all
selected keys succeed. `seccy s enroll touchid` reuses this Mac's Touch ID
secrets key or creates it on first enrollment. No provider setup is needed.
For a machine key it marks
the selected key `secrets = true` in Seccy's internal registry and adds its public
recipient to the active secrets file. `seccy list --json` and `get --json` expose
that marker. It does not create a private key, change its hardware ACL, or remove
its existing SSH functionality. Secure Enclave keys can use `prompt` (default)
or `notify`; the built-in `touchid` identity always requires biometric approval.
Enrollment is idempotent; if writing the secrets file fails after the registry
update, rerun it. Do not edit the registry manually.

`set` without a secret name offers a picker of existing secret names. To create a
new name, specify it. Interactive input disables terminal echo. Names must be
valid environment variable names: ASCII letters, digits and underscores, starting
with a letter or underscore. Secret values are limited to 64 KiB.

```sh
seccy s set CERTIFICATE --from-file ./certificate.pem
cat ./token | seccy s set TOKEN --from-stdin
```

File/stdin input preserves arbitrary bytes and trailing newlines. Values are never
accepted as positional command-line arguments. Pickers use `/dev/tty`, keeping
stdout clean; structured output requires explicit names instead of pickers.

## Files and recipients

The user file is `$XDG_CONFIG_HOME/seccy/secrets.toml`, defaulting to
`~/.config/seccy/secrets.toml`, followed by `secrets.local.toml` beside it.
Seccy then reads `seccy.toml` and `seccy.local.toml` at each directory from
filesystem root through the current directory. At the same level the local file
wins; a closer base file overrides both files at higher levels. Local-only
directories are included. `--global-secrets PATH` (`--gs`) replaces the global
base path; `--config PATH` selects key configuration independently. The closest definition of
a secret wins over ancestors and the user file. Recipient aliases merge, but the
same alias naming different public keys is an error: use a new alias for rotation.
Each secret must reference recipients available at its defining file, rather than
relying on a descendant file to supply them.

```toml
[recipients]
macbook = "seccy-se1:<base64-uncompressed-P256-public-point>"
backup_mac = "seccy-se1:<another-public-point>"

[profiles.default]
recipients = ["macbook", "backup_mac"]

[secrets]
DATABASE_URL = { value = "seccy:secrets:v1:<ciphertext>" }
```

The recipient names are project labels. For example, `seccy s enroll yk-nfc-cf
--name kossnocorp` records the public key under `kossnocorp`. When renaming
a label, update references in profile and secret recipient lists too. Renaming
does not change the ciphertext or the local key handle.

The placeholders above are illustrative, not valid recipients. Get an actual
recipient from `enroll` or `recipients list`. A fingerprint alone cannot encrypt:
the recipient contains the public key. Lists report its SHA-256 SSH fingerprint
for out-of-band comparison. Verify recipients before adding them; anyone who can
change the configured recipients can redirect newly encrypted secrets.

By default, mutations write the nearest existing project `seccy.toml`, or create
one in the current directory. Setting an inherited secret creates an override in
that active file when there is no ambiguity. If multiple existing secrets files
are detected, mutations (`set`, `enroll`, `reencrypt`, `reset`, `remove`, and recipient
add/remove) first show an arrow-key file picker, closest file first and global last.
Each row includes recipient aliases and secret names, never values. Use Up/Down
(or j/k), then Enter; Escape or Ctrl-C cancels without changing any files. Picking
a file is exactly equivalent to passing `--secrets PATH`: only that file is loaded,
so inherited secrets and recipients are not included for that operation. Explicit
`-s` skips the picker. `-g` restricts candidates to the global base and local
companion; when both exist a mutation still needs a target. Structured output and
noninteractive invocations must select `-s`, or `-g` with only one global file. Piped `--from-stdin` values remain
untouched because selection uses the controlling terminal.

Existing comments are preserved. Public recipients referenced by a newly written
secret are copied into that file, keeping it portable.

- `-g` / `--global` reads only the global base/local pair; writes select a file within that pair.
- `-s PATH` / `--secrets PATH` reads and writes only the specified file, without global inheritance.
- Both options can appear after the subcommand; they are mutually exclusive.
  `--file` remains a compatibility alias for `--secrets`.
- Without either flag, read commands (`list`, `get`, `exec`, `recipients list`)
  always merge the full hierarchy and never ask which file to read.
- `list --json` reports the active file and the source of each effective secret.
  `recipients` describes the existing ciphertext; `write_recipients` shows who
  will receive the next write.
- `reencrypt` changes only secrets defined in the active file, not inherited ones.
- `remove NAME` removes only an active-file definition; an inherited value may
  become visible again.

## Portable secrets archives

```sh
seccy secrets export                           # creates ./seccy.export.enc
seccy secrets export --keyphrase --out backup.enc -s project.toml -p prod
seccy secrets import                           # reads ./seccy.export.enc
seccy secrets import --in backup.enc -s destination.toml -p prod
```

Export selects one secrets file and profile, prompts twice on the controlling
terminal for a hidden passphrase, and decrypts its values using the usual
identity selection. If several files exist, select one in the picker or with
`-s`. Export creates a private archive and refuses to overwrite an existing path.
`--keyphrase` is the default; use a strong generated passphrase.

The archive is a standard [age](https://c2sp.org/age) passphrase-encrypted file.
Copy it to another computer and enter the same passphrase to import it; the
original hardware keys are not needed. For independent recovery, `age --decrypt
backup.enc` emits versioned JSON with `version: 1` and a `secrets` array of
`name` and `value_base64` pairs. This output contains the secret values.

Import prompts once, authenticates the entire archive, and writes the values to
the selected destination profile using **its** configured recipients (including
per-secret overrides). Configure recipients there first. Matching names are
replaced, new names are added, and unrelated values are preserved. The update
is atomic; an incorrect passphrase, damaged archive, or encryption failure
leaves the destination file unchanged. The archive transfers values only, not
recipient policies, private keys, bundles or wrappers.

## Secrets file storage

The files contain public metadata and ciphertext. They can be version-controlled,
but secret names and recipients are visible. Writes use a private temporary file
in the same directory, fsync and atomic replacement; the resulting mode is 0600.
Concurrent Seccy writers use private lock files in
`$XDG_STATE_HOME/seccy/secrets-locks/` (default
`~/.local/state/seccy/secrets-locks/`). Each filename is a SHA-256 hash of the
canonical parent directory plus the secrets filename, so directory aliases share
a lock even before the secrets file exists. Writers must use the same state
directory to coordinate. No lock files are created in the project directory.
The lock files are intentionally empty: the OS tracks the advisory lock and
releases it when the command exits, including after a crash. Files remain in
place to avoid races; their presence does not mean a writer holds a lock.
Detected external edits abort a write. Symlinks and foreign-owned or
group/world-writable destination files are not replaced. Configuration files
are trusted inputs: review project secrets files before executing commands with
secrets. Provisioning keys belongs in the global `config.toml`.

## Profiles and bundles

`-p NAME` / `--profile NAME` selects a namespace in the secrets file. Root
`[secrets]` and `[bundles]` belong to the built-in `default` profile. Named
profiles never fall back to secrets or bundles in `default`. `-s PATH` and
`-g` / `--global` still select files; all profiles in one file share its writer lock.

For example, to run Worktrunk with a read-only GitHub token, configure a
dedicated key in **key config** (`config.toml`):

```toml
[keys.secrets-low-risk]
kind = "secure-enclave"
use = "secrets"
mode = "notify"
```

```sh
seccy provision secrets-low-risk
seccy s enroll -g -p read-only secrets-low-risk
seccy s set -g -p read-only GH_TOKEN   # enter the token, without echo
```

Enrollment registers the public alias under `[recipients]` and appends it once
to the selected profile. It neither enrolls that key in other profiles nor
rewrites existing ciphertext. A global secrets file can then look like this:

```toml
[recipients]
teammate-1 = "seccy-se1:..."
teammate-2 = "seccy-se1:..."
secrets-low-risk = "seccy-se1:..."

[profiles.default]
recipients = ["teammate-1", "teammate-2"]

[secrets.VERY_SECRET]
recipients = ["teammate-2"] # replaces the profile list for this secret
value = "..."

[profiles.read-only]
recipients = ["secrets-low-risk"]

[profiles.read-only.secrets.GH_TOKEN]
value = "..."

[profiles.read-only.bundles.gh]
secrets = ["GH_TOKEN"]
```

```sh
seccy x -g -p read-only -b gh -- wt list
```

GitHub controls what the token can read. On an unlocked Mac, a caller with
access to the agent can decrypt a notify-key secret without interactive approval.
The notification reports successful decryption; it doesn't restrict use to `wt`.

Bundles select environment bindings within one profile. For example:

```toml
[bundles.cf]
secrets = ["CF_TOKEN:CLOUDFLARE_API_TOKEN", "CF_ID:CLOUDFLARE_ACCOUNT_ID"]
```

`seccy exec -b cf -- wrangler whoami` exports the two destination names.
`-b cf,deploy` and `-b cf -b deploy` are equivalent (`--bundle` and `--bundles`
also work). Bundles and positional bindings can be combined. Identical bindings
are deduplicated; conflicting sources for the same destination are rejected.

## Directory-aware command wrappers

On macOS, load `eval "$(seccy activate bash)"` or `eval "$(seccy activate zsh)"`
in your shell startup file. In Fish use `seccy activate fish | source`.
Declare global wrappers in **`secrets.toml`**, or project wrappers in `seccy.toml`.
For example, with `read-only` and `write` profiles in that same file:

```toml
[wrappers.gh]
profile = "read-only"
secrets = "GH_READ_TOKEN:GH_TOKEN"

[wrappers.gh-write]
command = "gh"
args = ["pr"] # gh-write list -> gh pr list
profile = "write"
bundles = "github-write"
auto = false
```

`command` defaults to the wrapper name; `args` are literal arguments placed
before yours. `secrets` and `bundles` each accept one string or a list; choose
at least one binding or bundle. They use the same binding syntax and child
environment as `seccy exec`. Navigation does not decrypt anything.

Shell startup, directory changes, and each interactive prompt discover wrappers from global to local,
then from the filesystem root toward the current directory. Each `.local.toml`
is considered after its base. Different names coexist; a closer definition
replaces the entire wrapper, even if it specifies `auto = false`. **Every
wrapper resolves its profile, bundles, secrets and public recipients from
its own file only**, as if invoked with `seccy exec -s /absolute/source.toml`.
An overlay cannot borrow secrets from its base. The default profile is `default`.

After editing a config in place, press Enter to pick up added, removed or renamed
wrappers. Each active name has its own executable directory on `PATH`, so
`which gh` shows a path like
`${XDG_STATE_HOME:-$HOME/.local/state}/seccy/wrappers/<context>/gh/gh`.
Scripts and subprocesses inherit those entries. A wrapped `gh` skips its own
directory to reach the underlying executable; other wrappers remain available.
The context includes the working directory, config paths and shell overrides, so
two terminals in the same project can expose different commands. The generated
launchers contain no secret values. Use `seccy w list` to see the declaring file.

```sh
seccy w list                         # name, status, target command and source
seccy w add gh-read --cmd gh --profile read-only --secrets GH_READ_TOKEN:GH_TOKEN
seccy w activate gh-write            # expose gh-write
seccy w activate gh-write:gh         # expose it as gh instead of the automatic gh
seccy w deactivate gh                # suppress gh's wrapper, including after cd
seccy w reset                        # restore this directory's automatic wrappers
```

`w` is short for `wrappers`. `add` writes to the closest project secrets file
(or creates `./seccy.toml`); use `--file PATH` for an exact target or `-g` for
global secrets. Repeat `--secrets`, `--bundles`, or `--arg`; `--no-auto`
creates a manual-only wrapper. Existing declarations are never overwritten.

Manual activations pin the declaring file and wrapper name until deactivated
or reset. If that definition disappears, invocation fails. Pins and suppressions
are shell-local: a new shell discovers its own automatic wrappers. The hook
applies session changes for you; `list` and `add` do not need `eval`.
Existing shell functions, aliases and builtins take precedence over wrappers.

## Sharing, rotation and recovery

```sh
seccy s recipients list
seccy s recipients add teammate 'seccy-se1:...'
seccy s set TOKEN
seccy s enroll backup --name backup_mac
seccy s reencrypt
```

`set`, `reencrypt`, and `reset` use the secret's explicit `recipients` list
when present, otherwise the selected profile's list. An empty secret-level
override is an error. With layered files, a closer profile recipient list
replaces the inherited list. Files without profiles retain their legacy
default membership; existing per-secret lists become overrides for future
writes. Reads always use the actual ciphertext recipients. Every recipient can
independently decrypt; this is not threshold encryption. The limit is 32 distinct
public keys. Two aliases for the same public key cannot both be selected.

Adding a recipient does not change old ciphertext. `reencrypt` decrypts each
active secret, then encrypts it with fresh randomness for the selected recipients.
Every decryption has its own authorization. All operations must succeed before
one atomic file replacement; cancellation leaves the original file unchanged.

```sh
seccy s recipients remove macbook
```

Removing a referenced recipient re-encrypts affected active-file secrets for
their remaining recipients in the selected profile before a single atomic save.
The shared public binding is retained in multi-profile files. Removing the last
recipient of a secret is rejected. To manage an ancestor/user file explicitly,
use `--secrets`/`--global`. Removing a recipient cannot revoke old ciphertext copies:
rotate the underlying credential if its previous recipient was compromised.
Enroll a second hardware recipient before losing or deleting the first device's
key. Public metadata alone cannot recover secrets. Key replacement changes the
fingerprint and does not restore access to existing ciphertext.

Set an ordered default in key config (`config.toml` or its local overlay):

```toml
identity = ["yubikey1", "yubikey2", "touchid"] # or a single key name
```

For each secret, the first addressed and available default wins. A missing
token may be skipped before prompting; cancellation, ambiguous bindings,
policy errors or failed authorization never switch keys. With no defaults,
decryption automatically selects a registered, explicitly enrolled key
whose fingerprint occurs in the envelope. If several match, selection is
lexicographic by local key name; use `-i KEY` / `--identity KEY` to choose another. Cancellation
or failure does not silently try other identities or weaker policies.

`SECCY_IDENTITY` takes precedence over `-i` / `--identity`. The value is the logical
local key handle (including built-in `touchid`), not a project label. Selection applies
to `get`, `exec`, `reencrypt`, and recipient removal when it needs to decrypt.
Enrollment accepts a positional key or `-i` and rejects conflicting selections.
An empty environment value is an error. Portable PIV keys need no local registry.

The authorization prompt says `Decrypt secret SECRET_VAR?` and identifies the key
and requesting process chain. It never displays the secret value. Signing and SSH
authentication retain their own operation-specific prompts. Notify keys report
decryption after the agent authenticates the managed payload.

```sh
seccy s get SECRET_VAR -i auth2
seccy s -i auth2 get SECRET_VAR
SECCY_IDENTITY=auth2 seccy s get SECRET_VAR
```

## Output and execution

```sh
seccy s list --json
seccy s list --jq-raw '.secrets[].name'
seccy s recipients list --jq '.recipients[] | {name, fingerprint}'
seccy s get TOKEN --json
seccy s get TOKEN --jq-raw '.value_base64'
seccy s exec FIRST SECOND -- command --its-flags
seccy s x FIRST SECOND -- command --its-flags
seccy s exec -- command
```

`get` writes the exact plaintext bytes without an added newline. JSON/query output
uses `value_base64`, matching legacy `decrypt`; listing/mutation output never
includes plaintext. `--jq`, `--jq-raw` and `--jq-exit-status` work as usual.

`seccy exec`, `seccy x`, and `seccy s exec` decrypt the selected bindings, or
all secrets **in the selected profile** if neither names nor bundles are given,
and add them to the child's inherited environment. A Secure Enclave batch
shares one authorization context for the prompt keys only; notify keys produce
one notification after successful batch decryption. The context is invalidated after the batch; a later
decryption requires fresh authorization. Restart the agent after upgrading to
use the batch protocol. Batches must fit the agent's 256 KiB request/response
frame limit. It starts no child
if authorization fails. NUL bytes cannot be represented in environment variables
and are rejected; other bytes are preserved on Unix. The child receives normal
stdin/stdout/stderr and its exit status/signals are preserved. `exec` does not
support structured output because stdout belongs to the child. Use `--` before
the command; flags after it belong to that command.

Use `SOURCE:DEST` to expose a configured secret under another environment name:

```sh
seccy s exec CLOUDFLARE_ACCOUNT_ID_PERSONAL:CLOUDFLARE_ACCOUNT_ID -- wrangler whoami
```

This sets only the destination in the child; it does not rename the configured
secret. You can select a source more than once with distinct destinations;
it is decrypted at most once per batch.

For each unaliased secret, `exec` also sets `__SECCY_<NAME>__` to `sha256:<hex>`,
the SHA-256 hash of the full encoded secret value. A nested `exec` reuses the
inherited secret when this marker matches its effective secret definition and
the environment value is present (including an empty value). Only cache misses
are decrypted in the batch; if every secret matches, no agent request is needed.
Changing the encoded value, including re-encryption or a different scoped
definition, invalidates the marker. Unset all markers for a source to force decryption.
Names matching `__SECCY_*__` are reserved for these markers in `exec`.
For an alias, the marker lives at `__SECCY_<DEST>__` and records the source
name, ciphertext fingerprint and a checksum of the bound value. A nested
`exec SOURCE` or `exec SOURCE:DEST` can reuse the alias. A request for the
distinct secret `DEST` cannot. Overwriting the alias value invalidates its
checksum. Markers trust the inherited environment: they do not protect against
a process that changes both value and marker. Treat alias markers as sensitive,
since the checksum allows testing guesses about the value.

Environment injection deliberately exposes plaintext to the command and its
children. Seccy neither logs values nor guarantees that the invoked program will
keep them private. A scoped authorization session that initially exports no values
is future work in `TODO.md`, not part of `exec`.

## Cryptography and authorization

This is **age-style envelope encryption, not age wire-format compatibility**.
Each value gets a fresh random 256-bit file key and 96-bit nonce. Apple Security
framework ECIES (`ECIESEncryptionCofactorX963SHA256AESGCM`) wraps the file key
independently for each P-256 public recipient. AES-256-GCM encrypts the payload.
Its authenticated associated data includes the version/domain, secret name,
complete recipient/wrapped-key map, and nonce, using a canonical ordered JSON
serialization. Recipient metadata must match the configured recipient list.
Tampering, changing the secret name, or removing a recipient stanza fails
validation/authentication. File keys are never reused across secrets or rewrites.

The agent verifies the local socket peer, registry enrollment and permitted key use,
asks Secure Enclave to unwrap the file key, verifies the payload authentication,
and returns plaintext. Each request creates a fresh authentication context; the
prompt includes the requested secret name and caller information. The displayed
name is request context until payload authentication succeeds, not proof of a
trusted sender. Public-key encryption provides confidentiality and integrity,
not sender authentication. No long-lived private key is exported. Temporary file
keys and plaintext necessarily exist in host memory; sensitive working buffers
are erased where practical, not guaranteed absent from every OS/library copy.

Legacy `encrypt`, `decrypt`, fnox integration and their ciphertext formats remain
available. This initial managed-secrets format supports Secure Enclave recipients
only; Linux returns an explicit unsupported-platform error.

Automated tests exercise Apple's ECIES with ephemeral software test keys,
multi-recipient payload authentication, public-only CLI encryption, discovery,
atomic writes and mock-agent routing. They do **not** establish physical Secure
Enclave/Touch ID behavior. Before release, verify the signed app on hardware:
enroll two prompt keys, encrypt without an agent, restart the new agent, decrypt
with each key, cancel a prompt, and confirm re-encryption leaves the file intact
on cancellation. Test malformed requests, verify unenrolled keys are rejected,
and verify notify-only and mixed prompt/notify batches on a signed build.

## Rotate a secrets key using its previous generation

Suppose the machine key `vault` and the existing public recipient `vault` in
`./seccy.toml` both refer to an enrolled, working P-256 key. To move `TOKEN`
and the other secrets in the default profile to ML-KEM, set `algo = "ml-kem-768"`
under `[keys.vault]` (`use = "secrets"`) in your key config. With the signed
agent running on the same Mac:

```sh
unset SECCY_IDENTITY  # otherwise it takes precedence over --identity
seccy provision vault  # confirm rotation; copy the retired key_… ID from the output
old='key_…'            # substitute that full ID, not the new key's fingerprint
seccy s enroll vault --name vault-pq --secrets ./seccy.toml
```

`vault` is the **machine key handle** passed to `enroll`; it now selects the new
generation. `vault-pq` is its **public recipient label** in this file. Enrollment
adds it to the profile without rewriting any ciphertext, so the old secrets
still need the previous generation. Choose one of these next steps:

- **Keep both generations as recipients** during a transition:
  ```sh
  seccy s reencrypt --identity "$old" --secrets ./seccy.toml
  ```
  `--identity` selects the private key to **read** the old ciphertext. The
  profile's recipient list selects the public keys to **write** to. As long as
  P-256 can unlock the file, it does not have post-quantum confidentiality.
- **Replace the old recipient in one pass**:
  ```sh
  seccy s recipients remove vault --identity "$old" --secrets ./seccy.toml
  seccy s get TOKEN --identity vault --secrets ./seccy.toml >/dev/null
  ```
  `recipients remove vault` removes the old **public recipient** and re-encrypts
  affected secrets for the remaining recipients, including `vault-pq`. `get`
  then verifies that the active `vault` generation can read `TOKEN` without
  printing it. The retired private key stays in the registry for older files
  and backups.

These examples assume the secrets inherit the profile recipients. If a secret
has its own `recipients` list, add `vault-pq` to that list before migration;
enrollment does not change explicit overrides. Both commands rewrite the
selected file atomically: cancelling a decryption leaves it as it was just
before that command, including the new enrollment.

## Touch ID changes and recovery

Older Seccy prompt keys, and new keys explicitly configured with
`verify = "biometry-current-set"`, use Apple's
[`biometryCurrentSet`](https://developer.apple.com/documentation/security/secaccesscontrolcreateflags/biometrycurrentset).
Adding **or removing** a fingerprint invalidates keys protected with this policy.
Removing the newly added finger, restarting the agent, or entering a password
does not restore an invalidated key. Secure Enclave private keys
[cannot be exported or imported](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave).
New prompt keys default to `verify = "biometry-any"`, which survives fingerprint
enrollment changes. `verify = "user-presence"` additionally permits system password
fallback. These creation-time settings never modify an existing key. Set `verify`
in the key or its provider profile and run `seccy rebuild NAME` to create a new
generation using that policy; see [provider configuration](providers.md).

CryptoTokenKit `-3` means corrupted data, not definitive evidence of changed
enrollment. Seccy therefore reports enrollment changes as a possible cause,
preserves the underlying error, and sends a rate-limited notification on relevant
prompt-key failures. Cancellation is not classified as invalidation. Notify-mode
keys do not use the current-biometric-set policy.

Apple Passwords/iCloud Keychain passkeys have a different lifecycle:
[they can sync across approved devices](https://support.apple.com/en-us/109016).
They are not Seccy's non-exportable, device-bound keys with this enrollment ACL;
adding a fingerprint does not imply your synced passkeys were destroyed.

Inspect before replacing values:

```sh
seccy crypto-check secrets --verify
```

Inspect recipients directly in `seccy.toml` or `secrets.toml`. A listed recipient
does not prove its private key still works. If a secret has only one recipient
and its key is invalidated, its value must be re-entered. With multiple recipients,
a working private key on another machine can recover and re-encrypt the value.

Create replacement keys **using the same logical names**:

```sh
seccy rebuild                 # confirms each active key separately; No skips it
# Or rebuild one key:
# seccy rebuild secrets
seccy gh sync
seccy secrets enroll secrets --global
seccy crypto-check secrets --verify
```

Rebuilding asks before switching aliases (`--yes` skips confirmation).
With no name it lists and rebuilds all active registered keys, excluding retired
generations; each keeps its mode unless `--mode` is given. Completed replacements
are saved individually. If a later key fails, inspect inventory and retry only
remaining keys by name.
It retains previous generations under their full SHA-256 key IDs and preserves
their enrollment for old ciphertext. SSH/signing use the active generation;
old public-key registrations on servers must be updated. The agent reloads the
registry automatically. Start/restart it after installing this updated version.

Enrollment preserves existing recipient mappings. If `secrets` already names
the old public recipient, enrollment automatically uses the new full key ID as
the recipient alias and prints it. An explicit `--name replacement` is also
available. Copy the emitted public recipient to the recovery machine using
`seccy secrets recipients add replacement <public-recipient>`.

If another recipient can decrypt, run on that machine:

```sh
seccy secrets reencrypt --secrets ./seccy.toml --identity working-key
```

Distribute the re-encrypted file back to the rebuilt machine and verify it there.
For local retained generations, automatic selection matches ciphertext
fingerprints and prefers active matching generations. `--identity secrets`
can select a retained generation of that alias when only that generation matches;
`--identity <retired-key-id>` selects it explicitly. A failed authorization does
not silently try other identities. Preserve old generations until all files and
backups that need them have been considered.

If no recipient can decrypt, replace every value in the selected file:

```sh
seccy secrets reset --global
seccy secrets reset TOKEN --global
seccy secrets reset --secrets ./seccy.toml
```

To read one replacement value from an environment variable:

```sh
seccy secrets reset TOKEN --global --from-env NEW_TOKEN
```

This reads `NEW_TOKEN` from the command's environment; an unset variable is an
error, and an empty value is preserved. `--from-env` requires a secret name.
Confirmation is still required unless `--yes` is supplied. `SECCY_IDENTITY`
selects decryption identities and does not select reset's encryption recipients.

`reset` uses each secret's effective recipient policy, confirms replacement, and prompts without
echo for each selected secret. Pass a secret name to replace only that definition;
omit it to replace every secret in the active file. It does not need the old private key or
running agent. All prompts and encryptions must succeed before a single atomic
file replacement; cancellation, an encryption failure, or a detected concurrent
edit preserves the original file. Only the active file's definitions are reset,
not inherited definitions. `--global` and `--secrets PATH` work before or after
the subcommand and are mutually exclusive. No plaintext is logged or written
to temporary files. For binary/multiline values, use `secrets set NAME --from-file`
individually instead of the line-oriented reset prompt.

Single-recipient `seccy:v1:` ciphertext from `seccy encrypt` has no alternative
recipient or named-secret inventory. If its key is invalidated, recover the value
from its original source and encrypt it again. `secrets reset` operates on managed
`seccy:secrets:v1:` files only.
