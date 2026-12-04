# Portable PIV secrets on macOS

Direct PIV is implemented for **managed secrets only**. The initial adapter
uses PC/SC and YubiKey PIV slot `9d` (key management). The key must be P-256,
generated on the device, with **PIN Always and Touch Always**. Discovery needs
the YubiKey slot metadata command (firmware 5.3 or compatible). Other slots,
imported keys, cached touch, and biometric/PIN fallback profiles are not
accepted. Physical-device validation is pending.

## Set up a token

On your trusted enrollment Mac, insert the token and run `seccy keys add
yubikey1 --kind piv` (`--piv` is shorthand for `--kind piv`). Seccy identifies the token and asks before attaching an
existing eligible key. If slot `9d` is empty, it asks before generating a
P-256 key on the token with PIN Always and Touch Always. Both prompts default
to **No**. An incompatible or unreadable slot is never overwritten.
Generation authenticates with the PIV management credential: the factory key
if reported as default, otherwise the configured management key or, for a
PIN-protected management key, the token PIN.

After verifying the slot, Seccy records its public binding in `[keys.yubikey1]` in
`$XDG_CONFIG_HOME/seccy/config.toml` (default `~/.config/seccy/config.toml`;
`-c PATH` selects another key config). Then `seccy s enroll yubikey1` grants
that configured identity access as a project recipient. Repeat with `yubikey2`
for a different card. `seccy s get TOKEN -i yubikey1` selects that identity.
Alternatively, declare the key first, without copying a public binding:

```toml
[keys.yubikey1]
kind = "piv"
use = "secrets"
verify = "pin-touch"
```

`seccy providers list` now reports `yubikey1` as `not_provisioned`. Insert the
token and run `seccy providers provision yubikey1` for the same confirmed
attachment or generation flow. Omit the name to provision all pending providers.
Provisioning keeps existing bindings.
For explicit binding inspection or a separate bootstrap config, run:

```sh
seccy s piv-recipients
```

The command prints public bindings for eligible attached keys. It neither asks
for a PIN nor writes a slot. Seccy does not change the card's management key,
PIN, or PUK.

Copy the chosen `seccy-piv-9d-v1:…` binding into a trusted, unencrypted key
config in the repository:

```toml
[keys.recovery]
kind = "piv"
use = "secrets"
verify = "pin-touch"
slot = "9d"
bind = "seccy-piv-9d-v1:…"
```

Enroll the configured binding as a public recipient. Seccy checks the
connected slot against it and writes only the public recipient:

```sh
seccy s enroll recovery -c ./bootstrap.toml -s ./seccy.toml
seccy s set TOKEN -s ./seccy.toml
```

Alternatively, `seccy s recipients add recovery BINDING -s ./seccy.toml` adds
a trusted public binding offline. The ellipses above are placeholders. Verify
the public binding before committing it.
Adding a recipient alone does not grant access to existing ciphertext: re-encrypt
it using a working original identity. Writing secrets needs only public
recipients; the token can be unplugged. Keep another working recipient.

## Decrypt on a fresh Mac

```sh
seccy s get TOKEN -i recovery -c ./bootstrap.toml -s ./seccy.toml
```

No `provision`, registry enrollment, or agent is needed. `SECCY_IDENTITY` takes
precedence over `-i`. Select the portable identity explicitly or put its alias
in root-level `identity` in your user key config. Seccy matches
the full public point and slot before showing the PIN prompt. If multiple
readers match, disconnect all but the intended key. A wrong or missing key
does not trigger fallback or creation.

Submit the **token PIN** in the Seccy window, then touch the key. An incorrect
PIN consumes a token retry; another attempt requires another submission on the
same token. Seccy stops after three incorrect submissions per operation or a
blocked PIN, and warns before the token's final retry.
When the token operation is already in progress, denial discards its result;
the card call may still need to time out. Each secret in a portable `exec` or
`reencrypt` requires its own approval. The PIN does not come from stdin, flags,
environment variables, or the config.

To add a machine recipient, `seccy provision machine` and `seccy s enroll
machine` using a configured prompt-mode Secure Enclave secrets key. Re-encrypt
with `-i recovery`, keeping both public recipients. Verify `get -i machine`
with the token unplugged before relying on the new copy.

## Format and trust boundary

Secure Enclave-only writes retain v1. A file value with any PIV recipient uses
the v2 envelope; the version, secret name, complete wrapper map and payload
nonce are authenticated as associated data. The Secure Enclave wrapper stays
unchanged. Each PIV wrapper uses fresh ephemeral P-256 ECDH, HKDF-SHA256
(salt `seccy:piv-wrap:v1:`, info = uncompressed recipient point followed by
uncompressed ephemeral point) and AES-256-GCM with a random 96-bit nonce and
the canonical public binding as associated data. The wrapper holds the
ephemeral point, nonce and encrypted 32-byte payload key with its tag.
Older clients cannot read mixed v2 values.

The private scalar stays on the token. The PIN, ECDH result, payload keys and
plaintext enter host memory. Slot metadata is reported by the card over the
trusted local reader; this is **not manufacturer-chain attestation** and does
not protect against a malicious reader/token impersonating a trusted one.
Resetting or losing the only recipient cannot be repaired by reusing its alias.

To run the interactive acceptance test with an existing key, set
`SECCY_PIV_TEST_BIND` to its **public** binding and run:

```sh
cargo test -p seccy_cli --test managed_secrets physical_piv_bootstrap -- --ignored
```

Expect two separate PIN submissions and physical touches. The test encrypts a
disposable value in an isolated directory and never provisions or resets a card.
