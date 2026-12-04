# Secure Enclave on macOS (`secure-enclave`)

Choose this provider for a key that stays on one Mac. It generates non-exportable
P-256 keys in the Secure Enclave for SSH authentication, SSHSIG (including Git),
and decryption by default. For secrets-only keys on compatible macOS 26+ systems,
set `algo = "ml-kem-768"` or `"ml-kem-1024"` for post-quantum encapsulation.
See [algorithm selection and rotation](../providers.md#secrets-key-algorithms).
Encryption needs only the public recipient. Copying the public
key or Seccy registry to another Mac does not transfer decryption access.

## Provision a key

Use the signed Seccy app on macOS 12 or later, on Apple silicon or a Secure
Enclave-equipped Intel Mac. Use a logged-in GUI session and enroll Touch ID for
biometric verification. There is no private-key import or software fallback.

To configure and provision a signing key in one step:

```sh
seccy keys add password-test --kind secure-enclave --mode prompt --verify user-presence --use ssh-sign
```

This writes `[keys.password-test]` to the key config (`-c PATH` to select it)
and provisions only that key. Omit `--verify` for the biometric default on a
new prompt key. Repeat `--use` to specify multiple uses. Repeating the command
reuses a matching key; it does not change an existing key’s policy.

Alternatively, declare keys in TOML:

```toml
[keys.signing]
kind = "secure-enclave"
use = "ssh-sign"

[keys.machine]
kind = "secure-enclave"
use = "secrets"
```

Run `seccy provision signing` or `seccy provision machine` for the key you need.
Repeating the command reuses a compatible key. For managed secrets, run the
signed agent and then `seccy s enroll machine` to add its public recipient.
Enrollment alone does not give the key access to previously encrypted values;
see [sharing and rotation](../secrets.md#sharing-rotation-and-recovery).

## Who can authorize a private operation?

The verification policy is set when the key is created. Both modes use
device-only Keychain protection and require the Mac to be unlocked.

| Configuration | What it permits |
| --- | --- |
| `mode = "prompt"`, `verify = "biometry-any"` | Default for new prompt keys. Biometric approval for private use; adding or removing fingerprints does not invalidate the key. A newly enrolled fingerprint can authorize it. |
| `mode = "prompt"`, `verify = "biometry-current-set"` | Biometric approval tied to the enrolled set. Changing that set invalidates access. Legacy prompt keys without a recorded verification choice retain this policy. |
| `mode = "prompt"`, `verify = "user-presence"` | The user can approve with biometrics **or the system password**. Choose this explicitly if password fallback is acceptable. |
| `mode = "notify"` | No per-operation approval. Signing and enrolled managed-secret decryption report use after the fact. Use a separate recipient/profile for low-risk secrets. |

The Enclave protects the long-term private key; macOS enforces its access
control. The agent and OS are trusted to present the request and handle its
result. Managed-secret payload keys and decrypted values enter host memory,
and a successful `get` returns plaintext to the caller.

## Recovery and policy changes

Before changing Touch ID enrollment or replacing a Mac, include a second
working recipient, re-encrypt the existing managed secrets to include it, and
verify that it can decrypt. A public export is not a recovery key.

To change verification policy, update the key's source config and run
`seccy rebuild NAME`. The alias now names a new physical key: update SSH/Git
registrations or enroll its new public recipient and re-encrypt as appropriate.
Rebuild retains the old generation **with its original policy**; it can still
decrypt old ciphertext only if the original key is accessible. Rebuilding an
invalidated key cannot restore that access. See [Touch ID changes and
recovery](../secrets.md#touch-id-changes-and-recovery).

To check an ML-KEM deployment, use the signed app with a disposable `use = "secrets"`
key. Provision it twice and verify the fingerprint stays the same. Enroll it, write
a test secret, restart the agent and decrypt (try cancelling Touch ID first).
Change `algo` from `ml-kem-768` to `ml-kem-1024` and decline provisioning once:
the on-disk binding must be unchanged. Approve on the next run, verify the original
secret still decrypts through the retired generation, then enroll the new
recipient and verify decryption after re-encryption.
