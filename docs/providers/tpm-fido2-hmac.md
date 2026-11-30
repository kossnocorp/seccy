# TPM with FIDO2 `hmac-secret` on Linux (`tpm-fido2-hmac`)

Choose this provider for machine-bound P-256 SSH authentication, SSHSIG/Git
signing, and legacy `seccy encrypt` / `seccy decrypt` on Linux. The TPM holds
the private key; the removable authenticator helps authorize its use. Moving
the authenticator to another machine does **not** move the key. This provider
does not support multi-recipient managed secrets (`seccy s`).

## Enroll the authenticator, then provision a key

Follow the [Linux setup guide](../linux/README.md) to install the `seccy-tpm`
system service and configure GNOME prompting and Secret Service. The service
needs a TPM 2.0 with an accessible owner hierarchy. The authenticator must
support FIDO2 `hmac-secret`, ES256 and credential protection requiring user
verification; a FIDO2 label alone is insufficient. Configure its PIN or
on-device biometrics first.

1. In your desktop session, run `seccy init --list`, then `seccy init --device
   /dev/hidrawN` using the listed path. This enrolls a dedicated credential;
   the path selects the device but is not its identity. Repeating `init` keeps
   the existing enrollment.
2. Select the provider explicitly in your key config (Linux has no default):

   ```toml
   provider = "tpm-fido2-hmac"

   [keys.work]
   mode = "prompt"
   use = ["ssh-auth", "ssh-sign"]
   ```

3. Run `seccy provision work` to create or reuse the TPM key. Use the Seccy
   agent for SSH/Git. During private operations connect only the enrolled
   authenticator; a missing or wrong device does not create a substitute.

## What the prompt and TPM each protect

The client requests FIDO verification for signing, decryption, key creation
and removal. Supported biometric failures can lead to a token PIN prompt;
explicit cancellation stops the operation. There is no `notify` mode or
password-only fallback. Encryption to a public key needs no FIDO approval.
Legacy Linux ciphertext uses the `seccy:linux:v1:` envelope, not the macOS
ECIES or managed-secrets format.

The TPM generates the private scalar and performs signing or key agreement.
The client uses FIDO-derived material to protect the stored TPM blobs and
authorize private use. The normal client does not cache that material between
operations, but it **enters client memory and is reusable**. The system service
checks the caller's Unix UID and blob ownership; it does not independently
verify fresh FIDO approval for the exact TPM command. A compromised client
could retain authorization material. This is not the planned TPM `PolicySigned`
provider. The service also sees authorization values and key-agreement results;
the TPM does not keep decrypted application data out of host memory.

## Recovery and migration

Preserve the vault metadata and registry in the Seccy state directory, the
encrypted Secret Service records, and the service's `/var/lib/seccy-tpm`
ownership catalog together. They still depend on the original TPM parent and
enrolled credential. Clearing or replacing the TPM, resetting or losing the
authenticator, or losing its key records can make ciphertext unrecoverable.
There is no second-authenticator enrollment or backup recipient for this
legacy format.

To move machines, provision a new key and update SSH/Git registrations.
Migrate encrypted values while the original key can still decrypt them;
rebuilding an alias does not make its new key a recipient of old ciphertext.
There is no automatic cross-provider migration. For device checks and the
limits of emulator testing, see [Linux verification](../linux/README.md#verification).
