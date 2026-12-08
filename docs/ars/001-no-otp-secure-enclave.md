# ADR-001 No TOTP with Apple Secure Enclave

TOTP requires HMAC with a shared seed. Apple exposes no Secure Enclave API
that computes HMAC with a non-exportable seed. A biometric-gated Keychain
read still gives Seccy the seed, violating the [non-exportable key requirement](000-non-exportable-nonnegotiable.md).
