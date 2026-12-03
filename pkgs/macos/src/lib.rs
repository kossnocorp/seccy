//! macOS Secure Enclave and kernel-derived socket peer identity.
#[cfg(target_os = "macos")]
mod kem;
#[cfg(target_os = "macos")]
pub use kem::available as kem_available;
#[cfg(target_os = "macos")]
mod origin;
#[cfg(target_os = "macos")]
pub mod piv;
#[cfg(target_os = "macos")]
mod platform;
#[cfg(target_os = "macos")]
mod process;
#[cfg(target_os = "macos")]
pub use platform::*;
