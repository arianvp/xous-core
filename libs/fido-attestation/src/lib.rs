//! The certificates of post-quantum FIDO attestation, shared by the CA that issues them on a
//! Baochip and the host tools that check them.

pub mod authority;
pub mod cert;
pub mod delivery;
pub mod der;
pub mod lms;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
