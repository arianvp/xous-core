//! The baosec side of vault2's FIDO support: the Xous environment that runs [`opensk_core`] on top of
//! the PDDB and the vault UI, and the API shared between that environment and the vault app.

pub use opensk_core::*;

pub mod env;
#[cfg(feature = "xous")]
pub mod vault_api;
#[cfg(feature = "xous")]
pub use vault_api::*;
