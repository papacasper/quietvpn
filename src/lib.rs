//! quietvpn core: everything except the command line, so a UI can sit on top later.

#![cfg(windows)]

pub mod account;
pub mod api;
pub mod autostart;
pub mod dnsblock;
pub mod dnsguard;
pub mod gui;
pub mod killswitch;
pub mod net;
pub mod nrpt;
mod private;
pub mod recovery;
pub mod secret;
pub mod settings;
pub mod store;
pub mod tunnel;
pub mod wg;
pub mod win;

/// Errors are plain messages; none of them may ever carry a secret.
pub type Result<T> = std::result::Result<T, String>;
