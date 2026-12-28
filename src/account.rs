//! Signing in and out, shared by the command line and the window.

use crate::Result;
use crate::api::Api;
use crate::{killswitch, store, tunnel};

/// Check an access token with the service and store it encrypted.
pub fn sign_in(input: &str) -> Result<()> {
    let token = store::parse_token(input)?;
    // Fetching the credentials proves the token can do what connect needs.
    Api::new().credentials(&token)?.private_key()?;
    store::save_token(&token)
}

/// Disconnect and forget the token. Returns false if none was stored.
pub fn sign_out() -> Result<bool> {
    if tunnel::is_running() {
        tunnel::stop()?;
    }
    let removed = store::delete_token()?;
    // A block left by a tunnel that is no longer running. Failing to lift it
    // (no administrator rights) does not undo signing out; the caller says so.
    let _ = killswitch::disconnected();
    Ok(removed)
}
