//! Connecting when the app starts: when to try again and when to give up. The
//! network is often not ready yet just after sign-in.

use std::time::Duration;

use crate::{api, net, settings, store, tunnel, wg, win};

/// Waits between tries, in seconds: about five minutes in all, not counting the
/// tries themselves.
const DELAYS: [u64; 9] = [2, 5, 10, 20, 30, 60, 60, 60, 60];

#[derive(Debug, PartialEq, Eq)]
pub enum Next {
    Retry(Duration),
    /// Say this and leave things alone.
    Stop(String),
}

#[derive(Debug, Default)]
pub struct Retry {
    failed: usize,
}

impl Retry {
    /// A try ended in `error`. [`blocked`] is asked again before the next one.
    pub fn after(&mut self, error: &str) -> Next {
        // Retrying cannot help, or someone asked for the tunnel to go away.
        if error.contains(api::TOKEN_REJECTED) || error.contains(tunnel::STOPPED_WHILE_CONNECTING) {
            return Next::Stop(stopped(error));
        }
        match DELAYS.get(self.failed) {
            Some(&seconds) => {
                self.failed += 1;
                Next::Retry(Duration::from_secs(seconds))
            }
            None => Next::Stop(format!(
                "Gave up connecting automatically after {} tries.",
                self.failed + 1
            )),
        }
    }
}

pub fn stopped(reason: &str) -> String {
    format!("Not connecting automatically: {reason}")
}

/// A reason no amount of waiting will remove, found without using the network:
/// a tunnel is up, another VPN is, there is no token, or something is broken.
pub fn blocked() -> Option<String> {
    if !win::is_elevated() {
        return Some("administrator rights are needed".into());
    }
    if tunnel::is_running() {
        return Some("already connected".into());
    }
    store::load_token()
        .map(drop)
        .and_then(|()| settings::load()?.servers().map(drop))
        .and_then(|()| wg::verify_dll().map(drop))
        .and_then(|()| net::check_conflicts())
        .err()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_longer_each_time_and_then_gives_up() {
        let mut retry = Retry::default();
        let mut waits = Vec::new();
        let last = loop {
            match retry.after("request to the API failed: no route") {
                Next::Retry(wait) => waits.push(wait.as_secs()),
                Next::Stop(reason) => break reason,
            }
        };
        assert_eq!(waits, DELAYS);
        assert!(waits.is_sorted());
        assert!((180..600).contains(&waits.iter().sum::<u64>()));
        assert!(last.contains("Gave up"), "{last}");
    }

    #[test]
    fn some_failures_are_not_retried() {
        for error in [api::TOKEN_REJECTED, tunnel::STOPPED_WHILE_CONNECTING] {
            assert!(matches!(
                Retry::default().after(error),
                Next::Stop(reason) if reason.contains(error)
            ));
        }
    }
}
