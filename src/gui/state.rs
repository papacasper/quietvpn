//! What the window and tray show, worked out from what is observed on the
//! machine and what this program is in the middle of doing.

use crate::tunnel::{Phase, State};

/// A look at the machine, taken whenever something changes.
#[derive(Debug, Clone, Default)]
pub struct Observation {
    pub signed_in: bool,
    /// A tunnel process exists.
    pub running: bool,
    /// The kill switch's filters are installed.
    pub blocked: bool,
    pub state: Option<State>,
}

/// The operation this program is carrying out.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Op {
    #[default]
    Idle,
    Connecting,
    Disconnecting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    SignedOut,
    Disconnected,
    Connecting,
    Connected,
    /// The tunnel process lost the tunnel and is making it again.
    Reconnecting,
    Disconnecting,
    Error,
}

#[derive(Debug, Default)]
pub struct Model {
    seen: Observation,
    op: Op,
    error: Option<String>,
}

const DIED: &str =
    "The tunnel process ended unexpectedly. Your normal connection has been restored.";
const DIED_BLOCKED: &str = "The tunnel process ended unexpectedly. The kill switch is blocking \
your internet until you connect again or turn it off.";

impl Model {
    pub fn status(&self) -> Status {
        if self.op == Op::Disconnecting {
            return Status::Disconnecting;
        }
        if self.op == Op::Connecting {
            return Status::Connecting;
        }
        if self.seen.running {
            return match self.seen.state.as_ref().map(|s| s.phase) {
                Some(Phase::Connected) => Status::Connected,
                Some(Phase::Reconnecting) => Status::Reconnecting,
                Some(Phase::Stopped | Phase::Failed) => Status::Disconnecting,
                Some(Phase::Starting) | None => Status::Connecting,
            };
        }
        if !self.seen.signed_in {
            Status::SignedOut
        } else if self.error.is_some() {
            Status::Error
        } else {
            Status::Disconnected
        }
    }

    pub fn op(&self) -> Op {
        self.op
    }

    pub fn signed_in(&self) -> bool {
        self.seen.signed_in
    }

    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The tunnel's record, while a tunnel exists.
    pub fn session(&self) -> Option<&State> {
        self.seen.state.as_ref().filter(|_| self.seen.running)
    }

    pub fn blocked(&self) -> bool {
        self.seen.blocked
    }

    pub fn observe(&mut self, now: Observation) {
        let was_up = self.seen.running;
        if now.running {
            // Someone, possibly the command line, started a tunnel.
            if !was_up {
                self.error = None;
            }
        } else if was_up && self.op == Op::Idle {
            self.error = match &now.state {
                Some(s) if s.phase == Phase::Failed => Some(s.message.clone()),
                Some(s) if s.phase == Phase::Stopped => None,
                _ => Some(if now.blocked { DIED_BLOCKED } else { DIED }.into()),
            };
        }
        self.seen = now;
    }

    pub fn connect_started(&mut self) {
        self.op = Op::Connecting;
        self.error = None;
    }

    pub fn disconnect_started(&mut self) {
        self.op = Op::Disconnecting;
        self.error = None;
    }

    /// The operation is over; `now` is what the machine looks like after it.
    pub fn finished(&mut self, error: Option<String>, now: Observation) {
        self.op = Op::Idle;
        self.seen = now;
        self.error = error;
    }

    /// Report a failure of something other than connecting, such as signing in.
    pub fn fail(&mut self, error: String) {
        self.error = Some(error);
    }

    pub fn dismiss_error(&mut self) {
        self.error = None;
    }
}

/// Time connected, to the minute so the screen changes rarely.
pub fn duration(seconds: u64) -> String {
    let minutes = seconds / 60;
    match (minutes / 60, minutes % 60) {
        (0, 0) => "less than a minute".into(),
        (0, m) => format!("{m} min"),
        (h, m) => format!("{h} h {m:02} min"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(signed_in: bool, running: bool, phase: Option<Phase>) -> Observation {
        Observation {
            signed_in,
            running,
            blocked: false,
            state: phase.map(|phase| State {
                phase,
                message: "it broke".into(),
                ..State::default()
            }),
        }
    }

    fn model(now: Observation) -> Model {
        let mut model = Model::default();
        model.observe(now);
        model
    }

    #[test]
    fn basic_states() {
        assert_eq!(model(seen(false, false, None)).status(), Status::SignedOut);
        assert_eq!(
            model(seen(true, false, None)).status(),
            Status::Disconnected
        );
        let up = seen(true, true, Some(Phase::Connected));
        assert_eq!(model(up).status(), Status::Connected);
        assert_eq!(model(seen(true, true, None)).status(), Status::Connecting);
    }

    #[test]
    fn a_stale_record_at_startup_is_not_an_error() {
        for phase in [Phase::Connected, Phase::Failed, Phase::Starting] {
            let m = model(seen(true, false, Some(phase)));
            assert_eq!(m.status(), Status::Disconnected);
            assert!(m.session().is_none());
        }
    }

    #[test]
    fn a_dying_tunnel_says_when_the_internet_stays_blocked() {
        let mut m = model(seen(true, true, Some(Phase::Connected)));
        let mut died = seen(true, false, Some(Phase::Connected));
        died.blocked = true;
        m.observe(died);
        assert!(m.blocked());
        assert_eq!(m.error(), Some(DIED_BLOCKED));
    }

    #[test]
    fn follows_a_tunnel_it_did_not_start() {
        let mut m = model(seen(true, false, None));
        m.observe(seen(true, true, Some(Phase::Starting)));
        assert_eq!(m.status(), Status::Connecting);
        m.observe(seen(true, true, Some(Phase::Connected)));
        assert_eq!(m.status(), Status::Connected);
        m.observe(seen(true, false, Some(Phase::Stopped)));
        assert_eq!(m.status(), Status::Disconnected);
    }

    #[test]
    fn a_dying_tunnel_is_an_error() {
        let up = seen(true, true, Some(Phase::Connected));
        let mut m = model(up.clone());
        m.observe(seen(true, false, Some(Phase::Connected)));
        assert_eq!((m.status(), m.error()), (Status::Error, Some(DIED)));
        m.observe(up.clone());
        assert_eq!(m.error(), None);
        m.observe(seen(true, false, Some(Phase::Failed)));
        assert_eq!(m.error(), Some("it broke"));
        m.dismiss_error();
        assert_eq!(m.status(), Status::Disconnected);
    }

    #[test]
    fn reconnecting_is_shown_until_it_is_back_or_stopped() {
        let mut m = model(seen(true, true, Some(Phase::Connected)));
        m.observe(seen(true, true, Some(Phase::Reconnecting)));
        assert_eq!((m.status(), m.error()), (Status::Reconnecting, None));
        m.observe(seen(true, true, Some(Phase::Connected)));
        assert_eq!(m.status(), Status::Connected);
        m.observe(seen(true, true, Some(Phase::Reconnecting)));
        m.observe(seen(true, false, Some(Phase::Stopped)));
        assert_eq!((m.status(), m.error()), (Status::Disconnected, None));
    }

    #[test]
    fn own_operations() {
        let mut m = model(seen(true, false, None));
        m.connect_started();
        assert_eq!(m.status(), Status::Connecting);
        // Changes seen during the operation do not decide the outcome.
        m.observe(seen(true, true, Some(Phase::Starting)));
        m.observe(seen(true, false, Some(Phase::Failed)));
        assert_eq!(m.status(), Status::Connecting);
        m.finished(Some("no handshake".into()), seen(true, false, None));
        assert_eq!(
            (m.status(), m.error()),
            (Status::Error, Some("no handshake"))
        );
        m.disconnect_started();
        assert_eq!(m.status(), Status::Disconnecting);
        m.finished(None, seen(true, false, Some(Phase::Stopped)));
        assert_eq!(m.status(), Status::Disconnected);
    }

    #[test]
    fn durations() {
        assert_eq!(duration(59), "less than a minute");
        assert_eq!(duration(61), "1 min");
        assert_eq!(duration(3_900), "1 h 05 min");
    }
}
