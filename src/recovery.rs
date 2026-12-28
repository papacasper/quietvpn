//! Deciding when a tunnel has to be made again, and with which server.
//!
//! The wall clock can be stepped at any time. WireGuard handshakes carry it, and
//! a server refuses one older than the newest it has seen for our key, which is
//! the same for every server. So after a backward step the server last used stays
//! silent until real time catches up, while others answer.
//!
//! Nothing here reads a clock itself; callers pass a [`Sample`].

use std::collections::BTreeMap;
use std::time::Duration;

use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

/// The three clocks, read together.
#[derive(Debug, Clone, Copy)]
pub struct Sample {
    /// Unix seconds. May be stepped.
    pub wall: u64,
    /// Since boot, including sleep. Never stepped.
    pub up: Duration,
    /// Since boot, not counting sleep.
    pub awake: Duration,
}

impl Sample {
    pub fn now() -> Sample {
        let mut awake = 0;
        // SAFETY: a valid out pointer, and a call with no arguments.
        let up = unsafe {
            QueryUnbiasedInterruptTime(&mut awake);
            GetTickCount64()
        };
        Sample {
            wall: std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs()),
            up: Duration::from_millis(up),
            awake: Duration::from_nanos(awake.saturating_mul(100)),
        }
    }
}

/// A wall clock change beyond this, in seconds, is a step and not drift.
const STEP_SECS: i64 = 30;
/// How far ahead of the wall clock a recorded time may be through rounding.
const AHEAD_SECS: u64 = 5;
/// WireGuard renews a live session about every two minutes.
const STALE_SECS: u64 = 240;
/// Awake time to renew, after sleep or a change of network, before giving up.
const GRACE: Duration = Duration::from_secs(30);

/// Why a tunnel has to be made again.
#[derive(Debug, PartialEq, Eq)]
pub enum Lost {
    /// By this many seconds; negative is backwards.
    Stepped(i64),
    Silent,
}

impl Lost {
    pub fn describe(&self) -> &'static str {
        match self {
            Lost::Stepped(by) if *by < 0 => "the clock was set back",
            Lost::Stepped(_) => "the clock was set forward",
            Lost::Silent => "the server stopped answering",
        }
    }
}

/// Watches one connection.
#[derive(Debug)]
pub struct Health {
    last: Sample,
    stale_since: Option<Duration>,
}

impl Health {
    /// `start` is from before the first handshake, so a step while connecting
    /// is noticed too.
    pub fn new(start: Sample) -> Health {
        Health {
            last: start,
            stale_since: None,
        }
    }

    pub fn check(&mut self, now: Sample, handshake_at: u64) -> Option<Lost> {
        let wall = now.wall as i64 - self.last.wall as i64;
        let real = now.up.saturating_sub(self.last.up).as_secs() as i64;
        self.last = now;
        let step = wall - real;
        if step.abs() > STEP_SECS {
            return Some(Lost::Stepped(step));
        }
        // A handshake "in the future" says nothing about how long ago it was.
        let fresh = handshake_at != 0
            && handshake_at <= now.wall + AHEAD_SECS
            && now.wall.saturating_sub(handshake_at) <= STALE_SECS;
        if fresh {
            self.stale_since = None;
            return None;
        }
        let since = *self.stale_since.get_or_insert(now.awake);
        (now.awake.saturating_sub(since) > GRACE).then_some(Lost::Silent)
    }
}

/// Waits between tries to reconnect, in seconds; the last one repeats.
const DELAYS: [u64; 6] = [2, 5, 10, 20, 30, 60];

pub fn delay(failed: usize) -> Duration {
    Duration::from_secs(DELAYS[failed.min(DELAYS.len() - 1)])
}

/// Records older than this are forgotten.
const KEEP_SECS: u64 = 30 * 24 * 3600;

/// The latest wall clock time each server may have seen from us, by host name.
/// Holds nothing secret.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Used(BTreeMap<String, u64>);

impl Used {
    pub fn parse(text: &[u8]) -> Used {
        Used(serde_json::from_slice(text).unwrap_or_default())
    }

    pub fn text(&self) -> String {
        serde_json::to_string(&self.0).unwrap_or_default()
    }

    /// Returns whether anything changed. The newest time is kept, whatever the
    /// clock says now.
    pub fn note(&mut self, host: &str, at: u64) -> bool {
        let kept = self.0.entry(host.to_owned()).or_default();
        let newer = at > *kept;
        if newer {
            *kept = at;
        }
        newer
    }

    /// Whether `host` has seen a time we have not reached, and so will not answer.
    pub fn refuses(&self, host: &str, now: u64) -> bool {
        self.0.get(host).is_some_and(|&at| at > now + AHEAD_SECS)
    }

    pub fn prune(&mut self, now: u64) {
        self.0.retain(|_, at| *at + KEEP_SECS > now);
    }

    /// Order `hosts` by how likely they are to answer: those that will, then the
    /// one that just stopped, then those that refuse us for now.
    pub fn rank<T>(
        &self,
        hosts: &mut [T],
        name: impl Fn(&T) -> &str,
        left: Option<&str>,
        now: u64,
    ) {
        hosts.sort_by_key(|h| {
            let host = name(h);
            if self.refuses(host, now) {
                2
            } else {
                u8::from(left == Some(host))
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;

    /// A machine whose clocks we move by hand.
    struct Clock(Sample);

    impl Clock {
        fn new() -> Clock {
            Clock(Sample {
                wall: T,
                up: Duration::from_secs(1000),
                awake: Duration::from_secs(1000),
            })
        }
        fn run(&mut self, secs: u64) -> Sample {
            self.0.wall += secs;
            self.0.up += Duration::from_secs(secs);
            self.0.awake += Duration::from_secs(secs);
            self.0
        }
        fn sleep(&mut self, secs: u64) -> Sample {
            self.0.wall += secs;
            self.0.up += Duration::from_secs(secs);
            self.0
        }
        fn step(&mut self, secs: i64) -> Sample {
            self.0.wall = self.0.wall.saturating_add_signed(secs);
            self.0
        }
    }

    #[test]
    fn a_healthy_tunnel_is_left_alone() {
        let mut clock = Clock::new();
        let mut health = Health::new(clock.0);
        let mut handshake = clock.0.wall;
        for tick in 1..2000 {
            let now = clock.run(2);
            if tick % 60 == 0 {
                handshake = now.wall;
            }
            assert_eq!(health.check(now, handshake), None, "tick {tick}");
        }
    }

    #[test]
    fn the_observed_step_back_is_noticed_at_once() {
        let mut clock = Clock::new();
        let mut health = Health::new(clock.0);
        let handshake = clock.0.wall;
        clock.run(2);
        clock.step(-6 * 3600);
        let lost = health.check(clock.run(2), handshake);
        assert_eq!(lost, Some(Lost::Stepped(-6 * 3600)));
        assert_eq!(lost.unwrap().describe(), "the clock was set back");
    }

    #[test]
    fn a_handshake_in_the_future_is_not_fresh() {
        let mut clock = Clock::new();
        // Watching starts after the step, so only the handshake time shows it.
        let mut health = Health::new(clock.0);
        let future = clock.0.wall + 6 * 3600;
        assert_eq!(health.check(clock.run(2), future), None);
        assert_eq!(health.check(clock.run(31), future), Some(Lost::Silent));
    }

    #[test]
    fn small_corrections_are_not_steps() {
        for by in [-20, -1, 1, 20] {
            let mut clock = Clock::new();
            let mut health = Health::new(clock.0);
            let handshake = clock.0.wall;
            clock.step(by);
            for _ in 0..30 {
                assert_eq!(health.check(clock.run(2), handshake), None, "{by}");
            }
        }
    }

    #[test]
    fn a_step_forward_is_noticed() {
        let mut clock = Clock::new();
        let mut health = Health::new(clock.0);
        clock.step(3600);
        let now = clock.run(2);
        assert_eq!(health.check(now, now.wall), Some(Lost::Stepped(3600)));
    }

    #[test]
    fn sleep_is_not_a_step_and_gets_time_to_renew() {
        let mut clock = Clock::new();
        let mut health = Health::new(clock.0);
        let handshake = clock.0.wall;
        let woke = clock.sleep(8 * 3600);
        assert_eq!(health.check(woke, handshake), None);
        assert_eq!(health.check(clock.run(20), handshake), None);
        assert_eq!(health.check(clock.run(11), handshake), Some(Lost::Silent));

        let mut health = Health::new(clock.0);
        let woke = clock.sleep(8 * 3600);
        assert_eq!(health.check(woke, handshake), None);
        let renewed = clock.run(5);
        assert_eq!(health.check(renewed, renewed.wall), None);
    }

    #[test]
    fn reconnect_waits_grow_and_level_off() {
        let waits: Vec<u64> = (0..9).map(|n| delay(n).as_secs()).collect();
        assert_eq!(waits, [2, 5, 10, 20, 30, 60, 60, 60, 60]);
    }

    #[test]
    fn after_a_step_back_another_server_is_tried_first() {
        let mut used = Used::default();
        assert!(used.note("a", T));
        let back = T - 6 * 3600;
        // A later, lower time does not hide what the server has already seen.
        assert!(!used.note("a", back));
        assert!(used.refuses("a", back));
        assert!(!used.refuses("b", back));
        let mut hosts = ["a", "b", "c"];
        used.rank(&mut hosts, |h| h, Some("a"), back);
        assert_eq!(hosts, ["b", "c", "a"]);
        // Once real time has passed it, the server is as good as any.
        assert!(!used.refuses("a", T + 1));
    }

    #[test]
    fn a_silent_server_goes_behind_the_others() {
        let mut used = Used::default();
        used.note("a", T - 300);
        let mut hosts = ["a", "b"];
        used.rank(&mut hosts, |h| h, Some("a"), T);
        assert_eq!(hosts, ["b", "a"]);
        used.rank(&mut hosts, |h| h, None, T);
        assert_eq!(hosts, ["b", "a"]);
    }

    #[test]
    fn the_record_survives_a_round_trip_and_forgets_old_servers() {
        let mut used = Used::default();
        used.note("old", T - KEEP_SECS - 1);
        used.note("new", T);
        assert_eq!(Used::parse(used.text().as_bytes()), used);
        used.prune(T);
        assert!(!used.text().contains("old") && used.text().contains("new"));
        assert_eq!(Used::parse(b"not json"), Used::default());
    }

    #[test]
    fn the_real_clocks_agree() {
        let first = Sample::now();
        std::thread::sleep(Duration::from_millis(1100));
        let mut health = Health::new(first);
        let now = Sample::now();
        assert_eq!(health.check(now, now.wall), None);
        assert!(now.up > first.up && now.awake > first.awake);
        assert!(now.up + Duration::from_secs(1) >= now.awake);
    }
}
