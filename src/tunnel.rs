//! The tunnel process and the calls that control it.
//!
//! `start` launches a detached copy of this program which owns the adapter.
//! Because the adapter, its routes and its DNS settings cannot outlive that
//! process, any way of ending it restores normal networking.

use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use windows_sys::core::GUID;

use crate::Result;
use crate::api::{self, Api, Server};
use crate::dnsblock;
use crate::dnsguard;
use crate::killswitch;
use crate::net;
use crate::recovery::{self, Health, Lost, Sample, Used};
use crate::settings::{self, Settings};
use crate::store;
use crate::wg;
use crate::win::{self, Handle};

pub const ADAPTER_NAME: &str = "quietvpn";
/// Fixed, so Windows treats every connection as the same network.
const ADAPTER_GUID: GUID = GUID::from_u128(0x5b0e2c9a_6f4d_4c1e_9a37_2d8f0b6e41c7);
const STOP_EVENT: &str = "Global\\quietvpn-tunnel-stop";
pub(crate) const PORT: u16 = 51820;
const KEEPALIVE: u16 = 25;

/// Longest a connect may take before the process is killed.
const SETUP_LIMIT: Duration = Duration::from_secs(90);
/// Longest a teardown may take before the process is killed.
const TEARDOWN_LIMIT: Duration = Duration::from_secs(15);
const HANDSHAKE_WAIT: Duration = Duration::from_secs(10);
const SERVERS_TO_TRY: usize = 3;
pub const MAX_FOR_SECS: u64 = 7 * 24 * 3600;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    #[default]
    Starting,
    Connected,
    /// The tunnel was lost and is being made again; nothing is redirected.
    Reconnecting,
    Stopped,
    Failed,
}

/// Written by the tunnel process; contains nothing secret.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct State {
    pub phase: Phase,
    pub pid: u32,
    pub server: String,
    pub hostname: String,
    pub country: String,
    pub city: String,
    pub exit_ip: String,
    /// Unix seconds.
    pub connected_at: u64,
    /// Unix seconds; set when `--for` was given.
    pub until: Option<u64>,
    pub handshake_at: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub message: String,
    /// The DNS choice this connection was made with.
    #[serde(default)]
    pub dns: String,
    /// Set when that choice is not what answers.
    #[serde(default)]
    pub dns_note: String,
    /// The server's address; a kill switch has to let it through.
    #[serde(default)]
    pub endpoint: Option<std::net::Ipv4Addr>,
}

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub country: Option<String>,
    /// City id; narrows the choice to one city and overrides `country`.
    pub city: Option<u32>,
    /// Host name of one server in `city`.
    pub server: Option<String>,
    pub for_secs: Option<u64>,
}

fn unix_now() -> u64 {
    Sample::now().wall
}

fn filetime_to_unix(t: u64) -> u64 {
    (t / 10_000_000).saturating_sub(11_644_473_600)
}

fn write_state(state: &State) {
    let Ok(dir) = store::data_dir() else { return };
    let temp = dir.join("state.tmp");
    if let Ok(text) = serde_json::to_string_pretty(state)
        && std::fs::write(&temp, text).is_ok()
    {
        let _ = std::fs::rename(temp, dir.join("state.json"));
    }
}

pub fn read_state() -> Option<State> {
    let path = store::data_dir().ok()?.join("state.json");
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn log_path() -> Result<std::path::PathBuf> {
    Ok(store::data_dir()?.join("tunnel.log"))
}

fn log(message: &str) {
    let Ok(path) = log_path() else { return };
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{} [{}] {message}", unix_now(), std::process::id());
    }
}

pub fn is_running() -> bool {
    win::event_exists(STOP_EVENT)
}

// ---- controlling side -------------------------------------------------------

/// The program that runs as the tunnel process: always the command line one,
/// also when the GUI is the caller.
pub fn tunnel_exe() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let gui = exe
        .file_stem()
        .is_some_and(|s| s.eq_ignore_ascii_case("quietvpn-gui"));
    if !gui {
        return Ok(exe);
    }
    let cli = exe.with_file_name("quietvpn.exe");
    if !cli.is_file() {
        return Err(format!("{} is missing", cli.display()));
    }
    Ok(cli)
}

/// Start the tunnel process and wait until it is connected or has failed.
/// If this caller dies while waiting, the tunnel process gives up.
pub fn start(options: &Options) -> Result<State> {
    start_cancellable(options, &AtomicBool::new(false))
}

/// As `start`, giving up once `cancel` is set.
pub fn start_cancellable(options: &Options, cancel: &AtomicBool) -> Result<State> {
    if !win::is_elevated() {
        return Err("connecting needs an elevated (administrator) shell".into());
    }
    if is_running() {
        return Err("already connected or connecting (see `quietvpn status`)".into());
    }
    store::load_token()?;
    settings::load()?.servers()?;
    drop(wg::verify_dll()?);
    net::check_conflicts()?;
    let dir = store::data_dir()?;
    let _ = std::fs::remove_file(dir.join("state.json"));

    if cancel.load(Ordering::SeqCst) {
        return Err("cancelled".into());
    }
    let mut child = spawn_tunnel(options)?;
    let deadline = Instant::now() + SETUP_LIMIT + Duration::from_secs(5);
    loop {
        // Read the exit status first so a final state written just before exit is seen.
        let exited = child.try_wait().map_err(|e| e.to_string())?;
        if let Some(state) = read_state().filter(|s| s.pid == child.id()) {
            match state.phase {
                // Reconnecting: it was up and has already dropped.
                Phase::Connected | Phase::Reconnecting => return Ok(state),
                Phase::Failed => return Err(state.message),
                Phase::Stopped => return Err(STOPPED_WHILE_CONNECTING.into()),
                Phase::Starting => {}
            }
        }
        if let Some(status) = exited {
            let log = log_path()?;
            return Err(format!(
                "the tunnel process ended ({status}); see {}",
                log.display()
            ));
        }
        if cancel.load(Ordering::SeqCst) {
            // Repeated until the process has created the event and then ended.
            let _ = win::signal_event(STOP_EVENT);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            return Err("connecting took too long; the tunnel process was killed".into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn spawn_tunnel(options: &Options) -> Result<Child> {
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;

    let exe = tunnel_exe()?;
    let mut command = Command::new(exe);
    command
        .args(["run-tunnel", "--parent", &std::process::id().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(country) = &options.country {
        command.arg(format!("--country={country}"));
    }
    if let Some(city) = options.city {
        command.arg(format!("--city={city}"));
    }
    if let Some(server) = &options.server {
        command.arg(format!("--server={server}"));
    }
    if let Some(secs) = options.for_secs {
        command.arg(format!("--for={secs}"));
    }
    win::keep_std_handles_private();
    let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
    // Leaving the caller's job lets the tunnel outlive its shell. Where the job
    // forbids that, closing the shell ends the tunnel, which is also safe.
    command
        .creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB)
        .spawn()
        .or_else(|_| command.creation_flags(flags).spawn())
        .map_err(|e| format!("cannot start the tunnel process: {e}"))
}

/// Ask the tunnel to stop, killing it if it does not. Returns false if none ran.
pub fn stop() -> Result<bool> {
    let was_up = stop_to_switch()?;
    if win::is_elevated() {
        killswitch::disconnected()?;
    }
    Ok(was_up)
}

/// As [`stop`], but a kill switch block stays: another tunnel is to follow.
pub fn stop_to_switch() -> Result<bool> {
    let pid = read_state().map(|s| s.pid);
    if !win::signal_event(STOP_EVENT)? {
        // Nothing runs, so anything still saved was left by a dead tunnel.
        if win::is_elevated() {
            dnsguard::recover()?;
        }
        return Ok(false);
    }
    if wait_until_gone(TEARDOWN_LIMIT + Duration::from_secs(5)) {
        return Ok(true);
    }
    let pid = pid.ok_or("the tunnel is not responding and its process id is unknown")?;
    win::terminate_image(pid, &tunnel_exe()?)?;
    if wait_until_gone(Duration::from_secs(5)) {
        Ok(true)
    } else {
        Err(format!("process {pid} did not stop"))
    }
}

fn wait_until_gone(limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while is_running() {
        if Instant::now() > deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    true
}

// ---- tunnel process ---------------------------------------------------------

/// Kills the process if a deadline passes, however stuck it is.
#[derive(Clone)]
struct Watchdog(Arc<Mutex<Limits>>);

#[derive(Default)]
struct Limits {
    /// For the step in hand, in awake time: sleeping is not being stuck.
    step: Option<Duration>,
    /// For the whole process (`--for`), in time since boot.
    end: Option<Duration>,
}

impl Watchdog {
    fn start(limit: Duration) -> Self {
        let dog = Watchdog(Arc::default());
        dog.set(Some(limit));
        let watched = dog.clone();
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(500));
                let now = Sample::now();
                let limits = watched.limits();
                if limits.step.is_some_and(|d| now.awake > d)
                    || limits.end.is_some_and(|d| now.up > d)
                {
                    log("watchdog: deadline passed, killing the process");
                    win::die(3);
                }
            }
        });
        dog
    }

    fn limits(&self) -> std::sync::MutexGuard<'_, Limits> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, limit: Option<Duration>) {
        self.limits().step = limit.map(|l| Sample::now().awake + l);
    }

    fn end_at(&self, end: Duration) {
        self.limits().end = Some(end);
    }
}

const DISCONNECTED: &str = "disconnected";
const TIME_UP: &str = "the --for time is up";

/// Everything that can cancel a connect in progress.
struct Cancel {
    stop: Handle,
    parent: Option<Handle>,
    /// When `--for` runs out, in time since boot, which no clock change moves.
    end: Option<Duration>,
}

impl Cancel {
    fn check(&self) -> Result<()> {
        if self.stop.wait(0) {
            return Err("cancelled by disconnect".into());
        }
        if self.parent.as_ref().is_some_and(|p| p.wait(0)) {
            return Err("cancelled: the connect command went away".into());
        }
        if self.time_left() == Some(Duration::ZERO) {
            return Err(TIME_UP.into());
        }
        Ok(())
    }

    fn time_left(&self) -> Option<Duration> {
        self.end.map(|end| end.saturating_sub(Sample::now().up))
    }

    /// Wait, unless the user or `--for` ends things first: returns why.
    fn wait(&self, limit: Duration) -> Option<&'static str> {
        let limit = self.time_left().map_or(limit, |left| left.min(limit));
        if self.stop.wait(limit.as_millis() as u32) {
            return Some(DISCONNECTED);
        }
        (self.time_left() == Some(Duration::ZERO)).then_some(TIME_UP)
    }
}

/// A live tunnel. Fields drop in order: the DNS rule is put back, then routes,
/// then the adapter, and the DNS leak block last.
struct Tunnel {
    dns_rule: Option<dnsguard::Override>,
    _routes: Vec<net::Route>,
    adapter: Device,
    _dns_block: dnsblock::Block,
}

/// The adapter, with DNS cleared and the link taken down before it is removed.
struct Device(wg::Adapter);

impl Drop for Device {
    fn drop(&mut self) {
        let _ = net::set_dns(self.0.luid(), ADAPTER_NAME, &[]);
        let _ = self.0.set_up(false);
    }
}

pub const STOPPED_WHILE_CONNECTING: &str = "the tunnel was stopped while connecting";

fn disconnect_marker() -> Result<std::path::PathBuf> {
    Ok(store::data_dir()?.join("disconnect-requested"))
}

/// Leave word that the user asked to be disconnected, so that the window stops
/// trying to connect even if nothing was up yet.
pub fn note_disconnect() {
    if let Ok(path) = disconnect_marker() {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap_or_default();
        let mark = format!("{} {}", std::process::id(), now.as_nanos());
        let _ = std::fs::write(path, mark);
    }
}

/// Changes whenever [`note_disconnect`] is called. Compared for equality only:
/// file times cannot be ordered once the clock has been stepped.
pub fn disconnect_mark() -> String {
    disconnect_marker()
        .ok()
        .and_then(|path| std::fs::read_to_string(path).ok())
        .unwrap_or_default()
}

/// Entry point of the tunnel process.
pub fn run(options: &Options, parent_pid: u32) -> Result<()> {
    if !win::is_elevated() {
        return Err("needs elevation".into());
    }
    let Some(stop) = Handle::create_event(STOP_EVENT)? else {
        return Err("a tunnel is already running".into());
    };
    let watchdog = Watchdog::start(SETUP_LIMIT);
    let mut state = State {
        pid: std::process::id(),
        ..State::default()
    };
    write_state(&state);
    log("starting");
    let parent = Handle::process_to_watch(parent_pid);
    let result = if parent.is_none() {
        Err("the connect command went away".into())
    } else {
        let cancel = Cancel {
            stop,
            parent,
            end: None,
        };
        serve(options, cancel, &watchdog, &mut state)
    };
    match &result {
        Ok(reason) => {
            state.phase = Phase::Stopped;
            state.message.clone_from(reason);
        }
        Err(error) => {
            state.phase = Phase::Failed;
            state.message.clone_from(error);
        }
    }
    log(&state.message);
    write_state(&state);
    // `--for` ran out, which is the user's own disconnect. Anyone who asks the
    // tunnel to stop lifts the block, or not, themselves. A failure leaves it.
    if result.as_ref().is_ok_and(|reason| *reason == TIME_UP)
        && let Err(e) = killswitch::disconnected()
    {
        log(&e);
    }
    net::flush_dns_cache();
    result.map(|_| ())
}

fn used_path() -> Result<PathBuf> {
    Ok(store::data_dir()?.join("servers-used.json"))
}

fn read_used() -> Used {
    let text = used_path().ok().and_then(|p| std::fs::read(p).ok());
    Used::parse(&text.unwrap_or_default())
}

fn write_used(used: &Used) {
    if let Ok(path) = used_path() {
        let _ = std::fs::write(path, used.text());
    }
}

/// The servers to try, best first. `left` is the one that just stopped
/// answering, if this is a reconnect.
fn candidates(api: &Api, options: &Options, left: Option<&str>) -> Result<Vec<Server>> {
    let mut list = match (options.city, &options.server) {
        (Some(city), None) => api.recommendations_in_city(city, 10)?,
        (Some(city), Some(host)) => {
            // The service ignores a host name filter, so pick it out here.
            let mut list = api.recommendations_in_city(city, 1000)?;
            // A server that will not answer us is swapped for another nearby.
            if read_used().refuses(host, unix_now()) {
                log(&format!(
                    "{host} cannot answer yet; trying others in its city"
                ));
            } else {
                list.retain(|s| &s.hostname == host);
            }
            list
        }
        (None, Some(_)) => return Err("a server needs its city".into()),
        (None, None) => {
            let country = match &options.country {
                Some(query) => Some(api::find_country(&api.countries()?, query)?.id),
                None => None,
            };
            api.recommendations(country, 10)?
        }
    };
    list.retain(|s| s.wireguard_peer().is_some());
    read_used().rank(&mut list, |s| &s.hostname, left, unix_now());
    list.truncate(SERVERS_TO_TRY);
    Ok(list)
}

/// What stays the same from one connection to the next.
struct Session {
    settings: Settings,
    resolvers: Vec<std::net::Ipv4Addr>,
}

/// Connect, and keep connected until told otherwise. Returns why it ended; the
/// tunnel is torn down before this returns, on success or error.
fn serve(
    options: &Options,
    mut cancel: Cancel,
    watchdog: &Watchdog,
    state: &mut State,
) -> Result<String> {
    // Read once, so a change of DNS choice waits for the next connect.
    let settings: Settings = settings::load()?;
    let session = Session {
        resolvers: settings.servers()?,
        settings,
    };
    state.dns = session.settings.describe();

    let mut start = Sample::now();
    let mut tunnel = connect(options, &session, &cancel, state, None)?;
    // From here the connect command may exit.
    cancel.parent = None;
    cancel.end = options
        .for_secs
        .map(|s| Sample::now().up + Duration::from_secs(s));
    if let Some(end) = cancel.end {
        watchdog.end_at(end + TEARDOWN_LIMIT);
    }

    loop {
        watchdog.set(None);
        let lost = monitor(&tunnel, &cancel, Health::new(start), state);
        watchdog.set(Some(TEARDOWN_LIMIT));
        // Everything is put back before reconnecting, so that names resolve and
        // the service can be reached.
        drop(tunnel);
        net::flush_dns_cache();
        let lost = match lost? {
            Ended::Asked(reason) => return Ok(reason.into()),
            Ended::Lost(lost) => lost,
        };

        let why = lost.describe();
        let left = std::mem::take(&mut state.hostname);
        log(&format!("lost the tunnel to {left}: {why}; reconnecting"));
        state.phase = Phase::Reconnecting;
        state.message = reconnect_message(why, killswitch::installed().is_some());
        state.server.clear();
        state.exit_ip.clear();
        state.dns_note.clear();
        state.handshake_at = 0;
        write_state(state);

        let mut failed = 0;
        tunnel = loop {
            // The block may have been lifted meanwhile.
            let message = reconnect_message(why, killswitch::installed().is_some());
            if message != state.message {
                state.message = message;
                write_state(state);
            }
            watchdog.set(None);
            if let Some(reason) = cancel.wait(recovery::delay(failed)) {
                return Ok(reason.into());
            }
            watchdog.set(Some(SETUP_LIMIT));
            start = Sample::now();
            match connect(options, &session, &cancel, state, Some(&left)) {
                Ok(tunnel) => break tunnel,
                Err(error) => {
                    net::flush_dns_cache();
                    if let Some(reason) = cancel.wait(Duration::ZERO) {
                        return Ok(reason.into());
                    }
                    // No amount of waiting mends these.
                    if error.contains(api::TOKEN_REJECTED) || !store::has_token() {
                        return Err(error);
                    }
                    log(&format!("reconnecting failed: {error}"));
                    failed += 1;
                }
            }
        };
    }
}

fn reconnect_message(why: &str, blocked: bool) -> String {
    let until = if blocked {
        "Internet is blocked"
    } else {
        "Traffic is not protected"
    };
    format!("Reconnecting because {why}. {until} until the connection is back.")
}

/// Make the tunnel once. On failure nothing is left behind, except a kill switch
/// that is meant to stay.
fn connect(
    options: &Options,
    session: &Session,
    cancel: &Cancel,
    state: &mut State,
    left: Option<&str>,
) -> Result<Tunnel> {
    // Before anything reads the rules: a dead tunnel may have left ours in them.
    dnsguard::recover()?;
    let resolvers = &session.resolvers;

    let api = Api::new();
    let token = store::load_token()?;
    let private_key = api.credentials(&token)?.private_key()?;
    drop(token);
    cancel.check()?;

    let servers = candidates(&api, options, left)?;
    if servers.is_empty() {
        return Err("no usable server was recommended".into());
    }
    cancel.check()?;
    let before = api.insights()?.ip;
    drop(api);
    cancel.check()?;
    net::check_conflicts()?;

    let library = wg::Library::load()?;
    let device = Device(library.create_adapter(ADAPTER_NAME, ADAPTER_GUID)?);
    let luid = device.0.luid();
    if let Some(note) = net::prepare(luid, ADAPTER_NAME)? {
        log(&note);
    }
    // A block already up must let these through before they can answer.
    let endpoints: Vec<_> = servers
        .iter()
        .filter_map(|s| s.wireguard_peer().map(|p| p.endpoint))
        .collect();
    // SAFETY: a LUID is always readable as its 64-bit value.
    let luid_value = unsafe { luid.Value };
    killswitch::prepare(luid_value, &endpoints)?;

    // Find a server that answers before any traffic is redirected.
    let mut chosen = None;
    let mut used = read_used();
    used.prune(unix_now());
    for server in &servers {
        let peer = server.wireguard_peer().ok_or("server lost its key")?;
        device.0.set_up(false)?;
        device.0.configure(&private_key, &peer, PORT, KEEPALIVE)?;
        // Noted first: the server may see our time even if we never hear back.
        used.note(&server.hostname, unix_now());
        write_used(&used);
        device.0.set_up(true)?;
        if wait_for_handshake(&device.0, cancel)? {
            state.endpoint = Some(peer.endpoint);
            chosen = Some(server);
            break;
        }
        log(&format!("no handshake from {}", server.hostname));
    }
    drop(private_key);
    let server = chosen.ok_or("no server completed a WireGuard handshake")?;
    state.server.clone_from(&server.name);
    state.hostname.clone_from(&server.hostname);
    state.country = server.country().to_owned();
    state.city = server.city().to_owned();
    log(&format!("handshake with {}", server.hostname));
    // Lets a watching window show where the connect is heading.
    write_state(state);
    net::wait_for_address(luid)?;
    cancel.check()?;

    // In place before any traffic is redirected; failing here fails the connect.
    let mut inputs = dnsblock::discover(luid_value)?;
    // Read above from the unchanged rules; ours must not leave off-tunnel either.
    inputs.add_resolvers(resolvers);
    let dns_block = dnsblock::install(&dnsblock::plan(&inputs))?;
    log(&format!(
        "DNS leak block on; resolvers: {:?}",
        inputs.resolvers
    ));
    let mut tunnel = Tunnel {
        dns_rule: None,
        _routes: net::capture(luid)?,
        adapter: device,
        _dns_block: dns_block,
    };
    if let Some(note) = net::set_dns(luid, ADAPTER_NAME, resolvers)? {
        log(&note);
    }
    state.dns_note.clear();
    if session.settings.overrides_rules() {
        let (rule, outcome) = dnsguard::override_rules(resolvers)?;
        tunnel.dns_rule = rule;
        if outcome.changed > 0 {
            log("catch-all DNS rule overridden until disconnect");
        }
        if let Some(note) = outcome.note {
            log(&note);
            state.dns_note = note;
        }
    }
    net::flush_dns_cache();
    state.exit_ip = verify_exit(&before, cancel)?;
    cancel.check()?;
    let endpoint = state.endpoint.ok_or("server address lost")?;
    if killswitch::engage(luid_value, endpoint)? {
        log("kill switch on");
    }

    state.phase = Phase::Connected;
    state.message.clear();
    state.connected_at = unix_now();
    state.until = options
        .for_secs
        .map(|s| state.connected_at + cancel.time_left().map_or(s, |left| left.as_secs()));
    write_state(state);
    log("connected");
    Ok(tunnel)
}

fn wait_for_handshake(adapter: &wg::Adapter, cancel: &Cancel) -> Result<bool> {
    let deadline = Instant::now() + HANDSHAKE_WAIT;
    while Instant::now() < deadline {
        cancel.check()?;
        if adapter.stats()?.last_handshake != 0 {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(false)
}

/// The public address must have changed once traffic goes through the tunnel.
fn verify_exit(before: &str, cancel: &Cancel) -> Result<String> {
    let mut failure = String::new();
    for _ in 0..3 {
        cancel.check()?;
        match Api::new().insights() {
            Ok(now) if now.ip != before => return Ok(now.ip),
            Ok(_) => failure = "the public address did not change".into(),
            Err(e) => failure = e,
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(format!("the tunnel is not carrying traffic: {failure}"))
}

enum Ended {
    /// The user or `--for` ended it.
    Asked(&'static str),
    Lost(Lost),
}

/// Watch the tunnel until it is no longer wanted or no longer working.
fn monitor(
    tunnel: &Tunnel,
    cancel: &Cancel,
    mut health: Health,
    state: &mut State,
) -> Result<Ended> {
    let mut used = read_used();
    loop {
        if let Some(reason) = cancel.wait(Duration::from_secs(2)) {
            return Ok(Ended::Asked(reason));
        }
        let stats = tunnel.adapter.0.stats()?;
        let now = Sample::now();
        state.handshake_at = filetime_to_unix(stats.last_handshake);
        state.rx_bytes = stats.rx_bytes;
        state.tx_bytes = stats.tx_bytes;
        // Worked out again each time, so that it follows the clock.
        state.until = cancel.time_left().map(|left| now.wall + left.as_secs());
        write_state(state);
        // What the server has seen, kept for after a step back.
        if used.note(&state.hostname, state.handshake_at) {
            write_used(&used);
        }
        if let Some(lost) = health.check(now, state.handshake_at) {
            return Ok(Ended::Lost(lost));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_without_the_dns_fields_still_reads() {
        let mut old = serde_json::to_value(State::default()).unwrap();
        let map = old.as_object_mut().unwrap();
        map.remove("dns");
        map.remove("dns_note");
        assert!(serde_json::from_value::<State>(old).is_ok());
    }

    #[test]
    fn filetime_conversion() {
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), 0);
        assert_eq!(filetime_to_unix(116_444_736_010_000_000), 1);
        assert_eq!(filetime_to_unix(0), 0);
    }

    #[test]
    fn state_round_trip() {
        let state = State {
            phase: Phase::Connected,
            pid: 42,
            until: Some(9),
            ..State::default()
        };
        let text = serde_json::to_string(&state).unwrap();
        assert!(text.contains("\"connected\""));
        let back: State = serde_json::from_str(&text).unwrap();
        assert_eq!(
            (back.phase, back.pid, back.until),
            (Phase::Connected, 42, Some(9))
        );
    }
}
