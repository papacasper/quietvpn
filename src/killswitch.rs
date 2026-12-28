//! The kill switch: while it is on, nothing leaves this PC except through the
//! tunnel and a short list of exceptions.
//!
//! The filters are ordinary WFP objects, not tied to a process, so they stay
//! when the tunnel or the window is killed. Without "whenever the VPN is off"
//! they are gone after a restart; with it they are persistent, with boot-time
//! copies.
//!
//! Every object has a fixed key, so [`remove`] finds leftovers without knowing
//! what was installed. `scripts/failsafe.ps1` removes the same keys.
//!
//! [`plan`] and [`filters`] decide what to filter and are plain data. Only the
//! functions below them talk to Windows.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND,
    HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::dnsblock::{self, Condition, Family};
use crate::settings::{self, Settings};
use crate::tunnel::{self, Phase};
use crate::win::{self, wide};
use crate::{Result, autostart, dnsguard, net, private, store};

/// Our provider and sublayer. Never change these or [`FILTER_BASE`]: leftovers
/// are found by them.
const PROVIDER: GUID = GUID::from_u128(0x9a4e6c21_5d83_4b7a_b1f4_2c6e8d0a3f57);
const SUBLAYER: GUID = GUID::from_u128(0x2b7d91e4_0c5f_4a36_8e19_f3a2c4b6d801);
/// Filter `n` has the key `FILTER_BASE + n`.
const FILTER_BASE: u128 = 0x3c9e2a10_7b41_4f0a_9d2e_000000000000;
const FILTER_SLOTS: usize = 512;

/// The weights within our sublayer: the heaviest matching filter decides.
const ALWAYS: u8 = 15;
/// Above the LAN permit, so that it cannot reopen DNS.
const NO_DNS: u8 = 10;
const LAN: u8 = 5;
const EVERYTHING: u8 = 1;

const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP_V6: u8 = 58;
const DNS_PORTS: [u16; 2] = [53, 853];
const LOCK: &str = "killswitch.lock";
/// For programs that are not allowed to ask Windows which filters exist.
const MARKER: &str = "killswitch.on";

pub const BLOCK_WARNING: &str = "Block internet whenever the VPN is off: after you disconnect, \
and after a restart, this PC has no internet until the VPN is connected again or the kill \
switch is turned off. Only the local network, Tailscale and quietvpn get through. To lift it \
at any time, turn it off here or run `quietvpn killswitch off` as administrator.";

pub const BLOCKED: &str = "Internet traffic is being blocked by the quietvpn kill switch. \
`quietvpn killswitch off` (as administrator) lifts it.";

/// What the filters are built from.
#[derive(Debug, Clone)]
pub struct Inputs {
    /// The tunnel adapter, if there is one now.
    pub tunnel: Option<u64>,
    pub tailscale_adapter: Option<u64>,
    pub tailscale_exe: Option<PathBuf>,
    /// The installed and running copies of this program.
    pub own_exes: Vec<PathBuf>,
    /// Never reachable outside the tunnel.
    pub resolvers: Vec<IpAddr>,
    /// VPN servers: WireGuard itself talks to them from outside the tunnel.
    pub endpoints: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Until lifted or restarted.
    UntilRestart,
    /// Also across restarts.
    Always,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: &'static str,
    pub permit: bool,
    pub weight: u8,
    pub family: Family,
    /// Whether it can be enforced before Windows has started its filter service.
    pub at_boot: bool,
    pub conditions: Vec<Condition>,
}

fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> Condition {
    Condition::Remote(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), prefix)
}

fn v6(first: u16, second: u16, third: u16, last: u16, prefix: u8) -> Condition {
    let address = Ipv6Addr::new(first, second, third, 0, 0, 0, 0, last);
    Condition::Remote(IpAddr::V6(address), prefix)
}

/// The local network and its multicast.
fn lan(family: Family) -> Vec<Condition> {
    match family {
        Family::V4 => vec![
            v4(10, 0, 0, 0, 8),
            v4(172, 16, 0, 0, 12),
            v4(192, 168, 0, 0, 16),
            v4(224, 0, 0, 0, 24),
            v4(239, 255, 255, 250, 32),
            v4(255, 255, 255, 255, 32),
        ],
        Family::V6 => vec![
            v6(0xfe80, 0, 0, 0, 10),
            v6(0xfc00, 0, 0, 0, 7),
            v6(0xff02, 0, 0, 0xc, 128),
            v6(0xff05, 0, 0, 0xc, 128),
            v6(0xff08, 0, 0, 0xc, 128),
            v6(0xff0e, 0, 0, 0xc, 128),
        ],
    }
}

/// The rules, applied alike to connections going out and coming in.
pub fn plan(inputs: &Inputs) -> Vec<Rule> {
    use Condition::*;
    let mut rules = Vec::new();
    for family in [Family::V4, Family::V6] {
        let mut add = |name, permit, weight, at_boot, conditions| {
            rules.push(Rule {
                name,
                permit,
                weight,
                family,
                at_boot,
                conditions,
            })
        };
        // Programs and adapters cannot be named at boot.
        if let Some(luid) = inputs.tunnel {
            add("permit tunnel", true, ALWAYS, false, vec![Interface(luid)]);
        }
        if let Some(luid) = inputs.tailscale_adapter {
            let on = vec![Interface(luid)];
            add("permit Tailscale adapter", true, ALWAYS, false, on);
        }
        if let Some(exe) = &inputs.tailscale_exe {
            let app = vec![App(exe.clone())];
            add("permit Tailscale service", true, ALWAYS, false, app);
        }
        if !inputs.own_exes.is_empty() {
            let apps = inputs.own_exes.iter().cloned().map(App).collect();
            add("permit quietvpn", true, ALWAYS, false, apps);
        }
        add("permit loopback", true, ALWAYS, true, vec![Loopback]);
        let (tailnet, client, server) = match family {
            Family::V4 => (v4(100, 64, 0, 0, 10), 68, 67),
            Family::V6 => (v6(0xfd7a, 0x115c, 0xa1e0, 0, 48), 546, 547),
        };
        add("permit tailnet", true, ALWAYS, true, vec![tailnet]);
        let dhcp = vec![Protocol(UDP), LocalPort(client), RemotePort(server)];
        add("permit DHCP", true, ALWAYS, true, dhcp);
        if family == Family::V6 {
            // Router and neighbour discovery. For ICMP the local port is the type.
            let mut discovery = vec![Protocol(ICMP_V6)];
            discovery.extend((133..=137).map(LocalPort));
            add("permit neighbour discovery", true, ALWAYS, true, discovery);
        } else {
            let peers: Vec<Condition> = inputs
                .endpoints
                .iter()
                .map(|&a| Remote(IpAddr::V4(a), 32))
                .collect();
            if !peers.is_empty() {
                let mut conditions = vec![Protocol(UDP), RemotePort(tunnel::PORT)];
                conditions.extend(peers);
                add("permit VPN server", true, ALWAYS, false, conditions);
            }
        }

        let mut ports = vec![Protocol(UDP), Protocol(TCP)];
        ports.extend(DNS_PORTS.map(RemotePort));
        add("block DNS ports", false, NO_DNS, true, ports);
        let prefix = if family == Family::V4 { 32 } else { 128 };
        let resolvers: Vec<Condition> = inputs
            .resolvers
            .iter()
            .filter(|a| a.is_ipv4() == (family == Family::V4))
            .map(|a| Remote(*a, prefix))
            .collect();
        // With none, the protocols alone would outrank the LAN permit.
        if !resolvers.is_empty() {
            let mut conditions = vec![Protocol(UDP), Protocol(TCP)];
            conditions.extend(resolvers);
            add(
                "block configured resolvers",
                false,
                NO_DNS,
                true,
                conditions,
            );
        }

        add("permit local network", true, LAN, true, lan(family));
        add("block everything else", false, EVERYTHING, true, Vec::new());
    }
    rules
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `ALE_AUTH_CONNECT`.
    Out,
    /// `ALE_AUTH_RECV_ACCEPT`.
    In,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    UntilRestart,
    Persistent,
    BootTime,
}

/// One filter as it will be added.
#[derive(Debug, Clone)]
pub struct Filter<'a> {
    pub direction: Direction,
    pub lifetime: Lifetime,
    pub rule: &'a Rule,
}

/// Every filter to add for `rules` in this mode.
pub fn filters(rules: &[Rule], mode: Mode) -> Vec<Filter<'_>> {
    let mut found = Vec::new();
    for rule in rules {
        for direction in [Direction::Out, Direction::In] {
            let mut add = |lifetime| {
                found.push(Filter {
                    direction,
                    lifetime,
                    rule,
                })
            };
            match mode {
                Mode::UntilRestart => add(Lifetime::UntilRestart),
                Mode::Always => {
                    add(Lifetime::Persistent);
                    if rule.at_boot {
                        add(Lifetime::BootTime);
                    }
                }
            }
        }
    }
    found
}

fn filter_key(slot: usize) -> GUID {
    GUID::from_u128(FILTER_BASE + slot as u128)
}

// ---- Windows ------------------------------------------------------------------

fn check(code: u32, what: &str) -> Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!("kill switch: {what} failed (error {code:#x})"))
    }
}

/// As [`check`], where the thing being absent is fine.
fn gone(code: u32, absent: i32, what: &str) -> Result<()> {
    if code == absent as u32 {
        Ok(())
    } else {
        check(code, what)
    }
}

/// An open filter engine. Closing it aborts a transaction left open.
struct Engine(HANDLE);

impl Engine {
    fn open() -> Result<Engine> {
        let mut engine: HANDLE = ptr::null_mut();
        // SAFETY: defaults for everything and a valid out pointer.
        let code = unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                ptr::null(),
                &mut engine,
            )
        };
        check(code, "opening the filter engine")?;
        Ok(Engine(engine))
    }

    /// Run `work` so that all of it happens or none of it.
    fn transaction(&self, work: impl FnOnce(HANDLE) -> Result<()>) -> Result<()> {
        // SAFETY: a valid engine handle.
        check(unsafe { FwpmTransactionBegin0(self.0, 0) }, "starting")?;
        let done = work(self.0).and_then(|()| {
            // SAFETY: a valid engine handle with an open transaction.
            check(unsafe { FwpmTransactionCommit0(self.0) }, "committing")
        });
        if done.is_err() {
            // SAFETY: as above; harmless if nothing is open.
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        done
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: our own handle.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

/// Delete everything with our keys, inside the caller's transaction.
fn delete_all(engine: HANDLE) -> Result<()> {
    for slot in 0..FILTER_SLOTS {
        // SAFETY: a valid engine handle and key.
        let code = unsafe { FwpmFilterDeleteByKey0(engine, &filter_key(slot)) };
        gone(code, FWP_E_FILTER_NOT_FOUND, "removing a filter")?;
    }
    // Refused as in use if a filter of ours were still there.
    // SAFETY: as above.
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine, &SUBLAYER) };
    gone(code, FWP_E_SUBLAYER_NOT_FOUND, "removing the sublayer")?;
    // SAFETY: as above.
    let code = unsafe { FwpmProviderDeleteByKey0(engine, &PROVIDER) };
    gone(code, FWP_E_PROVIDER_NOT_FOUND, "removing the provider")
}

fn add_all(engine: HANDLE, filters: &[Filter], mode: Mode) -> Result<()> {
    let mut name = wide("quietvpn kill switch");
    let display = FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: ptr::null_mut(),
    };
    let persistent = mode == Mode::Always;
    let mut provider_key = PROVIDER;
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER,
        displayData: display,
        flags: if persistent {
            FWPM_PROVIDER_FLAG_PERSISTENT
        } else {
            0
        },
        ..Default::default()
    };
    // SAFETY: the provider and its name outlive the call.
    let code = unsafe { FwpmProviderAdd0(engine, &provider, ptr::null_mut()) };
    check(code, "adding the provider")?;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        displayData: display,
        providerKey: &mut provider_key,
        flags: if persistent {
            FWPM_SUBLAYER_FLAG_PERSISTENT
        } else {
            0
        },
        // Just below the DNS leak block. A block in either wins regardless.
        weight: u16::MAX - 1,
        ..Default::default()
    };
    // SAFETY: the sublayer and everything it points to outlive the call.
    let code = unsafe { FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut()) };
    check(code, "adding the sublayer")?;

    for (slot, item) in filters.iter().enumerate() {
        let rule = item.rule;
        let mut conditions = Vec::with_capacity(rule.conditions.len());
        let mut held = Vec::with_capacity(rule.conditions.len());
        for condition in &rule.conditions {
            let (built, data) = dnsblock::condition(condition)?;
            conditions.push(built);
            held.push(data);
        }
        let mut rule_name = wide(&format!("quietvpn kill switch: {}", rule.name));
        let mut filter = FWPM_FILTER0 {
            filterKey: filter_key(slot),
            displayData: FWPM_DISPLAY_DATA0 {
                name: rule_name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: match item.lifetime {
                Lifetime::UntilRestart => 0,
                Lifetime::Persistent => FWPM_FILTER_FLAG_PERSISTENT,
                Lifetime::BootTime => FWPM_FILTER_FLAG_BOOTTIME,
            },
            providerKey: &mut provider_key,
            layerKey: match (item.direction, rule.family) {
                (Direction::Out, Family::V4) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                (Direction::Out, Family::V6) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                (Direction::In, Family::V4) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                (Direction::In, Family::V6) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            },
            subLayerKey: SUBLAYER,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = rule.weight;
        filter.action.r#type = if rule.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        // SAFETY: the name, key, conditions and their data are alive.
        let code = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), ptr::null_mut()) };
        check(code, rule.name)?;
        drop(held);
    }
    Ok(())
}

/// Replace whatever we have installed by these filters, with no gap between.
fn install(inputs: &Inputs, mode: Mode) -> Result<()> {
    let rules = plan(inputs);
    let filters = filters(&rules, mode);
    if filters.len() > FILTER_SLOTS {
        return Err("kill switch: too many filters".into());
    }
    Engine::open()?.transaction(|engine| {
        delete_all(engine)?;
        add_all(engine, &filters, mode)
    })?;
    mark(Some(mode));
    Ok(())
}

/// Remove every filter of ours. Needs no network, token or running program.
pub fn remove() -> Result<()> {
    Engine::open()?.transaction(delete_all)?;
    mark(None);
    Ok(())
}

fn mark(mode: Option<Mode>) {
    let Ok(dir) = store::data_dir() else { return };
    let path = dir.join(MARKER);
    let _ = match mode {
        Some(Mode::Always) => std::fs::write(path, "always"),
        Some(Mode::UntilRestart) => std::fs::write(path, "until restart"),
        None => std::fs::remove_file(path),
    };
}

fn marked() -> Option<Mode> {
    let text = std::fs::read_to_string(store::data_dir().ok()?.join(MARKER)).ok()?;
    Some(if text == "always" {
        Mode::Always
    } else {
        Mode::UntilRestart
    })
}

/// The block in place now, if any. A program without the rights to ask Windows
/// goes by the note left when it was installed.
pub fn installed() -> Option<Mode> {
    let Ok(engine) = Engine::open() else {
        return marked();
    };
    let mut sublayer: *mut FWPM_SUBLAYER0 = ptr::null_mut();
    // SAFETY: a valid engine, key and out pointer.
    let code = unsafe { FwpmSubLayerGetByKey0(engine.0, &SUBLAYER, &mut sublayer) };
    if code == FWP_E_SUBLAYER_NOT_FOUND as u32 {
        return None;
    }
    if code != ERROR_SUCCESS {
        return marked();
    }
    // SAFETY: WFP returned a sublayer, freed once after reading it.
    unsafe {
        let persistent = (*sublayer).flags & FWPM_SUBLAYER_FLAG_PERSISTENT != 0;
        FwpmFreeMemory0((&raw mut sublayer).cast());
        Some(if persistent {
            Mode::Always
        } else {
            Mode::UntilRestart
        })
    }
}

// ---- when it is installed -----------------------------------------------------

/// Held while the settings and filters are changed together.
fn lock() -> Result<std::fs::File> {
    if !win::is_elevated() {
        return Err("the kill switch needs an elevated (administrator) shell".into());
    }
    let path = dnsguard::private_dir()?.join(LOCK);
    private::claim(&path, Duration::from_secs(30))?
        .ok_or_else(|| "the kill switch is being changed by another quietvpn process".into())
}

/// The copies of this program that exist: the running one, the one beside it and
/// the installed one.
fn own_exes() -> Result<Vec<PathBuf>> {
    let running = std::env::current_exe().map_err(|e| format!("cannot find our own path: {e}"))?;
    let mut found = vec![running.clone()];
    let folders = [
        running.parent().map(PathBuf::from),
        autostart::install_dir().ok(),
    ];
    for folder in folders.into_iter().flatten() {
        for name in ["quietvpn.exe", "quietvpn-gui.exe"] {
            let path = folder.join(name);
            if path.is_file() && !found.contains(&path) {
                found.push(path);
            }
        }
    }
    Ok(found)
}

fn discover(tunnel: Option<u64>, endpoints: &[Ipv4Addr], settings: &Settings) -> Result<Inputs> {
    let mut read = dnsblock::discover(tunnel.unwrap_or(0))?;
    read.add_resolvers(&net::DNS);
    read.add_resolvers(&settings.custom_dns);
    Ok(Inputs {
        tunnel,
        tailscale_adapter: read.tailscale_adapter,
        tailscale_exe: read.tailscale_exe,
        own_exes: own_exes()?,
        resolvers: read.resolvers,
        endpoints: endpoints.to_vec(),
    })
}

fn mode_of(settings: &Settings) -> Mode {
    if settings.kill_always {
        Mode::Always
    } else {
        Mode::UntilRestart
    }
}

/// For the tunnel process, before it talks to a server: let a block that is
/// wanted, or left from before, pass the new adapter and servers.
pub(crate) fn prepare(tunnel: u64, endpoints: &[Ipv4Addr]) -> Result<()> {
    let _lock = lock()?;
    let settings = settings::load()?;
    if !settings.kill_switch {
        if installed().is_some() {
            remove()?;
        }
    } else if settings.kill_always || installed().is_some() {
        install(
            &discover(Some(tunnel), endpoints, &settings)?,
            mode_of(&settings),
        )?;
    }
    Ok(())
}

/// For the tunnel process, once a connect has succeeded.
pub(crate) fn engage(tunnel: u64, endpoint: Ipv4Addr) -> Result<bool> {
    let _lock = lock()?;
    // Read under the lock, so that `killswitch off` is never undone.
    let settings = settings::load()?;
    if !settings.kill_switch {
        return Ok(false);
    }
    let inputs = discover(Some(tunnel), &[endpoint], &settings)?;
    install(&inputs, mode_of(&settings))?;
    Ok(true)
}

/// Whether the user has asked for the block to outlast a disconnect.
fn outlasts_disconnect(settings: &Settings) -> bool {
    settings.kill_switch && settings.kill_always
}

/// The user disconnected or quit: lift the block unless it is to stay. Returns
/// whether traffic is still blocked.
pub fn disconnected() -> Result<bool> {
    if installed().is_none() {
        return Ok(false);
    }
    let _lock = lock()?;
    if outlasts_disconnect(&settings::load().unwrap_or_default()) {
        return Ok(true);
    }
    remove()?;
    Ok(false)
}

/// The tunnel that is up or reconnecting now: its adapter and server.
fn current_tunnel() -> (bool, Option<u64>, Option<Ipv4Addr>) {
    let state = tunnel::read_state().filter(|_| tunnel::is_running());
    match state {
        Some(s) if matches!(s.phase, Phase::Connected | Phase::Reconnecting) => (
            true,
            dnsblock::adapter_luid(tunnel::ADAPTER_NAME),
            s.endpoint,
        ),
        _ => (false, None, None),
    }
}

/// Change the two settings and bring the filters in line. Returns a note when
/// the change waits for the next connect.
pub fn set(kill_switch: bool, kill_always: bool) -> Result<Option<String>> {
    if kill_always && !kill_switch {
        return Err("\"whenever the VPN is off\" needs \"block if the VPN drops\"".into());
    }
    if !kill_switch {
        off()?;
        return Ok(None);
    }
    let _lock = lock()?;
    let before = settings::load()?;
    let new = Settings {
        kill_switch,
        kill_always,
        ..before
    };
    let (up, adapter, endpoint) = current_tunnel();
    // Without the server's address the block would cut the tunnel itself.
    if up && endpoint.is_none() {
        if !kill_always && installed() == Some(Mode::Always) {
            remove()?;
        }
        settings::save(&new)?;
        return Ok(Some("Takes effect from the next connect.".into()));
    }
    let now = installed();
    if kill_always || up || now == Some(Mode::UntilRestart) {
        if kill_always {
            // Looked up while names still resolve: needed to connect later.
            crate::api::remember_addresses();
        }
        let endpoints: Vec<Ipv4Addr> = endpoint.into_iter().collect();
        install(&discover(adapter, &endpoints, &new)?, mode_of(&new))?;
    } else if now.is_some() {
        remove()?;
    }
    if let Err(e) = settings::save(&new) {
        // A block with no setting behind it would be a surprise.
        let _ = remove();
        return Err(e);
    }
    Ok(None)
}

/// Turn the kill switch off: every filter and both settings. Works with no
/// network, no token and nothing else running.
pub fn off() -> Result<()> {
    if !win::is_elevated() {
        return Err("the kill switch needs an elevated (administrator) shell".into());
    }
    // Better to proceed than to leave the PC blocked because of a lock.
    let _lock = lock().ok();
    // Settings first: a reconnecting tunnel must not put the block back.
    let saved = match settings::load() {
        Ok(s) if !s.kill_switch && !s.kill_always => Ok(()),
        loaded => settings::save(&Settings {
            kill_switch: false,
            kill_always: false,
            ..loaded.unwrap_or_default()
        }),
    };
    remove()?;
    saved
}

#[cfg(test)]
mod tests {
    use super::*;

    const TUNNEL: u64 = 1;
    const TAILSCALE: u64 = 2;
    const WIFI: u64 = 3;
    const OWN: &str = r"C:\app\quietvpn.exe";
    const OWN_GUI: &str = r"C:\Program Files\quietvpn\app\quietvpn-gui.exe";
    const TAILSCALED: &str = r"C:\ts\tailscaled.exe";
    const OTHER: &str = r"C:\Windows\System32\svchost.exe";
    const SERVER: &str = "203.0.113.77";

    fn inputs() -> Inputs {
        Inputs {
            tunnel: Some(TUNNEL),
            tailscale_adapter: Some(TAILSCALE),
            tailscale_exe: Some(TAILSCALED.into()),
            own_exes: vec![OWN.into(), OWN_GUI.into()],
            resolvers: ["192.168.1.1", "203.0.113.9", "103.86.96.100", "fd00::53"]
                .map(|a| a.parse().unwrap())
                .to_vec(),
            endpoints: vec![SERVER.parse().unwrap()],
        }
    }

    #[derive(Debug, Clone, Copy)]
    struct Flow {
        interface: u64,
        app: &'static str,
        protocol: u8,
        local_port: u16,
        remote: &'static str,
        remote_port: u16,
        loopback: bool,
    }

    fn flow(remote: &'static str, remote_port: u16) -> Flow {
        Flow {
            interface: WIFI,
            app: OTHER,
            protocol: TCP,
            local_port: 50000,
            remote,
            remote_port,
            loopback: false,
        }
    }

    fn in_net(address: IpAddr, net: IpAddr, prefix: u8) -> bool {
        let bits = |a: IpAddr| match a {
            IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
            IpAddr::V6(a) => u128::from(a),
        };
        let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
        address.is_ipv4() == net.is_ipv4() && bits(address) & mask == bits(net) & mask
    }

    fn matches(condition: &Condition, flow: &Flow) -> bool {
        use Condition::*;
        match condition {
            Protocol(p) => *p == flow.protocol,
            LocalPort(p) => *p == flow.local_port,
            RemotePort(p) => *p == flow.remote_port,
            Remote(net, prefix) => in_net(flow.remote.parse().unwrap(), *net, *prefix),
            Interface(luid) => *luid == flow.interface,
            App(path) => path == std::path::Path::new(flow.app),
            Loopback => flow.loopback,
        }
    }

    /// WFP's matching: same field is OR, different fields are AND, and the
    /// heaviest matching filter of the sublayer decides.
    fn verdict(filters: &[Filter], direction: Direction, boot: bool, flow: &Flow) -> bool {
        let family = if flow.remote.contains(':') {
            Family::V6
        } else {
            Family::V4
        };
        let same =
            |a: &Condition, b: &Condition| std::mem::discriminant(a) == std::mem::discriminant(b);
        let decides: Vec<&Rule> = filters
            .iter()
            .filter(|f| f.direction == direction && (f.lifetime == Lifetime::BootTime) == boot)
            .map(|f| f.rule)
            .filter(|r| r.family == family)
            .filter(|r| {
                r.conditions.iter().all(|c| {
                    r.conditions
                        .iter()
                        .any(|other| same(c, other) && matches(other, flow))
                })
            })
            .collect();
        let top = decides.iter().map(|r| r.weight).max();
        let top = top.expect("block everything always matches");
        let mut at_top = decides.iter().filter(|r| r.weight == top);
        let first = at_top.next().unwrap().permit;
        assert!(at_top.all(|r| r.permit == first), "order would decide");
        first
    }

    /// The verdict for `flow` in every mode and direction, which must agree.
    fn allowed_with(inputs: &Inputs, flow: &Flow) -> bool {
        let rules = plan(inputs);
        let mut seen = Vec::new();
        for mode in [Mode::UntilRestart, Mode::Always] {
            let list = filters(&rules, mode);
            for direction in [Direction::Out, Direction::In] {
                seen.push(verdict(&list, direction, false, flow));
            }
        }
        assert!(seen.iter().all(|v| *v == seen[0]), "{flow:?}: {seen:?}");
        seen[0]
    }

    fn allowed(flow: &Flow) -> bool {
        allowed_with(&inputs(), flow)
    }

    const ANYWHERE: [&str; 6] = [
        "1.1.1.1",
        "192.168.1.1",
        "192.168.1.200",
        "10.0.0.7",
        "2001:db8::1",
        "fe80::1",
    ];

    #[test]
    fn tailscale_is_always_permitted() {
        for remote in ANYWHERE {
            for port in [22, 53, 443, 853, 41641] {
                for protocol in [TCP, UDP] {
                    let program = Flow {
                        app: TAILSCALED,
                        protocol,
                        ..flow(remote, port)
                    };
                    assert!(allowed(&program), "{program:?}");
                    let adapter = Flow {
                        interface: TAILSCALE,
                        protocol,
                        ..flow(remote, port)
                    };
                    assert!(allowed(&adapter), "{adapter:?}");
                }
            }
        }
        for remote in [
            "100.100.20.30",
            "100.100.100.100",
            "100.127.255.254",
            "fd7a:115c:a1e0::1",
        ] {
            for port in [22, 53, 3389] {
                assert!(allowed(&flow(remote, port)), "{remote}:{port}");
            }
        }
        // Still so if Tailscale's adapter is down when the block goes in.
        let down = Inputs {
            tailscale_adapter: None,
            ..inputs()
        };
        assert!(allowed_with(&down, &flow("100.100.20.30", 22)));
    }

    #[test]
    fn loopback_and_our_programs_are_always_permitted() {
        for remote in ANYWHERE {
            for port in [53, 443, 853] {
                for app in [OWN, OWN_GUI] {
                    assert!(
                        allowed(&Flow {
                            app,
                            ..flow(remote, port)
                        }),
                        "{app} {remote}:{port}"
                    );
                }
            }
        }
        for remote in ["127.0.0.1", "::1"] {
            for port in [53, 80] {
                let local = Flow {
                    loopback: true,
                    ..flow(remote, port)
                };
                assert!(allowed(&local));
            }
        }
    }

    #[test]
    fn dns_outside_the_tunnel_is_never_permitted() {
        let lan_and_beyond = [
            "1.1.1.1",
            "103.86.96.100",
            "192.168.1.1",
            "192.168.9.9",
            "10.1.1.1",
            "172.20.0.1",
            "224.0.0.251",
            "255.255.255.255",
            "2001:db8::1",
            "fe80::1",
            "fd00::53",
            "ff02::c",
        ];
        for remote in lan_and_beyond {
            for port in DNS_PORTS {
                for protocol in [TCP, UDP] {
                    let query = Flow {
                        protocol,
                        ..flow(remote, port)
                    };
                    assert!(!allowed(&query), "{query:?}");
                }
            }
        }
    }

    #[test]
    fn configured_resolvers_are_closed_on_every_port() {
        for remote in ["192.168.1.1", "203.0.113.9", "103.86.96.100", "fd00::53"] {
            for port in [80, 443, 5353] {
                for protocol in [TCP, UDP] {
                    let query = Flow {
                        protocol,
                        ..flow(remote, port)
                    };
                    assert!(!allowed(&query), "{query:?}");
                }
            }
        }
    }

    #[test]
    fn the_internet_is_blocked_and_the_local_network_is_not() {
        for remote in ["1.1.1.1", "8.8.4.4", "172.32.0.1", "2001:db8::1", "ff02::1"] {
            assert!(!allowed(&flow(remote, 443)), "{remote}");
        }
        for remote in [
            "10.0.0.7",
            "172.16.4.4",
            "192.168.1.200",
            "239.255.255.250",
            "255.255.255.255",
            "fe80::1",
            "fd12::9",
            "ff05::c",
        ] {
            assert!(allowed(&flow(remote, 445)), "{remote}");
        }
        // Another program on the server's address is not the tunnel.
        assert!(!allowed(&flow(SERVER, 443)));
    }

    #[test]
    fn the_tunnel_and_what_keeps_the_link_are_permitted() {
        let inside = Flow {
            interface: TUNNEL,
            ..flow("103.86.96.100", 53)
        };
        assert!(allowed(&inside));
        let wireguard = Flow {
            app: "System",
            protocol: UDP,
            ..flow(SERVER, tunnel::PORT)
        };
        assert!(allowed(&wireguard));
        for (local, remote, port) in [
            (68, "192.168.1.1", 67),
            (68, "255.255.255.255", 67),
            (546, "ff02::1:2", 547),
        ] {
            let dhcp = Flow {
                protocol: UDP,
                local_port: local,
                ..flow(remote, port)
            };
            assert!(allowed(&dhcp), "{dhcp:?}");
        }
        for kind in 133..=137 {
            let discovery = Flow {
                protocol: ICMP_V6,
                local_port: kind,
                ..flow("ff02::1:ff00:1", 0)
            };
            assert!(allowed(&discovery), "type {kind}");
        }
        let echo = Flow {
            protocol: ICMP_V6,
            local_port: 128,
            ..flow("2001:db8::1", 0)
        };
        assert!(!allowed(&echo));
        // Without a tunnel adapter nothing is let through in its name.
        let none = Inputs {
            tunnel: None,
            endpoints: Vec::new(),
            ..inputs()
        };
        assert!(!allowed_with(&none, &inside));
        assert!(!allowed_with(&none, &wireguard));
    }

    #[test]
    fn with_nothing_optional_the_block_still_holds() {
        let bare = Inputs {
            tunnel: None,
            tailscale_adapter: None,
            tailscale_exe: None,
            own_exes: Vec::new(),
            resolvers: Vec::new(),
            endpoints: Vec::new(),
        };
        assert!(!allowed_with(&bare, &flow("1.1.1.1", 443)));
        assert!(allowed_with(&bare, &flow("192.168.1.200", 443)));
        assert!(!allowed_with(&bare, &flow("192.168.1.200", 53)));
    }

    #[test]
    fn only_always_survives_a_restart_and_it_covers_boot() {
        let rules = plan(&inputs());
        let temporary = filters(&rules, Mode::UntilRestart);
        assert!(
            temporary
                .iter()
                .all(|f| f.lifetime == Lifetime::UntilRestart)
        );
        assert_eq!(temporary.len(), rules.len() * 2);

        let always = filters(&rules, Mode::Always);
        assert!(always.iter().all(|f| f.lifetime != Lifetime::UntilRestart));
        for f in &always {
            if f.lifetime == Lifetime::BootTime {
                assert!(
                    f.rule
                        .conditions
                        .iter()
                        .all(|c| !matches!(c, Condition::App(_) | Condition::Interface(_)))
                );
            }
        }
        for direction in [Direction::Out, Direction::In] {
            let at_boot = |f| verdict(&always, direction, true, &f);
            assert!(!at_boot(flow("1.1.1.1", 443)));
            assert!(!at_boot(flow("192.168.1.200", 53)));
            assert!(at_boot(flow("100.100.20.30", 22)));
            assert!(at_boot(Flow {
                loopback: true,
                ..flow("127.0.0.1", 80)
            }));
        }
    }

    #[test]
    fn every_filter_has_a_slot_with_a_fixed_key() {
        let many = Inputs {
            resolvers: (0..40).map(|n| IpAddr::from([192, 0, 2, n])).collect(),
            ..inputs()
        };
        assert!(filters(&plan(&many), Mode::Always).len() <= FILTER_SLOTS);
        // The same numbers are in scripts/failsafe.ps1.
        let script = include_str!("../scripts/failsafe.ps1");
        for text in [
            "9a4e6c21-5d83-4b7a-b1f4-2c6e8d0a3f57",
            "2b7d91e4-0c5f-4a36-8e19-f3a2c4b6d801",
            "3c9e2a10-7b41-4f0a-9d2e-",
        ] {
            assert!(script.contains(text), "{text}");
        }
        let key = filter_key(FILTER_SLOTS - 1);
        assert_eq!(key.data1, 0x3c9e_2a10);
        assert_eq!(key.data4[6..], [0x01, 0xff]);
    }

    /// Builds what would be handed to Windows. Adds nothing.
    #[test]
    fn conditions_can_be_built() {
        let mut inputs = inputs();
        inputs.tailscale_exe = None;
        inputs.own_exes = vec![std::env::current_exe().unwrap()];
        for rule in plan(&inputs) {
            for condition in &rule.conditions {
                dnsblock::condition(condition).unwrap();
            }
        }
    }

    #[test]
    fn what_disconnect_leaves() {
        let settings = |kill_switch, kill_always| Settings {
            kill_switch,
            kill_always,
            ..Settings::default()
        };
        assert!(!outlasts_disconnect(&settings(false, false)));
        assert!(!outlasts_disconnect(&settings(true, false)));
        // A hand edit of the second alone does nothing.
        assert!(!outlasts_disconnect(&settings(false, true)));
        assert!(outlasts_disconnect(&settings(true, true)));
    }
}
