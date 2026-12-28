//! The DNS leak block: while connected, no DNS leaves
//! this PC except through the tunnel.
//!
//! The filters live in a dynamic WFP session owned by the tunnel process, so
//! Windows removes them when [`Block`] is dropped or the process dies. Nothing
//! is persistent or boot-time.
//!
//! [`plan`] decides what to filter and is plain data; [`install`] hands it to
//! Windows.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceAliasToLuid, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
    GAA_FLAG_SKIP_UNICAST, GetAdaptersAddresses, IP_ADAPTER_ADDRESSES_LH,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey,
    RegEnumKeyExW, RegGetValueW, RegOpenKeyExW,
};
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows_sys::core::GUID;

use crate::Result;
use crate::win::wide;

const TCP: u8 = 6;
const UDP: u8 = 17;
const DNS_PORTS: [u16; 2] = [53, 853];
/// Our sublayer. Within it the heaviest matching filter wins.
const SUBLAYER: GUID = GUID::from_u128(0x6f1d2b7a_93c4_4e51_a0d8_5b7e2c9f4a13);
const PERMIT_WEIGHT: u8 = 15;
const BLOCK_WEIGHT: u8 = 1;
const TAILSCALE_ALIAS: &str = "Tailscale";
const TAILSCALE_SERVICE: &str = r"SYSTEM\CurrentControlSet\Services\Tailscale";
/// Where Windows keeps NRPT rules: set locally, and set by group policy.
const NRPT_KEYS: [&str; 2] = [
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig",
];

/// What the filters are built from, all read at connect time.
#[derive(Debug, Clone)]
pub struct Inputs {
    pub tunnel: u64,
    pub tailscale_adapter: Option<u64>,
    pub tailscale_exe: Option<PathBuf>,
    pub own_exe: PathBuf,
    /// Adapter DNS servers and NRPT name servers.
    pub resolvers: Vec<IpAddr>,
}

impl Inputs {
    /// Resolvers we are about to use, blocked outside the tunnel like the rest.
    pub fn add_resolvers(&mut self, resolvers: &[Ipv4Addr]) {
        self.resolvers
            .extend(resolvers.iter().map(|&a| IpAddr::V4(a)));
        self.resolvers.sort();
        self.resolvers.dedup();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

/// One condition. Conditions on the same field are alternatives; conditions on
/// different fields must all hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    Protocol(u8),
    LocalPort(u16),
    RemotePort(u16),
    Remote(IpAddr, u8),
    Interface(u64),
    App(PathBuf),
    Loopback,
}

#[derive(Debug, Clone)]
pub struct Rule {
    pub name: &'static str,
    pub permit: bool,
    pub family: Family,
    pub conditions: Vec<Condition>,
}

fn is_family(address: IpAddr, family: Family) -> bool {
    address.is_ipv4() == (family == Family::V4)
}

/// The full filter set. Permits outrank blocks.
pub fn plan(inputs: &Inputs) -> Vec<Rule> {
    use Condition::*;
    let mut rules = Vec::new();
    for family in [Family::V4, Family::V6] {
        let mut add = |name, permit, conditions| {
            rules.push(Rule {
                name,
                permit,
                family,
                conditions,
            })
        };
        add("permit tunnel", true, vec![Interface(inputs.tunnel)]);
        add(
            "permit this program",
            true,
            vec![App(inputs.own_exe.clone())],
        );
        if let Some(exe) = &inputs.tailscale_exe {
            add("permit Tailscale service", true, vec![App(exe.clone())]);
        }
        if let Some(luid) = inputs.tailscale_adapter {
            add("permit Tailscale adapter", true, vec![Interface(luid)]);
        }
        add("permit loopback", true, vec![Loopback]);
        let (tailnet, dhcp_client, dhcp_server) = match family {
            Family::V4 => (Remote(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10), 68, 67),
            Family::V6 => (
                Remote(
                    IpAddr::V6(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0)),
                    48,
                ),
                546,
                547,
            ),
        };
        add("permit tailnet", true, vec![tailnet]);
        add(
            "permit DHCP",
            true,
            vec![
                Protocol(UDP),
                LocalPort(dhcp_client),
                RemotePort(dhcp_server),
            ],
        );

        let mut ports = vec![Protocol(UDP), Protocol(TCP)];
        ports.extend(DNS_PORTS.map(RemotePort));
        add("block DNS ports", false, ports);

        // Encrypted DNS hides among other ports, so the resolvers are blocked
        // outright. With no address of this family there must be no rule: the
        // protocol conditions alone would block everything.
        let prefix = if family == Family::V4 { 32 } else { 128 };
        let resolvers: Vec<Condition> = inputs
            .resolvers
            .iter()
            .filter(|a| is_family(**a, family))
            .map(|a| Remote(*a, prefix))
            .collect();
        if !resolvers.is_empty() {
            let mut conditions = vec![Protocol(UDP), Protocol(TCP)];
            conditions.extend(resolvers);
            add("block configured resolvers", false, conditions);
        }
    }
    rules
}

/// Reads the resolvers, Tailscale's program and adapter, and our own path.
/// Changes nothing.
pub fn discover(tunnel: u64) -> Result<Inputs> {
    let mut resolvers = adapter_resolvers()?;
    for key in NRPT_KEYS {
        resolvers.extend(nrpt_resolvers(key)?);
    }
    resolvers.retain(|a| !a.is_loopback() && !a.is_unspecified());
    resolvers.sort();
    resolvers.dedup();
    Ok(Inputs {
        tunnel,
        tailscale_adapter: adapter_luid(TAILSCALE_ALIAS),
        tailscale_exe: tailscale_exe()?,
        own_exe: std::env::current_exe().map_err(|e| format!("cannot find our own path: {e}"))?,
        resolvers,
    })
}

pub(crate) fn adapter_luid(alias: &str) -> Option<u64> {
    let alias = wide(alias);
    let mut luid = NET_LUID_LH::default();
    // SAFETY: a terminated string and a valid out pointer.
    unsafe {
        (ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut luid) == ERROR_SUCCESS)
            .then_some(luid.Value)
    }
}

/// The DNS servers of every adapter. Down adapters count: they can come up.
fn adapter_resolvers() -> Result<Vec<IpAddr>> {
    let flags = GAA_FLAG_SKIP_UNICAST | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut size = 32 * 1024u32;
    for _ in 0..4 {
        // u64 keeps the buffer aligned for the structures written into it.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let first = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: the buffer holds at least `size` bytes.
        let code = unsafe {
            GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, ptr::null(), first, &mut size)
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if code != ERROR_SUCCESS {
            return Err(format!("cannot list adapter DNS servers (error {code})"));
        }
        let mut found = Vec::new();
        let mut adapter = first;
        // SAFETY: Windows built both linked lists inside `buffer`, and each
        // address family says which structure the pointer refers to.
        unsafe {
            while !adapter.is_null() {
                let mut server = (*adapter).FirstDnsServerAddress;
                while !server.is_null() {
                    let address = (*server).Address.lpSockaddr;
                    if !address.is_null() {
                        match (*address).sa_family {
                            AF_INET => {
                                let v4 = ptr::read_unaligned(address.cast::<SOCKADDR_IN>());
                                let bytes = v4.sin_addr.S_un.S_addr.to_ne_bytes();
                                found.push(IpAddr::from(bytes));
                            }
                            AF_INET6 => {
                                let v6 = ptr::read_unaligned(address.cast::<SOCKADDR_IN6>());
                                found.push(IpAddr::from(v6.sin6_addr.u.Byte));
                            }
                            _ => {}
                        }
                    }
                    server = (*server).Next;
                }
                adapter = (*adapter).Next;
            }
        }
        return Ok(found);
    }
    Err("cannot list adapter DNS servers: the list kept changing".into())
}

/// An open registry key, closed on drop.
struct Key(HKEY);

impl Key {
    /// `Ok(None)` if the key does not exist.
    fn open(path: &str) -> Result<Option<Key>> {
        let name = wide(path);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: a terminated string and a valid out pointer.
        let code =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, KEY_READ, &mut key) };
        match code {
            ERROR_SUCCESS => Ok(Some(Key(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(format!(r"cannot read HKLM\{path} (error {code})")),
        }
    }

    fn subkeys(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for index in 0.. {
            let mut name = [0u16; 256];
            let mut length = name.len() as u32;
            // SAFETY: `length` is the size of `name`; unused outputs are null.
            let code = unsafe {
                RegEnumKeyExW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut length,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            match code {
                ERROR_SUCCESS => names.push(String::from_utf16_lossy(&name[..length as usize])),
                ERROR_NO_MORE_ITEMS => break,
                code => return Err(format!("cannot list registry keys (error {code})")),
            }
        }
        Ok(names)
    }

    /// A string value, unexpanded variables expanded. `Ok(None)` if absent.
    fn string(&self, value: &str) -> Result<Option<String>> {
        let value_name = wide(value);
        let mut buffer = vec![0u16; 4096];
        let mut size = (buffer.len() * 2) as u32;
        // SAFETY: `size` is the buffer's size in bytes.
        let code = unsafe {
            RegGetValueW(
                self.0,
                ptr::null(),
                value_name.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &mut size,
            )
        };
        match code {
            ERROR_SUCCESS => {
                let text = &buffer[..size as usize / 2];
                let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
                Ok(Some(String::from_utf16_lossy(&text[..end])))
            }
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(format!("cannot read registry value {value} (error {code})")),
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by us.
        unsafe { RegCloseKey(self.0) };
    }
}

fn nrpt_resolvers(path: &str) -> Result<Vec<IpAddr>> {
    let Some(key) = Key::open(path)? else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for rule in key.subkeys()? {
        if let Some(rule) = Key::open(&format!(r"{path}\{rule}"))?
            && let Some(servers) = rule.string("GenericDNSServers")?
        {
            found.extend(parse_servers(&servers));
        }
    }
    Ok(found)
}

fn parse_servers(list: &str) -> Vec<IpAddr> {
    list.split([';', ',', ' '])
        .filter_map(|s| s.trim().parse().ok())
        .collect()
}

/// The program in a service's command line, without its arguments.
fn program_of(command: &str) -> Option<PathBuf> {
    let command = command.trim();
    let program = match command.strip_prefix('"') {
        Some(rest) => rest.split_once('"')?.0,
        None => {
            let end = command.to_ascii_lowercase().find(".exe")? + ".exe".len();
            &command[..end]
        }
    };
    (!program.is_empty()).then(|| PathBuf::from(program))
}

/// The Tailscale service's program. `Ok(None)` only if there is no such service:
/// if there is one and we cannot exempt it, blocking could cut remote access.
fn tailscale_exe() -> Result<Option<PathBuf>> {
    let Some(key) = Key::open(TAILSCALE_SERVICE)? else {
        return Ok(None);
    };
    key.string("ImagePath")?
        .as_deref()
        .and_then(program_of)
        .filter(|p| p.is_file())
        .map(Some)
        .ok_or_else(|| "cannot find the Tailscale service program to exempt it".into())
}

/// The installed filters. Dropping this removes them.
pub struct Block(HANDLE);

impl Drop for Block {
    fn drop(&mut self) {
        // SAFETY: our own engine handle. Closing a dynamic session removes
        // everything added in it.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn check(code: u32, what: &str) -> Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(format!(
            "cannot block DNS leaks: {what} failed (error {code:#x})"
        ))
    }
}

/// The identifier WFP uses for a program.
pub struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    pub fn of(path: &Path) -> Result<AppId> {
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut blob = ptr::null_mut();
        // SAFETY: a terminated path and a valid out pointer.
        let code = unsafe { FwpmGetAppIdFromFileName0(name.as_ptr(), &mut blob) };
        if code != ERROR_SUCCESS {
            return Err(format!(
                "cannot identify {} for the filters (error {code:#x})",
                path.display()
            ));
        }
        Ok(AppId(blob))
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        // SAFETY: WFP allocated the blob and it is freed once.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

/// Data a condition points to, kept alive until the filter has been added.
#[expect(dead_code, reason = "held only so the pointers stay valid")]
pub(crate) enum Held {
    V4(Box<FWP_V4_ADDR_AND_MASK>),
    V6(Box<FWP_V6_ADDR_AND_MASK>),
    Luid(Box<u64>),
    App(AppId),
    Nothing,
}

pub(crate) fn condition(condition: &Condition) -> Result<(FWPM_FILTER_CONDITION0, Held)> {
    let mut built = FWPM_FILTER_CONDITION0 {
        matchType: FWP_MATCH_EQUAL,
        ..Default::default()
    };
    let value = &mut built.conditionValue;
    let held = match condition {
        Condition::Protocol(protocol) => {
            built.fieldKey = FWPM_CONDITION_IP_PROTOCOL;
            value.r#type = FWP_UINT8;
            value.Anonymous.uint8 = *protocol;
            Held::Nothing
        }
        Condition::LocalPort(port) => {
            built.fieldKey = FWPM_CONDITION_IP_LOCAL_PORT;
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = *port;
            Held::Nothing
        }
        Condition::RemotePort(port) => {
            built.fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
            value.r#type = FWP_UINT16;
            value.Anonymous.uint16 = *port;
            Held::Nothing
        }
        Condition::Remote(IpAddr::V4(address), prefix) => {
            built.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            let mut data = Box::new(FWP_V4_ADDR_AND_MASK {
                // Host byte order.
                addr: u32::from(*address),
                mask: u32::MAX.checked_shl(32 - u32::from(*prefix)).unwrap_or(0),
            });
            value.r#type = FWP_V4_ADDR_MASK;
            value.Anonymous.v4AddrMask = &mut *data;
            Held::V4(data)
        }
        Condition::Remote(IpAddr::V6(address), prefix) => {
            built.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
            let mut data = Box::new(FWP_V6_ADDR_AND_MASK {
                addr: address.octets(),
                prefixLength: *prefix,
            });
            value.r#type = FWP_V6_ADDR_MASK;
            value.Anonymous.v6AddrMask = &mut *data;
            Held::V6(data)
        }
        Condition::Interface(luid) => {
            built.fieldKey = FWPM_CONDITION_IP_LOCAL_INTERFACE;
            let mut data = Box::new(*luid);
            value.r#type = FWP_UINT64;
            value.Anonymous.uint64 = &mut *data;
            Held::Luid(data)
        }
        Condition::App(path) => {
            built.fieldKey = FWPM_CONDITION_ALE_APP_ID;
            let id = AppId::of(path)?;
            value.r#type = FWP_BYTE_BLOB_TYPE;
            value.Anonymous.byteBlob = id.0;
            Held::App(id)
        }
        Condition::Loopback => {
            built.fieldKey = FWPM_CONDITION_FLAGS;
            built.matchType = FWP_MATCH_FLAGS_ALL_SET;
            value.r#type = FWP_UINT32;
            value.Anonymous.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
            Held::Nothing
        }
    };
    Ok((built, held))
}

/// Adds every rule in one transaction. On any failure nothing stays behind.
pub fn install(rules: &[Rule]) -> Result<Block> {
    let mut name = wide("quietvpn DNS leak block");
    let display = FWPM_DISPLAY_DATA0 {
        name: name.as_mut_ptr(),
        description: ptr::null_mut(),
    };
    let session = FWPM_SESSION0 {
        displayData: display,
        flags: FWPM_SESSION_FLAG_DYNAMIC,
        ..Default::default()
    };
    let mut engine: HANDLE = ptr::null_mut();
    // SAFETY: the session and its name outlive the call.
    let code = unsafe {
        FwpmEngineOpen0(
            ptr::null(),
            RPC_C_AUTHN_WINNT,
            ptr::null(),
            &session,
            &mut engine,
        )
    };
    check(code, "opening the filter engine")?;
    // From here any early return closes the session, which also aborts the
    // transaction.
    let block = Block(engine);

    // SAFETY: a valid engine handle.
    check(unsafe { FwpmTransactionBegin0(engine, 0) }, "starting")?;
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER,
        displayData: display,
        weight: u16::MAX,
        ..Default::default()
    };
    // SAFETY: the sublayer and its name outlive the call.
    let code = unsafe { FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut()) };
    check(code, "adding the sublayer")?;

    for rule in rules {
        let mut conditions = Vec::with_capacity(rule.conditions.len());
        let mut held = Vec::with_capacity(rule.conditions.len());
        for item in &rule.conditions {
            let (built, data) = condition(item)?;
            conditions.push(built);
            held.push(data);
        }
        let mut rule_name = wide(&format!("quietvpn: {}", rule.name));
        let mut filter = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: rule_name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            layerKey: match rule.family {
                Family::V4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                Family::V6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            },
            subLayerKey: SUBLAYER,
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            ..Default::default()
        };
        filter.weight.r#type = FWP_UINT8;
        filter.weight.Anonymous.uint8 = if rule.permit {
            PERMIT_WEIGHT
        } else {
            BLOCK_WEIGHT
        };
        filter.action.r#type = if rule.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        // SAFETY: the name, conditions and the data they point to are alive.
        let code = unsafe { FwpmFilterAdd0(engine, &filter, ptr::null_mut(), ptr::null_mut()) };
        check(code, rule.name)?;
        drop(held);
    }

    // SAFETY: a valid engine handle with an open transaction.
    check(unsafe { FwpmTransactionCommit0(engine) }, "committing")?;
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One outbound connection, as the connect layer sees it.
    struct Flow {
        interface: u64,
        app: &'static str,
        protocol: u8,
        local_port: u16,
        remote: &'static str,
        remote_port: u16,
        loopback: bool,
    }

    const TUNNEL: u64 = 1;
    const TAILSCALE: u64 = 2;
    const WIFI: u64 = 3;
    const OWN: &str = r"C:\app\quietvpn.exe";
    const TAILSCALED: &str = r"C:\ts\tailscaled.exe";
    const SVCHOST: &str = r"C:\Windows\System32\svchost.exe";

    fn inputs() -> Inputs {
        Inputs {
            tunnel: TUNNEL,
            tailscale_adapter: Some(TAILSCALE),
            tailscale_exe: Some(TAILSCALED.into()),
            own_exe: OWN.into(),
            resolvers: ["192.168.1.1", "203.0.113.9", "2001:db8::53"]
                .map(|a| a.parse().unwrap())
                .to_vec(),
        }
    }

    fn flow(remote: &'static str, remote_port: u16) -> Flow {
        Flow {
            interface: WIFI,
            app: SVCHOST,
            protocol: UDP,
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

    /// WFP's matching: same field is OR, different fields are AND, and the
    /// heaviest matching filter of the sublayer decides.
    fn allowed(rules: &[Rule], flow: &Flow) -> bool {
        use Condition::*;
        let remote: IpAddr = flow.remote.parse().unwrap();
        let matches = |c: &Condition| match c {
            Protocol(p) => *p == flow.protocol,
            LocalPort(p) => *p == flow.local_port,
            RemotePort(p) => *p == flow.remote_port,
            Remote(net, prefix) => in_net(remote, *net, *prefix),
            Interface(luid) => *luid == flow.interface,
            App(path) => path == std::path::Path::new(flow.app),
            Loopback => flow.loopback,
        };
        let same_field =
            |a: &Condition, b: &Condition| std::mem::discriminant(a) == std::mem::discriminant(b);
        let hit: Vec<&Rule> = rules
            .iter()
            .filter(|r| is_family(remote, r.family))
            .filter(|r| {
                r.conditions.iter().all(|c| {
                    r.conditions
                        .iter()
                        .any(|other| same_field(c, other) && matches(other))
                })
            })
            .collect();
        hit.iter().any(|r| r.permit) || hit.is_empty()
    }

    #[test]
    fn blocks_dns_outside_the_tunnel() {
        let rules = plan(&inputs());
        for remote in ["1.1.1.1", "192.168.1.1", "2001:db8::1"] {
            for port in DNS_PORTS {
                for protocol in [UDP, TCP] {
                    let query = Flow {
                        protocol,
                        ..flow(remote, port)
                    };
                    assert!(!allowed(&rules, &query), "{remote}:{port}/{protocol}");
                }
            }
        }
    }

    #[test]
    fn blocks_encrypted_dns_to_configured_resolvers_on_any_port() {
        let rules = plan(&inputs());
        for remote in ["203.0.113.9", "2001:db8::53"] {
            for protocol in [UDP, TCP] {
                let doh = Flow {
                    protocol,
                    ..flow(remote, 443)
                };
                assert!(!allowed(&rules, &doh));
            }
        }
        assert!(allowed(&rules, &flow("203.0.113.10", 443)));
    }

    #[test]
    fn permits_what_the_spec_exempts() {
        let rules = plan(&inputs());
        let exempt = [
            Flow {
                interface: TUNNEL,
                ..flow("203.0.113.9", 443)
            },
            Flow {
                interface: TUNNEL,
                ..flow("103.86.96.100", 53)
            },
            Flow {
                interface: TAILSCALE,
                ..flow("10.9.9.9", 53)
            },
            Flow {
                app: TAILSCALED,
                ..flow("203.0.113.9", 443)
            },
            Flow {
                app: OWN,
                ..flow("203.0.113.9", 443)
            },
            Flow {
                loopback: true,
                ..flow("127.0.0.1", 53)
            },
            Flow {
                local_port: 68,
                ..flow("192.168.1.1", 67)
            },
            Flow {
                local_port: 546,
                ..flow("2001:db8::53", 547)
            },
            flow("100.100.100.100", 53),
            flow("fd7a:115c:a1e0::53", 53),
        ];
        for item in exempt {
            assert!(
                allowed(&rules, &item),
                "{}:{}",
                item.remote,
                item.remote_port
            );
        }
        // ICMP to a resolver is not DNS (and IPv6 neighbour discovery is ICMP).
        let ping = Flow {
            protocol: 1,
            ..flow("192.168.1.1", 0)
        };
        assert!(allowed(&rules, &ping));
    }

    #[test]
    fn without_resolvers_only_the_dns_ports_are_blocked() {
        let rules = plan(&Inputs {
            resolvers: Vec::new(),
            ..inputs()
        });
        for remote in ["203.0.113.9", "2001:db8::53"] {
            assert!(allowed(&rules, &flow(remote, 443)));
            assert!(!allowed(&rules, &flow(remote, 53)));
        }
    }

    #[test]
    fn chosen_resolvers_are_blocked_outside_the_tunnel_on_any_port() {
        let mut inputs = inputs();
        inputs.add_resolvers(&[Ipv4Addr::new(9, 9, 9, 9)]);
        let rules = plan(&inputs);
        assert!(!allowed(&rules, &flow("9.9.9.9", 443)));
        let inside = Flow {
            interface: TUNNEL,
            ..flow("9.9.9.9", 443)
        };
        assert!(allowed(&rules, &inside));
        // The machine's own resolver stays blocked when another is chosen.
        assert!(!allowed(&rules, &flow("203.0.113.9", 443)));
    }

    #[test]
    fn reads_server_lists_and_service_commands() {
        assert_eq!(parse_servers("1.1.1.1; 2001:db8::1;junk").len(), 2);
        let program = |c| program_of(c).unwrap().display().to_string();
        assert_eq!(program(r#""C:\a b\t.exe" --x"#), r"C:\a b\t.exe");
        assert_eq!(program(r"C:\a b\t.EXE /service"), r"C:\a b\t.EXE");
        assert!(program_of("").is_none());
    }
}
