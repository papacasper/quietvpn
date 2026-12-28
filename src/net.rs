//! Addresses, routes and DNS for the tunnel adapter. Only that adapter is ever
//! changed, and nothing here is persistent: it all goes when the adapter does.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, IpDadStatePreferred, SOCKADDR_INET,
};

use crate::Result;
use crate::win::{system32, wide};

/// The tunnel adapter's address, gateway and DNS.
pub const ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 2);
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 5, 0, 1);
/// A /30 holds exactly the address and gateway.
pub const PREFIX: u8 = 30;
pub const DNS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(103, 86, 96, 100),
    Ipv4Addr::new(103, 86, 99, 100),
];
const METRIC: u32 = 5;
const MTU: u32 = 1420;

/// Two /1 routes beat the physical default route without replacing it. Software
/// that looks for "the default route" (Tailscale, to bind its own sockets) still
/// finds the physical adapter, and every more specific route still wins.
pub const V4_HALVES: [Ipv4Addr; 2] = [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)];

/// IPv6 has no tunnel, so global IPv6 is pointed at the adapter, where it is dropped.
const V6_ADDRESS: Ipv6Addr = Ipv6Addr::new(0xfd71, 0x7569, 0x6574, 0, 0, 0, 0, 2);
const V6_HALVES: [Ipv6Addr; 2] = [
    Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
    Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
];

fn check(what: &str, code: u32) -> Result<()> {
    if code == NO_ERROR {
        return Ok(());
    }
    let error = std::io::Error::from_raw_os_error(code as i32);
    Err(format!("{what}: {error}"))
}

fn sockaddr4(ip: Ipv4Addr) -> SOCKADDR_INET {
    // SAFETY: plain data, valid when zeroed.
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    s.Ipv4.sin_family = AF_INET;
    s.Ipv4.sin_addr = IN_ADDR::default();
    s.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    s
}

fn sockaddr6(ip: Ipv6Addr) -> SOCKADDR_INET {
    // SAFETY: plain data, valid when zeroed.
    let mut s: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    s.Ipv6.sin6_family = AF_INET6;
    // SAFETY: `IN6_ADDR` is 16 bytes in network order.
    s.Ipv6.sin6_addr = unsafe { std::mem::transmute::<[u8; 16], IN6_ADDR>(ip.octets()) };
    s
}

/// Whether an interface is operationally up. A dormant adapter keeps its
/// addresses but carries no traffic. If Windows cannot say, assume it is up.
fn is_up(luid: NET_LUID_LH) -> bool {
    // SAFETY: the row is plain data, identified by its LUID and filled by the call.
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = luid;
        GetIfEntry2(&mut row) != NO_ERROR || row.OperStatus == IfOperStatusUp
    }
}

/// All IPv4 addresses, each with the interface that holds it.
fn ipv4_addresses() -> Result<Vec<(NET_LUID_LH, Ipv4Addr)>> {
    let mut table: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: on success the table holds `NumEntries` rows and is freed below.
    unsafe {
        check(
            "listing addresses",
            GetUnicastIpAddressTable(AF_INET, &mut table),
        )?;
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .map(|row| {
                let ip = Ipv4Addr::from(row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                (row.InterfaceLuid, ip)
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(found)
    }
}

/// All IPv4 routes: interface, destination and prefix length.
fn ipv4_routes() -> Result<Vec<(NET_LUID_LH, Ipv4Addr, u8)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: as above.
    unsafe {
        check("listing routes", GetIpForwardTable2(AF_INET, &mut table))?;
        let rows =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let found = rows
            .iter()
            .map(|row| {
                let p = &row.DestinationPrefix;
                let ip = Ipv4Addr::from(p.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes());
                (row.InterfaceLuid, ip, p.PrefixLength)
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(found)
    }
}

/// Only interfaces that are up can conflict.
fn find_conflict<T: Copy>(
    addresses: &[(T, Ipv4Addr)],
    routes: &[(T, Ipv4Addr, u8)],
    up: impl Fn(T) -> bool,
) -> Result<()> {
    let address_taken = addresses
        .iter()
        .any(|&(i, ip)| (ip == ADDRESS || ip == GATEWAY) && up(i));
    if address_taken {
        return Err(format!(
            "a connected adapter already uses {ADDRESS}; disconnect the other VPN first"
        ));
    }
    let default_taken = routes
        .iter()
        .any(|&(i, ip, prefix)| prefix == 1 && V4_HALVES.contains(&ip) && up(i));
    if default_taken {
        return Err("another VPN already holds the default route; disconnect it first".into());
    }
    Ok(())
}

/// Refuse to start beside a tunnel that would fight over the same addresses or routes.
pub fn check_conflicts() -> Result<()> {
    find_conflict(&ipv4_addresses()?, &ipv4_routes()?, is_up)
}

/// Returns the Windows error code.
fn add_address(luid: NET_LUID_LH, address: SOCKADDR_INET, prefix: u8) -> u32 {
    // SAFETY: the row is initialised by the system call before use.
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid;
        row.Address = address;
        row.OnLinkPrefixLength = prefix;
        row.DadState = IpDadStatePreferred;
        CreateUnicastIpAddressEntry(&row)
    }
}

/// The tunnel address as it stands on this interface, if it is there at all.
fn own_address(luid: NET_LUID_LH) -> Option<MIB_UNICASTIPADDRESS_ROW> {
    // SAFETY: the row is identified by LUID and address and filled by the call.
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        row.InterfaceLuid = luid;
        row.Address = sockaddr4(ADDRESS);
        (GetUnicastIpAddressEntry(&mut row) == NO_ERROR).then_some(row)
    }
}

/// Names of other adapters that hold the tunnel address, up or not.
fn other_holders(own: NET_LUID_LH) -> String {
    let Ok(addresses) = ipv4_addresses() else {
        return "unknown".into();
    };
    let names: Vec<String> = addresses
        .iter()
        // SAFETY: every bit pattern of the LUID union is a valid `u64`.
        .filter(|(luid, ip)| *ip == ADDRESS && unsafe { luid.Value != own.Value })
        .map(|(luid, _)| {
            let mut alias = [0u16; 257];
            // SAFETY: the length passed matches the buffer.
            let code =
                unsafe { ConvertInterfaceLuidToAlias(luid, alias.as_mut_ptr(), alias.len()) };
            let len = alias.iter().position(|&c| c == 0).unwrap_or(0);
            if code == NO_ERROR {
                format!("'{}'", String::from_utf16_lossy(&alias[..len]))
            } else {
                "unnamed".into()
            }
        })
        .collect();
    if names.is_empty() {
        "none found".into()
    } else {
        names.join(", ")
    }
}

fn address_refused(luid: NET_LUID_LH, why: &str) -> String {
    format!(
        "cannot use {ADDRESS} on the tunnel ({why}); also held by: {}. quietvpn does not change \
         other adapters; if that one is unused, remove its address yourself with \
         `Remove-NetIPAddress -InterfaceAlias <name> -IPAddress {ADDRESS}`",
        other_holders(luid)
    )
}

/// Put the tunnel address on our adapter. A dormant adapter holding the same one
/// can make Windows refuse it; then `netsh`, which keeps per-adapter settings, is
/// tried on our adapter only. Returns a note if that was needed.
fn add_tunnel_address(luid: NET_LUID_LH, name: &str) -> Result<Option<String>> {
    let code = add_address(luid, sockaddr4(ADDRESS), PREFIX);
    if code != ERROR_OBJECT_ALREADY_EXISTS {
        check("setting the tunnel address", code)?;
        return Ok(None);
    }
    let mask = Ipv4Addr::from(u32::MAX << (32 - PREFIX));
    let fallback = run(
        "netsh.exe",
        &[
            "interface",
            "ipv4",
            "set",
            "address",
            &format!("name={name}"),
            "source=static",
            &format!("address={ADDRESS}"),
            &format!("mask={mask}"),
            "store=active",
        ],
    );
    if own_address(luid).is_none() {
        let why = fallback
            .err()
            .unwrap_or_else(|| "netsh did not add it".into());
        return Err(address_refused(luid, &why));
    }
    Ok(Some(format!(
        "Windows reported {ADDRESS} as already existing; it is set on the tunnel adapter anyway"
    )))
}

/// Once the adapter is up, and before any traffic is redirected, the address
/// must be usable as a source; a duplicate would leave it unusable.
pub fn wait_for_address(luid: NET_LUID_LH) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match own_address(luid) {
            Some(row) if row.DadState == IpDadStatePreferred => return Ok(()),
            _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
            Some(row) => {
                let why = format!("address state {}", row.DadState);
                return Err(address_refused(luid, &why));
            }
            None => return Err(address_refused(luid, "the address disappeared")),
        }
    }
}

fn set_interface(luid: NET_LUID_LH, family: u16) -> Result<()> {
    // SAFETY: the row is initialised, filled by the system, then written back.
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.InterfaceLuid = luid;
        row.Family = family;
        check(
            "reading the tunnel interface",
            GetIpInterfaceEntry(&mut row),
        )?;
        row.UseAutomaticMetric = 0;
        row.Metric = METRIC;
        row.NlMtu = MTU;
        // Nothing else is on this link, so duplicate detection only delays.
        row.DadTransmits = 0;
        if family == AF_INET {
            row.SitePrefixLength = 0;
        }
        check("setting metric and MTU", SetIpInterfaceEntry(&mut row))
    }
}

pub struct Route(MIB_IPFORWARD_ROW2);

impl Drop for Route {
    fn drop(&mut self) {
        // SAFETY: the row is the one that was created. Failure is harmless: the
        // route goes with the adapter anyway.
        unsafe { DeleteIpForwardEntry2(&self.0) };
    }
}

fn add_route(
    luid: NET_LUID_LH,
    destination: SOCKADDR_INET,
    prefix: u8,
    next_hop: SOCKADDR_INET,
) -> Result<Route> {
    // SAFETY: the row is initialised by the system call before use.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid;
        row.DestinationPrefix.Prefix = destination;
        row.DestinationPrefix.PrefixLength = prefix;
        row.NextHop = next_hop;
        row.Metric = 0;
        check("adding a route", CreateIpForwardEntry2(&row))?;
        Ok(Route(row))
    }
}

/// Before the handshake: addresses only, so no traffic is captured yet.
pub fn prepare(luid: NET_LUID_LH, name: &str) -> Result<Option<String>> {
    let note = add_tunnel_address(luid, name)?;
    set_interface(luid, AF_INET)?;
    Ok(note)
}

/// Send all IPv4 into the tunnel and block global IPv6.
pub fn capture(luid: NET_LUID_LH) -> Result<Vec<Route>> {
    let mut routes = Vec::new();
    let code = add_address(luid, sockaddr6(V6_ADDRESS), 128);
    check("setting the tunnel IPv6 address", code)?;
    set_interface(luid, AF_INET6)?;
    for half in V6_HALVES {
        let unspecified = sockaddr6(Ipv6Addr::UNSPECIFIED);
        routes.push(add_route(luid, sockaddr6(half), 1, unspecified)?);
    }
    for half in V4_HALVES {
        routes.push(add_route(luid, sockaddr4(half), 1, sockaddr4(GATEWAY))?);
    }
    Ok(routes)
}

/// Set (or with an empty list, clear) the adapter's DNS servers. Returns a note
/// if the normal call failed and the fallback had to be used.
pub fn set_dns(luid: NET_LUID_LH, name: &str, servers: &[Ipv4Addr]) -> Result<Option<String>> {
    let list = servers.iter().map(ToString::to_string).collect::<Vec<_>>();
    let mut joined = wide(&list.join(","));
    // SAFETY: `joined` outlives the call; the other fields are zero.
    let primary = unsafe {
        let mut guid = std::mem::zeroed();
        check(
            "finding the adapter id",
            ConvertInterfaceLuidToGuid(&luid, &mut guid),
        )
        .and_then(|()| {
            let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
            settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            settings.Flags = DNS_SETTING_NAMESERVER as u64;
            settings.NameServer = joined.as_mut_ptr();
            check("setting DNS", SetInterfaceDnsSettings(guid, &settings))
        })
    };
    let Err(failure) = primary else {
        return Ok(None);
    };
    let name = format!("name={name}");
    let mut base = vec!["interface", "ipv4"];
    match list.first() {
        Some(first) => {
            base.extend(["set", "dnsservers", &name, "static", first, "validate=no"]);
            run("netsh.exe", &base)?;
            for (index, server) in list.iter().enumerate().skip(1) {
                let index = format!("index={}", index + 1);
                run(
                    "netsh.exe",
                    &[
                        "interface",
                        "ipv4",
                        "add",
                        "dnsservers",
                        &name,
                        server,
                        &index,
                        "validate=no",
                    ],
                )?;
            }
        }
        None => {
            base.extend(["set", "dnsservers", &name, "static", "none"]);
            run("netsh.exe", &base)?;
        }
    }
    Ok(Some(format!("{failure}; used netsh instead")))
}

pub fn flush_dns_cache() {
    // Only tidies cached answers, so failure does not matter.
    let _ = run("ipconfig.exe", &["/flushdns"]);
}

/// Run a system tool by full path, giving up after ten seconds.
pub(crate) fn run(tool: &str, args: &[&str]) -> Result<()> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut child = Command::new(system32()?.join(tool))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("starting {tool}: {e}"))?;
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait().map_err(|e| e.to_string())? {
            Some(status) if status.success() => return Ok(()),
            Some(status) => return Err(format!("{tool} failed ({status})")),
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            None => {
                let _ = child.kill();
                return Err(format!("{tool} timed out"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: u8 = 1;
    const DOWN: u8 = 2;
    fn up(interface: u8) -> bool {
        interface == UP
    }

    #[test]
    fn dormant_adapters_do_not_conflict() {
        let routes = V4_HALVES.map(|half| (DOWN, half, 1));
        assert!(find_conflict(&[(DOWN, ADDRESS), (DOWN, GATEWAY)], &routes, up).is_ok());
    }

    #[test]
    fn connected_adapters_conflict() {
        assert!(find_conflict(&[(UP, ADDRESS)], &[], up).is_err());
        assert!(find_conflict(&[(UP, GATEWAY)], &[], up).is_err());
        assert!(find_conflict(&[], &[(UP, V4_HALVES[1], 1)], up).is_err());
    }

    #[test]
    fn ordinary_routes_do_not_conflict() {
        let other = Ipv4Addr::new(192, 168, 1, 10);
        let routes = [(UP, Ipv4Addr::UNSPECIFIED, 0), (UP, other, 32)];
        assert!(find_conflict(&[(UP, other)], &routes, up).is_ok());
    }
}
