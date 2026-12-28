//! Bindings for the official wireguard-nt `wireguard.dll`, mirroring `wireguard.h` 1.1.
//!
//! An adapter made here lasts only as long as this process: closing it, or the
//! process ending in any way, removes the adapter.

use std::ffi::c_void;
use std::io::Read;
use std::net::Ipv4Addr;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;

use sha2::{Digest, Sha256};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::core::GUID;
use zeroize::Zeroize;

use crate::Result;
use crate::api::Peer;
use crate::win::{last_error, wide};

/// SHA-256 of the amd64 `wireguard.dll` 1.1; `scripts/fetch-wireguard.ps1` pins the same.
const DLL_SHA256: &str = "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3";

const AF_INET: u16 = 2;

const INTERFACE_HAS_PRIVATE_KEY: u32 = 1 << 1;
const INTERFACE_REPLACE_PEERS: u32 = 1 << 3;
const PEER_HAS_PUBLIC_KEY: u32 = 1 << 0;
const PEER_HAS_KEEPALIVE: u32 = 1 << 2;
const PEER_HAS_ENDPOINT: u32 = 1 << 3;
const PEER_REPLACE_ALLOWED_IPS: u32 = 1 << 5;
const STATE_DOWN: i32 = 0;
const STATE_UP: i32 = 1;

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Interface {
    flags: u32,
    listen_port: u16,
    private_key: [u8; 32],
    public_key: [u8; 32],
    peers_count: u32,
}

/// `SOCKADDR_INET`; only the IPv4 layout is used.
#[repr(C, align(4))]
#[derive(Clone, Copy)]
struct SockaddrInet {
    family: u16,
    port_be: [u8; 2],
    address: [u8; 4],
    rest: [u8; 20],
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct PeerRecord {
    flags: u32,
    reserved: u32,
    public_key: [u8; 32],
    preshared_key: [u8; 32],
    keepalive: u16,
    endpoint: SockaddrInet,
    tx_bytes: u64,
    rx_bytes: u64,
    last_handshake: u64,
    allowed_ips_count: u32,
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct AllowedIp {
    address: [u8; 16],
    family: u16,
    cidr: u8,
    flags: u32,
}

/// One interface, one peer, one allowed range, laid out back to back.
#[repr(C)]
#[derive(Clone, Copy)]
struct Config {
    interface: Interface,
    peer: PeerRecord,
    allowed: AllowedIp,
}

fn build_config(private_key: &[u8; 32], peer: &Peer, port: u16, keepalive: u16) -> Config {
    Config {
        interface: Interface {
            flags: INTERFACE_HAS_PRIVATE_KEY | INTERFACE_REPLACE_PEERS,
            listen_port: 0,
            private_key: *private_key,
            public_key: [0; 32],
            peers_count: 1,
        },
        peer: PeerRecord {
            flags: PEER_HAS_PUBLIC_KEY
                | PEER_HAS_KEEPALIVE
                | PEER_HAS_ENDPOINT
                | PEER_REPLACE_ALLOWED_IPS,
            reserved: 0,
            public_key: peer.public_key,
            preshared_key: [0; 32],
            keepalive,
            endpoint: SockaddrInet {
                family: AF_INET,
                port_be: port.to_be_bytes(),
                address: peer.endpoint.octets(),
                rest: [0; 20],
            },
            tx_bytes: 0,
            rx_bytes: 0,
            last_handshake: 0,
            allowed_ips_count: 1,
        },
        // 0.0.0.0/0: all IPv4 traffic is allowed through the peer.
        allowed: AllowedIp {
            address: {
                let mut a = [0; 16];
                a[..4].copy_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
                a
            },
            family: AF_INET,
            cidr: 0,
            flags: 0,
        },
    }
}

type CreateFn = unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> *mut c_void;
type CloseFn = unsafe extern "system" fn(*mut c_void);
type LuidFn = unsafe extern "system" fn(*mut c_void, *mut NET_LUID_LH);
type StateFn = unsafe extern "system" fn(*mut c_void, i32) -> i32;
type SetFn = unsafe extern "system" fn(*mut c_void, *const c_void, u32) -> i32;
type GetFn = unsafe extern "system" fn(*mut c_void, *mut c_void, *mut u32) -> i32;

#[derive(Clone, Copy)]
pub struct Library {
    create: CreateFn,
    close: CloseFn,
    luid: LuidFn,
    set_state: StateFn,
    set_config: SetFn,
    get_config: GetFn,
}

pub fn dll_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(exe.with_file_name("wireguard.dll"))
}

/// Check that the DLL next to the program is exactly the pinned official build.
/// The returned file keeps others from replacing it while it is open.
pub fn verify_dll() -> Result<std::fs::File> {
    let path = dll_path()?;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(1) // FILE_SHARE_READ
        .open(&path)
        .map_err(|e| {
            format!(
                "cannot open {} ({e}); run scripts/fetch-wireguard.ps1",
                path.display()
            )
        })?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    if !is_pinned(&bytes) {
        return Err(format!(
            "{} is not the pinned wireguard.dll; refusing to load it",
            path.display()
        ));
    }
    Ok(file)
}

/// Whether these are the bytes of the pinned wireguard.dll.
pub(crate) fn is_pinned(dll: &[u8]) -> bool {
    let hash: String = Sha256::digest(dll)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    hash == DLL_SHA256
}

impl Library {
    pub fn load() -> Result<Library> {
        let _locked = verify_dll()?;
        let path = wide(&dll_path()?.to_string_lossy());
        // SAFETY: the file was verified and is held open; each symbol is cast to
        // the signature declared for it in wireguard.h.
        unsafe {
            let module = LoadLibraryExW(
                path.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            );
            if module.is_null() {
                return Err(last_error("loading wireguard.dll"));
            }
            macro_rules! symbol {
                ($name:literal, $type:ty) => {{
                    let p = GetProcAddress(module, concat!($name, "\0").as_ptr())
                        .ok_or(concat!("wireguard.dll lacks ", $name))?;
                    std::mem::transmute::<unsafe extern "system" fn() -> isize, $type>(p)
                }};
            }
            Ok(Library {
                create: symbol!("WireGuardCreateAdapter", CreateFn),
                close: symbol!("WireGuardCloseAdapter", CloseFn),
                luid: symbol!("WireGuardGetAdapterLUID", LuidFn),
                set_state: symbol!("WireGuardSetAdapterState", StateFn),
                set_config: symbol!("WireGuardSetConfiguration", SetFn),
                get_config: symbol!("WireGuardGetConfiguration", GetFn),
            })
        }
    }

    /// Needs elevation. Installs the signed driver on first use.
    pub fn create_adapter(self, name: &str, guid: GUID) -> Result<Adapter> {
        let name = wide(name);
        // SAFETY: strings are NUL-terminated and `guid` lives across the call.
        let handle = unsafe { (self.create)(name.as_ptr(), name.as_ptr(), &guid) };
        if handle.is_null() {
            return Err(last_error("creating the WireGuard adapter"));
        }
        Ok(Adapter { lib: self, handle })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    /// Windows FILETIME of the last handshake; 0 if there has been none.
    pub last_handshake: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub struct Adapter {
    lib: Library,
    handle: *mut c_void,
}

impl Adapter {
    pub fn luid(&self) -> NET_LUID_LH {
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: the handle is open and `luid` is writable.
        unsafe { (self.lib.luid)(self.handle, &mut luid) };
        luid
    }

    pub fn configure(
        &self,
        private_key: &[u8; 32],
        peer: &Peer,
        port: u16,
        keepalive: u16,
    ) -> Result<()> {
        let mut config = build_config(private_key, peer, port, keepalive);
        // SAFETY: `config` is a contiguous block of the size given.
        let ok = unsafe {
            (self.lib.set_config)(
                self.handle,
                (&raw const config).cast(),
                size_of::<Config>() as u32,
            )
        };
        let error = (ok == 0).then(|| last_error("configuring the adapter"));
        config.interface.private_key.zeroize();
        error.map_or(Ok(()), Err)
    }

    pub fn set_up(&self, up: bool) -> Result<()> {
        let state = if up { STATE_UP } else { STATE_DOWN };
        // SAFETY: the handle is open.
        if unsafe { (self.lib.set_state)(self.handle, state) } == 0 {
            return Err(last_error("changing the adapter state"));
        }
        Ok(())
    }

    pub fn stats(&self) -> Result<Stats> {
        // SAFETY: `Config` is plain data, valid when zeroed.
        let mut config: Config = unsafe { std::mem::zeroed() };
        let mut bytes = size_of::<Config>() as u32;
        // SAFETY: the buffer is `bytes` long.
        let ok =
            unsafe { (self.lib.get_config)(self.handle, (&raw mut config).cast(), &mut bytes) };
        config.interface.private_key.zeroize();
        if ok == 0 {
            return Err(last_error("reading the adapter"));
        }
        if config.interface.peers_count != 1 {
            return Err("the adapter has no peer".into());
        }
        Ok(Stats {
            last_handshake: config.peer.last_handshake,
            rx_bytes: config.peer.rx_bytes,
            tx_bytes: config.peer.tx_bytes,
        })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe { (self.lib.close)(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn layout_matches_wireguard_h() {
        assert_eq!(size_of::<Interface>(), 80);
        assert_eq!(size_of::<SockaddrInet>(), 28);
        assert_eq!(size_of::<PeerRecord>(), 136);
        assert_eq!(size_of::<AllowedIp>(), 24);
        assert_eq!(size_of::<Config>(), 240);
        assert_eq!(offset_of!(Interface, private_key), 6);
        assert_eq!(offset_of!(Interface, peers_count), 72);
        assert_eq!(offset_of!(PeerRecord, endpoint), 76);
        assert_eq!(offset_of!(PeerRecord, last_handshake), 120);
        assert_eq!(offset_of!(AllowedIp, cidr), 18);
        assert_eq!(offset_of!(AllowedIp, flags), 20);
    }

    #[test]
    fn config_carries_the_peer() {
        let peer = Peer {
            endpoint: Ipv4Addr::new(203, 0, 113, 9),
            public_key: [3; 32],
        };
        let c = build_config(&[5; 32], &peer, 51820, 25);
        assert_eq!(c.interface.private_key, [5; 32]);
        assert_eq!(c.peer.public_key, [3; 32]);
        assert_eq!(c.peer.endpoint.port_be, [0xca, 0x6c]);
        assert_eq!(c.peer.endpoint.address, [203, 0, 113, 9]);
        assert_eq!((c.peer.keepalive, c.allowed.cidr), (25, 0));
    }
}
