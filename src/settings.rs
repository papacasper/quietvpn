//! What the user chose, kept in the data directory and obeyed by the command
//! line, the window and the tunnel process alike.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{Result, net, store};

pub const MAX_CUSTOM: usize = 3;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsChoice {
    #[default]
    Nord,
    Custom,
    /// Leave the machine's own name resolution rules in charge.
    System,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub dns: DnsChoice,
    /// Kept while another choice is selected.
    pub custom_dns: Vec<Ipv4Addr>,
    /// Connect when the window program starts.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub autoconnect: bool,
    /// Block traffic outside the tunnel from a successful connect until the
    /// user disconnects.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kill_switch: bool,
    /// Keep blocking after that, and across restarts. Needs `kill_switch`.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub kill_always: bool,
}

impl Settings {
    /// The resolvers to set on the tunnel adapter. Checks them again: the file
    /// could have been edited by hand.
    pub fn servers(&self) -> Result<Vec<Ipv4Addr>> {
        if self.dns != DnsChoice::Custom {
            return Ok(net::DNS.to_vec());
        }
        check_list(&self.custom_dns)?;
        Ok(self.custom_dns.clone())
    }

    /// Whether a catch-all name resolution rule must be overridden.
    pub fn overrides_rules(&self) -> bool {
        self.dns != DnsChoice::System
    }

    pub fn describe(&self) -> String {
        match self.dns {
            DnsChoice::Nord => "Nord DNS".into(),
            DnsChoice::System => "This PC's DNS".into(),
            DnsChoice::Custom => format!("Custom DNS {}", join(&self.custom_dns)),
        }
    }
}

pub fn join(addresses: &[Ipv4Addr]) -> String {
    let text: Vec<String> = addresses.iter().map(ToString::to_string).collect();
    text.join(", ")
}

/// Only public addresses: they are reached through the tunnel.
pub fn check_resolver(address: Ipv4Addr) -> Result<()> {
    let [a, b, c, _] = address.octets();
    let kind = if address.is_loopback() {
        "a loopback address (this PC itself)"
    } else if address.is_private() {
        "a private network address"
    } else if address.is_link_local() {
        "a link-local address"
    } else if a == 100 && (64..128).contains(&b) {
        "in 100.64.0.0/10 (carrier or Tailscale addresses)"
    } else if address.is_multicast() {
        "a multicast address"
    } else if a == 0 {
        "an unspecified address"
    } else if a >= 240
        || address.is_documentation()
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19))
    {
        "a reserved address"
    } else {
        return Ok(());
    };
    Err(format!(
        "{address} is {kind}. Use a public DNS server: it is reached through the tunnel."
    ))
}

fn check_list(addresses: &[Ipv4Addr]) -> Result<()> {
    if addresses.is_empty() {
        return Err("enter at least one DNS server address".into());
    }
    if addresses.len() > MAX_CUSTOM {
        return Err(format!("at most {MAX_CUSTOM} DNS servers"));
    }
    addresses.iter().try_for_each(|&a| check_resolver(a))
}

/// One to three addresses separated by spaces, commas or semicolons.
pub fn parse_resolvers(text: &str) -> Result<Vec<Ipv4Addr>> {
    let mut found = Vec::new();
    for word in text
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|w| !w.is_empty())
    {
        let address: Ipv4Addr = word
            .parse()
            .map_err(|_| format!("\"{word}\" is not an IPv4 address"))?;
        if !found.contains(&address) {
            found.push(address);
        }
    }
    check_list(&found)?;
    Ok(found)
}

pub fn path() -> Result<PathBuf> {
    Ok(store::data_dir()?.join("settings.json"))
}

/// The defaults if nothing was saved. A damaged file is an error rather than a
/// silent change of resolver.
pub fn load() -> Result<Settings> {
    load_from(&path()?)
}

pub fn save(settings: &Settings) -> Result<()> {
    save_to(&path()?, settings)
}

fn load_from(path: &Path) -> Result<Settings> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| format!("{} is damaged ({e}); choose the DNS again", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn save_to(path: &Path, settings: &Settings) -> Result<()> {
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    let temp = path.with_extension("tmp");
    std::fs::write(&temp, text)
        .and_then(|()| std::fs::rename(&temp, path))
        .map_err(|e| format!("cannot save the settings: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses_are_accepted() {
        assert_eq!(
            parse_resolvers(" 1.1.1.1, 9.9.9.9;8.8.8.8 ").unwrap().len(),
            3
        );
        assert_eq!(parse_resolvers("1.1.1.1 1.1.1.1").unwrap().len(), 1);
        for address in ["100.63.255.255", "100.128.0.1", "172.32.0.1", "223.5.5.5"] {
            assert!(parse_resolvers(address).is_ok(), "{address}");
        }
    }

    #[test]
    fn other_addresses_are_refused_with_a_reason() {
        for (address, reason) in [
            ("127.0.0.1", "loopback"),
            ("10.0.0.1", "private"),
            ("172.16.0.1", "private"),
            ("192.168.1.1", "private"),
            ("169.254.1.1", "link-local"),
            ("100.64.0.0", "100.64.0.0/10"),
            ("100.100.100.100", "100.64.0.0/10"),
            ("100.127.255.255", "100.64.0.0/10"),
            ("224.0.0.1", "multicast"),
            ("0.0.0.0", "unspecified"),
            ("255.255.255.255", "reserved"),
            ("203.0.113.9", "reserved"),
        ] {
            let error = parse_resolvers(address).unwrap_err();
            assert!(error.contains(reason), "{address}: {error}");
        }
    }

    #[test]
    fn the_count_and_spelling_are_checked() {
        assert!(parse_resolvers("").is_err());
        assert!(parse_resolvers("1.1.1.1 8.8.8.8 9.9.9.9 4.4.4.4").is_err());
        assert!(parse_resolvers("dns.example").is_err());
        assert!(parse_resolvers("2606:4700:4700::1111").is_err());
        assert!(parse_resolvers("1.1.1.1 192.168.1.1").is_err());
    }

    #[test]
    fn a_hand_edited_file_is_checked_again() {
        let mut settings = Settings {
            dns: DnsChoice::Custom,
            custom_dns: vec![Ipv4Addr::new(192, 168, 1, 1)],
            ..Settings::default()
        };
        assert!(settings.servers().is_err());
        settings.dns = DnsChoice::Nord;
        assert_eq!(settings.servers().unwrap(), net::DNS);
    }

    #[test]
    fn settings_persist() {
        let path = std::env::temp_dir().join(format!("quietvpn-{}.json", std::process::id()));
        assert_eq!(load_from(&path).unwrap(), Settings::default());
        let saved = Settings {
            dns: DnsChoice::Custom,
            custom_dns: vec![Ipv4Addr::new(9, 9, 9, 9)],
            autoconnect: true,
            kill_switch: true,
            kill_always: true,
        };
        save_to(&path, &saved).unwrap();
        assert_eq!(load_from(&path).unwrap(), saved);
        // Off is the default and is not written, so older files stay as they are.
        save_to(&path, &Settings::default()).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("autoconnect") && !text.contains("kill"));
        std::fs::write(&path, r#"{"dns":"system","custom_dns":[]}"#).unwrap();
        let old = load_from(&path).unwrap();
        assert!(!old.autoconnect && !old.kill_switch && !old.kill_always);
        std::fs::write(&path, "{").unwrap();
        assert!(load_from(&path).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
