//! The read-only calls to the service.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use zeroize::Zeroizing;

use crate::secret::Secret;
use crate::{Result, dnsblock, killswitch, store, tunnel};

const HOST: &str = "https://api.nordvpn.com";
const HOST_NAME: &str = "api.nordvpn.com";
/// The service's last known addresses, for when the kill switch stops Windows
/// from looking them up.
const ADDRESSES: &str = "api-addresses.json";
const WIREGUARD: &str = "wireguard_udp";

#[derive(Debug, Deserialize)]
pub struct Credentials {
    pub nordlynx_private_key: Secret,
}

impl Credentials {
    pub fn private_key(&self) -> Result<Zeroizing<[u8; 32]>> {
        decode_key(self.nordlynx_private_key.expose())
            .map(Zeroizing::new)
            .ok_or_else(|| "the service sent an unusable private key".into())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct City {
    pub name: String,
    #[serde(rename = "serverCount", default)]
    pub server_count: u32,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Country {
    pub id: u32,
    pub name: String,
    pub code: String,
    #[serde(rename = "serverCount", default)]
    pub server_count: u32,
    #[serde(default)]
    pub cities: Vec<City>,
}

#[derive(Debug, Deserialize)]
pub struct Server {
    pub name: String,
    pub hostname: String,
    pub station: String,
    #[serde(default)]
    pub load: u32,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub locations: Vec<Location>,
    #[serde(default)]
    pub technologies: Vec<Technology>,
}

#[derive(Debug, Deserialize)]
pub struct Location {
    pub country: LocationCountry,
}

#[derive(Debug, Deserialize)]
pub struct LocationCountry {
    pub name: String,
    #[serde(default)]
    pub code: String,
    /// The shape of this field is not certain, so it is read leniently.
    #[serde(default)]
    pub city: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct Technology {
    #[serde(default)]
    pub identifier: String,
    #[serde(default)]
    pub metadata: Vec<Metadata>,
    #[serde(default)]
    pub pivot: Option<Pivot>,
}

#[derive(Debug, Deserialize)]
pub struct Metadata {
    pub name: String,
    #[serde(default)]
    pub value: serde_json::Value,
}

#[derive(Debug, Deserialize)]
pub struct Pivot {
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct Insights {
    pub ip: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub protected: bool,
}

/// One server as the picker needs it: the trimmed list record.
#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct ListedServer {
    pub name: String,
    pub hostname: String,
    #[serde(default)]
    pub load: u32,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub locations: Vec<Place>,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct Place {
    pub latitude: f64,
    pub longitude: f64,
    pub country: PlaceCountry,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct PlaceCountry {
    pub name: String,
    pub code: String,
    pub city: PlaceCity,
}

#[derive(Debug, Clone, Default, Deserialize, serde::Serialize)]
pub struct PlaceCity {
    pub id: u32,
    pub name: String,
}

const LIST_FIELDS: &[&str] = &[
    "name",
    "hostname",
    "load",
    "status",
    "locations.latitude",
    "locations.longitude",
    "locations.country.name",
    "locations.country.code",
    "locations.country.city.id",
    "locations.country.city.name",
];

/// What a tunnel needs from a server record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub endpoint: Ipv4Addr,
    pub public_key: [u8; 32],
}

impl Server {
    pub fn country(&self) -> &str {
        self.locations.first().map_or("?", |l| &l.country.name)
    }

    pub fn country_code(&self) -> &str {
        self.locations.first().map_or("?", |l| &l.country.code)
    }

    pub fn city(&self) -> &str {
        let city = self.locations.first().map(|l| &l.country.city);
        city.and_then(|c| c.get("name").unwrap_or(c).as_str())
            .unwrap_or("?")
    }

    /// `None` unless the server is online for WireGuard with a usable key and address.
    pub fn wireguard_peer(&self) -> Option<Peer> {
        if self.status != "online" {
            return None;
        }
        let tech = self
            .technologies
            .iter()
            .find(|t| t.identifier == WIREGUARD)?;
        if tech.pivot.as_ref().is_some_and(|p| p.status != "online") {
            return None;
        }
        let key = tech.metadata.iter().find(|m| m.name == "public_key")?;
        let endpoint: Ipv4Addr = self.station.parse().ok()?;
        if !is_public(endpoint) {
            return None;
        }
        Some(Peer {
            endpoint,
            public_key: decode_key(key.value.as_str()?)?,
        })
    }
}

/// An endpoint in a private or shared range (which includes Tailscale's) is never valid.
fn is_public(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    let shared = a == 100 && (64..128).contains(&b);
    !(shared || a == 0 || a >= 224 || ip.is_private() || ip.is_loopback() || ip.is_link_local())
}

pub fn decode_key(text: &str) -> Option<[u8; 32]> {
    let bytes = Zeroizing::new(STANDARD.decode(text).ok()?);
    bytes.as_slice().try_into().ok()
}

/// Match a country by two-letter code or name, ignoring case; `_` and `-` count as spaces.
pub fn find_country<'a>(countries: &'a [Country], query: &str) -> Result<&'a Country> {
    let fold = |s: &str| s.trim().to_lowercase().replace(['_', '-'], " ");
    let wanted = fold(query);
    countries
        .iter()
        .find(|c| fold(&c.code) == wanted || fold(&c.name) == wanted)
        .ok_or_else(|| format!("unknown country '{query}' (see `quietvpn countries`)"))
}

/// Name lookups go through the Windows DNS service, which is another program:
/// a kill switch blocks it, and opening DNS to it would open it to every program.
/// So the service's addresses are kept from the last lookup that worked.
#[derive(Debug)]
struct Remembering;

impl Resolver for Remembering {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let ours = uri.host() == Some(HOST_NAME);
        let remembered = || {
            let mut found = self.empty();
            let port = uri.port_u16().unwrap_or(443);
            let known = addresses_file().map(|p| load_addresses(&p));
            for address in known.unwrap_or_default().into_iter().take(16) {
                found.push(SocketAddr::new(IpAddr::V4(address), port));
            }
            (!found.is_empty()).then_some(found)
        };
        // Blocked with no tunnel, a lookup only runs out the request's time.
        if ours
            && killswitch::installed().is_some()
            && dnsblock::adapter_luid(tunnel::ADAPTER_NAME).is_none()
            && let Some(found) = remembered()
        {
            return Ok(found);
        }
        match DefaultResolver::default().resolve(uri, config, timeout) {
            Ok(found) => {
                if ours {
                    keep(found.iter().map(|a| a.ip()));
                }
                Ok(found)
            }
            Err(e) => remembered().filter(|_| ours).ok_or(e),
        }
    }
}

fn addresses_file() -> Option<PathBuf> {
    store::data_dir().ok().map(|d| d.join(ADDRESSES))
}

/// Only public addresses are believed, whatever the file says.
fn load_addresses(path: &Path) -> Vec<Ipv4Addr> {
    let text = std::fs::read(path).unwrap_or_default();
    let mut found: Vec<Ipv4Addr> = serde_json::from_slice(&text).unwrap_or_default();
    found.retain(|a| is_public(*a));
    found
}

fn save_addresses(path: &Path, found: impl Iterator<Item = IpAddr>) {
    let mut public: Vec<Ipv4Addr> = found
        .filter_map(|a| match a {
            IpAddr::V4(a) if is_public(a) => Some(a),
            _ => None,
        })
        .collect();
    public.sort();
    public.dedup();
    if !public.is_empty()
        && public != load_addresses(path)
        && let Ok(text) = serde_json::to_vec(&public)
    {
        let _ = std::fs::write(path, text);
    }
}

fn keep(found: impl Iterator<Item = IpAddr>) {
    if let Some(path) = addresses_file() {
        save_addresses(&path, found);
    }
}

/// Look the service up now, before something stops lookups.
pub(crate) fn remember_addresses() {
    if let Ok(found) = (HOST_NAME, 443).to_socket_addrs() {
        keep(found.map(|a| a.ip()));
    }
}

pub struct Api {
    agent: ureq::Agent,
}

impl Default for Api {
    fn default() -> Self {
        Self::new()
    }
}

pub const TOKEN_REJECTED: &str = "the service rejected the access token (mistyped or revoked?)";

impl Api {
    /// A fresh connection pool; make a new one after the routing table changes.
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .https_only(true)
            // The tunnel carries only IPv4, and the before/after address
            // comparison is meaningful only within one family.
            .ip_family(ureq::config::IpFamily::Ipv4Only)
            .max_redirects(0)
            .proxy(None)
            .http_status_as_error(false)
            .build();
        Api {
            agent: ureq::Agent::with_parts(config, DefaultConnector::default(), Remembering),
        }
    }

    fn get<T: DeserializeOwned>(&self, path: &str, token: Option<&Secret>) -> Result<T> {
        let what = path.split('?').next().unwrap_or(path);
        let mut request = self.agent.get(format!("{HOST}{path}"));
        if let Some(token) = token {
            let value = Zeroizing::new(format!("Bearer token:{}", token.expose()));
            request = request.header("Authorization", value.as_str());
        }
        let mut response = request
            .call()
            .map_err(|e| format!("request to {what} failed: {e}"))?;
        match response.status().as_u16() {
            200 => {}
            // A malformed token is answered with 400 rather than 401.
            400 | 401 | 403 if token.is_some() => {
                return Err(TOKEN_REJECTED.into());
            }
            code => return Err(format!("{what} returned HTTP {code}")),
        }
        let body = Zeroizing::new(
            response
                .body_mut()
                .read_to_string()
                .map_err(|e| format!("reading {what} failed: {e}"))?,
        );
        // serde's messages can quote values from the body, so they are not passed on.
        serde_json::from_str(&body).map_err(|e| {
            format!(
                "unexpected reply from {what} (line {}, column {})",
                e.line(),
                e.column()
            )
        })
    }

    pub fn credentials(&self, token: &Secret) -> Result<Credentials> {
        self.get("/v1/users/services/credentials", Some(token))
    }

    pub fn countries(&self) -> Result<Vec<Country>> {
        self.get("/v1/servers/countries", None)
    }

    /// Recommended WireGuard servers, best first.
    pub fn recommendations(&self, country: Option<u32>, limit: u32) -> Result<Vec<Server>> {
        let mut path = format!(
            "/v1/servers/recommendations?limit={limit}&filters%5Bservers_technologies%5D%5Bidentifier%5D={WIREGUARD}"
        );
        if let Some(id) = country {
            path.push_str(&format!("&filters%5Bcountry_id%5D={id}"));
        }
        self.get(&path, None)
    }

    /// Recommended WireGuard servers in one city, best first.
    pub fn recommendations_in_city(&self, city: u32, limit: u32) -> Result<Vec<Server>> {
        let path = format!(
            "/v1/servers/recommendations?limit={limit}&filters%5Bservers_technologies%5D%5Bidentifier%5D={WIREGUARD}&filters%5Bcountry_city_id%5D={city}"
        );
        self.get(&path, None)
    }

    /// Every WireGuard server, best first, trimmed to what the picker shows.
    pub fn server_list(&self) -> Result<Vec<ListedServer>> {
        let mut path = format!(
            "/v1/servers/recommendations?limit=20000&filters%5Bservers_technologies%5D%5Bidentifier%5D={WIREGUARD}"
        );
        for field in LIST_FIELDS {
            path.push_str(&format!("&fields%5Bservers.{field}%5D"));
        }
        self.get(&path, None)
    }

    pub fn insights(&self) -> Result<Insights> {
        self.get("/v1/helpers/ips/insights", None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_remembered() {
        let path = std::env::temp_dir().join(format!("qvpn-api-{}.json", std::process::id()));
        let found = [
            "104.16.208.203",
            "127.0.0.1",
            "100.100.20.30",
            "192.168.1.1",
            "0.0.0.0",
            "2001:db8::1",
        ];
        save_addresses(&path, found.iter().map(|a| a.parse().unwrap()));
        let public = vec![Ipv4Addr::new(104, 16, 208, 203)];
        assert_eq!(load_addresses(&path), public);
        // A reply with nothing usable does not forget them.
        save_addresses(&path, std::iter::once(IpAddr::from([0, 0, 0, 0])));
        assert_eq!(load_addresses(&path), public);
        std::fs::write(&path, r#"["10.0.0.1","104.16.208.203"]"#).unwrap();
        assert_eq!(load_addresses(&path), public);
        std::fs::write(&path, "damaged").unwrap();
        assert!(load_addresses(&path).is_empty());
        let _ = std::fs::remove_file(&path);
    }

    fn server(station: &str, status: &str, pivot: &str) -> Server {
        let key = STANDARD.encode([7u8; 32]);
        serde_json::from_str(&format!(
            r#"{{"id":1,"name":"Testland #1","hostname":"tl1.example","station":"{station}",
            "load":12,"status":"{status}",
            "locations":[{{"country":{{"id":9,"name":"Testland","code":"TL",
              "city":{{"id":1,"name":"Testville"}}}}}}],
            "technologies":[
              {{"identifier":"other","metadata":[{{"name":"public_key","value":"no"}}]}},
              {{"identifier":"wireguard_udp","metadata":[{{"name":"public_key","value":"{key}"}}],
                "pivot":{{"status":"{pivot}"}}}}]}}"#
        ))
        .unwrap()
    }

    #[test]
    fn parses_server_and_peer() {
        let s = server("203.0.113.7", "online", "online");
        assert_eq!(
            (s.country(), s.country_code(), s.city()),
            ("Testland", "TL", "Testville")
        );
        let peer = s.wireguard_peer().unwrap();
        assert_eq!(peer.endpoint, Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(peer.public_key, [7u8; 32]);
    }

    #[test]
    fn rejects_unusable_servers() {
        assert!(
            server("203.0.113.7", "offline", "online")
                .wireguard_peer()
                .is_none()
        );
        assert!(
            server("203.0.113.7", "online", "maintenance")
                .wireguard_peer()
                .is_none()
        );
        for bad in [
            "100.100.20.30",
            "100.127.255.1",
            "192.168.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "x",
        ] {
            assert!(
                server(bad, "online", "online").wireguard_peer().is_none(),
                "{bad}"
            );
        }
    }

    #[test]
    fn finds_country_by_code_or_name() {
        let list: Vec<Country> = serde_json::from_str(
            r#"[{"id":228,"name":"United States","code":"US","serverCount":3,
                 "cities":[{"id":1,"name":"X","serverCount":3}]}]"#,
        )
        .unwrap();
        for q in ["us", "United States", "united_states"] {
            assert_eq!(find_country(&list, q).unwrap().id, 228);
        }
        assert!(find_country(&list, "Atlantis").is_err());
    }

    #[test]
    fn credentials_never_print_the_key() {
        let c: Credentials = serde_json::from_str(
            r#"{"id":1,"username":"u","password":"p","nordlynx_private_key":"SECRETKEY"}"#,
        )
        .unwrap();
        assert!(!format!("{c:?}").contains("SECRETKEY"));
    }

    #[test]
    fn keys_must_be_32_bytes() {
        assert!(decode_key(&STANDARD.encode([1u8; 31])).is_none());
        assert!(decode_key("!!!").is_none());
    }
}
