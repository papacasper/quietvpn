//! Overriding a catch-all NRPT rule while connected, and putting it back.
//!
//! The original is saved, as one registry value only administrators can write,
//! and flushed to disk before the rule is touched. Restoring undoes only what we
//! wrote: anything someone else changed meanwhile stays.
//!
//! Every function takes [`Place`], so the tests run against a scratch key.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::ptr;

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::*;

use crate::Result;
use crate::win::wide;

const SERVERS: &str = "GenericDNSServers";
const OPTIONS: &str = "ConfigOptions";
const SAVE_VALUE: &str = "NrptSave";
/// "Use these DNS servers", and nothing else.
const GENERIC_SERVERS: u32 = 8;
/// Values of a rule that stay while it is overridden. Anything else (DoH,
/// DNSSEC, DirectAccess) belongs to the original resolver.
const KEPT: [&str; 5] = [
    "Name",
    "Version",
    "Comment",
    "DisplayName",
    "IPSECCARestriction",
];

/// Where the rules and our saved copy live.
#[derive(Debug, Clone)]
pub struct Place {
    pub hive: HKEY,
    pub local: String,
    pub policy: String,
    pub save: String,
}

impl Place {
    pub fn system() -> Place {
        Place {
            hive: HKEY_LOCAL_MACHINE,
            local: r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig".into(),
            policy: r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig".into(),
            save: r"SOFTWARE\quietvpn".into(),
        }
    }
}

/// One registry value exactly as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Value {
    pub kind: u32,
    pub data: Vec<u8>,
}

impl Value {
    pub fn text(text: &str) -> Value {
        Value {
            kind: REG_SZ,
            data: wide(text).iter().flat_map(|u| u.to_le_bytes()).collect(),
        }
    }

    pub fn number(n: u32) -> Value {
        Value {
            kind: REG_DWORD,
            data: n.to_le_bytes().to_vec(),
        }
    }

    /// The strings in a string or multi-string value.
    fn strings(&self) -> Vec<String> {
        let units: Vec<u16> = self
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&b| u16::from_le_bytes(b))
            .collect();
        units
            .split(|&u| u == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect()
    }
}

pub type Values = BTreeMap<String, Value>;

/// The process whose life the override is tied to. The start time tells it apart
/// from a later process given the same id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub pid: u32,
    pub started: u64,
}

#[derive(Debug, Serialize, Deserialize)]
struct SavedRule {
    key: String,
    original: Values,
    written: Values,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Save {
    pub owner: Owner,
    rules: Vec<SavedRule>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Rules now pointing at our resolvers.
    pub changed: usize,
    /// Set when the chosen resolvers will not be the ones used.
    pub note: Option<String>,
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by us.
        unsafe { RegCloseKey(self.0) };
    }
}

fn fail(what: &str, code: u32) -> String {
    format!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))
}

impl Key {
    /// `Ok(None)` if the key does not exist.
    fn open(hive: HKEY, path: &str, access: u32) -> Result<Option<Key>> {
        let name = wide(path);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: a terminated string and a valid out pointer.
        match unsafe { RegOpenKeyExW(hive, name.as_ptr(), 0, access, &mut key) } {
            ERROR_SUCCESS => Ok(Some(Key(key))),
            ERROR_FILE_NOT_FOUND => Ok(None),
            code => Err(fail(&format!("opening registry key {path}"), code)),
        }
    }

    fn create(hive: HKEY, path: &str) -> Result<Key> {
        let name = wide(path);
        let mut key: HKEY = ptr::null_mut();
        // SAFETY: a terminated string and a valid out pointer.
        let code = unsafe {
            RegCreateKeyExW(
                hive,
                name.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                ptr::null(),
                &mut key,
                ptr::null_mut(),
            )
        };
        if code != ERROR_SUCCESS {
            return Err(fail(&format!("creating registry key {path}"), code));
        }
        Ok(Key(key))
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
                code => return Err(fail("listing registry keys", code)),
            }
        }
        Ok(names)
    }

    fn values(&self) -> Result<Values> {
        let mut found = Values::new();
        let mut size = 4096usize;
        let mut index = 0;
        loop {
            let mut name = vec![0u16; 16_384];
            let mut name_length = name.len() as u32;
            let mut data = vec![0u8; size];
            let mut data_length = data.len() as u32;
            let mut kind = 0;
            // SAFETY: both lengths describe their buffers.
            let code = unsafe {
                RegEnumValueW(
                    self.0,
                    index,
                    name.as_mut_ptr(),
                    &mut name_length,
                    ptr::null(),
                    &mut kind,
                    data.as_mut_ptr(),
                    &mut data_length,
                )
            };
            match code {
                ERROR_SUCCESS => {
                    data.truncate(data_length as usize);
                    let name = String::from_utf16_lossy(&name[..name_length as usize]);
                    found.insert(name, Value { kind, data });
                    index += 1;
                }
                ERROR_MORE_DATA if size < 1 << 22 => size *= 4,
                ERROR_NO_MORE_ITEMS => return Ok(found),
                code => return Err(fail("reading registry values", code)),
            }
        }
    }

    fn set(&self, name: &str, value: &Value) -> Result<()> {
        let wide_name = wide(name);
        // SAFETY: the data pointer and length describe `value.data`.
        let code = unsafe {
            RegSetValueExW(
                self.0,
                wide_name.as_ptr(),
                0,
                value.kind,
                value.data.as_ptr(),
                value.data.len() as u32,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(fail(&format!("writing registry value {name}"), code));
        }
        Ok(())
    }

    fn remove(&self, name: &str) -> Result<()> {
        let wide_name = wide(name);
        // SAFETY: a terminated string.
        match unsafe { RegDeleteValueW(self.0, wide_name.as_ptr()) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            code => Err(fail(&format!("deleting registry value {name}"), code)),
        }
    }

    /// Make the key's values exactly `wanted`, touching only those that differ.
    fn apply(&self, wanted: &Values) -> Result<()> {
        let current = self.values()?;
        for (name, value) in wanted {
            if current.get(name) != Some(value) {
                self.set(name, value)?;
            }
        }
        for name in current.keys().filter(|n| !wanted.contains_key(*n)) {
            self.remove(name)?;
        }
        Ok(())
    }

    /// Wait for the change to be on disk.
    fn flush(&self) -> Result<()> {
        // SAFETY: the key is open.
        match unsafe { RegFlushKey(self.0) } {
            ERROR_SUCCESS => Ok(()),
            code => Err(fail("saving the registry to disk", code)),
        }
    }
}

fn rules(place: &Place, path: &str) -> Result<Vec<(String, Values)>> {
    let Some(key) = Key::open(place.hive, path, KEY_READ)? else {
        return Ok(Vec::new());
    };
    let mut found = Vec::new();
    for name in key.subkeys()? {
        let rule_path = format!(r"{path}\{name}");
        if let Some(rule) = Key::open(place.hive, &rule_path, KEY_READ)? {
            found.push((rule_path, rule.values()?));
        }
    }
    Ok(found)
}

fn catches_all(rule: &Values) -> bool {
    rule.get("Name")
        .is_some_and(|v| v.strings().iter().any(|s| s == "."))
}

/// Tailscale's own rules are never touched.
fn is_tailscale(key: &str, rule: &Values) -> bool {
    let named = |text: &str| text.to_ascii_lowercase().contains("tailscale");
    let described = ["Comment", "DisplayName"]
        .iter()
        .filter_map(|n| rule.get(*n))
        .any(|v| v.strings().iter().any(|s| named(s)));
    let servers: Vec<IpAddr> = rule
        .get(SERVERS)
        .map(Value::strings)
        .unwrap_or_default()
        .iter()
        .flat_map(|s| s.split([';', ',', ' ']))
        .filter_map(|s| s.parse().ok())
        .collect();
    let magic: [IpAddr; 2] = [
        IpAddr::from([100, 100, 100, 100]),
        IpAddr::from([0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53u16]),
    ];
    named(key) || described || (!servers.is_empty() && servers.iter().all(|s| magic.contains(s)))
}

fn overridden(original: &Values, servers: &[Ipv4Addr]) -> Values {
    let list: Vec<String> = servers.iter().map(ToString::to_string).collect();
    let mut wanted: Values = original
        .iter()
        .filter(|(name, _)| KEPT.iter().any(|k| k.eq_ignore_ascii_case(name)))
        .map(|(n, v)| (n.clone(), v.clone()))
        .collect();
    wanted.insert(SERVERS.into(), Value::text(&list.join(";")));
    wanted.insert(OPTIONS.into(), Value::number(GENERIC_SERVERS));
    wanted
}

/// What the rule should hold after disconnecting, given what it holds now.
fn merged(current: &Values, original: &Values, written: &Values) -> Values {
    let servers = current.get(SERVERS);
    // Someone gave the rule another resolver: it is theirs now.
    if servers != written.get(SERVERS) && servers != original.get(SERVERS) {
        return current.clone();
    }
    let mut result = Values::new();
    for name in current.keys().chain(original.keys()) {
        // Still as we left it (value or absence): put the original back.
        // Otherwise it is someone else's change, or never changed.
        let value = if current.get(name) == written.get(name) {
            original.get(name)
        } else {
            current.get(name)
        };
        if let Some(value) = value {
            result.insert(name.clone(), value.clone());
        }
    }
    result
}

/// The saved originals, if an override is in place or was interrupted.
pub fn pending(place: &Place) -> Result<Option<Save>> {
    let Some(key) = Key::open(place.hive, &place.save, KEY_READ)? else {
        return Ok(None);
    };
    let Some(value) = key.values()?.remove(SAVE_VALUE) else {
        return Ok(None);
    };
    serde_json::from_slice(&value.data).map(Some).map_err(|e| {
        format!(
            "the saved DNS rule in {} is damaged ({e}); it was left alone",
            place.save
        )
    })
}

fn store(place: &Place, save: &Save) -> Result<()> {
    let key = Key::create(place.hive, &place.save)?;
    let data = serde_json::to_vec(save).map_err(|e| e.to_string())?;
    // One value, so it is either all there or not there.
    key.set(
        SAVE_VALUE,
        &Value {
            kind: REG_BINARY,
            data,
        },
    )?;
    key.flush()
}

fn forget(place: &Place) -> Result<()> {
    if let Some(key) = Key::open(place.hive, &place.save, KEY_READ | KEY_WRITE)? {
        key.remove(SAVE_VALUE)?;
        key.flush()?;
    }
    Ok(())
}

/// Put back what [`take`] changed. Returns false if there was nothing saved.
/// On failure the saved copy stays, so it can be tried again.
pub fn restore(place: &Place) -> Result<bool> {
    let Some(save) = pending(place)? else {
        return Ok(false);
    };
    for rule in &save.rules {
        // A rule someone deleted stays deleted.
        let access = KEY_READ | KEY_WRITE;
        if let Some(key) = Key::open(place.hive, &rule.key, access)? {
            let current = key.values()?;
            key.apply(&merged(&current, &rule.original, &rule.written))?;
            key.flush()?;
        }
    }
    forget(place)?;
    Ok(true)
}

/// Point every catch-all rule at `servers` on behalf of `owner`. `arm` is called
/// after the originals are safely saved and before anything is changed; it must
/// make sure the restore will happen even if this process dies.
pub fn take(
    place: &Place,
    servers: &[Ipv4Addr],
    owner: Owner,
    arm: impl FnOnce() -> Result<()>,
) -> Result<Outcome> {
    // Never save over a saved original: what is there now may be our own work.
    restore(place)?;

    let by_policy = rules(place, &place.policy)?;
    if !by_policy.is_empty() {
        // With any policy rule present Windows ignores the local ones.
        let note = by_policy.iter().any(|(_, r)| catches_all(r)).then(|| {
            "A group policy rule decides name resolution on this PC. quietvpn does not edit it, \
             so the DNS chosen here is not used."
                .to_string()
        });
        return Ok(Outcome { changed: 0, note });
    }

    let mut outcome = Outcome::default();
    let mut saved = Vec::new();
    for (key, original) in rules(place, &place.local)? {
        if !catches_all(&original) {
            continue;
        }
        if is_tailscale(&key, &original) {
            outcome.note = Some(
                "Tailscale's own DNS rule covers every name. quietvpn leaves it alone, so the \
                 DNS chosen here may not be used."
                    .into(),
            );
            continue;
        }
        let written = overridden(&original, servers);
        if original.get(SERVERS) != written.get(SERVERS) {
            saved.push(SavedRule {
                key,
                original,
                written,
            });
        }
    }
    if saved.is_empty() {
        return Ok(outcome);
    }

    let save = Save {
        owner,
        rules: saved,
    };
    store(place, &save)?;
    if let Err(e) = arm() {
        forget(place)?;
        return Err(e);
    }
    for rule in &save.rules {
        let changed = Key::open(place.hive, &rule.key, KEY_READ | KEY_WRITE)
            .and_then(|key| key.ok_or_else(|| "a DNS rule disappeared".into()))
            .and_then(|key| key.apply(&rule.written).and_then(|()| key.flush()));
        if let Err(e) = changed {
            restore(place)?;
            return Err(e);
        }
        outcome.changed += 1;
    }
    Ok(outcome)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    const OURS: [Ipv4Addr; 2] = crate::net::DNS;
    const OWNER: Owner = Owner { pid: 1, started: 2 };

    /// A throwaway tree under HKCU, never the real keys.
    pub(crate) struct Scratch {
        root: String,
        pub place: Place,
    }

    impl Scratch {
        pub fn new() -> Scratch {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let root = format!(
                r"Software\quietvpn-test\{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::SeqCst)
            );
            let place = Place {
                hive: HKEY_CURRENT_USER,
                local: format!(r"{root}\local"),
                policy: format!(r"{root}\policy"),
                save: format!(r"{root}\save"),
            };
            Scratch { root, place }
        }

        pub fn put(&self, path: &str, values: &Values) {
            let key = Key::create(self.place.hive, path).unwrap();
            key.apply(values).unwrap();
        }

        pub fn get(&self, path: &str) -> Values {
            let key = Key::open(self.place.hive, path, KEY_READ).unwrap();
            key.map(|k| k.values().unwrap()).unwrap_or_default()
        }

        pub fn local(&self, name: &str) -> String {
            format!(r"{}\{name}", self.place.local)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let name = wide(&self.root);
            // SAFETY: a terminated string naming our own test tree.
            unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, name.as_ptr()) };
            // The shared parent goes with the last test; refused while in use.
            let parent = wide(r"Software\quietvpn-test");
            // SAFETY: a terminated string naming our own test key.
            unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, parent.as_ptr()) };
        }
    }

    fn multi(strings: &[&str]) -> Value {
        let mut units: Vec<u16> = Vec::new();
        for s in strings {
            units.extend(wide(s));
        }
        units.push(0);
        Value {
            kind: REG_MULTI_SZ,
            data: units.iter().flat_map(|u| u.to_le_bytes()).collect(),
        }
    }

    pub(crate) fn rule(namespace: &str, servers: &str) -> Values {
        [
            ("Name", multi(&[namespace])),
            (SERVERS, Value::text(servers)),
            (OPTIONS, Value::number(8)),
            ("Version", Value::number(2)),
            ("Comment", Value::text("mine")),
            ("DisplayName", Value::text("")),
        ]
        .into_iter()
        .map(|(n, v)| (n.to_string(), v))
        .collect()
    }

    /// A rule with things the override removes or rewrites.
    fn elaborate() -> Values {
        let mut values = rule(".", "198.51.100.1");
        values.insert(OPTIONS.into(), Value::number(0xa));
        values.insert(
            "DoHTemplate".into(),
            Value::text("https://r.example/dns-query"),
        );
        values.insert(
            "Odd".into(),
            Value {
                kind: REG_BINARY,
                data: vec![0, 1, 255],
            },
        );
        values
    }

    fn servers_of(values: &Values) -> Vec<String> {
        values[SERVERS].strings()
    }

    #[test]
    fn override_saves_first_and_restores_every_value() {
        let s = Scratch::new();
        let path = s.local("{a}");
        s.put(&path, &elaborate());
        let mut armed = false;
        let outcome = take(&s.place, &OURS, OWNER, || {
            armed = true;
            assert_eq!(s.get(&path), elaborate(), "changed before it was armed");
            assert_eq!(pending(&s.place).unwrap().unwrap().owner, OWNER);
            Ok(())
        })
        .unwrap();
        assert!(armed);
        assert_eq!(outcome.changed, 1);
        let now = s.get(&path);
        assert_eq!(servers_of(&now), ["103.86.96.100;103.86.99.100"]);
        assert_eq!(now[OPTIONS], Value::number(8));
        assert!(!now.contains_key("DoHTemplate") && !now.contains_key("Odd"));
        assert_eq!(now["Name"], elaborate()["Name"]);

        assert!(restore(&s.place).unwrap());
        assert_eq!(s.get(&path), elaborate());
        assert!(pending(&s.place).unwrap().is_none());
        assert!(!restore(&s.place).unwrap());
    }

    #[test]
    fn an_override_left_behind_is_never_saved_as_the_original() {
        let s = Scratch::new();
        let path = s.local("{a}");
        s.put(&path, &elaborate());
        take(&s.place, &OURS, OWNER, || Ok(())).unwrap();
        // The owner died without restoring; another connect comes along.
        let other = [Ipv4Addr::new(9, 9, 9, 9)];
        take(&s.place, &other, OWNER, || Ok(())).unwrap();
        assert_eq!(servers_of(&s.get(&path)), ["9.9.9.9"]);
        restore(&s.place).unwrap();
        assert_eq!(s.get(&path), elaborate());
    }

    #[test]
    fn a_failed_arm_changes_nothing() {
        let s = Scratch::new();
        let path = s.local("{a}");
        s.put(&path, &elaborate());
        let result = take(&s.place, &OURS, OWNER, || Err("no guard".into()));
        assert_eq!(result.unwrap_err(), "no guard");
        assert_eq!(s.get(&path), elaborate());
        assert!(pending(&s.place).unwrap().is_none());
    }

    #[test]
    fn a_half_written_override_is_undone() {
        let original = elaborate();
        let written = overridden(&original, &OURS);
        // Power lost after only some of the writes.
        for changed in [SERVERS, OPTIONS] {
            let mut current = original.clone();
            current.insert(changed.into(), written[changed].clone());
            assert_eq!(merged(&current, &original, &written), original);
        }
        let mut current = original.clone();
        current.remove("DoHTemplate");
        assert_eq!(merged(&current, &original, &written), original);
        assert_eq!(merged(&original, &original, &written), original);
    }

    #[test]
    fn someone_elses_new_resolver_is_kept() {
        let s = Scratch::new();
        let path = s.local("{a}");
        s.put(&path, &elaborate());
        take(&s.place, &OURS, OWNER, || Ok(())).unwrap();
        let theirs = rule(".", "8.8.4.4");
        s.put(&path, &theirs);
        assert!(restore(&s.place).unwrap());
        assert_eq!(s.get(&path), theirs);
        assert!(pending(&s.place).unwrap().is_none());
    }

    #[test]
    fn someone_elses_other_edit_is_kept_and_ours_is_undone() {
        let s = Scratch::new();
        let path = s.local("{a}");
        s.put(&path, &elaborate());
        take(&s.place, &OURS, OWNER, || Ok(())).unwrap();
        let mut edited = s.get(&path);
        edited.insert("Comment".into(), Value::text("edited meanwhile"));
        s.put(&path, &edited);
        restore(&s.place).unwrap();
        let mut expected = elaborate();
        expected.insert("Comment".into(), Value::text("edited meanwhile"));
        assert_eq!(s.get(&path), expected);
    }

    #[test]
    fn a_deleted_rule_stays_deleted() {
        let s = Scratch::new();
        let path = s.local("{a}");
        s.put(&path, &elaborate());
        take(&s.place, &OURS, OWNER, || Ok(())).unwrap();
        let name = wide(&path);
        // SAFETY: a terminated string naming a key in our test tree.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, name.as_ptr()) };
        assert!(restore(&s.place).unwrap());
        assert!(
            Key::open(HKEY_CURRENT_USER, &path, KEY_READ)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn only_catch_all_rules_that_are_not_tailscales_are_changed() {
        let s = Scratch::new();
        let split = rule(".corp.example", "198.51.100.7");
        let magic = rule(".", "100.100.100.100");
        let mut named = rule(".", "198.51.100.8");
        named.insert("Comment".into(), Value::text("Tailscale"));
        // A resolver of the owner's own on the tailnet is not Tailscale's rule.
        let own = rule(".", "100.100.20.30");
        s.put(&s.local("{split}"), &split);
        s.put(&s.local("{magic}"), &magic);
        s.put(&s.local("{named}"), &named);
        s.put(&s.local("{own}"), &own);
        let outcome = take(&s.place, &OURS, OWNER, || Ok(())).unwrap();
        assert_eq!(outcome.changed, 1);
        assert!(outcome.note.unwrap().contains("Tailscale"));
        for (name, before) in [
            ("{split}", &split),
            ("{magic}", &magic),
            ("{named}", &named),
        ] {
            assert_eq!(&s.get(&s.local(name)), before);
        }
        restore(&s.place).unwrap();
        assert_eq!(s.get(&s.local("{own}")), own);
    }

    #[test]
    fn group_policy_rules_are_reported_and_left_alone() {
        let s = Scratch::new();
        let by_policy = rule(".", "198.51.100.9");
        let path = format!(r"{}\{{p}}", s.place.policy);
        s.put(&path, &by_policy);
        s.put(&s.local("{a}"), &elaborate());
        let outcome = take(&s.place, &OURS, OWNER, || panic!("nothing to guard")).unwrap();
        assert_eq!(outcome.changed, 0);
        assert!(outcome.note.unwrap().contains("group policy"));
        assert_eq!(s.get(&path), by_policy);
        assert_eq!(s.get(&s.local("{a}")), elaborate());
    }

    #[test]
    fn nothing_to_override_needs_no_guard() {
        let s = Scratch::new();
        let none = take(&s.place, &OURS, OWNER, || panic!("nothing to guard")).unwrap();
        assert_eq!(none, Outcome::default());
    }
}
