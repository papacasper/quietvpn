//! Makes sure an overridden DNS rule is put back whatever happens to the tunnel.
//!
//! Before the rule is changed, a scheduled task running as SYSTEM starts a copy
//! of this program (`dns-guard`). It is outside the tunnel's process tree and
//! has another name, waits for the tunnel process to end and then restores. The
//! task also runs at boot, at sign in and every minute, so a reboot, a power cut
//! or a killed guard are covered. It removes itself once nothing is saved.
//!
//! The copy, the task definition and the saved rule are all in places only
//! administrators can write.

use std::fs::File;
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_STATUS,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};

use crate::nrpt::{self, Outcome, Owner, Place};
use crate::win::{self, Handle, wide};
use crate::{Result, net, private};

const TASK: &str = "quietvpn DNS restore";
/// Files held open as locks, in the private folder.
const GUARD_LOCK: &str = "guard.running";
const LOCK: &str = "nrpt.lock";
const SYNCHRONIZE: u32 = 0x0010_0000;

/// Held while the saved copy or the rules are read or changed.
struct Lock {
    _file: File,
}

impl Lock {
    fn take() -> Result<Lock> {
        let file = private::claim(&private_dir()?.join(LOCK), Duration::from_secs(30))?
            .ok_or("the DNS rule is locked by another quietvpn process")?;
        Ok(Lock { _file: file })
    }
}

/// The folder for the guard's copy, locks and log, closed to ordinary users.
pub(crate) fn private_dir() -> Result<PathBuf> {
    let dir = install_dir()?;
    private::folder(&dir)?;
    Ok(dir)
}

/// When the process with this id started, if it is running.
fn started(pid: u32) -> Option<u64> {
    // SAFETY: plain call; a null result is handled.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: an open handle and four valid out pointers; closed once.
    unsafe {
        let running =
            WaitForSingleObject(handle, 0) == windows_sys::Win32::Foundation::WAIT_TIMEOUT;
        let ok = GetProcessTimes(handle, created, exited, kernel, user) != 0;
        CloseHandle(handle);
        (running && ok)
            .then(|| u64::from(times[0].dwHighDateTime) << 32 | u64::from(times[0].dwLowDateTime))
    }
}

pub fn this_process() -> Result<Owner> {
    let pid = std::process::id();
    let started = started(pid).ok_or("cannot read our own start time")?;
    Ok(Owner { pid, started })
}

fn alive(owner: Owner) -> bool {
    started(owner.pid) == Some(owner.started)
}

/// Make Windows read the rules again. Best effort: it also notices by itself.
fn reload() {
    let (manager_access, name) = (SC_MANAGER_CONNECT, wide("Dnscache"));
    // SAFETY: handles are checked and each is closed once.
    unsafe {
        let manager = OpenSCManagerW(ptr::null(), ptr::null(), manager_access);
        if !manager.is_null() {
            let service = OpenServiceW(manager, name.as_ptr(), SERVICE_PAUSE_CONTINUE);
            if !service.is_null() {
                let mut status = SERVICE_STATUS::default();
                ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &mut status);
                CloseServiceHandle(service);
            }
            CloseServiceHandle(manager);
        }
    }
    net::flush_dns_cache();
}

/// An override in force. Dropping it puts the rules back; if this process dies
/// without that, the guard does.
pub struct Override(());

impl Drop for Override {
    fn drop(&mut self) {
        // On failure the guard keeps trying after this process has gone.
        let _ = recover();
    }
}

/// Point catch-all rules at `servers` for as long as the result is held.
pub fn override_rules(servers: &[std::net::Ipv4Addr]) -> Result<(Option<Override>, Outcome)> {
    let owner = this_process()?;
    let outcome = {
        let _lock = Lock::take()?;
        nrpt::take(&Place::system(), servers, owner, arm)?
    };
    if outcome.changed == 0 {
        return Ok((None, outcome));
    }
    reload();
    Ok((Some(Override(())), outcome))
}

/// Put back anything still saved. Call only when the process that overrode the
/// rules is this one or is gone. Returns whether there was anything.
pub fn recover() -> Result<bool> {
    let restored = {
        let _lock = Lock::take()?;
        nrpt::restore(&Place::system())?
    };
    if restored {
        reload();
    }
    Ok(restored)
}

pub(crate) fn install_dir() -> Result<PathBuf> {
    let mut path: *mut u16 = ptr::null_mut();
    // Asked of Windows rather than the environment, which a user can change.
    // SAFETY: on success `path` is a terminated string that we free.
    unsafe {
        let code = SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, ptr::null_mut(), &mut path);
        if code != 0 {
            CoTaskMemFree(path.cast());
            return Err(format!("cannot find Program Files (error {code:#x})"));
        }
        let length = (0..).take_while(|&i| *path.add(i) != 0).count();
        let text = std::ffi::OsString::from_wide(std::slice::from_raw_parts(path, length));
        CoTaskMemFree(path.cast());
        Ok(PathBuf::from(text).join("quietvpn"))
    }
}

/// Copy this program to where the task runs it from.
fn install_copy(dir: &Path) -> Result<PathBuf> {
    let source = std::env::current_exe().map_err(|e| e.to_string())?;
    let target = dir.join("quietvpn-dnsguard.exe");
    let wanted =
        std::fs::read(&source).map_err(|e| format!("reading {}: {e}", source.display()))?;
    if std::fs::read(&target).is_ok_and(|have| have == wanted) {
        private::file(&target)?;
        return Ok(target);
    }
    // A running copy cannot be overwritten, but it can be renamed.
    let old = dir.join("quietvpn-dnsguard.old");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::rename(&target, &old);
    std::fs::write(&target, wanted).map_err(|e| format!("writing {}: {e}", target.display()))?;
    // Nobody else may hold it open, which would stop the task from running it.
    private::file(&target)?;
    Ok(target)
}

fn task_xml(program: &Path) -> String {
    let program = program
        .display()
        .to_string()
        .replace('&', "&amp;")
        .replace('<', "&lt;");
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Puts this PC's DNS rule back after quietvpn stops unexpectedly.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger />
    <LogonTrigger />
    <TimeTrigger>
      <StartBoundary>2020-01-01T00:00:00</StartBoundary>
      <Repetition><Interval>PT1M</Interval></Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>4</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{program}</Command>
      <Arguments>dns-guard</Arguments>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// UTF-16 with a byte order mark, which the task tool expects.
pub(crate) fn write_utf16(path: &Path, text: &str) -> Result<()> {
    let bytes: Vec<u8> = std::iter::once(0xfeff)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    std::fs::write(path, bytes).map_err(|e| format!("writing {}: {e}", path.display()))
}

pub(crate) fn schtasks(args: &[&str]) -> Result<()> {
    net::run("schtasks.exe", args)
}

/// Register the task and wait until the guard is running.
fn arm() -> Result<()> {
    let dir = private_dir()?;
    let program = install_copy(&dir)?;
    let definition = dir.join("dnsguard-task.xml");
    write_utf16(&definition, &task_xml(&program))?;
    let definition = definition.display().to_string();
    schtasks(&["/create", "/tn", TASK, "/xml", &definition, "/f"])
        .map_err(|e| format!("cannot set up the DNS restore task: {e}"))?;
    let running = dir.join(GUARD_LOCK);
    let deadline = Instant::now() + Duration::from_secs(15);
    while !private::is_claimed(&running) {
        // Repeated: a guard that is just leaving makes a start be ignored.
        schtasks(&["/run", "/tn", TASK])
            .map_err(|e| format!("cannot start the DNS restore task: {e}"))?;
        for _ in 0..20 {
            if private::is_claimed(&running) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if Instant::now() > deadline {
            let _ = schtasks(&["/delete", "/tn", TASK, "/f"]);
            return Err("the DNS restore guard did not start; DNS was not changed".into());
        }
    }
    Ok(())
}

fn log(message: &str) {
    let Ok(dir) = install_dir() else { return };
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("dnsguard.log"))
    {
        let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        let _ = writeln!(file, "{now} [{}] {message}", std::process::id());
    }
}

/// Wait out the owner of the saved rule, then restore. Returns once nothing is
/// saved, with `lock`'s result still held so `done` runs under it.
fn watch<L>(
    place: &Place,
    lock: impl Fn() -> Result<L>,
    alive: impl Fn(Owner) -> bool,
    restored: impl Fn(),
    done: impl FnOnce(),
) {
    let mut last_error = String::new();
    loop {
        let held = lock();
        let step = match &held {
            Err(e) => Err(e.clone()),
            Ok(_) => match nrpt::pending(place) {
                Ok(None) => break done(),
                Ok(Some(save)) if alive(save.owner) => Ok(Some(save.owner)),
                Ok(Some(_)) => nrpt::restore(place).map(|_| {
                    restored();
                    None
                }),
                Err(e) => Err(e),
            },
        };
        drop(held);
        match step {
            Ok(None) => {}
            // Woken the moment the owner ends; looks again now and then in case
            // it restored the rule itself and stayed alive.
            Ok(Some(owner)) => match Handle::process_to_watch(owner.pid) {
                Some(process) => {
                    process.wait(2000);
                }
                None => std::thread::sleep(Duration::from_millis(500)),
            },
            Err(e) => {
                if e != last_error {
                    log(&e);
                    last_error = e;
                }
                std::thread::sleep(Duration::from_secs(3));
            }
        }
    }
}

/// Entry point of the guard process.
pub fn run() -> Result<()> {
    if !win::is_elevated() {
        return Err("needs elevation".into());
    }
    // Waiting a little rides out someone looking whether a guard is there.
    let lock = private_dir()?.join(GUARD_LOCK);
    let Some(running) = private::claim(&lock, Duration::from_secs(1))? else {
        return Ok(());
    };
    watch(
        &Place::system(),
        Lock::take,
        alive,
        || {
            reload();
            log("restored the DNS rule");
        },
        move || {
            let _ = schtasks(&["/delete", "/tn", TASK, "/f"]);
            // Gone before the lock is released, so a new override starts anew.
            drop(running);
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nrpt::tests::{Scratch, rule};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    /// The crash path, on a scratch key: a killed owner's override is undone.
    #[test]
    fn a_killed_owner_is_noticed_and_the_rule_restored() {
        let scratch = Scratch::new();
        let path = scratch.local("{a}");
        let original = rule(".", "198.51.100.1");
        scratch.put(&path, &original);

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let ping = win::system32().unwrap().join("ping.exe");
        let mut child = Command::new(ping)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        let owner = Owner {
            pid: child.id(),
            started: started(child.id()).unwrap(),
        };
        nrpt::take(&scratch.place, &net::DNS, owner, || Ok(())).unwrap();
        assert!(alive(owner));
        assert!(!alive(Owner {
            started: owner.started + 1,
            ..owner
        }));

        let place = scratch.place.clone();
        let (finished, wait) = std::sync::mpsc::channel();
        // The registry handle is a plain number for HKCU.
        let hive = place.hive as usize;
        let (local, policy, save) = (place.local, place.policy, place.save);
        std::thread::spawn(move || {
            let place = Place {
                hive: hive as _,
                local,
                policy,
                save,
            };
            watch(&place, || Ok(()), alive, || {}, || {});
            finished.send(()).unwrap();
        });
        assert!(wait.recv_timeout(Duration::from_secs(3)).is_err());
        assert_ne!(scratch.get(&path), original);

        let killed = Instant::now();
        child.kill().unwrap();
        child.wait().unwrap();
        wait.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(killed.elapsed() < Duration::from_secs(3));
        assert_eq!(scratch.get(&path), original);
    }

    #[test]
    fn the_task_covers_boot_and_battery() {
        let xml = task_xml(Path::new(r"C:\Program Files\a&b\g.exe"));
        for part in [
            "<BootTrigger />",
            "<LogonTrigger />",
            "<Interval>PT1M</Interval>",
            "S-1-5-18",
            "<DisallowStartIfOnBatteries>false",
            "<StopIfGoingOnBatteries>false",
            "<ExecutionTimeLimit>PT0S",
            r"a&amp;b\g.exe",
        ] {
            assert!(xml.contains(part), "{part}");
        }
    }
}
