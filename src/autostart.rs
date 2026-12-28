//! Starting the window at sign-in: a copy of the programs where only
//! administrators can change them, and a logon task that runs that copy.
//!
//! The task runs elevated without a prompt, so it must never point at a file an
//! ordinary user can replace.

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::{Result, dnsguard, private, wg, win};

/// Everything loaded at run time that does not come with Windows.
const FILES: [&str; 3] = ["quietvpn.exe", GUI, DLL];
const GUI: &str = "quietvpn-gui.exe";
const DLL: &str = "wireguard.dll";

/// Tells the window that it was started by the task: tray only.
pub const STARTUP_FLAG: &str = "--startup";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The logon task exists and is not disabled.
    pub enabled: bool,
    /// The installed window program is there.
    pub installed: bool,
    /// The installed copy is not the build that is asking.
    pub differs: bool,
}

/// Where the installed copy lives.
pub fn install_dir() -> Result<PathBuf> {
    Ok(dnsguard::install_dir()?.join("app"))
}

pub fn status() -> Result<Status> {
    let target = install_dir()?;
    let installed = target.join(GUI).is_file();
    let enabled = query(&task_name(&user_sid()?))?.is_some_and(|xml| is_enabled(&xml));
    Ok(Status {
        enabled,
        installed,
        differs: installed && differs(&own_dir()?, &target),
    })
}

/// Install or update the copy, then point the logon task at it.
pub fn enable() -> Result<()> {
    if !win::is_elevated() {
        return Err("starting at sign-in needs an elevated (administrator) shell to set up".into());
    }
    // Read once and install exactly what was checked.
    let files = read_files(&own_dir()?)?;
    if !files
        .iter()
        .any(|(name, bytes)| *name == DLL && wg::is_pinned(bytes))
    {
        return Err("wireguard.dll beside this program is not the pinned one".into());
    }
    let root = dnsguard::private_dir()?;
    let target = root.join("app");
    private::shared_folder(&target)?;
    for (name, bytes) in &files {
        replace(&target.join(name), bytes)?;
    }

    let sid = user_sid()?;
    let definition = root.join("startup-task.xml");
    dnsguard::write_utf16(&definition, &task_xml(&target.join(GUI), &sid))?;
    let registered = dnsguard::schtasks(&[
        "/create",
        "/tn",
        &task_name(&sid),
        "/xml",
        &definition.display().to_string(),
        "/f",
    ]);
    let _ = std::fs::remove_file(&definition);
    registered.map_err(|e| format!("cannot set up the sign-in task: {e}"))
}

/// Remove the logon task. The installed files stay.
pub fn disable() -> Result<()> {
    let name = task_name(&user_sid()?);
    if query(&name)?.is_none() {
        return Ok(());
    }
    let deleted = dnsguard::schtasks(&["/delete", "/tn", &name, "/f"]);
    if query(&name)?.is_some() {
        let why = deleted.err().unwrap_or_else(|| "it is still there".into());
        return Err(format!(
            "cannot remove the sign-in task (administrator rights are needed): {why}"
        ));
    }
    Ok(())
}

fn own_dir() -> Result<PathBuf> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok(exe.parent().ok_or("this program has no folder")?.to_owned())
}

fn read_files(source: &Path) -> Result<Vec<(&'static str, Vec<u8>)>> {
    FILES
        .iter()
        .map(|&name| {
            let path = source.join(name);
            std::fs::read(&path)
                .map(|bytes| (name, bytes))
                .map_err(|e| format!("cannot install, {}: {e}", path.display()))
        })
        .collect()
}

/// Whether any file present beside this program is not what is installed.
fn differs(source: &Path, target: &Path) -> bool {
    FILES.iter().any(|name| {
        std::fs::read(source.join(name))
            .is_ok_and(|own| !std::fs::read(target.join(name)).is_ok_and(|have| have == own))
    })
}

/// Put `bytes` at `path`. A program or DLL in use cannot be overwritten, but it
/// can be renamed out of the way.
fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    if std::fs::read(path).is_ok_and(|have| have == bytes) {
        return Ok(());
    }
    let failed = |e: std::io::Error| format!("installing {}: {e}", path.display());
    let beside = |suffix: String| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    let fresh = beside(".new".into());
    std::fs::write(&fresh, bytes).map_err(failed)?;
    // Earlier leftovers go once nothing runs them; until then take a free name.
    let mut old = None;
    for n in 0..100 {
        let candidate = beside(format!(".old{n}"));
        let _ = std::fs::remove_file(&candidate);
        if old.is_none() && !candidate.exists() {
            old = Some(candidate);
        }
    }
    let old = old.ok_or_else(|| format!("too many old copies of {}", path.display()))?;
    let had = path.exists();
    if had {
        std::fs::rename(path, &old).map_err(failed)?;
    }
    if let Err(e) = std::fs::rename(&fresh, path) {
        if had {
            let _ = std::fs::rename(&old, path);
        }
        return Err(failed(e));
    }
    let _ = std::fs::remove_file(&old);
    Ok(())
}

/// The account's security identifier, as text.
fn user_sid() -> Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the out pointer is valid; the handle is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(win::last_error("reading who is signed in"));
    }
    let mut buffer = [0u64; 32];
    let mut needed = 0;
    let size = size_of_val(&buffer) as u32;
    // SAFETY: the buffer is aligned for TOKEN_USER and its length is passed.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut needed,
        )
    };
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(token) };
    if ok == 0 {
        return Err(win::last_error("reading who is signed in"));
    }
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: the call above filled a TOKEN_USER whose SID points into `buffer`;
    // the string is copied and freed once.
    unsafe {
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(win::last_error("reading who is signed in"));
        }
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(result)
    }
}

/// One task per account.
fn task_name(sid: &str) -> String {
    format!("quietvpn at sign-in {sid}")
}

fn task_xml(program: &Path, sid: &str) -> String {
    let escape = |path: &Path| {
        path.display()
            .to_string()
            .replace('&', "&amp;")
            .replace('<', "&lt;")
    };
    let folder = program.parent().map(escape).unwrap_or_default();
    let program = escape(program);
    // Priority 5 is normal; the default for tasks is below normal, which the
    // tunnel process would inherit.
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts quietvpn in the tray when you sign in.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <UserId>{sid}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{program}</Command>
      <Arguments>{STARTUP_FLAG}</Arguments>
      <WorkingDirectory>{folder}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"#
    )
}

/// The task's definition, or `None` if there is no such task.
fn query(name: &str) -> Result<Option<String>> {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let output = Command::new(win::system32()?.join("schtasks.exe"))
        .args(["/query", "/tn", name, "/xml"])
        .stdin(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("starting schtasks.exe: {e}"))?;
    Ok(output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned()))
}

/// Task Scheduler only writes `Enabled` when something is switched off or says so.
fn is_enabled(xml: &str) -> bool {
    !xml.contains("<Enabled>false</Enabled>")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let path =
                std::env::temp_dir().join(format!("quietvpn-test-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&path).unwrap();
            Folder(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const PROGRAM: &str = r"C:\Program Files\quietvpn\app\quietvpn-gui.exe";

    #[test]
    fn task_runs_the_installed_copy_without_limits() {
        let xml = task_xml(Path::new(PROGRAM), "S-1-5-21-1-2-3-1001");
        for wanted in [
            "<RunLevel>HighestAvailable</RunLevel>",
            "<LogonType>InteractiveToken</LogonType>",
            "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
            "<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>",
            "<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>",
            "<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
            "<Arguments>--startup</Arguments>",
        ] {
            assert!(xml.contains(wanted), "{wanted}");
        }
        assert!(xml.contains(&format!("<Command>{PROGRAM}</Command>")));
        assert!(is_enabled(&xml));
        assert!(!is_enabled("<Settings><Enabled>false</Enabled></Settings>"));
    }

    /// Task Scheduler checks the definition and registers nothing (flag 1).
    #[test]
    fn task_scheduler_accepts_the_definition() {
        let dir = Folder::new("task");
        let file = dir.0.join("task.xml");
        let xml = task_xml(Path::new(PROGRAM), &user_sid().unwrap());
        dnsguard::write_utf16(&file, &xml).unwrap();
        let script = format!(
            "$ErrorActionPreference='Stop'; $s=New-Object -ComObject Schedule.Service; \
             $s.Connect(); $null=$s.GetFolder('\\').RegisterTask('quietvpn-validate', \
             [IO.File]::ReadAllText('{}'), 1, $null, $null, 3)",
            file.display()
        );
        let output = Command::new(
            win::system32()
                .unwrap()
                .join(r"WindowsPowerShell\v1.0\powershell.exe"),
        )
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn a_newer_build_shows_and_replaces_the_installed_copy() {
        let (source, target) = (Folder::new("source"), Folder::new("target"));
        for name in FILES {
            std::fs::write(source.0.join(name), b"new").unwrap();
        }
        assert!(differs(&source.0, &target.0));
        for (name, bytes) in read_files(&source.0).unwrap() {
            replace(&target.0.join(name), &bytes).unwrap();
        }
        assert!(!differs(&source.0, &target.0));
        std::fs::write(source.0.join(GUI), b"newer").unwrap();
        assert!(differs(&source.0, &target.0));
        std::fs::remove_file(source.0.join(DLL)).unwrap();
        assert!(read_files(&source.0).is_err());
    }

    #[test]
    fn a_running_program_can_be_replaced() {
        let dir = Folder::new("running");
        let program = dir.0.join("busy.exe");
        std::fs::copy(win::system32().unwrap().join("PING.EXE"), &program).unwrap();
        let mut child = Command::new(&program)
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let replaced = replace(&program, b"next build");
        let again = replace(&program, b"the one after");
        let _ = child.kill();
        let _ = child.wait();
        replaced.unwrap();
        again.unwrap();
        assert_eq!(std::fs::read(&program).unwrap(), b"the one after");
    }
}
