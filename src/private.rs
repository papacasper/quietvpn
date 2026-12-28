//! Locks that only SYSTEM and Administrators can take, hold or even see.
//!
//! A named mutex or event will not do: any user may create a `Global\` name
//! first and so block or impersonate its owner. A file held open inside a folder
//! that only administrators can use has no such opening. Windows releases it
//! when the holder dies.

use std::fs::{File, OpenOptions};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    SECURITY_ATTRIBUTES, SetFileSecurityW,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_ALWAYS,
};

use crate::Result;
use crate::win::{self, wide};

/// Owned by Administrators; full access for SYSTEM and Administrators, nothing
/// inherited and nobody else.
const FILE_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// The same for a folder and everything made in it.
const FOLDER_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// As above, but users may read and run what is inside.
const SHARED_SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn new(sddl: &str) -> Result<Descriptor> {
        let text = wide(sddl);
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: a terminated string and a valid out pointer; freed on drop.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(win::last_error("building a security descriptor"));
        }
        Ok(Descriptor(descriptor))
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the conversion, freed once.
        unsafe { LocalFree(self.0) };
    }
}

fn path_wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn restrict(path: &Path, sddl: &str) -> Result<()> {
    let descriptor = Descriptor::new(sddl)?;
    let name = path_wide(path);
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    // SAFETY: a terminated path and a descriptor alive for the call.
    if unsafe { SetFileSecurityW(name.as_ptr(), what, descriptor.0) } == 0 {
        return Err(win::last_error(&format!("securing {}", path.display())));
    }
    Ok(())
}

/// Create the folder if needed and close it to everyone but SYSTEM and
/// Administrators.
pub fn folder(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|e| format!("creating {}: {e}", path.display()))?;
    restrict(path, FOLDER_SDDL)
}

/// Create the folder if needed so that only SYSTEM and Administrators can
/// change it, while users can still run the programs in it.
pub fn shared_folder(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path).map_err(|e| format!("creating {}: {e}", path.display()))?;
    restrict(path, SHARED_SDDL)
}

/// Close an existing file in the same way.
pub fn file(path: &Path) -> Result<()> {
    restrict(path, FILE_SDDL)
}

fn try_claim(path: &Path) -> Result<Option<File>> {
    let descriptor = Descriptor::new(FILE_SDDL)?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let name = path_wide(path);
    // Sharing only reads keeps out every other claim, which asks to write.
    // SAFETY: the path, attributes and descriptor outlive the call; the new
    // handle is given to `File`, which closes it.
    unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ,
            &attributes,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        );
        if handle != INVALID_HANDLE_VALUE {
            return Ok(Some(File::from_raw_handle(handle)));
        }
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
        return Ok(None);
    }
    Err(format!("locking {}: {error}", path.display()))
}

/// Hold `path` exclusively for as long as the result lives, trying for up to
/// `wait`. `None` if someone else still has it.
pub fn claim(path: &Path, wait: Duration) -> Result<Option<File>> {
    let deadline = Instant::now() + wait;
    loop {
        if let Some(file) = try_claim(path)? {
            return Ok(Some(file));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether someone holds `path`. Looking takes nothing for longer than a moment,
/// which a claim that waits rides out.
pub fn is_claimed(path: &Path) -> bool {
    OpenOptions::new()
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(path)
        .is_err_and(|e| e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSecurityDescriptorToStringSecurityDescriptorW;
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, CreateWellKnownSid, DISABLE_MAX_PRIVILEGE, GetFileSecurityW,
        ImpersonateLoggedOnUser, RevertToSelf, SID_AND_ATTRIBUTES, TOKEN_ALL_ACCESS,
        WinBuiltinAdministratorsSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// A locked-down folder under the temporary folder, removed on drop.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let path =
                std::env::temp_dir().join(format!("quietvpn-test-{name}-{}", std::process::id()));
            folder(&path).unwrap();
            Folder(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Only an administrator may give a file to Administrators.
    fn elevated() -> bool {
        let elevated = win::is_elevated();
        if !elevated {
            eprintln!("skipped: needs an elevated shell");
        }
        elevated
    }

    fn sddl_of(path: &Path) -> String {
        let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let name = path_wide(path);
        let mut buffer = [0u64; 128];
        let mut needed = 0;
        let mut text: *mut u16 = ptr::null_mut();
        // SAFETY: lengths match the buffers; the string is freed after copying.
        unsafe {
            let size = size_of_val(&buffer) as u32;
            let descriptor = buffer.as_mut_ptr().cast();
            assert_ne!(
                GetFileSecurityW(name.as_ptr(), what, descriptor, size, &mut needed),
                0
            );
            assert_ne!(
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor,
                    SDDL_REVISION_1,
                    what,
                    &mut text,
                    ptr::null_mut(),
                ),
                0
            );
            let length = (0..).take_while(|&i| *text.add(i) != 0).count();
            let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
            LocalFree(text.cast());
            result
        }
    }

    /// Run `work` as this user without the Administrators group, which is what
    /// an unelevated program of theirs has.
    fn without_administrators<T>(work: impl FnOnce() -> T) -> T {
        // SAFETY: every out pointer and length matches; handles closed once.
        unsafe {
            let mut sid = [0u32; 17];
            let mut size = size_of_val(&sid) as u32;
            assert_ne!(
                CreateWellKnownSid(
                    WinBuiltinAdministratorsSid,
                    ptr::null_mut(),
                    sid.as_mut_ptr().cast(),
                    &mut size,
                ),
                0
            );
            let disabled = SID_AND_ATTRIBUTES {
                Sid: sid.as_mut_ptr().cast(),
                Attributes: 0,
            };
            let mut own: HANDLE = ptr::null_mut();
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own),
                0
            );
            let mut restricted: HANDLE = ptr::null_mut();
            assert_ne!(
                CreateRestrictedToken(
                    own,
                    DISABLE_MAX_PRIVILEGE,
                    1,
                    &disabled,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    &mut restricted,
                ),
                0
            );
            assert_ne!(ImpersonateLoggedOnUser(restricted), 0);
            let result = work();
            assert_ne!(RevertToSelf(), 0);
            CloseHandle(restricted);
            CloseHandle(own);
            result
        }
    }

    #[test]
    fn only_system_and_administrators_are_named() {
        if !elevated() {
            return;
        }
        let dir = Folder::new("descriptor");
        assert_eq!(sddl_of(&dir.0), FOLDER_SDDL);
        let lock = dir.0.join("a.lock");
        let _held = claim(&lock, Duration::ZERO).unwrap().unwrap();
        assert_eq!(sddl_of(&lock), FILE_SDDL);
        // A file made the ordinary way inherits the folder's limits.
        let other = dir.0.join("other");
        std::fs::write(&other, b"x").unwrap();
        let inherited = sddl_of(&other);
        for who in [";;;BU)", ";;;AU)", ";;;WD)"] {
            assert!(!inherited.contains(who), "{inherited}");
        }
    }

    #[test]
    fn a_user_without_administrator_rights_cannot_open_or_create() {
        if !elevated() {
            return;
        }
        let dir = Folder::new("outsider");
        let lock = dir.0.join("a.lock");
        drop(claim(&lock, Duration::ZERO).unwrap().unwrap());
        let denied = Some(ERROR_ACCESS_DENIED as i32);
        let (read, create) = without_administrators(|| {
            (
                File::open(&lock).map(drop),
                File::create(dir.0.join("squat")).map(drop),
            )
        });
        assert_eq!(read.unwrap_err().raw_os_error(), denied);
        assert_eq!(create.unwrap_err().raw_os_error(), denied);
    }

    #[test]
    fn users_can_read_but_not_change_a_shared_folder() {
        if !elevated() {
            return;
        }
        let dir = Folder::new("shared");
        shared_folder(&dir.0).unwrap();
        let program = dir.0.join("program.exe");
        std::fs::write(&program, b"x").unwrap();
        let denied = Some(ERROR_ACCESS_DENIED as i32);
        let (read, write, create, rename) = without_administrators(|| {
            (
                std::fs::read(&program),
                OpenOptions::new().write(true).open(&program).map(drop),
                File::create(dir.0.join("planted.dll")).map(drop),
                std::fs::rename(&program, dir.0.join("moved")),
            )
        });
        assert_eq!(read.unwrap(), b"x");
        for refused in [write, create, rename] {
            assert_eq!(refused.unwrap_err().raw_os_error(), denied);
        }
    }

    #[test]
    fn one_holder_at_a_time() {
        if !elevated() {
            return;
        }
        let dir = Folder::new("claim");
        let lock = dir.0.join("a.lock");
        assert!(!is_claimed(&lock));
        let held = claim(&lock, Duration::ZERO).unwrap().unwrap();
        assert!(is_claimed(&lock));
        assert!(claim(&lock, Duration::from_millis(120)).unwrap().is_none());
        drop(held);
        assert!(!is_claimed(&lock));
        assert!(claim(&lock, Duration::ZERO).unwrap().is_some());
    }
}
