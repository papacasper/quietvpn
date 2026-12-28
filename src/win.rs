//! Small wrappers over process, event and handle APIs.

use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, GetLastError, HANDLE,
    HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Console::{
    GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, GetCurrentProcess, OpenEventW, OpenProcess,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW, ResetEvent,
    SetEvent, TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::UI::Shell::IsUserAnAdmin;

use crate::Result;

const SYNCHRONIZE: u32 = 0x0010_0000;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub fn last_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

pub fn is_elevated() -> bool {
    // SAFETY: no arguments.
    unsafe { IsUserAnAdmin() != 0 }
}

pub fn system32() -> Result<PathBuf> {
    let mut buffer = [0u16; 260];
    // SAFETY: the length passed matches the buffer.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err(last_error("GetSystemDirectory"));
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buffer[..len])))
}

/// Stop children from holding the caller's pipes open (which would hang a shell).
pub fn keep_std_handles_private() {
    for id in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // SAFETY: an invalid or absent handle only makes the call fail.
        unsafe { SetHandleInformation(GetStdHandle(id), HANDLE_FLAG_INHERIT, 0) };
    }
}

/// An owned kernel handle.
pub struct Handle(HANDLE);

// SAFETY: event and process handles may be used from any thread.
unsafe impl Send for Handle {}
// SAFETY: as above; the wrapped calls are thread-safe.
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe { CloseHandle(self.0) };
    }
}

impl Handle {
    /// True once the event is set or the process has exited. Errors count as signalled.
    pub fn wait(&self, millis: u32) -> bool {
        // SAFETY: the handle is open.
        unsafe { WaitForSingleObject(self.0, millis) != WAIT_TIMEOUT }
    }

    /// Manual-reset named event; `None` if it already exists.
    pub fn create_event(name: &str) -> Result<Option<Handle>> {
        let name = wide(name);
        // SAFETY: `name` is NUL-terminated.
        unsafe {
            let h = CreateEventW(std::ptr::null(), 1, 0, name.as_ptr());
            let code = GetLastError();
            if h.is_null() {
                return if code == ERROR_ACCESS_DENIED {
                    Ok(None)
                } else {
                    Err(last_error("CreateEvent"))
                };
            }
            let handle = Handle(h);
            Ok((code != ERROR_ALREADY_EXISTS).then_some(handle))
        }
    }

    pub fn set(&self) {
        // SAFETY: the handle is open.
        unsafe { SetEvent(self.0) };
    }

    pub fn reset(&self) {
        // SAFETY: the handle is open.
        unsafe { ResetEvent(self.0) };
    }

    /// For waiting on several handles; valid while `self` is.
    pub fn raw(&self) -> HANDLE {
        self.0
    }

    pub fn process_to_watch(pid: u32) -> Option<Handle> {
        // SAFETY: plain call; a null result is handled.
        let h = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        (!h.is_null()).then(|| Handle(h))
    }
}

pub fn event_exists(name: &str) -> bool {
    let name = wide(name);
    // SAFETY: `name` is NUL-terminated.
    unsafe {
        let h = OpenEventW(SYNCHRONIZE, 0, name.as_ptr());
        if h.is_null() {
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        CloseHandle(h);
        true
    }
}

/// Set an existing event. `Ok(false)` if nobody has it open.
pub fn signal_event(name: &str) -> Result<bool> {
    let wname = wide(name);
    // SAFETY: `wname` is NUL-terminated; the handle is closed by `Handle`.
    unsafe {
        let h = OpenEventW(EVENT_MODIFY_STATE, 0, wname.as_ptr());
        if h.is_null() {
            return match GetLastError() {
                ERROR_ACCESS_DENIED => Err("access denied; run from an elevated shell".into()),
                _ => Ok(false),
            };
        }
        let handle = Handle(h);
        if SetEvent(handle.0) == 0 {
            return Err(last_error("SetEvent"));
        }
    }
    Ok(true)
}

/// Kill `pid` only if it is running `ours`.
pub fn terminate_image(pid: u32, ours: &std::path::Path) -> Result<()> {
    // SAFETY: the handle is checked and owned; the buffer length is passed correctly.
    unsafe {
        let h = OpenProcess(
            PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
            0,
            pid,
        );
        if h.is_null() {
            return Err(last_error("OpenProcess"));
        }
        let handle = Handle(h);
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        if QueryFullProcessImageNameW(handle.0, 0, buffer.as_mut_ptr(), &mut len) == 0 {
            return Err(last_error("QueryFullProcessImageName"));
        }
        let image = String::from_utf16_lossy(&buffer[..len as usize]);
        if !image.eq_ignore_ascii_case(&ours.to_string_lossy()) {
            return Err(format!("process {pid} is not this program; not killing it"));
        }
        if TerminateProcess(handle.0, 1) == 0 {
            return Err(last_error("TerminateProcess"));
        }
    }
    Ok(())
}

/// End this process at once. Windows then removes the adapter it owns.
pub fn die(code: u32) -> ! {
    // SAFETY: the current-process pseudo handle is always valid.
    unsafe { TerminateProcess(GetCurrentProcess(), code) };
    std::process::abort()
}
