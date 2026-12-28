//! Waits for the tunnel record, the token or the tunnel process to change.
//! Nothing here polls: the thread sleeps until Windows wakes it.

use quietvpn::gui::state::Observation;
use quietvpn::{killswitch, store, tunnel, win};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FindFirstChangeNotificationW, FindNextChangeNotification,
};
use windows_sys::Win32::System::Threading::{INFINITE, WaitForMultipleObjects};

pub fn observe() -> Observation {
    // The order matters: a tunnel seen running has written its record, or is
    // about to and will wake the watcher when it does.
    Observation {
        running: tunnel::is_running(),
        signed_in: store::has_token(),
        state: tunnel::read_state(),
        blocked: killswitch::installed().is_some(),
    }
}

/// The parts of an observation that can change what is on screen.
fn visible(now: &Observation) -> impl PartialEq + use<> {
    let state = now.state.as_ref().filter(|_| now.running);
    let minutes = state.map(|s| super::app::unix_now().saturating_sub(s.connected_at) / 60);
    (
        now.running,
        now.signed_in,
        now.blocked,
        now.state.as_ref().map(|s| (s.phase, s.pid)),
        state.map(|s| (s.server.clone(), s.city.clone(), s.exit_ip.clone())),
        minutes,
    )
}

/// Calls `changed` from a new thread whenever something visible changes.
pub fn start(changed: impl Fn(Observation) + Send + 'static) -> quietvpn::Result<()> {
    let dir = store::data_dir()?;
    let name = win::wide(&dir.to_string_lossy());
    let filter =
        FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE | FILE_NOTIFY_CHANGE_SIZE;
    // SAFETY: `name` is NUL-terminated.
    let folder = unsafe { FindFirstChangeNotificationW(name.as_ptr(), 0, filter) };
    if folder == INVALID_HANDLE_VALUE {
        return Err(win::last_error("watching the data folder"));
    }
    // Handles are plain numbers to the system and may move between threads.
    let folder = folder as usize;
    std::thread::spawn(move || {
        let folder = folder as HANDLE;
        let mut last = None;
        // A process already seen to end; waiting on it again would spin.
        let mut ended = 0;
        loop {
            let now = observe();
            let process = now
                .state
                .as_ref()
                .filter(|_| now.running)
                .filter(|s| s.pid != ended)
                .and_then(|s| win::Handle::process_to_watch(s.pid));
            let pid = now.state.as_ref().map_or(0, |s| s.pid);
            let key = visible(&now);
            if last.as_ref() != Some(&key) {
                last = Some(key);
                changed(now);
            }
            let mut handles = vec![folder];
            handles.extend(process.iter().map(win::Handle::raw));
            // SAFETY: every handle in the array is open for the whole wait.
            let woke = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
            };
            if woke == WAIT_FAILED {
                return;
            }
            if woke == WAIT_OBJECT_0 + 1 {
                ended = pid;
                continue;
            }
            // SAFETY: the notification handle stays open for the thread's life.
            unsafe { FindNextChangeNotification(folder) };
        }
    });
    Ok(())
}
