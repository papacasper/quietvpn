//! The tray app and server picker.

#![windows_subsystem = "windows"]

mod app;
mod snapshot;
mod watch;

use std::cell::RefCell;
use std::path::PathBuf;
use std::process::ExitCode;
use std::rc::Rc;

use quietvpn::{Result, autostart, win};

slint::include_modules!();

const SHOW_EVENT: &str = "Local\\quietvpn-gui-show";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [] => run(false).inspect_err(|message| tell(message)),
        [flag] if flag == autostart::STARTUP_FLAG => run(true).inspect_err(|message| tell(message)),
        [flag, dir] if flag == "--snapshot" => snapshot::run(&PathBuf::from(dir)),
        [flag] if flag == "--bench" => snapshot::bench(),
        _ => Err("usage: quietvpn-gui [--snapshot <dir>]".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// `at_sign_in`: started by the logon task, so only the tray appears.
fn run(at_sign_in: bool) -> Result<()> {
    let Some(show) = win::Handle::create_event(SHOW_EVENT)? else {
        // Already running: ask that one to come forward, unless nobody asked
        // for a window.
        if at_sign_in {
            return Ok(());
        }
        // SAFETY: plain call.
        unsafe { windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(u32::MAX) };
        win::signal_event(SHOW_EVENT)?;
        return Ok(());
    };
    let failed = |e: slint::PlatformError| format!("cannot open the window: {e}");
    let window = MainWindow::new().map_err(failed)?;
    let tray = Tray::new().map_err(failed)?;
    let app = Rc::new(RefCell::new(app::App::new(window, Some(tray), true)));
    app::install(app.clone());
    app::App::connect_callbacks(&app);

    std::thread::spawn(move || {
        loop {
            show.wait(u32::MAX);
            show.reset();
            app::post(app::App::show);
        }
    });
    watch::start(|now| app::post(move |a| a.observed(now)))?;
    {
        let mut app = app.borrow_mut();
        app.observed(watch::observe());
        app.load();
        if !at_sign_in {
            app.show();
        }
        app.start_auto();
    }
    slint::run_event_loop_until_quit().map_err(failed)
}

/// There is no console, so a failure to start is shown in a message box.
fn tell(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let (text, title) = (win::wide(message), win::wide("quietvpn"));
    let owner = std::ptr::null_mut();
    // SAFETY: both strings are NUL-terminated.
    unsafe { MessageBoxW(owner, text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR) };
}

/// Raise the window above others, as a click on the tray icon should.
fn bring_forward(window: &slint::Window) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SW_RESTORE, SetForegroundWindow, ShowWindow,
    };
    let handle = window.window_handle();
    if let Ok(handle) = handle.window_handle()
        && let RawWindowHandle::Win32(win32) = handle.as_raw()
    {
        let hwnd = win32.hwnd.get() as *mut core::ffi::c_void;
        // SAFETY: the handle belongs to this thread's live window.
        unsafe {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}
