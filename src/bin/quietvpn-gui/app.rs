//! The controller: turns observations and input into what the window shows.
//! Runs on the UI thread; anything slow happens on a thread and posts back.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use quietvpn::api::{Api, ListedServer};
use quietvpn::autostart;
use quietvpn::gui::auto::{self, Next, Retry};
use quietvpn::gui::icons::{self, Kind};
use quietvpn::gui::list::{self, Country};
use quietvpn::gui::map::{self, Camera, Land, Pin, TileId};
use quietvpn::gui::state::{Model, Observation, Op, Status, duration};
use quietvpn::settings::{self, DnsChoice, Settings};
use quietvpn::tunnel::{self, Options, Phase};
use quietvpn::{account, killswitch, store};
use slint::{
    CloseRequestResponse, Color, ComponentHandle, Image, Model as _, ModelRc, Rgba8Pixel,
    SharedPixelBuffer, SharedString, Timer, TimerMode, VecModel,
};

use crate::watch;
use crate::{MainWindow, Tray};

/// Width of the card and its margins.
const CARD: f32 = 372.0;
const TILES_KEPT: usize = 80;
const LIST_AGE: Duration = Duration::from_secs(3600);
const LAND: &[u8] = include_bytes!("../../../assets/land.bin");

thread_local! {
    static APP: RefCell<Option<Rc<RefCell<App>>>> = const { RefCell::new(None) };
}

/// Make `app` the one that `post` delivers to.
pub fn install(app: Rc<RefCell<App>>) {
    APP.with_borrow_mut(|slot| *slot = Some(app));
}

/// Run `work` on the UI thread, from any thread.
pub fn post(work: impl FnOnce(&mut App) + Send + 'static) {
    let _ = slint::invoke_from_event_loop(move || with(work));
}

fn with(work: impl FnOnce(&mut App)) {
    let app = APP.with_borrow(Clone::clone);
    if let Some(app) = app
        && let Ok(mut app) = app.try_borrow_mut()
    {
        work(&mut app);
    }
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn image(kind: Kind, size: u32) -> Image {
    let pixels = icons::rgba(kind, size);
    Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
        &pixels, size, size,
    ))
}

/// What the user asked to connect to.
#[derive(Debug, Clone, Default)]
pub struct Target {
    pub options: Options,
    /// Country code and city id, when the choice is one city.
    pub city: Option<(String, u32)>,
    pub label: String,
}

/// Connecting automatically, until it works or there is no point.
struct Auto {
    retry: Retry,
    /// [`tunnel::disconnect_mark`] as it was when this began.
    mark: String,
    /// Tells the answer to the latest check from older ones.
    check: u32,
    /// The connect under way was started by this, not by the user.
    trying: bool,
}

pub struct App {
    pub window: MainWindow,
    tray: Option<Tray>,
    /// False when drawing snapshots: no threads and no network.
    live: bool,
    pub model: Model,
    settings: Settings,
    auto: Option<Auto>,
    auto_note: String,
    auto_timer: Timer,
    /// As last looked up; `None` until then.
    startup: Option<autostart::Status>,
    /// The position asked of the sign-in switch while it is being changed.
    startup_wanted: Option<bool>,
    startup_error: String,
    /// The radio button shown, which for Custom may not be saved yet.
    dns_shown: DnsChoice,
    dns_error: String,
    /// The kill switch is being changed.
    kill_busy: bool,
    /// The warning for "whenever the VPN is off" is up, awaiting an answer.
    kill_asking: bool,
    kill_note: String,
    kill_error: String,
    servers: Arc<Vec<ListedServer>>,
    countries: Vec<Country>,
    pins: Vec<Pin>,
    pin_model: Rc<VecModel<crate::Pin>>,
    rows: Vec<list::Row>,
    open: HashSet<String>,
    query: String,
    pub camera: Camera,
    land: Land,
    tiles: HashMap<TileId, Image>,
    shown_tiles: Vec<TileId>,
    tile_model: Rc<VecModel<crate::Tile>>,
    scale: f32,
    glide: Timer,
    glide_at: Instant,
    /// Country code and city of the server Quick connect would choose.
    quick: Option<(String, String)>,
    public_ip: String,
    target: Option<Target>,
    cancel: Arc<AtomicBool>,
    quitting: bool,
    signing_in: bool,
    /// The pin open in the popover, by country code and city id.
    popover: Option<(String, u32)>,
    focused: Option<usize>,
    /// A connection has been on screen since the map last went home.
    was_up: bool,
    moved_by_user: bool,
    list_error: Option<String>,
    fetched: Option<Instant>,
    fetching: bool,
    tray_kind: Option<Kind>,
}

impl App {
    pub fn new(window: MainWindow, tray: Option<Tray>, live: bool) -> Self {
        let app = App {
            window,
            tray,
            live,
            model: Model::default(),
            settings: Settings::default(),
            auto: None,
            auto_note: String::new(),
            auto_timer: Timer::default(),
            startup: None,
            startup_wanted: None,
            startup_error: String::new(),
            dns_shown: DnsChoice::Nord,
            dns_error: String::new(),
            kill_busy: false,
            kill_asking: false,
            kill_note: String::new(),
            kill_error: String::new(),
            servers: Arc::default(),
            countries: Vec::new(),
            pins: Vec::new(),
            pin_model: Rc::default(),
            rows: Vec::new(),
            open: HashSet::new(),
            query: String::new(),
            camera: Camera::new(1100.0, 720.0, CARD),
            land: Land::parse(LAND).expect("the bundled map is intact"),
            tiles: HashMap::new(),
            shown_tiles: Vec::new(),
            tile_model: Rc::default(),
            scale: 1.0,
            glide: Timer::default(),
            glide_at: Instant::now(),
            quick: None,
            public_ip: String::new(),
            target: None,
            cancel: Arc::default(),
            quitting: false,
            signing_in: false,
            popover: None,
            focused: None,
            was_up: false,
            moved_by_user: false,
            list_error: None,
            fetched: None,
            fetching: false,
            tray_kind: None,
        };
        app.window.set_tiles(ModelRc::from(app.tile_model.clone()));
        app.window.set_pins(ModelRc::from(app.pin_model.clone()));
        app.window.set_connecting_icon(image(Kind::Connecting, 44));
        app.window.set_connected_icon(image(Kind::Connected, 44));
        app.window.set_on_screen(false);
        app.window.set_app_icon(image(Kind::App, 64));
        let mut app = app;
        app.load_settings();
        app
    }

    // ---- input ----------------------------------------------------------------

    pub fn connect_callbacks(app: &Rc<RefCell<App>>) {
        let this = app.borrow();
        let w = &this.window;
        w.on_resized(|| defer(App::resized));
        w.on_theme_changed(|| defer(App::theme_changed));
        w.on_map_drag(|dx, dy| {
            with(|a| {
                a.camera.drag(dx, dy);
                a.moved_by_user();
            })
        });
        w.on_map_wheel(|x, y, delta| {
            with(|a| {
                // A wheel notch arrives as 60 logical pixels.
                a.camera.wheel(x, y, (delta / 60.0).clamp(-3.0, 3.0));
                a.moved_by_user();
            })
        });
        w.on_map_step(|direction, x, y| with(|a| a.step(direction, Some((x, y)))));
        w.on_map_zoom(|direction| with(|a| a.step(direction, None)));
        w.on_map_pan(|x, y| {
            with(|a| {
                a.camera.drag(x as f32 * 120.0, y as f32 * 120.0);
                a.moved_by_user();
            })
        });
        w.on_pin_clicked(|index| defer(move |a| a.pin_clicked(index as usize)));
        w.on_popover_clicked(|| defer(App::popover_clicked));
        w.on_primary(|| defer(App::primary));
        w.on_sign_in(|text| {
            with(|a| a.sign_in(text));
        });
        w.on_sign_out(|| defer(App::sign_out));
        w.on_search(|text| {
            with(|a| {
                a.query = text.into();
                a.rebuild_rows();
            })
        });
        w.on_row_connect(|index| defer(move |a| a.row_connect(index as usize)));
        w.on_row_toggle(|index, open| defer(move |a| a.row_toggle(index as usize, open)));
        w.on_dismiss(|| defer(App::hide));
        w.on_open_settings(|| defer(App::open_settings));
        w.on_dns_chosen(|choice| defer(move |a| a.choose_dns(choice)));
        w.on_custom_dns_entered(|text| defer(move |a| a.enter_custom_dns(&text)));
        w.on_autostart_toggled(|on| defer(move |a| a.set_autostart(on)));
        w.on_autoconnect_toggled(|on| defer(move |a| a.set_autoconnect(on)));
        w.on_kill_switch_toggled(|on| defer(move |a| a.set_kill_switch(on)));
        w.on_kill_always_toggled(|on| defer(move |a| a.set_kill_always(on)));
        w.on_kill_always_answered(|yes| defer(move |a| a.answer_kill_always(yes)));
        w.on_kill_off(|| defer(App::kill_off));
        w.on_stop_auto(|| {
            defer(|a| {
                a.end_auto(String::new());
                a.refresh();
            })
        });
        w.window().on_close_requested(|| {
            defer(App::hidden);
            CloseRequestResponse::HideWindow
        });
        if let Some(tray) = &this.tray {
            tray.on_open(|| defer(App::show));
            tray.on_quick_connect(|| defer(|a| a.connect(Target::default())));
            tray.on_disconnect(|| defer(App::disconnect));
            tray.on_kill_off(|| defer(App::kill_off));
            tray.on_settings(|| {
                defer(|a| {
                    a.show();
                    a.open_settings();
                })
            });
            tray.on_quit(|| defer(App::quit));
        }
    }

    // ---- settings ---------------------------------------------------------------

    /// Snapshots start from the defaults and never touch the file.
    fn load_settings(&mut self) {
        if !self.live {
            return;
        }
        match settings::load() {
            Ok(loaded) => {
                self.dns_error.clear();
                self.use_settings(loaded);
            }
            Err(e) => self.dns_error = e,
        }
    }

    pub fn use_settings(&mut self, settings: Settings) {
        self.dns_shown = settings.dns;
        self.window
            .set_custom_dns(settings::join(&settings.custom_dns).into());
        self.settings = settings;
    }

    pub fn open_settings(&mut self) {
        // The command line may have changed them.
        self.load_settings();
        self.kill_asking = false;
        self.kill_error.clear();
        self.kill_note.clear();
        self.look_at_startup();
        self.window.set_popover(-1);
        self.popover = None;
        self.window.set_settings(true);
        if self.window.get_expanded() {
            self.window.set_expanded(false);
            self.resized();
        }
        self.refresh();
    }

    pub fn choose_dns(&mut self, choice: i32) {
        self.dns_shown = match choice {
            1 => DnsChoice::Custom,
            2 => DnsChoice::System,
            _ => DnsChoice::Nord,
        };
        self.dns_error.clear();
        let mut new = self.settings.clone();
        new.dns = self.dns_shown;
        // Custom without usable addresses waits for Save.
        if new.servers().is_ok() {
            self.save_settings(new);
        }
        self.refresh();
    }

    pub fn enter_custom_dns(&mut self, text: &str) {
        match settings::parse_resolvers(text) {
            Ok(custom_dns) => {
                self.dns_error.clear();
                self.save_settings(Settings {
                    dns: DnsChoice::Custom,
                    custom_dns,
                    ..self.settings.clone()
                });
            }
            Err(e) => self.dns_error = e,
        }
        self.refresh();
    }

    fn save_settings(&mut self, new: Settings) {
        if self.live
            && let Err(e) = settings::save(&new)
        {
            self.dns_error = e;
            return;
        }
        self.use_settings(new);
    }

    // ---- kill switch ------------------------------------------------------------

    fn set_kill_switch(&mut self, on: bool) {
        self.kill_asking = false;
        self.change_kill_switch(on, on && self.settings.kill_always);
    }

    /// Turning it on waits for an answer to the warning.
    pub fn set_kill_always(&mut self, on: bool) {
        if on {
            self.kill_asking = true;
            self.refresh();
        } else {
            self.kill_asking = false;
            self.change_kill_switch(self.settings.kill_switch, false);
        }
    }

    fn answer_kill_always(&mut self, yes: bool) {
        self.kill_asking = false;
        if yes {
            self.change_kill_switch(true, true);
        } else {
            self.refresh();
        }
    }

    fn change_kill_switch(&mut self, on: bool, always: bool) {
        self.kill_work(move || killswitch::set(on, always));
    }

    /// Lift the block and turn both settings off.
    fn kill_off(&mut self) {
        self.kill_asking = false;
        self.kill_work(|| killswitch::off().map(|()| None));
    }

    fn kill_work(
        &mut self,
        work: impl FnOnce() -> quietvpn::Result<Option<String>> + Send + 'static,
    ) {
        if !self.live || self.kill_busy {
            self.refresh();
            return;
        }
        self.kill_busy = true;
        self.kill_note.clear();
        self.kill_error.clear();
        self.refresh();
        std::thread::spawn(move || {
            let outcome = work();
            let now = watch::observe();
            post(move |a| {
                a.kill_busy = false;
                match outcome {
                    Ok(note) => a.kill_note = note.unwrap_or_default(),
                    Err(e) => {
                        // Shown in the window too, where the banner was clicked.
                        a.model.fail(e.clone());
                        a.kill_error = e;
                    }
                }
                a.load_settings();
                a.observed(now);
                a.refresh();
            });
        });
    }

    // ---- startup ----------------------------------------------------------------

    fn look_at_startup(&mut self) {
        if !self.live {
            return;
        }
        std::thread::spawn(|| {
            let looked = autostart::status();
            post(move |a| {
                match looked {
                    Ok(status) => a.startup = Some(status),
                    Err(e) => a.startup_error = e,
                }
                a.refresh();
            });
        });
    }

    /// Also used to replace an installed copy that differs.
    pub fn set_autostart(&mut self, on: bool) {
        if !self.live || self.startup_wanted.is_some() {
            return;
        }
        self.startup_wanted = Some(on);
        self.startup_error.clear();
        self.refresh();
        std::thread::spawn(move || {
            let changed = if on {
                autostart::enable()
            } else {
                autostart::disable()
            };
            let looked = autostart::status();
            post(move |a| {
                a.startup_wanted = None;
                a.startup_error = changed.err().unwrap_or_default();
                match looked {
                    Ok(status) => a.startup = Some(status),
                    Err(e) => a.startup_error = e,
                }
                a.refresh();
            });
        });
    }

    /// For snapshots, which do not look at the machine.
    pub fn show_startup(&mut self, status: autostart::Status) {
        self.startup = Some(status);
        self.refresh();
    }

    pub fn set_autoconnect(&mut self, on: bool) {
        let mut new = self.settings.clone();
        if self.live {
            // Change only this in whatever the file says now.
            let saved = settings::load().and_then(|mut now| {
                now.autoconnect = on;
                settings::save(&now)?;
                Ok(now)
            });
            match saved {
                Ok(now) => {
                    self.startup_error.clear();
                    new = now;
                }
                Err(e) => self.startup_error = e,
            }
        } else {
            new.autoconnect = on;
        }
        self.use_settings(new);
        self.refresh();
    }

    // ---- connecting automatically -----------------------------------------------

    /// Once, when the program starts.
    pub fn start_auto(&mut self) {
        if !self.settings.autoconnect {
            return;
        }
        self.auto = Some(Auto {
            retry: Retry::default(),
            mark: tunnel::disconnect_mark(),
            check: 0,
            trying: false,
        });
        self.try_auto();
    }

    fn try_auto(&mut self) {
        let Some(auto) = &mut self.auto else {
            return;
        };
        // `quietvpn disconnect` while waiting.
        if tunnel::disconnect_mark() != auto.mark {
            self.end_auto(String::new());
            self.refresh();
            return;
        }
        auto.check += 1;
        let check = auto.check;
        self.auto_note = "Connecting automatically\u{2026}".into();
        self.refresh();
        std::thread::spawn(move || {
            let blocked = auto::blocked();
            post(move |a| a.auto_checked(check, blocked));
        });
    }

    fn auto_checked(&mut self, check: u32, blocked: Option<String>) {
        if self.auto.as_ref().is_none_or(|auto| auto.check != check) {
            return;
        }
        if let Some(reason) = blocked {
            self.end_auto(auto::stopped(&reason));
            self.refresh();
            return;
        }
        if let Some(auto) = &mut self.auto {
            auto.trying = true;
        }
        self.begin(Target::default());
    }

    /// A connect ended; decide what follows if it was an automatic one.
    fn auto_finished(&mut self, error: Option<&str>) {
        let Some(auto) = &mut self.auto else {
            return;
        };
        if !std::mem::take(&mut auto.trying) {
            return;
        }
        let Some(error) = error else {
            self.end_auto(String::new());
            return;
        };
        // What would block the next try is checked then, once a failed tunnel
        // process has finished exiting.
        match auto.retry.after(error) {
            Next::Stop(note) => self.end_auto(note),
            Next::Retry(wait) => {
                self.auto_note = format!(
                    "Could not connect yet. Trying again in {} s.",
                    wait.as_secs()
                );
                self.auto_timer
                    .start(TimerMode::SingleShot, wait, || with(App::try_auto));
            }
        }
    }

    /// Stop trying, leaving `note` on screen.
    pub fn end_auto(&mut self, note: String) {
        self.auto = None;
        self.auto_timer.stop();
        self.auto_note = note;
    }

    /// For snapshots: waiting between tries.
    pub fn show_waiting(&mut self) {
        self.auto = Some(Auto {
            retry: Retry::default(),
            mark: tunnel::disconnect_mark(),
            check: 0,
            trying: false,
        });
        self.auto_note = "Could not connect yet. Trying again in 20 s.".into();
        self.refresh();
    }

    fn moved_by_user(&mut self) {
        self.moved_by_user = true;
        self.glide.stop();
        self.draw_map();
    }

    fn step(&mut self, direction: i32, about: Option<(f32, f32)>) {
        self.camera.step(direction, about);
        self.moved_by_user = true;
        self.animate();
    }

    /// Run the camera's glide, if it has one, and then stop.
    fn animate(&mut self) {
        if !self.camera.gliding() {
            self.draw_map();
            return;
        }
        if !self.window.get_on_screen() {
            while self.camera.advance(1.0) {}
            self.draw_map();
            return;
        }
        if !self.glide.running() {
            self.glide_at = Instant::now();
            let frame = Duration::from_millis(15);
            self.glide.start(TimerMode::Repeated, frame, || {
                with(|a| {
                    let now = Instant::now();
                    let step = now.duration_since(a.glide_at).as_secs_f32();
                    a.glide_at = now;
                    if !a.camera.advance(step) {
                        a.glide.stop();
                    }
                    a.draw_map();
                });
            });
        }
    }

    pub fn show(&mut self) {
        let was_hidden = !self.window.get_on_screen();
        self.window.set_on_screen(true);
        if let Err(e) = self.window.show() {
            eprintln!("cannot show the window: {e}");
            return;
        }
        if was_hidden {
            self.moved_by_user = false;
            self.fetch_if_stale();
            self.fetch_address();
        }
        defer(move |a| {
            crate::bring_forward(a.window.window());
            a.resized();
            if was_hidden {
                a.recentre(false);
            }
        });
    }

    fn hide(&mut self) {
        let _ = self.window.hide();
        self.hidden();
    }

    fn hidden(&mut self) {
        self.window.set_on_screen(false);
        self.glide.stop();
        while self.camera.advance(1.0) {}
    }

    pub fn resized(&mut self) {
        let window = self.window.window();
        let scale = window.scale_factor();
        let size = window.size().to_logical(scale);
        if size.width < 1.0 || size.height < 1.0 {
            return;
        }
        if scale != self.scale {
            self.scale = scale;
            self.drop_tiles();
        }
        let covered = if self.window.get_expanded() {
            0.0
        } else {
            CARD
        };
        self.camera.resize(size.width, size.height, covered);
        self.draw_map();
        self.draw_pins();
    }

    fn theme_changed(&mut self) {
        self.drop_tiles();
        self.draw_map();
    }

    fn pin_clicked(&mut self, index: usize) {
        let Some(pin) = self.pins.get(index) else {
            return;
        };
        self.popover = Some((pin.code.clone(), pin.city_id));
        let to = self.camera.view_of((pin.x, pin.y), self.camera.view.zoom);
        self.camera.glide_to(to);
        self.moved_by_user = true;
        self.window.set_popover(index as i32);
        self.refresh();
        self.animate();
    }

    /// For snapshots: open the popover of a named city.
    pub fn open_popover(&mut self, code: &str, city: &str) {
        let found = self
            .pins
            .iter()
            .position(|p| p.code == code && p.city == city);
        if let Some(index) = found {
            self.pin_clicked(index);
        }
    }

    /// For snapshots: finish the glide to the open popover's pin.
    pub fn centre_popover(&mut self) {
        let index = usize::try_from(self.window.get_popover()).ok();
        if let Some(pin) = index.and_then(|i| self.pins.get(i)) {
            let to = self.camera.view_of((pin.x, pin.y), self.camera.view.zoom);
            self.camera.jump(to);
            self.draw_map();
        }
    }

    fn popover_clicked(&mut self) {
        let index = self.window.get_popover();
        let Some(pin) = usize::try_from(index).ok().and_then(|i| self.pins.get(i)) else {
            return;
        };
        let target = Target {
            options: Options {
                city: Some(pin.city_id),
                ..Options::default()
            },
            city: Some((pin.code.clone(), pin.city_id)),
            label: format!("{}, {}", pin.city, pin.country),
        };
        self.window.set_popover(-1);
        self.popover = None;
        self.connect(target);
    }

    fn primary(&mut self) {
        match self.model.status() {
            Status::Connecting => self.cancel(),
            Status::Connected | Status::Reconnecting => self.disconnect(),
            Status::Disconnected | Status::Error => self.connect(Target::default()),
            Status::SignedOut | Status::Disconnecting => {}
        }
    }

    fn row_connect(&mut self, index: usize) {
        let target = match self.rows.get(index) {
            Some(list::Row::Country(c)) => {
                let country = &self.countries[*c];
                Target {
                    options: Options {
                        country: Some(country.code.clone()),
                        ..Options::default()
                    },
                    city: None,
                    label: country.name.clone(),
                }
            }
            Some(list::Row::Server(s)) => {
                let server = &self.servers[*s];
                let Some(place) = server.locations.first() else {
                    return;
                };
                Target {
                    options: Options {
                        city: Some(place.country.city.id),
                        server: Some(server.hostname.clone()),
                        ..Options::default()
                    },
                    city: Some((place.country.code.clone(), place.country.city.id)),
                    label: server.name.clone(),
                }
            }
            None => return,
        };
        self.connect(target);
    }

    fn row_toggle(&mut self, index: usize, open: bool) {
        match self.rows.get(index) {
            Some(list::Row::Country(c)) => {
                let code = self.countries[*c].code.clone();
                if open {
                    self.open.insert(code);
                } else {
                    self.open.remove(&code);
                }
                self.rebuild_rows();
            }
            // Left on a server goes back to its country.
            Some(list::Row::Server(_)) if !open => {
                let parent = self.rows[..index]
                    .iter()
                    .rposition(|r| matches!(r, list::Row::Country(_)));
                if let Some(parent) = parent {
                    self.window.set_selected(parent as i32);
                }
            }
            _ => {}
        }
    }

    // ---- operations -------------------------------------------------------------

    pub fn connect(&mut self, target: Target) {
        if self.model.op() != Op::Idle || !self.model.signed_in() || self.quitting {
            return;
        }
        self.end_auto(String::new());
        self.start_connect(target);
    }

    /// An automatic connect.
    fn begin(&mut self, target: Target) {
        if self.model.op() != Op::Idle || !self.model.signed_in() || self.quitting {
            return;
        }
        self.start_connect(target);
    }

    fn start_connect(&mut self, target: Target) {
        self.cancel = Arc::default();
        let cancel = self.cancel.clone();
        let options = target.options.clone();
        self.target = Some(target);
        self.model.connect_started();
        self.window.set_expanded(false);
        self.resized();
        self.refresh();
        if !self.live {
            return;
        }
        std::thread::spawn(move || {
            let outcome = (|| {
                // Switching: the running tunnel goes first.
                if tunnel::is_running() {
                    tunnel::stop_to_switch()?;
                }
                tunnel::start_cancellable(&options, &cancel)?;
                Ok::<(), String>(())
            })();
            let error = if cancel.load(Ordering::SeqCst) {
                // Cancelled just as it succeeded.
                tunnel::stop().err()
            } else {
                outcome.err()
            };
            let now = watch::observe();
            post(move |a| a.finished(error, now));
        });
    }

    fn cancel(&mut self) {
        self.end_auto(String::new());
        if self.model.op() == Op::Connecting {
            self.cancel.store(true, Ordering::SeqCst);
        } else {
            self.disconnect();
        }
    }

    pub fn disconnect(&mut self) {
        self.end_auto(String::new());
        match self.model.op() {
            Op::Connecting => return self.cancel(),
            Op::Disconnecting => return,
            Op::Idle => {}
        }
        self.target = None;
        self.model.disconnect_started();
        self.refresh();
        if !self.live {
            return;
        }
        std::thread::spawn(|| {
            let error = tunnel::stop().err();
            let now = watch::observe();
            post(move |a| a.finished(error, now));
        });
    }

    fn finished(&mut self, error: Option<String>, now: Observation) {
        let failed = error.is_some();
        self.target = None;
        self.auto_finished(error.as_deref());
        self.model.finished(error, now);
        self.after_change();
        if self.quitting {
            if failed && (self.model.session().is_some() || self.model.blocked()) {
                // Leaving now would leave the tunnel or a block unannounced.
                self.quitting = false;
                self.show();
            } else if self.model.session().is_some() {
                self.disconnect();
            } else {
                let _ = slint::quit_event_loop();
            }
        }
    }

    /// Disconnect first, then leave.
    pub fn quit(&mut self) {
        self.quitting = true;
        self.end_auto(String::new());
        match self.model.op() {
            Op::Connecting => self.cancel(),
            Op::Disconnecting => {}
            // Quitting lifts the block, unless it is to outlast a disconnect.
            Op::Idle if tunnel::is_running() || self.model.blocked() => self.disconnect(),
            Op::Idle => {
                let _ = slint::quit_event_loop();
            }
        }
    }

    fn sign_in(&mut self, token: SharedString) {
        if self.signing_in || token.is_empty() || !self.live {
            return;
        }
        self.signing_in = true;
        self.model.dismiss_error();
        self.refresh();
        let token = zeroize::Zeroizing::new(String::from(token));
        std::thread::spawn(move || {
            let error = account::sign_in(&token).err();
            let now = watch::observe();
            post(move |a| {
                a.signing_in = false;
                a.model.observe(now);
                if let Some(error) = error {
                    a.model.fail(error);
                }
                a.after_change();
            });
        });
    }

    fn sign_out(&mut self) {
        if self.model.op() != Op::Idle || !self.live {
            return;
        }
        self.end_auto(String::new());
        if self.model.session().is_some() {
            self.target = None;
            self.model.disconnect_started();
            self.refresh();
        }
        std::thread::spawn(|| {
            let error = account::sign_out().err();
            let now = watch::observe();
            post(move |a| a.finished(error, now));
        });
    }

    pub fn observed(&mut self, now: Observation) {
        self.model.observe(now);
        // A tunnel someone else started settles the matter. One of our own that
        // failed and is still exiting does not count.
        if self.model.op() == Op::Idle && is_up(self.model.status()) && self.auto.is_some() {
            self.end_auto(String::new());
            self.refresh();
        }
        self.after_change();
    }

    fn after_change(&mut self) {
        self.refresh();
        let status = self.model.status();
        let busy = is_up(status) || status == Status::Disconnecting;
        if self.was_up && !busy && self.model.op() == Op::Idle {
            self.was_up = false;
            self.public_ip.clear();
            self.focused = None;
            self.fetch_address();
            self.fetch_quick();
            self.refresh();
            self.recentre(true);
        }
    }

    // ---- background loading -------------------------------------------------------

    pub fn set_servers(&mut self, servers: Vec<ListedServer>) {
        self.countries = list::countries(&servers);
        self.pins = map::pins(&servers);
        self.servers = Arc::new(servers);
        self.focused = None;
        self.rebuild_rows();
        self.refresh();
        if !self.moved_by_user {
            self.recentre(false);
        }
    }

    pub fn set_quick(&mut self, code: String, city: String) {
        let changed = self.quick.as_ref() != Some(&(code.clone(), city.clone()));
        self.quick = Some((code, city));
        if changed && self.model.session().is_none() && !self.moved_by_user {
            self.recentre(false);
        }
    }

    pub fn set_address(&mut self, address: String) {
        self.public_ip = address;
        self.refresh();
    }

    /// Show the cached list at once and refresh it from the service.
    pub fn load(&mut self) {
        self.fetching = true;
        std::thread::spawn(|| {
            let cached = read_cache();
            if let Some((servers, age)) = cached {
                post(move |a| a.set_servers(servers));
                if age < LIST_AGE {
                    post(move |a| {
                        a.fetching = false;
                        a.fetched = Instant::now().checked_sub(age);
                    });
                    return;
                }
            }
            fetch_list();
        });
        self.fetch_quick();
    }

    fn fetch_if_stale(&mut self) {
        let fresh = self.fetched.is_some_and(|at| at.elapsed() < LIST_AGE);
        if self.live && !fresh && !self.fetching {
            self.fetching = true;
            self.list_error = None;
            std::thread::spawn(fetch_list);
            self.fetch_quick();
        }
    }

    fn fetch_quick(&mut self) {
        if !self.live {
            return;
        }
        std::thread::spawn(|| {
            let Ok(servers) = Api::new().recommendations(None, 10) else {
                return;
            };
            if let Some(best) = servers.iter().find(|s| s.wireguard_peer().is_some()) {
                let (code, city) = (best.country_code().to_owned(), best.city().to_owned());
                post(move |a| a.set_quick(code, city));
            }
        });
    }

    /// The public address while not connected, asked only with the window open.
    fn fetch_address(&mut self) {
        if !self.live || !self.window.get_on_screen() || self.model.session().is_some() {
            return;
        }
        std::thread::spawn(|| {
            if let Ok(info) = Api::new().insights() {
                post(move |a| a.set_address(info.ip));
            }
        });
    }

    // ---- drawing ------------------------------------------------------------------

    /// The pin being connected to or connected, if it is known yet.
    fn active_pin(&self) -> Option<usize> {
        let find = |test: &dyn Fn(&Pin) -> bool| self.pins.iter().position(test);
        if let Some((code, city)) = self.target.as_ref().and_then(|t| t.city.as_ref()) {
            return find(&|p| &p.code == code && p.city_id == *city);
        }
        let session = self.model.session()?;
        // While switching to a country the old session is still on record; it
        // is not where we are going.
        if self.target.is_some() && matches!(session.phase, Phase::Connected | Phase::Reconnecting)
        {
            return None;
        }
        find(&|p| p.country == session.country && p.city == session.city)
    }

    fn quick_pin(&self) -> Option<usize> {
        let (code, city) = self.quick.as_ref()?;
        self.pins
            .iter()
            .position(|p| &p.code == code && &p.city == city)
    }

    /// Centre on the active server, or else on Quick connect's choice.
    pub fn recentre(&mut self, glide: bool) {
        let active = self.active_pin();
        let (pin, zoom) = match active {
            Some(pin) => (Some(pin), map::ACTIVE_ZOOM),
            None => (self.quick_pin(), map::MIN_ZOOM),
        };
        let point = pin.map_or((map::WORLD / 2.0, map::WORLD * 0.4), |i| {
            (self.pins[i].x, self.pins[i].y)
        });
        let to = self.camera.view_of(point, zoom);
        if glide {
            self.camera.glide_to(to);
        } else {
            self.camera.jump(to);
        }
        self.focused = active;
        self.animate();
    }

    fn drop_tiles(&mut self) {
        self.tiles.clear();
        self.shown_tiles.clear();
        self.tile_model.set_vec(Vec::new());
    }

    /// Rasterise the tiles not yet held, side by side: a zoom step needs a
    /// screenful at once and one after another would miss a frame.
    fn make_tiles(&mut self, wanted: &[TileId]) {
        let missing: Vec<TileId> = wanted
            .iter()
            .copied()
            .filter(|id| !self.tiles.contains_key(id))
            .collect();
        if missing.is_empty() {
            return;
        }
        let dark = self.window.get_dark();
        let (land, scale) = (&self.land, self.scale);
        let made: Vec<_> = std::thread::scope(|threads| {
            let working: Vec<_> = missing
                .iter()
                .map(|&id| threads.spawn(move || (id, rasterize(land, id, scale, dark))))
                .collect();
            working.into_iter().filter_map(|t| t.join().ok()).collect()
        });
        for (id, pixels) in made {
            self.tiles.insert(id, Image::from_rgba8(pixels));
        }
    }

    pub fn draw_map(&mut self) {
        let wanted = map::visible_tiles(&self.camera);
        if wanted != self.shown_tiles {
            if self.tiles.len() > TILES_KEPT {
                self.tiles.retain(|id, _| wanted.contains(id));
            }
            self.make_tiles(&wanted);
            let scale = self.scale;
            let tiles = wanted
                .iter()
                .map(|&id| {
                    let (size, per_unit) = tile_pixels(id, scale);
                    let (x, y) = id.corner();
                    crate::Tile {
                        x: x - 1.0 / per_unit,
                        y: y - 1.0 / per_unit,
                        side: size as f32 / per_unit,
                        image: self.tiles.get(&id).cloned().unwrap_or_default(),
                    }
                })
                .collect::<Vec<_>>();
            self.tile_model.set_vec(tiles);
            self.shown_tiles = wanted;
        }
        let (x, y) = self.camera.origin();
        let zoom = self.camera.view.zoom;
        self.window.set_origin_x(x);
        self.window.set_origin_y(y);
        self.window.set_zoom(zoom);
        self.window.set_can_zoom_in(zoom < map::MAX_ZOOM);
        self.window.set_can_zoom_out(zoom > map::MIN_ZOOM);
    }

    fn draw_pins(&mut self) {
        let status = self.model.status();
        let busy = is_up(status);
        let active = self.active_pin().filter(|_| busy);
        let only_active = busy && !self.window.get_expanded();
        let pins: Vec<crate::Pin> = self
            .pins
            .iter()
            .enumerate()
            .map(|(i, p)| crate::Pin {
                x: p.x,
                y: p.y,
                label: format!("{}, {}", p.city, p.country).into(),
                state: match (active == Some(i), status) {
                    (true, Status::Connecting | Status::Reconnecting) => 1,
                    (true, _) => 2,
                    _ => 0,
                },
                shown: !only_active || active == Some(i),
            })
            .collect();
        // Rows are changed one by one so untouched pins are not redrawn.
        if pins.len() == self.pin_model.row_count() {
            for (i, pin) in pins.into_iter().enumerate() {
                if self.pin_model.row_data(i).as_ref() != Some(&pin) {
                    self.pin_model.set_row_data(i, pin);
                }
            }
        } else {
            self.pin_model.set_vec(pins);
        }

        let open = self.popover.as_ref().and_then(|(code, city)| {
            self.pins
                .iter()
                .position(|p| &p.code == code && p.city_id == *city)
        });
        let open = open.filter(|&i| self.pin_model.row_data(i).is_some_and(|p| p.shown));
        if self.window.get_popover() < 0 || open.is_none() {
            self.popover = None;
        }
        let index = open.filter(|_| self.popover.is_some());
        self.window.set_popover(index.map_or(-1, |i| i as i32));
        if let Some(i) = index {
            let pin = &self.pins[i];
            let action = match status {
                Status::Connected if self.active_pin() == Some(i) => "Reconnect",
                Status::Connected | Status::Reconnecting => "Switch location",
                _ => "Connect",
            };
            self.window.set_popover_code(pin.code.as_str().into());
            self.window
                .set_popover_title(format!("{}, {}", pin.city, pin.country).into());
            self.window.set_popover_action(action.into());
            self.window.set_popover_enabled(matches!(
                status,
                Status::Disconnected | Status::Connected | Status::Reconnecting | Status::Error
            ));
        }
    }

    fn rebuild_rows(&mut self) {
        self.rows = list::rows(&self.countries, &self.servers, &self.query, &self.open);
        let rows: Vec<crate::Row> = self
            .rows
            .iter()
            .map(|row| match *row {
                list::Row::Country(c) => {
                    let country = &self.countries[c];
                    crate::Row {
                        server: false,
                        title: country.name.as_str().into(),
                        detail: country.servers.len().to_string().into(),
                        expanded: self.open.contains(&country.code),
                    }
                }
                list::Row::Server(s) => {
                    let server = &self.servers[s];
                    let city = server
                        .locations
                        .first()
                        .map_or("", |p| &p.country.city.name);
                    crate::Row {
                        server: true,
                        title: server.name.as_str().into(),
                        detail: format!("{city}  {}%", server.load).into(),
                        expanded: false,
                    }
                }
            })
            .collect();
        let selected = self.window.get_selected().min(rows.len() as i32 - 1);
        self.window.set_selected(selected);
        self.window
            .set_rows(ModelRc::from(Rc::new(VecModel::from(rows))));
    }

    /// Bring everything but the map tiles up to date.
    pub fn refresh(&mut self) {
        let status = self.model.status();
        let session = self.model.session();
        let w = &self.window;

        let (title, colour, kind) = match status {
            Status::SignedOut => ("Signed out", [130, 140, 150], Kind::Disconnected),
            Status::Disconnected => ("Disconnected", [130, 140, 150], Kind::Disconnected),
            Status::Connecting => ("Connecting…", [232, 160, 24], Kind::Connecting),
            Status::Connected => ("Connected", [30, 158, 84], Kind::Connected),
            Status::Reconnecting => ("Reconnecting…", [232, 160, 24], Kind::Connecting),
            Status::Disconnecting => ("Disconnecting…", [232, 160, 24], Kind::Connecting),
            Status::Error => ("Connection problem", [208, 52, 56], Kind::Error),
        };
        w.set_state_title(title.into());
        w.set_state_colour(Color::from_rgb_u8(colour[0], colour[1], colour[2]));
        w.set_signed_out(!self.model.signed_in() && self.model.session().is_none());
        w.set_signing_in(self.signing_in);
        w.set_has_token(self.model.signed_in());
        w.set_can_sign_out(self.model.op() == Op::Idle);
        w.set_dns_choice(match self.dns_shown {
            DnsChoice::Nord => 0,
            DnsChoice::Custom => 1,
            DnsChoice::System => 2,
        });
        w.set_dns_error(self.dns_error.as_str().into());
        let later = match session {
            Some(s) if !s.dns.is_empty() && s.dns != self.settings.describe() => format!(
                "Applies the next time you connect. This connection uses {}.",
                s.dns
            ),
            Some(_) => "A change applies the next time you connect.".into(),
            None => String::new(),
        };
        w.set_dns_later(later.into());
        w.set_dns_note(
            session
                .map(|s| s.dns_note.as_str())
                .unwrap_or_default()
                .into(),
        );

        let place = match session.filter(|s| !s.city.is_empty()) {
            Some(s) => format!("{}, {}", s.city, s.country),
            None => self
                .target
                .as_ref()
                .map(|t| t.label.clone())
                .unwrap_or_default(),
        };
        let server = session.map(|s| s.server.clone()).unwrap_or_default();
        let connected = session.filter(|_| status == Status::Connected);
        let address = match connected {
            Some(s) => s.exit_ip.clone(),
            None if session.is_none() => self.public_ip.clone(),
            None => String::new(),
        };
        let since = connected
            .map(|s| duration(unix_now().saturating_sub(s.connected_at)))
            .unwrap_or_default();
        w.set_place(place.as_str().into());
        w.set_server_name(server.as_str().into());
        w.set_address(address.into());
        w.set_since(since.into());
        w.set_error(self.model.error().unwrap_or_default().into());

        let (action, enabled) = match status {
            Status::Connecting => ("Cancel", true),
            Status::Connected | Status::Reconnecting => ("Disconnect", true),
            Status::Disconnecting => ("Disconnecting…", false),
            _ => ("Quick connect", true),
        };
        w.set_main_action(action.into());
        w.set_main_enabled(enabled);
        let can_connect = self.model.op() == Op::Idle && self.model.signed_in();
        w.set_can_connect(can_connect);
        let note = match (&self.list_error, self.servers.is_empty()) {
            (Some(e), true) => format!("Could not load the servers.\n{e}"),
            (None, true) => "Loading servers…".into(),
            _ => "Nothing matches.".into(),
        };
        w.set_list_note(note.into());

        let waiting = self.auto.is_some() && self.model.op() == Op::Idle;
        // While reconnecting the tunnel says why, and that nothing is protected.
        // A note about not connecting is stale once something is connected.
        let auto_note = match session {
            Some(s) if status == Status::Reconnecting => s.message.as_str(),
            Some(_) => "",
            None => self.auto_note.as_str(),
        };
        w.set_auto_note(auto_note.into());
        w.set_auto_waiting(waiting);
        w.set_autoconnect_on(self.settings.autoconnect);
        let blocked = self.model.blocked();
        w.set_blocked(blocked);
        w.set_blocked_text(
            if status == Status::Connected {
                "Kill switch on: traffic outside the VPN is blocked."
            } else {
                "Internet traffic is blocked by the kill switch."
            }
            .into(),
        );
        w.set_kill_switch_on(self.settings.kill_switch);
        w.set_kill_always_on(self.settings.kill_always || self.kill_asking);
        w.set_kill_busy(self.kill_busy);
        w.set_kill_asking(self.kill_asking);
        w.set_kill_warning(killswitch::BLOCK_WARNING.into());
        w.set_kill_note(self.kill_note.as_str().into());
        w.set_kill_error(self.kill_error.as_str().into());
        let startup = self.startup.unwrap_or_default();
        w.set_autostart_on(self.startup_wanted.unwrap_or(startup.enabled));
        w.set_startup_busy(self.startup.is_none() || self.startup_wanted.is_some());
        let copy = match startup {
            s if !s.enabled => "",
            s if !s.installed => "The installed copy is missing.",
            s if s.differs => "The installed copy differs from the one you are running.",
            _ => "",
        };
        w.set_startup_copy(copy.into());
        w.set_startup_error(self.startup_error.as_str().into());

        if let Some(tray) = &self.tray {
            let line = match (server.is_empty(), place.is_empty()) {
                (false, _) => format!("{title}: {server}"),
                (true, false) => format!("{title}: {place}"),
                _ => title.to_owned(),
            };
            if self.tray_kind != Some(kind) {
                tray.set_state_icon(image(kind, 32));
                self.tray_kind = Some(kind);
            }
            // Automatic connecting says where it stands.
            let line = if status == Status::Reconnecting {
                if blocked {
                    "Reconnecting: internet is blocked".to_owned()
                } else {
                    "Reconnecting: traffic is not protected".to_owned()
                }
            } else if blocked && status != Status::Connected {
                "Internet is blocked by the kill switch".to_owned()
            } else if auto_note.is_empty() {
                line
            } else {
                auto_note.chars().take(100).collect()
            };
            tray.set_state_tip(format!("quietvpn - {line}").into());
            tray.set_status_line(line.into());
            tray.set_can_connect(can_connect && session.is_none());
            let held = blocked && !self.settings.kill_always;
            tray.set_can_disconnect(waiting || is_up(status) || held);
            tray.set_blocked(blocked);
        }

        self.draw_pins();
        // A connection starting, by any route, brings the card back and is shown.
        let busy = is_up(status);
        self.was_up |= busy;
        let active = self.active_pin().filter(|_| busy);
        if active.is_some() && active != self.focused {
            self.focused = active;
            if self.window.get_expanded() {
                self.window.set_expanded(false);
                self.resized();
            }
            let pin = &self.pins[active.unwrap_or_default()];
            let to = self.camera.view_of((pin.x, pin.y), map::ACTIVE_ZOOM);
            self.camera.glide_to(to);
            self.animate();
        } else if !busy {
            self.focused = None;
        }
    }
}

/// A tunnel is up or on its way.
fn is_up(status: Status) -> bool {
    matches!(
        status,
        Status::Connecting | Status::Connected | Status::Reconnecting
    )
}

/// Run `work` on the next turn of the event loop, when no borrow is held.
fn defer(work: impl FnOnce(&mut App) + 'static) {
    Timer::single_shot(Duration::ZERO, move || with(work));
}

/// One tile of land in the theme's colour, with the sea left transparent.
fn rasterize(land: &Land, id: TileId, scale: f32, dark: bool) -> SharedPixelBuffer<Rgba8Pixel> {
    let (size, per_unit) = tile_pixels(id, scale);
    let (x, y) = id.corner();
    let cover = land.rasterize(x - 1.0 / per_unit, y - 1.0 / per_unit, per_unit, size);
    let [r, g, b] = if dark { [46, 59, 70] } else { [246, 243, 234] };
    let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(size as u32, size as u32);
    for (pixel, a) in pixels.make_mut_slice().iter_mut().zip(cover) {
        *pixel = Rgba8Pixel { r, g, b, a };
    }
    pixels
}

/// Pixel size of a tile, with its one pixel border, and pixels per world unit.
fn tile_pixels(id: TileId, scale: f32) -> (usize, f32) {
    let inner = (map::TILE * scale).round();
    (inner as usize + 2, inner / id.span())
}

fn cache_path() -> Option<std::path::PathBuf> {
    Some(store::data_dir().ok()?.join("servers.json"))
}

fn read_cache() -> Option<(Vec<ListedServer>, Duration)> {
    let path = cache_path()?;
    let age = std::fs::metadata(&path).ok()?.modified().ok()?;
    let servers = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    Some((servers, age.elapsed().unwrap_or(Duration::MAX)))
}

fn fetch_list() {
    match Api::new().server_list() {
        Ok(servers) => {
            if let (Some(path), Ok(text)) = (cache_path(), serde_json::to_vec(&servers)) {
                let _ = std::fs::write(path, text);
            }
            post(move |a| {
                a.fetching = false;
                a.fetched = Some(Instant::now());
                a.set_servers(servers);
            });
        }
        Err(error) => post(move |a| {
            a.fetching = false;
            a.list_error = Some(error);
            a.refresh();
        }),
    }
}
