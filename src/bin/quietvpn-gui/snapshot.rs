//! Draws the main states with made-up data straight to PNG files: no window,
//! no network, no tunnel.

use std::cell::RefCell;
use std::path::Path;
use std::rc::Rc;
use std::time::Instant;

use quietvpn::Result;
use quietvpn::api::{ListedServer, Place, PlaceCity, PlaceCountry};
use quietvpn::autostart::Status;
use quietvpn::gui::state::Observation;
use quietvpn::settings::{DnsChoice, Settings};
use quietvpn::tunnel::{Phase, State};
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter};
use slint::{ComponentHandle, PhysicalSize, PlatformError, Rgb8Pixel};

use crate::MainWindow;
use crate::app::{self, App, Target};

const WIDTH: u32 = 1280;
const HEIGHT: u32 = 800;

struct Offscreen(Rc<MinimalSoftwareWindow>);

impl Platform for Offscreen {
    fn create_window_adapter(&self) -> std::result::Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.0.clone())
    }
}

/// Cities with made-up servers, at their real coordinates so the map reads well.
fn servers() -> Vec<ListedServer> {
    const CITIES: &[(&str, &str, &str, f64, f64)] = &[
        ("Australia", "AU", "Sydney", -33.87, 151.21),
        ("Brazil", "BR", "Sao Paulo", -23.55, -46.63),
        ("Canada", "CA", "Toronto", 43.65, -79.38),
        ("France", "FR", "Paris", 48.86, 2.35),
        ("Germany", "DE", "Berlin", 52.52, 13.40),
        ("Germany", "DE", "Frankfurt", 50.11, 8.68),
        ("Japan", "JP", "Tokyo", 35.68, 139.69),
        ("Norway", "NO", "Oslo", 59.91, 10.75),
        ("South Africa", "ZA", "Johannesburg", -26.20, 28.05),
        ("Sweden", "SE", "Stockholm", 59.33, 18.07),
        ("United Kingdom", "GB", "London", 51.51, -0.13),
        ("United States", "US", "Chicago", 41.88, -87.63),
        ("United States", "US", "Dallas", 32.78, -96.80),
        ("United States", "US", "Los Angeles", 34.05, -118.24),
        ("United States", "US", "New York", 40.71, -74.01),
    ];
    let mut out = Vec::new();
    for (id, (country, code, city, latitude, longitude)) in CITIES.iter().enumerate() {
        for n in 0..3 {
            out.push(ListedServer {
                name: format!("{country} #{}", id * 10 + n + 1),
                hostname: format!("{}{}.example", code.to_lowercase(), id * 10 + n + 1),
                load: (id as u32 * 7 + n as u32 * 11) % 90 + 5,
                status: "online".into(),
                locations: vec![Place {
                    latitude: *latitude,
                    longitude: *longitude,
                    country: PlaceCountry {
                        name: (*country).into(),
                        code: (*code).into(),
                        city: PlaceCity {
                            id: id as u32 + 1,
                            name: (*city).into(),
                        },
                    },
                }],
            });
        }
    }
    out
}

fn disconnected(signed_in: bool) -> Observation {
    Observation {
        signed_in,
        running: false,
        blocked: false,
        state: None,
    }
}

fn connected() -> Observation {
    Observation {
        signed_in: true,
        running: true,
        blocked: false,
        state: Some(State {
            phase: Phase::Connected,
            server: "Sweden #91".into(),
            country: "Sweden".into(),
            city: "Stockholm".into(),
            exit_ip: "203.0.113.45".into(),
            connected_at: app::unix_now().saturating_sub(754),
            ..State::default()
        }),
    }
}

#[derive(Clone, Copy)]
enum Scene {
    SignedOut,
    Disconnected,
    Connecting,
    Connected,
    Error,
    Popover,
    Expanded,
    Settings,
    SettingsSignedOut,
    SettingsCustom,
    SettingsConnected,
    Note,
    Startup,
    StartupDiffers,
    Waiting,
    Reconnecting,
    Blocked,
    BlockedConnected,
    KillSettings,
}

fn draw(screen: &Rc<MinimalSoftwareWindow>, path: &Path) -> Result<()> {
    let mut pixels = vec![Rgb8Pixel::default(); (WIDTH * HEIGHT) as usize];
    // Twice: the first pass lets layout-dependent changes settle.
    for _ in 0..2 {
        slint::platform::update_timers_and_animations();
        screen.request_redraw();
        screen.draw_if_needed(|renderer| {
            renderer.render(&mut pixels, WIDTH as usize);
        });
    }
    let file = std::fs::File::create(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), WIDTH, HEIGHT);
    encoder.set_color(png::ColorType::Rgb);
    let bytes: Vec<u8> = pixels.iter().flat_map(|p| [p.r, p.g, p.b]).collect();
    encoder
        .write_header()
        .and_then(|mut w| w.write_image_data(&bytes))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Times full frames of the software renderer while the map is dragged with
/// every pin shown, and prints the result. Off screen, like the snapshots.
pub fn bench() -> Result<()> {
    let (width, height) = (1920u32, 1200u32);
    let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Offscreen(screen.clone())))
        .map_err(|e| e.to_string())?;
    let window = MainWindow::new().map_err(|e| e.to_string())?;
    window.show().map_err(|e| e.to_string())?;
    screen.set_size(PhysicalSize::new(width, height));
    let app = Rc::new(RefCell::new(App::new(window, None, false)));
    app::install(app.clone());
    let mut a = app.borrow_mut();
    a.resized();
    a.observed(disconnected(true));
    a.set_servers(many_servers());
    a.window.set_expanded(true);
    a.resized();
    let mut pixels = vec![Rgb8Pixel::default(); (width * height) as usize];
    for (label, notches) in [("starting zoom", 0.0), ("between zoom levels", 2.5)] {
        a.camera.wheel(960.0, 600.0, notches);
        let mut times = Vec::new();
        for frame in 0..240 {
            let start = Instant::now();
            let step = if frame % 120 < 60 { 9.0 } else { -9.0 };
            a.camera.drag(step, step / 3.0);
            a.draw_map();
            slint::platform::update_timers_and_animations();
            screen.request_redraw();
            screen.draw_if_needed(|renderer| {
                renderer.render(&mut pixels, width as usize);
            });
            times.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "{label}: {width}x{height}, median {:.1} ms, 95th {:.1} ms, worst {:.1} ms per frame",
            times[times.len() / 2],
            times[times.len() * 95 / 100],
            times[times.len() - 1],
        );
    }
    Ok(())
}

/// About as many pins as the real list gives.
fn many_servers() -> Vec<ListedServer> {
    let template = servers().swap_remove(0);
    (0..105u32)
        .map(|i| {
            let mut server = template.clone();
            let place = &mut server.locations[0];
            place.latitude = f64::from(i % 9) * 12.0 - 40.0;
            place.longitude = f64::from(i % 15) * 22.0 - 150.0;
            place.country.city.id = i + 1;
            server
        })
        .collect()
}

pub fn run(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let screen = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(Offscreen(screen.clone())))
        .map_err(|e| e.to_string())?;
    let scenes = [
        ("signed-out", Scene::SignedOut),
        ("disconnected", Scene::Disconnected),
        ("connecting", Scene::Connecting),
        ("connected", Scene::Connected),
        ("error", Scene::Error),
        ("popover", Scene::Popover),
        ("expanded", Scene::Expanded),
        ("settings", Scene::Settings),
        ("settings-signed-out", Scene::SettingsSignedOut),
        ("settings-custom-error", Scene::SettingsCustom),
        ("settings-connected", Scene::SettingsConnected),
        ("connected-dns-note", Scene::Note),
        ("settings-startup", Scene::Startup),
        ("settings-startup-differs", Scene::StartupDiffers),
        ("auto-connect-waiting", Scene::Waiting),
        ("reconnecting", Scene::Reconnecting),
        ("blocked", Scene::Blocked),
        ("connected-kill-switch", Scene::BlockedConnected),
        ("settings-kill-switch", Scene::KillSettings),
    ];
    for dark in [false, true] {
        for (name, scene) in scenes {
            let window = MainWindow::new().map_err(|e| e.to_string())?;
            window.invoke_set_dark_scheme(dark);
            window.show().map_err(|e| e.to_string())?;
            screen.set_size(PhysicalSize::new(WIDTH, HEIGHT));
            let app = Rc::new(RefCell::new(App::new(window, None, false)));
            app::install(app.clone());
            {
                let mut a = app.borrow_mut();
                a.resized();
                a.set_quick("DE".into(), "Frankfurt".into());
                prepare(&mut a, scene);
            }
            let theme = if dark { "dark" } else { "light" };
            let file = dir.join(format!("{name}-{theme}.png"));
            draw(&screen, &file)?;
            // Scrolling needs the layout that the first drawing works out.
            if matches!(scene, Scene::Startup | Scene::StartupDiffers) {
                app.borrow().window.invoke_show_startup_section();
                draw(&screen, &file)?;
            }
            let _ = app.borrow().window.hide();
        }
    }
    Ok(())
}

fn prepare(a: &mut App, scene: Scene) {
    let signed_in = !matches!(scene, Scene::SignedOut | Scene::SettingsSignedOut);
    a.observed(disconnected(signed_in));
    a.set_servers(servers());
    a.set_address("198.51.100.23".into());
    match scene {
        Scene::SignedOut | Scene::Disconnected => {}
        Scene::Connecting => a.connect(Target {
            city: Some(("SE".into(), 10)),
            label: "Stockholm, Sweden".into(),
            ..Target::default()
        }),
        Scene::Connected => a.observed(connected()),
        Scene::Error => {
            a.observed(connected());
            let mut died = connected();
            died.running = false;
            a.observed(died);
        }
        Scene::Popover => a.open_popover("GB", "London"),
        Scene::Expanded => {
            a.observed(connected());
            a.window.set_expanded(true);
            a.resized();
            a.refresh();
        }
        Scene::Settings | Scene::SettingsSignedOut => a.open_settings(),
        Scene::Startup | Scene::StartupDiffers => {
            a.open_settings();
            a.set_autoconnect(true);
            a.show_startup(Status {
                enabled: true,
                installed: true,
                differs: matches!(scene, Scene::StartupDiffers),
            });
        }
        Scene::Waiting => a.show_waiting(),
        Scene::Blocked => {
            let mut blocked = disconnected(true);
            blocked.blocked = true;
            a.observed(blocked);
        }
        Scene::BlockedConnected => {
            let mut up = connected();
            up.blocked = true;
            a.observed(up);
        }
        Scene::KillSettings => {
            a.use_settings(Settings {
                kill_switch: true,
                ..Settings::default()
            });
            a.open_settings();
            a.set_kill_always(true);
            a.window.invoke_show_startup_section();
        }
        Scene::Reconnecting => {
            let mut lost = connected();
            if let Some(state) = &mut lost.state {
                state.phase = Phase::Reconnecting;
                state.server.clear();
                state.exit_ip.clear();
                state.message = "Reconnecting because the clock was set back. Traffic is \
                                 not protected until the connection is back."
                    .into();
            }
            a.observed(lost);
        }
        Scene::SettingsCustom => {
            a.open_settings();
            a.choose_dns(1);
            a.window.set_custom_dns("192.168.1.1".into());
            a.enter_custom_dns("192.168.1.1");
        }
        Scene::SettingsConnected => {
            a.observed(connected());
            a.use_settings(Settings {
                dns: DnsChoice::Custom,
                custom_dns: vec![[9, 9, 9, 9].into()],
                ..Settings::default()
            });
            a.open_settings();
        }
        Scene::Note => {
            let mut noted = connected();
            if let Some(state) = &mut noted.state {
                state.dns_note = "A group policy rule decides name resolution on this PC. \
                                  quietvpn does not edit it, so the DNS chosen here is not used."
                    .into();
            }
            a.observed(noted);
        }
    }
    a.recentre(false);
    if matches!(scene, Scene::Popover) {
        a.centre_popover();
    }
}
