//! Command line front end.

use std::io::{IsTerminal, Read};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use quietvpn::api::{Api, find_country};
use quietvpn::settings::{self, DnsChoice};
use quietvpn::tunnel::{self, Options};
use quietvpn::{Result, account, autostart, dnsguard, killswitch};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(version, about = "Personal NordVPN client")]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Read an access token from stdin, check it and store it encrypted
    Login,
    /// Delete the stored token
    Logout,
    /// List countries
    Countries,
    /// List recommended servers, best first
    Servers {
        /// Country name or two-letter code
        country: Option<String>,
        #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u32).range(1..=500))]
        limit: u32,
    },
    /// Connect over NordLynx (needs an elevated shell)
    Connect {
        /// Country name or two-letter code
        country: Option<String>,
        /// Disconnect by itself after this many seconds
        #[arg(long = "for", value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=tunnel::MAX_FOR_SECS))]
        for_secs: Option<u64>,
    },
    /// Disconnect
    Disconnect,
    /// Show the connection state
    Status,
    /// Show or choose the DNS used while connected
    Dns {
        /// nord, system, or custom followed by one to three public IPv4 addresses
        #[arg(value_parser = ["nord", "custom", "system"])]
        choice: Option<String>,
        addresses: Vec<String>,
    },
    /// Start the tray app when you sign in (on, off or status).
    Autostart {
        #[arg(value_parser = ["on", "off", "status"], default_value = "status")]
        choice: String,
    },
    /// Connect automatically when the tray app starts (on, off or status).
    Autoconnect {
        #[arg(value_parser = ["on", "off", "status"], default_value = "status")]
        choice: String,
    },
    /// Block internet traffic outside the VPN.
    ///
    /// status; on: block if the VPN drops; always: also block whenever the VPN
    /// is off, including after a restart; off: lift the block and turn both off.
    Killswitch {
        #[arg(value_parser = ["on", "always", "off", "status"], default_value = "status")]
        choice: String,
        /// Do not ask before "always"
        #[arg(long)]
        yes: bool,
    },
    #[command(hide = true)]
    DnsGuard,
    #[command(hide = true)]
    RunTunnel {
        #[arg(long)]
        parent: u32,
        #[arg(long)]
        country: Option<String>,
        #[arg(long)]
        city: Option<u32>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long = "for")]
        for_secs: Option<u64>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            note_if_blocked();
            ExitCode::FAILURE
        }
    }
}

fn run(action: Action) -> Result<()> {
    match action {
        Action::Login => login(),
        Action::Logout => {
            let out = account::sign_out()?;
            println!("{}", if out { "Logged out." } else { "Not logged in." });
            note_if_blocked();
            Ok(())
        }
        Action::Countries => {
            for c in Api::new().countries()? {
                println!(
                    "{:2}  {:32} {:5} servers  {:3} cities",
                    c.code,
                    c.name,
                    c.server_count,
                    c.cities.len()
                );
            }
            Ok(())
        }
        Action::Servers { country, limit } => servers(country.as_deref(), limit),
        Action::Connect { country, for_secs } => {
            let options = Options {
                country,
                for_secs,
                ..Options::default()
            };
            let state = tunnel::start(&options)?;
            if state.phase == tunnel::Phase::Reconnecting {
                println!("{}", state.message);
                return Ok(());
            }
            println!(
                "Connected to {} ({}, {}). Public IP: {}.",
                state.server, state.city, state.country, state.exit_ip
            );
            if let Some(secs) = for_secs {
                println!("It will disconnect by itself in {secs} seconds.");
            }
            Ok(())
        }
        Action::Disconnect => {
            tunnel::note_disconnect();
            if tunnel::stop()? {
                println!("Disconnected.");
            } else {
                println!("Not connected.");
            }
            note_if_blocked();
            Ok(())
        }
        Action::Status => status(),
        Action::Dns { choice, addresses } => dns(choice.as_deref(), &addresses),
        Action::Autostart { choice } => autostart(&choice),
        Action::Autoconnect { choice } => autoconnect(&choice),
        Action::Killswitch { choice, yes } => kill_switch(&choice, yes),
        Action::DnsGuard => dnsguard::run(),
        Action::RunTunnel {
            parent,
            country,
            city,
            server,
            for_secs,
        } => {
            let options = Options {
                country,
                city,
                server,
                for_secs,
            };
            tunnel::run(&options, parent)
        }
    }
}

fn autostart(choice: &str) -> Result<()> {
    match choice {
        "on" => {
            autostart::enable()?;
            println!(
                "quietvpn will start in the tray when you sign in, from {}.",
                autostart::install_dir()?.display()
            );
            println!("If it is running now, quit and reopen it to use that copy.");
        }
        "off" => {
            autostart::disable()?;
            println!("quietvpn will not start when you sign in.");
            note_if_blocked();
        }
        _ => {
            let status = autostart::status()?;
            let on = if status.enabled { "on" } else { "off" };
            println!("Start at sign-in: {on}");
            if status.enabled && !status.installed {
                println!(
                    "The installed copy is missing; run `quietvpn autostart on` to restore it."
                );
            } else if status.differs {
                println!(
                    "The installed copy differs from this one; \
                     run `quietvpn autostart on` to replace it."
                );
            }
        }
    }
    Ok(())
}

fn autoconnect(choice: &str) -> Result<()> {
    if choice != "status" {
        let mut new = settings::load()?;
        new.autoconnect = choice == "on";
        settings::save(&new)?;
    }
    if settings::load()?.autoconnect {
        println!("Connect automatically: on");
        println!(
            "Nothing is blocked before the connection is up; see `quietvpn killswitch` for that."
        );
    } else {
        println!("Connect automatically: off");
    }
    Ok(())
}

fn note_if_blocked() {
    if killswitch::installed().is_none() {
        return;
    }
    let connected = tunnel::is_running()
        && tunnel::read_state().is_some_and(|s| s.phase == tunnel::Phase::Connected);
    if connected {
        println!("Kill switch on: traffic outside the VPN is blocked.");
    } else {
        println!("{}", killswitch::BLOCKED);
    }
}

fn kill_switch(choice: &str, yes: bool) -> Result<()> {
    match choice {
        "off" => {
            killswitch::off()?;
            println!("Kill switch off. Nothing of ours is blocking traffic.");
            return Ok(());
        }
        "on" | "always" => {
            let always = choice == "always";
            if always && !yes && !confirmed()? {
                return Err("not changed".into());
            }
            if let Some(note) = killswitch::set(true, always)? {
                println!("{note}");
            }
        }
        _ => {}
    }
    let settings = settings::load()?;
    let on = |b| if b { "on" } else { "off" };
    println!(
        "Block internet if the VPN drops:     {}",
        on(settings.kill_switch)
    );
    println!(
        "Block internet whenever VPN is off:  {}",
        on(settings.kill_switch && settings.kill_always)
    );
    println!(
        "Filters in place now:                {}",
        match killswitch::installed() {
            None => "no",
            Some(killswitch::Mode::UntilRestart) => "yes, until lifted or restart",
            Some(killswitch::Mode::Always) => "yes, also across restarts",
        }
    );
    note_if_blocked();
    Ok(())
}

fn confirmed() -> Result<bool> {
    println!("{}", killswitch::BLOCK_WARNING);
    if !std::io::stdin().is_terminal() {
        println!("Add --yes to turn it on from a script.");
        return Ok(false);
    }
    println!("Turn it on? [y/N]");
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .map_err(|e| format!("cannot read stdin: {e}"))?;
    Ok(matches!(answer.trim(), "y" | "Y" | "yes"))
}

fn dns(choice: Option<&str>, addresses: &[String]) -> Result<()> {
    let Some(choice) = choice else {
        println!("{}", settings::load()?.describe());
        return Ok(());
    };
    // A damaged file is replaced by choosing again.
    let mut new = settings::load().unwrap_or_default();
    new.dns = match choice {
        "custom" => DnsChoice::Custom,
        "system" => DnsChoice::System,
        _ => DnsChoice::Nord,
    };
    if !addresses.is_empty() {
        if new.dns != DnsChoice::Custom {
            return Err("addresses only go with `dns custom`".into());
        }
        new.custom_dns = settings::parse_resolvers(&addresses.join(" "))?;
    }
    new.servers()?;
    settings::save(&new)?;
    println!("{}", new.describe());
    if tunnel::is_running() {
        println!("This applies the next time you connect.");
    }
    Ok(())
}

fn login() -> Result<()> {
    if std::io::stdin().is_terminal() {
        eprintln!("Paste the access token and press Enter (it will be visible):");
    }
    let mut input = Zeroizing::new(String::new());
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        stdin.read_line(&mut input)
    } else {
        stdin.lock().take(4096).read_to_string(&mut input)
    }
    .map_err(|e| format!("cannot read stdin: {e}"))?;
    account::sign_in(&input)?;
    println!("Logged in.");
    Ok(())
}

fn servers(country: Option<&str>, limit: u32) -> Result<()> {
    let api = Api::new();
    let id = match country {
        Some(query) => Some(find_country(&api.countries()?, query)?.id),
        None => None,
    };
    let servers = api.recommendations(id, limit)?;
    let usable = servers.iter().filter(|s| s.wireguard_peer().is_some());
    let mut count = 0;
    for server in usable {
        println!(
            "{} {:34} {:24} {:2} {:20} load {:3}%",
            if count == 0 { "*" } else { " " },
            server.name,
            server.hostname,
            server.country_code(),
            server.city(),
            server.load
        );
        count += 1;
    }
    if count == 0 {
        return Err("no usable servers found".into());
    }
    println!("* = recommended");
    Ok(())
}

fn status() -> Result<()> {
    let state = tunnel::read_state();
    note_if_blocked();
    if !tunnel::is_running() {
        println!("Not connected.");
        if let Some(s) = state {
            use tunnel::Phase::{Connected, Reconnecting, Starting};
            if matches!(s.phase, Connected | Reconnecting | Starting) {
                println!("The last tunnel process ended without cleaning up (killed?).");
            } else if !s.message.is_empty() {
                println!("Last session: {}", s.message);
            }
        }
        return Ok(());
    }
    if let Some(s) = state
        .as_ref()
        .filter(|s| s.phase == tunnel::Phase::Reconnecting)
    {
        println!("{}", s.message);
        println!("`quietvpn disconnect` stops trying.");
        return Ok(());
    }
    let Some(s) = state.filter(|s| s.phase == tunnel::Phase::Connected) else {
        println!("Connecting or disconnecting...");
        return Ok(());
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    println!("Connected to {} ({}, {})", s.server, s.city, s.country);
    println!("  host       {}", s.hostname);
    if !s.dns.is_empty() {
        println!("  DNS        {}", s.dns);
    }
    if !s.dns_note.is_empty() {
        println!("             {}", s.dns_note);
    }
    println!("  public IP  {}", s.exit_ip);
    println!("  up         {} s", now.saturating_sub(s.connected_at));
    if let Some(until) = s.until {
        println!("  ends in    {} s", until.saturating_sub(now));
    }
    if s.handshake_at != 0 {
        println!("  handshake  {} s ago", now.saturating_sub(s.handshake_at));
    }
    println!(
        "  received   {} bytes, sent {} bytes",
        s.rx_bytes, s.tx_bytes
    );
    Ok(())
}
