//! Read-only checks against the live service and this PC. Not run by default:
//! `cargo test --test live -- --ignored --nocapture` (after `quietvpn login`).
//! Nothing here changes networking, and no address or key is printed.

use quietvpn::api::{Api, find_country};
use quietvpn::{dnsblock, net, store};

#[test]
#[ignore = "talks to the live service"]
fn everything_connect_reads_before_touching_the_network() {
    let api = Api::new();
    let token = store::load_token().expect("log in first");
    let key = api.credentials(&token).expect("credentials").private_key();
    assert!(key.is_ok(), "private key does not decode");

    let insights = api.insights().expect("insights");
    assert!(insights.ip.parse::<std::net::Ipv4Addr>().is_ok());

    let countries = api.countries().expect("countries");
    let id = find_country(&countries, "se").expect("Sweden").id;
    let servers = api.recommendations(Some(id), 10).expect("recommendations");
    assert!(!servers.is_empty());
    let usable = servers
        .iter()
        .filter(|s| s.wireguard_peer().is_some())
        .count();
    println!("{usable} of {} recommended servers usable", servers.len());
    assert_eq!(usable, servers.len());
    assert!(servers.iter().all(|s| s.city() != "?"), "city shape");
}

#[test]
#[ignore = "reads this PC's address and route tables"]
fn conflict_check_runs() {
    match net::check_conflicts() {
        Ok(()) => println!("no conflicting tunnel"),
        Err(e) => println!("would refuse to connect: {e}"),
    }
}

#[test]
#[ignore = "reads this PC's DNS settings and services"]
fn dns_block_inputs_can_be_read() {
    // Discovery and program identification only: no filter is installed.
    let inputs = dnsblock::discover(0).expect("discover");
    println!("resolvers: {:?}", inputs.resolvers);
    println!("Tailscale program: {:?}", inputs.tailscale_exe);
    println!(
        "Tailscale adapter found: {}",
        inputs.tailscale_adapter.is_some()
    );
    for exe in inputs.tailscale_exe.iter().chain([&inputs.own_exe]) {
        dnsblock::AppId::of(exe).expect("app id");
    }
    let rules = dnsblock::plan(&inputs);
    for rule in &rules {
        println!(
            "{:?} {} ({} conditions)",
            rule.family,
            rule.name,
            rule.conditions.len()
        );
    }
}
