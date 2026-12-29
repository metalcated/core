//! The encrypted resolvers the apps offer, asked for real: that each still answers the way
//! `private_net::Provider` asks it, at each of its addresses. Run by hand, on a network
//! that lets it through:
//!
//! `cargo test -p mirador-core --test live_dns -- --ignored --nocapture`

use mirador_core::private_net::{NoAnswer, Provider, Route, Server, check, set_route};
use mirador_core::settings::Settings;

#[test]
#[ignore = "network: asks every resolver"]
fn every_provider_answers() {
    let mut failed = Vec::new();
    for provider in Provider::ALL {
        let started = std::time::Instant::now();
        let answer = check(&provider.server());
        println!(
            "{:<11} {:<48} {answer:?} in {} ms",
            provider.name(),
            provider.address(),
            started.elapsed().as_millis()
        );
        if answer.is_err() {
            failed.push(provider.name());
        }
    }
    assert!(failed.is_empty(), "no answer from {failed:?}");
}

#[test]
#[ignore = "network: looks a logo's record and a download up at every resolver"]
fn a_logo_is_found_through_every_provider() {
    for provider in Provider::ALL {
        let mut settings = Settings::default();
        settings.set_dns_provider(provider);
        set_route(settings.picture_route());
        let records = mirador_core::dns::txt("default._bimi.apple.com").unwrap();
        assert!(
            records.iter().any(|r| r.starts_with("v=BIMI1")),
            "{provider:?}: {records:?}"
        );
        let page = mirador_core::fetching::get(
            "https://github.com/favicon.ico",
            "image/*",
            1024 * 1024,
            mirador_core::fetching::Oversize::Refuse,
        );
        assert!(page.is_ok(), "{provider:?}: {:?}", page.err());
    }
    set_route(Route::default());
}

#[test]
#[ignore = "network: asks resolvers a user may type"]
fn servers_of_the_users_own_answer_or_say_why_not() {
    let answer = |address: &str| {
        let answer = check(&Server::parse(address).unwrap());
        println!("{address:<48} {answer:?}");
        answer
    };
    assert_eq!(answer("https://dns.nextdns.io/dns-query"), Ok(()));
    assert_eq!(answer("https://dns.adguard-dns.com/dns-query"), Ok(()));
    assert_eq!(answer("tls://dns.google"), Ok(()));
    assert_eq!(answer("one.one.one.one"), Ok(()));
    // Takes HTTP/2 alone, then not a DNS server, a certificate for another name, no such name.
    let quad9 = answer("https://dns.quad9.net/dns-query");
    assert_eq!(quad9, Err(NoAnswer::NotDns));
    assert_eq!(
        answer("https://example.com/dns-query"),
        Err(NoAnswer::NotDns)
    );
    assert_eq!(
        answer("https://wrong.host.badssl.com/dns-query"),
        Err(NoAnswer::Certificate)
    );
    assert_eq!(
        answer("https://dns.mirador.invalid/dns-query"),
        Err(NoAnswer::Unreachable)
    );
}
