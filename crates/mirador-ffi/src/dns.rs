//! The engine's DNS lookups through the app (iOS: the sandbox has no `/etc/resolv.conf`):
//! server discovery's MX records and brand logos' TXT records. Swift answers them with the
//! system's resolver (`DNSServiceQueryRecord`), so the question goes where any lookup on
//! the device goes and never to a third party. The engine checks the answers
//! (`mirador_core::dns`).
//!
//! And the resolvers encrypted DNS can ask in place of the system's, for Settings
//! (`mirador_core::private_net`).

use std::sync::Arc;

use mirador_core::private_net::{self, BadAddress, NoAnswer, Provider, Server};

use crate::error::{MiradorError, Result};

/// One MX record: a mail server and its preference (lower is preferred).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MxRecord {
    pub preference: u16,
    pub host: String,
}

#[derive(Debug, uniffi::Error)]
pub enum DnsError {
    /// The lookup failed or timed out.
    Failed { message: String },
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsError::Failed { message } => f.write_str(message),
        }
    }
}

impl std::error::Error for DnsError {}

impl From<uniffi::UnexpectedUniFFICallbackError> for DnsError {
    fn from(error: uniffi::UnexpectedUniFFICallbackError) -> Self {
        DnsError::Failed {
            message: format!("the app's DNS resolver failed: {}", error.reason),
        }
    }
}

/// The app's resolver. Each answers within a few seconds, and is called from background
/// threads.
#[uniffi::export(with_foreign)]
pub trait DnsResolver: Send + Sync {
    /// `domain` is a domain name: its MX records, none when it has none.
    fn mx(&self, domain: String) -> std::result::Result<Vec<MxRecord>, DnsError>;
    /// `name` is a domain name that may have `_` labels (`_dmarc.example.com`,
    /// `default._bimi.example.com`): its TXT records, each one's character strings joined
    /// with nothing between them, none when it has none (NXDOMAIN too). For brand logos
    /// (`Engine::brand_logo`).
    fn txt(&self, name: String) -> std::result::Result<Vec<String>, DnsError>;
}

struct App(Arc<dyn DnsResolver>);

impl mirador_core::dns::Resolver for App {
    fn mx(&self, domain: &str) -> anyhow::Result<Vec<(u16, String)>> {
        self.0
            .mx(domain.to_string())
            .map(|records| {
                records
                    .into_iter()
                    .map(|r| (r.preference, r.host))
                    .collect()
            })
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    fn txt(&self, name: &str) -> anyhow::Result<Vec<String>> {
        self.0
            .txt(name.to_string())
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
}

/// From now on, the engine's MX and TXT lookups go to `resolver`. Once per process, before
/// the first `discover_servers` or `brand_logo`; the Mac's resolver is used when this is
/// never called.
/// Memory only.
#[uniffi::export]
pub fn use_dns_resolver(resolver: Arc<dyn DnsResolver>) -> Result<()> {
    mirador_core::dns::set_resolver(Box::new(App(resolver)))
        .map_err(|error| MiradorError::invalid(error.to_string()))
}

/// A public resolver encrypted DNS can ask (`Preferences::dns_server`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct DnsServer {
    pub id: String,
    /// Its own name, the same in every language.
    pub name: String,
    /// The IP address people know it by, to show beside the name.
    pub known_as: String,
    /// Where it is asked, for `check_dns_server`.
    pub address: String,
}

/// The resolvers to list in Settings, in this order, before the user's own. The first is
/// asked unless another was picked. Memory only.
#[uniffi::export]
pub fn dns_servers() -> Vec<DnsServer> {
    Provider::ALL
        .into_iter()
        .map(|provider| DnsServer {
            id: provider.id().into(),
            name: provider.name().into(),
            known_as: provider.known_as().into(),
            address: provider.address().into(),
        })
        .collect()
}

/// Why an address typed for the user's own server cannot be used.
#[derive(Debug, PartialEq, Eq, uniffi::Error)]
pub enum DnsAddressError {
    Empty,
    /// It asks for a connection anyone on the way could read (`http://`).
    NotEncrypted,
    /// Encrypted, in a way the engine does not have (`quic://`, `sdns://`).
    NotSupported,
    Invalid,
}

impl std::fmt::Display for DnsAddressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DnsAddressError::Empty => "no address",
            DnsAddressError::NotEncrypted => "not an encrypted DNS server's address",
            DnsAddressError::NotSupported => "a kind of encrypted DNS that is not supported",
            DnsAddressError::Invalid => "not an address",
        })
    }
}

impl std::error::Error for DnsAddressError {}

/// The address the user typed for a server of their own, as `Preferences::dns_custom` keeps
/// it: `https://…` for DNS over HTTPS, `tls://…` for DNS over TLS. Without either, one with
/// a path is taken for HTTPS and a name alone for TLS. Memory only.
#[uniffi::export]
pub fn dns_server_address(typed: String) -> std::result::Result<String, DnsAddressError> {
    match Server::parse(&typed) {
        Ok(server) => Ok(server.address()),
        Err(BadAddress::Empty) => Err(DnsAddressError::Empty),
        Err(BadAddress::NotEncrypted) => Err(DnsAddressError::NotEncrypted),
        Err(BadAddress::NotSupported) => Err(DnsAddressError::NotSupported),
        Err(BadAddress::Invalid) => Err(DnsAddressError::Invalid),
    }
}

/// What came of asking a server something (`check_dns_server`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum DnsServerCheck {
    Answers,
    /// No connection could be made.
    Unreachable,
    /// Its certificate is not one for its name that this device trusts.
    BadCertificate,
    /// Something is there, and gave no DNS answer: another path, or a server that takes
    /// HTTP/2 alone, whose `tls://` address works.
    NotDns,
}

/// Asks the server at `address` for a name every resolver knows, to say beside it whether
/// it can be used here. While the one picked does not answer, sender pictures are not
/// found; nothing is ever looked up in the clear instead. Network, up to fifteen seconds.
#[uniffi::export]
pub fn check_dns_server(address: String) -> std::result::Result<DnsServerCheck, DnsAddressError> {
    let address = dns_server_address(address)?;
    let server = Server::parse(&address).map_err(|_| DnsAddressError::Invalid)?;
    Ok(match private_net::check(&server) {
        Ok(()) => DnsServerCheck::Answers,
        Err(NoAnswer::Unreachable) => DnsServerCheck::Unreachable,
        Err(NoAnswer::Certificate) => DnsServerCheck::BadCertificate,
        Err(NoAnswer::NotDns) => DnsServerCheck::NotDns,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dns_servers_are_listed_and_the_users_own_is_kept_as_it_is_written() {
        let servers = dns_servers();
        assert_eq!(servers[0].id, "cloudflare");
        assert_eq!(servers[0].known_as, "1.1.1.1");
        assert_eq!(
            dns_server_address("dns.example.com/q".into()),
            Ok("https://dns.example.com/q".into())
        );
        assert_eq!(
            dns_server_address("http://dns.example.com".into()),
            Err(DnsAddressError::NotEncrypted)
        );

        let mut settings = mirador_core::settings::Settings::default();
        let mut preferences = crate::Preferences::from(&settings);
        assert_eq!(preferences.dns_server, "cloudflare");
        preferences.dns_server = "custom".into();
        preferences.dns_custom = "dns.example.com".into();
        preferences.apply_to(&mut settings);
        assert_eq!(settings.dns_custom, "tls://dns.example.com");
        assert_eq!(crate::Preferences::from(&settings).dns_server, "custom");
        // Neither one of the list nor an address: as it was.
        preferences.dns_server = "elsewhere".into();
        preferences.dns_custom = "http://dns.example.com".into();
        preferences.apply_to(&mut settings);
        let kept = crate::Preferences::from(&settings);
        assert_eq!(
            (kept.dns_server, kept.dns_custom),
            ("custom".into(), "tls://dns.example.com".into())
        );
    }
    use mirador_core::dns::Resolver as _;

    struct Fixed;

    impl DnsResolver for Fixed {
        fn mx(&self, domain: String) -> std::result::Result<Vec<MxRecord>, DnsError> {
            if domain == "example.org" {
                return Err(DnsError::Failed {
                    message: "timed out".into(),
                });
            }
            Ok(vec![MxRecord {
                preference: 10,
                host: format!("mx.{domain}"),
            }])
        }

        fn txt(&self, name: String) -> std::result::Result<Vec<String>, DnsError> {
            match name.as_str() {
                "_dmarc.example.com" => Ok(vec!["v=DMARC1; p=reject".into()]),
                "_dmarc.example.org" => Err(DnsError::Failed {
                    message: "timed out".into(),
                }),
                _ => Ok(Vec::new()),
            }
        }
    }

    #[test]
    fn the_apps_answers_and_failures_reach_the_engine() {
        let app = App(Arc::new(Fixed));
        assert_eq!(
            app.mx("example.com").unwrap(),
            [(10, "mx.example.com".to_string())]
        );
        assert!(app.mx("example.org").is_err());
        assert_eq!(
            app.txt("_dmarc.example.com").unwrap(),
            ["v=DMARC1; p=reject"]
        );
        assert!(app.txt("_dmarc.example.net").unwrap().is_empty());
        assert!(app.txt("_dmarc.example.org").is_err());
    }
}
