//! How the engine's own requests for sender pictures leave the device (`fetching::get`,
//! `dns::txt`), as the user set them (`Settings::picture_route`):
//!
//! - With names looked up at a resolver over an encrypted connection (`Route::dns`), so the
//!   network's resolver and the sender's DNS server see that resolver rather than the user.
//!   On unless turned off, and at Cloudflare unless another was picked: one of `Provider`,
//!   or a server of the user's own (`Server::parse`).
//! - Otherwise directly, through the system's resolver.
//!
//! A server is asked over HTTPS (RFC 8484) or TLS (RFC 7858), with the same packets either
//! way (`dns::query`), and its certificate is always checked. When it does not answer, the
//! lookup fails: it is never made in the clear instead.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::{PoisonError, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, ensure};

use crate::dns::{self, Answer};
use crate::tls::Failure;

/// What a resolver may take to answer.
const TIMEOUT: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// What it may take once it was asked over HTTPS.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
/// The most a DNS message may be (its length has two bytes over TLS).
const MAX_REPLY: usize = u16::MAX as usize;
/// The longest address of a server that is kept.
const MAX_ADDRESS: usize = 512;
/// What a DNS message is called over HTTPS (RFC 8484).
const DNS_MESSAGE: &str = "application/dns-message";
/// Where a server answers over HTTPS when its address does not say (RFC 8484's own example).
const USUAL_PATH: &str = "/dns-query";
/// The port for DNS over TLS (RFC 7858).
const TLS_PORT: u16 = 853;

/// Where picture requests go.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Route {
    /// The resolver names are looked up at; None: the system's, as for any app.
    pub dns: Option<Server>,
}

static ROUTE: RwLock<Option<Route>> = RwLock::new(None);

/// From now on, picture requests take `route`. The apps call it at launch and whenever the
/// settings behind it change.
pub fn set_route(route: Route) {
    *ROUTE.write().unwrap_or_else(PoisonError::into_inner) = Some(route);
}

/// The route set, or direct through the system's resolver before any was.
pub(crate) fn route() -> Route {
    ROUTE
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_default()
}

// ---------------------------------------------------------------- the resolvers

/// A public resolver the apps offer. Where a company has several, the one that leaves
/// nothing out, except at Quad9 and OpenDNS, which are known for turning away sites that
/// are out to harm.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Provider {
    #[default]
    Cloudflare,
    Google,
    Quad9,
    AdGuard,
    ControlD,
    Dns4Eu,
    OpenDns,
}

impl Provider {
    /// In the order the apps list them.
    pub const ALL: [Provider; 7] = [
        Provider::Cloudflare,
        Provider::Google,
        Provider::Quad9,
        Provider::AdGuard,
        Provider::ControlD,
        Provider::Dns4Eu,
        Provider::OpenDns,
    ];

    /// As the settings keep it (`Settings::dns_server`).
    pub fn id(self) -> &'static str {
        match self {
            Provider::Cloudflare => "cloudflare",
            Provider::Google => "google",
            Provider::Quad9 => "quad9",
            Provider::AdGuard => "adguard",
            Provider::ControlD => "controld",
            Provider::Dns4Eu => "dns4eu",
            Provider::OpenDns => "opendns",
        }
    }

    pub fn from_id(id: &str) -> Option<Self> {
        Provider::ALL.into_iter().find(|p| p.id() == id)
    }

    /// Its own name, the same in every language.
    pub fn name(self) -> &'static str {
        match self {
            Provider::Cloudflare => "Cloudflare",
            Provider::Google => "Google",
            Provider::Quad9 => "Quad9",
            Provider::AdGuard => "AdGuard",
            Provider::ControlD => "Control D",
            Provider::Dns4Eu => "DNS4EU",
            Provider::OpenDns => "OpenDNS",
        }
    }

    /// The address people know it by, which also tells its kinds apart.
    pub fn known_as(self) -> &'static str {
        self.addresses()[0]
    }

    /// Where it is asked, as a server of the user's own would be written.
    pub fn address(self) -> &'static str {
        match self {
            Provider::Cloudflare => "https://1.1.1.1/dns-query",
            Provider::Google => "https://dns.google/dns-query",
            // Over HTTPS it takes HTTP/2 alone (since 2025-12-15), which `http` does not
            // speak.
            Provider::Quad9 => "tls://dns.quad9.net",
            Provider::AdGuard => "https://unfiltered.adguard-dns.com/dns-query",
            Provider::ControlD => "https://freedns.controld.com/p0",
            // As Quad9.
            Provider::Dns4Eu => "tls://unfiltered.joindns4.eu",
            Provider::OpenDns => "https://doh.opendns.com/dns-query",
        }
    }

    /// Its addresses, so that no other resolver is needed to find it.
    fn addresses(self) -> &'static [&'static str] {
        match self {
            Provider::Cloudflare => &["1.1.1.1"],
            Provider::Google => &["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888"],
            Provider::Quad9 => &["9.9.9.9", "149.112.112.112", "2620:fe::fe"],
            Provider::AdGuard => &["94.140.14.140", "94.140.14.141", "2a10:50c0::1:ff"],
            Provider::ControlD => &["76.76.2.0", "76.76.2.11", "2606:1a40::11"],
            Provider::Dns4Eu => &["86.54.11.100", "86.54.11.200", "2a13:1001::86:54:11:100"],
            Provider::OpenDns => &["208.67.222.222", "146.112.41.2", "2620:119:fc::2"],
        }
    }

    pub fn server(self) -> Server {
        Server::parse(self.address()).expect("a provider's own address is valid")
    }
}

/// A resolver asked over an encrypted connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    over: Over,
    /// A name or an IP address (IPv6 without brackets), which its certificate must be for.
    host: String,
    port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Over {
    /// HTTPS, at this URL.
    Https(String),
    Tls,
}

/// Why an address a user typed is not one of a server (`Server::parse`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadAddress {
    Empty,
    /// It asks for a connection anyone on the way could read (`http://`, `udp://`).
    NotEncrypted,
    /// Encrypted, in a way this engine does not have (`quic://`, `h3://`, `sdns://`).
    NotSupported,
    /// Not an address.
    Invalid,
}

impl Server {
    /// The server at an address as its makers write it: `https://dns.example/dns-query` for
    /// DNS over HTTPS (with the usual path when it has none), `tls://dns.example` for DNS
    /// over TLS. Without a scheme, one with a path is taken for HTTPS and a name alone for
    /// TLS, as phones take it (Android's Private DNS).
    pub fn parse(typed: &str) -> std::result::Result<Server, BadAddress> {
        let typed = typed.trim();
        // As a URI template, which some give it as (RFC 8484).
        let typed = typed.strip_suffix("{?dns}").unwrap_or(typed);
        if typed.is_empty() {
            return Err(BadAddress::Empty);
        }
        if typed.len() > MAX_ADDRESS || typed.chars().any(|c| c.is_control() || c == ' ') {
            return Err(BadAddress::Invalid);
        }
        let (scheme, rest) = match typed.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None if typed.contains('/') => ("https".to_string(), typed),
            None => ("tls".to_string(), typed),
        };
        match scheme.as_str() {
            "https" | "doh" => Self::over_https(rest),
            "tls" | "dot" => Self::over_tls(rest),
            "http" | "dns" | "udp" | "tcp" => Err(BadAddress::NotEncrypted),
            "quic" | "doq" | "h3" | "sdns" | "odoh" => Err(BadAddress::NotSupported),
            _ => Err(BadAddress::Invalid),
        }
    }

    fn over_https(rest: &str) -> std::result::Result<Server, BadAddress> {
        let mut url =
            url::Url::parse(&format!("https://{rest}")).map_err(|_| BadAddress::Invalid)?;
        if !url.username().is_empty() || url.password().is_some() {
            return Err(BadAddress::Invalid);
        }
        url.set_fragment(None);
        if url.path() == "/" {
            url.set_path(USUAL_PATH);
        }
        let host = host_of(url.host().ok_or(BadAddress::Invalid)?.to_owned())?;
        Ok(Server {
            port: url.port().unwrap_or(443),
            over: Over::Https(url.into()),
            host,
        })
    }

    fn over_tls(rest: &str) -> std::result::Result<Server, BadAddress> {
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        // An IPv6 address alone, as a resolver's often is written.
        let (host, port) = match rest.rsplit_once(':') {
            _ if rest.parse::<std::net::Ipv6Addr>().is_ok() => (format!("[{rest}]"), TLS_PORT),
            Some((host, port)) if !rest.ends_with(']') => (
                host.to_string(),
                port.parse()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or(BadAddress::Invalid)?,
            ),
            _ => (rest.to_string(), TLS_PORT),
        };
        let host = url::Host::parse(&host).map_err(|_| BadAddress::Invalid)?;
        Ok(Server {
            over: Over::Tls,
            host: host_of(host)?,
            port,
        })
    }

    /// The address, written the one way the settings keep it.
    pub fn address(&self) -> String {
        match &self.over {
            Over::Https(url) => url.clone(),
            Over::Tls => {
                let host = if self.host.contains(':') {
                    format!("[{}]", self.host)
                } else {
                    self.host.clone()
                };
                match self.port {
                    TLS_PORT => format!("tls://{host}"),
                    port => format!("tls://{host}:{port}"),
                }
            }
        }
    }

    /// Its name or IP address: what to call a server that is none of `Provider`. The rest
    /// of its address may be the user's own (a profile's id), and is never logged.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Whether it is asked over HTTPS, and otherwise over TLS alone.
    pub fn is_https(&self) -> bool {
        matches!(self.over, Over::Https(_))
    }
}

/// A host as `Server` has it: a full name (a word alone is no server's), or an address.
fn host_of(host: url::Host) -> std::result::Result<String, BadAddress> {
    match host {
        url::Host::Domain(name) => {
            let name = name.trim_end_matches('.');
            (name.contains('.') && crate::servers::is_host(name))
                .then(|| name.to_string())
                .ok_or(BadAddress::Invalid)
        }
        url::Host::Ipv4(ip) => Ok(ip.to_string()),
        url::Host::Ipv6(ip) => Ok(ip.to_string()),
    }
}

/// Where to connect for the resolver at `netloc` ("host:port"): a provider's own addresses,
/// or for any other name what the system's resolver says, which then sees that name and
/// nothing of what is asked there.
fn found_at(netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
    if let Some((host, port)) = netloc.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
        && let Some(provider) = Provider::ALL
            .into_iter()
            .find(|provider| provider.server().host == host)
    {
        return Ok(provider
            .addresses()
            .iter()
            .filter_map(|address| address.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    // Of a kind that says nothing was sent (`http::never_left`).
    let found = netloc
        .to_socket_addrs()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::HostUnreachable, error))?;
    Ok(found.collect())
}

// ---------------------------------------------------------------- asking them

/// Why a resolver gave no DNS answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoAnswer {
    /// No connection could be made.
    Unreachable,
    /// Its certificate is not one for its name that this device trusts.
    Certificate,
    /// Something is there, and gave no DNS answer in time: another path, a web page, or a
    /// server that takes HTTP/2 alone over HTTPS (most of those answer over TLS too).
    NotDns,
}

impl std::fmt::Display for NoAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NoAnswer::Unreachable => "the DNS server could not be reached",
            NoAnswer::Certificate => "the DNS server's certificate is not valid",
            NoAnswer::NotDns => "the DNS server gave no DNS answer",
        })
    }
}

impl std::error::Error for NoAnswer {}

/// Asks `server` for a name every resolver knows, to tell whether it can be used here.
/// Goes to the network; blocks for up to fifteen seconds.
pub fn check(server: &Server) -> std::result::Result<(), NoAnswer> {
    match ask(server, "example.com", &[dns::TYPE_A]) {
        Ok(found) if !found[0].is_empty() => Ok(()),
        Ok(_) => Err(NoAnswer::NotDns),
        Err(error) => Err(error
            .downcast_ref::<NoAnswer>()
            .copied()
            .unwrap_or(NoAnswer::NotDns)),
    }
}

/// The TXT records of `name` at `server`, each one's strings joined.
pub(crate) fn txt(server: &Server, name: &str) -> Result<Vec<String>> {
    Ok(ask(server, name, &[dns::TYPE_TXT])?
        .into_iter()
        .flatten()
        .filter_map(|answer| match answer {
            Answer::Txt(text) => Some(text),
            _ => None,
        })
        .collect())
}

/// The addresses of `netloc` ("host:port") for a download, looked up the way picture
/// requests go (`route`): refused unless every one is public (`rich::is_public`).
#[cfg(not(test))]
pub(crate) fn addresses(netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
    match route().dns {
        Some(server) => addresses_at(&server, netloc),
        None => crate::rich::public_addresses(netloc),
    }
}

/// The addresses of `netloc` from `server` (A and AAAA).
fn addresses_at(server: &Server, netloc: &str) -> std::io::Result<Vec<SocketAddr>> {
    let refused =
        |why: &str| std::io::Error::new(std::io::ErrorKind::PermissionDenied, why.to_string());
    let (host, port) = netloc
        .rsplit_once(':')
        .and_then(|(host, port)| Some((host, port.parse::<u16>().ok()?)))
        .ok_or_else(|| refused("not a host and port"))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return crate::rich::is_public(ip)
            .then(|| vec![SocketAddr::new(ip, port)])
            .ok_or_else(|| refused("local addresses are not loaded"));
    }
    let mut addresses: Vec<SocketAddr> = ask(server, host, &[dns::TYPE_A, dns::TYPE_AAAA])
        .map_err(|e| std::io::Error::other(format!("{e:#}")))?
        .into_iter()
        .flatten()
        .filter_map(|answer| match answer {
            Answer::Address(ip) => Some(SocketAddr::new(ip, port)),
            _ => None,
        })
        .collect();
    addresses.dedup();
    if addresses.is_empty() || addresses.iter().any(|a| !crate::rich::is_public(a.ip())) {
        return Err(refused("local addresses are not loaded"));
    }
    Ok(addresses)
}

/// What `server` answers for `name`, for each of `kinds` in turn, over one connection. None
/// for a name that does not exist.
fn ask(server: &Server, name: &str, kinds: &[u16]) -> Result<Vec<Vec<Answer>>> {
    // The same id every time: the connection already ties an answer to its question, and
    // RFC 8484 asks for 0.
    const ID: u16 = 0;
    let questions = kinds
        .iter()
        .map(|kind| dns::query(ID, name, *kind))
        .collect::<Result<Vec<_>>>()?;
    let replies = match &server.over {
        Over::Https(url) => over_https(url, &questions),
        Over::Tls => over_tls(server, &questions),
    }
    .with_context(|| format!("asking {}", server.host))?;
    kinds
        .iter()
        .zip(&replies)
        .map(|(kind, reply)| dns::parse(reply, ID, name, *kind))
        .collect()
}

/// DNS over HTTPS (RFC 8484).
fn over_https(url: &str, questions: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    let agent = crate::http::build(
        crate::http::settings()
            .max_redirects(0)
            .https_only(true)
            .timeout_connect(Some(CONNECT_TIMEOUT))
            .timeout_recv_response(Some(ANSWER_TIMEOUT))
            .timeout_global(Some(TIMEOUT))
            .user_agent("Mirador")
            .build(),
        Some(found_at),
    );
    questions
        .iter()
        .map(|question| {
            let response = agent
                .post(url)
                .set("Content-Type", DNS_MESSAGE)
                .set("Accept", DNS_MESSAGE)
                .send_bytes(question)
                .map_err(|error| match error {
                    error if error.is_certificate() => NoAnswer::Certificate,
                    error if error.never_left() && !error.is_handshake() => NoAnswer::Unreachable,
                    _ => NoAnswer::NotDns,
                })?;
            ensure!(response.status() == 200, NoAnswer::NotDns);
            let mut reply = Vec::new();
            response
                .into_reader()
                .take(MAX_REPLY as u64 + 1)
                .read_to_end(&mut reply)
                .map_err(|_| NoAnswer::NotDns)?;
            ensure!(reply.len() <= MAX_REPLY, NoAnswer::NotDns);
            Ok(reply)
        })
        .collect()
}

/// DNS over TLS (RFC 7858): each packet after its length.
fn over_tls(server: &Server, questions: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
    let deadline = Instant::now() + TIMEOUT;
    let mut stream =
        crate::tls::secured(&server.host, || connect(server, deadline)).map_err(|failure| {
            match failure {
                Failure::Open(_) => NoAnswer::Unreachable,
                Failure::Handshake(error) if crate::tls::is_certificate(&error) => {
                    NoAnswer::Certificate
                }
                Failure::Handshake(_) => NoAnswer::NotDns,
            }
        })?;
    let limit = |stream: &crate::tls::TlsStream| {
        let left = deadline.saturating_duration_since(Instant::now());
        !left.is_zero() && stream.sock.set_read_timeout(Some(left)).is_ok()
    };
    questions
        .iter()
        .map(|question| Ok(exchange(&mut stream, question, limit)?))
        .collect()
}

/// One question over a connection and its answer, each after its length in two bytes.
/// `limit` holds the next read to the time left, or says there is none.
fn exchange<S: Read + Write>(
    stream: &mut S,
    question: &[u8],
    limit: impl Fn(&S) -> bool,
) -> std::result::Result<Vec<u8>, NoAnswer> {
    let mut packet = (question.len() as u16).to_be_bytes().to_vec();
    packet.extend_from_slice(question);
    stream
        .write_all(&packet)
        .and_then(|()| stream.flush())
        .map_err(|_| NoAnswer::NotDns)?;
    let mut fill = |buffer: &mut [u8]| {
        let mut filled = 0;
        while filled < buffer.len() {
            if !limit(stream) {
                return Err(NoAnswer::NotDns);
            }
            match stream.read(&mut buffer[filled..]) {
                // Closed before the whole answer came.
                Ok(0) => return Err(NoAnswer::NotDns),
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return Err(NoAnswer::NotDns),
            }
        }
        Ok(())
    };
    let mut length = [0; 2];
    fill(&mut length)?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
    fill(&mut reply)?;
    Ok(reply)
}

/// A connection to `server`, for the handshake.
fn connect(server: &Server, deadline: Instant) -> Result<TcpStream> {
    let netloc = if server.host.contains(':') {
        format!("[{}]:{}", server.host, server.port)
    } else {
        format!("{}:{}", server.host, server.port)
    };
    for address in found_at(&netloc).map_err(|_| NoAnswer::Unreachable)? {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Ok(stream) = TcpStream::connect_timeout(&address, left.min(CONNECT_TIMEOUT)) {
            let left = deadline.saturating_duration_since(Instant::now());
            let left = Some(left.max(Duration::from_millis(1)));
            stream.set_read_timeout(left)?;
            stream.set_write_timeout(left)?;
            stream.set_nodelay(true)?;
            return Ok(stream);
        }
    }
    Err(anyhow!(NoAnswer::Unreachable))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetching::serve;
    use std::net::TcpListener;

    /// The answer a resolver would give to `question`: `records` of the kind asked.
    fn answered(question: &[u8], records: &[&[u8]]) -> Vec<u8> {
        let mut reply = question.to_vec();
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = records.len() as u8;
        let kind = kind_of(question).to_be_bytes();
        for record in records {
            reply.extend_from_slice(&[0xc0, 12, kind[0], kind[1], 0, 1, 0, 0, 1, 0]);
            reply.extend_from_slice(&(record.len() as u16).to_be_bytes());
            reply.extend_from_slice(record);
        }
        reply
    }

    fn kind_of(question: &[u8]) -> u16 {
        let end = question.len();
        u16::from_be_bytes([question[end - 4], question[end - 3]])
    }

    fn message(body: Vec<u8>) -> serve::Reply {
        serve::Reply {
            status: 200,
            headers: vec![("Content-Type".into(), DNS_MESSAGE.into())],
            body,
        }
    }

    #[test]
    fn every_provider_has_an_address_of_its_own_and_is_found_without_another_resolver() {
        let mut seen = std::collections::HashSet::new();
        for provider in Provider::ALL {
            assert!(seen.insert(provider.id()));
            assert_eq!(Provider::from_id(provider.id()), Some(provider));
            let server = provider.server();
            assert_eq!(
                server.address(),
                provider.address(),
                "written as it is kept"
            );
            assert!(provider.known_as().parse::<IpAddr>().is_ok());
            let found = found_at(&format!("{}:{}", server.host, server.port)).unwrap();
            assert_eq!(found.len(), provider.addresses().len(), "{provider:?}");
            assert_eq!(
                found[0].to_string(),
                format!("{}:{}", provider.known_as(), server.port)
            );
            assert!(found.iter().all(|a| crate::rich::is_public(a.ip())));
        }
        assert_eq!(Provider::from_id("custom"), None);
        // Cloudflare stays what is asked unless another was picked.
        assert_eq!(Provider::default().address(), "https://1.1.1.1/dns-query");
    }

    #[test]
    fn an_address_is_taken_as_its_makers_write_it() {
        for (typed, kept) in [
            (
                "https://dns.nextdns.io/abc123",
                "https://dns.nextdns.io/abc123",
            ),
            (
                "  HTTPS://DNS.Example.com  ",
                "https://dns.example.com/dns-query",
            ),
            (
                "https://dns.example.com:8443/q?key=1",
                "https://dns.example.com:8443/q?key=1",
            ),
            (
                "https://dns.example.com/dns-query{?dns}",
                "https://dns.example.com/dns-query",
            ),
            (
                "https://192.168.1.2/dns-query",
                "https://192.168.1.2/dns-query",
            ),
            (
                "https://[2620:fe::fe]/dns-query",
                "https://[2620:fe::fe]/dns-query",
            ),
            (
                "dns.example.com/dns-query",
                "https://dns.example.com/dns-query",
            ),
            ("tls://dns.example.com", "tls://dns.example.com"),
            ("TLS://DNS.example.com:853/", "tls://dns.example.com"),
            ("tls://dns.example.com:443", "tls://dns.example.com:443"),
            ("dot://9.9.9.9", "tls://9.9.9.9"),
            ("abc123.dns.nextdns.io", "tls://abc123.dns.nextdns.io"),
            ("tls://[2620:fe::fe]:8853", "tls://[2620:fe::fe]:8853"),
            ("2620:fe::fe", "tls://[2620:fe::fe]"),
        ] {
            let server = Server::parse(typed).unwrap_or_else(|e| panic!("{typed}: {e:?}"));
            assert_eq!(server.address(), kept, "{typed}");
            assert_eq!(
                Server::parse(kept).as_ref(),
                Ok(&server),
                "{kept} reads the same"
            );
        }
    }

    #[test]
    fn what_is_not_an_encrypted_server_is_refused_with_the_reason() {
        for (typed, why) in [
            ("", BadAddress::Empty),
            ("   ", BadAddress::Empty),
            ("http://dns.example.com/dns-query", BadAddress::NotEncrypted),
            ("udp://1.1.1.1", BadAddress::NotEncrypted),
            ("quic://dns.adguard-dns.com", BadAddress::NotSupported),
            ("h3://dns.example.com/dns-query", BadAddress::NotSupported),
            ("sdns://AgcAAAAAAAAABzEuMC4wLjE", BadAddress::NotSupported),
            ("ftp://dns.example.com", BadAddress::Invalid),
            ("https://", BadAddress::Invalid),
            ("https://user:pass@dns.example.com/", BadAddress::Invalid),
            ("https://dns example.com/", BadAddress::Invalid),
            ("cloudflare", BadAddress::Invalid),
            ("tls://localhost", BadAddress::Invalid),
            ("tls://dns.example.com/dns-query", BadAddress::Invalid),
            ("tls://dns.example.com:0", BadAddress::Invalid),
            ("tls://dns.example.com:99999", BadAddress::Invalid),
            ("tls://dns.example.com:", BadAddress::Invalid),
            ("tls://-bad.example.com", BadAddress::Invalid),
            (
                &format!("https://dns.example.com/{}", "a".repeat(600)),
                BadAddress::Invalid,
            ),
        ] {
            assert_eq!(Server::parse(typed), Err(why), "{typed}");
        }
    }

    #[test]
    fn over_https_the_question_goes_as_a_dns_message_and_its_answer_is_read() {
        let web = serve::Server::start(&["dns.test.example"]);
        web.handle(|asked| {
            let v6 = [
                0x26, 0x06, 0x28, 0, 0x02, 0x20, 0, 1, 2, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46,
            ];
            Some(message(match kind_of(&asked.body) {
                dns::TYPE_A => answered(&asked.body, &[&[93, 184, 215, 14]]),
                dns::TYPE_AAAA => answered(&asked.body, &[&v6]),
                _ => answered(&asked.body, &[b"\x09v=BIMI1; \x04l=x;"]),
            }))
        });
        let server = Server::parse("https://dns.test.example/mine?key=1").unwrap();
        assert_eq!(
            addresses_at(&server, "shop.example.com:443").unwrap(),
            [
                "93.184.215.14:443".parse::<SocketAddr>().unwrap(),
                "[2606:2800:220:1:248:1893:25c8:1946]:443".parse().unwrap(),
            ]
        );
        assert_eq!(
            txt(&server, "default._bimi.shop.example.com").unwrap(),
            ["v=BIMI1; l=x;"]
        );
        assert_eq!(check(&server), Ok(()));
        let log = web.log();
        assert_eq!(log[0].method, "POST");
        assert_eq!(log[0].path, "/mine?key=1");
        assert_eq!(log[0].header("content-type"), Some(DNS_MESSAGE));
        assert_eq!(log[0].header("accept"), Some(DNS_MESSAGE));
        assert_eq!(
            log[0].body,
            dns::query(0, "shop.example.com", dns::TYPE_A).unwrap()
        );
    }

    #[test]
    fn an_answer_that_leads_to_this_network_is_refused() {
        let web = serve::Server::start(&["dns.test.example"]);
        let server = Server::parse("https://dns.test.example/").unwrap();
        // What a resolver that blocks a name says, an address at home, and none at all.
        for address in [Some([0, 0, 0, 0]), Some([192, 168, 1, 1]), None] {
            web.handle(move |asked| {
                let records: Vec<&[u8]> = match (&address, kind_of(&asked.body)) {
                    (Some(address), dns::TYPE_A) => vec![address],
                    _ => Vec::new(),
                };
                Some(message(answered(&asked.body, &records)))
            });
            let error = addresses_at(&server, "shop.example.com:443").unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{address:?}"
            );
        }
    }

    #[test]
    fn a_server_that_does_not_answer_fails_the_lookup_and_is_told_apart() {
        let web = serve::Server::start(&["dns.test.example"]);
        let server = Server::parse("https://dns.test.example/").unwrap();
        // As Quad9 answers HTTP/1.1, a wrong path, a redirect, a web page, SERVFAIL.
        for reply in [
            || serve::Reply::status(505),
            || serve::Reply::status(404),
            || serve::Reply::redirect("https://elsewhere.example/dns-query"),
            || serve::Reply::ok("<html>Sign in to this network</html>"),
        ] {
            web.handle(move |_| Some(reply()));
            assert_eq!(check(&server), Err(NoAnswer::NotDns));
            let error = addresses_at(&server, "shop.example.com:443").unwrap_err();
            assert_ne!(
                error.kind(),
                std::io::ErrorKind::PermissionDenied,
                "asked again later"
            );
        }
        web.handle(|asked| {
            let mut reply = answered(&asked.body, &[]);
            reply[3] = 0x82;
            Some(message(reply))
        });
        assert_eq!(check(&server), Err(NoAnswer::NotDns));
        assert!(txt(&server, "default._bimi.shop.example.com").is_err());
        assert!(
            web.asked()
                .iter()
                .all(|asked| asked.starts_with("dns.test.example/"))
        );
        // Nothing on its port.
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        crate::fetching::route("gone.test.example", closed.local_addr().unwrap().port());
        drop(closed);
        let gone = Server::parse("https://gone.test.example/").unwrap();
        assert_eq!(check(&gone), Err(NoAnswer::Unreachable));
        // Never asked about what is not a name.
        assert!(txt(&server, "a b.com").is_err());
    }

    #[test]
    fn over_tls_each_packet_follows_its_length_and_what_fails_is_told_apart() {
        /// A connection that gives `reply` a few bytes at a time, and keeps what it is sent.
        struct Slow(Vec<u8>, std::collections::VecDeque<u8>);
        impl Read for Slow {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                let some = buffer.len().min(3).min(self.1.len());
                for (to, from) in buffer.iter_mut().zip(self.1.drain(..some)) {
                    *to = from;
                }
                Ok(some)
            }
        }
        impl Write for Slow {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let question = dns::query(0, "example.com", dns::TYPE_A).unwrap();
        let reply = answered(&question, &[&[93, 184, 215, 14]]);
        let mut wire = (reply.len() as u16).to_be_bytes().to_vec();
        wire.extend_from_slice(&reply);
        let mut stream = Slow(Vec::new(), wire.clone().into());
        assert_eq!(exchange(&mut stream, &question, |_| true), Ok(reply));
        assert_eq!(stream.0[..2], (question.len() as u16).to_be_bytes());
        assert_eq!(stream.0[2..], question);
        // Closed half way, and out of time.
        wire.truncate(20);
        let mut cut = Slow(Vec::new(), wire.clone().into());
        assert_eq!(
            exchange(&mut cut, &question, |_| true),
            Err(NoAnswer::NotDns)
        );
        let mut late = Slow(Vec::new(), wire.into());
        assert_eq!(
            exchange(&mut late, &question, |_| false),
            Err(NoAnswer::NotDns)
        );

        // Something else on the port, then nothing there.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = Server::parse(&format!("tls://127.0.0.1:{port}")).unwrap();
        let other = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        assert_eq!(check(&server), Err(NoAnswer::NotDns));
        other.join().unwrap();
        assert_eq!(check(&server), Err(NoAnswer::Unreachable));
    }

    #[test]
    fn a_literal_address_is_a_download_target_only_when_public() {
        let server = Provider::default().server();
        assert!(addresses_at(&server, "127.0.0.1:443").is_err());
        assert!(addresses_at(&server, "[::1]:443").is_err());
        assert_eq!(
            addresses_at(&server, "93.184.215.14:443").unwrap(),
            ["93.184.215.14:443".parse::<SocketAddr>().unwrap()]
        );
        assert!(addresses_at(&server, "no-port").is_err());
    }
}
