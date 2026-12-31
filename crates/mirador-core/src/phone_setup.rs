//! Setting up a phone from a computer: the settings (`backup`, without a sign-in in them) go
//! straight from one to the other over the local network, once, after the phone scans a code
//! the computer shows. Nothing goes through a server.
//!
//! The code holds the computer's addresses on its network, a port and a 256-bit key made for
//! it alone. Whoever sees the code can take the settings, so it works once and for two
//! minutes, and the computer says which phone took them. Everything after the greeting is
//! sealed with keys made from that key and from both sides' random salts: someone on the
//! network without the code learns nothing, and cannot answer for either side.
//!
//! 1. The computer (`Offer`) listens, and greets a connection with `MAGIC` and its salt.
//! 2. The phone (`receive`) answers with its salt and, sealed, its name.
//! 3. The computer seals the settings. While they are being made again, because an account was
//!    just ticked or unticked, it waits for the new ones (`Offer::withdraw`, `Offer::put`).
//! 4. The phone checks that they are settings and says so.
//!
//! The offer is spent from the first byte of the settings, whether or not the phone's word
//! comes back: it may have them all the same.
//!
//! With the sign-ins (`Offer::open_asking`), so that the accounts work on the phone at once,
//! seeing the code is not enough. The code says so by its version, and in step 1 and 2 both
//! sides also agree on a secret of their own (X25519), which is in no code: a picture of the
//! screen opens nothing that was sent. Then the computer asks its user, and nothing leaves it,
//! nor is a password read, before they say yes (`OfferState::Asking`, `Offer::give`). It and
//! the phone show the same number while they ask, made from that secret: another phone, or
//! someone in between, has another number. The computer shows what it will use only as a
//! hash until the phone has said what it uses, so nobody can look for a secret that gives a
//! number they saw.
//!
//! Since version 3 of the code the phone also says, sealed, what it has already (`Hello`), so
//! that the computer can offer what is new, and a yes pairs the two: `paired` then brings
//! accounts added later without another code.
//!
//! A computer without a camera takes the same offer by a short code that its user types
//! (`typed`). It has less to it than the QR code, so what is made of it is made slowly.
//!
//! The other way round, a computer without accounts shows a code (version 4), and the phone
//! that scans it gives it its own: `request`.
//!
//! The code is no link (`SCHEME` is registered to no app), and the apps must only take one
//! from their own camera, or typed or pasted by their user where they ask for one: a link in
//! an email could otherwise bring someone else's settings.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Result, anyhow, bail};
use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{EphemeralPrivateKey, UnparsedPublicKey, X25519, agree_ephemeral};
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::SystemRandom;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::backup::{self, Backup};

mod calendars;
mod paired;
mod request;
mod sign_ins;
mod typed;
pub use calendars::{CalendarLook, CalendarPassword, CalendarSignIn};
pub use paired::{
    Delivery, Hello, Here, OnPhone, PairedComputer, PairedPhone, Pairing, Parcel, Reply,
    calendar_mark, collect, forget_pairing, free_port, keep_pairing, mail_mark, stored_pairing,
    this_computer,
};
pub use request::{Handover, Request, RequestState, is_request};
pub use sign_ins::{Secret, SignIn, SignIns, keep_sign_ins, stored_sign_ins};
pub use typed::{TYPED_LETTERS, TypedCode, typed_code, typed_groups, typed_letters};

/// How long a code works.
pub const LIFETIME: Duration = Duration::from_secs(120);

const SCHEME: &str = "mirador-setup:";
/// The code's and the exchange's version.
const VERSION: &str = "1";
/// The same when the sign-ins come too, and the computer asks its user first.
const VERSION_ASKING: &str = "2";
/// The same when the phone says what it has, and is paired. What a computer shows by now; a
/// phone still reads the one before.
const VERSION_PAIRING: &str = "3";
/// Of a computer that asks for a phone's accounts (`request`).
const VERSION_REQUEST: &str = "4";
const MAGIC: &[u8; 8] = b"MIRADOR1";
const MAGIC_ASKING: &[u8; 8] = b"MIRADOR2";
const MAGIC_PAIRING: &[u8; 8] = b"MIRADOR3";
const MAGIC_REQUEST: &[u8; 8] = b"MIRADOR4";
const KEY: usize = 32;
/// What sealing adds to a message.
const TAG: usize = 16;
/// The most addresses in a code: more would only make it harder to scan.
const MAX_HOSTS: usize = 4;
const MAX_CODE: usize = 256;
/// The longest device name kept, in characters.
const MAX_NAME: usize = 64;
/// A name, and what a phone with a few hundred accounts and calendars has (`Hello`).
const MAX_HELLO: usize = 32 * 1024;
/// What one phone's whole exchange may take.
const EXCHANGE: Duration = Duration::from_secs(30);
/// How long the computer's user has to say whether the phone may have them.
const ANSWER: Duration = Duration::from_secs(90);
/// How long a connection has to show that it knows the code: a stray does not keep its
/// place for the whole exchange.
const GREETING: Duration = Duration::from_secs(3);
/// Connections answered at once: one phone, and room for strays.
const MAX_CONNECTIONS: usize = 16;
/// And from one address: a device on the network cannot take every place.
const MAX_FROM_ONE: usize = 4;
const ACCEPT_EVERY: Duration = Duration::from_millis(50);
/// How often a connection with nothing to read, or no room to write, is looked at again.
const TICK: Duration = Duration::from_millis(10);
/// How long the phone looks for the computer. The first time, iOS asks the user whether the
/// app may use the local network, and every connection fails until they answer.
const LOOK_FOR: Duration = Duration::from_secs(30);
const CONNECT: Duration = Duration::from_millis(1500);
const LOOK_AGAIN: Duration = Duration::from_millis(400);

const HELLO: &[u8] = b"mirador phone setup 1: hello";
const SETTINGS: &[u8] = b"mirador phone setup 1: settings";
const RECEIVED: &[u8] = b"mirador phone setup 1: received";
const SIGN_INS: &[u8] = b"mirador phone setup 2: sign-ins";
const NUMBER: &[u8] = b"mirador phone setup 2: number";
const PROMISE: &[u8] = b"mirador phone setup 2: promise";

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---------------------------------------------------------------- The code

/// What a code is for, by its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Way {
    /// The settings alone.
    Settings,
    /// The sign-ins too, once the computer's user said yes.
    Asking,
    /// The same, and the phone says what it has and is paired.
    Pairing,
    /// The other way round: the phone that scans it gives (`request`).
    Request,
}

impl Way {
    fn asks(self) -> bool {
        self != Way::Settings
    }

    fn version(self) -> &'static str {
        match self {
            Way::Settings => VERSION,
            Way::Asking => VERSION_ASKING,
            Way::Pairing => VERSION_PAIRING,
            Way::Request => VERSION_REQUEST,
        }
    }

    /// How the computer greets a phone.
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Way::Settings => MAGIC,
            Way::Asking => MAGIC_ASKING,
            Way::Pairing => MAGIC_PAIRING,
            Way::Request => MAGIC_REQUEST,
        }
    }
}

/// What a code has that nobody else knows.
#[derive(Clone, Copy)]
enum Known {
    /// The key in the QR code.
    Scanned([u8; KEY]),
    /// The secret in the code that is typed.
    Typed(u64),
}

struct Code {
    way: Way,
    known: Known,
    port: u16,
    hosts: Vec<Ipv4Addr>,
}

impl Code {
    /// A code to get something by, scanned or typed.
    fn read(text: &str) -> Result<Code, SetupError> {
        match typed::Typed::read(text) {
            Some(typed) => Ok(Code {
                way: Way::Pairing,
                known: Known::Typed(typed.secret),
                port: typed.port,
                hosts: vec![typed.host],
            }),
            None => Code::scanned(text).and_then(|code| match code.way {
                Way::Request => Err(SetupError::NotACode),
                _ => Ok(code),
            }),
        }
    }

    /// What a QR code says.
    fn write(way: Way, key: &[u8; KEY], port: u16, hosts: &[Ipv4Addr]) -> String {
        let hosts: Vec<String> = hosts.iter().map(Ipv4Addr::to_string).collect();
        let version = way.version();
        format!(
            "{SCHEME}{version}:{}:{port}:{}",
            URL_SAFE_NO_PAD.encode(key),
            hosts.join(",")
        )
    }

    fn scanned(text: &str) -> Result<Code, SetupError> {
        let rest = text
            .trim()
            .strip_prefix(SCHEME)
            .filter(|_| text.len() <= MAX_CODE)
            .ok_or(SetupError::NotACode)?;
        let (version, rest) = rest.split_once(':').ok_or(SetupError::NotACode)?;
        let way = match version {
            VERSION => Way::Settings,
            VERSION_ASKING => Way::Asking,
            VERSION_PAIRING => Way::Pairing,
            VERSION_REQUEST => Way::Request,
            _ => {
                let newer = version.parse::<u32>().is_ok_and(|v| v > 4);
                return Err(if newer {
                    SetupError::Newer
                } else {
                    SetupError::NotACode
                });
            }
        };
        Code::read_rest(way, rest).ok_or(SetupError::NotACode)
    }

    /// What follows the version, in all of them.
    fn read_rest(way: Way, rest: &str) -> Option<Code> {
        let mut parts = rest.split(':');
        let key = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
        let port = parts.next()?.parse().ok().filter(|port| *port != 0)?;
        let hosts = parts.next()?.split(',').map(|host| host.parse().ok());
        let hosts: Vec<Ipv4Addr> = hosts.collect::<Option<_>>()?;
        if parts.next().is_some() || hosts.is_empty() || hosts.len() > MAX_HOSTS {
            return None;
        }
        // Never a server on the internet: a code printed on a page, or sent to someone, could
        // otherwise bring settings its maker chose.
        if !hosts.iter().all(is_local) {
            return None;
        }
        Some(Code {
            way,
            known: Known::Scanned(key.try_into().ok()?),
            port,
            hosts,
        })
    }
}

/// An address on a local network. This machine's own only in tests.
fn is_local(ip: &Ipv4Addr) -> bool {
    if ip.is_loopback() {
        return cfg!(any(test, feature = "test-support"));
    }
    !(crate::rich::is_public(IpAddr::V4(*ip))
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_broadcast())
}

/// Whether `text` is a code from a computer, of any version: for a camera to pass over every
/// other code it sees.
pub fn is_code(text: &str) -> bool {
    text.trim().starts_with(SCHEME)
}

// ---------------------------------------------------------------- Sealing

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("no secure random source: {e}"))?;
    Ok(bytes)
}

/// What two sides have once each has the other's half: together with what the code has, all
/// there is to agree on.
struct Met {
    /// Made with the other side's half (X25519). Nothing where the settings go alone.
    made: Vec<u8>,
    salts: Vec<u8>,
}

impl Met {
    /// With the code's `key`.
    fn agreed(&self, key: &[u8; KEY]) -> Agreed {
        Agreed {
            secret: [key, self.made.as_slice()].concat(),
            salts: self.salts.clone(),
        }
    }
}

/// What both sides have after the greeting, and no one else: every key is made from it.
struct Agreed {
    secret: Vec<u8>,
    salts: Vec<u8>,
}

/// The key for one message of one exchange: it seals only that, so its nonce is always zero.
fn sealer(key: &[u8], salts: &[u8], what: &[u8]) -> LessSafeKey {
    let key = hkdf::Salt::new(hkdf::HKDF_SHA256, salts).extract(key);
    let info = [what];
    let key = key
        .expand(&info, &CHACHA20_POLY1305)
        .expect("a key is shorter than HKDF's limit");
    LessSafeKey::new(UnboundKey::from(key))
}

impl Agreed {
    fn sealer(&self, what: &[u8]) -> LessSafeKey {
        sealer(&self.secret, &self.salts, what)
    }

    /// What both sides show while the computer asks: "482 913".
    fn number(&self) -> String {
        struct Eight;
        impl hkdf::KeyType for Eight {
            fn len(&self) -> usize {
                8
            }
        }
        let key = hkdf::Salt::new(hkdf::HKDF_SHA256, &self.salts).extract(&self.secret);
        let mut bytes = [0; 8];
        key.expand(&[NUMBER], Eight)
            .and_then(|made| made.fill(&mut bytes))
            .expect("eight bytes are within HKDF's limit");
        let number = u64::from_be_bytes(bytes) % 1_000_000;
        format!("{:03} {:03}", number / 1000, number % 1000)
    }
}

/// One side's half of a secret for one exchange (X25519).
struct Half {
    private: EphemeralPrivateKey,
    public: [u8; KEY],
}

impl Half {
    fn new() -> Result<Half> {
        let made = EphemeralPrivateKey::generate(&X25519, &SystemRandom::new());
        let private = made.map_err(|_| anyhow!("no secure random source"))?;
        let public = private.compute_public_key();
        let public = public.map_err(|_| anyhow!("could not make a key"))?;
        Ok(Half {
            public: public.as_ref().try_into()?,
            private,
        })
    }

    /// The hash the computer shows first, which holds it to this half.
    fn promise(public: &[u8; KEY]) -> [u8; KEY] {
        let mut hash = Sha256::new();
        hash.update(PROMISE);
        hash.update(public);
        hash.finalize().into()
    }

    /// The secret made with the other side's half. `salts` is both halves, the computer's
    /// first.
    fn meet(self, theirs: &[u8; KEY], salts: Vec<u8>) -> Result<Met> {
        let theirs = UnparsedPublicKey::new(&X25519, theirs);
        let made = agree_ephemeral(self.private, theirs, anyhow!("not a key"), |made| {
            Ok(made.to_vec())
        })?;
        Ok(Met { made, salts })
    }

    /// The same on top of a `key` that both have.
    fn agree(self, theirs: &[u8; KEY], key: &[u8; KEY], salts: Vec<u8>) -> Result<Agreed> {
        Ok(self.meet(theirs, salts)?.agreed(key))
    }
}

fn nonce() -> Nonce {
    Nonce::assume_unique_for_key([0; 12])
}

// ---------------------------------------------------------------- The line

/// A moment that comes even if the computer sleeps meanwhile: `Instant` stands still in a
/// Mac's sleep, and the clock on the wall can be set back, so the first of the two counts.
#[derive(Clone, Copy)]
struct Deadline {
    awake: Instant,
    wall: SystemTime,
}

impl Deadline {
    fn after(time: Duration) -> Deadline {
        Deadline {
            awake: Instant::now() + time,
            wall: SystemTime::now() + time,
        }
    }

    fn left(&self) -> Duration {
        let wall = self.wall.duration_since(SystemTime::now());
        self.awake
            .saturating_duration_since(Instant::now())
            .min(wall.unwrap_or_default())
    }

    fn passed(&self) -> bool {
        self.left().is_zero()
    }
}

/// What `sealed` says, if it was sealed with `key`.
fn opened(key: &LessSafeKey, mut sealed: Vec<u8>) -> Option<Vec<u8>> {
    let length = key
        .open_in_place(nonce(), Aad::empty(), &mut sealed)
        .ok()?
        .len();
    sealed.truncate(length);
    Some(sealed)
}

/// A connection that ends by `until`, however slowly the bytes come, and as soon as `stop`
/// is set.
struct Line<'a> {
    stream: TcpStream,
    until: Deadline,
    stop: &'a AtomicBool,
}

impl<'a> Line<'a> {
    fn new(stream: TcpStream, until: Deadline, stop: &'a AtomicBool) -> Result<Line<'a>> {
        // Not a read or write timeout: Windows says nothing of what went when one runs out.
        stream.set_nonblocking(true)?;
        Ok(Line {
            stream,
            until,
            stop,
        })
    }

    fn goes_on(&self) -> Result<()> {
        if self.stop.load(Ordering::SeqCst) {
            bail!("stopped");
        }
        if self.until.passed() {
            bail!("took too long");
        }
        Ok(())
    }

    /// What `step` read or wrote, once it could.
    fn moved(
        &mut self,
        mut step: impl FnMut(&mut TcpStream) -> std::io::Result<usize>,
    ) -> Result<usize> {
        loop {
            self.goes_on()?;
            match step(&mut self.stream) {
                Ok(0) => bail!("closed"),
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(TICK),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
    }

    fn read(&mut self, mut into: &mut [u8]) -> Result<()> {
        while !into.is_empty() {
            let n = self.moved(|stream| stream.read(into))?;
            into = &mut into[n..];
        }
        Ok(())
    }

    fn write(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            let n = self.moved(|stream| stream.write(bytes))?;
            bytes = &bytes[n..];
        }
        Ok(())
    }

    fn send(&mut self, key: &LessSafeKey, message: &[u8]) -> Result<()> {
        let mut sealed = message.to_vec();
        key.seal_in_place_append_tag(nonce(), Aad::empty(), &mut sealed)
            .map_err(|_| anyhow!("could not seal"))?;
        self.write(&u32::try_from(sealed.len())?.to_be_bytes())?;
        self.write(&sealed)
    }

    fn take(&mut self, key: &LessSafeKey, most: usize) -> Result<Vec<u8>> {
        opened(key, self.take_sealed(most)?).ok_or_else(|| anyhow!("not sealed with this key"))
    }

    fn take_sealed(&mut self, most: usize) -> Result<Vec<u8>> {
        let mut length = [0; 4];
        self.read(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if !(TAG..=most + TAG).contains(&length) {
            bail!("a message of {length} bytes");
        }
        // Grown as it comes, not at once for a length anyone could claim.
        let mut sealed = Vec::new();
        while sealed.len() < length {
            let start = sealed.len();
            sealed.resize(length.min(start + 64 * 1024), 0);
            self.read(&mut sealed[start..])?;
        }
        Ok(sealed)
    }
}

/// Whether the other side closed the connection, while nothing is expected from it. Of a
/// `Line`'s stream, which never blocks.
fn left(stream: &TcpStream) -> bool {
    match stream.peek(&mut [0]) {
        Ok(n) => n == 0,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ),
    }
}

// ---------------------------------------------------------------- The computer

/// Where an offer is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OfferState {
    /// The code can be scanned.
    Waiting,
    /// The phone of this name scanned the code, and its user sees this number: ask whether it
    /// may have the accounts and their sign-ins, then `Offer::give`, or `Offer::close` for a
    /// no. Only of `Offer::open_asking`. If the phone leaves meanwhile it is `Waiting` again.
    Asking { device: String, number: String },
    /// The phone of this name has the settings. The code no longer works.
    Sent { device: String },
    /// They went to the phone of this name, which never said it has them: the connection was
    /// lost, or it left. It may have them, so the code no longer works: make another.
    Unconfirmed { device: String },
    /// Two minutes went by, or it was closed: make another.
    Expired,
}

impl OfferState {
    /// The offer is not over: a phone can still get what it is for.
    fn is_open(&self) -> bool {
        matches!(self, OfferState::Waiting | OfferState::Asking { .. })
    }
}

struct Inside {
    state: OfferState,
    /// Which settings these are: 0 for `Offer::open`'s, then one more for each `put`.
    number: u64,
    /// The number of those a phone has, or may have.
    taken: Option<u64>,
    /// `None` while they are being made again.
    settings: Option<Vec<u8>>,
    /// What goes after them (`SignIn`s, written), once the user said yes to the phone.
    sign_ins: Vec<u8>,
    /// What the phone the user is asked about said of itself.
    hello: Option<Hello>,
    /// A phone is being given them: no other is until that fails.
    claimed: bool,
}

struct Shared {
    /// Whether its user is asked before a phone gets anything (`Offer::open_asking`).
    way: Way,
    key: [u8; KEY],
    /// The secret of the code to type, where there is one.
    typed: Option<typed::Guarded>,
    until: Deadline,
    inside: Mutex<Inside>,
    changed: Condvar,
    /// The offer is over: every connection stops, one being given the settings too.
    over: AtomicBool,
    places: Places,
}

/// How many connections are being answered, by where they come from.
#[derive(Default)]
struct Places(Mutex<HashMap<IpAddr, usize>>);

impl Places {
    /// Takes a place for a connection from `peer`, when there is one.
    fn admit(&self, peer: IpAddr) -> bool {
        let mut connections = locked(&self.0);
        let from_it = connections.get(&peer).copied().unwrap_or(0);
        if from_it >= MAX_FROM_ONE || connections.values().sum::<usize>() >= MAX_CONNECTIONS {
            return false;
        }
        connections.insert(peer, from_it + 1);
        true
    }

    fn leave(&self, peer: IpAddr) {
        let mut connections = locked(&self.0);
        if let Some(from_it) = connections.get_mut(&peer) {
            *from_it -= 1;
            if *from_it == 0 {
                connections.remove(&peer);
            }
        }
    }
}

impl Shared {
    fn finish(&self, state: OfferState) {
        let mut inside = locked(&self.inside);
        if inside.state.is_open() {
            inside.state = state;
            inside.settings = None;
            inside.sign_ins.clear();
        }
        self.over.store(true, Ordering::SeqCst);
        self.changed.notify_all();
    }

    fn is_open(&self) -> bool {
        locked(&self.inside).state.is_open()
    }

    /// The phone that had its turn did not get anything: the next may have one, and its user
    /// is asked for again.
    fn next(&self) {
        let mut inside = locked(&self.inside);
        inside.claimed = false;
        if self.way.asks() && inside.state.is_open() {
            inside.state = OfferState::Waiting;
            inside.settings = None;
            inside.sign_ins.clear();
            inside.hello = None;
        }
    }
}

/// The computer's side: listens from `open` until a phone has the settings, two minutes
/// passed, or it is dropped.
pub struct Offer {
    code: String,
    typed: Option<String>,
    shared: Arc<Shared>,
}

impl Offer {
    /// Starts offering `settings` (`backup::export_with`'s bytes) on the local network. An
    /// error says there is no network to do it on, that listening was refused, or that they are
    /// larger than a phone takes (`backup::MAX_BYTES`).
    pub fn open(settings: Vec<u8>) -> Result<Offer> {
        Offer::open_here(Some(settings))
    }

    /// Starts offering the settings with their accounts' sign-ins on the local network, to a
    /// phone this computer's user says yes to: `OfferState::Asking` says which one asks, and
    /// `give` gives it both. Nothing is made or read before that. An error as `open`'s.
    pub fn open_asking() -> Result<Offer> {
        Offer::open_here(None)
    }

    fn open_here(settings: Option<Vec<u8>>) -> Result<Offer> {
        let hosts = local_hosts();
        if hosts.is_empty() {
            bail!("not connected to a local network");
        }
        Offer::open_on(settings, hosts, LIFETIME)
    }

    /// Without `settings`, one that asks.
    fn open_on(
        settings: impl Into<Option<Vec<u8>>>,
        hosts: Vec<Ipv4Addr>,
        lifetime: Duration,
    ) -> Result<Offer> {
        let settings = settings.into();
        let way = match settings {
            Some(_) => Way::Settings,
            None => Way::Pairing,
        };
        Offer::open_as(way, settings, hosts, lifetime)
    }

    fn open_as(
        way: Way,
        settings: Option<Vec<u8>>,
        hosts: Vec<Ipv4Addr>,
        lifetime: Duration,
    ) -> Result<Offer> {
        if settings.as_ref().is_some_and(|s| too_large(s)) {
            bail!("the settings are too large to hand over");
        }
        let listener = typed::listener()?;
        let key = random()?;
        let port = listener.local_addr()?.port();
        // Only where its user is asked first. It has room for one address: the likeliest of
        // those it can name.
        let typed = match way {
            Way::Pairing => hosts
                .iter()
                .find_map(|host| typed::Typed::new(*host, port).transpose())
                .transpose()?,
            _ => None,
        };
        let shared = Arc::new(Shared {
            way,
            key,
            typed: typed.as_ref().map(typed::Guarded::new),
            until: Deadline::after(lifetime),
            inside: Mutex::new(Inside {
                state: OfferState::Waiting,
                number: 0,
                taken: None,
                settings,
                sign_ins: Vec::new(),
                hello: None,
                claimed: false,
            }),
            changed: Condvar::new(),
            over: AtomicBool::new(false),
            places: Places::default(),
        });
        listen(listener, hosts.clone(), shared.clone())?;
        Ok(Offer {
            code: Code::write(way, &key, port, &hosts),
            typed: typed.map(|typed| typed.write()),
            shared,
        })
    }

    /// What the QR code says. It holds the key: never log it.
    pub fn code(&self) -> &str {
        &self.code
    }

    /// The same offer as a short code, for another computer's user to type: "K7F4 9QXM 2RTB
    /// 6HWD". Only of `open_asking`, and `None` where a short code can't say how to get here.
    /// Never log it either.
    pub fn typed(&self) -> Option<&str> {
        self.typed.as_deref()
    }

    /// The settings are about to change: a phone that asks from now on waits for `put`. Call
    /// it as soon as an account is unticked, so a scan in between never gets it.
    pub fn withdraw(&self) {
        locked(&self.shared.inside).settings = None;
    }

    /// The user said yes to the phone that showed `number` (`OfferState::Asking`): it gets
    /// `settings` (`backup::export_with`'s bytes), and with them `sign_ins`
    /// (`stored_sign_ins`, and those of its calendars). Nothing is given, and it says so, when that phone left meanwhile,
    /// another one asks by now, or the offer is over. Settings larger than a phone takes are
    /// an error that ends the offer.
    pub fn give(&self, number: &str, settings: Vec<u8>, sign_ins: &SignIns) -> Result<()> {
        let sign_ins = sign_ins::write(sign_ins)?;
        if too_large(&settings) || sign_ins.len() > sign_ins::MAX_BYTES {
            self.close();
            bail!("the settings are too large to hand over");
        }
        let mut inside = locked(&self.shared.inside);
        let asks = matches!(&inside.state, OfferState::Asking { number: n, .. } if n == number);
        if !asks {
            bail!("the phone is not there any more");
        }
        inside.settings = Some(settings);
        inside.sign_ins = sign_ins;
        self.shared.changed.notify_all();
        Ok(())
    }

    /// The settings to give from now on. The code stays the same. Returns their number, for
    /// `taken`. Settings larger than a phone takes end the offer (`Expired`): `open` then says why.
    /// Not for `open_asking`'s, which gives them to the phone its user said yes to (`give`).
    pub fn put(&self, settings: Vec<u8>) -> u64 {
        if too_large(&settings) {
            self.close();
        }
        let mut inside = locked(&self.shared.inside);
        inside.number += 1;
        if inside.state == OfferState::Waiting && !self.shared.way.asks() {
            inside.settings = Some(settings);
        }
        self.shared.changed.notify_all();
        inside.number
    }

    /// Once `Sent` or `Unconfirmed`, which settings went: the number `put` gave them, 0 for `open`'s.
    /// Not always the last: a choice made while a phone was receiving came too late.
    pub fn taken(&self) -> Option<u64> {
        locked(&self.shared.inside).taken
    }

    pub fn state(&self) -> OfferState {
        locked(&self.shared.inside).state.clone()
    }

    /// While `Asking`, and once `Sent`: what that phone said of itself, so that what it has
    /// already need not be offered again.
    pub fn hello(&self) -> Option<Hello> {
        locked(&self.shared.inside).hello.clone()
    }

    /// How long the code still works.
    pub fn time_left(&self) -> Duration {
        self.shared.until.left()
    }

    /// Stops offering, and giving the settings to a phone if one is receiving them. Dropping
    /// it does the same.
    pub fn close(&self) {
        self.shared.finish(OfferState::Expired);
    }
}

fn too_large(settings: &[u8]) -> bool {
    settings.len() > backup::MAX_BYTES
}

impl Drop for Offer {
    fn drop(&mut self) {
        self.close();
    }
}

/// What waits for connections on the local network, and answers them.
trait Open: Send + Sync + 'static {
    /// Whether it still takes any. Asked again and again: it ends by itself when its time is up.
    fn goes_on(&self) -> bool;
    fn places(&self) -> &Places;
    /// One connection, on a thread of its own.
    fn answer(&self, stream: TcpStream) -> Result<()>;
}

impl Open for Shared {
    fn goes_on(&self) -> bool {
        // A phone that came in time is let finish.
        if self.until.passed() && !locked(&self.inside).claimed {
            self.finish(OfferState::Expired);
        }
        self.is_open()
    }

    fn places(&self) -> &Places {
        &self.places
    }

    fn answer(&self, stream: TcpStream) -> Result<()> {
        answer(stream, self)
    }
}

/// Answers on a thread of its own, at the addresses of `here`, while `open` goes on.
fn listen(listener: TcpListener, here: Vec<Ipv4Addr>, open: Arc<impl Open>) -> Result<()> {
    listener.set_nonblocking(true)?;
    std::thread::Builder::new()
        .name("phone-setup".into())
        .spawn(move || accept(&listener, &here, &open))?;
    Ok(())
}

fn accept(listener: &TcpListener, here: &[Ipv4Addr], open: &Arc<impl Open>) {
    while open.goes_on() {
        match listener.accept() {
            Ok((stream, peer)) => {
                // Only on the networks the code is for, not every one the computer is on.
                let asked = stream.local_addr().map(|at| at.ip());
                if !asked.is_ok_and(|at| here.iter().any(|host| IpAddr::V4(*host) == at)) {
                    continue;
                }
                let peer = peer.ip();
                if !open.places().admit(peer) {
                    continue;
                }
                let answering = open.clone();
                let spawned = std::thread::Builder::new()
                    .name("phone-setup-answer".into())
                    .spawn(move || {
                        // Why one failed is nobody's to see: a stray, or a phone that left.
                        let _ = answering.answer(stream);
                        answering.places().leave(peer);
                    });
                if spawned.is_err() {
                    open.places().leave(peer);
                }
            }
            Err(_) => std::thread::sleep(ACCEPT_EVERY),
        }
    }
}

/// One connection, from the greeting to the phone's word that it has the settings.
fn answer(stream: TcpStream, shared: &Shared) -> Result<()> {
    let mut line = Line::new(stream, Deadline::after(GREETING), &shared.over)?;
    let met = greet(&mut line, shared)?;
    let hello = line.take_sealed(MAX_HELLO)?;
    let (agreed, hello) = whose(&met, hello, shared).ok_or_else(|| anyhow!("not this code"))?;
    let hello = match shared.way {
        Way::Pairing | Way::Request => Hello::read(&hello)?,
        Way::Settings | Way::Asking => Hello::named(&String::from_utf8_lossy(&hello)),
    };
    let device = hello.name.clone();

    // It has the code.
    line.until = Deadline::after(if shared.way.asks() { ANSWER } else { EXCHANGE });
    {
        let mut inside = locked(&shared.inside);
        if inside.claimed || inside.state != OfferState::Waiting || shared.until.passed() {
            bail!("the code was used");
        }
        inside.claimed = true;
        if shared.way.asks() {
            inside.state = OfferState::Asking {
                device: device.clone(),
                number: agreed.number(),
            };
            inside.hello = Some(hello);
        }
    }
    let Some((settings, sign_ins)) = ready(shared, &line) else {
        shared.next();
        bail!("closed");
    };
    line.until = Deadline::after(EXCHANGE);
    // From here on it may have them, whatever comes back.
    let given = line
        .send(&agreed.sealer(SETTINGS), &settings)
        .and_then(|()| match shared.way.asks() {
            true => line.send(&agreed.sealer(SIGN_INS), &sign_ins),
            false => Ok(()),
        })
        .and_then(|()| line.take(&agreed.sealer(RECEIVED), 0));
    shared.finish(match given {
        Ok(_) => OfferState::Sent { device },
        Err(_) => OfferState::Unconfirmed { device },
    });
    given.map(drop)
}

/// Which code a phone or computer has that `said` this, sealed, once they `met`: the one that
/// is scanned or the one that is typed. With what it said.
fn whose(met: &Met, said: Vec<u8>, shared: &Shared) -> Option<(Agreed, Vec<u8>)> {
    let with = |key: &[u8; KEY]| {
        let agreed = met.agreed(key);
        let hello = opened(&agreed.sealer(HELLO), said.clone())?;
        Some((agreed, hello))
    };
    with(&shared.key).or_else(|| shared.typed.as_ref()?.try_with(&met.salts, with))
}

/// The computer's side of the greeting.
fn greet(line: &mut Line, shared: &Shared) -> Result<Met> {
    if !shared.way.asks() {
        let mut theirs = [0; KEY];
        let ours: [u8; KEY] = random()?;
        line.write(MAGIC)?;
        line.write(&ours)?;
        line.read(&mut theirs)?;
        return Ok(Met {
            made: Vec::new(),
            salts: [ours, theirs].concat(),
        });
    }
    greet_with_halves(line, shared.way)
}

/// The same with a secret of their own for the two.
fn greet_with_halves(line: &mut Line, way: Way) -> Result<Met> {
    let mut theirs = [0; KEY];
    let ours = Half::new()?;
    line.write(way.magic())?;
    line.write(&Half::promise(&ours.public))?;
    line.read(&mut theirs)?;
    line.write(&ours.public)?;
    let salts = [ours.public, theirs].concat();
    ours.meet(&theirs, salts)
}

/// The settings and the sign-ins, once they are made and its user said yes, counted as taken.
/// `None` when the offer is over, they did not come in the line's time, or the phone left
/// while its user was asked for.
fn ready(shared: &Shared, line: &Line) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut inside = locked(&shared.inside);
    loop {
        if line.until.passed() || !inside.state.is_open() {
            return None;
        }
        if let Some(settings) = inside.settings.clone() {
            inside.taken = Some(inside.number);
            return Some((settings, inside.sign_ins.clone()));
        }
        if shared.way.asks() && left(&line.stream) {
            return None;
        }
        let wait = line.until.left().min(LOOK_AGAIN);
        let woken = shared.changed.wait_timeout(inside, wait);
        inside = woken.unwrap_or_else(PoisonError::into_inner).0;
    }
}

/// A phone's name as shown: one line, not too long.
fn device_name(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect();
    name.trim().to_string()
}

/// This computer's addresses a phone on the same network may reach, the likeliest first.
fn local_hosts() -> Vec<Ipv4Addr> {
    let interfaces = if_addrs::get_if_addrs().unwrap_or_default();
    let interfaces = interfaces.into_iter().filter_map(|i| match i.ip() {
        IpAddr::V4(ip) => Some((i.name, ip)),
        IpAddr::V6(_) => None,
    });
    let mut hosts = ranked(interfaces, way_out());
    // Tests run on machines without a network too, or on one that no home has.
    if cfg!(any(test, feature = "test-support")) {
        // A code with more addresses than this is not read.
        hosts.truncate(MAX_HOSTS - 1);
        hosts.push(Ipv4Addr::LOCALHOST);
    }
    hosts
}

/// This computer's address on the way to the internet: of several networks, most likely the
/// one others are on. Nothing is sent to find it.
fn way_out() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // An address for documents, which is nobody's.
    socket.connect((Ipv4Addr::new(203, 0, 113, 1), 9)).ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) => Some(ip),
        IpAddr::V6(_) => None,
    }
}

/// The addresses among `interfaces` to look for this computer at, the likeliest first: of
/// those that are as likely, the one on the `way_out`.
fn ranked(
    interfaces: impl Iterator<Item = (String, Ipv4Addr)>,
    way_out: Option<Ipv4Addr>,
) -> Vec<Ipv4Addr> {
    // Made by virtual machines, containers and VPNs: a phone is rarely on those.
    const VIRTUAL: [&str; 11] = [
        "utun",
        "tun",
        "tap",
        "wg",
        "docker",
        "br-",
        "bridge",
        "veth",
        "virbr",
        "vmnet",
        "vethernet",
    ];
    let mut hosts: Vec<((u8, bool), Ipv4Addr)> = interfaces
        .filter(|(_, ip)| !ip.is_loopback() && is_local(ip))
        .map(|(name, ip)| {
            let name = name.to_ascii_lowercase();
            let unlikely = VIRTUAL.iter().any(|v| name.starts_with(v));
            let rank = match (unlikely, ip.is_private(), ip.is_link_local()) {
                (false, true, _) => 0,
                (false, false, false) => 1,
                (true, _, false) => 2,
                (_, _, true) => 3,
            };
            ((rank, Some(ip) != way_out), ip)
        })
        .collect();
    hosts.sort_by_key(|(rank, _)| *rank);
    hosts.truncate(MAX_HOSTS);
    hosts.into_iter().map(|(_, ip)| ip).collect()
}

// ---------------------------------------------------------------- The phone

/// Why a phone did not get the settings. The apps say it in their own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupError {
    /// Not a code from Mirador on a computer.
    NotACode,
    /// Made by a newer version: update the phone's app.
    Newer,
    /// The computer did not answer: another network, one that keeps devices apart, local
    /// network access refused, or a code that expired.
    NotFound,
    /// The computer answered but did not give the settings: the code was used, or the
    /// connection was lost.
    Interrupted,
    /// `cancel` was set.
    Cancelled,
}

impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            SetupError::NotACode => "This is not a code from Mirador on a computer.",
            SetupError::Newer => "This code was made by a newer version of Mirador.",
            SetupError::NotFound => "The computer could not be reached.",
            SetupError::Interrupted => "The settings did not come through.",
            SetupError::Cancelled => "Cancelled.",
        })
    }
}

impl std::error::Error for SetupError {}

/// What a computer gave.
#[derive(Debug, PartialEq, Eq)]
pub struct Received {
    /// A backup's bytes, checked to be one (`Backup::read`).
    pub settings: Vec<u8>,
    /// The sign-ins of its accounts, for `keep_sign_ins` once the settings are in place. None
    /// from a computer that gives the settings alone.
    pub sign_ins: SignIns,
}

/// The phone's side: what the computer that shows `code` gives. `hello` is this phone's name,
/// for the computer to show, with what it has already, which only a computer that pairs is
/// told. When the computer asks its user first, `asked` is called with the number to show
/// until this returns: the user compares it with the computer's. Goes to the local network and
/// blocks: over half a minute when nothing answers, as long again for the exchange, and while
/// the computer's user is asked. Setting `cancel` ends that early, within two seconds.
pub fn receive(
    code: &str,
    hello: &Hello,
    cancel: &AtomicBool,
    asked: impl Fn(&str),
) -> Result<Received, SetupError> {
    let code = Code::read(code)?;
    let stream = connect(&code, cancel, LOOK_FOR)?;
    let received = exchange(stream, &code, hello, cancel, asked);
    if cancel.load(Ordering::SeqCst) {
        return Err(SetupError::Cancelled);
    }
    received.map_err(|_| SetupError::Interrupted)
}

fn connect(code: &Code, cancel: &AtomicBool, wait: Duration) -> Result<TcpStream, SetupError> {
    let until = Instant::now() + wait;
    loop {
        if let Some(stream) = try_each(&code.hosts, code.port, code.way.magic(), cancel)? {
            return Ok(stream);
        }
        if Instant::now() >= until {
            return Err(SetupError::NotFound);
        }
        std::thread::sleep(LOOK_AGAIN);
    }
}

/// The first of `hosts` where Mirador answers.
fn try_each(
    hosts: &[Ipv4Addr],
    port: u16,
    magic: &[u8; 8],
    cancel: &AtomicBool,
) -> Result<Option<TcpStream>, SetupError> {
    for host in hosts {
        if cancel.load(Ordering::SeqCst) {
            return Err(SetupError::Cancelled);
        }
        let address = SocketAddr::from((*host, port));
        if let Ok(stream) = TcpStream::connect_timeout(&address, CONNECT)
            && let Some(stream) = greeted(stream, magic, cancel)
        {
            return Ok(Some(stream));
        }
    }
    Ok(None)
}

/// The connection, if it is Mirador at the other end: the same address can be someone else's
/// on this network.
fn greeted(stream: TcpStream, expected: &[u8; 8], cancel: &AtomicBool) -> Option<TcpStream> {
    let mut magic = [0; MAGIC.len()];
    let mut line = Line::new(stream, Deadline::after(CONNECT), cancel).ok()?;
    line.read(&mut magic).ok()?;
    (&magic == expected).then_some(line.stream)
}

fn exchange(
    stream: TcpStream,
    code: &Code,
    hello: &Hello,
    cancel: &AtomicBool,
    asked: impl Fn(&str),
) -> Result<Received> {
    let mut line = Line::new(stream, Deadline::after(EXCHANGE), cancel)?;
    let met = answer_greeting(&mut line, code)?;
    let agreed = met.agreed(&match code.known {
        Known::Scanned(key) => key,
        Known::Typed(secret) => typed::stretched(secret, &met.salts),
    });
    let hello = match code.way {
        Way::Pairing | Way::Request => hello.write()?,
        Way::Settings | Way::Asking => device_name(&hello.name).into_bytes(),
    };
    line.send(&agreed.sealer(HELLO), &hello)?;
    if code.way.asks() {
        asked(&agreed.number());
        line.until = Deadline::after(ANSWER + EXCHANGE);
    }
    let settings = line.take(&agreed.sealer(SETTINGS), backup::MAX_BYTES)?;
    let sign_ins = match code.way.asks() {
        true => sign_ins::read(&line.take(&agreed.sealer(SIGN_INS), sign_ins::MAX_BYTES)?)?,
        false => SignIns::default(),
    };
    Backup::read(&settings)?;
    // Not once cancelled: the computer must not say that a phone has them.
    line.send(&agreed.sealer(RECEIVED), &[])?;
    Ok(Received { settings, sign_ins })
}

/// The phone's side of the greeting, after the magic (`greeted`).
fn answer_greeting(line: &mut Line, code: &Code) -> Result<Met> {
    let mut first = [0; KEY];
    line.read(&mut first)?;
    if !code.way.asks() {
        let ours: [u8; KEY] = random()?;
        line.write(&ours)?;
        return Ok(Met {
            made: Vec::new(),
            salts: [first, ours].concat(),
        });
    }
    let ours = Half::new()?;
    line.write(&ours.public)?;
    let mut theirs = [0; KEY];
    line.read(&mut theirs)?;
    if Half::promise(&theirs) != first {
        bail!("the computer changed its half");
    }
    let salts = [theirs, ours.public].concat();
    ours.meet(&theirs, salts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn settings(undo_send: u32) -> Vec<u8> {
        let settings = Settings {
            undo_send,
            ..Settings::default()
        };
        backup::export(&settings, Default::default()).unwrap()
    }

    fn offer(settings: Vec<u8>) -> Offer {
        Offer::open_on(settings, vec![HERE], LIFETIME).unwrap()
    }

    fn scan(code: &str) -> Result<Vec<u8>, SetupError> {
        receive(
            code,
            &Hello::named("Camille's iPhone"),
            &AtomicBool::new(false),
            |_| {},
        )
        .map(|got| got.settings)
    }

    /// `receive` without the half minute it looks for a computer that is not there.
    fn reach(code: &str) -> Result<TcpStream, SetupError> {
        let code = Code::read(code)?;
        connect(&code, &AtomicBool::new(false), Duration::ZERO)
    }

    fn wait_for(what: impl Fn() -> bool) {
        let until = Instant::now() + Duration::from_secs(5);
        while !what() {
            assert!(Instant::now() < until, "did not come");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn answering(shared: &Shared) -> usize {
        locked(&shared.places.0).values().sum()
    }

    fn settled(offer: &Offer) -> OfferState {
        let until = Instant::now() + Duration::from_secs(5);
        while offer.state() == OfferState::Waiting && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(10));
        }
        offer.state()
    }

    #[test]
    fn a_phone_that_scans_the_code_gets_the_settings_and_the_computer_its_name() {
        let sent = settings(20);
        let offer = offer(sent.clone());
        assert_eq!(offer.state(), OfferState::Waiting);
        assert_eq!(scan(offer.code()).unwrap(), sent);
        let device = "Camille's iPhone".to_string();
        assert_eq!(settled(&offer), OfferState::Sent { device });
    }

    #[test]
    fn a_code_works_once() {
        let offer = offer(settings(10));
        scan(offer.code()).unwrap();
        settled(&offer);
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(reach(offer.code()).err(), Some(SetupError::NotFound));
    }

    #[test]
    fn a_code_stops_working_when_its_time_is_up_or_it_is_closed() {
        let short = Duration::from_millis(100);
        let brief = Offer::open_on(settings(10), vec![HERE], short).unwrap();
        assert_eq!(settled(&brief), OfferState::Expired);
        let closed = offer(settings(10));
        let code = closed.code().to_string();
        drop(closed);
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(reach(&code).err(), Some(SetupError::NotFound));
    }

    #[test]
    fn another_key_gets_nothing_and_the_code_still_works() {
        let offer = offer(settings(10));
        let real = Code::read(offer.code()).unwrap();
        let guess = Code::write(Way::Settings, &[7; KEY], real.port, &real.hosts);
        assert_eq!(scan(&guess), Err(SetupError::Interrupted));
        assert_eq!(offer.state(), OfferState::Waiting);
        assert!(scan(offer.code()).is_ok());
    }

    #[test]
    fn a_scan_while_the_choice_changes_gets_only_the_new_choice() {
        let offer = offer(settings(5));
        offer.withdraw();
        let code = offer.code().to_string();
        let phone = std::thread::spawn(move || scan(&code));
        wait_for(|| locked(&offer.shared.inside).claimed);
        assert!(!phone.is_finished());
        offer.put(settings(30));
        assert_eq!(phone.join().unwrap().unwrap(), settings(30));
        settled(&offer);
        assert_eq!(offer.taken(), Some(1));
        // Too late: the phone has the ones before.
        assert_eq!(offer.put(settings(5)), 2);
        assert_eq!(offer.taken(), Some(1));
    }

    static GOES_ON: AtomicBool = AtomicBool::new(false);

    /// A phone that said hello and reads nothing more by itself, and its salts.
    fn phone_at_hello(offer: &Offer) -> (Line<'static>, [u8; KEY], Vec<u8>) {
        let key = offer.shared.key;
        let stream = reach(offer.code()).unwrap();
        let mut line = Line::new(stream, Deadline::after(EXCHANGE), &GOES_ON).unwrap();
        let mut theirs = [0; KEY];
        line.read(&mut theirs).unwrap();
        let ours = [1; KEY];
        line.write(&ours).unwrap();
        let salts = [theirs, ours].concat();
        line.send(&sealer(&key, &salts, HELLO), b"Gone").unwrap();
        (line, key, salts)
    }

    fn unconfirmed() -> OfferState {
        OfferState::Unconfirmed {
            device: "Gone".into(),
        }
    }

    /// More than the system keeps for a phone that reads nothing.
    fn long_settings() -> Vec<u8> {
        vec![b' '; backup::MAX_BYTES]
    }

    #[test]
    fn a_phone_that_leaves_before_they_are_sent_leaves_the_code_for_a_second_try() {
        let offer = Offer::open_on(settings(10), vec![HERE], LIFETIME).unwrap();
        // Before its hello: it never asked for them.
        drop(reach(offer.code()).unwrap());
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(offer.state(), OfferState::Waiting);
        assert!(scan(offer.code()).is_ok());
    }

    #[test]
    fn a_phone_that_has_them_but_never_says_so_spends_the_code() {
        let offer = offer(settings(10));
        let (mut line, key, salts) = phone_at_hello(&offer);
        let sealed = sealer(&key, &salts, SETTINGS);
        assert_eq!(line.take(&sealed, backup::MAX_BYTES).unwrap(), settings(10));
        drop(line);
        assert_eq!(settled(&offer), unconfirmed());
        assert_eq!(offer.taken(), Some(0));
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(reach(offer.code()).err(), Some(SetupError::NotFound));
    }

    #[test]
    fn closing_stops_a_phone_that_is_receiving() {
        let offer = offer(long_settings());
        let (mut line, key, salts) = phone_at_hello(&offer);
        let shared = offer.shared.clone();
        wait_for(|| locked(&shared.inside).taken.is_some());
        assert_eq!(answering(&shared), 1);
        drop(offer);
        wait_for(|| answering(&shared) == 0);
        let got = line.take(&sealer(&key, &salts, SETTINGS), backup::MAX_BYTES);
        assert!(got.is_err());
        assert_eq!(locked(&shared.inside).state, OfferState::Expired);
    }

    #[test]
    fn a_phone_cancelled_while_receiving_stops_and_does_not_say_it_has_them() {
        let offer = offer(settings(10));
        offer.withdraw();
        let code = offer.code().to_string();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancelled = cancel.clone();
        let phone =
            std::thread::spawn(move || receive(&code, &Hello::named("Gone"), &cancelled, |_| {}));
        wait_for(|| locked(&offer.shared.inside).claimed);
        cancel.store(true, Ordering::SeqCst);
        assert_eq!(phone.join().unwrap(), Err(SetupError::Cancelled));
        offer.put(settings(10));
        assert_eq!(settled(&offer), unconfirmed());
    }

    // ---- With the sign-ins, once the computer's user said yes

    fn asking() -> Offer {
        Offer::open_on(None, vec![HERE], LIFETIME).unwrap()
    }

    fn password() -> SignIns {
        SignIns {
            accounts: vec![SignIn {
                email: "camille@example.com".into(),
                secret: Secret::Jmap {
                    session_url: "https://jmap.example.com".into(),
                    token: "open sesame".into(),
                },
            }],
            calendars: vec![CalendarSignIn::Link {
                name: "Rota".into(),
                url: "https://example.com/rota.ics".into(),
            }],
            looks: Vec::new(),
            pairing: None,
        }
    }

    type Phone = std::thread::JoinHandle<Result<Received, SetupError>>;

    /// A phone that scans `offer`'s code, and the number it shows.
    fn phone(
        offer: &Offer,
        cancel: &Arc<AtomicBool>,
    ) -> (Phone, std::sync::mpsc::Receiver<String>) {
        let (shown, number) = std::sync::mpsc::channel();
        let (code, cancel) = (offer.code().to_string(), cancel.clone());
        let phone = std::thread::spawn(move || {
            receive(&code, &Hello::named("Camille's iPhone"), &cancel, |n| {
                shown.send(n.into()).unwrap()
            })
        });
        (phone, number)
    }

    fn asks(offer: &Offer) -> String {
        wait_for(|| offer.state() != OfferState::Waiting);
        match offer.state() {
            OfferState::Asking { device, number } => {
                assert_eq!(device, "Camille's iPhone");
                number
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_sign_ins_come_too_once_the_user_says_yes_to_the_number_both_show() {
        let offer = asking();
        let (phone, shown) = phone(&offer, &Arc::default());
        let number = asks(&offer);
        assert_eq!(shown.recv().unwrap(), number);
        assert_eq!(number.len(), 7);
        // Nothing before the yes, nor for another number, nor by `put`.
        offer.put(settings(10));
        assert!(offer.give("another", settings(10), &password()).is_err());
        std::thread::sleep(LOOK_AGAIN);
        assert!(!phone.is_finished());
        offer.give(&number, settings(20), &password()).unwrap();
        let got = phone.join().unwrap().unwrap();
        assert_eq!((got.settings, got.sign_ins), (settings(20), password()));
        let device = "Camille's iPhone".to_string();
        wait_for(|| {
            offer.state()
                == OfferState::Sent {
                    device: device.clone(),
                }
        });
        assert!(offer.give(&number, settings(20), &password()).is_err());
    }

    /// Another computer whose user typed `code`.
    fn computer(code: &str) -> (Phone, std::sync::mpsc::Receiver<String>) {
        let (shown, number) = std::sync::mpsc::channel();
        let code = code.to_string();
        let hello = Hello {
            computer: true,
            ..Hello::named("Office PC")
        };
        let computer = std::thread::spawn(move || {
            receive(&code, &hello, &AtomicBool::new(false), |n| {
                shown.send(n.into()).unwrap()
            })
        });
        (computer, number)
    }

    #[test]
    fn another_computer_gets_the_same_by_the_code_that_is_typed() {
        let offer = asking();
        let typed = offer.typed().unwrap().to_string();
        assert_eq!(typed_code(&typed), TypedCode::Whole);
        let (computer, shown) = computer(&typed.to_lowercase().replace(' ', "-"));
        wait_for(|| offer.state() != OfferState::Waiting);
        let OfferState::Asking { device, number } = offer.state() else {
            panic!("{:?}", offer.state());
        };
        assert_eq!(device, "Office PC");
        assert!(offer.hello().unwrap().computer);
        assert_eq!(shown.recv().unwrap(), number);
        offer.give(&number, settings(20), &password()).unwrap();
        let got = computer.join().unwrap().unwrap();
        assert_eq!((got.settings, got.sign_ins), (settings(20), password()));
        wait_for(|| matches!(offer.state(), OfferState::Sent { .. }));
        // It is one offer: a phone can't have it too.
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(reach(offer.code()).err(), Some(SetupError::NotFound));
    }

    #[test]
    fn a_wrong_typed_code_asks_nobody_and_enough_of_them_leave_the_qr_code_alone() {
        let offer = asking();
        let right = typed::Typed::read(offer.typed().unwrap()).unwrap();
        let wrong = typed::Typed {
            secret: right.secret ^ 1,
            ..right
        };
        let (guess, shown) = computer(&wrong.write());
        assert_eq!(guess.join().unwrap(), Err(SetupError::Interrupted));
        // It showed a number, but this computer asked nobody about it.
        assert!(shown.recv().is_ok());
        assert_eq!(offer.state(), OfferState::Waiting);

        let guarded = offer.shared.typed.as_ref().unwrap();
        while guarded.try_with(b"", |_| None::<()>).is_none() && !guarded.is_spent() {}
        let (late, _shown) = computer(offer.typed().unwrap());
        assert_eq!(late.join().unwrap(), Err(SetupError::Interrupted));
        let (phone, _shown) = phone(&offer, &Arc::default());
        let number = asks(&offer);
        offer.give(&number, settings(10), &password()).unwrap();
        assert!(phone.join().unwrap().is_ok());
    }

    #[test]
    fn only_an_offer_that_asks_has_a_code_to_type() {
        assert_eq!(offer(settings(10)).typed(), None);
        let far = vec![Ipv4Addr::new(198, 18, 0, 1)];
        let far = Offer::open_on(None, far, LIFETIME).unwrap();
        assert_eq!(far.typed(), None);
        assert!(is_code(far.code()));
        // A program that sends everything through itself comes first: the next one is named.
        let home = Ipv4Addr::new(192, 168, 1, 20);
        let through = vec![Ipv4Addr::new(198, 18, 0, 1), home];
        let through = Offer::open_on(None, through, LIFETIME).unwrap();
        let typed = typed::Typed::read(through.typed().unwrap()).unwrap();
        assert_eq!(typed.host, home);
    }

    #[test]
    fn a_computer_that_does_not_pair_yet_still_gives_them() {
        let offer = Offer::open_as(Way::Asking, None, vec![HERE], LIFETIME).unwrap();
        let (phone, _shown) = phone(&offer, &Arc::default());
        let number = asks(&offer);
        assert_eq!(offer.hello(), Some(Hello::named("Camille's iPhone")));
        offer.give(&number, settings(10), &password()).unwrap();
        let received = phone.join().unwrap().unwrap();
        assert_eq!(received.sign_ins, password());
        assert_eq!(received.sign_ins.pairing, None);
    }

    #[test]
    fn a_no_gives_nothing() {
        let offer = asking();
        let (phone, _shown) = phone(&offer, &Arc::default());
        asks(&offer);
        offer.close();
        assert_eq!(phone.join().unwrap(), Err(SetupError::Interrupted));
        assert_eq!(offer.state(), OfferState::Expired);
    }

    #[test]
    fn a_phone_that_leaves_while_the_user_is_asked_gives_the_next_no_yes_of_its_own() {
        let offer = asking();
        let cancel = Arc::new(AtomicBool::new(false));
        let (first, _shown) = phone(&offer, &cancel);
        let old = asks(&offer);
        cancel.store(true, Ordering::SeqCst);
        assert_eq!(first.join().unwrap(), Err(SetupError::Cancelled));
        wait_for(|| offer.state() == OfferState::Waiting);
        assert!(offer.give(&old, settings(10), &password()).is_err());

        let (second, _shown) = phone(&offer, &Arc::default());
        let new = asks(&offer);
        assert_ne!(old, new);
        assert!(offer.give(&old, settings(10), &password()).is_err());
        offer.give(&new, settings(10), &SignIns::default()).unwrap();
        assert_eq!(second.join().unwrap().unwrap().sign_ins, SignIns::default());
    }

    #[test]
    fn another_phone_cannot_take_the_place_of_the_one_the_user_is_asked_about() {
        let offer = asking();
        let (first, _shown) = phone(&offer, &Arc::default());
        let number = asks(&offer);
        let (second, _other) = phone(&offer, &Arc::default());
        assert_eq!(second.join().unwrap(), Err(SetupError::Interrupted));
        assert_eq!(asks(&offer), number);
        offer.give(&number, settings(10), &password()).unwrap();
        assert!(first.join().unwrap().is_ok());
    }

    #[test]
    fn a_picture_of_the_code_opens_nothing_that_was_sent() {
        // What someone sees who has the code's key and every byte on the network.
        let key = [5; KEY];
        let (computer, phone) = (Half::new().unwrap(), Half::new().unwrap());
        let (ours, theirs) = (computer.public, phone.public);
        let salts = [ours, theirs].concat();
        let agreed = computer.agree(&theirs, &key, salts.clone()).unwrap();
        let there = phone.agree(&ours, &key, salts.clone()).unwrap();
        assert_eq!(agreed.secret, there.secret);
        assert_eq!(agreed.number(), there.number());
        let mut sealed = b"open sesame".to_vec();
        let seal = agreed.sealer(SIGN_INS);
        seal.seal_in_place_append_tag(nonce(), Aad::empty(), &mut sealed)
            .unwrap();
        let guess = sealer(&key, &salts, SIGN_INS);
        assert!(
            guess
                .open_in_place(nonce(), Aad::empty(), &mut sealed.clone())
                .is_err()
        );
        let opened = there.sealer(SIGN_INS);
        let opened = opened
            .open_in_place(nonce(), Aad::empty(), &mut sealed)
            .unwrap();
        assert_eq!(opened, b"open sesame");
    }

    #[test]
    fn a_computer_that_shows_another_half_than_it_promised_is_left() {
        let listener = TcpListener::bind((HERE, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let code = Code::write(Way::Pairing, &[1; KEY], port, &[HERE]);
        let between = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.write_all(MAGIC_PAIRING).unwrap();
            let promised = Half::promise(&Half::new().unwrap().public);
            stream.write_all(&promised).unwrap();
            stream.read_exact(&mut [0; KEY]).unwrap();
            // Made once the phone's is known.
            let _ = stream.write_all(&Half::new().unwrap().public);
            let mut rest = Vec::new();
            let _ = stream.read_to_end(&mut rest);
            rest
        });
        let shown = |_: &str| panic!("no number is shown");
        let got = receive(&code, &Hello::default(), &AtomicBool::new(false), shown);
        assert_eq!(got, Err(SetupError::Interrupted));
        assert!(between.join().unwrap().is_empty());
    }

    #[test]
    fn a_code_expires_while_the_computer_sleeps() {
        let mut asleep = Deadline::after(LIFETIME);
        assert!(!asleep.passed());
        // The wall clock went on, `Instant` did not.
        asleep.wall = SystemTime::now() - Duration::from_secs(1);
        assert!(asleep.passed());
        assert_eq!(asleep.left(), Duration::ZERO);
        // Set back, the wall clock does not make it last.
        let mut set_back = Deadline::after(Duration::ZERO);
        set_back.wall = SystemTime::now() + LIFETIME;
        assert!(set_back.passed());
    }

    #[test]
    fn what_is_not_settings_is_refused_and_not_counted_as_sent() {
        let offer = offer(b"{\"kind\":\"something else\"}".to_vec());
        assert_eq!(scan(offer.code()), Err(SetupError::Interrupted));
        let device = "Camille's iPhone".to_string();
        assert_eq!(settled(&offer), OfferState::Unconfirmed { device });
    }

    #[test]
    fn strays_that_say_nothing_do_not_keep_a_phone_out() {
        let offer = offer(settings(10));
        let port = Code::read(offer.code()).unwrap().port;
        // As many as there is room for, and more: they lose their place soon.
        let _strays: Vec<TcpStream> = (0..MAX_CONNECTIONS + 2)
            .map(|_| TcpStream::connect((HERE, port)).unwrap())
            .collect();
        wait_for(|| answering(&offer.shared) == MAX_FROM_ONE);
        assert!(scan(offer.code()).is_ok());
    }

    #[test]
    fn one_address_never_takes_every_place() {
        let offer = offer(settings(10));
        let from = |n: u8| IpAddr::V4(Ipv4Addr::new(192, 168, 1, n));
        let admitted = |n| {
            (0..MAX_CONNECTIONS)
                .filter(|_| offer.shared.places.admit(from(n)))
                .count()
        };
        assert_eq!(admitted(1), MAX_FROM_ONE);
        assert!(offer.shared.places.admit(from(2)));
        offer.shared.places.leave(from(1));
        assert!(offer.shared.places.admit(from(1)) && !offer.shared.places.admit(from(1)));
    }

    #[test]
    fn settings_too_large_for_a_phone_are_not_offered() {
        let large = vec![b' '; backup::MAX_BYTES + 1];
        assert!(Offer::open_on(large.clone(), vec![HERE], LIFETIME).is_err());
        let offer = offer(settings(10));
        offer.put(large);
        assert_eq!(offer.state(), OfferState::Expired);
    }

    #[test]
    fn a_length_longer_than_allowed_is_refused() {
        let offer = offer(settings(10));
        let port = Code::read(offer.code()).unwrap().port;
        let stream = TcpStream::connect((HERE, port)).unwrap();
        let until = Deadline::after(Duration::from_secs(5));
        let mut line = Line::new(stream, until, &GOES_ON).unwrap();
        line.read(&mut [0; MAGIC.len() + KEY]).unwrap();
        line.write(&[0; KEY]).unwrap();
        line.write(&u32::MAX.to_be_bytes()).unwrap();
        assert!(line.read(&mut [0]).is_err());
        assert!(!until.passed());
    }

    #[test]
    fn a_cancelled_scan_stops_looking() {
        let code = Code::write(Way::Settings, &[1; KEY], 9, &[HERE]);
        let cancelled = AtomicBool::new(true);
        let got = receive(&code, &Hello::default(), &cancelled, |_| {});
        assert_eq!(got, Err(SetupError::Cancelled));
    }

    #[test]
    fn only_a_computers_code_is_read() {
        let key = URL_SAFE_NO_PAD.encode([3; KEY]);
        let good = format!("mirador-setup:1:{key}:5000:192.168.1.4,10.0.0.2");
        let again = |text: &str| {
            let code = Code::read(text).unwrap();
            let Known::Scanned(key) = code.known else {
                panic!("not a code to type")
            };
            Code::write(code.way, &key, code.port, &code.hosts)
        };
        let code = Code::read(&good).unwrap();
        assert_eq!(again(&good), good);
        assert_eq!((code.port, code.hosts.len()), (5000, 2));
        assert_eq!(code.way, Way::Settings);
        for (version, way) in [("2", Way::Asking), ("3", Way::Pairing)] {
            let other = good.replace("setup:1", &format!("setup:{version}"));
            assert_eq!(Code::read(&other).unwrap().way, way);
            assert_eq!(again(&other), other);
        }
        assert!(is_code(&good) && is_code("mirador-setup:5:other"));
        assert!(!is_code("https://mirador.example"));
        let why = |text: &str| Code::read(text).err();
        assert_eq!(why("mirador-setup:5:other"), Some(SetupError::Newer));
        for bad in [
            "mirador-setup:2:other".to_string(),
            // Nothing is to be had by it: it asks (`request`).
            good.replace("setup:1", "setup:4"),
            "mirador-setup:0:other".to_string(),
            "https://mirador.example".to_string(),
            "mirador://message/x".to_string(),
            "mirador-setup:".to_string(),
            "mirador-setup:1:short:5000:10.0.0.2".to_string(),
            format!("mirador-setup:1:{key}:0:10.0.0.2"),
            format!("mirador-setup:1:{key}:5000:"),
            format!("mirador-setup:1:{key}:5000:example.com"),
            format!("mirador-setup:1:{key}:5000:10.1.1.1,10.1.1.2,10.1.1.3,10.1.1.4,10.1.1.5"),
            format!("mirador-setup:1:{key}:5000:10.0.0.2:more"),
            // Not on a local network.
            format!("mirador-setup:1:{key}:5000:8.8.8.8"),
            format!("mirador-setup:1:{key}:5000:10.0.0.2,8.8.8.8"),
            format!("mirador-setup:1:{key}:5000:224.0.0.1"),
            format!("mirador-setup:1:{key}:5000:0.0.0.0"),
            format!("{good}{}", ",10.0.0.3".repeat(40)),
        ] {
            assert_eq!(why(&bad), Some(SetupError::NotACode), "{bad}");
        }
    }

    #[test]
    fn a_name_is_one_short_line() {
        assert_eq!(device_name(" Pixel\n9\u{7} "), "Pixel9");
        assert_eq!(device_name(&"x".repeat(500)).len(), MAX_NAME);
    }

    #[test]
    fn the_code_has_the_wifi_before_virtual_networks_and_only_local_addresses() {
        let interfaces = [
            ("lo0", [127, 0, 0, 1]),
            ("utun4", [10, 8, 0, 2]),
            ("en5", [169, 254, 9, 9]),
            ("en0", [192, 168, 1, 24]),
            ("bridge100", [192, 168, 64, 1]),
            ("eth0", [130, 60, 1, 2]),
            ("docker0", [172, 17, 0, 1]),
        ];
        let shown = |interfaces: &[(&str, [u8; 4])], way_out: Option<[u8; 4]>| {
            let named = interfaces
                .iter()
                .map(|(n, ip)| (n.to_string(), (*ip).into()));
            let hosts = ranked(named, way_out.map(Ipv4Addr::from));
            let shown = hosts.iter().map(Ipv4Addr::to_string);
            shown.collect::<Vec<String>>()
        };
        assert_eq!(
            shown(&interfaces, None),
            ["192.168.1.24", "10.8.0.2", "192.168.64.1", "172.17.0.1"]
        );
        // Through a VPN, the Wi-Fi is still where the others are.
        assert_eq!(shown(&interfaces, Some([10, 8, 0, 2]))[0], "192.168.1.24");
        // Of two real networks, the one with the way out.
        let two = [("en0", [10, 10, 10, 5]), ("en1", [192, 168, 1, 24])];
        assert_eq!(shown(&two, None)[0], "10.10.10.5");
        assert_eq!(shown(&two, Some([192, 168, 1, 24]))[0], "192.168.1.24");
    }
}
