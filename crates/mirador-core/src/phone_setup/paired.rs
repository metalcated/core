//! What comes after a scan: the phone and the computer stay paired, and an account added on
//! the computer later goes to the phone without another code, once the computer's user said
//! that it should.
//!
//! The computer makes the `Pairing` and hands it over with the sign-ins, so its key was never
//! in the code. Each side keeps the key in its keychain and the rest with its settings
//! (`PairedPhone`, `PairedComputer`).
//!
//! The computer listens only while something waits for a phone (`Delivery`), always on the port
//! the pairing names. A phone that is opened asks at the addresses it has (`collect`):
//!
//! 1. The computer greets a connection with `MAGIC` and half a secret (X25519).
//! 2. The phone answers with its half and a proof that it has the pairing's key. It names no
//!    phone, and is another one each time: the network can't tell who comes back. Without a
//!    proof of a key the computer has, the connection ends there.
//! 3. The phone says, sealed, what it has already (`Hello`).
//! 4. The computer seals what waits for it, or nothing.
//! 5. The phone puts it in place, then says what it has now. Until that word comes, it all
//!    still waits: a phone that was closed in between gets it the next time.
//!
//! Every key is made from the pairing's and from the secret of that one connection, so one that
//! gets out later opens nothing that was sent before.

use std::collections::BTreeSet;
use std::net::ToSocketAddrs;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use super::*;
use crate::secret_store;

const MAGIC_PAIRED: &[u8; 8] = b"MIRADORP";
const PROOF: &[u8] = b"mirador paired phone 1: proof";
const HELLO_AGAIN: &[u8] = b"mirador paired phone 1: hello";
const PARCEL: &[u8] = b"mirador paired phone 1: parcel";
const PARCEL_SIGN_INS: &[u8] = b"mirador paired phone 1: sign-ins";
const KEPT: &[u8] = b"mirador paired phone 1: kept";
const MARK: &[u8] = b"mirador has 1";

const KEYCHAIN_SERVICE: &str = "mirador";
const KEYCHAIN_USER: &str = "paired";
/// The most marks a phone's word is read for.
const MAX_MARKS: usize = 512;
/// How long a mark is: 16 bytes in base64.
const MARK_TEXT: usize = 22;
/// The most pairings a phone names, and a computer keeps.
const MAX_PAIRINGS: usize = 32;
/// The most addresses a phone keeps of a computer: its name on the network, and the numbers it
/// had.
const MAX_ADDRESSES: usize = MAX_HOSTS + 1;
/// How long the phone has to put a parcel in place: the disk and the keychain, for as many
/// accounts as there are.
const PUT_AWAY: Duration = Duration::from_secs(60);

/// What a phone or a computer has, as both can say it without the other learning anything new:
/// a hash of what it is.
fn mark(what: &[&str]) -> String {
    let mut hash = Sha256::new();
    hash.update(MARK);
    for part in what {
        hash.update([0]);
        hash.update(part.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(&hash.finalize()[..16])
}

/// The mark of the mail account with this address.
pub fn mail_mark(email: &str) -> String {
    mark(&["mail", &email.trim().to_lowercase()])
}

/// The mark of a calendar account or link: `kind` is what it is ("dav", "google", "link"), and
/// `at` what tells it from another of its kind, the same on every device.
pub fn calendar_mark(kind: &str, at: &[&str]) -> String {
    let mut what = vec!["calendar", kind];
    what.extend(at);
    mark(&what)
}

fn seconds_now() -> i64 {
    let since = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
    since.map_or(0, |since| i64::try_from(since.as_secs()).unwrap_or(0))
}

// ---------------------------------------------------------------- What each side says

/// What a phone says of itself when it asks a computer for accounts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Its name, as the computer shows it.
    pub name: String,
    /// What it has already (`mail_mark`, `calendar_mark`).
    #[serde(default)]
    pub has: BTreeSet<String>,
    /// The pairings it keeps, by id: a computer that knows one keeps to it.
    #[serde(default)]
    pub pairings: BTreeSet<String>,
    /// It can open Google's calendars, once signed in to them there.
    #[serde(default)]
    pub google: bool,
    /// It is a computer, not a phone or tablet.
    #[serde(default, skip_serializing_if = "is_false")]
    pub computer: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

impl Hello {
    /// One that says no more than its name.
    pub fn named(name: &str) -> Hello {
        Hello {
            name: device_name(name),
            ..Hello::default()
        }
    }

    pub(super) fn write(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    pub(super) fn read(message: &[u8]) -> Result<Hello> {
        let said: Hello =
            serde_json::from_slice(message).map_err(|_| anyhow!("no phone's word"))?;
        Ok(Hello {
            name: device_name(&said.name),
            has: marks(said.has),
            pairings: said
                .pairings
                .into_iter()
                .filter(|id| is_pairing_id(id))
                .take(MAX_PAIRINGS)
                .collect(),
            google: said.google,
            computer: said.computer,
        })
    }
}

/// Those that are marks.
fn marks(said: BTreeSet<String>) -> BTreeSet<String> {
    let is_mark = |mark: &String| {
        mark.len() == MARK_TEXT
            && mark
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    said.into_iter().filter(is_mark).take(MAX_MARKS).collect()
}

fn is_pairing_id(id: &str) -> bool {
    id.len() == 24 && id.chars().all(|c| c.is_ascii_hexdigit())
}

/// What a phone keeps to find a computer again and prove who it is.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pairing {
    pub id: String,
    key: String,
    /// The computer's name, as the phone shows it.
    pub computer: String,
    /// Where it is: its name on the local network, then the numbers it had.
    pub hosts: Vec<String>,
    pub port: u16,
}

impl std::fmt::Debug for Pairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Pairing({}, {})", self.id, self.computer)
    }
}

impl Pairing {
    /// A new one with this computer, which listens on `port` (`free_port`). Nothing is kept
    /// yet: `keep_pairing`, once the phone has it.
    pub fn new(port: u16) -> Result<Pairing> {
        let id: [u8; 12] = random()?;
        let id = id.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Pairing::with(id, random()?, port))
    }

    /// The one kept under `id`, with where this computer is now. `None` when its key is gone.
    /// Blocking (Keychain).
    pub fn again(id: &str, port: u16) -> Result<Option<Pairing>> {
        let key = stored_pairing(id)?;
        Ok(key.map(|key| Pairing::with(id.to_string(), key, port)))
    }

    fn with(id: String, key: [u8; KEY], port: u16) -> Pairing {
        let name = computer_name();
        let on_network = name.as_deref().map(network_name);
        let mut hosts: Vec<String> = on_network.into_iter().collect();
        hosts.extend(local_hosts().iter().map(Ipv4Addr::to_string));
        Pairing {
            id,
            key: URL_SAFE_NO_PAD.encode(key),
            computer: name.map(|n| spoken_name(&n)).unwrap_or_default(),
            hosts,
            port,
        }
    }

    /// As it came from a computer: `None` for one that is not whole.
    pub(super) fn checked(mut self) -> Option<Pairing> {
        self.computer = device_name(&self.computer);
        self.hosts.retain(|host| is_address(host));
        self.hosts.truncate(MAX_ADDRESSES);
        let whole = is_pairing_id(&self.id) && self.key().is_some() && self.port != 0;
        (whole && !self.hosts.is_empty()).then_some(self)
    }

    fn key(&self) -> Option<[u8; KEY]> {
        URL_SAFE_NO_PAD.decode(&self.key).ok()?.try_into().ok()
    }
}

/// Something on the local network: never a name or a number that leads out of it.
fn is_address(host: &str) -> bool {
    match host.parse::<Ipv4Addr>() {
        Ok(ip) => is_local(&ip),
        Err(_) => crate::servers::is_host(host) && host.to_ascii_lowercase().ends_with(".local"),
    }
}

/// This computer's name, as its system has it for the network.
fn computer_name() -> Option<String> {
    let name = if cfg!(target_os = "macos") {
        let mut ask = std::process::Command::new("/usr/sbin/scutil");
        let said = ask.args(["--get", "LocalHostName"]).output().ok()?;
        String::from_utf8(said.stdout).ok()?
    } else if cfg!(target_os = "windows") {
        std::env::var("COMPUTERNAME").ok()?
    } else {
        std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?
    };
    let name = name.trim().split('.').next()?.to_string();
    crate::servers::is_host(&name).then_some(name)
}

/// This computer's name as its user knows it: "MacBook Pro 3". Empty when its system gives none.
pub fn this_computer() -> String {
    computer_name().map(|n| spoken_name(&n)).unwrap_or_default()
}

/// What the computer answers to on the local network (multicast DNS).
fn network_name(name: &str) -> String {
    format!("{}.local", name.to_ascii_lowercase())
}

/// The same as the user would say it: "MacBook Pro 3".
fn spoken_name(name: &str) -> String {
    device_name(&name.replace(['-', '_'], " "))
}

/// A port that is free now, for this computer to keep.
pub fn free_port() -> Result<u16> {
    let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    Ok(listener.local_addr()?.port())
}

fn keychain_user(id: &str) -> Result<String> {
    if !is_pairing_id(id) {
        bail!("unexpected pairing id");
    }
    Ok(format!("{KEYCHAIN_USER}-{id}"))
}

/// Keeps the pairing's key on this device. Blocking (Keychain).
pub fn keep_pairing(pairing: &Pairing) -> Result<()> {
    secret_store::save(KEYCHAIN_SERVICE, &keychain_user(&pairing.id)?, &pairing.key)
        .context("saving the pairing to the system keychain")
}

/// The pairing's key: `None` when it was forgotten. Blocking (Keychain).
pub fn stored_pairing(id: &str) -> Result<Option<[u8; KEY]>> {
    match secret_store::load(KEYCHAIN_SERVICE, &keychain_user(id)?) {
        Ok(key) => Ok(URL_SAFE_NO_PAD
            .decode(key)
            .ok()
            .and_then(|key| key.try_into().ok())),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(error) => Err(error).context("reading the pairing from the system keychain"),
    }
}

/// Forgets it: the other side is refused, or not asked, from then on. Blocking (Keychain).
pub fn forget_pairing(id: &str) {
    if let Ok(user) = keychain_user(id) {
        secret_store::forget(KEYCHAIN_SERVICE, &user);
    }
}

// ---------------------------------------------------------------- What each side keeps

/// A phone this computer is paired with, kept with its settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedPhone {
    pub id: String,
    pub name: String,
    /// When it was paired and last heard from, in seconds since 1970.
    #[serde(default)]
    pub since: i64,
    #[serde(default)]
    pub seen: i64,
    /// What it had then (`mail_mark`, `calendar_mark`).
    #[serde(default)]
    pub has: BTreeSet<String>,
    /// It can open Google's calendars (`Hello::google`).
    #[serde(default)]
    pub google: bool,
    /// It is another computer (`Hello::computer`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub computer: bool,
    /// It asked again since the code was scanned, so it kept the pairing, and `has` is what it
    /// said and not what it was sent.
    #[serde(default)]
    pub came_back: bool,
    /// The accounts and calendars the user wants on it that it did not get yet, by their ids
    /// here.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub waiting: BTreeSet<String>,
    /// Those the user keeps off it: not offered again.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub left_out: BTreeSet<String>,
}

/// An account or a calendar of this computer's that can go to a phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Here {
    /// Its id here.
    pub id: String,
    /// What a phone that has it says (`mail_mark`, `calendar_mark`).
    pub mark: String,
}

/// Where one of this computer's accounts is, for one phone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnPhone {
    /// The phone has it.
    There,
    /// It goes there when the phone comes.
    Waiting,
    /// The user keeps it off the phone, or took it off there.
    LeftOut,
    /// It is new here: the user was not asked yet.
    New,
}

impl PairedPhone {
    /// The phone of `hello`, which scanned a code and gets `sent` of what is `here`, by ids.
    /// The user left out the rest.
    pub fn new(id: String, hello: &Hello, here: &[Here], sent: &[String]) -> PairedPhone {
        let mut phone = PairedPhone {
            id,
            since: seconds_now(),
            ..PairedPhone::default()
        };
        phone.scanned(hello, here, sent);
        phone
    }

    /// It scanned a code again, and gets `sent` of what is `here`.
    pub fn scanned(&mut self, hello: &Hello, here: &[Here], sent: &[String]) {
        self.said(hello);
        self.came_back = false;
        self.waiting.clear();
        self.left_out.clear();
        for own in here {
            if sent.contains(&own.id) {
                self.has.insert(own.mark.clone());
            } else if !self.has.contains(&own.mark) {
                self.left_out.insert(own.id.clone());
            }
        }
    }

    /// It came for what waits, with this. What it had and has no more was removed there, so it
    /// is left out from now on. What waited and came some other way waits no more.
    pub fn heard(&mut self, hello: &Hello, here: &[Here]) {
        let had = std::mem::take(&mut self.has);
        self.said(hello);
        self.came_back = true;
        for own in here {
            if self.has.contains(&own.mark) {
                self.waiting.remove(&own.id);
                self.left_out.remove(&own.id);
            } else if had.contains(&own.mark) && !self.waiting.contains(&own.id) {
                self.left_out.insert(own.id.clone());
            }
        }
    }

    /// It put away what it was `sent`, by ids, and has this now. Those it could not add are
    /// left out rather than sent again each time it comes: they are named, to say so.
    pub fn kept(&mut self, hello: &Hello, here: &[Here], sent: &[String]) -> Vec<String> {
        self.heard(hello, here);
        let refused: Vec<String> = sent
            .iter()
            .filter(|id| self.waiting.remove(*id))
            .cloned()
            .collect();
        self.left_out.extend(refused.iter().cloned());
        refused
    }

    /// Forgets what is gone from this computer: `here` is all that can go to a phone. Whether
    /// there was any.
    pub fn forget_gone(&mut self, here: &[Here]) -> bool {
        let before = self.waiting.len() + self.left_out.len();
        let is_here = |id: &String| here.iter().any(|own| own.id == *id);
        self.waiting.retain(is_here);
        self.left_out.retain(is_here);
        self.waiting.len() + self.left_out.len() != before
    }

    fn said(&mut self, hello: &Hello) {
        if !hello.name.is_empty() {
            self.name = hello.name.clone();
        }
        self.has = hello.has.clone();
        self.google = hello.google;
        self.computer = hello.computer;
        self.seen = seconds_now();
    }

    pub fn stands(&self, own: &Here) -> OnPhone {
        if self.waiting.contains(&own.id) {
            OnPhone::Waiting
        } else if self.has.contains(&own.mark) {
            OnPhone::There
        } else if self.left_out.contains(&own.id) {
            OnPhone::LeftOut
        } else {
            OnPhone::New
        }
    }

    /// The user wants it on the phone, or not. One that is there stays there.
    pub fn want(&mut self, own: &Here, wanted: bool) {
        self.waiting.remove(&own.id);
        self.left_out.remove(&own.id);
        match (self.stands(own), wanted) {
            (OnPhone::There, _) => {}
            (_, true) => drop(self.waiting.insert(own.id.clone())),
            (_, false) => drop(self.left_out.insert(own.id.clone())),
        }
    }

    /// Whether to listen for it: something waits, or it has just scanned a code and says in a
    /// moment what it kept.
    pub fn is_expected(&self) -> bool {
        let fresh = seconds_now() - self.seen < COMES_BACK;
        !self.waiting.is_empty() || (!self.came_back && fresh)
    }
}

/// How long a phone that scanned a code is listened for with nothing waiting: its user looks
/// at what came before adding it. In seconds.
const COMES_BACK: i64 = 15 * 60;

/// A computer this phone is paired with, kept with its settings.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedComputer {
    pub id: String,
    pub name: String,
    pub hosts: Vec<String>,
    pub port: u16,
}

impl PairedComputer {
    pub fn of(pairing: &Pairing) -> PairedComputer {
        PairedComputer {
            id: pairing.id.clone(),
            name: pairing.computer.clone(),
            hosts: pairing.hosts.clone(),
            port: pairing.port,
        }
    }

    /// Where it may be now: what its name leads to, then the numbers it had. Blocking (the
    /// local network).
    fn addresses(&self) -> Vec<Ipv4Addr> {
        let mut found: Vec<Ipv4Addr> = Vec::new();
        for host in self.hosts.iter().filter(|host| is_address(host)) {
            let there: Vec<Ipv4Addr> = match host.parse() {
                Ok(ip) => vec![ip],
                Err(_) => (host.as_str(), self.port)
                    .to_socket_addrs()
                    .into_iter()
                    .flatten()
                    .filter_map(|at| match at.ip() {
                        IpAddr::V4(ip) if is_local(&ip) => Some(ip),
                        _ => None,
                    })
                    .collect(),
            };
            for ip in there {
                if !found.contains(&ip) {
                    found.push(ip);
                }
            }
        }
        found.truncate(2 * MAX_HOSTS);
        found
    }
}

/// What waits for a phone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parcel {
    /// A backup's bytes, with those accounts alone.
    pub settings: Vec<u8>,
    pub sign_ins: SignIns,
}

// ---------------------------------------------------------------- One connection

/// The phone's proof that it has `key`, for this connection alone.
fn proof(key: &[u8; KEY], salts: &[u8]) -> aws_lc_rs::hmac::Tag {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    aws_lc_rs::hmac::sign(&key, &[PROOF, salts].concat())
}

fn proves(key: &[u8; KEY], salts: &[u8], shown: &[u8]) -> bool {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    aws_lc_rs::hmac::verify(&key, &[PROOF, salts].concat(), shown).is_ok()
}

/// What the computer that keeps a `Delivery` does with a phone that came.
pub trait Reply: Send + Sync {
    /// The phone of this pairing is here, with this. What waits for it, if anything still
    /// does. On a thread of its own: it may read the keychain.
    fn parcel(&self, pairing: &str, hello: &Hello) -> Option<Parcel>;
    /// It put the parcel in place, and has this now.
    fn kept(&self, pairing: &str, hello: &Hello);
}

struct Waiting {
    /// Each pairing's id and key.
    phones: Vec<(String, [u8; KEY])>,
    reply: Box<dyn Reply>,
    places: Places,
    /// No other phone is let in.
    done: AtomicBool,
    /// Nor is one that is here answered further.
    over: AtomicBool,
}

/// The computer's side: answers its paired phones on the local network until it is dropped. One
/// that is being answered then still gets its answer.
pub struct Delivery {
    waiting: Arc<Waiting>,
}

impl Delivery {
    /// Starts answering the phones of `pairings` on `port`, the one their pairings name. A
    /// pairing whose key is gone is passed over. An error says that the port is taken. Blocking
    /// (Keychain).
    pub fn open(port: u16, pairings: &[String], reply: impl Reply + 'static) -> Result<Delivery> {
        let mut phones = Vec::new();
        for id in pairings.iter().take(MAX_PAIRINGS) {
            if let Some(key) = stored_pairing(id)? {
                phones.push((id.clone(), key));
            }
        }
        let listener = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))?;
        listener.set_nonblocking(true)?;
        let waiting = Arc::new(Waiting {
            phones,
            reply: Box::new(reply),
            places: Places::default(),
            done: AtomicBool::new(false),
            over: AtomicBool::new(false),
        });
        let listening = waiting.clone();
        std::thread::Builder::new()
            .name("paired-phones".into())
            .spawn(move || wait(&listener, &listening))?;
        Ok(Delivery { waiting })
    }

    /// Stops answering, a phone that is receiving too: what it did not keep still waits. For
    /// one that is not to have anything more.
    pub fn close(&self) {
        self.waiting.over.store(true, Ordering::SeqCst);
        self.waiting.done.store(true, Ordering::SeqCst);
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        self.waiting.done.store(true, Ordering::SeqCst);
    }
}

/// How often a computer that may wait for days looks for a phone.
const LOOK_FOR_A_PHONE: Duration = Duration::from_millis(500);

fn wait(listener: &TcpListener, waiting: &Arc<Waiting>) {
    while !waiting.done.load(Ordering::SeqCst) {
        let Ok((stream, peer)) = listener.accept() else {
            std::thread::sleep(LOOK_FOR_A_PHONE);
            continue;
        };
        let peer = peer.ip();
        let near = matches!(peer, IpAddr::V4(ip) if is_local(&ip));
        if !near || !waiting.places.admit(peer) {
            continue;
        }
        let answering = waiting.clone();
        let spawned = std::thread::Builder::new()
            .name("paired-phone".into())
            .spawn(move || {
                // Why one failed is nobody's to see: a stray, or a phone that left.
                let _ = hand_over(stream, &answering);
                answering.places.leave(peer);
            });
        if spawned.is_err() {
            waiting.places.leave(peer);
        }
    }
}

/// One phone's visit, from the greeting to its word that it kept what waited for it.
fn hand_over(stream: TcpStream, waiting: &Waiting) -> Result<()> {
    let mut line = Line::new(stream, Deadline::after(GREETING), &waiting.over)?;
    let ours = Half::new()?;
    line.write(MAGIC_PAIRED)?;
    line.write(&ours.public)?;
    let (mut theirs, mut shown) = ([0; KEY], [0; KEY]);
    line.read(&mut theirs)?;
    line.read(&mut shown)?;
    let salts = [ours.public, theirs].concat();
    let mut phones = waiting.phones.iter();
    let Some((id, key)) = phones.find(|(_, key)| proves(key, &salts, &shown)) else {
        bail!("no phone of this computer's");
    };
    let agreed = ours.agree(&theirs, key, salts)?;
    let hello = Hello::read(&line.take(&agreed.sealer(HELLO_AGAIN), MAX_HELLO)?)?;

    let parcel = waiting.reply.parcel(id, &hello);
    line.until = Deadline::after(EXCHANGE);
    let Some(parcel) = parcel else {
        return line.send(&agreed.sealer(PARCEL), &[]);
    };
    let sign_ins = sign_ins::write(&parcel.sign_ins)?;
    if too_large(&parcel.settings) || sign_ins.len() > sign_ins::MAX_BYTES {
        bail!("too large to hand over");
    }
    line.send(&agreed.sealer(PARCEL), &parcel.settings)?;
    line.send(&agreed.sealer(PARCEL_SIGN_INS), &sign_ins)?;
    line.until = Deadline::after(PUT_AWAY);
    let kept = Hello::read(&line.take(&agreed.sealer(KEPT), MAX_HELLO)?)?;
    waiting.reply.kept(id, &kept);
    Ok(())
}

/// The phone's side: asks `computer` for what waits there. `keep` puts it in place and says what
/// this phone has then. Whether there was anything: `false` too when the computer waits for
/// other phones only. `NotFound` is what a phone hears most: the computer listens only while
/// something waits, and is not on every network the phone is on. Local network and Keychain:
/// it blocks for some seconds when nothing answers.
pub fn collect(
    computer: &PairedComputer,
    hello: &Hello,
    cancel: &AtomicBool,
    keep: impl FnOnce(Received) -> Hello,
) -> Result<bool, SetupError> {
    let key = stored_pairing(&computer.id).ok().flatten();
    let key = key.ok_or(SetupError::NotFound)?;
    let found = try_each(&computer.addresses(), computer.port, MAGIC_PAIRED, cancel)?;
    let stream = found.ok_or(SetupError::NotFound)?;
    let collected = collect_from(stream, &key, hello, cancel, keep);
    collected.map_err(|_| match cancel.load(Ordering::SeqCst) {
        true => SetupError::Cancelled,
        false => SetupError::Interrupted,
    })
}

fn collect_from(
    stream: TcpStream,
    key: &[u8; KEY],
    hello: &Hello,
    cancel: &AtomicBool,
    keep: impl FnOnce(Received) -> Hello,
) -> Result<bool> {
    let mut line = Line::new(stream, Deadline::after(EXCHANGE), cancel)?;
    let mut theirs = [0; KEY];
    line.read(&mut theirs)?;
    let ours = Half::new()?;
    let salts = [theirs, ours.public].concat();
    line.write(&ours.public)?;
    line.write(proof(key, &salts).as_ref())?;
    let agreed = ours.agree(&theirs, key, salts)?;
    line.send(&agreed.sealer(HELLO_AGAIN), &hello.write()?)?;
    let settings = line.take(&agreed.sealer(PARCEL), backup::MAX_BYTES)?;
    if settings.is_empty() {
        return Ok(false);
    }
    let sign_ins = line.take(&agreed.sealer(PARCEL_SIGN_INS), sign_ins::MAX_BYTES)?;
    let sign_ins = sign_ins::read(&sign_ins)?;
    Backup::read(&settings)?;
    let now = keep(Received { settings, sign_ins });
    line.until = Deadline::after(EXCHANGE);
    line.send(&agreed.sealer(KEPT), &now.write()?)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    /// What a computer has for its phones, and what they said.
    #[derive(Default)]
    struct Desk {
        parcel: Option<Parcel>,
        came: Mutex<Vec<(String, Hello)>>,
        kept: Mutex<Vec<(String, Hello)>>,
    }

    struct At(Arc<Desk>);

    impl Reply for At {
        fn parcel(&self, pairing: &str, hello: &Hello) -> Option<Parcel> {
            locked(&self.0.came).push((pairing.into(), hello.clone()));
            self.0.parcel.clone()
        }
        fn kept(&self, pairing: &str, hello: &Hello) {
            locked(&self.0.kept).push((pairing.into(), hello.clone()));
        }
    }

    fn parcel() -> Parcel {
        Parcel {
            settings: backup::export(&Settings::default(), Default::default()).unwrap(),
            sign_ins: SignIns {
                accounts: vec![SignIn {
                    email: "new@example.com".into(),
                    secret: Secret::Jmap {
                        session_url: "https://jmap.example.com".into(),
                        token: "open sesame".into(),
                    },
                }],
                ..SignIns::default()
            },
        }
    }

    fn has(emails: &[&str]) -> Hello {
        Hello {
            has: emails.iter().map(|email| mail_mark(email)).collect(),
            ..Hello::named("Camille's iPhone")
        }
    }

    /// A phone paired with a computer that has `parcel` for it.
    fn paired(parcel: Option<Parcel>) -> (Arc<Desk>, Delivery, PairedComputer) {
        crate::testing::keychain_in_memory();
        let pairing = Pairing::new(free_port().unwrap()).unwrap();
        keep_pairing(&pairing).unwrap();
        let desk = Arc::new(Desk {
            parcel,
            ..Desk::default()
        });
        let other = Pairing::new(pairing.port).unwrap();
        keep_pairing(&other).unwrap();
        let phones = [other.id, pairing.id.clone()];
        let delivery = Delivery::open(pairing.port, &phones, At(desk.clone())).unwrap();
        (desk, delivery, PairedComputer::of(&pairing))
    }

    fn never() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn a_paired_phone_gets_what_waits_for_it_and_says_what_it_has_then() {
        let (desk, _delivery, computer) = paired(Some(parcel()));
        let mut got = None;
        let there = collect(
            &computer,
            &has(&["old@example.com"]),
            &never(),
            |received| {
                got = Some(received);
                has(&["old@example.com", "new@example.com"])
            },
        );
        assert_eq!(there, Ok(true));
        assert_eq!(got.unwrap().sign_ins, parcel().sign_ins);
        let came = locked(&desk.came).clone();
        assert_eq!(came, [(computer.id.clone(), has(&["old@example.com"]))]);
        // Its word comes after it put them in place.
        let until = Instant::now() + Duration::from_secs(5);
        while locked(&desk.kept).is_empty() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        let now = has(&["old@example.com", "new@example.com"]);
        assert_eq!(*locked(&desk.kept), [(computer.id, now)]);
    }

    #[test]
    fn a_phone_nothing_waits_for_changes_nothing() {
        let (desk, _delivery, computer) = paired(None);
        let there = collect(&computer, &has(&[]), &never(), |_| panic!("nothing came"));
        assert_eq!(there, Ok(false));
        assert_eq!(locked(&desk.came).len(), 1);
        assert!(locked(&desk.kept).is_empty());
    }

    #[test]
    fn a_phone_with_another_key_gets_nothing_and_is_not_heard() {
        let (desk, _delivery, computer) = paired(Some(parcel()));
        let mut stranger = Pairing::new(computer.port).unwrap();
        stranger.hosts = computer.hosts.clone();
        keep_pairing(&stranger).unwrap();
        let there = collect(&PairedComputer::of(&stranger), &has(&[]), &never(), |_| {
            panic!("nothing is for it")
        });
        assert_eq!(there, Err(SetupError::Interrupted));
        assert!(locked(&desk.came).is_empty());
    }

    #[test]
    fn a_computer_that_does_not_know_the_key_learns_nothing_and_gives_nothing() {
        crate::testing::keychain_in_memory();
        // Someone else at the computer's address: it can greet, and read nothing after.
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut pairing = Pairing::new(listener.local_addr().unwrap().port()).unwrap();
        pairing.hosts = vec!["127.0.0.1".into()];
        keep_pairing(&pairing).unwrap();
        let someone = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let goes_on = AtomicBool::new(false);
            let mut line = Line::new(stream, Deadline::after(GREETING), &goes_on).unwrap();
            let ours = Half::new().unwrap();
            line.write(MAGIC_PAIRED).unwrap();
            line.write(&ours.public).unwrap();
            let (mut theirs, mut shown) = ([0; KEY], [0; KEY]);
            line.read(&mut theirs).unwrap();
            line.read(&mut shown).unwrap();
            let salts = [ours.public, theirs].concat();
            let agreed = ours.agree(&theirs, &[7; KEY], salts).unwrap();
            assert!(line.take(&agreed.sealer(HELLO_AGAIN), MAX_HELLO).is_err());
            let parcel = parcel();
            let _ = line.send(&agreed.sealer(PARCEL), &parcel.settings);
        });
        let there = collect(&PairedComputer::of(&pairing), &has(&[]), &never(), |_| {
            panic!("it is not the computer")
        });
        assert_eq!(there, Err(SetupError::Interrupted));
        someone.join().unwrap();
    }

    #[test]
    fn a_phone_that_leaves_before_it_kept_them_is_not_counted() {
        let (desk, _delivery, computer) = paired(Some(parcel()));
        let gone = AtomicBool::new(false);
        let there = collect(&computer, &has(&[]), &gone, |_| {
            gone.store(true, Ordering::SeqCst);
            has(&["new@example.com"])
        });
        assert_eq!(there, Err(SetupError::Cancelled));
        std::thread::sleep(Duration::from_millis(50));
        assert!(locked(&desk.kept).is_empty());
        // It still waits.
        assert_eq!(
            collect(&computer, &has(&[]), &never(), |_| has(&[])),
            Ok(true)
        );
    }

    /// A computer that is done, or closes, while a phone is being answered.
    struct Ends(Arc<Mutex<Option<Delivery>>>, bool);

    impl Reply for Ends {
        fn parcel(&self, _: &str, _: &Hello) -> Option<Parcel> {
            let delivery = locked(&self.0).take().unwrap();
            if self.1 {
                delivery.close();
            }
            Some(parcel())
        }
        fn kept(&self, _: &str, _: &Hello) {}
    }

    #[test]
    fn a_phone_being_answered_gets_its_answer_unless_the_computer_closes() {
        crate::testing::keychain_in_memory();
        for (closes, comes) in [(false, Ok(true)), (true, Err(SetupError::Interrupted))] {
            let pairing = Pairing::new(free_port().unwrap()).unwrap();
            keep_pairing(&pairing).unwrap();
            let slot = Arc::new(Mutex::new(None));
            let ends = Ends(slot.clone(), closes);
            let ids = [pairing.id.clone()];
            // Held until it is in its place: the phone comes only after.
            *locked(&slot) = Some(Delivery::open(pairing.port, &ids, ends).unwrap());
            let computer = PairedComputer::of(&pairing);
            let there = collect(&computer, &has(&[]), &never(), |_| has(&[]));
            assert_eq!(there, comes);
        }
    }

    #[test]
    fn a_computer_that_waits_for_nobody_is_not_found_and_neither_is_a_forgotten_one() {
        let (_desk, delivery, computer) = paired(Some(parcel()));
        forget_pairing(&computer.id);
        assert_eq!(stored_pairing(&computer.id).unwrap(), None);
        let nothing = |_: Received| panic!("nothing came");
        let there = collect(&computer, &has(&[]), &never(), nothing);
        assert_eq!(there, Err(SetupError::NotFound));
        drop(delivery);
        let (_desk, delivery, computer) = paired(None);
        drop(delivery);
        std::thread::sleep(LOOK_FOR_A_PHONE + Duration::from_millis(200));
        let there = collect(&computer, &has(&[]), &never(), nothing);
        assert_eq!(there, Err(SetupError::NotFound));
    }

    #[test]
    fn each_account_is_there_waits_or_is_left_out_and_a_new_one_is_asked_about_once() {
        let own = |id: &str| Here {
            id: id.into(),
            mark: mail_mark(&format!("{id}@example.com")),
        };
        let said = |ids: &[&str]| Hello {
            has: ids.iter().map(|id| own(id).mark).collect(),
            ..Hello::named("Phone")
        };
        let mut here = vec![own("old"), own("sent"), own("off")];
        let sent = ["sent".to_string()];
        let mut phone = PairedPhone::new("ab".repeat(12), &said(&["old"]), &here, &sent);
        let stands = |phone: &PairedPhone, id: &str| phone.stands(&own(id));
        assert_eq!(stands(&phone, "old"), OnPhone::There);
        assert_eq!(stands(&phone, "sent"), OnPhone::There);
        assert_eq!(stands(&phone, "off"), OnPhone::LeftOut);
        assert_eq!(stands(&phone, "new"), OnPhone::New);
        assert!(phone.is_expected() && !phone.came_back);

        // It came back without what its user did not add: not offered by itself.
        phone.heard(&said(&["old"]), &here);
        assert_eq!(stands(&phone, "sent"), OnPhone::LeftOut);
        assert!(!phone.is_expected());

        // One added later: wanted there, then there.
        here.push(own("new"));
        phone.want(&own("new"), true);
        phone.want(&own("old"), false);
        assert_eq!(stands(&phone, "new"), OnPhone::Waiting);
        assert_eq!(
            stands(&phone, "old"),
            OnPhone::There,
            "it is not taken off there"
        );
        assert!(phone.is_expected());
        phone.heard(&said(&["old"]), &here);
        assert_eq!(
            stands(&phone, "new"),
            OnPhone::Waiting,
            "it did not get it yet"
        );
        phone.heard(&said(&["old", "new"]), &here);
        assert_eq!(stands(&phone, "new"), OnPhone::There);
        assert!(!phone.is_expected() && phone.waiting.is_empty());

        // Not wanted, then wanted after all, then gone from here before the phone came.
        phone.want(&own("later"), false);
        assert_eq!(stands(&phone, "later"), OnPhone::LeftOut);
        phone.want(&own("later"), true);
        assert_eq!(stands(&phone, "later"), OnPhone::Waiting);
        phone.heard(&said(&["old", "new"]), &here);
        assert_eq!(stands(&phone, "later"), OnPhone::Waiting);
        assert!(phone.forget_gone(&here) && phone.waiting.is_empty());
        assert!(!phone.forget_gone(&here));
        // The phone could not add one it got: it is not sent again each time.
        here.push(own("odd"));
        phone.want(&own("odd"), true);
        let sent = ["odd".to_string()];
        let refused = phone.kept(&said(&["old", "new"]), &here, &sent);
        assert_eq!(refused, sent);
        assert_eq!(stands(&phone, "odd"), OnPhone::LeftOut);
        phone.want(&own("odd"), true);
        assert!(
            phone
                .kept(&said(&["old", "new", "odd"]), &here, &sent)
                .is_empty()
        );
        assert_eq!(stands(&phone, "odd"), OnPhone::There);
        // Removed on the phone.
        phone.heard(&said(&["new"]), &here);
        assert_eq!(stands(&phone, "old"), OnPhone::LeftOut);

        // A settings file from before a field was there still opens.
        let kept: PairedPhone = serde_json::from_str(r#"{"id":"x","name":"Phone"}"#).unwrap();
        assert!(kept.has.is_empty() && !kept.is_expected());
    }

    #[test]
    fn a_pairing_leads_nowhere_but_the_local_network() {
        let whole = Pairing::new(5000).unwrap();
        assert_eq!(whole.clone().checked().unwrap().id, whole.id);
        let with = |change: fn(&mut Pairing)| {
            let mut pairing = whole.clone();
            change(&mut pairing);
            pairing.checked()
        };
        let hosts = |hosts: &[&str]| {
            let mut pairing = whole.clone();
            pairing.hosts = hosts.iter().map(|h| h.to_string()).collect();
            pairing.checked().map(|p| p.hosts)
        };
        let kept = hosts(&[
            "mac.local",
            "example.com",
            "8.8.8.8",
            "192.168.1.4",
            "a b.local",
        ]);
        assert_eq!(kept.unwrap(), ["mac.local", "192.168.1.4"]);
        assert_eq!(hosts(&["example.com", "8.8.8.8"]), None);
        assert_eq!(with(|p| p.port = 0), None);
        assert_eq!(with(|p| p.id = "../other".into()), None);
        assert_eq!(with(|p| p.key = "short".into()), None);
        assert!(!format!("{whole:?}").contains(&whole.key));
    }

    #[test]
    fn a_mark_is_the_same_on_both_sides_and_says_nothing() {
        assert_eq!(mail_mark(" Ana@Example.com "), mail_mark("ana@example.com"));
        assert_ne!(mail_mark("ana@example.com"), mail_mark("bo@example.com"));
        let home = calendar_mark("dav", &["https://dav.example/ana/", "ana"]);
        assert_ne!(
            home,
            calendar_mark("dav", &["https://dav.example/ana/a", "na"])
        );
        assert_eq!(home.len(), MARK_TEXT);
        let said = [home.clone(), "ana@example.com".to_string()];
        assert_eq!(marks(said.into()), BTreeSet::from([home]));
    }

    #[test]
    fn a_phones_word_is_held_to_what_it_can_be() {
        let hello = Hello {
            pairings: ["../x".to_string(), "ab".repeat(12)].into(),
            google: true,
            ..has(&["ana@example.com"])
        };
        let read = Hello::read(&hello.write().unwrap()).unwrap();
        assert_eq!(read.pairings, BTreeSet::from(["ab".repeat(12)]));
        assert_eq!((read.has, read.google), (hello.has, true));
        assert!(Hello::read(b"Camille's iPhone").is_err());
        let long = format!("{{\"name\":\"{}\"}}", "a\\n".repeat(100));
        assert_eq!(Hello::read(long.as_bytes()).unwrap().name.len(), MAX_NAME);
    }
}
