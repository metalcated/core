//! `Engine`: the calendar. The desktop's calendar engine (`mirador-calendar`) with what it
//! leaves to its app: the calendars kept in an encrypted store of their own
//! (`Store::open_shared("calendar")`), their passwords in the app's Keychain, and their
//! servers asked through the engine's HTTPS.
//!
//! Everything is read from memory once it was opened, so the lists may be asked for as a
//! view scrolls. A change shows at once and waits for `sync_calendars`, which the app calls
//! after one, when it comes to the front, and now and then: nothing here runs by itself.
//!
//! Invitations in emails (`event_invitations` and what follows it) stand beside the calendar
//! they were put in: what the app's card offers is `InvitationStand`.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, MutexGuard};

use mirador_calendar::Url;
use mirador_calendar::book::{self, Book, Dirty, Files, Index, Key, Kind, Refused, Seen, Source};
use mirador_calendar::dav::{self, Auth, Dav, Failure, Place, Request, Response, Transport};
use mirador_calendar::event::{Answer, Draft, Event};
use mirador_calendar::graph::{self, Graph};
use mirador_calendar::ics;
use mirador_calendar::jiff::{SignedDuration, Timestamp, tz::TimeZone};
use mirador_calendar::object::{Change, Object, Scope};
use mirador_calendar::time::{self, When};
use mirador_core::accounts::Kind as AccountKind;
use mirador_core::calendar_http;
use mirador_core::calendar_signin::{Authorization, Client, Tokens, Trouble};
use mirador_core::phone_setup::{CalendarLook, CalendarPassword, CalendarSignIn, SignIns};
use mirador_core::settings::{AccountRef, Settings};
use mirador_core::store::Store;
use mirador_core::{dns, mail, microsoft, paths, phone_setup, servers};

use crate::calendar_types::*;
use crate::engine::{self, Engine, locked};
use crate::error::{MiradorError, Result};
use crate::types::SignInRequest;

const STORE: &str = "calendar";
const INDEX: &str = "calendars";
/// The mail accounts, by id, whose calendars came with them once, or were not wanted: they do
/// not come again by themselves.
const CAME: &str = "came-with-mail";
/// How calendars looked on the computer this phone was set up from, until they are here.
const LOOKS: &str = "looks";

/// The record of a calendar's events.
fn record(calendar: &str) -> String {
    format!("events-{calendar}")
}

/// A name no other event has.
fn fresh_uid() -> Result<String> {
    Ok(format!("{}@mirador", mail::random_hex(16)?))
}

fn failed(error: anyhow::Error) -> MiradorError {
    MiradorError::Failed {
        message: format!("{error:#}"),
    }
}

/// Whether `account` is a Google one whose mail signs in with an app password.
fn by_app_password(account: &AccountRef) -> bool {
    account.kind() == AccountKind::Imap
        && account.oauth.is_none()
        && account.servers.as_ref().is_some_and(|s| s.is_gmail())
}

fn refused(failure: &Failure) -> MiradorError {
    MiradorError::Calendar {
        problem: failure.into(),
    }
}

fn problem(problem: CalendarProblem) -> MiradorError {
    MiradorError::Calendar { problem }
}

struct Net(calendar_http::Client);

impl Transport for Net {
    fn send(&self, request: &Request) -> std::result::Result<Response, String> {
        let headers: Vec<(&str, &str)> = request
            .headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let answer = self.0.send(
            request.method,
            &request.url,
            &headers,
            request.body.as_deref(),
        )?;
        Ok(Response {
            status: answer.status,
            headers: answer.headers,
            body: answer.body,
        })
    }
}

/// The calendars, as `Engine` keeps them.
#[derive(Default)]
pub(crate) struct Desk {
    book: Book,
    /// Its records were read, or there were none.
    opened: bool,
    store: Option<Arc<Store>>,
    transport: Option<Arc<dyn Transport>>,
    /// The clock the app said the device is on.
    zone: Option<TimeZone>,
    syncing: HashSet<String>,
    /// Asked to sync while it did: once more after.
    again: HashSet<String>,
    /// What opens the accounts signed in to on their provider's page, by source, and until
    /// when. Never written down.
    access: HashMap<String, (String, Timestamp)>,
    problems: HashMap<String, Failure>,
    refused: Vec<Refused>,
    updated: Option<Timestamp>,
    /// The mail accounts of `CAME`.
    came: Vec<String>,
    /// Those of `LOOKS`.
    looks: Vec<CalendarLook>,
    /// Those whose sign-in was not given for their calendars. Not asked again until they sign
    /// in again, or the app starts again.
    unasked: HashSet<String>,
    /// The Google accounts that took an app password since the app started: their calendars
    /// come without a question.
    fresh: HashSet<String>,
}

/// What a computer and this phone both call a calendar account or link. `None` for one that
/// comes with its mail, or is on this device alone. The desktop says the same of its own.
fn mark_of(kind: &Kind) -> Option<String> {
    let mark = |kind: &str, at: &[&str]| Some(phone_setup::calendar_mark(kind, at));
    match kind {
        Kind::Here | Kind::Microsoft { mail: Some(_), .. } => None,
        Kind::Link { url } => mark("link", &[url]),
        Kind::Dav { home, user, .. } => mark("dav", &[home, user]),
        Kind::Microsoft { user, .. } => mark("microsoft", &[&user.to_lowercase()]),
        Kind::Google { user, .. } => mark("google", &[&user.to_lowercase()]),
    }
}

/// A calendar account or link that can go to a computer.
pub(crate) struct CalendarToGive {
    pub(crate) id: String,
    /// What a computer that has it says (`mark_of`).
    pub(crate) mark: String,
    pub(crate) name: String,
    /// It is signed in to on Google's page.
    pub(crate) google: bool,
    /// The mail account whose password it signs in with.
    pub(crate) mail: Option<String>,
}

/// What the user knows a source by. A link's own calendar may have been given another name.
fn name_of(source: &Source, book: &Book) -> String {
    let link = matches!(source.kind, Kind::Link { .. });
    let mut calendars = book.calendars().iter();
    let calendar = calendars.find(|c| link && c.source == source.id);
    calendar.map_or(&source.name, |c| &c.name).clone()
}

/// What became of a computer's calendars (`Engine::keep_phone_calendars`).
#[derive(Default)]
pub(crate) struct PhoneCalendars {
    /// The sources added, by id, that can be read.
    pub(crate) added: Vec<String>,
    /// Those added that need signing in to first.
    pub(crate) signed_out: Vec<String>,
    /// Google's, by address, in an app that is no client of Google's: nothing here could
    /// sign in to them, so they are not added.
    pub(crate) no_way_in: Vec<String>,
}

impl Desk {
    fn here(&self) -> TimeZone {
        self.zone.clone().unwrap_or_else(TimeZone::system)
    }

    /// Reads the records there are. With none, nothing is made: neither a folder nor a key in
    /// the Keychain, until there is a calendar to keep.
    fn open(&mut self) -> Result<()> {
        if self.opened {
            return Ok(());
        }
        let made =
            paths::data_dir().is_some_and(|data| data.join(format!("shared-{STORE}")).is_dir());
        if made {
            let store = Arc::new(Store::open_shared(STORE)?);
            let index = store.load::<Index>(INDEX).unwrap_or_default();
            let files = |id: &str| store.load::<Files>(&record(id));
            self.book = Book::new(index, files, &self.here());
            self.came = store.load(CAME).unwrap_or_default();
            self.looks = store.load(LOOKS).unwrap_or_default();
            self.store = Some(store);
        }
        self.opened = true;
        Ok(())
    }

    /// Where they are kept, made when there is none yet.
    fn store(&mut self) -> Result<Arc<Store>> {
        if let Some(store) = &self.store {
            return Ok(store.clone());
        }
        let store = Arc::new(Store::open_shared(STORE)?);
        self.store = Some(store.clone());
        Ok(store)
    }

    /// The calendars of the mail account `account` are here, or were not wanted: they do not
    /// come with its mail again.
    fn came_with_mail(&mut self, account: &str) -> Result<()> {
        self.unasked.remove(account);
        self.fresh.remove(account);
        if self.came.iter().any(|a| a == account) {
            return Ok(());
        }
        self.came.push(account.to_string());
        let came = self.came.clone();
        self.store()?.save_soon(CAME, came);
        Ok(())
    }

    /// Gives the calendars that are here by now the look they had on the computer this phone
    /// was set up from, each once: a change made here since stays.
    fn put_looks(&mut self) -> Result<()> {
        let (book, mut dirty) = (&mut self.book, Dirty::default());
        let before = self.looks.len();
        self.looks.retain(|look| {
            let Some(calendar) = book.calendars().iter().find(|c| c.url == look.url) else {
                return true;
            };
            let id = calendar.id.clone();
            let mut change = |change: Dirty| dirty = std::mem::take(&mut dirty).and(change);
            if let Some(name) = &look.name {
                change(book.set_name(&id, name));
            }
            if let Some(color) = look.color {
                change(book.set_color(&id, color & 0xff_ffff));
            }
            if look.hidden {
                change(book.set_shown(&id, false));
            }
            false
        });
        if self.looks.len() != before {
            let looks = self.looks.clone();
            self.store()?.save_soon(LOOKS, looks);
        }
        self.keep(&dirty)
    }

    /// The Microsoft and Google accounts here that use a mail account's sign-in.
    fn with_mail(&self, account: &str) -> Vec<String> {
        let theirs = |s: &&Source| {
            let comes = matches!(s.kind, Kind::Microsoft { .. }) || s.kind.by_app_password();
            comes && s.kind.mail() == Some(account)
        };
        let sources = self.book.sources().iter().filter(theirs);
        sources.map(|s| s.id.clone()).collect()
    }

    /// Whether the calendars of `account`, a Microsoft or a Google one, are here already.
    fn has_calendars_of(&self, account: &AccountRef) -> bool {
        match &account.servers {
            Some(servers) if by_app_password(account) => [&servers.username, &account.email]
                .iter()
                .any(|user| self.book.google(user).is_some()),
            _ => {
                let email = std::slice::from_ref(&account.email);
                self.book.microsoft(email).is_some()
            }
        }
    }

    /// Writes what changed. The events first: an index that names a calendar finds its
    /// record.
    fn keep(&mut self, dirty: &Dirty) -> Result<()> {
        if dirty.is_empty() {
            return Ok(());
        }
        let store = self.store()?;
        for id in &dirty.files {
            match self.book.files(id) {
                Some(files) => store.save_soon(&record(id), files.clone()),
                None => store.remove(&record(id)),
            }
        }
        if dirty.index {
            store.save_soon(INDEX, self.book.index().clone());
        }
        Ok(())
    }

    fn transport(&mut self) -> Arc<dyn Transport> {
        self.transport
            .get_or_insert_with(|| Arc::new(Net(calendar_http::Client::new())))
            .clone()
    }

    /// The addresses the user is invited by in `calendar`: its account's, and those of
    /// their mail (`own`), whose invitations are put in any calendar.
    fn mine(&self, calendar: &str, own: &[String]) -> Vec<String> {
        let account = self.book.source_of(calendar);
        let account = account.into_iter().flat_map(|s| &s.emails);
        account.chain(own).cloned().collect()
    }

    /// The calendar new events go in: `chosen`, while it can take them, else the first that
    /// can.
    fn calendar_for_new(&self, chosen: Option<&str>) -> Option<String> {
        let takes = |id: &str| self.book.calendar(id).is_some_and(|c| c.writable);
        if let Some(chosen) = chosen.filter(|id| takes(id)) {
            return Some(chosen.to_string());
        }
        let writable = || self.book.calendars().iter().filter(|c| c.writable);
        let first = writable().find(|c| c.shown).or_else(|| writable().next());
        first.map(|c| c.id.clone())
    }

    /// The calendar an invitation goes in: one of the account that was invited, where there
    /// is one, else that of new events.
    fn calendar_for_invited(&self, event: &Event, chosen: Option<&str>) -> Option<String> {
        let invited = |id: &str| self.book.source_of(id).is_some_and(|s| invites(s, event));
        let new = self.calendar_for_new(chosen)?;
        if invited(&new) {
            return Some(new);
        }
        let mut all = self.book.calendars().iter();
        let theirs = all.find(|c| c.writable && c.shown && invited(&c.id));
        Some(theirs.map_or(new, |c| c.id.clone()))
    }

    /// One time an event takes place: `id` of its series, or the only one.
    fn seen(&self, key: &Key, id: Option<&When>) -> Result<Seen> {
        // A server can give an event made here an address of its own.
        let key = self.book.now_at(key);
        let object = self.book.object(key).ok_or(MiradorError::NotFound)?;
        let here = self.here();
        let about = match id {
            Some(id) => id.moment(&Default::default(), &here),
            None => object.starts(&here).ok_or(MiradorError::NotFound)?,
        };
        // Wide enough for one moved from its place in the series, which is told by its id.
        let near = |days: i64| SignedDuration::from_hours(24 * days);
        for days in [2, 400] {
            let from = about.checked_sub(near(days)).unwrap_or(about);
            let to = about.checked_add(near(days)).unwrap_or(about);
            let found = object
                .occurrences(from, to, &here)
                .into_iter()
                .find(|at| at.id.as_ref() == id);
            if let Some(at) = found {
                return Ok(Seen {
                    key: key.clone(),
                    at,
                });
            }
        }
        Err(MiradorError::NotFound)
    }

    fn list(&self) -> CalendarList {
        CalendarList {
            sources: self
                .book
                .sources()
                .iter()
                .map(|s| source(&self.book, s, self.problems.get(&s.id)))
                .collect(),
            calendars: self.book.calendars().iter().map(calendar).collect(),
            refused: self
                .refused
                .iter()
                .map(|r| RefusedEventChange {
                    title: r.title.clone(),
                    problem: (&r.why).into(),
                })
                .collect(),
            updated_ms: self.updated.map(Timestamp::as_millisecond),
        }
    }
}

/// An account to look for calendars with.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CalendarAccount {
    /// The server's address as typed, or empty to find it from `user` (an email address).
    pub server: String,
    pub user: String,
    pub password: String,
}

/// The sign-in kept for an account: its own, or the password of the mail account `mail`.
/// Keychain.
fn kept(source: &str, mail: Option<&str>) -> std::result::Result<String, Failure> {
    let stored = match mail {
        Some(account) => servers::stored_password(account),
        None => servers::stored_calendar_password(source),
    };
    match stored {
        Ok(Some(secret)) => Ok(secret),
        Ok(None) => Err(Failure::SignIn),
        Err(_) => {
            eprintln!("mirador: the calendar's sign-in could not be read");
            Err(Failure::SignIn)
        }
    }
}

/// The sign-in of a mail account that signed in on Microsoft's page. Only read: its mail
/// renews it. Keychain.
fn microsoft_of_mail(account: &str) -> std::result::Result<String, Failure> {
    match microsoft::stored_refresh_token(account) {
        Ok(Some(refresh)) => Ok(refresh),
        Ok(None) => Err(Failure::SignIn),
        Err(_) => {
            eprintln!("mirador: the mail's sign-in could not be read for its calendars");
            Err(Failure::SignIn)
        }
    }
}

/// The host of an address.
fn host(url: &str) -> Option<String> {
    Url::parse(url).ok()?.host_str().map(str::to_string)
}

impl CalendarProvider {
    /// Whose page the calendars of `kind` are signed in to on.
    fn of(kind: &Kind) -> Option<Self> {
        match kind {
            Kind::Microsoft { .. } => Some(CalendarProvider::Microsoft),
            Kind::Google { .. } => Some(CalendarProvider::Google),
            _ => None,
        }
    }

    /// The one whose addresses or servers these are.
    fn known(names: &[&str]) -> Option<Self> {
        let is = |of: &[&str]| {
            let mut names = names.iter().map(|name| name.trim().to_ascii_lowercase());
            names.any(|name| {
                of.iter().any(|of| {
                    let before = name.strip_suffix(of);
                    before.is_some_and(|b| b.is_empty() || b.ends_with(['@', '.', '/']))
                })
            })
        };
        if is(&["gmail.com", "googlemail.com", "google.com"]) {
            Some(CalendarProvider::Google)
        } else if is(&[
            "outlook.com",
            "hotmail.com",
            "live.com",
            "office365.com",
            "msn.com",
        ]) {
            Some(CalendarProvider::Microsoft)
        } else {
            None
        }
    }
}

/// A sign-in to an account's calendars, on its provider's page.
pub(crate) struct Pending {
    provider: CalendarProvider,
    /// The account signed in to again: its source, and who signs in to it.
    again: Option<(String, String)>,
    authorization: Authorization,
}

/// Sends the forms of a sign-in through `transport`.
fn post(
    transport: &dyn Transport,
    url: &str,
    form: String,
) -> std::result::Result<(u16, Vec<u8>), String> {
    let answer = transport.send(&Request {
        method: "POST",
        url: url.to_string(),
        headers: vec![(
            "Content-Type",
            "application/x-www-form-urlencoded".to_string(),
        )],
        body: Some(form),
    })?;
    Ok((answer.status, answer.body))
}

fn failure(trouble: Trouble) -> Failure {
    match trouble {
        Trouble::Offline(why) => Failure::Offline(why),
        Trouble::Later(status) => Failure::Later(status),
        Trouble::SignIn => Failure::SignIn,
        Trouble::Refused(status, said) => Failure::Refused(status, said),
    }
}

/// The access a sign-in gave, and until when.
fn access(tokens: &Tokens) -> (String, Timestamp) {
    let now = Timestamp::now();
    let until = SignedDuration::try_from(tokens.lasts).ok();
    let until = until.and_then(|lasts| now.checked_add(lasts).ok());
    (tokens.access.clone(), until.unwrap_or(now))
}

/// Who it is that `token` was given to at Microsoft. An account without a mailbox has no
/// calendars either: better known now. Network.
fn microsoft_account(
    transport: Arc<dyn Transport>,
    token: String,
    here: TimeZone,
) -> Result<graph::Account> {
    let graph = Graph::new(transport, Auth::Token(token), Vec::new(), here);
    let account = graph.account().map_err(|f| refused(&f))?;
    graph.calendars().map_err(|f| refused(&f))?;
    Ok(account)
}

/// Finds an account's calendars: at the address typed, what its provider is known to use,
/// what its domain says (RFC 6764's SRV and TXT records), and the usual place on its mail
/// servers. Network.
fn look(
    transport: &Arc<dyn Transport>,
    typed: &str,
    hosts: &[String],
    auth: &Auth,
) -> std::result::Result<(Url, Place), Failure> {
    let mut usual = dav::addresses(typed, hosts);
    // Google has them, and its password is nobody else's.
    if let Some(google) = usual.first().filter(|url| dav::by_app_password(url)) {
        return dav::find(transport, auth, std::slice::from_ref(google));
    }
    let domain = typed
        .rsplit_once('@')
        .filter(|_| !typed.contains('/'))
        .map(|(_, domain)| domain.trim().to_string());
    let mut told = Vec::new();
    if let Some(domain) = domain.filter(|d| !d.is_empty() && !cfg!(test)) {
        let name = format!("_caldavs._tcp.{domain}");
        let path = dns::txt(&name)
            .unwrap_or_default()
            .iter()
            .find_map(|text| text.strip_prefix("path=").map(str::to_string))
            .filter(|path| path.starts_with('/'))
            .unwrap_or_else(|| "/.well-known/caldav".into());
        // An app that does not look up SRV records is left with the usual places.
        for service in dns::srv(&name).unwrap_or_default() {
            let url = format!("https://{}:{}{path}", service.host, service.port);
            told.extend(Url::parse(&url));
        }
    }
    // What the provider is known to use, or the address typed, goes first.
    let first: Vec<Url> = usual.drain(..usual.len().min(1)).collect();
    let all: Vec<Url> = first.into_iter().chain(told).chain(usual).collect();
    dav::find(transport, auth, &all)
}

impl Engine {
    /// The app as `provider` knows it, when it does.
    fn calendar_client(&self, provider: CalendarProvider) -> Option<Client<'_>> {
        match provider {
            CalendarProvider::Microsoft => self.microsoft.as_ref().map(Client::Microsoft),
            CalendarProvider::Google => self.google.as_ref().map(Client::Google),
        }
    }

    /// The sign-in of an account: a password, or access given for the sign-in on its
    /// provider's page. Keychain, and Network now and then.
    fn calendar_auth(
        &self,
        source: &Source,
        transport: &dyn Transport,
    ) -> std::result::Result<Auth, Failure> {
        if let Kind::Dav { user, mail, .. } = &source.kind {
            return Ok(Auth::Password {
                user: user.clone(),
                password: kept(&source.id, mail.as_deref())?,
            });
        }
        let Some(provider) = CalendarProvider::of(&source.kind) else {
            return Ok(Auth::None);
        };
        let given = locked(&self.calendars).access.get(&source.id).cloned();
        if let Some((token, _)) = given.filter(|(_, until)| *until > Timestamp::now()) {
            return Ok(Auth::Token(token));
        }
        let client = self.calendar_client(provider).ok_or(Failure::SignIn)?;
        let mail = source.kind.mail();
        let refresh = match mail {
            Some(account) => microsoft_of_mail(account)?,
            None => kept(&source.id, None)?,
        };
        let tokens = client
            .renew(&refresh, &|url, form| post(transport, url, form))
            .map_err(failure)?;
        // A mail account's is renewed and kept by its mail: the one there stays good.
        let new = tokens.refresh.as_ref().filter(|_| mail.is_none());
        if let Some(new) = new.filter(|new| **new != refresh)
            && servers::store_calendar_password(&source.id, new).is_err()
        {
            // The one there is stays good for weeks.
            eprintln!("mirador: the calendar's sign-in was not kept");
        }
        let given = access(&tokens);
        let mut desk = locked(&self.calendars);
        desk.access.insert(source.id.clone(), given);
        Ok(Auth::Token(tokens.access))
    }

    /// Adds the calendars of the Microsoft account `account_id` of the mail, with its sign-in:
    /// their source's id. `Failure::SignIn` when that was not given for them. Network, Keychain
    /// and disk.
    fn use_mail_sign_in(&self, account_id: &str) -> Result<String> {
        let client = self.calendar_client(CalendarProvider::Microsoft);
        let client = client.ok_or(MiradorError::Unsupported)?;
        let refresh = microsoft_of_mail(account_id).map_err(|f| refused(&f))?;
        let (transport, here) = {
            let mut desk = self.desk()?;
            (desk.transport(), desk.here())
        };
        let tokens = client
            .renew(&refresh, &|url, form| post(&*transport, url, form))
            .map_err(|t| refused(&failure(t)))?;
        let account = microsoft_account(transport, tokens.access.clone(), here)?;
        // Signed out meanwhile.
        if self.account(account_id)?.is_none() {
            return Err(MiradorError::NotFound);
        }
        let mut desk = self.desk()?;
        // One that had a sign-in of its own uses its mail account's from now on.
        let own = desk.book.microsoft(&account.emails);
        let unused = own
            .filter(|s| s.kind.mail().is_none())
            .map(|s| s.id.clone());
        let (id, dirty) = desk.book.add_microsoft(&account, Some(account_id));
        desk.keep(&dirty)?;
        desk.access.insert(id.clone(), access(&tokens));
        desk.problems.remove(&id);
        desk.came_with_mail(account_id)?;
        drop(desk);
        if let Some(id) = unused {
            servers::forget_calendar_password(&id);
        }
        Ok(id)
    }

    /// A mail account signed in at Microsoft or Google again: so did its calendars. Disk the
    /// first time.
    pub(crate) fn mail_signed_in(&self, account: &str) {
        let Ok(mut desk) = self.desk() else { return };
        desk.unasked.remove(account);
        for id in desk.with_mail(account) {
            desk.access.remove(&id);
            desk.problems.remove(&id);
        }
    }

    /// A mail account was added, or signed in to again, with a password: a Google one's opens
    /// its calendars too, those here and those that come with it (`bring_mail_calendars`).
    /// Disk the first time.
    pub(crate) fn mail_took_password(&self, account: &AccountRef) {
        if !by_app_password(account) {
            return;
        }
        self.mail_signed_in(&account.id);
        if let Ok(mut desk) = self.desk() {
            desk.fresh.insert(account.id.clone());
        }
    }

    /// A mail account was removed and its sign-in is gone: the calendars that used it at
    /// Microsoft or Google go too. Those with a sign-in of their own stay. Disk.
    pub(crate) fn mail_gone(&self, account: &str) {
        let gone = {
            let Ok(mut desk) = self.desk() else { return };
            desk.unasked.remove(account);
            desk.fresh.remove(account);
            if desk.came.iter().any(|a| a == account) {
                desk.came.retain(|a| a != account);
                let came = desk.came.clone();
                if let Ok(store) = desk.store() {
                    store.save_soon(CAME, came);
                }
            }
            desk.with_mail(account)
        };
        for id in gone {
            if let Err(why) = self.remove_calendar_source(id) {
                eprintln!("mirador: a removed account's calendars are still here: {why}");
            }
        }
    }

    /// The marks of the calendars here a computer could give too (`phone_setup::Hello`). Disk
    /// and Keychain the first time.
    pub(crate) fn calendar_marks(&self) -> Vec<String> {
        let desk = self.desk();
        let marks = desk.map(|desk| {
            let marks = desk.book.sources().iter().filter_map(|s| mark_of(&s.kind));
            marks.collect()
        });
        marks.unwrap_or_default()
    }

    /// The calendar accounts and links here that a computer can have. Disk and Keychain the
    /// first time.
    pub(crate) fn calendars_to_give(&self) -> Vec<CalendarToGive> {
        let Ok(desk) = self.desk() else {
            return Vec::new();
        };
        let sources = desk.book.sources().iter().filter_map(|source| {
            Some(CalendarToGive {
                id: source.id.clone(),
                mark: mark_of(&source.kind)?,
                name: name_of(source, &desk.book),
                google: matches!(source.kind, Kind::Google { .. }),
                mail: source.kind.mail().map(str::to_string),
            })
        });
        sources.collect()
    }

    /// The sign-ins of the calendar accounts and links of `ids`, and of those that sign in as a
    /// mail account of `ids`; and how their calendars look. `accounts` is all there are here.
    /// The desktop gives its own to a phone the same way. Keychain and disk.
    pub(crate) fn give_calendars(
        &self,
        ids: &[String],
        accounts: &[AccountRef],
    ) -> (Vec<CalendarSignIn>, Vec<CalendarLook>) {
        let (mut sign_ins, mut looks) = (Vec::new(), Vec::new());
        let Ok(desk) = self.desk() else {
            return (sign_ins, looks);
        };
        for source in desk.book.sources() {
            let goes = |id: &str| ids.iter().any(|i| i == id);
            let mail = source.kind.mail();
            let account = mail.and_then(|id| accounts.iter().find(|a| a.id == id));
            let with_mail = mail.is_some_and(goes);
            if !(goes(&source.id) || with_mail) || (mail.is_some() && account.is_none()) {
                continue;
            }
            sign_ins.extend(self.give_calendar(source, account, &desk.book));
            let own = desk.book.calendars().iter();
            let own = own.filter(|c| c.source == source.id);
            looks.extend(own.map(|calendar| CalendarLook {
                url: calendar.url.clone(),
                name: calendar.own_name.then(|| calendar.name.clone()),
                // Its server's too: one without gets one here, and would get another there.
                color: Some(calendar.color),
                hidden: !calendar.shown,
            }));
        }
        (sign_ins, looks)
    }

    /// `None` for one that comes with its mail there, or that stays on this phone.
    fn give_calendar(
        &self,
        source: &Source,
        account: Option<&AccountRef>,
        book: &Book,
    ) -> Option<CalendarSignIn> {
        let kept = || match servers::stored_calendar_password(&source.id) {
            // As Google takes it, not in the groups it shows it in.
            Ok(password) if source.kind.by_app_password() => {
                password.map(|p| p.split_whitespace().collect())
            }
            Ok(password) => password,
            Err(why) => {
                eprintln!("mirador: a calendar's sign-in could not be read: {why:#}");
                None
            }
        };
        match &source.kind {
            Kind::Here | Kind::Microsoft { mail: Some(_), .. } => None,
            Kind::Link { url } => Some(CalendarSignIn::Link {
                name: name_of(source, book),
                url: url.clone(),
            }),
            Kind::Dav {
                address,
                home,
                user,
                ..
            } => Some(CalendarSignIn::Dav {
                name: source.name.clone(),
                address: address.clone(),
                home: home.clone(),
                user: user.clone(),
                emails: source.emails.clone(),
                invites: source.invites,
                password: match account {
                    Some(account) => Some(CalendarPassword::OfMail(account.email.clone())),
                    None => kept().map(CalendarPassword::Own),
                },
            }),
            Kind::Microsoft { .. } => {
                let app = self
                    .microsoft
                    .as_ref()
                    .filter(|app| !app.is_placeholder())?;
                Some(CalendarSignIn::Microsoft {
                    emails: source.emails.clone(),
                    client: app.client_id().to_string(),
                    refresh: kept(),
                })
            }
            Kind::Google { user, home } => Some(CalendarSignIn::Google {
                user: user.clone(),
                home: home.clone(),
            }),
        }
    }

    /// Adds the calendar accounts that came from the computer this phone is set up from. One
    /// that is here already stays as it is, and one that cannot be kept is left out.
    /// `settings` has the mail accounts that came with them. Keychain and disk.
    pub(crate) fn keep_phone_calendars(
        &self,
        settings: &Settings,
        given: SignIns,
    ) -> PhoneCalendars {
        let mut kept = PhoneCalendars::default();
        if given.calendars.is_empty() && given.looks.is_empty() {
            return kept;
        }
        let done = self.desk().and_then(|mut desk| {
            let book = &desk.book;
            let here = |look: &CalendarLook| book.calendars().iter().any(|c| c.url == look.url);
            let looks = given.looks.into_iter().filter(|look| !here(look)).collect();
            desk.looks = looks;
            for calendar in &given.calendars {
                if matches!(calendar, CalendarSignIn::Google { .. }) && self.google.is_none() {
                    kept.no_way_in.push(calendar.name().to_string());
                    continue;
                }
                match self.keep_phone_calendar(&mut desk, settings, calendar)? {
                    Some((id, true)) => kept.added.push(id),
                    Some((id, false)) => kept.signed_out.push(id),
                    None => {}
                }
            }
            let looks = desk.looks.clone();
            desk.store()?.save_soon(LOOKS, looks);
            // A link's calendar is here before it was ever read.
            desk.put_looks()
        });
        if let Err(why) = done {
            eprintln!("mirador: the computer's calendars were not all kept: {why}");
        }
        kept
    }

    /// Its source's id, and whether it can be read without signing in to it.
    fn keep_phone_calendar(
        &self,
        desk: &mut Desk,
        settings: &Settings,
        given: &CalendarSignIn,
    ) -> Result<Option<(String, bool)>> {
        let https = |url: &str| Url::parse(url).ok().filter(|u| u.scheme() == "https");
        // What it signs in with, kept as its own; and whether anything does.
        let ((id, dirty), secret, way_in) = match given {
            CalendarSignIn::Dav {
                name,
                address,
                home,
                user,
                emails,
                invites,
                password,
            } => {
                let there = desk.book.sources().iter().any(|s| {
                    matches!(&s.kind, Kind::Dav { home: h, user: u, .. } if h == home && u == user)
                });
                let (Some(address), Some(_), false) = (https(address), https(home), there) else {
                    return Ok(None);
                };
                let place = Place {
                    home: home.clone(),
                    emails: emails.clone(),
                    invites: *invites,
                };
                let (mail, secret) = match password {
                    None => (None, None),
                    Some(CalendarPassword::Own(password)) => (None, Some(password)),
                    Some(CalendarPassword::OfMail(email)) => {
                        let mut accounts = settings.accounts.iter();
                        let account = accounts.find(|a| {
                            a.kind() == AccountKind::Imap
                                && a.email.trim().eq_ignore_ascii_case(email.trim())
                        });
                        let Some(account) = account else {
                            return Ok(None);
                        };
                        (Some(account.id.as_str()), None)
                    }
                };
                let added = desk.book.add_dav(&address, &place, user, name, mail);
                (added, secret, secret.is_some() || mail.is_some())
            }
            CalendarSignIn::Microsoft {
                emails,
                client,
                refresh,
            } => {
                let ours = (self.microsoft.as_ref())
                    .is_some_and(|app| app.client_id().eq_ignore_ascii_case(client));
                if !ours || emails.is_empty() || desk.book.microsoft(emails).is_some() {
                    return Ok(None);
                }
                let account = graph::Account {
                    name: String::new(),
                    emails: emails.clone(),
                };
                let added = desk.book.add_microsoft(&account, None);
                (added, refresh.as_ref(), refresh.is_some())
            }
            CalendarSignIn::Google { user, home } => {
                let there = desk.book.sources().iter().any(
                    |s| matches!(&s.kind, Kind::Google { user: u, .. } if u.eq_ignore_ascii_case(user)),
                );
                let googles = Url::parse(book::GOOGLE).ok().map(|url| url.origin());
                if there || https(home).map(|url| url.origin()) != googles {
                    return Ok(None);
                }
                let place = Place {
                    home: home.clone(),
                    emails: Vec::new(),
                    invites: true,
                };
                (desk.book.add_google(user, &place), None, false)
            }
            CalendarSignIn::Link { name, url } => {
                let there = |url: &Url| {
                    let mut all = desk.book.sources().iter();
                    all.any(|s| matches!(&s.kind, Kind::Link { url: u } if u == url.as_str()))
                };
                let Some(url) = dav::feed_address(url).filter(|url| !there(url)) else {
                    return Ok(None);
                };
                (desk.book.add_link(&url, name), None, true)
            }
        };
        if let Some(secret) = secret
            && let Err(why) = servers::store_calendar_password(&id, secret)
        {
            // Without it, it would only ask to sign in again: adding it by hand says why.
            eprintln!("mirador: a calendar's sign-in was not kept: {why:#}");
            let _ = desk.book.remove_source(&id);
            return Ok(None);
        }
        if !way_in {
            desk.problems.insert(id.clone(), Failure::SignIn);
        }
        desk.keep(&dirty)?;
        Ok(Some((id, way_in)))
    }

    /// The account `source_id` is at `address` from now on, with `password` as its own when
    /// it is given one. Keychain and disk.
    fn move_calendar_account(
        &self,
        source_id: &str,
        (address, place): (Url, Place),
        user: &str,
        password: Option<&str>,
        mail: Option<&str>,
    ) -> Result<()> {
        let mut desk = self.desk()?;
        let moved = desk.book.move_dav(source_id, &address, &place, user, mail);
        let Some(dirty) = moved else {
            return Err(match desk.book.source(source_id) {
                Some(_) => problem(CalendarProblem::AlreadyHere),
                None => MiradorError::NotFound,
            });
        };
        desk.problems.remove(source_id);
        desk.keep(&dirty)?;
        drop(desk);
        if let Some(password) = password {
            servers::store_calendar_password(source_id, password)?;
        }
        Ok(())
    }

    /// The calendars, read from disk if they were not yet. Disk and Keychain the first time.
    fn desk(&self) -> Result<MutexGuard<'_, Desk>> {
        let mut desk = locked(&self.calendars);
        desk.open()?;
        Ok(desk)
    }

    /// Every address the user is invited by.
    fn own_addresses(&self) -> Vec<String> {
        let settings = locked(&self.settings);
        let all = settings.accounts.iter().flat_map(|a| a.addresses());
        all.map(str::to_string).collect()
    }

    fn change_calendars<T>(&self, change: impl FnOnce(&mut Book) -> (T, Dirty)) -> Result<T> {
        let mut desk = self.desk()?;
        let (done, dirty) = change(&mut desk.book);
        desk.keep(&dirty)?;
        Ok(done)
    }

    fn change_book(&self, key: &Key, change: Change) -> Result<()> {
        let mut desk = self.desk()?;
        let (here, uid) = (desk.here(), fresh_uid()?);
        let dirty = desk
            .book
            .change(key, change, &uid, Timestamp::now(), &here)
            .map_err(failed)?;
        desk.keep(&dirty)
    }

    /// Syncs one source. Asked again meanwhile, it goes once more.
    fn sync_source(&self, id: &str) -> Result<()> {
        loop {
            let (job, transport) = {
                let mut desk = self.desk()?;
                if desk.syncing.contains(id) {
                    desk.again.insert(id.to_string());
                    return Ok(());
                }
                let here = desk.here();
                let Some(job) = desk.book.job(id, &here) else {
                    return Ok(());
                };
                desk.syncing.insert(id.to_string());
                (job, desk.transport())
            };
            let auth = self.calendar_auth(&job.source, &*transport);
            let report = auth.map(|auth| job.run(transport, auth));
            let mut desk = locked(&self.calendars);
            desk.syncing.remove(id);
            // Turned away before its time: the next sync asks for another.
            if (report.as_ref()).is_ok_and(|r| r.failure == Some(Failure::SignIn)) {
                desk.access.remove(id);
            }
            let failure = match report {
                Ok(report) => {
                    let failure = report.failure.clone();
                    let here = desk.here();
                    let (dirty, said_no) = desk.book.take(report, &here);
                    desk.refused.extend(said_no);
                    desk.keep(&dirty)?;
                    desk.put_looks()?;
                    failure
                }
                Err(failure) => Some(failure),
            };
            match failure {
                Some(failure) if desk.book.source(id).is_some() => {
                    desk.problems.insert(id.to_string(), failure);
                }
                Some(_) => {}
                None => {
                    desk.problems.remove(id);
                    desk.updated = Some(Timestamp::now());
                }
            }
            if !desk.again.remove(id) {
                return Ok(());
            }
        }
    }
}

#[uniffi::export]
impl Engine {
    // ------------------------------------------------------------ the calendars there are

    /// The clock the device is on ("America/New_York"), for events and their days: call it
    /// at start and when it changes. Whether the name is known; until one is, the system's
    /// is used. Memory only.
    pub fn set_calendar_time_zone(&self, name: String) -> bool {
        let zone = time::known(&name);
        let known = zone.is_some();
        if known {
            locked(&self.calendars).zone = zone;
        }
        known
    }

    /// Every calendar, where they come from, and what went wrong with them. Disk the first
    /// time.
    pub fn calendars(&self) -> Result<CalendarList> {
        Ok(self.desk()?.list())
    }

    /// The changes a server would not take were shown to the user. Memory only.
    pub fn seen_refused_event_changes(&self) {
        locked(&self.calendars).refused.clear();
    }

    /// The mail accounts whose provider may have calendars for them, without the ones used
    /// already: with the same password, for those that sign in with one to servers of their
    /// own (`add_mail_account_calendars`) and Google's with an app password, or with a
    /// sign-in of the calendar's own on Google's or Microsoft's page
    /// (`begin_calendar_sign_in`). Disk the first time.
    pub fn calendar_mail_logins(&self) -> Result<Vec<CalendarMailLogin>> {
        let desk = self.desk()?;
        let settings = locked(&self.settings);
        let login = |account: &AccountRef| {
            let provider = match account.kind() {
                AccountKind::Gmail => Some(CalendarProvider::Google),
                AccountKind::Microsoft => Some(CalendarProvider::Microsoft),
                AccountKind::Imap if by_app_password(account) => None,
                AccountKind::Imap if account.oauth.is_none() => {
                    let servers = account.servers.as_ref()?;
                    CalendarProvider::known(&[&account.email, &servers.imap.host])
                }
                AccountKind::Imap | AccountKind::Jmap => return None,
            };
            if provider.is_some_and(|p| self.calendar_client(p).is_none()) {
                return None;
            }
            if by_app_password(account) && desk.has_calendars_of(account) {
                return None;
            }
            let used = desk.book.sources().iter().any(|source| match &source.kind {
                kind if kind.mail() == Some(account.id.as_str()) => true,
                Kind::Dav { .. } => false,
                kind => {
                    let user = kind
                        .user()
                        .filter(|_| CalendarProvider::of(kind) == provider);
                    user.is_some_and(|user| account.owns(user))
                }
            });
            (!used).then(|| CalendarMailLogin {
                account_id: account.id.clone(),
                email: account.email.clone(),
                provider,
            })
        };
        Ok(settings.accounts.iter().filter_map(login).collect())
    }

    /// The providers whose page can be signed in to: those this app is registered with.
    /// Memory only.
    pub fn calendar_providers(&self) -> Vec<CalendarProvider> {
        [CalendarProvider::Microsoft, CalendarProvider::Google]
            .into_iter()
            .filter(|provider| self.calendar_client(*provider).is_some())
            .collect()
    }

    /// Whose page opens the calendars at an address or a server typed for another account.
    /// Not only those of `calendar_providers`: with the app registered nowhere, Google's are
    /// opened by an app password (`add_calendar_account`), and Microsoft's, where no password
    /// would do, can only be added by their link. Memory only.
    pub fn calendar_provider_of(&self, address: String) -> Option<CalendarProvider> {
        CalendarProvider::known(&[&address])
    }

    /// Starts a sign-in to an account's calendars on its provider's page, which comes back
    /// to `redirect_uri` (as for `begin_google_sign_in` and `begin_microsoft_sign_in`). A
    /// sign-in of the calendar's own: the mail's stays as it is. `source_id` signs in to that
    /// account again, and `hint` is an address to fill in for another. Memory only: the
    /// browser talks to the provider.
    pub fn begin_calendar_sign_in(
        &self,
        provider: CalendarProvider,
        redirect_uri: String,
        source_id: Option<String>,
        hint: Option<String>,
    ) -> Result<SignInRequest> {
        let client = self
            .calendar_client(provider)
            .ok_or(MiradorError::Unsupported)?;
        let again = match source_id {
            Some(id) => {
                let desk = self.desk()?;
                let source = desk.book.source(&id).ok_or(MiradorError::NotFound)?;
                if CalendarProvider::of(&source.kind) != Some(provider) {
                    return Err(MiradorError::invalid(
                        "That calendar account is not theirs.",
                    ));
                }
                Some((id, source.kind.user().unwrap_or_default().to_string()))
            }
            None => None,
        };
        let user = again.as_ref().map(|(_, user)| user.as_str());
        let hint = user.or(hint.as_deref());
        let (authorization, url) = Authorization::start(client, &redirect_uri, hint)?;
        self.pend(
            url,
            engine::Pending::Calendar(Pending {
                provider,
                again,
                authorization,
            }),
        )
    }

    /// Finishes a sign-in with the address the browser came back to, and adds the account's
    /// calendars: its source's id. Their events come with `sync_calendars`. Network, Keychain
    /// and disk.
    pub fn finish_calendar_sign_in(
        &self,
        request_id: String,
        callback_url: String,
    ) -> Result<String> {
        let is = |pending: &engine::Pending| matches!(pending, engine::Pending::Calendar(_));
        let Some(engine::Pending::Calendar(pending)) = self.take_pending(&request_id, is) else {
            return Err(MiradorError::invalid(
                "That sign-in is over. Please start again.",
            ));
        };
        let client = self
            .calendar_client(pending.provider)
            .ok_or(MiradorError::Unsupported)?;
        let code = pending.authorization.code(client, &callback_url)?;
        let (transport, here) = {
            let mut desk = self.desk()?;
            (desk.transport(), desk.here())
        };
        let ask = |url: &str, form: String| post(&*transport, url, form);
        let tokens = pending
            .authorization
            .exchange(client, &code, &ask)
            .map_err(|t| refused(&failure(t)))?;
        let expected = pending.again.map(|(_, own)| own);
        let same = |user: &str| match &expected {
            Some(own) if !own.eq_ignore_ascii_case(user) => Err(MiradorError::invalid(format!(
                "That was another account, so nothing was changed. Choose {own}."
            ))),
            _ => Ok(()),
        };
        // Who it is that signed in, and where their calendars are.
        type Add = Box<dyn FnOnce(&mut Book) -> (String, Dirty)>;
        let add: Add = match pending.provider {
            CalendarProvider::Microsoft => {
                let account = microsoft_account(transport.clone(), tokens.access.clone(), here)?;
                same(account.emails.first().map_or("", |email| email.as_str()))?;
                Box::new(move |book| book.add_microsoft(&account, None))
            }
            CalendarProvider::Google => {
                let user = tokens.email.clone().unwrap_or_default();
                same(&user)?;
                let auth = Auth::Token(tokens.access.clone());
                let place = book::google_place(transport.clone(), auth, &user);
                let place = place.map_err(|f| refused(&f))?;
                Box::new(move |book| book.add_google(&user, &place))
            }
        };
        let id = self.change_calendars(add)?;
        locked(&self.calendars)
            .access
            .insert(id.clone(), access(&tokens));
        servers::store_calendar_password(&id, &tokens.refresh.unwrap_or_default())?;
        Ok(id)
    }

    /// A new calendar on this device only: its id. `color` is 0xRRGGBB. Disk.
    pub fn add_device_calendar(&self, name: String, color: u32) -> Result<String> {
        self.change_calendars(|book| book.add_here(name.trim(), color))
    }

    /// A calendar by its link (https or webcal), read only: its source's id. Its events come
    /// with `sync_calendars`. Disk.
    pub fn add_calendar_link(&self, link: String, name: String) -> Result<String> {
        let url = dav::feed_address(&link)
            .ok_or_else(|| MiradorError::invalid("That is not a calendar's link."))?;
        self.change_calendars(|book| book.add_link(&url, name.trim()))
    }

    /// Finds the calendars of `account` and adds them: its source's id. Its events come with
    /// `sync_calendars`. `MiradorError::Calendar` says why not; with
    /// `CalendarProblem::Elsewhere`, ask the user before the password goes to that site, then
    /// call this again with it as `server`. A Google account takes an app password: with
    /// `google.com` as `server`, one whose address does not say that it is Google's is looked
    /// for there too. Network, Keychain and disk.
    pub fn add_calendar_account(&self, account: CalendarAccount) -> Result<String> {
        let (user, server) = (account.user.trim(), account.server.trim());
        if user.is_empty() || account.password.is_empty() {
            return Err(MiradorError::invalid("Enter a user name and a password."));
        }
        if server.is_empty() && !user.contains('@') {
            return Err(MiradorError::invalid(
                "Enter the calendar server's address.",
            ));
        }
        // Google has each account's by its address, and no other way to look for them.
        let google = user.contains('@') && dav::of_google(server);
        let (typed, hosts) = match server {
            "" => (user, Vec::new()),
            server if google => (user, vec![server.to_string()]),
            server => (server, Vec::new()),
        };
        let auth = Auth::Password {
            user: user.to_string(),
            password: account.password.clone(),
        };
        let transport = self.desk()?.transport();
        let (address, place) = look(&transport, typed, &hosts, &auth).map_err(|f| refused(&f))?;
        let id = self.change_calendars(|book| book.add_dav(&address, &place, user, user, None))?;
        servers::store_calendar_password(&id, &account.password)?;
        Ok(id)
    }

    /// As `add_calendar_account`, with the sign-in of a mail account
    /// (`calendar_mail_logins`). `server` is an address typed or agreed to, else empty. A
    /// Microsoft account whose sign-in was given for its mail alone answers
    /// `CalendarProblem::SignIn`: its page is next (`begin_calendar_sign_in`). Network,
    /// Keychain and disk.
    pub fn add_mail_account_calendars(&self, account_id: String, server: String) -> Result<String> {
        let account = self.account(&account_id)?;
        if account.is_some_and(|a| a.kind() == AccountKind::Microsoft) {
            return self.use_mail_sign_in(&account_id);
        }
        let (email, user, hosts) = {
            let settings = locked(&self.settings);
            let account = settings.accounts.iter().find(|a| a.id == account_id);
            let account = account.ok_or(MiradorError::NotFound)?;
            let servers = account.servers.as_ref().ok_or(MiradorError::Unsupported)?;
            let mut hosts = vec![servers.imap.host.clone(), servers.smtp.host.clone()];
            hosts.dedup();
            (account.email.clone(), servers.username.clone(), hosts)
        };
        let password = servers::stored_password(&account_id)?;
        let auth = Auth::Password {
            user: user.clone(),
            password: password.ok_or_else(|| refused(&Failure::SignIn))?,
        };
        let typed = match server.trim() {
            "" => email.as_str(),
            server => server,
        };
        let transport = self.desk()?.transport();
        let (address, place) = look(&transport, typed, &hosts, &auth).map_err(|f| refused(&f))?;
        // Signed out meanwhile.
        if self.account(&account_id)?.is_none() {
            return Err(MiradorError::NotFound);
        }
        let id = self.change_calendars(|book| {
            book.add_dav(&address, &place, &user, &email, Some(&account_id))
        })?;
        if dav::by_app_password(&address) {
            self.desk()?.came_with_mail(&account_id)?;
        }
        Ok(id)
    }

    /// Adds the calendars of the Microsoft accounts whose mail is here, each once, with the
    /// sign-in of their mail (`begin_microsoft_sign_in_with_calendars`), and those of a Google
    /// account that was just added with an app password, which opens both. Call it after one
    /// was added or signed in again, and when the calendar is shown; then `sync_calendars`.
    /// With nothing to look for it asks no server. Those it could not reach are looked for the
    /// next time. A Google account from before is only offered. Network, Keychain and disk.
    pub fn bring_mail_calendars(&self) -> Result<MailCalendars> {
        let mut found = MailCalendars::default();
        let microsoft = self
            .calendar_client(CalendarProvider::Microsoft)
            .map(|_| AccountKind::Microsoft);
        let mail: Vec<AccountRef> = {
            let settings = locked(&self.settings);
            let comes = |a: &&AccountRef| by_app_password(a) || Some(a.kind()) == microsoft;
            settings.accounts.iter().filter(comes).cloned().collect()
        };
        for account in mail {
            let (account_id, email) = (account.id.clone(), account.email.clone());
            let google = by_app_password(&account);
            let asked = {
                let mut desk = self.desk()?;
                if desk.came.contains(&account_id) {
                    continue;
                }
                // Added by hand before: they are not to come again once they are removed.
                if desk.has_calendars_of(&account) {
                    desk.came_with_mail(&account_id)?;
                    continue;
                }
                !desk.unasked.contains(&account_id) && (!google || desk.fresh.contains(&account_id))
            };
            if asked {
                let used = match google {
                    true => self.add_mail_account_calendars(account_id.clone(), String::new()),
                    false => self.use_mail_sign_in(&account_id),
                };
                match used {
                    Ok(_) => {
                        found.added.push(email);
                        continue;
                    }
                    Err(MiradorError::NotFound) => continue,
                    Err(MiradorError::Calendar {
                        problem: CalendarProblem::Offline | CalendarProblem::Later,
                    }) => continue,
                    Err(_) => {
                        locked(&self.calendars).unasked.insert(account_id.clone());
                    }
                }
            }
            // Signed out, its mail comes first: that password brings them.
            if google && !matches!(servers::stored_password(&account_id), Ok(Some(_))) {
                continue;
            }
            found.offers.push(CalendarMailLogin {
                account_id,
                email,
                provider: (!google).then_some(CalendarProvider::Microsoft),
            });
        }
        Ok(found)
    }

    /// The calendars of a mail account are not wanted: `bring_mail_calendars` neither adds nor
    /// offers them again. They can still be added (`calendar_mail_logins`). Disk.
    pub fn decline_mail_calendars(&self, account_id: String) -> Result<()> {
        self.desk()?.came_with_mail(&account_id)
    }

    /// Changes the server, the user or the password of an account (`CalendarOrigin::Account`).
    /// An empty password keeps the one there is, where it is for the same server and user, else
    /// `CalendarProblem::NeedsPassword`. At another address its calendars are looked for as for
    /// `add_calendar_account`, `CalendarProblem::Elsewhere` included, and nothing changes when
    /// they are not found. Those that are there too keep their name, colour and events; the
    /// others come and go with `sync_calendars`. Keychain and disk, and Network when it is
    /// another address or user.
    pub fn change_calendar_account(
        &self,
        source_id: String,
        account: CalendarAccount,
    ) -> Result<()> {
        let (kind, waiting, transport) = {
            let mut desk = self.desk()?;
            let source = desk.book.source(&source_id).ok_or(MiradorError::NotFound)?;
            let kind = source.kind.clone();
            (kind, desk.book.has_waiting(&source_id), desk.transport())
        };
        let Kind::Dav {
            address,
            home,
            user: was,
            mail,
        } = kind
        else {
            return Err(MiradorError::Unsupported);
        };
        let (user, server) = (account.user.trim(), account.server.trim());
        if user.is_empty() {
            return Err(MiradorError::invalid("Enter a user name."));
        }
        if server.is_empty() && !user.contains('@') {
            return Err(MiradorError::invalid(
                "Enter the calendar server's address.",
            ));
        }
        let given = Some(account.password).filter(|p| !p.is_empty());
        if server == typed_address(&address) && user == was {
            return match given {
                Some(password) => self.set_calendar_password(source_id, password),
                None => Ok(()),
            };
        }
        let typed = if server.is_empty() { user } else { server };
        let to = dav::addresses(typed, &[]);
        let to = to.first().and_then(|url| host(url.as_str()));
        let same = to.is_some() && (to == host(&address) || to == host(&home));
        if !same && waiting {
            return Err(problem(CalendarProblem::ChangesWait));
        }
        // The password there is, is for that server and that user.
        if given.is_none() && (!same || user != was) {
            return Err(problem(CalendarProblem::NeedsPassword));
        }
        let mail = mail.filter(|_| given.is_none());
        let password = match &given {
            Some(password) => password.clone(),
            None => kept(&source_id, mail.as_deref()).map_err(|f| refused(&f))?,
        };
        let auth = Auth::Password {
            user: user.to_string(),
            password,
        };
        let there = look(&transport, typed, &[], &auth).map_err(|f| refused(&f))?;
        self.move_calendar_account(&source_id, there, user, given.as_deref(), mail.as_deref())
    }

    /// An account whose address is one calendar's (`CalendarSource::one_calendar`) has all of
    /// its calendars from now on: that one stays as it is, and `sync_calendars` brings the
    /// others. Network, Keychain and disk.
    pub fn show_whole_calendar_account(&self, source_id: String) -> Result<()> {
        let (kind, transport) = {
            let mut desk = self.desk()?;
            let source = desk.book.source(&source_id).ok_or(MiradorError::NotFound)?;
            (source.kind.clone(), desk.transport())
        };
        let Kind::Dav {
            home, user, mail, ..
        } = kind
        else {
            return Err(MiradorError::Unsupported);
        };
        let auth = Auth::Password {
            user: user.clone(),
            password: kept(&source_id, mail.as_deref()).map_err(|f| refused(&f))?,
        };
        let none = |_| refused(&Failure::NoCalendars);
        let one = Url::parse(&home).map_err(none)?;
        let place = Dav::new(transport, auth, &one).whole_place(&one);
        let place = place.map_err(|f| refused(&f))?;
        let all = Url::parse(&place.home).map_err(none)?;
        self.move_calendar_account(&source_id, (all, place), &user, None, mail.as_deref())
    }

    /// Signs in to a calendar account with this password from now on. Keychain and disk.
    pub fn set_calendar_password(&self, source_id: String, password: String) -> Result<()> {
        if self.desk()?.book.source(&source_id).is_none() {
            return Err(MiradorError::NotFound);
        }
        servers::store_calendar_password(&source_id, &password)?;
        self.change_calendars(|book| ((), book.own_sign_in(&source_id)))
    }

    /// Takes an account or a link off this device, with its calendars. Nothing is deleted on
    /// its server. Disk and Keychain.
    pub fn remove_calendar_source(&self, source_id: String) -> Result<()> {
        self.change_calendars(|book| ((), book.remove_source(&source_id)))?;
        {
            let mut desk = locked(&self.calendars);
            desk.problems.remove(&source_id);
            desk.access.remove(&source_id);
        }
        servers::forget_calendar_password(&source_id);
        Ok(())
    }

    /// Deletes a calendar kept on this device only, with its events. Disk.
    pub fn delete_device_calendar(&self, calendar_id: String) -> Result<()> {
        self.change_calendars(|book| ((), book.remove_here(&calendar_id)))
    }

    /// Whether a calendar's events show. Disk.
    pub fn show_calendar(&self, calendar_id: String, shown: bool) -> Result<()> {
        self.change_calendars(|book| ((), book.set_shown(&calendar_id, shown)))
    }

    /// The colour a calendar has here (0xRRGGBB), whatever its server says. Disk.
    pub fn set_calendar_color(&self, calendar_id: String, color: u32) -> Result<()> {
        self.change_calendars(|book| ((), book.set_color(&calendar_id, color)))
    }

    /// The name a calendar has here, whatever its server says. Disk.
    pub fn set_calendar_name(&self, calendar_id: String, name: String) -> Result<()> {
        self.change_calendars(|book| ((), book.set_name(&calendar_id, name.trim())))
    }

    /// Sends the changes made here and brings what is new, for one source or all of them, one
    /// after another. What went wrong is on each source (`calendars`), and what a server
    /// would not take in `CalendarList::refused`. Asked while one runs, that one goes once
    /// more and this returns at once. Network, Keychain and disk.
    pub fn sync_calendars(&self, source_id: Option<String>) -> Result<()> {
        let ids: Vec<String> = match source_id {
            Some(id) => vec![id],
            None => {
                let desk = self.desk()?;
                desk.book.sources().iter().map(|s| s.id.clone()).collect()
            }
        };
        ids.iter().try_for_each(|id| self.sync_source(id))
    }

    /// Whether changes made here wait for `sync_calendars` to be sent. Disk the first time.
    pub fn event_changes_wait(&self) -> Result<bool> {
        Ok(!self.desk()?.book.index().waiting.is_empty())
    }

    // --------------------------------------------------------------------- the events in them

    /// The events shown from `from_ms` up to `to_ms`: those of whole days first, then by when
    /// they start. Disk the first time.
    pub fn events(&self, from_ms: i64, to_ms: i64) -> Result<Vec<EventRow>> {
        let own = self.own_addresses();
        let desk = self.desk()?;
        let seen = desk.book.between(at(from_ms)?, at(to_ms)?, &desk.here());
        Ok(rows(&desk, &seen, &own))
    }

    /// The events with every word of `query` in them: those to come first, then the past ones
    /// from the latest, at most `most`. Disk the first time.
    pub fn search_events(&self, query: String, most: u32) -> Result<Vec<EventRow>> {
        let own = self.own_addresses();
        let desk = self.desk()?;
        let seen = desk
            .book
            .search(&query, Timestamp::now(), &desk.here(), most as usize);
        Ok(rows(&desk, &seen, &own))
    }

    /// Everything about an event, or one `occurrence` of its series. `NotFound` once it is
    /// gone. Disk the first time.
    pub fn event(&self, key: EventKey, occurrence: Option<String>) -> Result<EventDetails> {
        let own = self.own_addresses();
        let desk = self.desk()?;
        let seen = desk.seen(&key.into(), unmark(occurrence.as_deref())?.as_ref())?;
        let mine = desk.mine(&seen.key.calendar, &own);
        Ok(details(&desk.book, &seen, &mine, &desk.here()))
    }

    /// The reminders due after `from_ms` and up to `to_ms`, the soonest first, for the app to
    /// hand to the system. Disk the first time.
    pub fn event_reminders(&self, from_ms: i64, to_ms: i64) -> Result<Vec<EventReminder>> {
        let own = self.own_addresses();
        let desk = self.desk()?;
        let due = desk.book.reminders(at(from_ms)?, at(to_ms)?, &desk.here());
        Ok(due
            .iter()
            .map(|(at, seen)| EventReminder {
                at_ms: at.as_millisecond(),
                event: row(&desk.book, seen, &desk.mine(&seen.key.calendar, &own)),
            })
            .collect())
    }

    // ------------------------------------------------------------------------ changing them

    /// The calendar a new event goes in: `chosen` (the last one used), while it takes events,
    /// else the first that does. `None` when none does. Disk the first time.
    pub fn calendar_for_new_event(&self, chosen: Option<String>) -> Result<Option<String>> {
        Ok(self.desk()?.calendar_for_new(chosen.as_deref()))
    }

    /// An empty event for the editor, on the clock here, from `start` to `end`
    /// ("2026-12-27T14:00"; for whole days, `end` is on the last one). Memory only.
    pub fn new_event_draft(&self, start: String, end: String, all_day: bool) -> Result<EventDraft> {
        let here = locked(&self.calendars).here();
        let zone = local_zone(&here);
        let (from, to) = (read_time(&start)?, read_time(&end)?);
        let empty = Draft::new(When::At(from, zone.clone()), When::At(to, zone));
        let mut draft = event_draft(&empty, &here);
        draft.all_day = all_day;
        Ok(draft)
    }

    /// An event, or one `occurrence` of its series, for the editor. Disk the first time.
    pub fn event_draft(&self, key: EventKey, occurrence: Option<String>) -> Result<EventDraft> {
        let desk = self.desk()?;
        let seen = desk.seen(&key.into(), unmark(occurrence.as_deref())?.as_ref())?;
        Ok(event_draft(&seen.at.draft(), &desk.here()))
    }

    /// Adds a new event to a calendar. `sync_calendars` sends it. Disk.
    pub fn add_event(&self, calendar_id: String, draft: EventDraft) -> Result<EventKey> {
        let mut desk = self.desk()?;
        let here = desk.here();
        let (_, now) = draft.read(&here)?;
        let (key, dirty) = desk
            .book
            .add(&calendar_id, &now, &fresh_uid()?, Timestamp::now(), &here)
            .map_err(failed)?;
        desk.keep(&dirty)?;
        Ok((&key).into())
    }

    /// Changes an event as its editor left it. For one of a series ask the user for `scope`:
    /// this one alone (not when its rule was changed, which is the series'), this one and
    /// those after it, or all. `All` for an event that does not repeat. Disk.
    pub fn change_event(
        &self,
        key: EventKey,
        occurrence: Option<String>,
        scope: EventScope,
        draft: EventDraft,
    ) -> Result<()> {
        let key: Key = key.into();
        let id = unmark(occurrence.as_deref())?;
        let (was, now, me) = {
            let desk = self.desk()?;
            let (was, now) = draft.read(&desk.here())?;
            (was, now, desk.book.me(&key.calendar))
        };
        if was == now {
            return Ok(());
        }
        let change = Change::Edit {
            id,
            scope: scope.into(),
            was: Box::new(was),
            now: Box::new(now),
            me,
        };
        self.change_book(&key, change)
    }

    /// Moves an event, all of its series, to another calendar: where it is now. Disk.
    pub fn move_event(&self, key: EventKey, calendar_id: String) -> Result<EventKey> {
        let mut desk = self.desk()?;
        let here = desk.here();
        let (key, dirty) = desk
            .book
            .move_to(&key.into(), &calendar_id, &here)
            .map_err(failed)?;
        desk.keep(&dirty)?;
        Ok((&key).into())
    }

    /// Deletes an event, or as much of its series as `scope` says. Disk.
    pub fn delete_event(
        &self,
        key: EventKey,
        occurrence: Option<String>,
        scope: EventScope,
    ) -> Result<()> {
        let change = Change::Remove {
            id: unmark(occurrence.as_deref())?,
            scope: scope.into(),
        };
        self.change_book(&key.into(), change)
    }

    /// The user's answer to an event they are invited to: for one `occurrence`, or the whole
    /// series with none. The email to send where the calendar's server does not tell the
    /// organizer itself (`EventDetails::server_tells`). Disk.
    pub fn answer_event(
        &self,
        key: EventKey,
        occurrence: Option<String>,
        answer: EventAnswer,
    ) -> Result<Option<EventReply>> {
        let key: Key = key.into();
        let id = unmark(occurrence.as_deref())?;
        let own = self.own_addresses();
        let mine = self.desk()?.mine(&key.calendar, &own);
        let change = Change::Answer {
            id: id.clone(),
            mine: mine.clone(),
            answer: answer.into(),
        };
        self.change_book(&key, change)?;
        let desk = self.desk()?;
        let object = desk
            .book
            .object(&key)
            .ok_or(MiradorError::NotFound)?
            .clone();
        let source = desk.book.source_of(&key.calendar);
        let told = (object.events().next())
            .is_none_or(|event| source.is_some_and(|source| knows(source, event)));
        let here = desk.here();
        drop(desk);
        Ok((!told)
            .then(|| self.reply_to(&object, id.as_ref(), &mine, answer.into(), None, &here))
            .flatten())
    }
}

fn rows(desk: &Desk, seen: &[Seen], own: &[String]) -> Vec<EventRow> {
    // The addresses are the calendar's, which most of a list share.
    let mut mine: HashMap<&str, Vec<String>> = HashMap::new();
    seen.iter()
        .map(|seen| {
            let calendar = seen.key.calendar.as_str();
            let mine = mine
                .entry(calendar)
                .or_insert_with(|| desk.mine(calendar, own));
            row(&desk.book, seen, mine)
        })
        .collect()
}

// ------------------------------------------------------------------ invitations in emails

/// The email that answers an invitation, for the user to look at and send.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventReply {
    pub to: EventPerson,
    /// The event's title, for the subject in the user's language.
    pub title: String,
    pub answer: EventAnswer,
    /// The account to send it from, and which of its addresses was invited.
    pub account_id: Option<String>,
    pub from: String,
    /// The file that says it to the organizer's calendar: attach it as `invite.ics`, of type
    /// `text/calendar`.
    pub file: Vec<u8>,
}

/// What can be done with an invitation's event.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InvitationStand {
    /// No calendar here takes it: offer the system's.
    Elsewhere,
    /// Nothing to do: it was called off, or is somebody's answer.
    Nothing,
    /// It can be put in this calendar.
    Add { calendar_id: String },
    /// It is in a calendar. `newer`: this copy is, and can be taken over
    /// (`update_from_invitation`).
    There { key: EventKey, newer: bool },
    /// The user is asked to come, and said this so far. `key` once it is in a calendar;
    /// `server_tells` when that calendar's server sends the answer.
    Invited {
        key: Option<EventKey>,
        answer: EventAnswer,
        server_tells: bool,
    },
    /// It was called off and is still in the calendar: `remove_called_off`.
    CalledOff { key: EventKey },
}

/// An event of a calendar file in an email.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventInvitation {
    pub uid: String,
    pub title: String,
    pub place: String,
    pub starts_at_ms: i64,
    pub ends_at_ms: i64,
    pub first_day: Option<String>,
    pub last_day: Option<String>,
    pub repeats: bool,
    pub cancelled: bool,
    pub organizer: Option<EventPerson>,
    pub stand: InvitationStand,
}

/// A calendar file of an email.
struct Invite {
    /// Whoever sent it asks the user to come (`METHOD:REQUEST`), rather than only telling
    /// of an event.
    asks: bool,
    /// Somebody's answer (`METHOD:REPLY`, `COUNTER`): no event to keep.
    answers: bool,
    /// All of it is called off (`METHOD:CANCEL`).
    cancels: bool,
    objects: Vec<Object>,
}

impl Invite {
    fn read(bytes: &[u8]) -> Self {
        let method = ics::parse(bytes)
            .ok()
            .and_then(|root| root.text("METHOD"))
            .unwrap_or_default()
            .trim()
            .to_ascii_uppercase();
        Invite {
            asks: method == "REQUEST",
            answers: matches!(
                method.as_str(),
                "REPLY" | "COUNTER" | "DECLINECOUNTER" | "REFRESH"
            ),
            cancels: method == "CANCEL",
            objects: Object::all(bytes).unwrap_or_default(),
        }
    }

    /// The event `uid`, as a calendar keeps it. One with no UID can't be told from others.
    fn object(&self, uid: &str) -> Result<&Object> {
        let found = self
            .objects
            .iter()
            .find(|o| !uid.is_empty() && o.uid() == uid);
        found.ok_or(MiradorError::NotFound)
    }
}

/// `InvitationStand::Invited`, with what an answer needs.
struct Asked {
    key: Option<Key>,
    calendar: String,
    mine: Vec<String>,
    newer: bool,
    told: bool,
}

/// The occurrence an invitation is for, when it is for one of a series alone.
fn apart(object: &Object) -> Option<When> {
    object.events().next().and_then(|event| event.id.clone())
}

fn stand(
    desk: &Desk,
    invite: &Invite,
    object: &Object,
    own: &[String],
    chosen: Option<&str>,
) -> (InvitationStand, Option<Asked>) {
    let (book, here) = (&desk.book, desk.here());
    let takes = |calendar: &str| book.calendar(calendar).is_some_and(|c| c.writable);
    let only = |stand| (stand, None);
    let Some(event) = object.events().next() else {
        return only(InvitationStand::Nothing);
    };
    let called_off = invite.cancels || event.cancelled;
    if object.uid().is_empty() || !book.calendars().iter().any(|c| c.writable) {
        return only(if called_off || invite.answers {
            InvitationStand::Nothing
        } else {
            InvitationStand::Elsewhere
        });
    }
    let there = book.by_uid(object.uid());
    let kept = there.as_ref().and_then(|key| book.object(key));
    if called_off {
        let still = kept.is_some_and(|kept| match &event.id {
            Some(id) => kept.holds(id, &here),
            // Not when it was called off before what the calendar has.
            None => !kept.newer_than(object, &here),
        });
        return only(match there.filter(|key| still && takes(&key.calendar)) {
            Some(key) => InvitationStand::CalledOff { key: (&key).into() },
            None => InvitationStand::Nothing,
        });
    }
    if invite.answers {
        return only(match there {
            Some(key) => InvitationStand::There {
                key: (&key).into(),
                newer: false,
            },
            None => InvitationStand::Nothing,
        });
    }
    let changes = there.as_ref().is_some_and(|key| takes(&key.calendar));
    let newer = changes && kept.is_some_and(|kept| object.newer_than(kept, &here));
    let calendar = match &there {
        Some(key) => Some(key.calendar.clone()),
        None => desk.calendar_for_invited(event, chosen),
    };
    let Some(calendar) = calendar else {
        return only(InvitationStand::Elsewhere);
    };
    let mine = desk.mine(&calendar, own);
    let kept_event = kept
        .filter(|_| !newer)
        .and_then(|k| k.copy_of_event(event, &here));
    let answer = kept_event.unwrap_or(event).my_answer(&mine);
    match (there, answer) {
        (there, Some(answer)) if invite.asks && (changes || there.is_none()) => {
            let told = book.source_of(&calendar).is_some_and(|s| knows(s, event));
            (
                InvitationStand::Invited {
                    key: there.as_ref().map(EventKey::from),
                    answer: answer.into(),
                    server_tells: told,
                },
                Some(Asked {
                    key: there,
                    calendar,
                    mine,
                    newer,
                    told,
                }),
            )
        }
        (Some(key), _) => only(InvitationStand::There {
            key: (&key).into(),
            newer,
        }),
        (None, _) => only(InvitationStand::Add {
            calendar_id: calendar,
        }),
    }
}

impl Engine {
    /// The email that answers `object`, or the occurrence `id` of it. From `account` when
    /// that is the one invited, else from the account that is.
    fn reply_to(
        &self,
        object: &Object,
        id: Option<&When>,
        mine: &[String],
        answer: Answer,
        account: Option<&str>,
        here: &TimeZone,
    ) -> Option<EventReply> {
        let event = object.events().next()?;
        let to = event.organizer.as_ref()?;
        let file = object.reply(id, mine, answer, Timestamp::now(), here)?;
        let invited = mine
            .iter()
            .find(|m| event.guests.iter().any(|g| g.person.is(m)))?;
        let settings = locked(&self.settings);
        let owner = |id: Option<&str>| {
            let mut accounts = settings.accounts.iter();
            let found = accounts.find(|a| a.owns(invited) && id.is_none_or(|id| a.id == id));
            found.map(|a| a.id.clone())
        };
        Some(EventReply {
            to: to.into(),
            title: event.title.trim().to_string(),
            answer: answer.into(),
            account_id: account
                .and_then(|id| owner(Some(id)))
                .or_else(|| owner(None)),
            from: invited.clone(),
            file: file.into_bytes(),
        })
    }
}

#[uniffi::export]
impl Engine {
    /// The events of a calendar file in an email (`file`, its bytes), and what can be done
    /// with each. `chosen` is the calendar new events go in (`calendar_for_new_event`). None
    /// when it is no calendar file. Disk the first time.
    pub fn event_invitations(
        &self,
        file: Vec<u8>,
        chosen: Option<String>,
    ) -> Result<Vec<EventInvitation>> {
        let own = self.own_addresses();
        let invite = Invite::read(&file);
        let desk = self.desk()?;
        let here = desk.here();
        Ok(invite
            .objects
            .iter()
            .filter_map(|object| {
                let event = object.events().next()?;
                let from = object.starts(&here)?;
                let far = SignedDuration::from_hours(24 * 400);
                let first = object
                    .occurrences(from, from.checked_add(far).unwrap_or(from), &here)
                    .into_iter()
                    .next();
                let seen = Seen {
                    key: Key {
                        calendar: String::new(),
                        href: String::new(),
                    },
                    at: first?,
                };
                let shown = row(&desk.book, &seen, &[]);
                Some(EventInvitation {
                    uid: object.uid().to_string(),
                    title: shown.title,
                    place: shown.place,
                    starts_at_ms: shown.starts_at_ms,
                    ends_at_ms: shown.ends_at_ms,
                    first_day: shown.first_day,
                    last_day: shown.last_day,
                    repeats: object.repeats(),
                    cancelled: invite.cancels || event.cancelled,
                    organizer: event.organizer.as_ref().map(EventPerson::from),
                    stand: stand(&desk, &invite, object, &own, chosen.as_deref()).0,
                })
            })
            .collect())
    }

    /// Puts an invitation's event in a calendar (`InvitationStand::Add`). Disk.
    pub fn add_from_invitation(
        &self,
        file: Vec<u8>,
        uid: String,
        calendar_id: String,
    ) -> Result<EventKey> {
        let invite = Invite::read(&file);
        let object = invite.object(&uid)?;
        self.put(&calendar_id, object)
    }

    /// Takes over this newer copy of an event in the calendar (`InvitationStand::There`).
    /// Disk.
    pub fn update_from_invitation(&self, file: Vec<u8>, uid: String, key: EventKey) -> Result<()> {
        let invite = Invite::read(&file);
        let ics = invite.object(&uid)?.write();
        self.change_book(&key.into(), Change::Update { ics })
    }

    /// Takes an event that was called off out of the calendar (`InvitationStand::CalledOff`):
    /// all of it, or the one occurrence that was. Disk.
    pub fn remove_called_off(&self, file: Vec<u8>, uid: String, key: EventKey) -> Result<()> {
        let invite = Invite::read(&file);
        let id = apart(invite.object(&uid)?);
        let scope = if id.is_some() { Scope::One } else { Scope::All };
        self.change_book(&key.into(), Change::Remove { id, scope })
    }

    /// Accept, Maybe or Decline (`InvitationStand::Invited`): in the calendar, and the email
    /// to send the organizer where its server does not tell them. `account_id` is the mail
    /// account the invitation came to. One declined that is in no calendar is not put in one.
    /// Disk.
    pub fn answer_invitation(
        &self,
        file: Vec<u8>,
        uid: String,
        account_id: String,
        chosen: Option<String>,
        answer: EventAnswer,
    ) -> Result<Option<EventReply>> {
        let own = self.own_addresses();
        let invite = Invite::read(&file);
        let object = invite.object(&uid)?;
        let (asked, here) = {
            let desk = self.desk()?;
            let (_, asked) = stand(&desk, &invite, object, &own, chosen.as_deref());
            (asked.ok_or(MiradorError::NotFound)?, desk.here())
        };
        let change = Change::Answer {
            id: apart(object),
            mine: asked.mine.clone(),
            answer: answer.into(),
        };
        let told = asked.told && (asked.key.is_some() || answer != EventAnswer::No);
        match &asked.key {
            Some(key) => {
                if asked.newer {
                    let ics = object.write();
                    self.change_book(key, Change::Update { ics })?;
                }
                self.change_book(key, change)?;
            }
            None if answer == EventAnswer::No => {}
            None => {
                let mut answered = object.clone();
                answered
                    .apply(&change, Timestamp::now(), &here)
                    .map_err(failed)?;
                self.put(&asked.calendar, &answered)?;
            }
        }
        Ok((!told)
            .then(|| {
                let account = Some(account_id.as_str());
                self.reply_to(object, None, &asked.mine, answer.into(), account, &here)
            })
            .flatten())
    }
}

impl Engine {
    fn put(&self, calendar: &str, object: &Object) -> Result<EventKey> {
        let mut desk = self.desk()?;
        let here = desk.here();
        let (key, dirty) = desk
            .book
            .add_object(calendar, object, None, &here)
            .map_err(failed)?;
        desk.keep(&dirty)?;
        Ok((&key).into())
    }
}

#[cfg(test)]
impl Desk {
    /// An empty calendar whose servers are `transport`, on the clock of `zone`.
    fn asking(transport: Arc<dyn Transport>, zone: &str) -> Self {
        Desk {
            opened: true,
            transport: Some(transport),
            zone: time::known(zone),
            ..Desk::default()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use mirador_calendar::fake::{Fake, WORK, Ways};
    use mirador_calendar::fake_graph::{self, FakeGraph};
    use mirador_core::microsoft;
    use mirador_core::settings::Settings;

    use super::*;
    use crate::engine::tests::{engine_over, imap_account};

    /// They all write the one calendar store of the test process.
    static STORED: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// `engine` has no calendars, whatever another test stored, for as long as what this gives
    /// is kept.
    pub(crate) fn without_calendars(engine: &Engine) -> MutexGuard<'static, ()> {
        let alone = locked(&STORED);
        *locked(&engine.calendars) = Desk {
            opened: true,
            ..Desk::default()
        };
        alone
    }

    struct Phone {
        engine: Engine,
        server: Arc<Fake>,
        _alone: MutexGuard<'static, ()>,
    }

    impl std::ops::Deref for Phone {
        type Target = Engine;

        fn deref(&self) -> &Engine {
            &self.engine
        }
    }

    const HOUR: i64 = 3_600_000;

    impl Phone {
        /// In New York, with a mail account `me@example.com`.
        fn new() -> Self {
            let alone = locked(&STORED);
            for id in ["dav-1", "google-1", "microsoft-1"] {
                servers::forget_calendar_password(id);
            }
            let server = Arc::new(Fake::new(Ways::default()));
            let engine = engine_over(Settings {
                accounts: vec![imap_account("ca1e000000000001", "me@example.com")],
                ..Settings::default()
            });
            *locked(&engine.calendars) = Desk::asking(server.clone(), "America/New_York");
            Phone {
                engine,
                server,
                _alone: alone,
            }
        }

        /// With Ann's account, and its events.
        fn signed_in() -> Self {
            let phone = Phone::new();
            let id = phone.add_calendar_account(ann("secret")).unwrap();
            phone.sync_calendars(Some(id)).unwrap();
            phone
        }

        fn work(&self) -> String {
            let chosen = self.calendar_for_new_event(None).unwrap();
            chosen.expect("a calendar that takes events")
        }

        fn sync(&self) {
            self.sync_calendars(None).unwrap();
            for source in self.calendars().unwrap().sources {
                assert_eq!(source.problem, None);
            }
        }

        fn draft(&self, title: &str, start: &str, end: &str) -> EventDraft {
            let draft = self.new_event_draft(start.into(), end.into(), false);
            EventDraft {
                title: title.into(),
                ..draft.unwrap()
            }
        }

        /// The titles and starts of the events from `day` on, for `days` days.
        fn on(&self, day: &str, days: i64) -> Vec<EventRow> {
            let from = ms(&format!("{day}T00:00"));
            self.events(from, from + days * 24 * HOUR).unwrap()
        }

        fn starts(&self, day: &str, days: i64) -> Vec<String> {
            let rows = self.on(day, days);
            rows.iter().map(|r| civil(r.starts_at_ms)).collect()
        }

        /// The only file on the server.
        fn file(&self) -> String {
            let paths = self.server.paths();
            assert_eq!(paths.len(), 1, "{paths:?}");
            // The lines a calendar file folds are put together again.
            self.server.read(&paths[0]).unwrap().replace("\r\n ", "")
        }
    }

    fn new_york() -> TimeZone {
        time::known("America/New_York").unwrap()
    }

    fn ms(at: &str) -> i64 {
        time::moment(read_time(at).unwrap(), &new_york()).as_millisecond()
    }

    fn civil(ms: i64) -> String {
        let at = at(ms).unwrap().to_zoned(new_york());
        at.strftime("%Y-%m-%dT%H:%M").to_string()
    }

    fn ann(password: &str) -> CalendarAccount {
        CalendarAccount {
            server: "cal.example.com".into(),
            user: "ann".into(),
            password: password.into(),
        }
    }

    fn file(uid: &str, lines: &str) -> String {
        format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:test\r\nBEGIN:VEVENT\r\nUID:{uid}\r\n\
DTSTAMP:20270101T000000Z\r\n{lines}END:VEVENT\r\nEND:VCALENDAR\r\n"
        )
    }

    #[test]
    fn a_calendar_on_this_device_is_kept_as_it_was() {
        let phone = Phone::new();
        assert_eq!(phone.calendars().unwrap().sources, []);
        assert_eq!(phone.calendar_for_new_event(None).unwrap(), None);
        let family = phone.add_device_calendar(" Family ".into(), 0x33_66ff);
        let family = family.unwrap();
        let old = phone.add_device_calendar("Old".into(), 0x11_2233).unwrap();
        let mut dinner =
            phone.new_event_draft("2027-01-07T09:00".into(), "2027-01-08T10:00".into(), true);
        let dinner = dinner.as_mut().unwrap();
        dinner.title = "Away".into();
        let key = phone.add_event(family.clone(), dinner.clone()).unwrap();
        phone.add_event(old.clone(), dinner.clone()).unwrap();
        phone.delete_device_calendar(old).unwrap();
        phone.show_calendar(family.clone(), false).unwrap();
        assert_eq!(phone.on("2027-01-07", 1), []);
        phone.show_calendar(family.clone(), true).unwrap();
        phone.set_calendar_color(family.clone(), 0xff_0000).unwrap();
        phone
            .set_calendar_name(family.clone(), "Home".into())
            .unwrap();

        // As the next start finds it.
        *locked(&phone.calendars) = Desk {
            zone: Some(new_york()),
            ..Desk::default()
        };
        let list = phone.calendars().unwrap();
        assert_eq!(list.sources.len(), 1);
        assert_eq!(list.sources[0].origin, CalendarOrigin::Device);
        let [home] = list.calendars.as_slice() else {
            panic!("{list:?}")
        };
        assert_eq!((home.name.as_str(), home.color), ("Home", 0xff_0000));
        assert!(home.writable && home.shown);
        let rows = phone.on("2027-01-07", 1);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, key);
        assert_eq!(rows[0].title, "Away");
        assert_eq!(rows[0].first_day.as_deref(), Some("2027-01-07"));
        assert_eq!(rows[0].last_day.as_deref(), Some("2027-01-08"));
        assert_eq!(rows[0].occurrence, None);
        assert_eq!(phone.search_events("awa".into(), 10).unwrap().len(), 1);
        assert_eq!(phone.search_events("dinner".into(), 10).unwrap(), []);
        assert!(!phone.event_changes_wait().unwrap(), "nobody to send it to");
    }

    #[test]
    fn an_account_is_added_once_its_password_is_right() {
        let phone = Phone::new();
        let missing = phone.add_calendar_account(ann(""));
        assert!(matches!(missing, Err(MiradorError::Invalid { .. })));
        let nowhere = phone.add_calendar_account(CalendarAccount {
            server: String::new(),
            ..ann("secret")
        });
        assert!(matches!(nowhere, Err(MiradorError::Invalid { .. })));
        assert_eq!(phone.server.asked(), [] as [String; 0]);
        let wrong = phone.add_calendar_account(ann("wrong")).unwrap_err();
        assert!(matches!(
            wrong,
            MiradorError::Calendar {
                problem: CalendarProblem::SignIn
            }
        ));
        assert_eq!(phone.calendars().unwrap().sources, []);

        let id = phone.add_calendar_account(ann("secret")).unwrap();
        phone.sync_calendars(None).unwrap();
        let list = phone.calendars().unwrap();
        assert!(list.updated_ms.is_some());
        let source = &list.sources[0];
        assert_eq!(
            (source.name.as_str(), source.problem.clone()),
            ("ann", None)
        );
        assert!(source.sends_invitations);
        let names: Vec<_> = list
            .calendars
            .iter()
            .map(|c| (c.name.as_str(), c.writable))
            .collect();
        assert_eq!(names, [("Work & play", true), ("shared", false)]);

        // Its password changes on the server, and then here.
        phone.server.state.lock().unwrap().password = "new".into();
        phone.sync_calendars(None).unwrap();
        let problem = |phone: &Phone| phone.calendars().unwrap().sources[0].problem.clone();
        assert_eq!(problem(&phone), Some(CalendarProblem::SignIn));
        phone
            .set_calendar_password(id.clone(), "new".into())
            .unwrap();
        phone.sync();

        phone.remove_calendar_source(id.clone()).unwrap();
        let list = phone.calendars().unwrap();
        assert!(list.sources.is_empty() && list.calendars.is_empty());
        assert_eq!(servers::stored_calendar_password(&id).unwrap(), None);
    }

    #[test]
    fn a_mail_accounts_password_opens_its_calendars_and_is_not_kept_twice() {
        let phone = Phone::new();
        {
            let mut settings = locked(&phone.settings);
            settings.accounts[0].servers.as_mut().unwrap().username = "ann".into();
            let mut google = imap_account("ca1e000000000002", "me@gmail.com");
            google.servers = None;
            settings.accounts.push(google);
        }
        let logins = phone.calendar_mail_logins().unwrap();
        let logins: Vec<_> = logins
            .iter()
            .map(|l| (l.email.as_str(), l.provider))
            .collect();
        // Google's has a sign-in of the calendar's own.
        let google = ("me@gmail.com", Some(CalendarProvider::Google));
        assert_eq!(logins, [("me@example.com", None), google]);
        let none = phone.add_mail_account_calendars("ca1e000000000001".into(), String::new());
        assert!(matches!(
            none.unwrap_err(),
            MiradorError::Calendar {
                problem: CalendarProblem::SignIn
            }
        ));
        servers::store_password("ca1e000000000001", "secret").unwrap();
        let id = phone
            .add_mail_account_calendars("ca1e000000000001".into(), String::new())
            .unwrap();
        phone.sync();
        let source = &phone.calendars().unwrap().sources[0];
        assert_eq!(source.name, "me@example.com");
        assert!(matches!(
            &source.origin,
            CalendarOrigin::Account { mail_account_id: Some(mail), .. } if mail == "ca1e000000000001"
        ));
        assert_eq!(servers::stored_calendar_password(&id).unwrap(), None);
        assert_eq!(phone.calendar_mail_logins().unwrap().len(), 1);
        servers::forget_password("ca1e000000000001");
        phone.sync_calendars(None).unwrap();
        let source = &phone.calendars().unwrap().sources[0];
        assert_eq!(source.problem, Some(CalendarProblem::SignIn));
        phone.set_calendar_password(id, "secret".into()).unwrap();
        phone.sync();
    }

    const GMAIL: &str = "ca1e000000000009";

    impl Phone {
        /// With Google's server, which takes Ann's app password, and her mail there. The
        /// password came with it from a computer.
        fn with_gmail() -> Self {
            let phone = Phone::new();
            {
                let mut google = locked(&phone.server.state);
                google.user = "ann@work.example".into();
                google.password = "abcdefghijklmnop".into();
            }
            let mut account = imap_account(GMAIL, "ann@work.example");
            account.servers = Some(servers::Servers::gmail("ann@work.example"));
            locked(&phone.settings).accounts = vec![account];
            servers::store_password(GMAIL, "abcd efgh ijkl mnop").unwrap();
            phone
        }

        fn gmail_took_password(&self) {
            let account = locked(&self.settings).accounts[0].clone();
            self.mail_took_password(&account);
        }

        /// The addresses whose calendars came with their mail, and those offered.
        fn brought(&self) -> (Vec<String>, Vec<String>) {
            let found = self.bring_mail_calendars().unwrap();
            assert!(found.offers.iter().all(|offer| offer.provider.is_none()));
            let offers = found.offers.into_iter().map(|offer| offer.email);
            (found.added, offers.collect())
        }
    }

    #[test]
    fn a_google_account_is_added_with_an_app_password_whatever_its_address() {
        let phone = Phone::with_gmail();
        let google = |server: &str, password: &str| {
            phone.add_calendar_account(CalendarAccount {
                server: server.into(),
                user: "ann@work.example".into(),
                password: password.into(),
            })
        };
        let refused = google("google.com", "my own password").unwrap_err();
        assert!(matches!(
            refused,
            MiradorError::Calendar {
                problem: CalendarProblem::SignIn
            }
        ));
        // Refused there, it is not tried anywhere else.
        let asked = phone.server.asked();
        let own = |asked: &String| asked.ends_with("/calendar/dav/ann@work.example/user");
        assert!(!asked.is_empty() && asked.iter().all(own), "{asked:?}");

        let id = google("google.com", "abcd efgh ijkl mnop").unwrap();
        phone.sync();
        let source = &phone.calendars().unwrap().sources[0];
        assert!(source.sends_invitations);
        assert!(matches!(
            &source.origin,
            CalendarOrigin::Account { mail_account_id: None, address, .. }
                if address == "https://www.google.com/calendar/dav/ann@work.example/user"
        ));
        // Its mail has nothing more to offer.
        assert!(phone.calendar_mail_logins().unwrap().is_empty());
        assert_eq!(phone.brought(), (vec![], vec![]));
        phone.remove_calendar_source(id).unwrap();
        servers::forget_password(GMAIL);
    }

    #[test]
    fn a_google_accounts_calendars_come_with_its_mail_once_and_go_with_it() {
        let phone = Phone::with_gmail();
        let ann = || vec!["ann@work.example".to_string()];
        // One from before is only offered, and nothing is asked of Google.
        assert_eq!(phone.brought(), (vec![], ann()));
        assert!(phone.server.asked().is_empty());
        let logins = phone.calendar_mail_logins().unwrap();
        assert_eq!((logins.len(), logins[0].provider), (1, None));
        // Without its password there is nothing to offer yet.
        servers::forget_password(GMAIL);
        assert_eq!(phone.brought(), (vec![], vec![]));

        // It is signed in to: they come, and are looked for again when Google is out of reach.
        servers::store_password(GMAIL, "abcdefghijklmnop").unwrap();
        phone.gmail_took_password();
        locked(&phone.server.state).offline = true;
        assert_eq!(phone.brought(), (vec![], vec![]));
        locked(&phone.server.state).offline = false;
        assert_eq!(phone.brought(), (ann(), vec![]));
        phone.sync();
        let source = phone.calendars().unwrap().sources[0].clone();
        assert!(matches!(
            &source.origin,
            CalendarOrigin::Account { mail_account_id: Some(mail), .. } if mail == GMAIL
        ));
        assert_eq!(phone.brought(), (vec![], vec![]));

        // Removed here, they do not come back by themselves.
        phone.remove_calendar_source(source.id).unwrap();
        phone.gmail_took_password();
        assert_eq!(phone.brought(), (vec![], vec![]));
        assert_eq!(phone.calendar_mail_logins().unwrap().len(), 1);
        phone
            .add_mail_account_calendars(GMAIL.into(), String::new())
            .unwrap();
        phone.mail_gone(GMAIL);
        assert!(phone.calendars().unwrap().sources.is_empty());
        servers::forget_password(GMAIL);
    }

    #[test]
    fn google_calendars_that_a_password_does_not_open_are_offered() {
        let phone = Phone::with_gmail();
        phone.gmail_took_password();
        locked(&phone.server.state).password = "another".into();
        let ann = vec!["ann@work.example".to_string()];
        assert_eq!(phone.brought(), (vec![], ann.clone()));
        phone.server.asked();
        // Not asked again by itself, until its mail is signed in to again.
        assert_eq!(phone.brought(), (vec![], ann.clone()));
        assert!(phone.server.asked().is_empty());
        locked(&phone.server.state).password = "abcdefghijklmnop".into();
        phone.gmail_took_password();
        assert_eq!(phone.brought(), (ann, vec![]));
        phone.mail_gone(GMAIL);

        locked(&phone.settings).accounts[0].id = "ca1e000000000008".into();
        servers::store_password("ca1e000000000008", "abcdefghijklmnop").unwrap();
        assert_eq!(phone.brought().1.len(), 1);
        phone
            .decline_mail_calendars("ca1e000000000008".into())
            .unwrap();
        assert_eq!(phone.brought(), (vec![], vec![]));
        servers::forget_password("ca1e000000000008");
        servers::forget_password(GMAIL);
    }

    #[test]
    fn an_event_is_made_changed_and_deleted_on_the_server() {
        let phone = Phone::signed_in();
        let mut lunch = phone.draft("Lunch", "2027-01-07T12:00", "2027-01-07T13:00");
        lunch.place = "Café".into();
        lunch.reminders = vec![15, 0, 15];
        let key = phone.add_event(phone.work(), lunch).unwrap();
        assert!(phone.event_changes_wait().unwrap());
        assert!(phone.on("2027-01-07", 1)[0].waits);
        assert!(phone.server.paths().is_empty());
        phone.sync();
        assert!(!phone.event_changes_wait().unwrap());
        assert!(!phone.on("2027-01-07", 1)[0].waits);
        let kept = phone.file();
        assert!(
            kept.contains("DTSTART;TZID=America/New_York:20270107T120000"),
            "{kept}"
        );

        let details = phone.event(key.clone(), None).unwrap();
        assert_eq!(details.reminders, [0, 15]);
        assert_eq!((details.zone, details.organizer), (None, None));
        let mut edit = phone.event_draft(key.clone(), None).unwrap();
        assert_eq!(edit.start, "2027-01-07T12:00");
        // Nothing changed: nothing is sent.
        phone
            .change_event(key.clone(), None, EventScope::All, edit.clone())
            .unwrap();
        assert!(!phone.event_changes_wait().unwrap());
        edit = event_draft_starting(edit, "2027-01-08T12:30".into()).unwrap();
        assert_eq!(edit.end, "2027-01-08T13:30");
        edit.title = "Long lunch".into();
        phone
            .change_event(key.clone(), None, EventScope::All, edit)
            .unwrap();
        phone.sync();
        let kept = phone.file();
        assert!(kept.contains("SUMMARY:Long lunch"), "{kept}");
        assert!(kept.contains("20270108T123000"), "{kept}");
        assert_eq!(phone.starts("2027-01-07", 7), ["2027-01-08T12:30"]);

        phone
            .delete_event(key.clone(), None, EventScope::All)
            .unwrap();
        let gone = phone.event(key, None);
        assert!(matches!(gone, Err(MiradorError::NotFound)));
        phone.sync();
        assert!(phone.server.paths().is_empty());
    }

    #[test]
    fn a_change_made_offline_waits_and_one_refused_is_taken_back() {
        let phone = Phone::signed_in();
        phone.server.state.lock().unwrap().offline = true;
        let lunch = phone.draft("Lunch", "2027-01-07T12:00", "2027-01-07T13:00");
        phone.add_event(phone.work(), lunch.clone()).unwrap();
        phone.sync_calendars(None).unwrap();
        let source = &phone.calendars().unwrap().sources[0];
        assert_eq!(source.problem, Some(CalendarProblem::Offline));
        assert!(phone.on("2027-01-07", 1)[0].waits);
        phone.server.state.lock().unwrap().offline = false;
        phone.sync();
        assert_eq!(phone.server.paths().len(), 1);

        phone.server.state.lock().unwrap().refuse = Some(403);
        let dinner = EventDraft {
            title: "Dinner".into(),
            ..lunch
        };
        phone.add_event(phone.work(), dinner).unwrap();
        assert_eq!(phone.on("2027-01-07", 1).len(), 2);
        phone.sync();
        assert_eq!(phone.on("2027-01-07", 1).len(), 1);
        let refused = phone.calendars().unwrap().refused;
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].title, "Dinner");
        assert!(matches!(
            refused[0].problem,
            CalendarProblem::Refused { .. }
        ));
        phone.seen_refused_event_changes();
        assert_eq!(phone.calendars().unwrap().refused, []);
    }

    #[test]
    fn a_series_changes_one_time_those_after_it_or_all() {
        let phone = Phone::signed_in();
        let mut class = phone.draft("Class", "2027-01-07T18:00", "2027-01-07T19:00");
        let weekly = event_rule_choices("2027-01-07".into()).unwrap()[2].clone();
        assert_eq!(weekly.frequency, RuleFrequency::Weekly);
        class.rule = Some(EventRule {
            until: Some("2027-02-04".into()),
            ..weekly
        });
        let key = phone.add_event(phone.work(), class).unwrap();
        let all = [
            "2027-01-07T18:00",
            "2027-01-14T18:00",
            "2027-01-21T18:00",
            "2027-01-28T18:00",
            "2027-02-04T18:00",
        ];
        assert_eq!(phone.starts("2027-01-01", 60), all);
        phone.sync();
        assert!(phone.file().contains("UNTIL=20270205T045959Z"));

        // One alone.
        let second = phone.on("2027-01-14", 1).remove(0);
        let details = phone.event(key.clone(), second.occurrence.clone()).unwrap();
        let rule = details.rule.unwrap();
        assert_eq!(rule.until.as_deref(), Some("2027-02-04"));
        assert!(!rule.custom);
        let edit = phone.event_draft(key.clone(), second.occurrence.clone());
        let edit = event_draft_starting(edit.unwrap(), "2027-01-15T18:30".into()).unwrap();
        phone
            .change_event(
                key.clone(),
                second.occurrence.clone(),
                EventScope::One,
                edit,
            )
            .unwrap();
        assert_eq!(phone.starts("2027-01-08", 13), ["2027-01-15T18:30"]);
        let moved = phone.on("2027-01-15", 1).remove(0);
        let found = phone.event(key.clone(), moved.occurrence).unwrap();
        assert_eq!(civil(found.row.starts_at_ms), "2027-01-15T18:30");

        // One and those after it, which become a series of their own.
        let fourth = phone.on("2027-01-28", 1).remove(0);
        let mut edit = phone
            .event_draft(key.clone(), fourth.occurrence.clone())
            .unwrap();
        edit.title = "Class, upstairs".into();
        phone
            .change_event(key.clone(), fourth.occurrence, EventScope::Following, edit)
            .unwrap();
        phone.sync();
        assert_eq!(phone.server.paths().len(), 2);
        let rows = phone.on("2027-01-01", 60);
        let titles: Vec<_> = rows.iter().map(|r| r.title.as_str()).collect();
        assert_eq!(
            titles,
            [
                "Class",
                "Class",
                "Class",
                "Class, upstairs",
                "Class, upstairs"
            ]
        );

        // Deleted: one, then the rest of the first series.
        let third = phone.on("2027-01-21", 1).remove(0);
        phone
            .delete_event(key.clone(), third.occurrence, EventScope::One)
            .unwrap();
        assert_eq!(phone.on("2027-01-01", 60).len(), 4);
        phone.delete_event(key, None, EventScope::All).unwrap();
        phone.sync();
        let left = ["2027-01-28T18:00", "2027-02-04T18:00"];
        assert_eq!(phone.starts("2027-01-01", 60), left);
        assert_eq!(phone.server.paths().len(), 1);
    }

    #[test]
    fn an_event_moves_to_another_calendar() {
        let phone = Phone::signed_in();
        let home = phone.add_device_calendar("Home".into(), 0x33_66ff).unwrap();
        let lunch = phone.draft("Lunch", "2027-01-07T12:00", "2027-01-07T13:00");
        let chosen = phone.calendar_for_new_event(Some(home.clone())).unwrap();
        assert_eq!(chosen.as_ref(), Some(&home));
        let key = phone.add_event(home.clone(), lunch).unwrap();
        let list = phone.calendars().unwrap();
        let work = list.calendars.iter().find(|c| c.name == "Work & play");
        let moved = phone.move_event(key, work.unwrap().id.clone()).unwrap();
        phone.sync();
        assert!(phone.file().contains("SUMMARY:Lunch"));
        let back = phone.move_event(moved, home.clone()).unwrap();
        assert_eq!(back.calendar_id, home);
        phone.sync();
        assert!(phone.server.paths().is_empty());
        assert_eq!(phone.on("2027-01-07", 1).len(), 1);
    }

    #[test]
    fn what_the_editor_does_not_touch_stays_to_the_letter() {
        let phone = Phone::signed_in();
        let odd = "SUMMARY: Flight \r\nDTSTART;TZID=Europe/Paris:20270107T100000\r\n\
DTEND;TZID=Asia/Tokyo:20270108T060000\r\nRRULE:FREQ=MONTHLY;BYDAY=TH;BYSETPOS=1;UNTIL=20271231T225959Z\r\n";
        phone
            .server
            .write(&format!("{WORK}odd.ics"), &file("odd", odd));
        phone.sync();
        let row = phone.on("2027-01-07", 1).remove(0);
        assert_eq!(row.title, "Flight");
        let details = phone
            .event(row.key.clone(), row.occurrence.clone())
            .unwrap();
        assert_eq!(details.zone.as_deref(), Some("Europe/Paris"));
        let rule = details.rule.unwrap();
        assert!(rule.custom, "{rule:?}");
        assert_eq!(rule.until.as_deref(), Some("2027-12-31"));
        let mut edit = phone
            .event_draft(row.key.clone(), row.occurrence.clone())
            .unwrap();
        assert_eq!(
            (edit.start.as_str(), edit.end.as_str()),
            ("2027-01-07T10:00", "2027-01-08T06:00")
        );
        assert_eq!(edit.end_zone.as_deref(), Some("Asia/Tokyo"));
        assert!(!event_ends_before_start(edit.clone()));
        let (was, now) = edit.read(&new_york()).unwrap();
        assert_eq!(was, now);
        edit.notes = "Gate 4".into();
        phone
            .change_event(row.key.clone(), row.occurrence, EventScope::All, edit)
            .unwrap();
        phone.sync();
        let kept = phone.file();
        for line in odd.lines().chain(["DESCRIPTION:Gate 4"]) {
            assert!(kept.contains(line), "{line} in {kept}");
        }
    }

    #[test]
    fn a_time_in_utc_is_edited_on_the_clock_here() {
        let phone = Phone::signed_in();
        let lines = "SUMMARY:Call\r\nDTSTART:20270107T190000Z\r\nDTEND:20270107T193000Z\r\n";
        phone
            .server
            .write(&format!("{WORK}call.ics"), &file("call", lines));
        phone.sync();
        let key = phone.on("2027-01-07", 1).remove(0).key;
        let mut edit = phone.event_draft(key.clone(), None).unwrap();
        assert_eq!(edit.start, "2027-01-07T14:00");
        assert_eq!(edit.zone.as_deref(), Some("America/New_York"));
        edit.end = "2027-01-07T13:00".into();
        assert!(event_ends_before_start(edit.clone()));
        let backwards = phone.change_event(key.clone(), None, EventScope::All, edit.clone());
        assert!(matches!(backwards, Err(MiradorError::Invalid { .. })));
        // Whole days: from its first to its last.
        edit.all_day = true;
        edit.end = "2027-01-08T13:00".into();
        phone
            .change_event(key.clone(), None, EventScope::All, edit)
            .unwrap();
        phone.sync();
        let kept = phone.file();
        assert!(kept.contains("DTSTART;VALUE=DATE:20270107"), "{kept}");
        assert!(kept.contains("DTEND;VALUE=DATE:20270109"), "{kept}");
        let edit = phone.event_draft(key, None).unwrap();
        assert!(edit.all_day);
        assert_eq!(&edit.end[..10], "2027-01-08");
    }

    #[test]
    fn a_reminder_is_due_before_its_event_and_not_when_that_does_not_show() {
        let phone = Phone::signed_in();
        let mut lunch = phone.draft("Lunch", "2027-01-07T12:00", "2027-01-07T13:00");
        lunch.reminders = vec![15];
        phone.add_event(phone.work(), lunch).unwrap();
        let due = || {
            let all = phone.event_reminders(ms("2027-01-01T00:00"), ms("2027-02-01T00:00"));
            all.unwrap()
        };
        let all = due();
        assert_eq!(all.len(), 1);
        assert_eq!(civil(all[0].at_ms), "2027-01-07T11:45");
        assert_eq!(all[0].event.title, "Lunch");
        phone.show_calendar(phone.work(), false).unwrap();
        assert_eq!(due(), []);
    }

    #[test]
    fn a_rule_follows_its_events_start_and_keeps_a_day() {
        let choices = event_rule_choices("2027-01-29".into()).unwrap();
        // The fifth Friday is only the last one.
        let nth: Vec<_> = choices
            .iter()
            .filter(|r| r.frequency == RuleFrequency::Monthly)
            .flat_map(|r| r.weekdays.iter().map(|d| (d.weekday, d.which)))
            .collect();
        assert_eq!(nth, [(5, -1)]);
        assert!(choices.iter().all(|r| !r.custom));

        let weekly = event_rule_choices("2027-01-07".into()).unwrap()[2].clone();
        let start = || String::from("2027-01-07T12:00");
        let both = event_rule_toggling(weekly.clone(), 1, start()).unwrap();
        let days = |r: &EventRule| r.weekdays.iter().map(|d| d.weekday).collect::<Vec<_>>();
        assert_eq!(days(&both), [1, 4]);
        let one = event_rule_toggling(both.clone(), 4, start()).unwrap();
        assert_eq!(days(&one), [1]);
        assert_eq!(days(&event_rule_toggling(one, 1, start()).unwrap()), [1]);
        assert!(event_rule_toggling(weekly, 8, start()).is_err());

        // Thursday's class moved to Friday: the Monday one goes along, a day later too.
        let phone = Phone::new();
        let mut class = phone.draft("Class", "2027-01-07T12:00", "2027-01-07T13:00");
        class.rule = Some(both);
        let class = event_draft_starting(class, "2027-01-08T12:00".into()).unwrap();
        assert_eq!(days(class.rule.as_ref().unwrap()), [2, 5]);
    }

    // ----------------------------------------------- From the computer it is set up from

    const APP: &str = "11111111-2222-3333-4444-555555555555";

    fn dav(user: &str, password: Option<CalendarPassword>) -> CalendarSignIn {
        CalendarSignIn::Dav {
            name: "Home".into(),
            address: "https://cal.example.com/".into(),
            home: format!("https://cal.example.com{}", mirador_calendar::fake::HOME),
            user: user.into(),
            emails: vec!["ann@example.com".into()],
            invites: true,
            password,
        }
    }

    fn own(password: &str) -> Option<CalendarPassword> {
        Some(CalendarPassword::Own(password.into()))
    }

    fn calendars(all: Vec<CalendarSignIn>) -> SignIns {
        SignIns {
            calendars: all,
            ..SignIns::default()
        }
    }

    impl Phone {
        fn given(&self, given: SignIns) -> PhoneCalendars {
            let settings = locked(&self.settings).clone();
            self.keep_phone_calendars(&settings, given)
        }

        fn problem(&self, source: &str) -> Option<CalendarProblem> {
            let sources = self.calendars().unwrap().sources;
            let source = sources.into_iter().find(|s| s.id == source);
            source.expect("it is here").problem
        }
    }

    #[test]
    fn a_computers_calendar_account_syncs_at_once_and_looks_as_it_did_there() {
        let phone = Phone::new();
        let lunch = "SUMMARY:Lunch\r\nDTSTART:20270106T170000Z\r\nDTEND:20270106T180000Z\r\n";
        phone
            .server
            .write(&format!("{WORK}a.ics"), &file("a", lunch));
        let look = |url: &str, name: Option<&str>, hidden: bool| CalendarLook {
            url: url.into(),
            name: name.map(str::to_string),
            color: name.map(|_| 0x12_34_56),
            hidden,
        };
        let work = format!("https://cal.example.com{WORK}");
        let link = "https://rota.example.com/team.ics";
        let given = SignIns {
            calendars: vec![
                dav("ann", own("secret")),
                CalendarSignIn::Link {
                    name: "Rota".into(),
                    url: link.into(),
                },
            ],
            looks: vec![look(&work, Some("Desk"), false), look(link, None, true)],
            ..SignIns::default()
        };
        let kept = phone.given(given.clone());
        assert_eq!((kept.added.len(), kept.signed_out.len()), (2, 0));
        // The link's calendar is there before anything is asked of its server.
        let shown = |url: &str| {
            let desk = locked(&phone.engine.calendars);
            let calendar = desk.book.calendars().iter().find(|c| c.url == url).cloned();
            calendar.map(|c| (c.name, c.color, c.shown))
        };
        let (name, _, on) = shown(link).unwrap();
        assert_eq!((name.as_str(), on), ("Rota", false));
        assert_eq!(shown(&work), None);

        phone.sync_calendars(Some(kept.added[0].clone())).unwrap();
        assert_eq!(phone.problem(&kept.added[0]), None);
        assert_eq!(shown(&work), Some(("Desk".into(), 0x12_34_56, true)));
        assert!(locked(&phone.engine.calendars).looks.is_empty());

        // Changed here since, and scanned again: what is here stays as it is.
        let id = {
            let desk = locked(&phone.engine.calendars);
            let mut all = desk.book.calendars().iter();
            all.find(|c| c.url == work).unwrap().id.clone()
        };
        phone.set_calendar_name(id, "Mine".into()).unwrap();
        let again = phone.given(given);
        assert!(again.added.is_empty() && again.signed_out.is_empty());
        phone.sync_calendars(Some(kept.added[0].clone())).unwrap();
        assert_eq!(shown(&work).unwrap().0, "Mine");
        assert!(locked(&phone.engine.calendars).looks.is_empty());
    }

    #[test]
    fn a_calendar_that_comes_without_a_sign_in_says_so_and_takes_one_here() {
        let phone = Phone::new();
        let kept = phone.given(calendars(vec![dav("ann", None)]));
        assert_eq!((kept.added.len(), kept.signed_out.len()), (0, 1));
        let id = &kept.signed_out[0];
        assert_eq!(phone.problem(id), Some(CalendarProblem::SignIn));
        phone.sync_calendars(Some(id.clone())).unwrap();
        assert_eq!(phone.problem(id), Some(CalendarProblem::SignIn));
        let password = "secret".to_string();
        phone.set_calendar_password(id.clone(), password).unwrap();
        phone.sync_calendars(Some(id.clone())).unwrap();
        assert_eq!(phone.problem(id), None);
    }

    #[test]
    fn a_calendar_uses_the_password_of_the_mail_account_that_came_with_it() {
        let phone = Phone::new();
        servers::store_password("ca1e000000000001", "secret").unwrap();
        let of = |email: &str| Some(CalendarPassword::OfMail(email.into()));
        let stranger = dav("ann", of("nobody@example.com"));
        assert!(phone.given(calendars(vec![stranger])).added.is_empty());
        let kept = phone.given(calendars(vec![dav("ann", of("Me@example.com"))]));
        phone.sync_calendars(Some(kept.added[0].clone())).unwrap();
        assert_eq!(phone.problem(&kept.added[0]), None);
        assert!(!phone.work().is_empty());
        servers::forget_password("ca1e000000000001");
    }

    #[test]
    fn microsofts_come_signed_in_to_the_same_app_and_googles_to_sign_in_again() {
        let mut phone = Phone::new();
        phone.engine.microsoft = microsoft::Config::new(APP);
        let outlook = |client: &str| CalendarSignIn::Microsoft {
            emails: vec!["ann@outlook.com".into()],
            client: client.into(),
            refresh: Some("refresh".into()),
        };
        let google = |home: &str| CalendarSignIn::Google {
            user: "ann@gmail.com".into(),
            home: home.into(),
        };
        let home = "https://apidata.googleusercontent.com/caldav/v2/ann%40gmail.com/user";
        let others = vec![
            outlook(&APP.replace('1', "2")),
            google("https://evil.example/"),
        ];
        let none = phone.given(calendars(others));
        assert!(none.added.is_empty() && none.signed_out.is_empty());

        let kept = phone.given(calendars(vec![outlook(APP), google(home)]));
        assert_eq!((kept.added.len(), kept.signed_out.len()), (1, 1));
        let refresh = servers::stored_calendar_password(&kept.added[0]).unwrap();
        assert_eq!(refresh.as_deref(), Some("refresh"));
        let problem = phone.problem(&kept.signed_out[0]);
        assert_eq!(problem, Some(CalendarProblem::SignIn));
        assert!(kept.no_way_in.is_empty());

        // A computer that has the same says the same of them (its `calendar::phone`).
        let marks = phone.calendar_marks();
        for mark in ["5D4VkPrFwuV8DuMgJENC6A", "MxouuPEPg1WNJsPmZmSTIg"] {
            assert!(marks.iter().any(|m| m == mark), "{marks:?}");
        }

        // An app Google does not know could never sign in to it.
        phone.engine.google = None;
        let id = kept.signed_out[0].clone();
        phone.remove_calendar_source(id).unwrap();
        let kept = phone.given(calendars(vec![google(home)]));
        assert_eq!(kept.no_way_in, ["ann@gmail.com"]);
        assert!(kept.added.is_empty() && kept.signed_out.is_empty());
    }

    // ------------------------------------------------------- Microsoft 365 and Google

    /// Microsoft's or Google's sign-in, before the server with the calendars.
    struct Provided {
        calendars: Arc<dyn Transport>,
        /// The access token it gives, for `lasts` seconds.
        token: &'static str,
        lasts: u32,
        email: std::sync::Mutex<&'static str>,
        /// Each form it was sent.
        forms: std::sync::Mutex<Vec<HashMap<String, String>>>,
        /// The sign-in was taken back.
        ended: std::sync::atomic::AtomicBool,
    }

    impl Transport for Provided {
        fn send(&self, request: &Request) -> std::result::Result<Response, String> {
            let url = Url::parse(&request.url).unwrap();
            let host = url.host_str().unwrap();
            if !matches!(host, "login.microsoftonline.com" | "oauth2.googleapis.com") {
                return self.calendars.send(request);
            }
            // The form as an address' query, to read it.
            let form = format!("https://form/?{}", request.body.as_deref().unwrap());
            let form = asked(&form);
            let mut forms = locked(&self.forms);
            forms.push(form);
            let ended = self.ended.load(std::sync::atomic::Ordering::Relaxed);
            // {"email":"ann@example.com"} and {"email":"bob@example.com"}, in base64.
            let claims = match *locked(&self.email) {
                "ann@example.com" => "eyJlbWFpbCI6ImFubkBleGFtcGxlLmNvbSJ9",
                _ => "eyJlbWFpbCI6ImJvYkBleGFtcGxlLmNvbSJ9",
            };
            let body = if ended {
                r#"{"error":"invalid_grant"}"#.to_string()
            } else {
                format!(
                    r#"{{"access_token":"{}","expires_in":{},"refresh_token":"refresh-{}","id_token":"e30.{claims}.x"}}"#,
                    self.token,
                    self.lasts,
                    forms.len()
                )
            };
            Ok(Response {
                status: if ended { 400 } else { 200 },
                headers: Vec::new(),
                body: body.into_bytes(),
            })
        }
    }

    const BACK: &str = "app.example:/back";

    fn asked(url: &str) -> HashMap<String, String> {
        let url = Url::parse(url).unwrap();
        url.query_pairs().into_owned().collect()
    }

    impl Phone {
        /// Registered with both, whose servers are `calendars` with `token` for `lasts`
        /// seconds.
        fn registered(
            calendars: Arc<dyn Transport>,
            token: &'static str,
            lasts: u32,
        ) -> (Self, Arc<Provided>) {
            let mut phone = Phone::new();
            phone.engine.microsoft = microsoft::Config::new("11111111-2222-3333-4444-555555555555");
            let provided = Arc::new(Provided {
                calendars,
                token,
                lasts,
                email: std::sync::Mutex::new("ann@example.com"),
                forms: Default::default(),
                ended: false.into(),
            });
            locked(&phone.engine.calendars).transport = Some(provided.clone());
            (phone, provided)
        }

        /// Signs in on the provider's page, `source` again when there is one.
        fn sign_in(&self, provider: CalendarProvider, source: Option<&str>) -> Result<String> {
            let source = source.map(str::to_string);
            let request = self.begin_calendar_sign_in(provider, BACK.into(), source, None)?;
            let state = &asked(&request.url)["state"];
            let back = format!("{BACK}?state={state}&code=the-code");
            self.finish_calendar_sign_in(request.id, back)
        }
    }

    #[test]
    fn a_microsoft_account_signs_in_on_its_page_and_syncs_both_ways() {
        let graph = Arc::new(FakeGraph::default());
        let (phone, provided) = Phone::registered(graph.clone(), fake_graph::TOKEN, 3600);
        assert_eq!(
            phone.calendar_providers(),
            [CalendarProvider::Microsoft, CalendarProvider::Google]
        );
        let id = phone.sign_in(CalendarProvider::Microsoft, None).unwrap();
        let form = locked(&provided.forms)[0].clone();
        assert_eq!(form["code"], "the-code");
        assert_eq!(form["redirect_uri"], BACK);
        assert!(!form.contains_key("client_secret"));
        // What is kept is the lasting sign-in, never the access.
        let kept = || servers::stored_calendar_password(&id).unwrap();
        assert_eq!(kept().as_deref(), Some("refresh-1"));
        phone.sync();
        let source = phone.calendars().unwrap().sources[0].clone();
        assert!(matches!(source.origin, CalendarOrigin::Microsoft { .. }));
        assert!(source.one_reminder && source.sends_invitations);

        let mut plan = phone.draft("Plan the week", "2027-01-07T12:00", "2027-01-07T13:00");
        plan.reminders = vec![15];
        let key = phone.add_event(phone.work(), plan).unwrap();
        phone.sync();
        // The server gave it another address: the one the screen has still finds it.
        assert_ne!(phone.on("2027-01-07", 1)[0].key, key);
        let mut edit = phone.event_draft(key.clone(), None).unwrap();
        edit.title = "Plan the month".into();
        phone
            .change_event(key.clone(), None, EventScope::All, edit)
            .unwrap();
        assert_eq!(phone.event(key, None).unwrap().row.title, "Plan the month");
        phone.sync();
        {
            let state = locked(&graph.state);
            assert_eq!(state.events.len(), 1);
            let (_, event) = state.events.values().next().unwrap();
            assert_eq!(event["subject"], "Plan the month");
        }
        // One access did for all of it.
        assert_eq!(locked(&provided.forms).len(), 1);

        // Taken back on the provider's page: asked for again, and nobody else's is taken.
        provided
            .ended
            .store(true, std::sync::atomic::Ordering::Relaxed);
        locked(&phone.engine.calendars).access.clear();
        phone.sync_calendars(None).unwrap();
        let source = phone.calendars().unwrap().sources[0].clone();
        assert_eq!(source.problem, Some(CalendarProblem::SignIn));
        provided
            .ended
            .store(false, std::sync::atomic::Ordering::Relaxed);
        let again = phone.sign_in(CalendarProvider::Microsoft, Some(&id));
        assert_eq!(again.unwrap(), id);
        phone.sync();
        assert!(matches!(
            phone.sign_in(CalendarProvider::Google, Some(&id)),
            Err(MiradorError::Invalid { .. })
        ));
        phone.remove_calendar_source(id.clone()).unwrap();
        assert_eq!(servers::stored_calendar_password(&id).unwrap(), None);
    }

    const MAIL: &str = "ca1e000000000002";

    impl Phone {
        /// As `registered`, with Ann's mail at Microsoft here and its sign-in.
        fn with_microsoft_mail(graph: Arc<FakeGraph>) -> (Self, Arc<Provided>) {
            let (phone, provided) = Phone::registered(graph, fake_graph::TOKEN, 3600);
            let mut account = imap_account(MAIL, "ann@example.com");
            account.oauth = Some(microsoft::PROVIDER.into());
            locked(&phone.engine.settings).accounts.push(account);
            let config = phone.engine.microsoft.clone().unwrap();
            let tokens = microsoft::Tokens::new(config, "mail-refresh".into(), String::new());
            tokens.saved_as(MAIL).unwrap();
            (phone, provided)
        }

        fn allows(&self, provided: &Provided, allows: bool) {
            let ended = &provided.ended;
            ended.store(!allows, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn a_microsoft_account_s_calendars_come_with_its_mail_once_and_go_with_it() {
        let graph = Arc::new(FakeGraph::default());
        let (phone, provided) = Phone::with_microsoft_mail(graph);
        let asks = |request: Result<SignInRequest>| asked(&request.unwrap().url)["scope"].clone();
        let mail = phone.begin_microsoft_sign_in(BACK.into(), None, None);
        let both = phone.begin_microsoft_sign_in_with_calendars(BACK.into(), None, None);
        let (mail, both) = (asks(mail), asks(both));
        assert!(!mail.contains("Calendars"));
        assert_eq!(
            both,
            format!("{mail} https://graph.microsoft.com/Calendars.ReadWrite")
        );

        let nothing = MailCalendars::default();
        let came = phone.bring_mail_calendars().unwrap();
        assert_eq!(came.added, ["ann@example.com"]);
        assert_eq!(came.offers, []);
        let form = locked(&provided.forms)[0].clone();
        assert_eq!(form["refresh_token"], "mail-refresh");
        phone.sync();
        let source = phone.calendars().unwrap().sources[0].clone();
        assert_eq!(
            source.origin,
            CalendarOrigin::Microsoft {
                user: "ann@example.com".into(),
                mail_account_id: Some(MAIL.into()),
            }
        );
        // Its mail's sign-in is only read, and is no password of the calendar's own.
        assert_eq!(servers::stored_calendar_password(&source.id).unwrap(), None);
        let kept = microsoft::stored_refresh_token(MAIL).unwrap();
        assert_eq!(kept.as_deref(), Some("mail-refresh"));
        locked(&phone.engine.calendars).access.clear();
        phone.sync();
        let form = locked(&provided.forms)[1].clone();
        assert_eq!(form["refresh_token"], "mail-refresh");
        assert_eq!(phone.calendar_mail_logins().unwrap().len(), 1);

        // Once: neither again, nor after they were removed, until they are asked for.
        assert_eq!(phone.bring_mail_calendars().unwrap(), nothing);
        phone.remove_calendar_source(source.id).unwrap();
        assert_eq!(phone.bring_mail_calendars().unwrap(), nothing);
        assert_eq!(phone.calendars().unwrap().sources, []);
        phone
            .add_mail_account_calendars(MAIL.into(), String::new())
            .unwrap();
        assert_eq!(phone.calendars().unwrap().sources.len(), 1);

        phone.remove_account(MAIL.into()).unwrap();
        assert_eq!(phone.calendars().unwrap().sources, []);
        assert!(!locked(&phone.engine.calendars).came.contains(&MAIL.into()));
    }

    #[test]
    fn a_sign_in_for_the_mail_alone_offers_the_calendars_until_they_are_not_wanted() {
        let graph = Arc::new(FakeGraph::default());
        let (phone, provided) = Phone::with_microsoft_mail(graph);
        phone.allows(&provided, false);
        let offers = || {
            let came = phone.bring_mail_calendars().unwrap();
            assert_eq!(came.added, Vec::<String>::new());
            came.offers.into_iter().map(|o| o.email).collect::<Vec<_>>()
        };
        assert_eq!(offers(), ["ann@example.com"]);
        // Offered again without another question to Microsoft.
        assert_eq!(offers(), ["ann@example.com"]);
        assert_eq!(locked(&provided.forms).len(), 1);
        let by_hand = phone.add_mail_account_calendars(MAIL.into(), String::new());
        assert!(matches!(
            by_hand,
            Err(MiradorError::Calendar {
                problem: CalendarProblem::SignIn
            })
        ));

        // On the page, with a sign-in of their own: nothing is offered any more.
        phone.allows(&provided, true);
        let id = phone.sign_in(CalendarProvider::Microsoft, None).unwrap();
        assert_eq!(offers(), Vec::<String>::new());
        assert!(servers::stored_calendar_password(&id).unwrap().is_some());
        // The mail's sign-in does for them from now on, once it is asked to.
        let same = phone.add_mail_account_calendars(MAIL.into(), String::new());
        assert_eq!(same.unwrap(), id);
        assert_eq!(servers::stored_calendar_password(&id).unwrap(), None);
        phone.sync();

        // Signed in again, the old access is not used any more.
        phone.mail_signed_in(MAIL);
        assert!(locked(&phone.engine.calendars).access.is_empty());

        let (phone, provided) = {
            drop(phone);
            Phone::with_microsoft_mail(Arc::new(FakeGraph::default()))
        };
        phone.allows(&provided, false);
        assert_eq!(phone.bring_mail_calendars().unwrap().offers.len(), 1);
        phone.decline_mail_calendars(MAIL.into()).unwrap();
        assert_eq!(
            phone.bring_mail_calendars().unwrap(),
            MailCalendars::default()
        );
        // They can still be added.
        let logins = phone.calendar_mail_logins().unwrap();
        assert!(logins.iter().any(|l| l.account_id == MAIL));
    }

    #[test]
    fn a_google_account_signs_in_on_its_page_and_renews_its_access() {
        let google = Arc::new(Fake::new(Ways::default()));
        locked(&google.state).token = Some("key".into());
        // Access that is over at once.
        let (phone, provided) = Phone::registered(google.clone(), "key", 10);
        let lunch = "SUMMARY:Lunch\r\nDTSTART:20270107T170000Z\r\nDTEND:20270107T180000Z\r\n";
        google.write(&format!("{WORK}a.ics"), &file("a", lunch));
        let id = phone.sign_in(CalendarProvider::Google, None).unwrap();
        phone.sync();
        assert_eq!(phone.on("2027-01-07", 1)[0].title, "Lunch");
        let form = locked(&provided.forms)[1].clone();
        assert_eq!(form["grant_type"], "refresh_token");
        assert_eq!(form["refresh_token"], "refresh-1");
        // The newest one is kept.
        let kept = servers::stored_calendar_password(&id).unwrap();
        assert_eq!(kept.as_deref(), Some("refresh-2"));
        assert!(matches!(
            &phone.calendars().unwrap().sources[0].origin,
            CalendarOrigin::Google { user } if user == "ann@example.com"
        ));

        *locked(&provided.email) = "bob@example.com";
        let other = phone.sign_in(CalendarProvider::Google, Some(&id));
        assert!(matches!(other, Err(MiradorError::Invalid { .. })));
        assert_eq!(phone.calendars().unwrap().sources.len(), 1);
        let kept = servers::stored_calendar_password(&id).unwrap();
        assert_eq!(kept.as_deref(), Some("refresh-2"));
    }

    #[test]
    fn a_providers_address_goes_to_its_page() {
        let known = |name: &str| CalendarProvider::known(&[name]);
        assert_eq!(known("Ann@Gmail.com"), Some(CalendarProvider::Google));
        assert_eq!(known("ann@outlook.com"), Some(CalendarProvider::Microsoft));
        assert_eq!(
            known("outlook.office365.com"),
            Some(CalendarProvider::Microsoft)
        );
        assert_eq!(known("ann@example.com"), None);
        assert_eq!(known("ann@notgmail.com"), None);
    }

    // ------------------------------------------------------------------ an account changed

    #[test]
    fn an_account_of_one_calendar_can_have_them_all_and_be_changed() {
        let phone = Phone::new();
        let one = CalendarAccount {
            server: format!("https://cal.example.com{WORK}"),
            ..ann("secret")
        };
        let id = phone.add_calendar_account(one.clone()).unwrap();
        phone.sync();
        let source = || phone.calendars().unwrap().sources[0].clone();
        let problem = |done: Result<()>| match done {
            Err(MiradorError::Calendar { problem }) => problem,
            other => panic!("{other:?}"),
        };
        assert!(source().one_calendar);
        let had = phone.calendars().unwrap().calendars[0].id.clone();
        phone.set_calendar_color(had.clone(), 0x12_3456).unwrap();
        phone.show_whole_calendar_account(id.clone()).unwrap();
        phone.sync();
        assert!(!source().one_calendar);
        let list = phone.calendars().unwrap();
        assert_eq!(list.calendars.len(), 2);
        let kept = list.calendars.iter().find(|c| c.id == had).unwrap();
        assert_eq!(kept.color, 0x12_3456);

        // Back to one calendar, with the password there is: the same server and user.
        let keeps = |account: CalendarAccount| CalendarAccount {
            password: String::new(),
            ..account
        };
        phone
            .change_calendar_account(id.clone(), keeps(one.clone()))
            .unwrap();
        phone.sync();
        assert!(source().one_calendar);
        assert_eq!(phone.calendars().unwrap().calendars.len(), 1);

        // Only the password: nothing is looked for, and the next sync says whether it is right.
        phone
            .change_calendar_account(id.clone(), ann_at(&source(), "wrong"))
            .unwrap();
        phone.sync_calendars(None).unwrap();
        assert_eq!(source().problem, Some(CalendarProblem::SignIn));
        phone
            .change_calendar_account(id.clone(), ann_at(&source(), "secret"))
            .unwrap();
        phone.sync();

        // Another user or another server needs its own password.
        let bob = CalendarAccount {
            user: "bob".into(),
            ..keeps(one.clone())
        };
        let done = phone.change_calendar_account(id.clone(), bob);
        assert_eq!(problem(done), CalendarProblem::NeedsPassword);
        let away = CalendarAccount {
            server: "https://dav.example.org/".into(),
            ..keeps(one.clone())
        };
        let done = phone.change_calendar_account(id.clone(), away.clone());
        assert_eq!(problem(done), CalendarProblem::NeedsPassword);
        // A wrong one leaves the account as it was.
        let done = phone.change_calendar_account(id.clone(), ann("wrong"));
        assert_eq!(problem(done), CalendarProblem::SignIn);
        assert!(source().one_calendar);

        // What waits for this server is not taken to another.
        let lunch = phone.draft("Lunch", "2027-01-07T12:00", "2027-01-07T13:00");
        phone.add_event(phone.work(), lunch).unwrap();
        let away = CalendarAccount {
            password: "theirs".into(),
            ..away
        };
        let done = phone.change_calendar_account(id.clone(), away);
        assert_eq!(problem(done), CalendarProblem::ChangesWait);
        phone.sync();

        // The same account twice is once.
        phone.add_calendar_account(ann("secret")).unwrap();
        let done = phone.change_calendar_account(id.clone(), ann("secret"));
        assert_eq!(problem(done), CalendarProblem::AlreadyHere);
        let link = phone.add_calendar_link("https://example.com/a.ics".into(), "A".into());
        let done = phone.change_calendar_account(link.unwrap(), ann("secret"));
        assert!(matches!(done, Err(MiradorError::Unsupported)));
    }

    /// Ann at the server `source` is at.
    fn ann_at(source: &CalendarSource, password: &str) -> CalendarAccount {
        let CalendarOrigin::Account { address, .. } = &source.origin else {
            panic!("{source:?}");
        };
        CalendarAccount {
            server: address.clone(),
            ..ann(password)
        }
    }

    // ----------------------------------------------------------------------- invitations

    /// An invitation from Ann's colleague to `to`.
    fn invitation(method: &str, number: u32, to: &str, more: &str) -> Vec<u8> {
        file(
            "plan",
            &format!(
                "SUMMARY:Planning\r\nDTSTART:20270107T190000Z\r\nDTEND:20270107T200000Z\r\n\
SEQUENCE:{number}\r\nORGANIZER;CN=Cleo:mailto:cleo@example.com\r\n\
ATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:{to}\r\n{more}"
            ),
        )
        .replace(
            "VERSION:2.0\r\n",
            &format!("VERSION:2.0\r\nMETHOD:{method}\r\n"),
        )
        .into_bytes()
    }

    impl Phone {
        fn stand(&self, file: &[u8]) -> InvitationStand {
            let all = self.event_invitations(file.to_vec(), None).unwrap();
            assert_eq!(all.len(), 1);
            all[0].stand.clone()
        }

        fn answers(&self, file: &[u8], answer: EventAnswer) -> Option<EventReply> {
            let mail = "ca1e000000000001".to_string();
            self.answer_invitation(file.to_vec(), "plan".into(), mail, None, answer)
                .unwrap()
        }
    }

    #[test]
    fn an_invitation_is_for_the_systems_calendar_until_there_is_one_here() {
        let phone = Phone::new();
        let file = invitation("REQUEST", 0, "me@example.com", "LOCATION:Room 1\r\n");
        assert_eq!(phone.stand(&file), InvitationStand::Elsewhere);
        let shown = phone.event_invitations(file, None).unwrap().remove(0);
        assert_eq!(
            (shown.title.as_str(), shown.place.as_str()),
            ("Planning", "Room 1")
        );
        assert_eq!(civil(shown.starts_at_ms), "2027-01-07T14:00");
        assert_eq!(shown.organizer.unwrap().email, "cleo@example.com");
        let none = phone.event_invitations(b"Hello".to_vec(), None).unwrap();
        assert_eq!(none, []);
        let called_off = invitation("CANCEL", 1, "me@example.com", "");
        assert_eq!(phone.stand(&called_off), InvitationStand::Nothing);
    }

    #[test]
    fn an_invitation_is_accepted_into_the_calendar_and_answered_by_email() {
        let phone = Phone::signed_in();
        let first = invitation("REQUEST", 0, "me@example.com", "");
        assert_eq!(
            phone.stand(&first),
            InvitationStand::Invited {
                key: None,
                answer: EventAnswer::None,
                server_tells: false
            }
        );
        let reply = phone.answers(&first, EventAnswer::Yes).expect("an email");
        assert_eq!(reply.to.email, "cleo@example.com");
        assert_eq!(reply.title, "Planning");
        assert_eq!(reply.from, "me@example.com");
        assert_eq!(reply.account_id.as_deref(), Some("ca1e000000000001"));
        let file = String::from_utf8(reply.file).unwrap();
        assert!(file.contains("METHOD:REPLY") && file.contains("PARTSTAT=ACCEPTED"));
        phone.sync();
        let kept = phone.file();
        assert!(
            kept.contains("PARTSTAT=ACCEPTED") && !kept.contains("METHOD"),
            "{kept}"
        );
        let InvitationStand::Invited {
            key: Some(key),
            answer: EventAnswer::Yes,
            ..
        } = phone.stand(&first)
        else {
            panic!("{:?}", phone.stand(&first))
        };
        let details = phone.event(key.clone(), None).unwrap();
        assert_eq!(details.row.answer, Some(EventAnswer::Yes));
        assert!(details.guests[0].is_me && !details.server_tells);

        // It moved: the user is asked again, and the calendar has the new time once
        // answered.
        let moved = invitation("REQUEST", 1, "me@example.com", "LOCATION:Room 9\r\n");
        assert!(matches!(
            phone.stand(&moved),
            InvitationStand::Invited {
                key: Some(_),
                answer: EventAnswer::None,
                ..
            }
        ));
        phone.answers(&moved, EventAnswer::Maybe).unwrap();
        phone.sync();
        let kept = phone.file();
        assert!(
            kept.contains("Room 9") && kept.contains("PARTSTAT=TENTATIVE"),
            "{kept}"
        );

        // Another answer, given in the calendar.
        let reply = phone
            .answer_event(key.clone(), None, EventAnswer::No)
            .unwrap();
        let file = String::from_utf8(reply.unwrap().file).unwrap();
        assert!(file.contains("PARTSTAT=DECLINED"), "{file}");

        // It is called off.
        let called_off = invitation("CANCEL", 2, "me@example.com", "");
        assert_eq!(
            phone.stand(&called_off),
            InvitationStand::CalledOff { key: key.clone() }
        );
        phone
            .remove_called_off(called_off.clone(), "plan".into(), key)
            .unwrap();
        phone.sync();
        assert!(phone.server.paths().is_empty());
        assert_eq!(phone.stand(&called_off), InvitationStand::Nothing);
    }

    #[test]
    fn the_calendars_server_answers_for_the_address_it_knows() {
        let phone = Phone::signed_in();
        let file = invitation("REQUEST", 0, "ann@example.com", "");
        assert!(matches!(
            phone.stand(&file),
            InvitationStand::Invited {
                server_tells: true,
                ..
            }
        ));
        assert_eq!(phone.answers(&file, EventAnswer::Yes), None);
        phone.sync();
        assert!(phone.file().contains("PARTSTAT=ACCEPTED"));
        let key = phone.on("2027-01-07", 1).remove(0).key;
        assert!(phone.event(key.clone(), None).unwrap().server_tells);
        let told = phone.answer_event(key, None, EventAnswer::Maybe).unwrap();
        assert_eq!(told, None);
    }

    #[test]
    fn an_invitation_declined_is_put_in_no_calendar_and_an_event_for_others_can_be_added() {
        let phone = Phone::signed_in();
        let file = invitation("REQUEST", 0, "me@example.com", "");
        assert!(phone.answers(&file, EventAnswer::No).is_some());
        phone.sync();
        assert!(phone.server.paths().is_empty());

        let others = invitation("PUBLISH", 0, "someone@example.com", "");
        let InvitationStand::Add { calendar_id } = phone.stand(&others) else {
            panic!("{:?}", phone.stand(&others))
        };
        let key = phone
            .add_from_invitation(others.clone(), "plan".into(), calendar_id)
            .unwrap();
        phone.sync();
        assert!(phone.file().contains("SUMMARY:Planning"));
        let there = |newer| InvitationStand::There {
            key: key.clone(),
            newer,
        };
        assert_eq!(phone.stand(&others), there(false));
        let newer = invitation("PUBLISH", 1, "someone@example.com", "LOCATION:Room 2\r\n");
        assert_eq!(phone.stand(&newer), there(true));
        phone
            .update_from_invitation(newer.clone(), "plan".into(), key.clone())
            .unwrap();
        phone.sync();
        assert!(phone.file().contains("Room 2"));
        assert_eq!(phone.stand(&newer), there(false));
    }
}
