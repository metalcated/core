//! What the phones see of a calendar (`calendars.rs`), out of the calendar engine's own
//! types, and an event as its editor has it: `EventDraft`, there and back.
//!
//! Times: a moment is in milliseconds since 1970; a day is "2026-12-27", and a day with a
//! clock time "2026-12-27T14:30", on the clock named beside it.

use mirador_calendar::book::{self, Book, Key, Kind, Seen};
use mirador_calendar::dav::Failure;
use mirador_calendar::event::{Answer, Draft, Event, Person, Privacy};
use mirador_calendar::jiff::civil::{Date, DateTime, Weekday};
use mirador_calendar::jiff::{SignedDuration, Timestamp, ToSpan as _, tz::TimeZone};
use mirador_calendar::object::Scope;
use mirador_calendar::recur::{Freq, Rule, Until};
use mirador_calendar::time::{self, When, Zone};

use crate::error::{MiradorError, Result};

// ---------------------------------------------------------------- calendars and accounts

/// Where a calendar comes from.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CalendarOrigin {
    /// Kept on this device only.
    Device,
    /// A calendar by link, read only.
    Link { url: String },
    /// A Microsoft 365 or Outlook.com account, signed in to on Microsoft's page.
    /// `mail_account_id` is the mail account whose sign-in it uses, when it has none of its
    /// own: it goes when that account is removed.
    Microsoft {
        user: String,
        mail_account_id: Option<String>,
    },
    /// A Google account, signed in to on Google's page.
    Google { user: String },
    /// An account on a calendar server, with its address as a person would type it.
    /// `mail_account_id` is the mail account whose password it signs in with, when it has none
    /// of its own.
    Account {
        address: String,
        user: String,
        mail_account_id: Option<String>,
    },
}

/// Whose page the calendars are signed in to on, that open no other way
/// (`Engine::begin_calendar_sign_in`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CalendarProvider {
    Microsoft,
    Google,
}

/// Why a calendar account or link is not up to date.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CalendarProblem {
    /// No answer came: no connection, or no such server.
    Offline,
    /// The server is busy or broken for now.
    Later,
    /// The user name or password is not right, or there is none.
    SignIn,
    /// It is not there (any more).
    Gone,
    /// Someone else changed it in the meantime.
    Changed,
    /// The server said no, with its own words when it had some.
    Refused { said: String },
    /// The calendars are on another site's server. Ask before the password goes there, then
    /// find the account again with this address.
    Elsewhere { url: String },
    /// What answered is no calendar server.
    NoCalendars,
    /// The server has no way to repeat an event like that.
    Repeat,
    /// An account changed to another (`Engine::change_calendar_account`) is here already.
    AlreadyHere,
    /// It cannot go to another server while changes made here wait for the one it has: sync
    /// first.
    ChangesWait,
    /// The password there is, is for another server or another user: ask for theirs.
    NeedsPassword,
}

impl From<&Failure> for CalendarProblem {
    fn from(failure: &Failure) -> Self {
        match failure {
            Failure::Offline(_) => CalendarProblem::Offline,
            Failure::Later(_) => CalendarProblem::Later,
            Failure::SignIn => CalendarProblem::SignIn,
            Failure::Gone => CalendarProblem::Gone,
            Failure::Changed => CalendarProblem::Changed,
            Failure::Refused(_, said) => CalendarProblem::Refused { said: said.clone() },
            Failure::Elsewhere(url) => CalendarProblem::Elsewhere { url: url.clone() },
            Failure::NoCalendars => CalendarProblem::NoCalendars,
            Failure::Repeat => CalendarProblem::Repeat,
        }
    }
}

impl std::fmt::Display for CalendarProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CalendarProblem::Offline => f.write_str("The calendar server did not answer."),
            CalendarProblem::Later => f.write_str("The calendar server is busy. Try again later."),
            CalendarProblem::SignIn => {
                f.write_str("The calendar server did not take the user name or password.")
            }
            CalendarProblem::Gone => f.write_str("It is no longer on the calendar server."),
            CalendarProblem::Changed => {
                f.write_str("It was changed on the calendar server in the meantime.")
            }
            CalendarProblem::Refused { said } if said.trim().is_empty() => {
                f.write_str("The calendar server refused.")
            }
            CalendarProblem::Refused { said } => write!(f, "The calendar server refused: {said}"),
            CalendarProblem::Elsewhere { url } => write!(f, "The calendars are at {url}."),
            CalendarProblem::NoCalendars => f.write_str("There is no calendar server there."),
            CalendarProblem::Repeat => {
                f.write_str("The calendar server can't repeat an event like that.")
            }
            CalendarProblem::AlreadyHere => f.write_str("That account is here already."),
            CalendarProblem::ChangesWait => {
                f.write_str("Some changes have not reached this calendar server yet.")
            }
            CalendarProblem::NeedsPassword => {
                f.write_str("Enter the password for that calendar server.")
            }
        }
    }
}

/// An account, a link, or this device: what calendars come from.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CalendarSource {
    pub id: String,
    pub origin: CalendarOrigin,
    pub name: String,
    /// The server sends invitations and answers itself: say that guests are told before an
    /// event with some is changed.
    pub sends_invitations: bool,
    /// Its events have one reminder at most, and none after they began.
    pub one_reminder: bool,
    /// Its address is that of one calendar, the only one it shows
    /// (`Engine::show_whole_calendar_account`).
    pub one_calendar: bool,
    /// What went wrong with its last sync.
    pub problem: Option<CalendarProblem>,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventCalendar {
    pub id: String,
    pub source_id: String,
    pub name: String,
    /// 0xRRGGBB.
    pub color: u32,
    pub writable: bool,
    /// Whether its events show.
    pub shown: bool,
}

/// A change a calendar's server would not take. It is undone here.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RefusedEventChange {
    pub title: String,
    pub problem: CalendarProblem,
}

/// Every calendar there is.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CalendarList {
    /// This device first, then in the order they were added.
    pub sources: Vec<CalendarSource>,
    /// In the order to list them, beside those of the same source.
    pub calendars: Vec<EventCalendar>,
    /// Until `Engine::seen_refused_event_changes`.
    pub refused: Vec<RefusedEventChange>,
    /// When a server last answered, all of it.
    pub updated_ms: Option<i64>,
}

/// A mail account whose provider may have calendars for it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct CalendarMailLogin {
    pub account_id: String,
    pub email: String,
    /// Sign in on this one's page (`Engine::begin_calendar_sign_in`, with `email`); with
    /// `None`, the mail account's password may do (`Engine::add_mail_account_calendars`). For
    /// Microsoft try that too, before its page: the mail's sign-in may be for both.
    pub provider: Option<CalendarProvider>,
}

/// What came of looking for the calendars of the Microsoft and Google accounts of the mail
/// (`Engine::bring_mail_calendars`).
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct MailCalendars {
    /// The addresses whose calendars were added, to say so.
    pub added: Vec<String>,
    /// Those to offer, until they were added or `Engine::decline_mail_calendars`: Microsoft's
    /// page where a sign-in was not given for the calendars (`Engine::begin_calendar_sign_in`),
    /// and with no provider a Google account whose app password opens them
    /// (`Engine::add_mail_account_calendars`).
    pub offers: Vec<CalendarMailLogin>,
}

/// An account's address as a person would type it: without the place every server is asked at.
pub(crate) fn typed_address(address: &str) -> &str {
    address
        .strip_suffix("/.well-known/caldav")
        .unwrap_or(address)
}

pub(crate) fn source(all: &Book, book: &book::Source, problem: Option<&Failure>) -> CalendarSource {
    CalendarSource {
        id: book.id.clone(),
        origin: match &book.kind {
            Kind::Here => CalendarOrigin::Device,
            Kind::Link { url } => CalendarOrigin::Link { url: url.clone() },
            Kind::Microsoft { user, mail } => CalendarOrigin::Microsoft {
                user: user.clone(),
                mail_account_id: mail.clone(),
            },
            Kind::Google { user, .. } => CalendarOrigin::Google { user: user.clone() },
            Kind::Dav {
                address,
                user,
                mail,
                ..
            } => CalendarOrigin::Account {
                address: typed_address(address).to_string(),
                user: user.clone(),
                mail_account_id: mail.clone(),
            },
        },
        name: book.name.clone(),
        sends_invitations: book.invites,
        one_reminder: book.kind.one_alarm(),
        one_calendar: all.is_one_calendar(&book.id),
        problem: problem.map(CalendarProblem::from),
    }
}

pub(crate) fn calendar(calendar: &book::Calendar) -> EventCalendar {
    EventCalendar {
        id: calendar.id.clone(),
        source_id: calendar.source.clone(),
        name: calendar.name.clone(),
        color: calendar.color,
        writable: calendar.writable,
        shown: calendar.shown,
    }
}

// ------------------------------------------------------------------------------- events

/// An event: its calendar, and its address there.
#[derive(Clone, Debug, PartialEq, Eq, Hash, uniffi::Record)]
pub struct EventKey {
    pub calendar_id: String,
    pub address: String,
}

impl From<&Key> for EventKey {
    fn from(key: &Key) -> Self {
        EventKey {
            calendar_id: key.calendar.clone(),
            address: key.href.clone(),
        }
    }
}

impl From<EventKey> for Key {
    fn from(key: EventKey) -> Self {
        Key {
            calendar: key.calendar_id,
            href: key.address,
        }
    }
}

/// What someone invited said.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum EventAnswer {
    /// Nothing yet.
    None,
    Yes,
    Maybe,
    No,
}

impl From<Answer> for EventAnswer {
    fn from(answer: Answer) -> Self {
        match answer {
            Answer::None => EventAnswer::None,
            Answer::Yes => EventAnswer::Yes,
            Answer::Maybe => EventAnswer::Maybe,
            Answer::No => EventAnswer::No,
        }
    }
}

impl From<EventAnswer> for Answer {
    fn from(answer: EventAnswer) -> Self {
        match answer {
            EventAnswer::None => Answer::None,
            EventAnswer::Yes => Answer::Yes,
            EventAnswer::Maybe => Answer::Maybe,
            EventAnswer::No => Answer::No,
        }
    }
}

/// How much of a series a change is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum EventScope {
    One,
    /// This one and those after it.
    Following,
    All,
}

impl From<EventScope> for Scope {
    fn from(scope: EventScope) -> Self {
        match scope {
            EventScope::One => Scope::One,
            EventScope::Following => Scope::Following,
            EventScope::All => Scope::All,
        }
    }
}

/// Who may see an event in a shared calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum EventPrivacy {
    Public,
    Private,
    /// Others see that the time is taken, and no more.
    Confidential,
}

impl From<Privacy> for EventPrivacy {
    fn from(privacy: Privacy) -> Self {
        match privacy {
            Privacy::Public => EventPrivacy::Public,
            Privacy::Private => EventPrivacy::Private,
            Privacy::Confidential => EventPrivacy::Confidential,
        }
    }
}

impl From<EventPrivacy> for Privacy {
    fn from(privacy: EventPrivacy) -> Self {
        match privacy {
            EventPrivacy::Public => Privacy::Public,
            EventPrivacy::Private => Privacy::Private,
            EventPrivacy::Confidential => Privacy::Confidential,
        }
    }
}

/// One time an event takes place, as a list or a grid shows it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventRow {
    pub key: EventKey,
    /// Which of its series it is, for the methods that ask; `None` for an event that does
    /// not repeat.
    pub occurrence: Option<String>,
    pub title: String,
    pub place: String,
    pub starts_at_ms: i64,
    pub ends_at_ms: i64,
    /// For an event of whole days, its first and last day (the same for one day). `None`
    /// for one with times.
    pub first_day: Option<String>,
    pub last_day: Option<String>,
    /// Its calendar's, 0xRRGGBB.
    pub color: u32,
    /// Its calendar takes changes.
    pub writable: bool,
    pub cancelled: bool,
    /// It takes no time.
    pub free: bool,
    /// The user's answer, when they are invited.
    pub answer: Option<EventAnswer>,
    /// A change made here waits to be sent.
    pub waits: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventPerson {
    pub name: Option<String>,
    pub email: String,
}

impl From<&Person> for EventPerson {
    fn from(person: &Person) -> Self {
        EventPerson {
            name: person.name.clone(),
            email: person.email.clone(),
        }
    }
}

impl From<EventPerson> for Person {
    fn from(person: EventPerson) -> Self {
        Person {
            name: person.name.filter(|name| !name.trim().is_empty()),
            email: person.email.trim().to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventGuest {
    pub person: EventPerson,
    pub answer: EventAnswer,
    pub optional: bool,
    /// One of the user's own addresses.
    pub is_me: bool,
}

/// Everything about one time an event takes place.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventDetails {
    pub row: EventRow,
    pub notes: String,
    pub link: String,
    /// The address to join its call at, found in its link, place or notes.
    pub join: Option<String>,
    pub rule: Option<EventRule>,
    /// The clock it is on, when it is not the one here.
    pub zone: Option<String>,
    pub organizer: Option<EventPerson>,
    pub guests: Vec<EventGuest>,
    /// Reminders, in minutes before the start.
    pub reminders: Vec<i64>,
    pub privacy: EventPrivacy,
    pub categories: Vec<String>,
    /// The calendar's server tells the organizer an answer given here; else
    /// `Engine::answer_event` gives an email to send.
    pub server_tells: bool,
    /// The calendar's server tells the guests when this event is changed or removed.
    pub guests_told: bool,
}

/// The moment a reminder is due, and what of.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventReminder {
    pub at_ms: i64,
    pub event: EventRow,
}

/// Which of its series an occurrence is, as the app holds it.
pub(crate) fn mark(id: &When) -> Option<String> {
    serde_json::to_string(id).ok()
}

pub(crate) fn unmark(occurrence: Option<&str>) -> Result<Option<When>> {
    occurrence
        .map(|text| serde_json::from_str(text).map_err(|_| MiradorError::NotFound))
        .transpose()
}

pub(crate) fn row(book: &Book, seen: &Seen, mine: &[String]) -> EventRow {
    let calendar = book.calendar(&seen.key.calendar);
    let event = &seen.at.event;
    let last =
        |after: Date, first: Date| after.checked_sub(1.day()).map_or(first, |d| d.max(first));
    EventRow {
        key: (&seen.key).into(),
        occurrence: seen.at.id.as_ref().and_then(mark),
        title: event.title.trim().to_string(),
        place: event.place.trim().to_string(),
        starts_at_ms: seen.at.start.as_millisecond(),
        ends_at_ms: seen.at.end.as_millisecond(),
        first_day: seen.at.days.map(|(first, _)| first.to_string()),
        last_day: seen
            .at
            .days
            .map(|(first, after)| last(after, first).to_string()),
        color: calendar.map_or(book::COLORS[0], |c| c.color),
        writable: calendar.is_some_and(|c| c.writable),
        cancelled: event.cancelled,
        free: event.free,
        answer: event.my_answer(mine).map(EventAnswer::from),
        waits: book.waits(&seen.key),
    }
}

pub(crate) fn details(book: &Book, seen: &Seen, mine: &[String], here: &TimeZone) -> EventDetails {
    let event = &seen.at.event;
    let source = book.source_of(&seen.key.calendar);
    let sends = source.is_some_and(|s| s.invites);
    let draft = seen.at.draft();
    let zone = match &draft.start {
        When::At(_, Zone::Named(name)) if here.iana_name() != Some(name) => Some(name.clone()),
        _ => None,
    };
    let organizer = event.organizer.as_ref();
    let organized = organizer.is_none_or(|o| mine.iter().any(|m| o.is(m)));
    EventDetails {
        row: row(book, seen, mine),
        notes: event.notes.clone(),
        link: event.link.clone(),
        join: event.join(),
        rule: event.rule.as_ref().map(|r| rule(r, &draft.start, here)),
        zone,
        organizer: organizer.map(EventPerson::from),
        guests: event
            .guests
            .iter()
            .map(|guest| EventGuest {
                person: (&guest.person).into(),
                answer: guest.answer.into(),
                optional: guest.optional,
                is_me: mine.iter().any(|m| guest.person.is(m)),
            })
            .collect(),
        reminders: event.alarms.clone(),
        privacy: event.privacy.into(),
        categories: event.categories.clone(),
        server_tells: source.is_some_and(|source| knows(source, event)),
        guests_told: sends
            && organized
            && event
                .guests
                .iter()
                .any(|g| !mine.iter().any(|m| g.person.is(m))),
    }
}

/// Whether the server of `source` tells who sends the event's invitations what the user
/// answers: it does so for the addresses it knows them by.
pub(crate) fn knows(source: &book::Source, event: &Event) -> bool {
    source.invites && invites(source, event)
}

/// Whether an event's guests have an address the account `source` is known by.
pub(crate) fn invites(source: &book::Source, event: &Event) -> bool {
    let has = |m: &String| event.guests.iter().any(|g| g.person.is(m));
    source.emails.iter().any(has)
}

// --------------------------------------------------------------------------- how it repeats

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum RuleFrequency {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

/// A weekday a rule names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RuleWeekday {
    /// 1 (Monday) to 7 (Sunday).
    pub weekday: u8,
    /// Which one of the month: 0 every one, 1 the first, -1 the last.
    pub which: i32,
}

/// How an event repeats.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventRule {
    pub frequency: RuleFrequency,
    /// Every how many days, weeks, months or years.
    pub interval: u32,
    /// Weekly: its days (none: the start's own). Monthly: "the first Thursday" (none: the
    /// day of the month it starts on).
    pub weekdays: Vec<RuleWeekday>,
    /// The last day it may fall on. Not with `count`.
    pub until: Option<String>,
    /// How many times. Not with `until`.
    pub count: Option<u32>,
    /// It repeats in a way the fields above do not say: show only that it repeats, and
    /// change nothing of it but its end.
    pub custom: bool,
    /// The rule as the calendar has it, for what is not in the fields. Hand it back as it
    /// came; empty for a new one.
    pub text: String,
}

fn number(day: Weekday) -> u8 {
    day.to_monday_one_offset().unsigned_abs()
}

/// The clock an event's `start` is on.
fn clock(start: &When, here: &TimeZone) -> TimeZone {
    match start {
        When::At(_, Zone::Named(name)) => time::known(name).unwrap_or_else(|| here.clone()),
        _ => here.clone(),
    }
}

pub(crate) fn rule(rule: &Rule, start: &When, here: &TimeZone) -> EventRule {
    let day = match start {
        When::At(at, Zone::Utc) => time::moment(*at, &TimeZone::UTC)
            .to_zoned(here.clone())
            .date(),
        start => start.civil().date(),
    };
    let frequency = match rule.freq {
        Freq::Daily => Some(RuleFrequency::Daily),
        Freq::Weekly => Some(RuleFrequency::Weekly),
        Freq::Monthly => Some(RuleFrequency::Monthly),
        Freq::Yearly => Some(RuleFrequency::Yearly),
        Freq::Hourly | Freq::Minutely | Freq::Secondly => None,
    };
    // The day and month it starts on anyway, which some calendars write out.
    let own_month_day = rule.by_month_day.is_empty() || rule.by_month_day == [day.day()];
    let own_month =
        rule.by_month.is_empty() || (rule.freq == Freq::Yearly && rule.by_month == [day.month()]);
    let days_fit = match rule.freq {
        Freq::Weekly => rule.by_day.iter().all(|(which, _)| *which == 0),
        Freq::Monthly => match rule.by_day.as_slice() {
            [] => true,
            [(which, _)] => {
                rule.by_month_day.is_empty() && (*which == -1 || (1..=4).contains(which))
            }
            _ => false,
        },
        _ => rule.by_day.is_empty(),
    };
    let plain = own_month_day
        && own_month
        && days_fit
        && rule.by_year_day.is_empty()
        && rule.by_week.is_empty()
        && rule.by_hour.is_empty()
        && rule.by_minute.is_empty()
        && rule.by_second.is_empty()
        && rule.by_set.is_empty();
    EventRule {
        frequency: frequency.unwrap_or(RuleFrequency::Daily),
        interval: rule.interval.max(1),
        weekdays: rule
            .by_day
            .iter()
            .map(|(which, day)| RuleWeekday {
                weekday: number(*day),
                which: i32::from(*which),
            })
            .collect(),
        until: match &rule.until {
            Until::When(When::Day(day)) => Some(day.to_string()),
            Until::When(When::At(at, Zone::Utc)) => {
                let there = time::moment(*at, &TimeZone::UTC).to_zoned(clock(start, here));
                Some(there.date().to_string())
            }
            Until::When(When::At(at, _)) => Some(at.date().to_string()),
            Until::Forever | Until::Count(_) => None,
        },
        count: match rule.until {
            Until::Count(n) => Some(n),
            _ => None,
        },
        custom: frequency.is_none() || !plain,
        text: rule.write(),
    }
}

/// The end of a rule on `day`, as the start's kind of time asks (RFC 5545: a day for whole
/// days, else a moment in UTC).
fn last_on(day: Date, start: &When, here: &TimeZone) -> When {
    if start.is_day() {
        return When::Day(day);
    }
    let evening = day.at(23, 59, 59, 0);
    match start {
        When::At(_, Zone::Floating) => When::At(evening, Zone::Floating),
        start => {
            let at = time::moment(evening, &clock(start, here)).to_zoned(TimeZone::UTC);
            When::At(at.datetime(), Zone::Utc)
        }
    }
}

/// The engine's rule of an edited one, for an event that starts at `start`.
fn unrule(edited: &EventRule, start: &When, here: &TimeZone) -> Result<Rule> {
    let kept = Rule::read(&edited.text);
    let mut rule = match kept {
        Some(kept) if edited.custom => kept,
        kept => {
            let freq = match edited.frequency {
                RuleFrequency::Daily => Freq::Daily,
                RuleFrequency::Weekly => Freq::Weekly,
                RuleFrequency::Monthly => Freq::Monthly,
                RuleFrequency::Yearly => Freq::Yearly,
            };
            // The day a rule wrote out goes: the start's own is meant, wherever it is now.
            let mut rule = Rule::every(freq, edited.interval);
            if let Some(kept) = kept {
                rule.week_start = kept.week_start;
            }
            rule.by_day = edited
                .weekdays
                .iter()
                .map(|day| {
                    let which = i16::try_from(day.which).ok();
                    let weekday = i8::try_from(day.weekday)
                        .ok()
                        .and_then(|n| Weekday::from_monday_one_offset(n).ok());
                    which.zip(weekday)
                })
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| MiradorError::invalid("That is not a weekday."))?;
            rule
        }
    };
    rule.until = match (&edited.until, edited.count) {
        (Some(day), _) => Until::When(last_on(read_day(day)?, start, here)),
        (None, Some(count)) => Until::Count(count.max(1)),
        (None, None) => Until::Forever,
    };
    Ok(rule)
}

/// The ways an event that starts on `day` can repeat, to pick from: daily, on weekdays,
/// weekly, every two weeks, monthly on that day, monthly on that weekday ("the first
/// Thursday", "the last"), yearly. Memory only.
#[uniffi::export]
pub fn event_rule_choices(day: String) -> Result<Vec<EventRule>> {
    let day = read_day(&day)?;
    let weekday = day.weekday();
    let which = i16::from((day.day() - 1) / 7 + 1);
    let mut weekdays = Rule::every(Freq::Weekly, 1);
    weekdays.by_day = [
        Weekday::Monday,
        Weekday::Tuesday,
        Weekday::Wednesday,
        Weekday::Thursday,
        Weekday::Friday,
    ]
    .map(|d| (0, d))
    .to_vec();
    let nth = |which: i16| {
        let mut rule = Rule::every(Freq::Monthly, 1);
        rule.by_day = vec![(which, weekday)];
        rule
    };
    let mut all = vec![
        Rule::every(Freq::Daily, 1),
        weekdays,
        Rule::every(Freq::Weekly, 1),
        Rule::every(Freq::Weekly, 2),
        Rule::every(Freq::Monthly, 1),
    ];
    if which <= 4 {
        all.push(nth(which));
    }
    if day.day() > day.days_in_month() - 7 {
        all.push(nth(-1));
    }
    all.push(Rule::every(Freq::Yearly, 1));
    let start = When::Day(day);
    Ok(all
        .iter()
        .map(|r| rule(r, &start, &TimeZone::UTC))
        .collect())
}

// --------------------------------------------------------------------------- the editor

/// An event as its editor has it: get one (`Engine::new_event_draft`,
/// `Engine::event_draft`), change its fields, and hand it back whole.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct EventDraft {
    pub title: String,
    pub place: String,
    pub notes: String,
    pub link: String,
    pub all_day: bool,
    /// Its first day and clock time. An event of whole days keeps a time for when it is no
    /// longer one.
    pub start: String,
    /// Where it ends: for an event of whole days, on its last day.
    pub end: String,
    /// The clock `start` is on ("America/New_York"); `None` is the same time wherever one
    /// is.
    pub zone: Option<String>,
    /// The end can have a clock of its own (a flight's).
    pub end_zone: Option<String>,
    pub rule: Option<EventRule>,
    /// Reminders, in minutes before the start (of an event of whole days, before midnight:
    /// -540 is nine that morning).
    pub reminders: Vec<i64>,
    pub guests: Vec<EventPerson>,
    pub free: bool,
    pub privacy: EventPrivacy,
    pub categories: Vec<String>,
    /// The event as it was when the editor opened, for the engine. Hand it back as it came.
    pub was: String,
}

fn read_day(text: &str) -> Result<Date> {
    text.trim()
        .parse()
        .map_err(|_| MiradorError::invalid("That is not a day."))
}

pub(crate) fn read_time(text: &str) -> Result<DateTime> {
    text.trim()
        .parse()
        .map_err(|_| MiradorError::invalid("That is not a time."))
}

fn written(at: DateTime) -> String {
    at.strftime("%Y-%m-%dT%H:%M").to_string()
}

/// The clock here, by the name other apps know it by.
pub(crate) fn local_zone(here: &TimeZone) -> Zone {
    match here.iana_name() {
        Some("UTC" | "Etc/UTC") => Zone::Utc,
        Some(name) => Zone::Named(name.to_string()),
        None => Zone::Floating,
    }
}

fn zone_name(zone: &Zone) -> Option<String> {
    match zone {
        Zone::Floating => None,
        Zone::Utc => Some("UTC".into()),
        Zone::Named(name) => Some(name.clone()),
    }
}

fn zone_of(name: Option<&str>) -> Zone {
    match name {
        None => Zone::Floating,
        Some("UTC" | "Etc/UTC") => Zone::Utc,
        Some(name) => Zone::Named(name.to_string()),
    }
}

/// An event's times as the editor shows them: on its own clock, and one written in UTC on
/// the clock here.
fn shown(when: &When, here: &TimeZone) -> (DateTime, Zone) {
    match when {
        When::Day(day) => (day.at(9, 0, 0, 0), local_zone(here)),
        When::At(at, Zone::Utc) => {
            let there = time::moment(*at, &TimeZone::UTC).to_zoned(here.clone());
            (there.datetime(), local_zone(here))
        }
        When::At(at, zone) => (*at, zone.clone()),
    }
}

pub(crate) fn event_draft(draft: &Draft, here: &TimeZone) -> EventDraft {
    let (start, zone) = shown(&draft.start, here);
    let (mut end, end_zone) = shown(&draft.end, here);
    let all_day = draft.start.is_day();
    if all_day {
        let last = end.date().checked_sub(1.day()).unwrap_or(end.date());
        end = last.max(start.date()).at(10, 0, 0, 0);
    }
    EventDraft {
        title: draft.title.clone(),
        place: draft.place.clone(),
        notes: draft.notes.clone(),
        link: draft.link.clone(),
        all_day,
        start: written(start),
        end: written(end),
        zone: zone_name(&zone),
        end_zone: zone_name(&end_zone),
        rule: draft
            .rule
            .as_deref()
            .and_then(Rule::read)
            .map(|r| rule(&r, &draft.start, here)),
        reminders: draft.alarms.clone(),
        guests: draft.guests.iter().map(EventPerson::from).collect(),
        free: draft.free,
        privacy: draft.privacy.into(),
        categories: draft.categories.clone(),
        was: serde_json::to_string(draft).unwrap_or_default(),
    }
}

impl EventDraft {
    /// What it was when the editor opened, and what it is now. What was left alone is as it
    /// was read, to the letter.
    pub(crate) fn read(&self, here: &TimeZone) -> Result<(Draft, Draft)> {
        let was: Draft = serde_json::from_str(&self.was)
            .map_err(|_| MiradorError::invalid("That event was not made here."))?;
        let before = event_draft(&was, here);
        let mut now = was.clone();
        now.title = self.title.trim().to_string();
        now.place = self.place.trim().to_string();
        now.notes = self.notes.trim().to_string();
        now.link = self.link.trim().to_string();
        for (new, (old, kept)) in [
            (&mut now.title, (&before.title, &was.title)),
            (&mut now.place, (&before.place, &was.place)),
            (&mut now.notes, (&before.notes, &was.notes)),
            (&mut now.link, (&before.link, &was.link)),
        ] {
            if *new == old.trim() {
                new.clone_from(kept);
            }
        }
        let times = |d: &EventDraft| {
            (
                d.all_day,
                d.start.clone(),
                d.end.clone(),
                d.zone.clone(),
                d.end_zone.clone(),
            )
        };
        if times(self) != times(&before) {
            if self.backwards()? {
                return Err(MiradorError::invalid("The event ends before it starts."));
            }
            let (start, end) = (read_time(&self.start)?, read_time(&self.end)?);
            (now.start, now.end) = if self.all_day {
                let last = end.date().max(start.date());
                let after = last
                    .checked_add(1.day())
                    .map_err(|_| MiradorError::invalid("That is not a day."))?;
                (When::Day(start.date()), When::Day(after))
            } else {
                (
                    When::At(start, zone_of(self.zone.as_deref())),
                    When::At(end, zone_of(self.end_zone.as_deref())),
                )
            };
        }
        // The end of a rule is written as its start's kind of time asks.
        if self.rule != before.rule || (self.rule.is_some() && self.all_day != before.all_day) {
            let edited = self.rule.as_ref();
            let edited = edited.map(|r| unrule(r, &now.start, here)).transpose()?;
            now.rule = edited.map(|r| r.write());
        }
        now.alarms.clone_from(&self.reminders);
        now.alarms.sort_unstable();
        now.alarms.dedup();
        if self.reminders == before.reminders {
            now.alarms.clone_from(&was.alarms);
        }
        if self.guests != before.guests {
            now.guests = self.guests.iter().cloned().map(Person::from).collect();
        }
        now.free = self.free;
        now.privacy = self.privacy.into();
        now.categories.clone_from(&self.categories);
        Ok((was, now))
    }

    /// Whether it ends before it starts, which no event can.
    fn backwards(&self) -> Result<bool> {
        let (start, end) = (read_time(&self.start)?, read_time(&self.end)?);
        if self.all_day {
            return Ok(end.date() < start.date());
        }
        if self.zone == self.end_zone {
            return Ok(end < start);
        }
        let at =
            |when: DateTime, zone: Option<&str>| Some(time::moment(when, &time::known(zone?)?));
        Ok(
            match (
                at(start, self.zone.as_deref()),
                at(end, self.end_zone.as_deref()),
            ) {
                (Some(start), Some(end)) => end < start,
                _ => false,
            },
        )
    }
}

/// Whether the event ends before it starts, so that it can't be saved. Memory only.
#[uniffi::export]
pub fn event_ends_before_start(draft: EventDraft) -> bool {
    draft.backwards().unwrap_or(true)
}

/// The draft with its start moved to `start`: its end moves with it, so the event stays as
/// long, and so do the days its rule names. Memory only.
#[uniffi::export]
pub fn event_draft_starting(draft: EventDraft, start: String) -> Result<EventDraft> {
    let mut draft = draft;
    let (from, to) = (read_time(&draft.start)?, read_time(&start)?);
    let length: SignedDuration = from.duration_until(read_time(&draft.end)?);
    draft.start = written(to);
    draft.end = written(to.checked_add(length).unwrap_or(to));
    if from.date() != to.date()
        && let Some(edited) = &mut draft.rule
        && !edited.custom
    {
        let zone = zone_of(draft.zone.as_deref());
        let at = |when: DateTime| When::At(when, zone.clone());
        let mut moved = unrule(edited, &at(from), &TimeZone::UTC)?;
        moved.moved(from.date(), to.date());
        *edited = EventRule {
            until: edited.until.clone(),
            ..rule(&moved, &at(to), &TimeZone::UTC)
        };
    }
    Ok(draft)
}

/// The rule with `weekday` (1 Monday to 7 Sunday) on it, or no longer, for a weekly event
/// that starts at `start`. The last one stays: a rule with none falls on the start's.
/// Memory only.
#[uniffi::export]
pub fn event_rule_toggling(rule: EventRule, weekday: u8, start: String) -> Result<EventRule> {
    let mut rule = rule;
    if !(1..=7).contains(&weekday) {
        return Err(MiradorError::invalid("That is not a weekday."));
    }
    if rule.weekdays.is_empty() {
        rule.weekdays = vec![RuleWeekday {
            weekday: number(read_time(&start)?.date().weekday()),
            which: 0,
        }];
    }
    match rule.weekdays.iter().position(|d| d.weekday == weekday) {
        Some(at) if rule.weekdays.len() > 1 => {
            rule.weekdays.remove(at);
        }
        Some(_) => {}
        None => {
            rule.weekdays.push(RuleWeekday { weekday, which: 0 });
            rule.weekdays.sort_by_key(|d| d.weekday);
        }
    }
    Ok(rule)
}

pub(crate) fn at(ms: i64) -> Result<Timestamp> {
    Timestamp::from_millisecond(ms).map_err(|_| MiradorError::invalid("That is not a time."))
}
