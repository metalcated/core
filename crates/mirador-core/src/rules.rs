//! Rules: what a filter matches when a search cannot say it. A search
//! (`query::Query`) has no pattern, no word of the text alone, no "is exactly", and no
//! "any of these" beside "but not those"; a rule has them all, as Outlook's rules do.
//!
//! - A rule is conditions, all of which must match (or, with `any`, one), and exceptions,
//!   none of which may. A condition is a part of the message (`Field`), how it is compared
//!   (`How`) and one or more values, any one of which is enough. Compared the other way
//!   around (`How::is_not`, "doesn't contain"), none of the values may be so.
//! - It is judged on this device, on what is known of a message (`filters::Probe`): the
//!   list's row settles what it can, and only a rule it cannot settle reads the message.
//! - Upper and lower case never matter, nor how a text's spaces and lines are broken, but
//!   for a pattern, which gets the text as it is.
//! - A rule a search can say after all is kept as that search (`Rule::to_search`), so what
//!   reads only searches (an older version, another device) has it too, and any search can
//!   be shown as conditions (`Rule::of_search`). One with a "doesn't contain" stays a rule,
//!   to be shown again as it was made: as a search it would come back as an exception.
//! - No server is asked to run one. For the mail already there, `Rule::narrowed` is what the
//!   account's own search can narrow it down to first.

use crate::filters::Probe;
use crate::mail::{self, Person};
use crate::query::{self, Group, Query, Term, What};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use std::fmt;

/// The most conditions and exceptions a rule has together.
pub const MAX_CONDITIONS: usize = 30;
/// The most values one condition has.
pub const MAX_VALUES: usize = 100;
/// The longest value, in bytes.
pub const MAX_VALUE: usize = 500;
/// How big a pattern may get once read (bytes): far more than any typed one, and little
/// enough that a list of filters stays small in memory.
const PATTERN_SIZE: usize = 1 << 20;

/// What mail must be like.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    /// One of `when` is enough; else all of them must match.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any: bool,
    pub when: Vec<Condition>,
    /// Mail that matches any of these is left alone.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unless: Vec<Condition>,
}

/// One thing a message must have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Condition {
    pub field: Field,
    #[serde(default)]
    pub how: How,
    /// Any one of them is enough (`How::is_not`: none of them may be so). None for
    /// `Field::Attachment`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
}

/// The part of a message a condition looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    /// Its sender's name or address.
    From,
    To,
    Cc,
    /// To or Cc.
    Recipient,
    Subject,
    /// Its text, without its subject and people.
    Body,
    /// Its subject or its text.
    Text,
    /// The name of a file attached to it.
    File,
    /// That it has a file attached: no value.
    Attachment,
    /// A search, in the search field's words ("delivery OR shipped").
    Words,
}

/// How a condition compares.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    #[default]
    Has,
    /// The whole of it. For a person: their whole address, or their whole name.
    Is,
    /// For a person: an address at this domain, or at one under it.
    At,
    Starts,
    Ends,
    /// Matches a regular expression (the `regex` crate's), anywhere in it.
    Pattern,
    // Each of them the other way around: none of the values may be so. Names of their own,
    // as they are saved, so that a version without them cannot take one for its opposite:
    // it reads no rule at all, which matches nothing (`Filter::rule`).
    HasNot,
    IsNot,
    AtNot,
    StartsNot,
    EndsNot,
    PatternNot,
}

impl How {
    /// How it compares, whichever way around.
    pub fn plain(self) -> How {
        match self {
            How::HasNot => How::Has,
            How::IsNot => How::Is,
            How::AtNot => How::At,
            How::StartsNot => How::Starts,
            How::EndsNot => How::Ends,
            How::PatternNot => How::Pattern,
            plain => plain,
        }
    }

    /// Whether it is the other way around: "doesn't contain", "is not".
    pub fn is_not(self) -> bool {
        self != self.plain()
    }
}

impl Field {
    pub const ALL: [Field; 10] = [
        Field::From,
        Field::To,
        Field::Cc,
        Field::Recipient,
        Field::Subject,
        Field::Body,
        Field::Text,
        Field::File,
        Field::Attachment,
        Field::Words,
    ];

    /// Whether it is about people.
    pub fn people(self) -> bool {
        matches!(self, Field::From | Field::To | Field::Cc | Field::Recipient)
    }

    /// The ways it can be compared, the usual one first.
    pub fn hows(self) -> &'static [How] {
        match self {
            Field::From | Field::To | Field::Cc | Field::Recipient => &[
                How::Has,
                How::HasNot,
                How::Is,
                How::IsNot,
                How::At,
                How::AtNot,
                How::Starts,
                How::StartsNot,
                How::Ends,
                How::EndsNot,
                How::Pattern,
                How::PatternNot,
            ],
            Field::Subject | Field::File => &[
                How::Has,
                How::HasNot,
                How::Is,
                How::IsNot,
                How::Starts,
                How::StartsNot,
                How::Ends,
                How::EndsNot,
                How::Pattern,
                How::PatternNot,
            ],
            // A whole text is never typed, and where one ends is a signature's business.
            Field::Body | Field::Text => &[How::Has, How::HasNot, How::Pattern, How::PatternNot],
            Field::Attachment | Field::Words => &[How::Has, How::HasNot],
        }
    }
}

/// Why a rule cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Problem {
    /// Nothing in it tells some mail from the rest: every message would match.
    MatchesEverything,
    /// A pattern that cannot be read, and what is wrong with it (in English, as the
    /// pattern's reader says it).
    Pattern { pattern: String, why: String },
    /// Words that are no search.
    NotASearch,
    /// A search word only Gmail's own search knows, which cannot be judged here.
    OnlyGmailKnows,
    /// Too many conditions, or a value that is too long.
    TooLong,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::MatchesEverything => f.write_str("Add something mail must have to match."),
            Problem::Pattern { why, .. } => write!(f, "This pattern cannot be read: {why}."),
            Problem::NotASearch => f.write_str("Type something to search for."),
            Problem::OnlyGmailKnows => {
                f.write_str("A filter cannot use a search word only Gmail knows.")
            }
            Problem::TooLong => f.write_str("The rule is too long."),
        }
    }
}

impl std::error::Error for Problem {}

/// One run of spaces or line breaks is one space, and none at the ends.
fn spaced(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

impl Condition {
    pub fn new(field: Field, how: How, value: impl Into<String>) -> Condition {
        Condition {
            field,
            how,
            values: vec![value.into()],
        }
    }

    pub fn attachment() -> Condition {
        Condition {
            field: Field::Attachment,
            how: How::Has,
            values: Vec::new(),
        }
    }

    /// Without what says nothing: a value of only spaces, one given twice. `None` when
    /// nothing is left, or it compares in a way its field cannot be.
    fn tidied(&self) -> Option<Condition> {
        if !self.field.hows().contains(&self.how) {
            return None;
        }
        if self.field == Field::Attachment {
            return Some(Condition {
                how: self.how,
                ..Condition::attachment()
            });
        }
        let mut values: Vec<String> = Vec::new();
        for value in &self.values {
            let value = match self.how.plain() {
                // Its spaces are part of it.
                How::Pattern => value.trim().to_string(),
                // "@shop.example" and "*.shop.example" are that domain.
                How::At => {
                    let value = value.trim();
                    let value = value.rsplit('@').next().unwrap_or(value);
                    value.trim_start_matches(['*', '.']).to_string()
                }
                _ => spaced(value),
            };
            if !value.is_empty() && !values.contains(&value) {
                values.push(value);
            }
        }
        (!values.is_empty()).then_some(Condition {
            field: self.field,
            how: self.how,
            values,
        })
    }

    /// Its values as search terms, where the account's search has a word for it: any one of
    /// them is enough. What it finds is not only what matches unless `How::Has` is asked.
    /// None for what a message must not have: searched for its opposite, an account would
    /// leave out mail that matches.
    fn terms(&self) -> Option<Vec<Term>> {
        if self.how == How::Pattern || self.how.is_not() {
            return None;
        }
        let term = |what: What| Term { not: false, what };
        if self.field == Field::Attachment {
            return Some(vec![term(What::Attachment)]);
        }
        let mut terms = Vec::new();
        for value in &self.values {
            let value = value.clone();
            match self.field {
                Field::From => terms.push(term(What::From(value))),
                Field::To => terms.push(term(What::To(value))),
                Field::Cc => terms.push(term(What::Cc(value))),
                Field::Recipient => {
                    terms.push(term(What::To(value.clone())));
                    terms.push(term(What::Cc(value)));
                }
                Field::Subject => terms.push(term(What::Subject(value))),
                Field::Body | Field::Text => terms.push(term(What::Text(value))),
                Field::File => terms.push(term(What::Filename(value))),
                Field::Attachment => {}
                Field::Words => match Query::parse(&value).ok()?.groups.as_slice() {
                    [Group(any)] => terms.extend(any.iter().cloned()),
                    // Several things at once are not one of several.
                    _ => return None,
                },
            }
        }
        (!terms.is_empty()).then_some(terms)
    }

    /// The labels its search looks in by name (`in:Name`) under the names they have now
    /// (`now`: `None` for one that keeps its name).
    pub(crate) fn follow(&mut self, now: impl Fn(&str) -> Option<String> + Copy) {
        if self.field == Field::Words {
            for value in &mut self.values {
                if let Some(search) = with_names(value, now) {
                    *value = search;
                }
            }
        }
    }

    /// Whether a search says exactly this, and not only something near it.
    fn is_a_search(&self) -> bool {
        self.how == How::Has && !matches!(self.field, Field::Body | Field::Text)
    }
}

/// A search as it is typed, if it can be: short enough, and read back as the same.
fn typed(query: &Query) -> Option<String> {
    let text = query.to_string();
    let same = Query::parse(&text).is_ok_and(|read| read == *query);
    (!query.is_empty() && same).then_some(text)
}

impl Rule {
    pub(crate) fn conditions_mut(&mut self) -> impl Iterator<Item = &mut Condition> {
        self.when.iter_mut().chain(&mut self.unless)
    }

    /// Without what says nothing (`Condition::tidied`).
    pub fn tidied(&self) -> Rule {
        let tidied = |list: &[Condition]| {
            let mut out: Vec<Condition> = Vec::new();
            for condition in list.iter().filter_map(Condition::tidied) {
                if !out.contains(&condition) {
                    out.push(condition);
                }
            }
            out
        };
        let when = tidied(&self.when);
        Rule {
            // One condition is all of them and any of them.
            any: self.any && when.len() > 1,
            when,
            unless: tidied(&self.unless),
        }
    }

    /// The search that says the same, when one does.
    pub fn to_search(&self) -> Option<String> {
        let rule = self.tidied();
        if !rule
            .when
            .iter()
            .chain(&rule.unless)
            .all(Condition::is_a_search)
        {
            return None;
        }
        let mut query = Query::default();
        if rule.any {
            let mut any = Vec::new();
            for condition in &rule.when {
                any.extend(condition.terms()?);
            }
            query.groups.push(Group(any));
        } else {
            for condition in &rule.when {
                // Words side by side are several groups.
                if let (Field::Words, [words]) = (condition.field, condition.values.as_slice()) {
                    query.groups.extend(Query::parse(words).ok()?.groups);
                } else {
                    query.groups.push(Group(condition.terms()?));
                }
            }
        }
        for condition in &rule.unless {
            for mut term in condition.terms()? {
                term.not = !term.not;
                query.groups.push(Group(vec![term]));
            }
        }
        typed(&query)
    }

    /// A search as conditions: what no condition says (dates, `in:`, an `OR` of different
    /// kinds beside something else that must match) stays a search, in one `Field::Words`.
    pub fn of_search(search: &str) -> Rule {
        let Ok(mut query) = Query::parse(search) else {
            return Rule {
                when: Condition::new(Field::Words, How::Has, search)
                    .tidied()
                    .into_iter()
                    .collect(),
                ..Rule::default()
            };
        };
        // One term as a condition, but for plain words, which stay a search.
        let one = |what: &What| -> Option<Condition> {
            let (field, value) = match what {
                What::From(v) => (Field::From, v),
                What::To(v) => (Field::To, v),
                What::Cc(v) => (Field::Cc, v),
                What::Subject(v) => (Field::Subject, v),
                What::Filename(v) => (Field::File, v),
                What::Attachment => return Some(Condition::attachment()),
                _ => return None,
            };
            Some(Condition::new(field, How::Has, value.clone()))
        };
        // Terms of one kind as one condition with several values; of several kinds as one
        // each.
        let gathered = |terms: &[Term]| -> Option<Vec<Condition>> {
            let mut out: Vec<Condition> = Vec::new();
            for term in terms {
                let condition = match &term.what {
                    _ if term.not => return None,
                    // Beside another kind, a plain word is its own.
                    What::Text(_) => {
                        let word = Query {
                            groups: vec![Group(vec![term.clone()])],
                        };
                        Condition::new(Field::Words, How::Has, word.to_string())
                    }
                    what => one(what)?,
                };
                match out.iter_mut().find(|c| c.field == condition.field) {
                    Some(same) => same.values.extend(condition.values),
                    None => out.push(condition),
                }
            }
            // Words alone stay a search.
            if matches!(out.as_slice(), [words] if words.field == Field::Words) {
                return None;
            }
            // To or Cc, of the same people.
            let at = |field: Field| out.iter().position(|c| c.field == field);
            if let (Some(to), Some(cc)) = (at(Field::To), at(Field::Cc))
                && out[to].values == out[cc].values
            {
                out[to].field = Field::Recipient;
                out.remove(cc);
            }
            Some(out)
        };
        let mut rule = Rule::default();
        let mut rest = Query::default();
        let mut without: Vec<Term> = Vec::new();
        // One `OR` of several kinds, with nothing beside it but exceptions, is any of them.
        let left_out = |group: &Group| matches!(group.0.as_slice(), [term] if term.not);
        let mut wanted = query.groups.iter().filter(|g| !left_out(g));
        let any = wanted
            .next()
            .filter(|_| wanted.next().is_none())
            .and_then(|group| gathered(&group.0))
            .filter(|when| when.len() > 1);
        if let Some(when) = any {
            rule.any = true;
            rule.when = when;
            query.groups.retain(left_out);
        }
        for group in query.groups {
            if let [term] = group.0.as_slice()
                && term.not
            {
                match one(&term.what) {
                    Some(condition) => {
                        match rule.unless.iter_mut().find(|c| c.field == condition.field) {
                            Some(same) => same.values.extend(condition.values),
                            None => rule.unless.push(condition),
                        }
                    }
                    None => without.push(Term {
                        not: false,
                        what: term.what.clone(),
                    }),
                }
                continue;
            }
            match gathered(&group.0) {
                Some(mut conditions) if conditions.len() == 1 => rule.when.append(&mut conditions),
                _ => rest.groups.push(group),
            }
        }
        if !rest.is_empty() {
            let words = Condition::new(Field::Words, How::Has, rest.to_string());
            rule.when.push(words);
        }
        if !without.is_empty() {
            let words = Query {
                groups: vec![Group(without)],
            };
            let words = Condition::new(Field::Words, How::Has, words.to_string());
            rule.unless.push(words);
        }
        rule
    }

    /// The search that finds the mail already there that may match, to judge only that:
    /// `None` when it can be anywhere (a pattern alone, or only what mail must not have). It finds what the account's own
    /// search finds: on Gmail, whole words.
    pub fn narrowed(&self) -> Option<String> {
        let rule = self.tidied();
        let mut query = Query::default();
        if rule.any {
            let mut any = Vec::new();
            for condition in &rule.when {
                any.extend(condition.terms()?);
            }
            query.groups.push(Group(any));
            return typed(&query);
        }
        for condition in &rule.when {
            let mut wider = query.clone();
            match (condition.field, condition.values.as_slice()) {
                (Field::Words, [words]) if !condition.how.is_not() => {
                    wider
                        .groups
                        .extend(Query::parse(words).unwrap_or_default().groups);
                }
                _ => wider.groups.extend(condition.terms().map(Group)),
            }
            // One that cannot be typed (a quote in it, too long together) is left out.
            if typed(&wider).is_some() {
                query = wider;
            }
        }
        typed(&query)
    }

    /// Why it cannot be used, if so.
    pub fn problem(&self) -> Option<Problem> {
        Ready::of(self).err()
    }
}

/// A rule ready to judge with: its patterns and searches read.
pub(crate) struct Ready {
    any: bool,
    when: Vec<Test>,
    unless: Vec<Test>,
}

struct Test {
    field: Field,
    /// How it compares, whichever way around (`How::plain`).
    how: How,
    /// The other way around: it matches what is not so.
    not: bool,
    /// In lowercase, their spaces single; none for a pattern or a search.
    values: Vec<String>,
    patterns: Vec<Regex>,
    searches: Vec<Query>,
}

/// Whether any answer is yes: `None` when none is and one is not known.
fn any_of(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    let mut unknown = false;
    for answer in answers {
        match answer {
            Some(true) => return Some(true),
            Some(false) => {}
            None => unknown = true,
        }
    }
    (!unknown).then_some(false)
}

fn all_of(answers: impl Iterator<Item = Option<bool>>) -> Option<bool> {
    any_of(answers.map(|a| a.map(|yes| !yes))).map(|none| !none)
}

/// A pattern, read: case never matters, and `^` and `$` are a line's.
fn pattern(text: &str) -> Result<Regex, Problem> {
    RegexBuilder::new(text)
        .case_insensitive(true)
        .multi_line(true)
        .size_limit(PATTERN_SIZE)
        .dfa_size_limit(PATTERN_SIZE)
        .build()
        .map_err(|error| Problem::Pattern {
            pattern: text.to_string(),
            why: match &error {
                regex::Error::CompiledTooBig(_) => "it is too big".into(),
                // The reader draws the pattern with a mark under it: its last line says why.
                _ => {
                    let said = error.to_string();
                    let last = said.lines().last().unwrap_or_default().trim();
                    last.trim_start_matches("error: ").to_string()
                }
            },
        })
}

impl Test {
    fn of(condition: &Condition) -> Result<Test, Problem> {
        let mut test = Test {
            field: condition.field,
            how: condition.how.plain(),
            not: condition.how.is_not(),
            values: Vec::new(),
            patterns: Vec::new(),
            searches: Vec::new(),
        };
        if condition.values.len() > MAX_VALUES
            || condition.values.iter().any(|v| v.len() > MAX_VALUE)
        {
            return Err(Problem::TooLong);
        }
        for value in &condition.values {
            if test.how == How::Pattern {
                test.patterns.push(pattern(value)?);
            } else if condition.field == Field::Words {
                let query = Query::parse(value).map_err(|_| Problem::NotASearch)?;
                if query.terms().any(|t| matches!(t.what, What::Gmail(_))) {
                    return Err(Problem::OnlyGmailKnows);
                }
                test.searches.push(query);
            } else {
                test.values.push(value.to_lowercase());
            }
        }
        Ok(test)
    }

    /// Whether it tells some mail from the rest: not a pattern anything matches, nor a
    /// search every new message matches. The other way around, those match nothing.
    fn picks(&self) -> bool {
        let anything = |p: &Regex| p.is_match("") && p.is_match("\u{2}") && p.is_match("x\u{2}q 7");
        !self.patterns.iter().any(anything) && self.searches.iter().all(crate::filters::picks)
    }

    /// Whether `text` is as the condition has it. `read`: it is the text itself, not a
    /// preview of it; `whole`: all of it.
    fn text(&self, text: &str, folded: &str, read: bool, whole: bool) -> Option<bool> {
        let found = match self.how {
            How::Has => self.values.iter().any(|v| folded.contains(v.as_str())),
            How::Pattern if read => self.patterns.iter().any(|p| p.is_match(text)),
            How::Starts if read => self.values.iter().any(|v| folded.starts_with(v.as_str())),
            How::Ends if whole => self.values.iter().any(|v| folded.ends_with(v.as_str())),
            How::Is if whole => self.values.iter().any(|v| folded == v),
            _ => return None,
        };
        (found || whole).then_some(found)
    }

    fn line(&self, text: &str) -> bool {
        let folded = spaced(text).to_lowercase();
        self.text(text, &folded, true, true) == Some(true)
    }

    fn person(&self, (name, address): &(String, String)) -> bool {
        match self.how {
            How::At => {
                let address = address.trim().trim_end_matches('>').to_lowercase();
                let domain = address.rsplit_once('@').map_or("", |(_, domain)| domain);
                self.values.iter().any(|v| {
                    domain
                        .strip_suffix(v.as_str())
                        .is_some_and(|before| before.is_empty() || before.ends_with('.'))
                })
            }
            // As written too, for a pattern about both.
            How::Pattern => {
                self.line(name)
                    || self.line(address)
                    || (!name.is_empty() && self.line(&format!("{name} <{address}>")))
            }
            _ => self.line(name) || self.line(address),
        }
    }

    fn matches(&self, probe: &Probe, label: &impl Fn(&str) -> Option<String>) -> Option<bool> {
        self.so(probe, label).map(|so| so != self.not)
    }

    /// Whether the message is so, whichever way around it is asked.
    fn so(&self, probe: &Probe, label: &impl Fn(&str) -> Option<String>) -> Option<bool> {
        let people = |people: &Option<Vec<(String, String)>>| {
            people
                .as_ref()
                .map(|people| people.iter().any(|p| self.person(p)))
        };
        let subject = || Some(self.line(&probe.subject));
        let body = || self.text(&probe.body, probe.folded(), probe.read, probe.whole);
        match self.field {
            Field::From => Some(self.person(&probe.from)),
            Field::To => people(&probe.to),
            Field::Cc => people(&probe.cc),
            Field::Recipient => any_of([people(&probe.to), people(&probe.cc)].into_iter()),
            Field::Subject => subject(),
            Field::Body => body(),
            Field::Text => match subject() {
                Some(true) => Some(true),
                _ => body(),
            },
            Field::File => probe
                .files
                .as_ref()
                .map(|files| files.iter().any(|name| self.line(name))),
            Field::Attachment => probe.attached,
            Field::Words => any_of(self.searches.iter().map(|q| probe.matches(q, label))),
        }
    }
}

impl Ready {
    /// Reads a rule: an error when it cannot be used.
    pub(crate) fn of(rule: &Rule) -> Result<Ready, Problem> {
        let rule = rule.tidied();
        if rule.when.len() + rule.unless.len() > MAX_CONDITIONS {
            return Err(Problem::TooLong);
        }
        let tests = |list: &[Condition]| list.iter().map(Test::of).collect::<Result<Vec<_>, _>>();
        let ready = Ready {
            any: rule.any,
            when: tests(&rule.when)?,
            unless: tests(&rule.unless)?,
        };
        let picks = if ready.any {
            ready.when.iter().all(Test::picks)
        } else {
            ready.when.iter().any(Test::picks)
        };
        if !picks {
            return Err(Problem::MatchesEverything);
        }
        Ok(ready)
    }

    /// Whether a message matches: `None` when what is known of it cannot tell.
    pub(crate) fn matches(
        &self,
        probe: &Probe,
        label: &impl Fn(&str) -> Option<String>,
    ) -> Option<bool> {
        let mut when = self.when.iter().map(|test| test.matches(probe, label));
        let matched = if self.any {
            any_of(&mut when)
        } else {
            all_of(&mut when)
        };
        let excepted = || any_of(self.unless.iter().map(|test| test.matches(probe, label)));
        match matched {
            Some(false) => Some(false),
            Some(true) => excepted().map(|yes| !yes),
            // Not worth reading the message for one that is an exception anyway.
            None => (excepted() == Some(true)).then_some(false),
        }
    }

    /// The searches in it.
    pub(crate) fn searches(&self) -> impl Iterator<Item = &Query> {
        self.when
            .iter()
            .chain(&self.unless)
            .flat_map(|test| &test.searches)
    }

    pub(crate) fn searches_mut(&mut self) -> impl Iterator<Item = &mut Query> {
        self.when
            .iter_mut()
            .chain(&mut self.unless)
            .flat_map(|test| &mut test.searches)
    }
}

/// A condition offered for mail like one message (`suggestions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suggested {
    /// Its sender's address.
    Sender,
    /// Anyone at its sender's domain.
    Domain,
    /// Its subject's words.
    Subject,
    /// Subjects like its own, whatever the numbers and dates in it.
    SubjectLike,
    /// The tag its subject starts with ("[mirador/desktop]").
    Tag,
    /// The address it was sent to, when that says something: an alias, one with a "+tag",
    /// or a list's.
    SentTo,
}

/// The conditions worth offering for a new rule about mail like one message, the best
/// first. `to`: its recipients; `own`: the account's addresses, its main one first.
pub fn suggestions(
    from: &Person,
    to: &[Person],
    subject: &str,
    own: &[String],
) -> Vec<(Suggested, Condition)> {
    let mut out = Vec::new();
    let sender = from.address.trim().to_lowercase();
    if mail::is_address(&sender) {
        let condition = Condition::new(Field::From, How::Is, sender.clone());
        out.push((Suggested::Sender, condition));
        // Everyone at gmail.com is no one in particular.
        let domain = sender.rsplit_once('@').map_or("", |(_, domain)| domain);
        if !crate::avatars::is_personal(domain) {
            let domain = mail::organisation(domain).unwrap_or_else(|| domain.to_string());
            let condition = Condition::new(Field::From, How::At, domain);
            out.push((Suggested::Domain, condition));
        }
    }
    let topic = topic(&spaced(subject)).to_string();
    let tag = topic
        .strip_prefix('[')
        .and_then(|rest| rest.split_once(']'))
        .filter(|(tag, rest)| !tag.trim().is_empty() && !rest.trim().is_empty())
        .map(|(tag, _)| format!("[{tag}]"));
    if let Some(tag) = tag {
        let condition = Condition::new(Field::Subject, How::Has, tag);
        out.push((Suggested::Tag, condition));
    }
    if !topic.is_empty() && topic.len() <= MAX_VALUE {
        let condition = Condition::new(Field::Subject, How::Has, topic.clone());
        out.push((Suggested::Subject, condition));
    }
    if let Some(like) = subject_like(&topic) {
        let condition = Condition::new(Field::Subject, How::Pattern, like);
        out.push((Suggested::SubjectLike, condition));
    }
    if let Some(address) = telling_recipient(to, own) {
        let condition = Condition::new(Field::Recipient, How::Is, address);
        out.push((Suggested::SentTo, condition));
    }
    out
}

/// The recipient that says what the mail is about: one of the user's other addresses, their
/// address with a "+tag", or, where none of theirs is there, the first (a list's).
fn telling_recipient(to: &[Person], own: &[String]) -> Option<String> {
    let addresses: Vec<String> = to
        .iter()
        .map(|p| p.address.trim().to_lowercase())
        .filter(|a| mail::is_address(a))
        .collect();
    let main = own.first()?.trim().to_lowercase();
    let own: Vec<String> = own.iter().map(|a| a.trim().to_lowercase()).collect();
    // Without its "+tag".
    let bare = |address: &str| -> String {
        match address.rsplit_once('@') {
            Some((name, domain)) => {
                format!("{}@{domain}", name.split('+').next().unwrap_or(name))
            }
            None => address.to_string(),
        }
    };
    let mine = |address: &String| own.contains(address) || own.contains(&bare(address));
    let found = if addresses.iter().any(mine) {
        addresses.iter().find(|a| mine(a) && **a != main)
    } else {
        addresses.first()
    };
    found.cloned()
}

/// A subject without the reply and forward marks before it, in the languages mail commonly
/// has them ("Re:", "Fwd:", "AW:", "RE[2]:", repeated).
pub fn topic(subject: &str) -> &str {
    const MARKS: &[&str] = &[
        "re", "fw", "fwd", "aw", "wg", "sv", "vs", "vb", "tr", "rv", "antw", "odp", "res", "enc",
        "ynt", "ilt", "rif", "doorst",
    ];
    let mut rest = subject.trim();
    while let Some((head, tail)) = rest.split_once(':') {
        let mark = head
            .trim()
            .trim_end_matches(|c: char| c.is_ascii_digit() || "[]()".contains(c))
            .to_ascii_lowercase();
        if !MARKS.contains(&mark.as_str()) {
            break;
        }
        rest = tail.trim_start();
    }
    rest
}

/// Month names as mail in English has them: what else changes from one notice to the next.
const MONTHS: [&str; 24] = [
    "jan",
    "january",
    "feb",
    "february",
    "mar",
    "march",
    "apr",
    "april",
    "may",
    "jun",
    "june",
    "jul",
    "july",
    "aug",
    "august",
    "sep",
    "sept",
    "september",
    "oct",
    "october",
    "nov",
    "november",
    "dec",
    "december",
];

/// A pattern for subjects like this one: each number any number, each code with letters and
/// numbers any code, a month beside a number any month. `None` when it has nothing of the
/// kind, or nothing but.
fn subject_like(subject: &str) -> Option<String> {
    let words: Vec<&str> = subject.split(' ').filter(|w| !w.is_empty()).collect();
    let has_digit = |word: &str| word.chars().any(|c| c.is_ascii_digit());
    let bare = |word: &str| {
        word.trim_matches(|c: char| !c.is_alphanumeric())
            .to_lowercase()
    };
    let month = |i: usize| {
        MONTHS.contains(&bare(words[i]).as_str())
            && (i.checked_sub(1).is_some_and(|i| has_digit(words[i]))
                || words.get(i + 1).is_some_and(|w| has_digit(w)))
    };
    let mut changed = false;
    let mut kept = 0;
    let mut out = Vec::new();
    for (i, word) in words.iter().enumerate() {
        let core = word.trim_matches(|c: char| !c.is_alphanumeric());
        let start = word.find(core).unwrap_or(0);
        let (before, after) = (&word[..start], &word[start + core.len()..]);
        if month(i) {
            changed = true;
            out.push(format!("{}\\w+{}", escaped(before), escaped(after)));
        } else if has_digit(word) {
            changed = true;
            // Letters and numbers in turn ("A1B2C3") are a code; else each number alone.
            let turns = core
                .as_bytes()
                .windows(2)
                .filter(|w| w[0].is_ascii_alphabetic() && w[1].is_ascii_digit())
                .count();
            out.push(if turns > 1 {
                format!("{}\\S+{}", escaped(before), escaped(after))
            } else {
                numbers(word)
            });
        } else {
            kept += core.chars().count();
            out.push(escaped(word));
        }
    }
    let pattern = out.join(" ");
    (changed && kept >= 3 && pattern.len() <= MAX_VALUE).then_some(pattern)
}

/// A word with each run of digits any number.
fn numbers(word: &str) -> String {
    let mut out = String::new();
    let mut digits = false;
    for c in word.chars() {
        if c.is_ascii_digit() {
            if !digits {
                out.push_str("\\d+");
            }
        } else {
            out.push_str(&escaped(c.encode_utf8(&mut [0; 4])));
        }
        digits = c.is_ascii_digit();
    }
    out
}

/// `text` in a pattern, as itself. Only what means something there is escaped (not "#" or
/// "-", as `regex::escape` does), so it stays easy to read and change.
fn escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Whether a search says `me`, which only the account's own addresses can answer.
pub(crate) fn says_me(query: &Query) -> bool {
    query.with_me(&["someone@example.com"]) != *query
}

/// A search with the labels it names (`in:Name`) by the names `now` gives them: `None` when
/// it names none of those, or could not be typed with them.
pub(crate) fn with_names(search: &str, now: impl Fn(&str) -> Option<String>) -> Option<String> {
    let mut query = Query::parse(search).ok()?;
    let mut changed = false;
    for term in query.groups.iter_mut().flat_map(|group| &mut group.0) {
        if let What::In(query::Place::Named(name)) = &mut term.what
            && let Some(to) = now(name)
        {
            *name = to;
            changed = true;
        }
    }
    changed.then(|| typed(&query)).flatten()
}

/// The labels a search names (`in:Name`), in lowercase.
pub(crate) fn names(query: &Query) -> impl Iterator<Item = String> {
    query.terms().filter_map(|term| match &term.what {
        What::In(query::Place::Named(name)) => Some(name.to_lowercase()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filters::{self, Effort, Filter, Sample};
    use crate::store::Store;
    use crate::testing::Fake;
    use std::sync::Arc;

    fn all(when: Vec<Condition>) -> Rule {
        Rule {
            when,
            ..Rule::default()
        }
    }

    fn one(field: Field, how: How, value: &str) -> Rule {
        all(vec![Condition::new(field, how, value)])
    }

    fn filter(rule: Rule) -> Filter {
        Filter {
            rule: Some(rule),
            star: true,
            ..Filter::default()
        }
    }

    /// A message with this text, from Ana at Parcel, to me and copied to a list.
    fn parcel(subject: &str, body: &str) -> Probe {
        let person = |name: &str, address: &str| (name.to_string(), address.to_string());
        let mut probe = Probe::blank();
        probe.from = person("Ana Parcel", "Ana@Mail.Parcel.example");
        probe.to = Some(vec![person("Me", "me@example.com")]);
        probe.cc = Some(vec![person("", "team@lists.example")]);
        probe.subject = subject.into();
        probe.body = body.into();
        probe.files = Some(vec!["Label 42.pdf".into()]);
        probe.attached = Some(true);
        (probe.read, probe.whole) = (true, true);
        probe
    }

    fn says(rule: &Rule, probe: &Probe) -> Option<bool> {
        Ready::of(rule).unwrap().matches(probe, &|_| None)
    }

    #[test]
    fn each_part_of_a_message_is_compared_each_way() {
        let mail = parcel(
            "Your order  #1234 has shipped",
            "Hello Mike,\nyour parcel is\non its way.\nTotal: 12.50 EUR",
        );
        for (field, how, value, expected) in [
            (Field::From, How::Has, "ana", true),
            (Field::From, How::Has, "PARCEL.example", true),
            (Field::From, How::Is, "ana@mail.parcel.example", true),
            (Field::From, How::Is, "ana parcel", true),
            // Part of an address is not that address.
            (Field::From, How::Is, "na@mail.parcel.example", false),
            (Field::From, How::At, "parcel.example", true),
            (Field::From, How::At, "@mail.parcel.example", true),
            (Field::From, How::At, "*.parcel.example", true),
            // Not the end of another domain's name.
            (Field::From, How::At, "cel.example", false),
            (Field::From, How::Starts, "ana@", true),
            (Field::From, How::Ends, "@mail.parcel.example", true),
            (Field::From, How::Pattern, r"^ana@.*\.example$", true),
            (Field::From, How::Pattern, r"^Ana Parcel <", true),
            (Field::To, How::Is, "me@example.com", true),
            (Field::To, How::Has, "team", false),
            (Field::Cc, How::Has, "team", true),
            (Field::Recipient, How::At, "lists.example", true),
            (Field::Subject, How::Has, "order #1234", true),
            (Field::Subject, How::Starts, "your order", true),
            (Field::Subject, How::Ends, "shipped", true),
            (
                Field::Subject,
                How::Is,
                "your order #1234 HAS shipped",
                true,
            ),
            (Field::Subject, How::Is, "your order", false),
            (Field::Subject, How::Pattern, r"order\s+#\d{4}\b", true),
            (Field::Subject, How::Pattern, r"^order", false),
            // The text alone: the subject is not in it, and a line break is a space.
            (Field::Body, How::Has, "parcel is on its way", true),
            (Field::Body, How::Has, "shipped", false),
            (Field::Body, How::Pattern, r"^total: \d+\.\d\d eur$", true),
            (Field::Text, How::Has, "shipped", true),
            (Field::Text, How::Has, "on its way", true),
            (Field::File, How::Ends, ".pdf", true),
            (Field::File, How::Pattern, r"^label \d+", true),
            (Field::Words, How::Has, "delivery OR parcel", false),
        ] {
            let rule = one(field, how, value);
            assert_eq!(
                says(&rule, &mail),
                Some(expected),
                "{field:?} {how:?} {value}"
            );
            // And the other way around, whatever it is compared with.
            let not = |h: &&How| h.is_not() && h.plain() == how;
            let not = *field.hows().iter().find(not).unwrap();
            let rule = one(field, not, value);
            assert_eq!(
                says(&rule, &mail),
                Some(!expected),
                "{field:?} {not:?} {value}"
            );
        }
        let attached = Condition::attachment();
        let none = Condition {
            how: How::HasNot,
            ..attached.clone()
        };
        assert_eq!(says(&all(vec![attached]), &mail), Some(true));
        assert_eq!(says(&all(vec![none.clone()]), &mail), Some(false));
        assert_eq!(all(vec![none.clone()]).tidied().when, [none]);
    }

    #[test]
    fn what_mail_must_not_have_is_none_of_the_values_and_enough_by_itself() {
        let mail = parcel("Your invoice", "Pay by Friday");
        let not = |field, values: &[&str]| {
            all(vec![Condition {
                field,
                how: How::HasNot,
                values: values.iter().map(|v| v.to_string()).collect(),
            }])
        };
        for (rule, expected) in [
            (not(Field::Body, &["monday", "tuesday"]), true),
            (not(Field::Body, &["monday", "friday"]), false),
            (not(Field::Text, &["invoice"]), false),
            (not(Field::Text, &["receipt"]), true),
            // Neither of the people it went to, in To or Cc.
            (not(Field::Recipient, &["lists.example"]), false),
            (not(Field::Recipient, &["sales@"]), true),
        ] {
            assert_eq!(says(&rule, &mail), Some(expected), "{rule:?}");
            assert_eq!(filter(rule).problem(), None);
        }
        // Until the message is read, only what is in its preview is known.
        let mut row = parcel("Your invoice", "Pay by Friday");
        (row.read, row.whole) = (false, false);
        assert_eq!(says(&not(Field::Body, &["friday"]), &row), Some(false));
        assert_eq!(says(&not(Field::Body, &["monday"]), &row), None);
        // One that nothing can match tells no mail from the rest.
        assert_eq!(
            filter(one(Field::Subject, How::PatternNot, ".*")).problem(),
            Some(Problem::MatchesEverything)
        );
    }

    #[test]
    fn what_mail_must_not_have_is_kept_and_shown_again_as_it_was_made() {
        let rule = all(vec![
            Condition::new(Field::From, How::Has, "ana"),
            Condition::new(Field::Subject, How::HasNot, "receipt"),
        ]);
        assert_eq!(rule.to_search(), None);
        let store = Store::temp();
        let saved = filters::save(&store, filter(rule.clone())).unwrap();
        assert_eq!(saved.as_rule(), rule);
        assert_eq!(filters::list(&store), std::slice::from_ref(&saved));
        // A version that does not know it reads no rule, never its opposite.
        let text = serde_json::to_string(&saved).unwrap();
        assert!(text.contains("\"has_not\""), "{text}");
        // The account's own search is asked only for what mail must have.
        assert_eq!(rule.narrowed().as_deref(), Some("from:ana"));
        let any = Rule { any: true, ..rule };
        assert_eq!(any.narrowed(), None);
        for how in [How::HasNot, How::IsNot, How::PatternNot] {
            assert_eq!(one(Field::Subject, how, "ad").narrowed(), None);
        }
        assert_eq!(one(Field::Words, How::HasNot, "from:ben").narrowed(), None);
    }

    #[test]
    fn all_any_and_exceptions_add_up() {
        let mail = parcel("Your invoice", "Pay by Friday");
        let from = Condition::new(Field::From, How::At, "parcel.example");
        let invoice = Condition::new(Field::Subject, How::Has, "invoice");
        let receipt = Condition::new(Field::Subject, How::Has, "receipt");
        let friday = Condition::new(Field::Body, How::Pattern, "fri(day)?");
        let rule = |any: bool, when: &[&Condition], unless: &[&Condition]| Rule {
            any,
            when: when.iter().map(|c| (*c).clone()).collect(),
            unless: unless.iter().map(|c| (*c).clone()).collect(),
        };
        for (rule, expected) in [
            (rule(false, &[&from, &invoice], &[]), true),
            (rule(false, &[&from, &receipt], &[]), false),
            (rule(true, &[&receipt, &invoice], &[]), true),
            (rule(false, &[&from], &[&friday]), false),
            (rule(true, &[&from, &receipt], &[&receipt]), true),
        ] {
            assert_eq!(says(&rule, &mail), Some(expected), "{rule:?}");
        }
        // Several values: any one is enough.
        let either = all(vec![Condition {
            values: vec!["receipt".into(), "invoice".into()],
            ..invoice.clone()
        }]);
        assert_eq!(says(&either, &mail), Some(true));
    }

    #[test]
    fn a_row_settles_what_it_can_and_leaves_the_rest_to_the_message() {
        let mut row = parcel("Your invoice", "Pay by Fri");
        (row.to, row.cc, row.files, row.attached) = (None, None, None, None);
        (row.read, row.whole) = (false, false);
        let settled = |rule: Rule| says(&rule, &row);
        assert_eq!(
            settled(one(Field::Subject, How::Pattern, "^your")),
            Some(true)
        );
        assert_eq!(
            settled(one(Field::Subject, How::Has, "receipt")),
            Some(false)
        );
        // Words the preview has are in the text; those it lacks may be, and what a pattern
        // finds there need not be in the whole.
        assert_eq!(settled(one(Field::Body, How::Has, "pay by")), Some(true));
        assert_eq!(settled(one(Field::Body, How::Has, "friday")), None);
        assert_eq!(settled(one(Field::Body, How::Pattern, "fri$")), None);
        assert_eq!(settled(one(Field::To, How::Has, "me")), None);
        // One that cannot match, whatever the text says, is settled.
        let subject = Condition::new(Field::Subject, How::Has, "receipt");
        let body = Condition::new(Field::Body, How::Has, "friday");
        assert_eq!(
            settled(all(vec![body.clone(), subject.clone()])),
            Some(false)
        );
        let excepted = Rule {
            when: vec![body.clone()],
            unless: vec![Condition::new(Field::Subject, How::Has, "invoice")],
            ..Rule::default()
        };
        assert_eq!(settled(excepted), Some(false));
        // Text cut short, or still encrypted, may have what an exception looks for.
        row.read = true;
        let mut cut = one(Field::Subject, How::Has, "invoice");
        cut.unless = vec![body];
        assert_eq!(says(&cut, &row), None);
    }

    #[test]
    fn a_rule_a_search_can_say_is_kept_as_that_search_and_shown_as_conditions_again() {
        for search in [
            "from:ana@parcel.example",
            "from:ana OR from:ben",
            "from:parcel.example subject:\"your order\" has:attachment",
            "from:ana OR subject:invoice",
            "from:ana filename:label delivery OR shipped",
            "from:ana -subject:receipt -has:attachment -ad -\"black friday\"",
            "from:ana from:parcel",
            "to:team OR cc:team",
            "invoice before:2026-01-01 in:Work",
            "invoice",
            "from:ana OR invoice",
            "from:ana OR subject:invoice -from:ben -ad",
            "from:ana OR subject:invoice to:team",
        ] {
            let rule = Rule::of_search(search);
            let said = rule.to_search();
            let again = Query::parse(said.as_deref().unwrap_or_default()).unwrap();
            // The same terms, in the order the conditions have them.
            let sorted = |query: &Query| {
                let mut groups: Vec<String> =
                    query.groups.iter().map(|g| format!("{g:?}")).collect();
                groups.sort();
                groups
            };
            let first = Query::parse(search).unwrap();
            assert_eq!(sorted(&again), sorted(&first), "{search} as {rule:?}");
        }
        let rule = Rule::of_search("from:ana OR from:ben -ad subject:\"your order\"");
        assert_eq!(
            rule.when,
            [
                Condition {
                    values: vec!["ana".into(), "ben".into()],
                    ..Condition::new(Field::From, How::Has, "")
                },
                Condition::new(Field::Subject, How::Has, "your order"),
            ]
        );
        assert_eq!(rule.unless, [Condition::new(Field::Words, How::Has, "ad")]);
        assert!(!rule.any);
        assert!(Rule::of_search("from:ana OR subject:invoice").any);
        let rule = Rule::of_search("from:ana OR subject:invoice -from:ben -ad");
        assert!(rule.any);
        assert_eq!((rule.when.len(), rule.unless.len()), (2, 2));
        // A plain word beside another kind, and To or Cc among others.
        assert_eq!(
            Rule::of_search("from:ana OR invoice OR \"your order\" OR to:team OR cc:team").when,
            [
                Condition::new(Field::From, How::Has, "ana"),
                Condition {
                    values: vec!["invoice".into(), "\"your order\"".into()],
                    ..Condition::new(Field::Words, How::Has, "")
                },
                Condition::new(Field::Recipient, How::Has, "team"),
            ]
        );
        assert_eq!(
            Rule::of_search("from:ana OR subject:invoice to:team")
                .when
                .len(),
            2
        );
        assert_eq!(
            Rule::of_search("to:team OR cc:team").when,
            [Condition::new(Field::Recipient, How::Has, "team")]
        );
        assert!(Rule::of_search("").when.is_empty());
    }

    #[test]
    fn what_no_search_says_stays_a_rule() {
        for rule in [
            one(Field::Subject, How::Pattern, r"#\d+"),
            one(Field::From, How::Is, "ana@parcel.example"),
            one(Field::From, How::At, "parcel.example"),
            one(Field::Body, How::Has, "unsubscribe"),
            // A quote would end the phrase early.
            one(Field::Subject, How::Has, "the \"big\" sale"),
            one(Field::Subject, How::Has, &"long ".repeat(110)),
        ] {
            assert_eq!(rule.to_search(), None, "{rule:?}");
        }
        let saved = filters::checked(filter(one(Field::From, How::Has, " Ana  B "))).unwrap();
        assert_eq!((saved.query.as_str(), saved.rule), ("from:\"Ana B\"", None));
        let kept = one(Field::From, How::At, "@Parcel.example ");
        let saved = filters::checked(filter(kept)).unwrap();
        assert_eq!(saved.query, "");
        assert_eq!(
            saved.rule,
            Some(one(Field::From, How::At, "Parcel.example"))
        );
    }

    #[test]
    fn a_rule_that_cannot_be_used_says_why() {
        let problem = |rule: Rule| filter(rule).problem();
        assert_eq!(problem(Rule::default()), Some(Problem::MatchesEverything));
        for everything in [".*", "", "a*", "x?", "|"] {
            assert_eq!(
                problem(one(Field::Subject, How::Pattern, everything)),
                Some(Problem::MatchesEverything),
                "{everything}"
            );
        }
        // No subject at all is something.
        assert_eq!(problem(one(Field::Subject, How::Pattern, "^$")), None);
        let Some(Problem::Pattern { pattern, why }) =
            problem(one(Field::Subject, How::Pattern, "order (\\d+"))
        else {
            panic!("a group left open");
        };
        assert_eq!(
            (pattern.as_str(), why.as_str()),
            ("order (\\d+", "unclosed group")
        );
        assert!(matches!(
            problem(one(Field::Body, How::Pattern, r"\w{500}{500}")),
            Some(Problem::Pattern { .. })
        ));
        assert_eq!(
            problem(one(Field::Subject, How::Has, &"x".repeat(501))),
            Some(Problem::TooLong)
        );
        let many = (0..31).map(|n| Condition::new(Field::Subject, How::Is, n.to_string()));
        assert_eq!(problem(all(many.collect())), Some(Problem::TooLong));
        assert_eq!(
            problem(one(Field::Words, How::Has, "list:news.example")),
            Some(Problem::OnlyGmailKnows)
        );
        // One of several that every message matches makes all of them match.
        let mut any = one(Field::Subject, How::Has, "invoice");
        any.any = true;
        any.when
            .push(Condition::new(Field::Words, How::Has, "is:unread"));
        assert_eq!(problem(any.clone()), Some(Problem::MatchesEverything));
        any.any = false;
        assert_eq!(problem(any), None);
        // What a condition cannot compare is no condition.
        assert!(one(Field::Body, How::Is, "x").tidied().when.is_empty());
    }

    #[test]
    fn a_hostile_pattern_ends_at_once() {
        let mail = parcel("Hi", &"a".repeat(200_000));
        let start = std::time::Instant::now();
        assert_eq!(
            says(&one(Field::Body, How::Pattern, "(a+)+b"), &mail),
            Some(false)
        );
        assert!(start.elapsed().as_secs() < 20);
    }

    #[test]
    fn new_mail_goes_through_a_rule_which_reads_only_what_it_must() {
        let fake = Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        let store = Store::temp();
        // The fake's text is "Body of <id>", its subject "Subject <id>".
        let mut rule = one(Field::Body, How::Pattern, r"^body of or\w+$");
        rule.when
            .push(Condition::new(Field::From, How::At, "example.com"));
        let mut saved = filter(rule);
        saved.archive = true;
        filters::save(&store, saved).unwrap();
        fake.add(Fake::thread("order", &["INBOX", "UNREAD"], 5));
        fake.add(Fake::thread("ana", &["INBOX", "UNREAD"], 6));
        let ids = vec!["order".to_string(), "ana".to_string()];
        let told = crate::blocking::screen(&*client, &store, ids);
        assert_eq!(told, ["ana"]);
        assert_eq!(fake.labels_of("order"), ["UNREAD", "STARRED"]);
        assert_eq!(fake.labels_of("ana"), ["INBOX", "UNREAD"]);
    }

    #[test]
    fn the_mail_already_there_is_judged_here_not_by_the_server() {
        let fake = Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        fake.add_message("t", "a1", &["INBOX"], 1);
        fake.add_message("t", "b2", &["INBOX"], 2);
        fake.add_message("t", "a3", &["SENT"], 3);
        fake.add_message("u", "a4", &[], 4);
        fake.add_message("v", "a5", &["TRASH"], 5);
        let found = |rule: Rule, effort: Effort| {
            filters::matching(&*client, &filter(rule), effort).unwrap()
        };
        // A pattern: every mailbox but Trash, and none the user wrote.
        let sender = found(one(Field::From, How::Pattern, r"^a\d@"), Effort::COUNT);
        let id = mail::message_row_id;
        assert_eq!(sender.ids(), [id("u", "a4"), id("t", "a1")]);
        assert_eq!((sender.conversations(), sender.all), (2, true));
        // The text: read, up to as many as may be.
        let text = one(Field::Body, How::Pattern, r"a\d$");
        assert_eq!(found(text.clone(), Effort::COUNT).rows.len(), 2);
        let few = Effort {
            reads: 1,
            ..Effort::COUNT
        };
        let some = found(text, few);
        assert_eq!(
            (some.rows.len(), some.all),
            (1, false),
            "not all were looked at"
        );
    }

    #[test]
    fn what_a_rule_asks_the_account_first_is_never_less_than_it_matches() {
        let mut rule = one(Field::Subject, How::Pattern, r"#\d+");
        assert_eq!(rule.narrowed(), None);
        rule.when
            .push(Condition::new(Field::From, How::At, "parcel.example"));
        rule.when
            .push(Condition::new(Field::Recipient, How::Is, "me@example.com"));
        assert_eq!(
            rule.narrowed().as_deref(),
            Some("from:parcel.example to:me@example.com OR cc:me@example.com")
        );
        // Any of them: a pattern among them can be anywhere.
        rule.any = true;
        assert_eq!(rule.narrowed(), None);
        rule.when.remove(0);
        assert_eq!(
            rule.narrowed().as_deref(),
            Some("from:parcel.example OR to:me@example.com OR cc:me@example.com")
        );
    }

    #[test]
    fn a_message_offers_the_conditions_for_mail_like_it() {
        let person = |address: &str| Person {
            name: String::new(),
            address: address.into(),
        };
        let own = [
            "me@example.com".to_string(),
            "sales@example.com".to_string(),
        ];
        let offered = |from: &str, to: &str, subject: &str| -> Vec<String> {
            suggestions(&person(from), &[person(to)], subject, &own)
                .into_iter()
                .map(|(kind, c)| format!("{kind:?} {:?} {:?} {}", c.field, c.how, c.values[0]))
                .collect()
        };
        assert_eq!(
            offered(
                "Orders@Mail.Shop.co.uk",
                "me@example.com",
                "Re: Order #123-9 of Dec 27, 2026"
            ),
            [
                "Sender From Is orders@mail.shop.co.uk",
                "Domain From At shop.co.uk",
                "Subject Subject Has Order #123-9 of Dec 27, 2026",
                r"SubjectLike Subject Pattern Order #\d+-\d+ of \w+ \d+, \d+",
            ]
        );
        assert_eq!(
            offered(
                "ana@gmail.com",
                "me+news@example.com",
                "[team/app] Build A1B2C3 (failed)"
            ),
            [
                "Sender From Is ana@gmail.com",
                "Tag Subject Has [team/app]",
                "Subject Subject Has [team/app] Build A1B2C3 (failed)",
                r"SubjectLike Subject Pattern \[team/app\] Build \S+ \(failed\)",
                "SentTo Recipient Is me+news@example.com",
            ]
        );
        // To a list, the user nowhere in it; to another of the user's addresses.
        assert!(
            offered("a@b.example", "dev@lists.example", "")
                .contains(&"SentTo Recipient Is dev@lists.example".to_string())
        );
        assert!(
            offered("a@b.example", "SALES@example.com", "")
                .contains(&"SentTo Recipient Is sales@example.com".to_string())
        );
        // Nothing but a number, and nothing at all.
        assert_eq!(offered("a@b.example", "me@example.com", "2026").len(), 3);
        assert_eq!(offered("", "", ""), Vec::<String>::new());
        // Each one offered can be used, and finds the message it came from.
        let subject = "Invoice 2026/0042: 50% off (really?) [v2]";
        let (from, to) = (person("ana@parcel.example"), [person("me+x@example.com")]);
        for (kind, condition) in suggestions(&from, &to, subject, &own) {
            let mut mail = parcel(subject, "");
            mail.from = (String::new(), from.address.clone());
            mail.to = Some(vec![(String::new(), to[0].address.clone())]);
            assert_eq!(says(&all(vec![condition]), &mail), Some(true), "{kind:?}");
        }
    }

    #[test]
    fn a_rule_is_tried_on_the_message_it_is_made_from() {
        let fake = Fake::new("me@example.com");
        let client: Arc<mail::Client> = fake.clone();
        fake.add_message("t", "ana", &["INBOX"], 1);
        fake.add_message("t", "ben", &["INBOX"], 2);
        fake.add_message("t", "mine", &["SENT"], 3);
        fake.add(Fake::thread("alone", &["INBOX"], 4));
        let sample = |id: &str| Sample::load(&*client, id).unwrap().unwrap();
        let sender = |sample: &Sample| sample.suggestions(&["me@example.com".into()])[0].1.clone();
        // A conversation's newest from someone else, one of its messages, one alone.
        assert_eq!(sender(&sample("t")).values, ["ben@example.com"]);
        assert_eq!(
            sender(&sample(&mail::message_row_id("t", "ana"))).values,
            ["ana@example.com"]
        );
        let alone = sample("alone");
        assert_eq!(sender(&alone).values, ["alone@example.com"]);
        let tried = |rule: Rule| alone.matches(&filter(rule));
        assert_eq!(tried(one(Field::Body, How::Pattern, "alone$")), Some(true));
        assert_eq!(tried(one(Field::Subject, How::Pattern, r"\d")), Some(false));
        assert_eq!(tried(one(Field::Subject, How::Pattern, "(")), None);
        // Who "me" is, the message does not say.
        assert_eq!(tried(one(Field::Words, How::Has, "to:me")), None);
    }

    #[test]
    fn a_rule_is_kept_and_one_from_a_newer_version_matches_nothing() {
        let store = Store::temp();
        let mut rule = one(Field::Subject, How::Pattern, r"#\d+ (paid|due)");
        rule.unless = vec![Condition::attachment()];
        let saved = filters::save(&store, filter(rule.clone())).unwrap();
        assert_eq!(filters::list(&store), std::slice::from_ref(&saved));
        assert_eq!(saved.rule, Some(rule));
        let text = serde_json::to_string(&saved).unwrap();
        assert_eq!(serde_json::from_str::<Filter>(&text).unwrap(), saved);
        let newer = text.replace("\"pattern\"", "\"sounds_like\"");
        let read: Filter = serde_json::from_str(&newer).unwrap();
        assert_eq!(read.rule, None);
        assert!(read.problem().is_some());
        // A filter kept before there were rules.
        let old: Filter = serde_json::from_str(r#"{"id":"f1","query":"from:ana"}"#).unwrap();
        assert_eq!((old.problem(), old.rule), (None, None));
    }
}
