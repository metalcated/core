//! `Engine`: an account's filters (`mirador_core::filters`): what to do with new mail that
//! matches a search. New mail goes through them in `check_for_changes`, before it is told
//! about.

use mirador_core::filters::{self, Effort, Filter, Sample};
use mirador_core::rules::{self, Problem};

use crate::engine::Engine;
use crate::error::Result;
use crate::types::ThreadRow;

/// A filter, with what it does to a new message its search matches.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct MailFilter {
    /// Empty for a new one: `save_filter` gives it its id.
    pub id: String,
    /// The search, as typed in the search field. Empty when `rule` says what it matches.
    pub query: String,
    /// What it matches where no search says it. Give either; a rule that a search says after
    /// all comes back from `save_filter` as that search. `filter_rule` gives any filter's.
    #[uniffi(default = None)]
    pub rule: Option<MailRule>,
    /// Skip the inbox.
    #[uniffi(default = false)]
    pub archive: bool,
    #[uniffi(default = false)]
    pub mark_read: bool,
    #[uniffi(default = false)]
    pub star: bool,
    /// The labels to add, by id, where a message can have several (Gmail, JMAP).
    #[uniffi(default = [])]
    pub label_ids: Vec<String>,
    /// The folder to move to, by id, on an account whose mail is in one folder at a time
    /// (IMAP). It leaves the inbox.
    #[uniffi(default = None)]
    pub move_to: Option<String>,
    #[uniffi(default = false)]
    pub trash: bool,
    /// When it was made (ms since the epoch): mail from before is left as it is. Kept by
    /// the engine, whatever is given here.
    #[uniffi(default = 0)]
    pub made_ms: i64,
}

impl From<Filter> for MailFilter {
    fn from(filter: Filter) -> Self {
        MailFilter {
            id: filter.id,
            query: filter.query,
            rule: filter.rule.map(Into::into),
            archive: filter.archive,
            mark_read: filter.read,
            star: filter.star,
            label_ids: filter.labels,
            move_to: filter.move_to,
            trash: filter.trash,
            made_ms: filter.made_ms,
        }
    }
}

impl From<MailFilter> for Filter {
    fn from(filter: MailFilter) -> Self {
        Filter {
            id: filter.id,
            query: filter.query,
            rule: filter.rule.map(Into::into),
            archive: filter.archive,
            read: filter.mark_read,
            star: filter.star,
            labels: filter.label_ids,
            move_to: filter.move_to,
            trash: filter.trash,
            made_ms: filter.made_ms,
        }
    }
}

/// What mail must be like: all of `when` (or with `any`, one of them), and none of `unless`.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct MailRule {
    #[uniffi(default = false)]
    pub any: bool,
    pub when: Vec<RuleCondition>,
    #[uniffi(default = [])]
    pub unless: Vec<RuleCondition>,
}

/// One thing a message must have.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RuleCondition {
    pub field: RuleField,
    pub how: RuleHow,
    /// Any one of them is enough, or for a `how` that says not, none of them may be so.
    /// None for `Attachment`.
    pub values: Vec<String>,
}

/// The part of a message a condition looks at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum RuleField {
    From,
    To,
    Cc,
    /// To or Cc.
    Recipient,
    Subject,
    /// Its text alone.
    Body,
    /// Its subject or its text.
    Text,
    /// The name of an attached file.
    File,
    Attachment,
    /// A search, in the search field's words.
    Words,
}

/// How a condition compares; upper and lower case never matter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum RuleHow {
    Has,
    /// The whole of it: for a person, their whole address or name.
    Is,
    /// For a person: an address at this domain, or at one under it.
    At,
    Starts,
    Ends,
    /// Matches a regular expression.
    Pattern,
    // Each of them the other way around: "doesn't contain", "is not".
    HasNot,
    IsNot,
    AtNot,
    StartsNot,
    EndsNot,
    PatternNot,
}

/// The same variants, both ways.
macro_rules! same {
    ($ours:ident, $theirs:path, $($variant:ident),+) => {
        impl From<$theirs> for $ours {
            fn from(theirs: $theirs) -> Self {
                use $theirs as Theirs;
                match theirs { $(Theirs::$variant => $ours::$variant),+ }
            }
        }
        impl From<$ours> for $theirs {
            fn from(ours: $ours) -> Self {
                use $theirs as Theirs;
                match ours { $($ours::$variant => Theirs::$variant),+ }
            }
        }
    };
}

same!(
    RuleField,
    rules::Field,
    From,
    To,
    Cc,
    Recipient,
    Subject,
    Body,
    Text,
    File,
    Attachment,
    Words
);
same!(
    RuleHow,
    rules::How,
    Has,
    Is,
    At,
    Starts,
    Ends,
    Pattern,
    HasNot,
    IsNot,
    AtNot,
    StartsNot,
    EndsNot,
    PatternNot
);

impl From<rules::Condition> for RuleCondition {
    fn from(condition: rules::Condition) -> Self {
        RuleCondition {
            field: condition.field.into(),
            how: condition.how.into(),
            values: condition.values,
        }
    }
}

impl From<RuleCondition> for rules::Condition {
    fn from(condition: RuleCondition) -> Self {
        rules::Condition {
            field: condition.field.into(),
            how: condition.how.into(),
            values: condition.values,
        }
    }
}

impl From<rules::Rule> for MailRule {
    fn from(rule: rules::Rule) -> Self {
        MailRule {
            any: rule.any,
            when: rule.when.into_iter().map(Into::into).collect(),
            unless: rule.unless.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<MailRule> for rules::Rule {
    fn from(rule: MailRule) -> Self {
        rules::Rule {
            any: rule.any,
            when: rule.when.into_iter().map(Into::into).collect(),
            unless: rule.unless.into_iter().map(Into::into).collect(),
        }
    }
}

/// A condition offered for mail like one message (`Engine::suggest_conditions`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum RuleOffer {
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
    /// The address it was sent to: an alias, one with a "+tag", or a list's.
    SentTo,
}

same!(
    RuleOffer,
    rules::Suggested,
    Sender,
    Domain,
    Subject,
    SubjectLike,
    Tag,
    SentTo
);

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct SuggestedCondition {
    pub offer: RuleOffer,
    pub condition: RuleCondition,
}

/// The mail a filter matches now (`Engine::filter_matches`).
#[derive(Clone, Debug, uniffi::Record)]
pub struct FilterMatches {
    /// The newest, a row a message (as `messages_page` has them): as many as were asked for.
    pub rows: Vec<ThreadRow>,
    /// How many there are: 500 at most.
    pub count: u32,
    /// Whether that is all. False when there may be more: over 500, or mail a rule was not
    /// tried on, as too much of it would have had to be read.
    pub all: bool,
}

/// Why a filter cannot be saved (`Engine::filter_problem`), for the app to say in its
/// language.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum FilterProblem {
    /// Its words are no search (none, too long, or not understood).
    NotASearch,
    /// It has a word only Gmail's own search knows, which cannot be judged on this device.
    OnlyGmailKnows,
    /// Nothing in it tells some new mail from the rest: every message would match.
    MatchesEverything,
    /// It does nothing.
    NoAction,
    /// The account has as many filters as it keeps (200).
    TooMany,
    /// A rule's pattern cannot be read: `why` is what is wrong with it, in English.
    BadPattern { pattern: String, why: String },
    /// Its search or its rule is too long.
    TooLong,
}

fn problem_of(filter: &Filter) -> Option<FilterProblem> {
    match filter.problem() {
        Some(problem) => Some(match problem {
            // What the apps ask before there is anything in the form.
            Problem::MatchesEverything if filter.as_rule().when.is_empty() => {
                FilterProblem::NotASearch
            }
            Problem::MatchesEverything => FilterProblem::MatchesEverything,
            Problem::NotASearch => FilterProblem::NotASearch,
            Problem::OnlyGmailKnows => FilterProblem::OnlyGmailKnows,
            Problem::TooLong => FilterProblem::TooLong,
            Problem::Pattern { pattern, why } => FilterProblem::BadPattern { pattern, why },
        }),
        None => (!filter.acts()).then_some(FilterProblem::NoAction),
    }
}

/// A search as a filter, to look for.
fn search(query: &str) -> Filter {
    Filter {
        query: query.trim().to_string(),
        ..Filter::default()
    }
}

/// What a filter matches, as conditions: its rule, or its search read as one (a part no
/// condition says stays a search, in `Words`). For the page that shows and changes it. Not
/// blocking.
#[uniffi::export]
pub fn filter_rule(filter: MailFilter) -> MailRule {
    Filter::from(filter).as_rule().into()
}

/// The ways a field can be compared, the usual one first. Not blocking.
#[uniffi::export]
pub fn rule_hows(field: RuleField) -> Vec<RuleHow> {
    let hows = rules::Field::from(field).hows();
    hows.iter().map(|how| (*how).into()).collect()
}

#[uniffi::export]
impl Engine {
    /// The account's filters, in order. Each device has its own: no server keeps them, and
    /// a settings backup carries them. Disk.
    pub fn filters(&self, account_id: String) -> Result<Vec<MailFilter>> {
        let open = self.connect(&account_id)?;
        let kept = filters::list(&open.store);
        Ok(kept.into_iter().map(Into::into).collect())
    }

    /// Why a filter cannot be saved as it is; `nil` when it can. For the editor, as it
    /// changes. Disk.
    pub fn filter_problem(
        &self,
        account_id: String,
        filter: MailFilter,
    ) -> Result<Option<FilterProblem>> {
        let open = self.connect(&account_id)?;
        let filter = Filter::from(filter);
        Ok(problem_of(&filter).or_else(|| {
            let kept = filters::list(&open.store);
            let new = !kept.iter().any(|f| f.id == filter.id);
            (new && kept.len() >= filters::MAX).then_some(FilterProblem::TooMany)
        }))
    }

    /// Saves a filter: over the one with its id, else as a new one at the end, for mail that
    /// comes from now on (`apply_filter` does it to mail already there). As it was kept: with
    /// its id, and without what does not go together (one that moves to Trash or a folder
    /// needs no Skip the inbox). One with a `filter_problem` is `invalid`. Disk.
    pub fn save_filter(&self, account_id: String, filter: MailFilter) -> Result<MailFilter> {
        let open = self.connect(&account_id)?;
        let saved = filters::save(&open.store, filter.into())
            .map_err(|why| crate::error::MiradorError::invalid(why.to_string()))?;
        Ok(saved.into())
    }

    /// Deletes a filter. What it did stays. Disk.
    pub fn delete_filter(&self, account_id: String, filter_id: String) -> Result<()> {
        let open = self.connect(&account_id)?;
        Ok(filters::delete(&open.store, &filter_id)?)
    }

    /// Moves a filter to `to` in the list (from 0). Every filter that matches applies; when
    /// two move a message, the first one's folder is where it goes. Disk.
    pub fn move_filter(&self, account_id: String, filter_id: String, to: u32) -> Result<()> {
        let open = self.connect(&account_id)?;
        Ok(filters::reorder(&open.store, &filter_id, to as usize)?)
    }

    /// How many messages a filter's search matches now, 500 at most (then say "500 or
    /// more"): never the user's own. Network.
    pub fn count_filter_matches(&self, account_id: String, query: String) -> Result<u32> {
        let open = self.connect(&account_id)?;
        let found = filters::matching(&*open.client, &search(&query), Effort::COUNT)?;
        Ok(found.rows.len() as u32)
    }

    /// The mail a filter, saved or not, matches now, its first `limit` rows (0 for only how
    /// many): never the user's own, nor what is in Trash or Spam. A rule is tried here on
    /// what the account's search narrows it down to, or on the newest 1,000 messages, so it
    /// can take a while. Network.
    pub fn filter_matches(
        &self,
        account_id: String,
        filter: MailFilter,
        limit: u32,
    ) -> Result<FilterMatches> {
        let open = self.connect(&account_id)?;
        let found = filters::matching(&*open.client, &filter.into(), Effort::COUNT)?;
        let rows = found.rows.iter().take(limit as usize);
        Ok(FilterMatches {
            rows: rows.map(Into::into).collect(),
            count: found.rows.len() as u32,
            all: found.all,
        })
    }

    /// The conditions worth offering for a new rule about mail like one message (`row_id`: a
    /// message's row, or a conversation's for its newest message from someone else), the
    /// best first; none when there is no such message. Network, or what is kept of it.
    pub fn suggest_conditions(
        &self,
        account_id: String,
        row_id: String,
    ) -> Result<Vec<SuggestedCondition>> {
        let open = self.connect(&account_id)?;
        let Some(sample) = Sample::load(&*open.client, &row_id)? else {
            return Ok(Vec::new());
        };
        let (own, _) = open.client.profile()?;
        let mut own = vec![own];
        let aliases = open.client.send_as().unwrap_or_default();
        own.extend(aliases.into_iter().map(|alias| alias.address));
        let offered = sample.suggestions(&own).into_iter();
        Ok(offered
            .map(|(offer, condition)| SuggestedCondition {
                offer: offer.into(),
                condition: condition.into(),
            })
            .collect())
    }

    /// Whether a filter, saved or not, matches one message (`row_id` as for
    /// `suggest_conditions`), to try a rule on the mail it is made from: `nil` when that
    /// cannot be told (it says `me`, or cannot be used). Network, or what is kept of it.
    pub fn filter_matches_message(
        &self,
        account_id: String,
        row_id: String,
        filter: MailFilter,
    ) -> Result<Option<bool>> {
        let open = self.connect(&account_id)?;
        let sample = Sample::load(&*open.client, &row_id)?;
        Ok(sample.and_then(|sample| sample.matches(&filter.into())))
    }

    /// Does a saved filter to the messages that match it now ("also to mail already
    /// there"), the newest 5,000 at most, each message alone and never the rest of its
    /// conversation. How many it changed; an error when it matches some and none could be
    /// (offline, or its folder is gone). Network, and long for many messages: list the
    /// mailbox shown again after.
    pub fn apply_filter(&self, account_id: String, filter: MailFilter) -> Result<u32> {
        let open = self.connect(&account_id)?;
        let filter = filters::checked(filter.into())
            .map_err(|why| crate::error::MiradorError::invalid(why.to_string()))?;
        let ids = filters::matching(&*open.client, &filter, Effort::APPLY)?.ids();
        let done = filters::apply_to(&*open.client, &open.store, &filter, &ids);
        if done == 0 && !ids.is_empty() {
            return Err(crate::error::MiradorError::Failed {
                message: "The filter could not be applied.".into(),
            });
        }
        if done > 0 {
            Self::recount_inbox(&open);
        }
        Ok(u32::try_from(done).unwrap_or(u32::MAX))
    }

    /// Filters what came while the app was closed and `check_for_changes` did not name: call
    /// it once for each account after the app opens, and after `let_sender_in`, whose mail
    /// was not filtered while it waited. How many conversations it changed: over 0, list the
    /// mailbox shown again. Network (nothing for an account without filters).
    pub fn sweep_filters(&self, account_id: String) -> Result<u32> {
        let open = self.connect(&account_id)?;
        let changed = filters::sweep(&*open.client, &open.store);
        if changed > 0 {
            Self::recount_inbox(&open);
        }
        Ok(u32::try_from(changed).unwrap_or(u32::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::now_ms;
    use crate::engine::tests::{engine, fake_account};

    fn filter(query: &str) -> MailFilter {
        MailFilter {
            query: query.into(),
            star: true,
            ..Default::default()
        }
    }

    #[test]
    fn filters_are_kept_in_order_for_each_account() {
        // A test of the backup counts every account's filters.
        let _held = crate::engine::locked(&crate::engine::tests::PREFERENCES);
        let engine = engine();
        let (id, _) = fake_account(&engine, "filters@example.org");
        let (other, _) = fake_account(&engine, "nofilters@example.org");
        let first = engine
            .save_filter(id.clone(), filter(" from:ana@example.com  invoice "))
            .unwrap();
        assert_eq!(first.query, "from:ana@example.com invoice");
        assert!(!first.id.is_empty() && first.made_ms > 0);
        let second = engine
            .save_filter(
                id.clone(),
                MailFilter {
                    archive: true,
                    trash: true,
                    ..filter("from:ads@example.com")
                },
            )
            .unwrap();
        assert!(second.trash && !second.archive, "Trash is enough");
        engine
            .move_filter(id.clone(), second.id.clone(), 0)
            .unwrap();
        assert_eq!(
            engine.filters(id.clone()).unwrap(),
            [second.clone(), first.clone()]
        );
        let changed = MailFilter {
            mark_read: true,
            ..first.clone()
        };
        assert_eq!(
            engine.save_filter(id.clone(), changed.clone()).unwrap(),
            changed
        );
        engine.delete_filter(id.clone(), second.id).unwrap();
        assert_eq!(engine.filters(id).unwrap(), [changed]);
        assert!(engine.filters(other).unwrap().is_empty());
    }

    #[test]
    fn a_filter_that_cannot_be_saved_says_why() {
        let engine = engine();
        let (id, _) = fake_account(&engine, "refuses@example.org");
        let why = |filter: MailFilter| engine.filter_problem(id.clone(), filter).unwrap();
        for (refused, problem) in [
            (filter(""), FilterProblem::NotASearch),
            (
                filter("list:news.example.com"),
                FilterProblem::OnlyGmailKnows,
            ),
            (filter("is:unread"), FilterProblem::MatchesEverything),
            (
                MailFilter {
                    star: false,
                    ..filter("from:ana@example.com")
                },
                FilterProblem::NoAction,
            ),
        ] {
            assert_eq!(why(refused.clone()), Some(problem), "{refused:?}");
            assert!(engine.save_filter(id.clone(), refused).is_err());
        }
        assert_eq!(why(filter("from:ana@example.com")), None);
        let mut last = None;
        for n in 0..filters::MAX {
            let kept = engine.save_filter(id.clone(), filter(&format!("from:a{n}@example.com")));
            last = Some(kept.unwrap());
        }
        assert_eq!(
            why(filter("from:ana@example.com")),
            Some(FilterProblem::TooMany)
        );
        assert_eq!(why(last.unwrap()), None, "one kept can still change");
    }

    #[test]
    fn new_mail_is_filtered_and_what_was_there_only_when_asked() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "sorts@example.org");
        let at = now_ms();
        fake.add_message("before", "ana", &["INBOX", "UNREAD"], at - 86_400_000);
        let first = engine.check_for_changes(id.clone(), None).unwrap();
        let saved = engine
            .save_filter(
                id.clone(),
                MailFilter {
                    archive: true,
                    ..filter("from:ana@example.com")
                },
            )
            .unwrap();
        fake.add_message("after", "ana", &["INBOX", "UNREAD"], at + 60_000);
        *fake.changes.lock().unwrap() = mirador_core::mail::Changes {
            latest: "9".into(),
            threads: vec!["after".into()],
            new_unread_inbox: vec!["after".into()],
            ..Default::default()
        };
        let news = engine
            .check_for_changes(id.clone(), Some(first.cursor))
            .unwrap();
        assert!(news.new_unread_inbox.is_empty(), "it skipped the inbox");
        let inbox = |thread: &str| fake.labels_of(thread).iter().any(|l| l == "INBOX");
        assert!(!inbox("after"));
        assert_eq!(engine.sweep_filters(id.clone()).unwrap(), 0);
        assert!(inbox("before"), "from before the filter");
        assert!(engine.apply_filter(id.clone(), saved).unwrap() > 0);
        assert!(!inbox("before"));
        assert!(engine.apply_filter(id, filter("is:unread")).is_err());
    }

    fn pattern(field: RuleField, value: &str) -> MailFilter {
        MailFilter {
            rule: Some(MailRule {
                when: vec![RuleCondition {
                    field,
                    how: RuleHow::Pattern,
                    values: vec![value.into()],
                }],
                ..Default::default()
            }),
            ..filter("")
        }
    }

    #[test]
    fn a_rule_is_kept_shown_and_tried_on_the_mail_there() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "rules@example.org");
        let at = now_ms();
        fake.add_message("t", "ana", &["INBOX", "UNREAD"], at - 2_000);
        fake.add_message("t", "ben", &["INBOX", "UNREAD"], at - 1_000);
        let rule = pattern(RuleField::Body, "ana$");
        assert_eq!(
            engine.filter_problem(id.clone(), rule.clone()).unwrap(),
            None
        );
        let found = engine.filter_matches(id.clone(), rule.clone(), 10).unwrap();
        assert_eq!((found.rows.len(), found.count, found.all), (1, 1, true));
        let ana = found.rows[0].id.clone();
        assert_eq!(
            engine
                .filter_matches(id.clone(), rule.clone(), 0)
                .unwrap()
                .count,
            1
        );
        let on = |row: &str, filter: &MailFilter| {
            engine
                .filter_matches_message(id.clone(), row.into(), filter.clone())
                .unwrap()
        };
        assert_eq!((on(&ana, &rule), on("t", &rule)), (Some(true), Some(false)));
        let saved = engine.save_filter(id.clone(), rule.clone()).unwrap();
        assert_eq!(saved.rule, rule.rule);
        assert_eq!(
            engine.filters(id.clone()).unwrap(),
            std::slice::from_ref(&saved)
        );
        assert_eq!(engine.apply_filter(id.clone(), saved).unwrap(), 1);
        // What a search says comes back as one, and is shown as conditions.
        let offered = engine.suggest_conditions(id.clone(), ana).unwrap();
        assert_eq!(offered[0].offer, RuleOffer::Sender);
        let mut plain = pattern(RuleField::From, "ana");
        plain.rule.as_mut().unwrap().when[0].how = RuleHow::Has;
        let kept = engine.save_filter(id.clone(), plain.clone()).unwrap();
        assert_eq!((kept.query.as_str(), &kept.rule), ("from:ana", &None));
        assert_eq!(Some(filter_rule(kept)), plain.rule);
        assert_eq!(
            rule_hows(RuleField::Body),
            [
                RuleHow::Has,
                RuleHow::HasNot,
                RuleHow::Pattern,
                RuleHow::PatternNot
            ]
        );
        let why = engine
            .filter_problem(id.clone(), pattern(RuleField::Subject, "("))
            .unwrap();
        assert!(
            matches!(why, Some(FilterProblem::BadPattern { .. })),
            "{why:?}"
        );
        let why = engine
            .filter_problem(id, pattern(RuleField::Subject, ".*"))
            .unwrap();
        assert_eq!(why, Some(FilterProblem::MatchesEverything));
    }

    #[test]
    fn a_backup_carries_the_filters_and_adds_each_only_once() {
        // The settings are the shared engine's.
        let _held = crate::engine::locked(&crate::engine::tests::PREFERENCES);
        let engine = engine();
        let (id, _) = fake_account(&engine, "carries@example.org");
        let trash = MailFilter {
            trash: true,
            ..filter("from:ads@example.com")
        };
        let rule = pattern(RuleField::Subject, r"#\d+");
        for kept in [trash, rule, filter("from:ana@example.com")] {
            engine.save_filter(id.clone(), kept).unwrap();
        }
        let file = engine.export_settings().unwrap();
        let first = engine.filters(id.clone()).unwrap().remove(0);
        engine.delete_filter(id.clone(), first.id).unwrap();
        let said = engine.review_settings_backup(file.clone()).unwrap();
        assert_eq!((said.filters, said.trash_filters), (1, 1));
        assert_eq!(engine.filters(id.clone()).unwrap().len(), 2, "only said");
        let done = engine.import_settings_backup(file.clone()).unwrap();
        assert_eq!((done.filters, done.filters_left_out), (1, 0));
        assert_eq!(engine.filters(id.clone()).unwrap().len(), 3);
        assert_eq!(engine.import_settings_backup(file).unwrap().filters, 0);
        assert_eq!(engine.filters(id).unwrap().len(), 3);
    }
}
