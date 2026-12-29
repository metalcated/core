//! `Engine`: how each account's inbox is divided (`mirador_core::settings::CategoryStyle`,
//! `mirador_core::sorting`), as Settings › Accounts has it on the Mac: Gmail's own
//! categories, or for every other account ones sorted on this device; which of them
//! notify; and the category a sender's mail always goes to.
//!
//! All of it waits for the app to say it shows them (`EngineConfig::inbox_categories`).
//! Until then every account is as before they were: Gmail's categories, no others, nothing
//! sorted, and what a Mac's settings backup brought is kept but not used. Nothing is ever
//! changed on Gmail until `set_sort_on_gmail` turns it on for an account.

use mirador_core::mail;
use mirador_core::settings::{self, AccountRef, Settings};
use mirador_core::sorting::{Category, Kind, Rules, Strength};

use crate::engine::{Engine, Open, kind_of, locked};
use crate::error::{MiradorError, Result};
use crate::types::AccountKind;

/// How an account's inbox is divided (`Engine::set_category_style`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum CategoryStyle {
    /// The inbox alone. What an account that is not Gmail's starts with.
    Off,
    /// People, Notifications and Newsletters: `Mailbox::Split` with `Primary`, `Updates` and
    /// `Promotions`. What a Gmail account starts with.
    Categories,
    /// `Mailbox::Priority` (Focused: people, one-off system mail and all else that is not in
    /// Other) and `Mailbox::Other` (newsletters, offers and lists).
    ImportantOther,
}

impl From<CategoryStyle> for settings::CategoryStyle {
    fn from(style: CategoryStyle) -> Self {
        match style {
            CategoryStyle::Off => settings::CategoryStyle::Off,
            CategoryStyle::Categories => settings::CategoryStyle::Categories,
            CategoryStyle::ImportantOther => settings::CategoryStyle::ImportantOther,
        }
    }
}

impl From<settings::CategoryStyle> for CategoryStyle {
    fn from(style: settings::CategoryStyle) -> Self {
        match style {
            settings::CategoryStyle::Off => CategoryStyle::Off,
            settings::CategoryStyle::Categories => CategoryStyle::Categories,
            settings::CategoryStyle::ImportantOther => CategoryStyle::ImportantOther,
        }
    }
}

/// A category a sender's mail can always go to (`Engine::choose_sender_category`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum InboxCategory {
    /// People (Gmail's Primary).
    People,
    /// One-off system mail (Gmail's Updates): in Notifications, or in Important.
    Updates,
    /// Mail sent to a list (Gmail's Forums): in Notifications, or in Other.
    Forums,
    /// Newsletters (Gmail's Promotions), or in Other.
    Newsletters,
}

impl From<InboxCategory> for Category {
    fn from(category: InboxCategory) -> Self {
        match category {
            InboxCategory::People => Category::Primary,
            InboxCategory::Updates => Category::Updates,
            InboxCategory::Forums => Category::Forums,
            InboxCategory::Newsletters => Category::Promotions,
        }
    }
}

impl From<Category> for InboxCategory {
    fn from(category: Category) -> Self {
        match category {
            Category::Primary => InboxCategory::People,
            Category::Updates => InboxCategory::Updates,
            Category::Forums => InboxCategory::Forums,
            Category::Promotions => InboxCategory::Newsletters,
        }
    }
}

/// How an account's inbox is divided, for its settings (`Engine::inbox_categories`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InboxCategories {
    pub style: CategoryStyle,
    /// Gmail only: Mirador also sorts the inbox on Gmail itself (`set_sort_on_gmail`).
    pub sort_on_gmail: bool,
    /// Only the important categories' mail notifies (`set_important_only`).
    pub important_only: bool,
    /// What a sender's "Always show in…" offers after Automatic, in order, as the Mac's
    /// menu: with `Categories`, `People`, `Forums` (say Notifications) and `Newsletters`;
    /// with `ImportantOther`, `Updates` (say Focused) and `Forums` (say Other). Empty
    /// while Mirador does not sort the account's inbox (its categories are off, or it is
    /// Gmail's and not sorted there): offer nothing.
    pub choices: Vec<InboxCategory>,
}

/// How strict Focused is (`Engine::set_sorting_strength`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SortingStrength {
    /// Only mail that plainly is an offer or a newsletter goes to Other, and nothing from
    /// anyone the account wrote to.
    Relaxed,
    /// Newsletters, offers and mailing lists go to Other. What it starts with.
    Balanced,
    /// Focused has people the account wrote to or works with, sign-in codes and alerts.
    /// Everyone else is in Other, someone who writes for the first time too: say so.
    Strict,
}

impl From<SortingStrength> for Strength {
    fn from(strength: SortingStrength) -> Self {
        match strength {
            SortingStrength::Relaxed => Strength::Relaxed,
            SortingStrength::Balanced => Strength::Balanced,
            SortingStrength::Strict => Strength::Strict,
        }
    }
}

impl From<Strength> for SortingStrength {
    fn from(strength: Strength) -> Self {
        match strength {
            Strength::Relaxed => SortingStrength::Relaxed,
            Strength::Balanced => SortingStrength::Balanced,
            Strength::Strict => SortingStrength::Strict,
        }
    }
}

/// A kind of mail that goes to Other or stays in Focused (`Engine::set_goes_to_other`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SortedKind {
    Newsletters,
    /// Offers: mail sent in bulk that sells something.
    Promotions,
    /// Mail sent to a list, and services' notifications of a project.
    Lists,
    /// Receipts, orders and deliveries.
    Receipts,
}

impl From<SortedKind> for Kind {
    fn from(kind: SortedKind) -> Self {
        match kind {
            SortedKind::Newsletters => Kind::Newsletters,
            SortedKind::Promotions => Kind::Promotions,
            SortedKind::Lists => Kind::Lists,
            SortedKind::Receipts => Kind::Receipts,
        }
    }
}

/// What the user wants in Focused and in Other (`Engine::inbox_sorting`): the strength, and
/// for each kind of mail whether it goes to Other now.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct InboxSorting {
    pub strength: SortingStrength,
    pub newsletters: bool,
    pub promotions: bool,
    pub lists: bool,
    pub receipts: bool,
}

impl From<Rules> for InboxSorting {
    fn from(rules: Rules) -> Self {
        Self {
            strength: rules.strength().into(),
            newsletters: rules.takes(Kind::Newsletters),
            promotions: rules.takes(Kind::Promotions),
            lists: rules.takes(Kind::Lists),
            receipts: rules.takes(Kind::Receipts),
        }
    }
}

/// A sender whose mail always goes to Focused or to Other (`Engine::chosen_senders`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ChosenSender {
    /// The account it was chosen for.
    pub account_id: String,
    pub address: String,
    /// As their mail last had it, empty when not known.
    pub name: String,
    /// In Other; otherwise in Focused.
    pub in_other: bool,
}

fn choices(style: settings::CategoryStyle) -> Vec<InboxCategory> {
    match style {
        settings::CategoryStyle::Off => Vec::new(),
        settings::CategoryStyle::Categories => vec![
            InboxCategory::People,
            InboxCategory::Forums,
            InboxCategory::Newsletters,
        ],
        settings::CategoryStyle::ImportantOther => {
            vec![InboxCategory::Updates, InboxCategory::Forums]
        }
    }
}

impl Engine {
    /// The account's inbox categories, or where the app does not show them the ones every
    /// app had before: Gmail's own.
    pub(crate) fn category_style(&self, account: &AccountRef) -> settings::CategoryStyle {
        if self.categories_on {
            return locked(&self.settings).categories(account);
        }
        match kind_of(account) {
            AccountKind::Gmail => settings::CategoryStyle::Categories,
            _ => settings::CategoryStyle::Off,
        }
    }

    /// Whether an account lists the inbox's categories, for the mailboxes that put every
    /// account's together.
    pub(crate) fn has_split(&self, account_id: &str) -> Result<bool> {
        Ok(self
            .account(account_id)?
            .is_some_and(|a| self.category_style(&a) != settings::CategoryStyle::Off))
    }

    /// Which of the account's inbox mail notifies (`notifying::new_important_mail`).
    pub(crate) fn notifies_only(&self, account_id: &str) -> settings::CategoryStyle {
        let settings = locked(&self.settings);
        settings
            .accounts
            .iter()
            .find(|a| a.id == account_id && self.categories_on)
            .map_or(settings::CategoryStyle::Off, |a| settings.notifies_only(a))
    }

    fn sorts(&self, settings: &Settings, account_id: &str) -> bool {
        self.categories_on
            && settings
                .accounts
                .iter()
                .any(|a| a.id == account_id && settings.sorts_inbox(a))
    }

    /// Tells an open account's connection whether it sorts the inbox, as the settings are
    /// now: held while it is told, so the last change is the one it ends with.
    pub(crate) fn tell_sorting(&self, account_id: &str, open: &Open) {
        let settings = locked(&self.settings);
        let rules = settings
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .map(|a| settings.sorting_rules(a))
            .unwrap_or_default();
        open.client
            .sort_inbox(self.sorts(&settings, account_id), rules);
    }

    /// `tell_sorting` for every account open.
    pub(crate) fn tell_all_sorting(&self) {
        let open: Vec<_> = locked(&self.open)
            .iter()
            .map(|(id, open)| (id.clone(), open.clone()))
            .collect();
        for (id, open) in open {
            self.tell_sorting(&id, &open);
        }
    }

    /// Changes what goes to Other, saves it and tells every account open.
    fn change_sorting(&self, change: impl FnOnce(&mut Rules)) -> Result<InboxSorting> {
        if !self.categories_on {
            return Err(MiradorError::Unsupported);
        }
        let mut rules = Rules::default();
        self.change_settings(|settings| {
            change(&mut settings.inbox_sorting);
            rules = settings.inbox_sorting;
            Ok(())
        })?;
        self.tell_all_sorting();
        Ok(rules.into())
    }

    /// Changes one account's categories, saves them and tells its connection.
    fn change_categories(
        &self,
        account_id: &str,
        change: impl FnOnce(&mut Settings, &AccountRef) -> Result<()>,
    ) -> Result<()> {
        if !self.categories_on {
            return Err(MiradorError::Unsupported);
        }
        self.change_settings(|settings| {
            let account = settings
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .cloned()
                .ok_or_else(|| MiradorError::invalid("There is no such account."))?;
            change(settings, &account)
        })?;
        let open = locked(&self.open).get(account_id).cloned();
        if let Some(open) = open {
            self.tell_sorting(account_id, &open);
        }
        Ok(())
    }
}

#[uniffi::export]
impl Engine {
    /// How the account's inbox is divided and which of it notifies. Without
    /// `EngineConfig::inbox_categories`, as every account is then: Gmail's categories, off
    /// for the rest. Memory only.
    pub fn inbox_categories(&self, account_id: String) -> Result<InboxCategories> {
        let account = self
            .account(&account_id)?
            .ok_or_else(|| MiradorError::invalid("There is no such account."))?;
        let style = self.category_style(&account);
        let settings = locked(&self.settings);
        Ok(InboxCategories {
            style: style.into(),
            sort_on_gmail: self.categories_on && settings.sort_on_gmail.contains(&account_id),
            important_only: self.categories_on && settings.important_only.contains(&account_id),
            choices: if self.sorts(&settings, &account_id) {
                choices(style)
            } else {
                Vec::new()
            },
        })
    }

    /// Divides the account's inbox in `style`: `mailboxes` lists its categories from then
    /// on (ask again), and All inboxes' take the account in. An account that is not Gmail's
    /// is sorted on this device from what its mail's headers say, nothing learnt or sent
    /// anywhere; the first check after reads the headers of the inbox it has listed
    /// (network, in `refresh_mailbox` or `check_for_changes`). A Gmail account shows
    /// Gmail's own categories, changing nothing there (`set_sort_on_gmail`). In the
    /// settings backup, as on the Mac. `Unsupported` without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_category_style(&self, account_id: String, style: CategoryStyle) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            settings
                .inbox_categories
                .insert(account.id.clone(), style.into());
            Ok(())
        })
    }

    /// Whether the switch for every account shows on: an account's inbox is divided into
    /// Focused and Other (`ImportantOther`), any that is on. Each account's own switch, shown
    /// under it with more than one account, is on when its `inbox_categories` say so
    /// (`set_account_focused`). Memory only.
    pub fn focused_inbox(&self) -> bool {
        self.categories_on && locked(&self.settings).focused_anywhere()
    }

    /// Divides one account's inbox into Focused and Other, or no longer. Off for the last
    /// one is off for every account (`focused_inbox`). Ask for `mailboxes` and
    /// `inbox_categories` again. In the settings backup. `Unsupported` without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_account_focused(&self, account_id: String, on: bool) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            settings.set_account_focused(&account.id, on);
            Ok(())
        })
    }

    /// Divides every account's inbox into Focused and Other (`ImportantOther`), whatever was
    /// chosen for each, and that of an account added later; or no longer, but for one set to
    /// `Categories` since. `set_category_style` after it sets one account apart. Ask for
    /// `mailboxes` and `inbox_categories` again. In the settings backup. `Unsupported`
    /// without `EngineConfig::inbox_categories`. Disk.
    pub fn set_focused_inbox(&self, on: bool) -> Result<()> {
        if !self.categories_on {
            return Err(MiradorError::Unsupported);
        }
        self.change_settings(|settings| {
            settings.set_focused_inbox(on);
            Ok(())
        })?;
        self.tell_all_sorting();
        Ok(())
    }

    /// What goes to Other, for every account divided into Focused and Other
    /// (`ImportantOther`) but Gmail's, where Gmail's own categories say it: a note for the
    /// user when they have one. Memory only.
    pub fn inbox_sorting(&self) -> InboxSorting {
        locked(&self.settings).inbox_sorting.into()
    }

    /// How strict Focused is. A kind of mail the user set (`set_goes_to_other`) stays as it
    /// is, the others follow the strength: show what this returns. `sort_inbox_again` then
    /// moves the mail kept here, and a refresh the rest. In the settings backup.
    /// `Unsupported` without `EngineConfig::inbox_categories`. Disk.
    pub fn set_sorting_strength(&self, strength: SortingStrength) -> Result<InboxSorting> {
        self.change_sorting(|rules| rules.set_strength(strength.into()))
    }

    /// Whether a kind of mail goes to Other, or stays in Focused. A sender the user put in
    /// one of them stays there (`choose_sender_category`). As `set_sorting_strength`.
    pub fn set_goes_to_other(&self, kind: SortedKind, on: bool) -> Result<InboxSorting> {
        self.change_sorting(|rules| rules.set(kind.into(), on))
    }

    /// Sorts what is kept of the account's inbox again after a change to what goes to Other
    /// (`set_sorting_strength`, `set_goes_to_other`) or to a sender's category
    /// (`choose_sender_category`), and says whether anything moved: `cached_threads` then has
    /// each part of the inbox as it is now, with no answer from the server. Nothing to do,
    /// and `false`, where the server says what a conversation is (Gmail, JMAP): refresh those.
    /// The next `refresh_mailbox` of an inbox does the same when this was not called. Disk.
    pub fn sort_inbox_again(&self, account_id: String) -> Result<bool> {
        let open = self.connect(&account_id)?;
        Ok(mirador_core::listing::sort_again(
            &*open.client,
            &open.store,
        )?)
    }

    /// The senders the user put in Focused or in Other for good, in every account divided so
    /// that Mirador sorts, by account and then name. Undo one with `choose_sender_category`
    /// and `None`; move it to the other with `Updates` (Focused) or `Forums` (Other). An
    /// account that is off or signed out is left out. Opens the accounts; no network.
    pub fn chosen_senders(&self) -> Vec<ChosenSender> {
        let accounts: Vec<String> = {
            let settings = locked(&self.settings);
            settings
                .on_accounts()
                .filter(|a| {
                    self.sorts(&settings, &a.id)
                        && settings.categories(a) == settings::CategoryStyle::ImportantOther
                })
                .map(|a| a.id.clone())
                .collect()
        };
        let mut senders = Vec::new();
        for account_id in accounts {
            let Ok(open) = self.connect(&account_id) else {
                continue;
            };
            let Some(contacts) = open.client.contacts() else {
                continue;
            };
            senders.extend(contacts.chosen_senders().into_iter().map(|one| {
                let in_other = one.category.is_other();
                ChosenSender {
                    account_id: account_id.clone(),
                    address: one.address,
                    name: one.name,
                    in_other,
                }
            }));
        }
        senders
    }

    /// Also sorts a Gmail account's inbox on Gmail itself, or no longer: automated mail
    /// Gmail filed under Primary moves to the category it says it is, on every device the
    /// user reads Gmail on, as it is listed from then on. Off until turned on: say what it
    /// does first. Turned off, what was moved stays. Kept on this device alone, never in a
    /// backup, and forgotten with the account. Does nothing while the account's style is
    /// `Off`. `Unsupported` for any other kind of account, and without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_sort_on_gmail(&self, account_id: String, on: bool) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            if kind_of(account) != AccountKind::Gmail {
                return Err(MiradorError::Unsupported);
            }
            if on {
                settings.sort_on_gmail.insert(account.id.clone());
            } else {
                settings.sort_on_gmail.remove(&account.id);
            }
            Ok(())
        })
    }

    /// Notifies only about the account's important inbox mail, or about all of it:
    /// People and Notifications with `Categories`, Important with `ImportantOther`;
    /// everything while its style is `Off`. `check_for_changes` then names and counts only
    /// those (`SyncResult::named`, `more_new`); `new_unread_inbox` still has them all, for
    /// the lists. Mail outside the inbox and mail in no category always notifies. In the
    /// settings backup, as on the Mac. `Unsupported` without
    /// `EngineConfig::inbox_categories`. Disk.
    pub fn set_important_only(&self, account_id: String, on: bool) -> Result<()> {
        self.change_categories(&account_id, |settings, account| {
            if on {
                settings.important_only.insert(account.id.clone());
            } else {
                settings.important_only.remove(&account.id);
            }
            Ok(())
        })
    }

    /// The category the user put a sender in (`choose_sender_category`); `None`: Automatic,
    /// what their mail says. Opens the account; no network of its own.
    pub fn sender_category(
        &self,
        account_id: String,
        address: String,
    ) -> Result<Option<InboxCategory>> {
        let address = mail::address_of(&address).trim().to_lowercase();
        let open = self.connect(&account_id)?;
        Ok(open.client.chosen_category(&address).map(Into::into))
    }

    /// Always shows a sender's mail in `category` ("Always show in…"), or with `None` back
    /// in the one it says it is (Automatic). `sort_inbox_again` then moves their mail kept
    /// here, and a refresh of the mailboxes shown the rest. Kept on this device with the people the account
    /// learnt. On Gmail their inbox conversations (up to a page) are moved there too; one
    /// Gmail does not take keeps the choice for their next mail, and Automatic leaves them
    /// where they are. Refused (`invalid`) while Mirador does not sort the account's inbox
    /// (`InboxCategories::choices` is empty: nothing may be moved on a Gmail that was not
    /// turned on), for what is not an address, and for the user's own. Network for Gmail,
    /// else disk.
    pub fn choose_sender_category(
        &self,
        account_id: String,
        address: String,
        category: Option<InboxCategory>,
    ) -> Result<()> {
        let address = mail::address_of(&address).trim().to_lowercase();
        let account = self
            .account(&account_id)?
            .ok_or_else(|| MiradorError::invalid("There is no such account."))?;
        if !self.sorts(&locked(&self.settings), &account_id) {
            return Err(MiradorError::invalid(
                "This account's inbox is not sorted into categories by Mirador.",
            ));
        }
        if !mail::is_address(&address) {
            return Err(MiradorError::invalid("That is not an email address."));
        }
        if account.owns(&address) {
            return Err(MiradorError::invalid("That is your own address."));
        }
        let open = self.connect(&account_id)?;
        open.client
            .choose_category(&address, category.map(Into::into));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::engine::tests::{
        PREFERENCES, engine, engine_over, fake_account, fake_imap_account, imap_account,
    };
    use crate::types::{Mailbox, MailboxSection, SplitCategory};
    use mirador_core::testing::Fake;

    fn split(engine: &Engine, id: &str) -> Vec<Mailbox> {
        engine
            .mailboxes(id.into())
            .unwrap()
            .into_iter()
            .filter(|entry| entry.section == MailboxSection::Split)
            .map(|entry| entry.mailbox)
            .collect()
    }

    fn category(category: SplitCategory) -> Mailbox {
        Mailbox::Split { category }
    }

    /// What a Mac's backup brought changes nothing in an app that does not show it.
    #[test]
    fn an_app_that_shows_no_categories_has_only_gmails() {
        let gmail = AccountRef {
            servers: None,
            ..imap_account("a1", "g@example.com")
        };
        let mut settings = Settings {
            accounts: vec![gmail, imap_account("a2", "i@example.com")],
            ..Settings::default()
        };
        settings
            .inbox_categories
            .insert("a1".into(), settings::CategoryStyle::ImportantOther);
        settings
            .inbox_categories
            .insert("a2".into(), settings::CategoryStyle::Categories);
        settings.important_only.insert("a1".into());
        settings.sort_on_gmail.insert("a1".into());
        let mut engine = engine_over(settings);
        let of = |engine: &Engine, id: &str| engine.inbox_categories(id.into()).unwrap();
        let before = |style| InboxCategories {
            style,
            sort_on_gmail: false,
            important_only: false,
            choices: Vec::new(),
        };
        assert_eq!(of(&engine, "a1"), before(CategoryStyle::Categories));
        assert_eq!(of(&engine, "a2"), before(CategoryStyle::Off));
        assert_eq!(engine.notifies_only("a1"), settings::CategoryStyle::Off);
        for account in ["a1", "a2"] {
            assert!(!engine.sorts(&locked(&engine.settings), account));
            assert!(matches!(
                engine.set_category_style(account.into(), CategoryStyle::Off),
                Err(MiradorError::Unsupported)
            ));
        }
        // One that shows them has what the Mac chose.
        engine.categories_on = true;
        assert_eq!(of(&engine, "a1").style, CategoryStyle::ImportantOther);
        assert_eq!(of(&engine, "a2").style, CategoryStyle::Categories);
        assert_eq!(
            of(&engine, "a2").choices,
            [
                InboxCategory::People,
                InboxCategory::Forums,
                InboxCategory::Newsletters
            ]
        );
    }

    #[test]
    fn one_switch_divides_every_inbox_and_one_added_later() {
        use CategoryStyle::{ImportantOther, Off};
        let mut engine = engine_over(Settings::default());
        engine.categories_on = true;
        let (gmail, _) = fake_account(&engine, "one@example.com");
        let imap = fake_imap_account(&engine, "two@example.com");
        let style = |engine: &Engine, id: &str| engine.inbox_categories(id.into()).unwrap().style;
        let sorts = |engine: &Engine, id: &str| engine.sorts(&locked(&engine.settings), id);
        engine.set_category_style(imap.clone(), Off).unwrap();
        assert!(!engine.focused_inbox());
        engine.set_focused_inbox(true).unwrap();
        assert!(engine.focused_inbox());
        for id in [&gmail, &imap] {
            assert_eq!(style(&engine, id), ImportantOther);
        }
        assert_eq!(
            split(&engine, &gmail),
            [Mailbox::Inbox, Mailbox::Priority, Mailbox::Other]
        );
        assert!(sorts(&engine, &imap) && !sorts(&engine, &gmail), "by Gmail");
        // One added later too, and then set apart.
        let later = fake_imap_account(&engine, "three@example.com");
        assert_eq!(style(&engine, &later), ImportantOther);
        engine.set_category_style(later.clone(), Off).unwrap();
        assert_eq!(style(&engine, &later), Off);
        assert_eq!(style(&engine, &imap), ImportantOther);
        // One by one: on while any is, and off with the last.
        engine.set_account_focused(gmail.clone(), false).unwrap();
        assert!(engine.focused_inbox() && sorts(&engine, &imap));
        engine.set_account_focused(imap.clone(), false).unwrap();
        assert!(!engine.focused_inbox() && !sorts(&engine, &imap));
        engine.set_account_focused(imap.clone(), true).unwrap();
        assert!(engine.focused_inbox() && sorts(&engine, &imap));
        assert_eq!(style(&engine, &gmail), Off);
        engine.set_focused_inbox(false).unwrap();
        assert!(!engine.focused_inbox() && !sorts(&engine, &imap));
        for id in [&gmail, &imap, &later] {
            assert_eq!(style(&engine, id), Off);
        }
        engine.categories_on = false;
        assert!(matches!(
            engine.set_focused_inbox(true),
            Err(MiradorError::Unsupported)
        ));
        assert!(!engine.focused_inbox());
    }

    /// An account whose connection learns whom it writes with, as every real one's does.
    fn learning_account(engine: &Engine, email: &str) -> String {
        let id = fake_imap_account(engine, email);
        let fake = std::sync::Arc::into_inner(Fake::new(email)).unwrap();
        let open = Open {
            client: mirador_core::contacts::wrap(fake, email),
            store: std::sync::Arc::new(mirador_core::store::Store::temp()),
            shown_again: Default::default(),
        };
        locked(&engine.open).insert(id.clone(), std::sync::Arc::new(open));
        id
    }

    #[test]
    fn what_goes_to_other_is_for_every_account_and_senders_can_be_undone() {
        let mut engine = engine_over(Settings::default());
        assert!(matches!(
            engine.set_sorting_strength(SortingStrength::Strict),
            Err(MiradorError::Unsupported)
        ));
        engine.categories_on = true;
        let of = |strength, [newsletters, promotions, lists, receipts]: [bool; 4]| InboxSorting {
            strength,
            newsletters,
            promotions,
            lists,
            receipts,
        };
        let balanced = of(SortingStrength::Balanced, [true, true, true, false]);
        assert_eq!(engine.inbox_sorting(), balanced);
        let strict = engine.set_sorting_strength(SortingStrength::Strict);
        assert_eq!(strict.unwrap(), of(SortingStrength::Strict, [true; 4]));
        let kept = engine.set_goes_to_other(SortedKind::Lists, false).unwrap();
        assert_eq!(kept, of(SortingStrength::Strict, [true, true, false, true]));
        let kept = engine.set_sorting_strength(SortingStrength::Balanced);
        assert_eq!(
            kept.unwrap(),
            of(SortingStrength::Balanced, [true, true, false, false])
        );
        engine.set_goes_to_other(SortedKind::Lists, true).unwrap();
        assert_eq!(engine.inbox_sorting(), balanced);

        // The senders put in one of the two, in the accounts divided so.
        let one = learning_account(&engine, "one@example.com");
        let two = learning_account(&engine, "two@example.com");
        engine.set_focused_inbox(true).unwrap();
        let choose = |id: &String, address: &str, category| {
            engine
                .choose_sender_category(id.clone(), address.into(), category)
                .unwrap();
        };
        choose(&one, "news@paper.example", Some(InboxCategory::Updates));
        choose(&one, "Boss@firm.example", Some(InboxCategory::Forums));
        choose(&two, "ana@example.net", Some(InboxCategory::Forums));
        let said = || -> Vec<(String, String, bool)> {
            let senders = engine.chosen_senders().into_iter();
            senders
                .map(|s| (s.account_id, s.address, s.in_other))
                .collect()
        };
        let boss = (one.clone(), "boss@firm.example".to_string(), true);
        let news = (one.clone(), "news@paper.example".to_string(), false);
        let ana = (two.clone(), "ana@example.net".to_string(), true);
        assert_eq!(said(), [boss, news.clone(), ana.clone()]);
        choose(&one, "boss@firm.example", None);
        assert_eq!(said(), [news, ana.clone()]);
        // One no longer divided has none to show, and keeps them.
        engine
            .set_category_style(one.clone(), CategoryStyle::Off)
            .unwrap();
        assert_eq!(said(), [ana]);
        engine
            .set_category_style(one, CategoryStyle::ImportantOther)
            .unwrap();
        assert_eq!(said().len(), 2);
    }

    #[test]
    fn gmail_is_never_sorted_nor_a_sender_moved_until_turned_on() {
        let engine = engine();
        let (id, fake) = fake_account(&engine, "sorted@example.com");
        assert!(split(&engine, &id).is_empty(), "off until chosen");
        engine
            .set_category_style(id.clone(), CategoryStyle::Categories)
            .unwrap();
        assert_eq!(
            split(&engine, &id),
            [
                Mailbox::Inbox,
                category(SplitCategory::Primary),
                category(SplitCategory::Updates),
                category(SplitCategory::Promotions),
            ]
        );
        engine
            .set_category_style(id.clone(), CategoryStyle::ImportantOther)
            .unwrap();
        assert_eq!(
            split(&engine, &id),
            [Mailbox::Inbox, Mailbox::Priority, Mailbox::Other]
        );
        let choose = |address: &str, category| {
            engine.choose_sender_category(id.clone(), address.into(), category)
        };
        let shop = "Shop <Shop@Example.com>";
        assert!(!fake.sorts.load(Ordering::SeqCst));
        assert!(matches!(
            choose(shop, Some(InboxCategory::Forums)),
            Err(MiradorError::Invalid { .. })
        ));
        assert!(fake.chosen.lock().unwrap().is_empty());

        engine.set_sort_on_gmail(id.clone(), true).unwrap();
        assert!(fake.sorts.load(Ordering::SeqCst), "told while it is open");
        assert_eq!(
            engine.inbox_categories(id.clone()).unwrap().choices,
            [InboxCategory::Updates, InboxCategory::Forums]
        );
        choose(shop, Some(InboxCategory::Forums)).unwrap();
        let chosen = || engine.sender_category(id.clone(), shop.into()).unwrap();
        assert_eq!(chosen(), Some(InboxCategory::Forums));
        assert_eq!(fake.chosen.lock().unwrap()[0].0, "shop@example.com");
        choose(shop, None).unwrap();
        assert_eq!(chosen(), None);
        assert!(choose("sorted@example.com", None).is_err(), "one's own");
        assert!(choose("nobody", None).is_err());

        // Its categories off, nothing is sorted on Gmail either.
        engine
            .set_category_style(id.clone(), CategoryStyle::Off)
            .unwrap();
        assert!(!fake.sorts.load(Ordering::SeqCst));
        assert!(split(&engine, &id).is_empty());
        assert_eq!(
            engine.mailboxes(id.clone()).unwrap()[0].mailbox,
            Mailbox::Inbox
        );
        engine.remove_account(id.clone()).unwrap();
        assert!(!locked(&engine.settings).sort_on_gmail.contains(&id));
    }

    #[test]
    fn only_gmail_is_sorted_on_gmail() {
        let engine = engine();
        let id = fake_imap_account(&engine, "own-servers@example.com");
        assert!(matches!(
            engine.set_sort_on_gmail(id.clone(), true),
            Err(MiradorError::Unsupported)
        ));
        assert!(
            engine
                .set_category_style("nobody".into(), CategoryStyle::Off)
                .is_err()
        );
        assert!(!engine.has_split(&id).unwrap());
        engine
            .set_category_style(id.clone(), CategoryStyle::Categories)
            .unwrap();
        assert!(engine.has_split(&id).unwrap());
        engine.remove_account(id).unwrap();
    }

    /// The two parts change with what goes to Other, from what is kept and without the server.
    #[test]
    fn the_kept_inbox_is_sorted_again_without_the_server() {
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let id = fake_imap_account(&engine, "sorted@example.com");
        let fake = Fake::new("sorted@example.com");
        fake.sort_here();
        let open = Open {
            client: fake.clone(),
            store: std::sync::Arc::new(mirador_core::store::Store::temp()),
            shown_again: Default::default(),
        };
        locked(&engine.open).insert(id.clone(), std::sync::Arc::new(open));
        engine.set_focused_inbox(true).unwrap();
        fake.add(Fake::thread("ana", &["INBOX", "CATEGORY_PERSONAL"], 3));
        fake.add(Fake::thread("alert", &["INBOX", "CATEGORY_UPDATES"], 2));
        fake.add(Fake::thread("list", &["INBOX", "CATEGORY_FORUMS"], 1));
        for part in [Mailbox::Inbox, Mailbox::Priority, Mailbox::Other] {
            engine.refresh_mailbox(id.clone(), part).unwrap();
        }
        let kept = |part| -> Vec<String> {
            let rows = engine.cached_threads(id.clone(), part).unwrap();
            rows.into_iter().map(|row| row.id).collect()
        };
        assert_eq!(kept(Mailbox::Priority), ["ana", "alert"]);
        assert_eq!(kept(Mailbox::Other), ["list"]);
        // One never opened has what the kept inbox has of it, and is still to be listed.
        let updates = category(SplitCategory::Updates);
        assert_eq!(kept(updates.clone()), ["alert", "list"]);
        let was_listed = |mailbox| engine.mailbox_was_listed(id.clone(), mailbox).unwrap();
        assert!(was_listed(Mailbox::Other) && !was_listed(updates));

        fake.offline.store(true, Ordering::SeqCst);
        engine.set_goes_to_other(SortedKind::Lists, false).unwrap();
        assert!(engine.sort_inbox_again(id.clone()).unwrap());
        assert_eq!(kept(Mailbox::Priority), ["ana", "alert", "list"]);
        assert_eq!(kept(Mailbox::Other), [] as [&str; 0]);
        assert!(!engine.sort_inbox_again(id.clone()).unwrap(), "once");

        engine.set_goes_to_other(SortedKind::Lists, true).unwrap();
        assert!(engine.sort_inbox_again(id.clone()).unwrap());
        assert_eq!(kept(Mailbox::Other), ["list"]);
        engine.remove_account(id).unwrap();
        assert!(engine.sort_inbox_again("gone".into()).is_err());
    }

    #[test]
    fn an_inbox_in_two_lists_each_part_and_notifies_only_about_the_first() {
        let _held = locked(&PREFERENCES);
        let engine = engine();
        let (id, fake) = fake_account(&engine, "important@example.com");
        engine
            .set_category_style(id.clone(), CategoryStyle::ImportantOther)
            .unwrap();
        fake.add(Fake::thread(
            "p",
            &["INBOX", "UNREAD", "CATEGORY_PERSONAL"],
            2,
        ));
        fake.add(Fake::thread(
            "n",
            &["INBOX", "UNREAD", "CATEGORY_PROMOTIONS"],
            1,
        ));
        let listed = |mailbox| -> Vec<String> {
            let page = engine.refresh_mailbox(id.clone(), mailbox).unwrap();
            page.threads.into_iter().map(|row| row.id).collect()
        };
        assert_eq!(listed(Mailbox::Priority), ["p"]);
        assert_eq!(listed(Mailbox::Other), ["n"]);
        let every = engine.cached_every_mailbox(Mailbox::Other).unwrap();
        assert!(every.iter().any(|row| row.id == "n"));

        let news = |only: bool| {
            engine.set_important_only(id.clone(), only).unwrap();
            let new = vec!["p".to_string(), "n".to_string()];
            *fake.changes.lock().unwrap() = mirador_core::mail::Changes {
                latest: "9".into(),
                threads: new.clone(),
                new_unread_inbox: new,
                ..Default::default()
            };
            engine
                .check_for_changes(id.clone(), Some("1".into()))
                .unwrap()
        };
        let all = news(false);
        assert_eq!((all.named.len(), all.more_new), (2, 0));
        let some = news(true);
        assert_eq!(
            some.new_unread_inbox,
            ["p", "n"],
            "the lists still have both"
        );
        let named: Vec<_> = some.named.iter().map(|row| row.id.as_str()).collect();
        assert_eq!((named, some.more_new), (vec!["p"], 0));
        engine.remove_account(id).unwrap();
    }
}
