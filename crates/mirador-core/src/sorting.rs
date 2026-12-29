//! Inbox categories for accounts whose server has none (IMAP, JMAP): each inbox thread is
//! put in one here, on this device, under Gmail's own labels so it shows as on Gmail:
//! People (`CATEGORY_PERSONAL`), one-off system mail (`CATEGORY_UPDATES`), mail sent to a
//! list (`CATEGORY_FORUMS`) and newsletters (`CATEGORY_PROMOTIONS`). Nothing is learnt or
//! sent anywhere.
//!
//! What decides is what mail says of itself in its headers, in any language (a list's
//! headers, an automated sender's), and what the account knows: the people it has written
//! to (`contacts`), and a sender the user put in a category themselves. Words are read in
//! the subject alone, of mail sent in bulk or by a system (`hints`): for a receipt or an
//! order, and for an offer. The text never is. How strict it is, and which kinds of mail
//! leave Focused, is the user's to say (`Rules`).

mod hints;
mod rules;

pub use rules::{Kind, Rules, Strength};

use serde::{Deserialize, Serialize};

use crate::mail::Summary;

/// Bumped when the same mail can be sorted otherwise, for kept lists to take the
/// categories afresh (`imap_mail::Client::resort`).
pub const VERSION: u32 = 3;

/// What a message's headers say it is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Shape {
    /// Nothing says it was not written by someone to the account.
    #[default]
    Plain,
    /// Sent by a system to the account alone: a receipt, an alert, a sign-in code.
    Automated,
    /// Sent to a list: a discussion list, a service's notifications of a project.
    #[serde(alias = "Discussion")]
    Listed,
    /// Sent in bulk to subscribers: newsletters, offers.
    Bulk,
}

/// An inbox category, as a label (`label`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Category {
    /// People: mail a person wrote, or from someone the account wrote to.
    Primary,
    /// One-off system mail. With `Forums`, Notifications; with `Primary`, Important.
    Updates,
    /// Mail sent to a list.
    #[serde(alias = "Social")]
    Forums,
    /// Newsletters.
    Promotions,
}

impl Category {
    pub const ALL: [Category; 4] = [
        Category::Primary,
        Category::Updates,
        Category::Forums,
        Category::Promotions,
    ];

    /// Its label, Gmail's own, so a thread is in it as on Gmail (`View::holds`).
    pub fn label(self) -> &'static str {
        match self {
            Category::Primary => "CATEGORY_PERSONAL",
            Category::Updates => "CATEGORY_UPDATES",
            Category::Forums => "CATEGORY_FORUMS",
            Category::Promotions => "CATEGORY_PROMOTIONS",
        }
    }

    /// Whether an inbox in two has it in Other (`View::Other`), not in Focused.
    pub fn is_other(self) -> bool {
        matches!(self, Category::Forums | Category::Promotions)
    }

    /// Which of a thread's senders' categories the thread takes: the highest. One person
    /// in it makes it People.
    fn rank(self) -> u8 {
        match self {
            Category::Primary => 3,
            Category::Updates => 2,
            Category::Forums => 1,
            Category::Promotions => 0,
        }
    }
}

/// What a message's headers (`header`: a header's value by name, `None` when missing), its
/// sender's address and its `subject` say it is. An unsubscribe link alone is no
/// newsletter: receipts, statements and alerts carry one too; one-click unsubscribing
/// (RFC 8058), which mail sent in bulk must offer, is, and so is the link in mail from a
/// marketing service (`MAILINGS`). A sender named for what it sends (`newsletter@`,
/// `offers@`: `mailing_address`) needs no header. Mail sent in bulk whose subject
/// says it is about something of the account's own (`hints::about_own`: an order, a
/// payment, a code) is a system's to the account alone, as some shops send their receipts
/// as they send their offers.
pub fn shape<'a>(header: impl Fn(&str) -> Option<&'a str>, from: &str, subject: &str) -> Shape {
    match headers_shape(header, from) {
        Shape::Bulk | Shape::Listed if hints::about_own(subject) => Shape::Automated,
        shape => shape,
    }
}

/// The headers `shape` reads, for a provider that asks for headers by name (Gmail's
/// metadata, JMAP's `header:` properties).
pub const SHAPE_HEADERS: &[&str] = &[
    "List-Id",
    "List-Post",
    "List-Unsubscribe",
    "List-Unsubscribe-Post",
    "List-Help",
    "Return-Path",
    "Precedence",
    "Auto-Submitted",
    "X-Auto-Response-Suppress",
    "Feedback-ID",
    "X-SES-Outgoing",
    "X-Mailgun-Sid",
    "X-SG-EID",
    "X-MC-User",
    "X-Mandrill-User",
    "X-PM-Message-Id",
    "X-SFMC-Stack",
    "X-MSFBL",
    "X-CSA-Complaints",
    "X-MSYS-API",
    "X-MarketoID",
    "X-Campaign",
    "X-CampaignID",
    "Reply-To",
];

/// The marks of a campaign: of the services that send marketing for others (Mailchimp,
/// Marketo, Salesforce Marketing Cloud), and the ones named for it. Beside an unsubscribe
/// link they say newsletter; alone, some of these services send receipts too.
const MAILINGS: &[&str] = &[
    "X-MC-User",
    "X-MarketoID",
    "X-SFMC-Stack",
    "X-Campaign",
    "X-CampaignID",
];

fn headers_shape<'a>(header: impl Fn(&str) -> Option<&'a str>, from: &str) -> Shape {
    let has = |name: &str| header(name).is_some_and(|v| !v.trim().is_empty());
    let is = |name: &str, values: &[&str]| {
        header(name).is_some_and(|v| values.contains(&v.trim().to_ascii_lowercase().as_str()))
    };
    if has("List-Post") {
        return Shape::Listed;
    }
    if is("Precedence", &["bulk", "junk"]) {
        return Shape::Bulk;
    }
    if has("List-Id") || is("Precedence", &["list"]) {
        return Shape::Listed;
    }
    if has("List-Unsubscribe-Post") {
        return Shape::Bulk;
    }
    if has("List-Unsubscribe") && MAILINGS.iter().any(|mark| has(mark)) {
        return Shape::Bulk;
    }
    if mailing_address(from) {
        return Shape::Bulk;
    }
    let auto_submitted = header("Auto-Submitted")
        .is_some_and(|v| !v.trim().is_empty() && !v.trim().eq_ignore_ascii_case("no"));
    // The marks of the services that send mail for others (Amazon SES, Mailgun, SendGrid,
    // Mailchimp, Mandrill, Postmark, Salesforce, SparkPost, senders certified for bulk
    // mail), Feedback-ID, which bulk senders add, and List-Help, which they add alone.
    let service = [
        "List-Unsubscribe",
        "List-Help",
        "Feedback-ID",
        "X-SES-Outgoing",
        "X-Mailgun-Sid",
        "X-SG-EID",
        "X-MC-User",
        "X-Mandrill-User",
        "X-PM-Message-Id",
        "X-SFMC-Stack",
        "X-MSFBL",
        "X-CSA-Complaints",
        "X-MSYS-API",
        "X-MarketoID",
        "X-Campaign",
        "X-CampaignID",
    ]
    .into_iter()
    .any(has);
    // Replies go to an address no one reads (`donotreply@`): no person wrote it.
    let no_reply = header("Reply-To").is_some_and(|to| {
        to.split(',').any(|one| {
            let address = one
                .rsplit('<')
                .next()
                .unwrap_or(one)
                .trim()
                .trim_end_matches('>');
            crate::contacts::automated(address)
        })
    });
    if auto_submitted
        || has("X-Auto-Response-Suppress")
        || service
        || no_reply
        || header("Return-Path").is_some_and(bounces)
        || automated_address(from)
    {
        return Shape::Automated;
    }
    Shape::Plain
}

/// A return path (envelope sender) that takes bounces for a system that sends mail, as
/// `bounce@`, `bounces+…@` or `bounce-…@bounce.example`: a person's mail comes back to them.
fn bounces(path: &str) -> bool {
    path.trim()
        .trim_matches(['<', '>'])
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        // Numbered too, as a sender's servers often are (`bounce1.notices.example`).
        .map(|word| word.trim_end_matches(|c: char| c.is_ascii_digit()))
        .any(|word| matches!(word, "bounce" | "bounces" | "bnc"))
}

/// An address only systems send from: `contacts::automated`'s, and the mailboxes of
/// receipts, alerts and accounts.
fn automated_address(address: &str) -> bool {
    if crate::contacts::automated(address) {
        return true;
    }
    let local = address.split('@').next().unwrap_or("").to_ascii_lowercase();
    local
        .split(['-', '_', '.', '+'])
        .any(|word| ROLE_WORDS.contains(&word))
}

/// An address that says it sends newsletters or offers: a word of its name
/// (`newsletter@shop.example`, `shop-offers@…`), or the part of the domain mail is sent from
/// (`hello@news.shop.example`), never the domain itself (`ana@news.example`).
fn mailing_address(address: &str) -> bool {
    mailing_word(address).is_some()
}

/// The word that says so (`mailing_address`), of `MAILING_WORDS`.
fn mailing_word(address: &str) -> Option<String> {
    let address = address.trim().to_ascii_lowercase();
    let (local, domain) = address.rsplit_once('@').unwrap_or((&address, ""));
    let named = |part: &str| {
        part.split(['-', '_', '.', '+'])
            .find(|word| MAILING_WORDS.contains(word))
            .map(str::to_string)
    };
    let mut labels: Vec<&str> = domain.split('.').collect();
    // Without the domain and its ending. One with a longer ending (`news.co.uk`) keeps its
    // own name among the parts, so two letters and a short word before them are both left.
    let ending = match labels.as_slice() {
        [.., second, country] if country.len() == 2 && second.len() <= 3 => 3,
        _ => 2,
    };
    labels.truncate(labels.len().saturating_sub(ending));
    named(local).or_else(|| labels.iter().find_map(|label| named(label)))
}

const MAILING_WORDS: &[&str] = &[
    "news",
    "newsletter",
    "newsletters",
    "marketing",
    "promo",
    "promos",
    "promotion",
    "promotions",
    "offers",
    "deals",
    "digest",
    "webinar",
    "webinars",
];

/// Those of `MAILING_WORDS` that say offers, not newsletters.
const OFFER_WORDS: &[&str] = &[
    "marketing",
    "promo",
    "promos",
    "promotion",
    "promotions",
    "offers",
    "deals",
];

/// The services that send people's newsletters, from their own domain.
const LETTER_HOSTS: &[&str] = &[
    "substack.com",
    "beehiiv.com",
    "buttondown.email",
    "ghost.io",
];

/// Those of `ROLE_WORDS` that say receipts. Not `billing@`, which also says what is owed.
const RECEIPT_WORDS: &[&str] = &[
    "receipt", "receipts", "invoice", "invoices", "order", "orders",
];

const ROLE_WORDS: &[&str] = &[
    "alert",
    "alerts",
    "billing",
    "receipt",
    "receipts",
    "invoice",
    "invoices",
    "order",
    "orders",
    "security",
    "verify",
    "verification",
    "updates",
    "account",
    "accounts",
];

/// What the account knows of the people in its mail.
pub trait Knows {
    /// One of the account's own addresses.
    fn is_me(&self, address: &str) -> bool;
    /// The account has written to them.
    fn wrote_to(&self, address: &str) -> bool;
    /// The category the user put them in.
    fn chosen(&self, address: &str) -> Option<Category>;
    /// Someone the account works with: at its own domain, when that is not a mail
    /// provider's for everyone.
    fn works_with(&self, _address: &str) -> bool {
        false
    }
    /// What the user wants in Focused and in Other.
    fn rules(&self) -> Rules {
        Rules::default()
    }
}

/// What the account knows, by the default rules: where sorting changes the user's own mail
/// on its server (`gmail::Client::recheck`), which no choice made for the lists of this app
/// may do.
pub(crate) struct ByDefault<'a, K>(pub &'a K);

impl<K: Knows> Knows for ByDefault<'_, K> {
    fn is_me(&self, address: &str) -> bool {
        self.0.is_me(address)
    }
    fn wrote_to(&self, address: &str) -> bool {
        self.0.wrote_to(address)
    }
    fn chosen(&self, address: &str) -> Option<Category> {
        self.0.chosen(address)
    }
}

/// One sender's category, from the shape of their latest message in the thread and the
/// thread's subject. By rules that keep a kind of mail in Focused (`Rules::takes`), it is
/// with one-off system mail; what they put in Other is with the lists or the newsletters.
fn of_sender(address: &str, shape: Shape, subject: &str, knows: &impl Knows) -> Category {
    if let Some(chosen) = knows.chosen(address) {
        return chosen;
    }
    let rules = knows.rules();
    let known = knows.wrote_to(address);
    // Written to: a person, or a system's address one corresponds with (support), never
    // a list or a newsletter answered once.
    if known && matches!(shape, Shape::Plain | Shape::Automated) {
        return Category::Primary;
    }
    match shape {
        Shape::Plain if rules.strength() != Strength::Strict || knows.works_with(address) => {
            Category::Primary
        }
        Shape::Plain => Category::Forums,
        Shape::Automated if rules.takes(Kind::Receipts) && receipt(address, subject) => {
            Category::Promotions
        }
        Shape::Automated => Category::Updates,
        Shape::Listed | Shape::Bulk => {
            let (kind, category) = match shape {
                Shape::Listed => (Kind::Lists, Category::Forums),
                _ if offer(address, subject) => (Kind::Promotions, Category::Promotions),
                _ => (Kind::Newsletters, Category::Promotions),
            };
            let kept = rules.strength() == Strength::Relaxed
                && (known || shape == Shape::Bulk && !plainly_bulk(address, subject));
            match rules.takes(kind) && !kept {
                true => category,
                false => Category::Updates,
            }
        }
    }
}

/// Whether a system's mail to the account is a receipt, an order's or a delivery's: its
/// subject says so (`hints::about_order`), or it comes from an address for them, and it is
/// nothing to see to.
fn receipt(address: &str, subject: &str) -> bool {
    let local = address.split('@').next().unwrap_or("").to_ascii_lowercase();
    let named = local
        .split(['-', '_', '.', '+'])
        .any(|word| RECEIPT_WORDS.contains(&word));
    hints::about_order(subject) || named && !hints::in_trouble(subject)
}

/// Whether mail sent in bulk is an offer rather than a newsletter: its sender is named for
/// one or the other (`mailing_word`), or else its subject sells (`hints::sells`).
fn offer(address: &str, subject: &str) -> bool {
    match mailing_word(address) {
        Some(word) => OFFER_WORDS.contains(&word.as_str()),
        None => !hints::letter(subject) && hints::sells(subject),
    }
}

/// Whether mail sent in bulk plainly is an offer or a newsletter: its sender or its subject
/// says so, or it comes from a service that sends newsletters and nothing else. The rest is
/// what services send their members, and mail to everyone in a school or a club.
fn plainly_bulk(address: &str, subject: &str) -> bool {
    let domain = address
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    mailing_word(address).is_some()
        || hints::sells(subject)
        || hints::letter(subject)
        || LETTER_HOSTS.iter().any(|host| {
            domain
                .strip_suffix(host)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        })
}

/// A thread's category (`row`, with each message's `shapes`): the one its senders were put
/// in, when each of them was; Primary when the account wrote in it or it carries an
/// invitation; else the highest of its senders' (`Category::rank`). Drafts and the account's
/// own messages leave it to the others.
pub fn category(row: &Summary, knows: &impl Knows) -> Category {
    let own = |index: usize| {
        row.message_labels
            .get(index)
            .is_some_and(|labels| labels.iter().any(|l| l == "SENT" || l == "DRAFT"))
    };
    // What the user said of them is above what Mirador makes of the thread: mail they moved
    // goes there though it was answered once, or invites to something.
    let others = row
        .senders
        .iter()
        .enumerate()
        .filter(|(index, sender)| !sender.is_empty() && !own(*index) && !knows.is_me(sender));
    let chosen: Option<Vec<Category>> = others.map(|(_, s)| knows.chosen(s)).collect();
    if let Some(chosen) = chosen.and_then(|all| all.into_iter().max_by_key(|c| c.rank())) {
        return chosen;
    }
    if row.has_invite == Some(true) {
        return Category::Primary;
    }
    let mut best: Option<Category> = None;
    // Newest first: each sender by their latest message.
    let mut judged: Vec<&str> = Vec::new();
    for (index, sender) in row.senders.iter().enumerate().rev() {
        let sender = sender.as_str();
        if own(index) || knows.is_me(sender) {
            if own(index) && !row.message_labels[index].iter().any(|l| l == "DRAFT") {
                return Category::Primary;
            }
            continue;
        }
        if sender.is_empty() || judged.contains(&sender) {
            continue;
        }
        // A sender by their latest message whose headers were read (`sort`).
        let Some(shape) = row.shapes.get(index).copied().flatten() else {
            continue;
        };
        judged.push(sender);
        let category = of_sender(sender, shape, &row.subject, knows);
        if best.is_none_or(|best| category.rank() > best.rank()) {
            best = Some(category);
        }
    }
    best.unwrap_or(Category::Primary)
}

/// The unread threads of each inbox category among `asked` (by label), from sorted
/// inbox `rows` (`sort`): empty when none is asked for. Gmail's Social, which no thread
/// is sorted into here, is 0.
pub fn counts<'a>(
    rows: impl IntoIterator<Item = &'a Summary>,
    asked: &[String],
) -> std::collections::HashMap<String, (u32, u32)> {
    let mut counts: std::collections::HashMap<String, (u32, u32)> = asked
        .iter()
        .filter(|id| id.starts_with("CATEGORY_"))
        .map(|id| (id.clone(), (0, 0)))
        .collect();
    if counts.is_empty() {
        return counts;
    }
    for row in rows.into_iter().filter(|row| row.unread) {
        for label in &row.labels {
            if let Some(count) = counts.get_mut(label) {
                count.0 += 1;
            }
        }
    }
    counts
}

/// Puts an inbox row in its category (`category`), as a label beside its others. A row out
/// of the inbox, one that has a category (Gmail's), or one with a message by someone else
/// whose headers are not read yet (`Summary::shapes`), is left as it is: never guessed.
pub fn sort(row: &mut Summary, knows: &impl Knows) {
    let has = |label: &str| row.labels.iter().any(|l| l == label);
    if !has("INBOX") || row.labels.iter().any(|l| l.starts_with("CATEGORY_")) {
        return;
    }
    let own = |index: usize| {
        row.message_labels
            .get(index)
            .is_some_and(|labels| labels.iter().any(|l| l == "SENT" || l == "DRAFT"))
    };
    // A message known to be out of the inbox does not hold the row back: one left in
    // Trash or Archive may have been indexed before headers were read, and stays so.
    let elsewhere = |index: usize| {
        row.message_labels
            .get(index)
            .is_some_and(|labels| !labels.is_empty() && !labels.iter().any(|l| l == "INBOX"))
    };
    let unread = (0..row.senders.len()).any(|index| {
        !own(index) && !elsewhere(index) && row.shapes.get(index).copied().flatten().is_none()
    });
    if unread {
        return;
    }
    let label = category(row, knows).label().to_string();
    // On each inbox message too, as Gmail has it: a row laid out by its messages' labels
    // (`listing::Row`, in Trash or not) keeps it.
    for labels in &mut row.message_labels {
        if labels.iter().any(|l| l == "INBOX") {
            labels.push(label.clone());
        }
    }
    row.labels.push(label);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::View;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Book {
        me: Vec<&'static str>,
        wrote: Vec<&'static str>,
        chosen: HashMap<&'static str, Category>,
        works_at: &'static str,
        rules: Rules,
    }

    impl Knows for Book {
        fn is_me(&self, address: &str) -> bool {
            self.me.contains(&address)
        }
        fn wrote_to(&self, address: &str) -> bool {
            self.wrote.contains(&address)
        }
        fn chosen(&self, address: &str) -> Option<Category> {
            self.chosen.get(address).copied()
        }
        fn works_with(&self, address: &str) -> bool {
            !self.works_at.is_empty() && address.ends_with(self.works_at)
        }
        fn rules(&self) -> Rules {
            self.rules
        }
    }

    fn shaped(headers: &[(&str, &str)], from: &str) -> Shape {
        headers_shape(
            |name| {
                headers
                    .iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(name))
                    .map(|(_, v)| *v)
            },
            from,
        )
    }

    /// An inbox row of these messages: (sender, shape, own labels).
    fn row(messages: &[(&str, Shape, &[&str])]) -> Summary {
        Summary {
            senders: messages.iter().map(|(s, _, _)| s.to_string()).collect(),
            shapes: messages.iter().map(|(_, s, _)| Some(*s)).collect(),
            message_labels: messages
                .iter()
                .map(|(_, _, l)| l.iter().map(|l| l.to_string()).collect())
                .collect(),
            ..crate::testing::Fake::thread("t", &["INBOX"], 0)
        }
    }

    #[test]
    fn headers_say_what_mail_is_in_any_language() {
        let person = "ana@example.com";
        assert_eq!(shaped(&[], person), Shape::Plain);
        // An unsubscribe link alone: a receipt or a statement as well as an offer.
        assert_eq!(
            shaped(&[("List-Unsubscribe", "<https://x.example/u>")], person),
            Shape::Automated
        );
        assert_eq!(
            shaped(
                &[
                    ("List-Unsubscribe", "<https://x.example/u>"),
                    ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")
                ],
                person
            ),
            Shape::Bulk
        );
        assert_eq!(shaped(&[("Precedence", " Bulk ")], person), Shape::Bulk);
        // A project's notifications, one-click unsubscribing or not.
        assert_eq!(
            shaped(
                &[
                    ("List-Id", "owner/repo <repo.owner.example>"),
                    ("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")
                ],
                person
            ),
            Shape::Listed
        );
        assert_eq!(
            shaped(
                &[
                    ("List-Id", "<dev.lists.example>"),
                    ("List-Post", "<mailto:dev@lists.example>")
                ],
                person
            ),
            Shape::Listed
        );
        assert_eq!(
            shaped(&[("Auto-Submitted", "auto-generated")], person),
            Shape::Automated
        );
        // "no" says a person sent it.
        assert_eq!(shaped(&[("Auto-Submitted", "no")], person), Shape::Plain);
        assert_eq!(
            shaped(&[("Feedback-ID", "1:2:3:ses")], person),
            Shape::Automated
        );
        // Transactional mail from the services that send it, which leave no list header
        // but their own mark or a return path that takes bounces.
        for mark in ["List-Help", "X-SFMC-Stack", "X-MSFBL", "X-CSA-Complaints"] {
            assert_eq!(shaped(&[(mark, "1")], person), Shape::Automated, "{mark}");
        }
        for path in [
            "<bounce@nds.shop.example>",
            "<bounce-AB12.1@bounce.t.air.example>",
        ] {
            assert_eq!(shaped(&[("Return-Path", path)], person), Shape::Automated);
        }
        assert_eq!(
            shaped(&[("Return-Path", "<ana@example.com>")], person),
            Shape::Plain
        );
        assert_eq!(
            shaped(&[("Return-Path", "<bouncer@example.com>")], person),
            Shape::Plain
        );
        assert_eq!(shaped(&[], "no-reply@shop.example"), Shape::Automated);
        assert_eq!(shaped(&[], "order-updates@shop.example"), Shape::Automated);
        // A word inside a name is not a role.
        assert_eq!(shaped(&[], "jordan@example.com"), Shape::Plain);
    }

    /// Mail of each kind, from senders the account never wrote to but one, and whether it
    /// is in Focused, as `View::holds` has it.
    fn focused(rules: Rules) -> Vec<&'static str> {
        let book = Book {
            wrote: vec!["friend@example.com", "club@example.org"],
            works_at: "@firm.example",
            rules,
            ..Book::default()
        };
        let mail = [
            ("friend", "friend@example.com", Shape::Plain, "Dinner"),
            ("stranger", "ana@example.net", Shape::Plain, "Hello"),
            ("colleague", "bo@firm.example", Shape::Plain, "Hello"),
            (
                "code",
                "no-reply@bank.example",
                Shape::Automated,
                "Your code",
            ),
            (
                "alert",
                "alerts@host.example",
                Shape::Automated,
                "Disk full",
            ),
            ("receipt", "hi@shop.example", Shape::Automated, "Receipt #1"),
            (
                "unpaid",
                "invoice@shop.example",
                Shape::Automated,
                "Payment failed",
            ),
            ("list", "dev@lists.example", Shape::Listed, "[dev] Release"),
            ("letter", "newsletter@paper.example", Shape::Bulk, "In May"),
            ("hosted", "ana@substack.com", Shape::Bulk, "On rivers"),
            ("offer", "hi@shop.example", Shape::Bulk, "20% off"),
            ("deals", "deals@shop.example", Shape::Bulk, "In May"),
            ("members", "hello@app.example", Shape::Bulk, "What is new"),
            ("known club", "club@example.org", Shape::Bulk, "20% off"),
        ];
        mail.into_iter()
            .filter(|(_, sender, shape, subject)| {
                let mut row = row(&[(sender, *shape, &["INBOX"])]);
                row.subject = subject.to_string();
                sort(&mut row, &book);
                let holds = |view: View| view.holds(&row.labels, None) == Some(true);
                assert_ne!(holds(View::Priority), holds(View::Other), "{subject}");
                holds(View::Priority)
            })
            .map(|(name, ..)| name)
            .collect()
    }

    #[test]
    fn focused_is_as_strict_as_the_user_has_it() {
        let balanced = [
            "friend",
            "stranger",
            "colleague",
            "code",
            "alert",
            "receipt",
            "unpaid",
        ];
        assert_eq!(focused(Rules::default()), balanced);
        // Relaxed: lists, what does not plainly say it is an offer or a newsletter, and
        // anyone written to.
        let relaxed = [&balanced[..], &["list", "members", "known club"]].concat();
        assert_eq!(focused(Rules::of(Strength::Relaxed)), relaxed);
        // Strict: no stranger and no receipt, but a payment that failed.
        assert_eq!(
            focused(Rules::of(Strength::Strict)),
            ["friend", "colleague", "code", "alert", "unpaid"]
        );
    }

    #[test]
    fn a_kind_of_mail_can_stay_in_focused_or_leave_it() {
        let only = |kind: Kind, on: bool| {
            let mut rules = Rules::default();
            rules.set(kind, on);
            focused(rules)
        };
        let balanced = focused(Rules::default());
        let more = |names: &[&'static str]| [&balanced[..], names].concat();
        assert_eq!(
            only(Kind::Newsletters, false),
            more(&["letter", "hosted", "members"])
        );
        assert_eq!(
            only(Kind::Promotions, false),
            more(&["offer", "deals", "known club"])
        );
        assert_eq!(only(Kind::Lists, false), more(&["list"]));
        let mut fewer = balanced.clone();
        fewer.retain(|name| *name != "receipt");
        assert_eq!(only(Kind::Receipts, true), fewer);
        // Relaxed, but lists go to Other all the same.
        let mut rules = Rules::of(Strength::Relaxed);
        rules.set(Kind::Lists, true);
        assert!(!focused(rules).contains(&"list"));
    }

    #[test]
    fn what_the_user_said_or_answered_is_above_the_rules() {
        let mut book = Book {
            me: vec!["me@example.com"],
            rules: Rules::of(Strength::Strict),
            ..Book::default()
        };
        // Answered, and with an invitation, from a stranger.
        let answered = row(&[
            ("ana@example.net", Shape::Plain, &["INBOX"]),
            ("me@example.com", Shape::Plain, &["SENT"]),
        ]);
        assert_eq!(category(&answered, &book), Category::Primary);
        let mut invited = row(&[("ana@example.net", Shape::Plain, &["INBOX"])]);
        assert_eq!(category(&invited, &book), Category::Forums);
        invited.has_invite = Some(true);
        assert_eq!(category(&invited, &book), Category::Primary);
        // Put in Focused by the user.
        book.chosen.insert("news@paper.example", Category::Updates);
        let news = row(&[("news@paper.example", Shape::Bulk, &["INBOX"])]);
        assert_eq!(category(&news, &book), Category::Updates);
        // Never on the user's own server.
        let stranger = row(&[("ana@example.net", Shape::Plain, &["INBOX"])]);
        assert_eq!(category(&stranger, &ByDefault(&book)), Category::Primary);
    }

    #[test]
    fn a_campaign_and_a_sender_named_for_newsletters_are_bulk() {
        let person = "hello@shop.example";
        let link = ("List-Unsubscribe", "<mailto:leave@shop.example>");
        for mark in super::MAILINGS {
            // Beside an unsubscribe link; without one it can be a receipt.
            assert_eq!(shaped(&[link, (mark, "1")], person), Shape::Bulk, "{mark}");
            assert_eq!(shaped(&[(mark, "1")], person), Shape::Automated, "{mark}");
            assert!(SHAPE_HEADERS.contains(mark), "{mark} is not asked for");
        }
        for sender in [
            "newsletter@paper.example",
            "Shop-Offers@shop.example",
            "news@shop.example",
            "hello@news.shop.example",
            "team@e-marketing.shop.co.uk",
        ] {
            assert_eq!(shaped(&[], sender), Shape::Bulk, "{sender}");
        }
        // A person at a paper, a word inside a name, and alerts are not.
        for sender in ["ana@news.example", "ana@news.co.uk", "newsom@example.com"] {
            assert_eq!(shaped(&[], sender), Shape::Plain, "{sender}");
        }
        assert_eq!(shaped(&[link], "alerts@host.example"), Shape::Automated);
        assert_eq!(shaped(&[], "veeam@example.com"), Shape::Plain);
        // Its subject still says what is the account's own.
        let none = |_: &str| None;
        assert_eq!(
            shape(none, "news@shop.example", "Your order has shipped"),
            Shape::Automated
        );
        assert_eq!(
            shape(none, "news@shop.example", "This week at the shop"),
            Shape::Bulk
        );
    }

    #[test]
    fn a_service_notice_with_no_list_headers_is_automated() {
        let sender = "intuit@notices.example";
        // A numbered bounce host, as Marketo's.
        assert_eq!(
            shaped(
                &[(
                    "Return-Path",
                    "<665-EAR-644.0.2102@bounce1.notices.example>"
                )],
                sender
            ),
            Shape::Automated
        );
        // Replies to an address no one reads, by name or bare.
        for reply_to in ["donotreply@example.com", "Shop <no-reply@shop.example>"] {
            assert_eq!(shaped(&[("Reply-To", reply_to)], sender), Shape::Automated);
        }
        assert_eq!(
            shaped(&[("Reply-To", "Ana <ana@example.com>")], sender),
            Shape::Plain
        );
        for mark in ["X-MSYS-API", "X-MarketoID"] {
            assert_eq!(shaped(&[(mark, "1")], sender), Shape::Automated, "{mark}");
        }
        // A person's own numbered host is not a bounce host.
        assert_eq!(
            shaped(
                &[("Return-Path", "<ana@mail2.example.com>")],
                "ana@example.com"
            ),
            Shape::Plain
        );
    }

    #[test]
    fn a_thread_takes_its_highest_senders_category() {
        let book = Book::default();
        let news = ("news@paper.example", Shape::Bulk, &[][..]);
        let alert = ("alerts@bank.example", Shape::Automated, &[][..]);
        let person = ("ana@example.com", Shape::Plain, &[][..]);
        assert_eq!(category(&row(&[news]), &book), Category::Promotions);
        assert_eq!(category(&row(&[news, alert]), &book), Category::Updates);
        assert_eq!(
            category(&row(&[news, alert, person]), &book),
            Category::Primary
        );
        let list = ("notifications@code.example", Shape::Listed, &[][..]);
        assert_eq!(category(&row(&[list]), &book), Category::Forums);
        assert_eq!(category(&row(&[news, list]), &book), Category::Forums);
        assert_eq!(category(&row(&[list, alert]), &book), Category::Updates);
    }

    #[test]
    fn people_written_to_and_threads_written_in_are_primary() {
        let shop = ("hello@shop.example", Shape::Automated, &[][..]);
        let book = Book {
            wrote: vec!["hello@shop.example", "notifications@code.example"],
            ..Book::default()
        };
        assert_eq!(category(&row(&[shop]), &book), Category::Primary);
        // A list or a newsletter answered once stays what it is.
        let list = ("notifications@code.example", Shape::Listed, &[][..]);
        assert_eq!(category(&row(&[list]), &book), Category::Forums);
        let shop = ("hello@shop.example", Shape::Bulk, &[][..]);
        let mine = ("me@example.com", Shape::Plain, &["SENT"][..]);
        let empty = Book::default();
        assert_eq!(category(&row(&[shop, mine]), &empty), Category::Primary);
        // A draft says nothing.
        let draft = ("me@example.com", Shape::Plain, &["DRAFT"][..]);
        assert_eq!(category(&row(&[shop, draft]), &empty), Category::Promotions);
        // Each sender by their latest message.
        let old = ("ana@example.com", Shape::Bulk, &[][..]);
        let new = ("ana@example.com", Shape::Plain, &[][..]);
        assert_eq!(category(&row(&[old, new]), &empty), Category::Primary);
        assert_eq!(category(&row(&[new, old]), &empty), Category::Promotions);
    }

    #[test]
    fn a_chosen_category_wins_for_that_sender_alone() {
        let news = ("news@paper.example", Shape::Bulk, &[][..]);
        let person = ("ana@example.com", Shape::Plain, &[][..]);
        let book = Book {
            chosen: HashMap::from([
                ("news@paper.example", Category::Primary),
                ("ana@example.com", Category::Promotions),
            ]),
            ..Book::default()
        };
        assert_eq!(category(&row(&[news]), &book), Category::Primary);
        // Another sender still counts.
        assert_eq!(category(&row(&[person, news]), &book), Category::Primary);
        assert_eq!(category(&row(&[person]), &book), Category::Promotions);
    }

    #[test]
    fn a_chosen_category_holds_where_the_account_answered_or_was_invited() {
        let me = ("me@example.com", Shape::Plain, &["SENT"][..]);
        let shop = ("team@shop.example", Shape::Automated, &[][..]);
        let ana = ("ana@example.com", Shape::Plain, &[][..]);
        let mut book = Book {
            me: vec!["me@example.com"],
            wrote: vec!["team@shop.example"],
            ..Book::default()
        };
        let mut invited = row(&[shop]);
        invited.has_invite = Some(true);
        assert_eq!(category(&row(&[shop, me]), &book), Category::Primary);
        assert_eq!(category(&invited, &book), Category::Primary);
        book.chosen.insert("team@shop.example", Category::Forums);
        assert_eq!(category(&row(&[shop, me]), &book), Category::Forums);
        assert_eq!(category(&invited, &book), Category::Forums);
        // Someone else in it was put nowhere: as if nothing was chosen.
        assert_eq!(category(&row(&[shop, ana, me]), &book), Category::Primary);
        // Only the account's own mail: nobody to have been put anywhere.
        assert_eq!(category(&row(&[me]), &book), Category::Primary);
    }

    #[test]
    fn only_inbox_rows_without_a_category_are_sorted() {
        let book = Book::default();
        let mut inbox = row(&[("news@paper.example", Shape::Bulk, &[])]);
        sort(&mut inbox, &book);
        assert!(inbox.labels.contains(&"CATEGORY_PROMOTIONS".to_string()));
        let mut gmail = inbox.clone();
        gmail.labels = vec!["INBOX".into(), "CATEGORY_SOCIAL".into()];
        sort(&mut gmail, &book);
        assert_eq!(gmail.labels, ["INBOX", "CATEGORY_SOCIAL"]);
        // Headers not read yet: left as it is, unless that message is out of the inbox,
        // which is then not judged at all.
        let mut unread = row(&[
            ("ana@example.com", Shape::Plain, &["TRASH"]),
            ("news@paper.example", Shape::Bulk, &["INBOX"]),
        ]);
        unread.shapes[1] = None;
        sort(&mut unread, &book);
        assert_eq!(unread.labels, ["INBOX"]);
        let mut left = row(&[
            ("ana@example.com", Shape::Plain, &["TRASH"]),
            ("news@paper.example", Shape::Bulk, &["INBOX"]),
        ]);
        left.shapes[0] = None;
        sort(&mut left, &book);
        assert!(left.labels.contains(&"CATEGORY_PROMOTIONS".to_string()));
        // On the inbox message too, so a row laid out by its messages keeps it.
        assert_eq!(left.message_labels[0], ["TRASH"]);
        assert_eq!(left.message_labels[1], ["INBOX", "CATEGORY_PROMOTIONS"]);
        let listed = crate::listing::Row::listed(left.clone(), crate::mail::View::Promotions);
        assert!(listed.labels.contains(&"CATEGORY_PROMOTIONS".to_string()));
        let mut archived = row(&[("news@paper.example", Shape::Bulk, &[])]);
        archived.labels.clear();
        sort(&mut archived, &book);
        assert!(archived.labels.is_empty());
    }
}
