//! The calendar accounts a computer hands to a phone with its sign-ins (`Offer::give`). The
//! engine keeps no calendars itself: each side's calendar fills these in and takes them out
//! (`mirador-calendar`'s sources), and the phone keeps a password as it keeps any other
//! calendar's (`servers::store_calendar_password`).
//!
//! One that signs in on Google's page goes without its sign-in, for the reason its mail does
//! (`Secret`), and so does one whose sign-in could not be read: it is signed in to again on the
//! phone. A Microsoft one that signs in as its mail account is not among them: it comes with
//! that. Those kept on the computer alone stay there.

use std::fmt;

use serde::{Deserialize, Serialize};

/// Where calendars come from, and what signs in there.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CalendarSignIn {
    /// An account on a CalDAV server.
    Dav {
        name: String,
        /// The server the password is for.
        address: String,
        /// The collection its calendars are in.
        home: String,
        user: String,
        /// The addresses its user is invited by.
        #[serde(default)]
        emails: Vec<String>,
        /// The server sends invitations itself.
        #[serde(default)]
        invites: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<CalendarPassword>,
    },
    /// A Microsoft account signed in to for its calendars alone: the refresh token that
    /// Microsoft gave the app `client`.
    Microsoft {
        emails: Vec<String>,
        client: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        refresh: Option<String>,
    },
    /// A Google account, to sign in to on Google's page again.
    Google { user: String, home: String },
    /// A calendar by its link, which is as good as a password.
    Link { name: String, url: String },
}

/// What a CalDAV account signs in with.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalendarPassword {
    Own(String),
    /// The password of the mail account with this address.
    OfMail(String),
}

/// How the user made a calendar look, by its address on its server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalendarLook {
    pub url: String,
    /// The name it was given, when not its server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The colour it has there (0xRRGGBB), when that is to be kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<u32>,
    #[serde(default)]
    pub hidden: bool,
}

impl CalendarSignIn {
    /// Whether it needs no signing in to on the phone.
    pub fn is_signed_in(&self) -> bool {
        match self {
            CalendarSignIn::Dav { password, .. } => password.is_some(),
            CalendarSignIn::Microsoft { refresh, .. } => refresh.is_some(),
            CalendarSignIn::Google { .. } => false,
            CalendarSignIn::Link { .. } => true,
        }
    }

    /// What the user knows it by.
    pub fn name(&self) -> &str {
        match self {
            CalendarSignIn::Dav { name, .. } | CalendarSignIn::Link { name, .. } => name,
            CalendarSignIn::Microsoft { emails, .. } => {
                emails.first().map_or("", |email| email.as_str())
            }
            CalendarSignIn::Google { user, .. } => user,
        }
    }
}

impl fmt::Debug for CalendarSignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            CalendarSignIn::Dav { .. } => "CalDAV",
            CalendarSignIn::Microsoft { .. } => "Microsoft",
            CalendarSignIn::Google { .. } => "Google",
            CalendarSignIn::Link { .. } => "a link",
        };
        write!(f, "CalendarSignIn({}, {kind})", self.name())
    }
}
