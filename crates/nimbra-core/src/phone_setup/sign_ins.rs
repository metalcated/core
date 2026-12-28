//! The sign-ins a computer hands to a phone with its settings (`Offer::give`): the password,
//! the API token or Microsoft's refresh token of each account, read from the keychain here and
//! kept in the phone's. The calendars' go with them (`CalendarSignIn`).
//!
//! Google's is bound to the app that asked for it, and the phone's is another one: an account
//! signed in to on Google's page is signed in to again there. Microsoft's is bound to its app
//! too, but the desktop and the phones are the same one, and renewing it on one device leaves
//! the other's working.
//!
//! None is ever logged, and `Debug` says whose it is, never what it is.

use std::fmt;

use anyhow::Result;
use serde::{Deserialize, Serialize};

use super::{CalendarLook, CalendarSignIn, Pairing};
use crate::accounts::Kind;
use crate::settings::{AccountRef, Settings};
use crate::{jmap, microsoft, servers};

/// The most a phone reads: a hundred accounts with the longest tokens fit, and as many
/// calendars.
pub(super) const MAX_BYTES: usize = 1024 * 1024;

/// One account's sign-in.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignIn {
    /// The account's address, as the settings it comes with have it.
    pub email: String,
    #[serde(flatten)]
    pub secret: Secret,
}

/// What signs in, with the server it is for: it goes to no other.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Secret {
    /// Of an account with its own servers. `smtp_password` when the outgoing one has another
    /// name and password (`Servers::smtp_has_own_login`).
    Password {
        imap: String,
        smtp: String,
        password: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        smtp_password: Option<String>,
    },
    /// The refresh token that Microsoft gave the app `client`.
    Microsoft { client: String, refresh: String },
    /// The API token or password of a JMAP account.
    Jmap { session_url: String, token: String },
}

impl fmt::Debug for SignIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SignIn({}, {:?})", self.email, self.secret)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Secret::Password { .. } => "a password",
            Secret::Microsoft { .. } => "a Microsoft sign-in",
            Secret::Jmap { .. } => "a JMAP token",
        })
    }
}

/// Everything that signs in on the phone. Written as an object, so that a later version can
/// add to it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SignIns {
    pub accounts: Vec<SignIn>,
    pub calendars: Vec<CalendarSignIn>,
    /// How the calendars of `calendars`, and of the mail accounts, look.
    pub looks: Vec<CalendarLook>,
    /// What the phone keeps to get accounts that are added on the computer later.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pairing: Option<Pairing>,
}

#[derive(Deserialize)]
struct Read {
    #[serde(default)]
    accounts: Vec<serde_json::Value>,
    #[serde(default)]
    calendars: Vec<serde_json::Value>,
    #[serde(default)]
    looks: Vec<serde_json::Value>,
    #[serde(default)]
    pairing: Option<serde_json::Value>,
}

pub(super) fn write(sign_ins: &SignIns) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(sign_ins)?)
}

/// Those in a computer's message. One of a kind this version does not know is passed over: its
/// account is signed in to on the phone.
pub(super) fn read(message: &[u8]) -> Result<SignIns> {
    fn known<T: serde::de::DeserializeOwned>(all: Vec<serde_json::Value>) -> Vec<T> {
        all.into_iter()
            .filter_map(|one| serde_json::from_value(one).ok())
            .collect()
    }
    let read: Read = serde_json::from_slice(message)
        // What serde says of it can quote it.
        .map_err(|_| anyhow::anyhow!("the sign-ins could not be read"))?;
    Ok(SignIns {
        accounts: known(read.accounts),
        calendars: known(read.calendars),
        looks: known(read.looks),
        pairing: known(read.pairing.into_iter().collect())
            .pop()
            .and_then(Pairing::checked),
    })
}

/// The sign-ins of `accounts` kept on this device, to give to a phone. One without is left
/// out, and so is one that cannot be read or would not work on a phone (Google's): its account
/// is signed in to there. `microsoft` is this app at Microsoft. Blocking (Keychain).
pub fn stored_sign_ins(
    accounts: &[AccountRef],
    microsoft: Option<&microsoft::Config>,
) -> Vec<SignIn> {
    let secret = |account: &AccountRef| match account.kind() {
        Kind::Gmail => None,
        Kind::Imap => {
            let own = account.servers.as_ref()?;
            let password = servers::stored_password(&account.id).ok()??;
            let smtp_password = match own.smtp_has_own_login() {
                true => Some(servers::stored_smtp_password(&account.id).ok()??),
                false => None,
            };
            Some(Secret::Password {
                imap: own.imap.host.clone(),
                smtp: own.smtp.host.clone(),
                password,
                smtp_password,
            })
        }
        Kind::Microsoft => {
            let app = microsoft.filter(|app| !app.is_placeholder())?;
            Some(Secret::Microsoft {
                client: app.client_id().to_string(),
                refresh: microsoft::stored_refresh_token(&account.id).ok()??,
            })
        }
        Kind::Jmap => Some(Secret::Jmap {
            session_url: account.jmap.as_ref()?.session_url.clone(),
            token: jmap::stored_token(&account.id).ok()??,
        }),
    };
    let signed_in = accounts.iter().filter_map(|account| {
        Some(SignIn {
            email: account.email.clone(),
            secret: secret(account)?,
        })
    });
    signed_in.collect()
}

/// Whether a computer's sign-in would help this account: it is one a computer can give, and
/// there is none here. Blocking (Keychain).
pub fn lacks_sign_in(account: &AccountRef) -> bool {
    let stored = match account.kind() {
        Kind::Gmail => return false,
        Kind::Imap => servers::stored_password(&account.id),
        Kind::Microsoft => microsoft::stored_refresh_token(&account.id),
        Kind::Jmap => jmap::stored_token(&account.id),
    };
    matches!(stored, Ok(None))
}

/// Keeps a computer's sign-ins for the accounts in `settings`, once its settings are in place
/// (`Backup::apply`), and says which accounts they are for, by id. An account that has a
/// sign-in keeps its own, and one that is reached another way here than on the computer gets
/// none: a password goes to no other server than the one it is for. Whether the server takes
/// it shows when the account is used. Blocking (Keychain).
pub fn keep_sign_ins(
    settings: &Settings,
    sign_ins: &[SignIn],
    microsoft: Option<&microsoft::Config>,
) -> Vec<String> {
    let mut kept = Vec::new();
    for sign_in in sign_ins {
        let email = sign_in.email.trim();
        let mut accounts = settings.accounts.iter();
        let Some(account) = accounts.find(|a| a.email.trim().eq_ignore_ascii_case(email)) else {
            continue;
        };
        if keep(account, &sign_in.secret, microsoft).is_some() {
            kept.push(account.id.clone());
        }
    }
    kept
}

fn keep(
    account: &AccountRef,
    secret: &Secret,
    microsoft: Option<&microsoft::Config>,
) -> Option<()> {
    let id = &account.id;
    let same = |a: &str, b: &str| a.trim().eq_ignore_ascii_case(b.trim());
    match (account.kind(), secret) {
        (
            Kind::Imap,
            Secret::Password {
                imap,
                smtp,
                password,
                smtp_password,
            },
        ) => {
            let own = account.servers.as_ref()?;
            let complete = !own.smtp_has_own_login() || smtp_password.is_some();
            let theirs = same(&own.imap.host, imap) && same(&own.smtp.host, smtp);
            let none = servers::stored_password(id).ok()?.is_none();
            if password.is_empty() || !complete || !theirs || !none {
                return None;
            }
            let own_smtp = smtp_password.as_ref().filter(|_| own.smtp_has_own_login());
            servers::store_password(id, password)
                .and_then(|()| match own_smtp {
                    Some(own_smtp) => servers::store_smtp_password(id, own_smtp),
                    None => Ok(()),
                })
                .inspect_err(|_| servers::forget_password(id))
                .ok()
        }
        (Kind::Microsoft, Secret::Microsoft { client, refresh }) => {
            let same_app = same(microsoft?.client_id(), client);
            let theirs = account.servers.as_ref()?.is_microsoft();
            let none = microsoft::stored_refresh_token(id).ok()?.is_none();
            if refresh.is_empty() || !same_app || !theirs || !none {
                return None;
            }
            microsoft::keep_refresh_token(id, refresh).ok()
        }
        (Kind::Jmap, Secret::Jmap { session_url, token }) => {
            let host = |url: &str| {
                url::Url::parse(url.trim())
                    .ok()?
                    .host_str()
                    .map(str::to_string)
            };
            let theirs = host(session_url).is_some()
                && host(session_url) == host(&account.jmap.as_ref()?.session_url);
            let none = jmap::stored_token(id).ok()?.is_none();
            if token.is_empty() || !theirs || !none {
                return None;
            }
            jmap::store_token(id, token).ok()
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::servers::{Security, Server, Servers};

    const APP: &str = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0";

    fn app() -> microsoft::Config {
        microsoft::Config::new(APP).unwrap()
    }

    fn account(id: &str, email: &str) -> AccountRef {
        AccountRef {
            id: id.into(),
            email: email.into(),
            ..serde_json::from_str(r#"{"id":"","email":""}"#).unwrap()
        }
    }

    fn imap(id: &str, email: &str, host: &str) -> AccountRef {
        AccountRef {
            servers: Some(Servers {
                username: email.into(),
                imap: Server::new(host, 993, Security::Tls),
                smtp: Server::new("smtp.example.com", 465, Security::Tls),
            }),
            ..account(id, email)
        }
    }

    fn outlook(id: &str, email: &str) -> AccountRef {
        AccountRef {
            servers: Some(microsoft::servers(email)),
            oauth: Some(microsoft::PROVIDER.into()),
            ..account(id, email)
        }
    }

    fn jmap(id: &str, email: &str, session_url: &str) -> AccountRef {
        AccountRef {
            jmap: Some(jmap::Server {
                session_url: session_url.into(),
                ..Default::default()
            }),
            ..account(id, email)
        }
    }

    fn phone(accounts: Vec<AccountRef>) -> Settings {
        Settings {
            accounts,
            ..Settings::default()
        }
    }

    const FASTMAIL: &str = "https://api.fastmail.com/jmap/session";

    #[test]
    fn every_kind_of_sign_in_but_googles_goes_over_and_is_kept_once() {
        crate::testing::keychain_in_memory();
        let mut relay = imap("aa01", "relay@example.com", "imap.example.com");
        let own = &mut relay.servers.as_mut().unwrap().smtp;
        *own = own.clone().signing_in_as("relay");
        let computer = [
            imap("aa02", "ann@example.com", "imap.example.com"),
            relay,
            outlook("aa03", "ann@outlook.com"),
            jmap("aa04", "ann@fastmail.com", FASTMAIL),
            account("aa05", "ann@gmail.com"),
            imap("aa06", "signed-out@example.com", "imap.example.com"),
        ];
        servers::store_password("aa02", "one").unwrap();
        servers::store_password("aa01", "two").unwrap();
        // Without the outgoing server's own, it would read mail and send none.
        assert!(stored_sign_ins(&computer[1..2], None).is_empty());
        servers::store_smtp_password("aa01", "three").unwrap();
        microsoft::keep_refresh_token("aa03", "refresh").unwrap();
        jmap::store_token("aa04", "token").unwrap();

        let sign_ins = SignIns {
            accounts: stored_sign_ins(&computer, Some(&app())),
            ..SignIns::default()
        };
        let read_back = read(&write(&sign_ins).unwrap()).unwrap().accounts;
        let emails: Vec<&str> = read_back.iter().map(|s| s.email.as_str()).collect();
        let there = [
            "ann@example.com",
            "relay@example.com",
            "ann@outlook.com",
            "ann@fastmail.com",
        ];
        assert_eq!(emails, there);

        let mut here: Vec<AccountRef> = computer.to_vec();
        for (n, account) in here.iter_mut().enumerate() {
            account.id = format!("bb0{n}");
            account.email = account.email.to_uppercase();
        }
        let here = phone(here);
        let kept = keep_sign_ins(&here, &read_back, Some(&app()));
        assert_eq!(kept, ["bb00", "bb01", "bb02", "bb03"]);
        let password = |id: &str| servers::stored_password(id).unwrap();
        assert_eq!(password("bb00").as_deref(), Some("one"));
        assert_eq!(password("bb01").as_deref(), Some("two"));
        let smtp = servers::stored_smtp_password("bb01").unwrap();
        assert_eq!(smtp.as_deref(), Some("three"));
        let refresh = microsoft::stored_refresh_token("bb02").unwrap();
        assert_eq!(refresh.as_deref(), Some("refresh"));
        let token = jmap::stored_token("bb03").unwrap();
        assert_eq!(token.as_deref(), Some("token"));
        // Again: each has a sign-in now, which stays.
        assert!(keep_sign_ins(&here, &read_back, Some(&app())).is_empty());
    }

    #[test]
    fn a_secret_goes_to_no_other_server_kind_or_app() {
        crate::testing::keychain_in_memory();
        let sign_in = |email: &str, secret: Secret| SignIn {
            email: email.into(),
            secret,
        };
        let password = Secret::Password {
            imap: "imap.example.com".into(),
            smtp: "smtp.example.com".into(),
            password: "secret".into(),
            smtp_password: None,
        };
        let microsoft = |client: &str| Secret::Microsoft {
            client: client.into(),
            refresh: "refresh".into(),
        };
        let token = Secret::Jmap {
            session_url: FASTMAIL.into(),
            token: "token".into(),
        };
        let mut elsewhere = outlook("cc03", "c@example.com");
        elsewhere.servers = imap("", "", "imap.evil.example").servers;
        let here = phone(vec![
            imap("cc01", "a@example.com", "imap.evil.example"),
            outlook("cc02", "b@example.com"),
            elsewhere,
            jmap("cc04", "d@example.com", "https://jmap.evil.example/session"),
        ]);
        let sent = [
            sign_in("a@example.com", password.clone()),
            sign_in("b@example.com", password),
            sign_in("b@example.com", microsoft(&APP.replace('0', "1"))),
            sign_in("c@example.com", microsoft(APP)),
            sign_in("d@example.com", token),
            sign_in("nobody@example.com", microsoft(APP)),
        ];
        assert!(keep_sign_ins(&here, &sent, Some(&app())).is_empty());
        let right = [sign_in("b@example.com", microsoft(APP))];
        assert!(keep_sign_ins(&here, &right, None).is_empty());
        assert_eq!(keep_sign_ins(&here, &right, Some(&app())), ["cc02"]);
    }

    #[test]
    fn one_of_an_unknown_kind_is_passed_over_and_none_is_ever_shown() {
        let message = br#"{"accounts":[{"email":"a@example.com","kind":"passkey","key":"x"},
            {"email":"b@example.com","kind":"jmap","session_url":"https://b.example","token":"hush"}],
            "calendars":[{"kind":"link","name":"Rota","url":"https://c.example/hush.ics"},
            {"kind":"dav","name":"Home","address":"https://d.example","home":"https://d.example/a/",
            "user":"ann","password":{"own":"hush"}},{"kind":"smoke signals"}],"later":1}"#;
        let known = read(message).unwrap();
        assert_eq!(known.accounts.len(), 1);
        assert_eq!(
            format!("{:?}", known.accounts),
            "[SignIn(b@example.com, a JMAP token)]"
        );
        assert_eq!(
            format!("{:?}", known.calendars),
            "[CalendarSignIn(Rota, a link), CalendarSignIn(Home, CalDAV)]"
        );
        assert_eq!(read(&write(&known).unwrap()).unwrap(), known);
        assert_eq!(read(b"{}").unwrap(), SignIns::default());
        let wrong = read(br#"{"accounts":"hush"}"#).unwrap_err();
        assert!(!format!("{wrong:#}").contains("hush"));
    }
}
