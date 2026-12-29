//! Signing in on Microsoft's or Google's own page for their calendars, which only open that
//! way, when the app runs the browser itself (iOS, Android; `oauth`). A sign-in of the
//! calendar's own, beside the mail account's: it asks for the calendars and nothing of the
//! mail, and leaves the mail's as it is.
//!
//! The authorization code flow with PKCE (S256) and a random `state`. What to keep is the
//! refresh token (`servers::store_calendar_password`); the access tokens it gives are for
//! memory alone. Neither is ever logged or put in an error. The caller sends the forms
//! (`Post`), so that a test can answer them.

use std::time::Duration;

use anyhow::Result;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::gmail::{self, pkce_challenge, random_token};
use crate::microsoft;

/// An access token this close to its end is not used any more.
const MARGIN: Duration = Duration::from_secs(180);

/// Sends a form to an address (`application/x-www-form-urlencoded`) and brings its status
/// and answer, or why none came. Blocking.
pub type Post<'a> = &'a dyn Fn(&str, String) -> std::result::Result<(u16, Vec<u8>), String>;

/// The app as Microsoft or Google knows it: the client its mail signs in with.
#[derive(Clone, Copy)]
pub enum Client<'a> {
    Microsoft(&'a microsoft::Config),
    Google(&'a gmail::Config),
}

/// Why a provider gave no tokens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// No answer came, and why.
    Offline(String),
    /// Busy or broken, with this status.
    Later(u16),
    /// The sign-in was taken back, ran out, or was given for less.
    SignIn,
    /// It said no: its status, and a word of its own.
    Refused(u16, String),
}

/// What a sign-in gives.
pub struct Tokens {
    pub access: String,
    /// How long `access` can be used from now.
    pub lasts: Duration,
    /// The one to keep. A renewal may bring a new one in its place.
    pub refresh: Option<String>,
    /// The address that signed in, where the provider says it.
    pub email: Option<String>,
}

impl Client<'_> {
    fn name(&self) -> &'static str {
        match self {
            Client::Microsoft(_) => "Microsoft",
            Client::Google(_) => "Google",
        }
    }

    fn page(&self) -> &'static str {
        match self {
            Client::Microsoft(_) => microsoft::AUTH_URL,
            Client::Google(_) => gmail::AUTH_URL,
        }
    }

    fn tokens(&self) -> &'static str {
        match self {
            Client::Microsoft(_) => microsoft::TOKEN_URL,
            Client::Google(_) => gmail::TOKEN_URL,
        }
    }

    fn fields(&self) -> Vec<(&'static str, &str)> {
        match self {
            Client::Microsoft(config) => vec![("client_id", config.client_id())],
            Client::Google(config) => config.fields(),
        }
    }

    /// The calendars, who it is, and a sign-in that lasts.
    fn scope(&self) -> &'static str {
        match self {
            Client::Microsoft(_) => {
                "https://graph.microsoft.com/Calendars.ReadWrite \
                 https://graph.microsoft.com/User.Read offline_access openid email profile"
            }
            Client::Google(_) => "https://www.googleapis.com/auth/calendar openid email",
        }
    }

    /// New access with the refresh token kept. Blocking.
    pub fn renew(&self, refresh: &str, post: Post) -> std::result::Result<Tokens, Trouble> {
        let form = [("grant_type", "refresh_token"), ("refresh_token", refresh)];
        self.ask(&form, post)
    }

    fn ask(&self, form: &[(&str, &str)], post: Post) -> std::result::Result<Tokens, Trouble> {
        let mut body = url::form_urlencoded::Serializer::new(String::new());
        body.extend_pairs(self.fields());
        if let Client::Microsoft(_) = self {
            body.append_pair("scope", self.scope());
        }
        body.extend_pairs(form);
        let (status, answer) = post(self.tokens(), body.finish()).map_err(Trouble::Offline)?;
        let said: serde_json::Value = serde_json::from_slice(&answer).unwrap_or_default();
        match status {
            200 => {}
            408 | 429 | 500..=599 => return Err(Trouble::Later(status)),
            status => {
                return Err(match said["error"].as_str() {
                    Some(
                        "invalid_grant"
                        | "interaction_required"
                        | "consent_required"
                        | "login_required",
                    ) => Trouble::SignIn,
                    error => Trouble::Refused(status, plain(error.unwrap_or_default())),
                });
            }
        }
        let text = |name: &str| said[name].as_str().filter(|s| !s.is_empty());
        let access = text("access_token").ok_or(Trouble::SignIn)?.to_string();
        let seconds = said["expires_in"].as_u64().unwrap_or(3600);
        Ok(Tokens {
            access,
            lasts: Duration::from_secs(seconds).saturating_sub(MARGIN),
            refresh: text("refresh_token").map(str::to_string),
            email: text("id_token").and_then(address),
        })
    }
}

/// A provider's own word for what went wrong, and nothing but a word.
fn plain(word: &str) -> String {
    word.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | ' '))
        .take(60)
        .collect()
}

/// The address in an ID token. Its signature is not checked: it came from the provider's own
/// server a moment ago, and only names the account.
fn address(token: &str) -> Option<String> {
    let claims = token.split('.').nth(1)?;
    let claims = URL_SAFE_NO_PAD.decode(claims.trim_end_matches('=')).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&claims).ok()?;
    let email = claims["email"].as_str()?.trim();
    email.contains('@').then(|| email.to_string())
}

/// A sign-in the browser has not come back from yet.
pub struct Authorization {
    redirect_uri: String,
    verifier: String,
    state: String,
}

impl Authorization {
    /// The page to open for a sign-in that comes back to `redirect_uri`. `hint` is an
    /// address it fills in.
    pub fn start(client: Client, redirect_uri: &str, hint: Option<&str>) -> Result<(Self, String)> {
        let (verifier, state) = (random_token()?, random_token()?);
        let mut url = url::Url::parse_with_params(
            client.page(),
            &[
                ("client_id", client.fields()[0].1),
                ("response_type", "code"),
                ("redirect_uri", redirect_uri),
                ("scope", client.scope()),
                ("state", &state),
                ("code_challenge", &pkce_challenge(&verifier)),
                ("code_challenge_method", "S256"),
            ],
        )?;
        {
            let mut query = url.query_pairs_mut();
            match client {
                // Whoever is signed in to the browser is not always who is meant.
                Client::Microsoft(_) => query
                    .append_pair("response_mode", "query")
                    .append_pair("prompt", "select_account"),
                // A refresh token only comes with a consent.
                Client::Google(_) => query
                    .append_pair("access_type", "offline")
                    .append_pair("prompt", "consent"),
            };
            if let Some(hint) = hint.filter(|h| h.contains('@')) {
                query.append_pair("login_hint", hint);
            }
        }
        let authorization = Authorization {
            redirect_uri: redirect_uri.to_string(),
            verifier,
            state,
        };
        Ok((authorization, url.into()))
    }

    /// The code in the address the browser came back to (`oauth::code`).
    pub fn code(&self, client: Client, callback: &str) -> Result<String> {
        crate::oauth::code(&self.redirect_uri, callback, &self.state, client.name())
    }

    /// The tokens for the code. Blocking.
    pub fn exchange(
        self,
        client: Client,
        code: &str,
        post: Post,
    ) -> std::result::Result<Tokens, Trouble> {
        let form = [
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code_verifier", self.verifier.as_str()),
        ];
        let tokens = client.ask(&form, post)?;
        // One that ends within the hour is none.
        if tokens.refresh.is_none() {
            return Err(Trouble::SignIn);
        }
        Ok(tokens)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::HashMap;

    use super::*;

    const GUID: &str = "11111111-2222-3333-4444-555555555555";
    const BACK: &str = "msauth.example://auth";

    fn read(form: &str) -> HashMap<String, String> {
        url::form_urlencoded::parse(form.as_bytes())
            .into_owned()
            .collect()
    }

    #[test]
    fn a_sign_in_asks_for_the_calendars_alone_and_gives_what_to_keep() {
        let config = microsoft::Config::new(GUID).unwrap();
        let client = Client::Microsoft(&config);
        let (sign_in, page) = Authorization::start(client, BACK, Some("ann@example.com")).unwrap();
        let page = url::Url::parse(&page).unwrap();
        assert_eq!(page.host_str(), Some("login.microsoftonline.com"));
        let asked = read(page.query().unwrap());
        assert!(asked["scope"].contains("Calendars.ReadWrite"));
        assert!(!asked["scope"].contains("Mail") && !asked["scope"].contains("IMAP"));
        assert_eq!(asked["redirect_uri"], BACK);
        assert_eq!(asked["login_hint"], "ann@example.com");
        assert_eq!(asked["code_challenge_method"], "S256");

        assert!(
            sign_in
                .code(client, &format!("{BACK}?state=x&code=c"))
                .is_err()
        );
        let back = format!("{BACK}?state={}&code=the-code", asked["state"]);
        let code = sign_in.code(client, &back).unwrap();
        let sent = RefCell::new(HashMap::new());
        let claims = URL_SAFE_NO_PAD.encode(r#"{"email":"Ann@example.com"}"#);
        let answer = format!(
            r#"{{"access_token":"a","expires_in":3600,"refresh_token":"r","id_token":"h.{claims}.s"}}"#
        );
        let post = |url: &str, form: String| {
            assert!(url.starts_with("https://login.microsoftonline.com/"));
            *sent.borrow_mut() = read(&form);
            Ok((200, answer.clone().into_bytes()))
        };
        let tokens = sign_in.exchange(client, &code, &post).ok().unwrap();
        assert_eq!(
            (tokens.access.as_str(), tokens.refresh.as_deref()),
            ("a", Some("r"))
        );
        assert_eq!(tokens.email.as_deref(), Some("Ann@example.com"));
        assert_eq!(tokens.lasts, Duration::from_secs(3420));
        let sent = sent.borrow();
        assert_eq!(sent["code"], "the-code");
        assert_eq!(sent["client_id"], GUID);
        assert_eq!(
            pkce_challenge(&sent["code_verifier"]),
            asked["code_challenge"]
        );
        assert!(!sent.contains_key("client_secret"));
    }

    #[test]
    fn a_renewal_says_why_it_was_turned_away() {
        let config = gmail::Config::new("app.apps.googleusercontent.com", None).unwrap();
        let client = Client::Google(&config);
        let renew = |status: u16, body: &str| {
            let post = |url: &str, form: String| {
                assert_eq!(url, "https://oauth2.googleapis.com/token");
                assert_eq!(read(&form)["refresh_token"], "kept");
                Ok((status, body.as_bytes().to_vec()))
            };
            client.renew("kept", &post).map(|t| (t.access, t.refresh))
        };
        assert_eq!(
            renew(200, r#"{"access_token":"a"}"#),
            Ok(("a".into(), None))
        );
        assert_eq!(
            renew(400, r#"{"error":"invalid_grant"}"#),
            Err(Trouble::SignIn)
        );
        assert_eq!(renew(503, ""), Err(Trouble::Later(503)));
        assert_eq!(
            renew(400, r#"{"error":"invalid_<client>"}"#),
            Err(Trouble::Refused(400, "invalid_client".into()))
        );
        let gone = client.renew("kept", &|_: &str, _: String| Err("no route".into()));
        assert_eq!(gone.err(), Some(Trouble::Offline("no route".into())));
    }
}
