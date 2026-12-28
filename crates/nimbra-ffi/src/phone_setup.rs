//! Setting up this phone from a computer (`nimbra_core::phone_setup`): the app's own camera
//! reads the code Nimbra shows there, and `PhoneSetup` fetches the settings over the local
//! network. What comes back is a settings backup: `Engine::review_settings_backup` says what
//! it does, `import_settings_backup` puts it in place, and `keep_phone_sign_ins` then signs in
//! to the accounts whose sign-ins came with it (`PhoneSetup::signed_in`). The others need
//! signing in to. Never take a code from a link or a message: only from the camera.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nimbra_core::phone_setup::{self, SetupError, SignIns};

use crate::engine::{Engine, locked};

/// Why the settings did not come, for the app to say in its own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum PhoneSetupError {
    /// Not a code from Nimbra on a computer.
    NotACode,
    /// Made by a newer version of Nimbra: update this app.
    Newer,
    /// The computer did not answer: not on the same Wi-Fi, a network that keeps devices
    /// apart, local network access refused in the system's settings, or an expired code.
    NotFound,
    /// The computer answered but the settings did not come: its user said no or did not
    /// answer, the code was already used, or the connection was lost. A new code is needed,
    /// unless it still shows this one.
    Interrupted,
    /// `cancel` was called.
    Cancelled,
}

impl std::fmt::Display for PhoneSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let same = match self {
            PhoneSetupError::NotACode => SetupError::NotACode,
            PhoneSetupError::Newer => SetupError::Newer,
            PhoneSetupError::NotFound => SetupError::NotFound,
            PhoneSetupError::Interrupted => SetupError::Interrupted,
            PhoneSetupError::Cancelled => SetupError::Cancelled,
        };
        same.fmt(f)
    }
}

impl std::error::Error for PhoneSetupError {}

impl From<SetupError> for PhoneSetupError {
    fn from(error: SetupError) -> Self {
        match error {
            SetupError::NotACode => PhoneSetupError::NotACode,
            SetupError::Newer => PhoneSetupError::Newer,
            SetupError::NotFound => PhoneSetupError::NotFound,
            SetupError::Interrupted => PhoneSetupError::Interrupted,
            SetupError::Cancelled => PhoneSetupError::Cancelled,
        }
    }
}

/// Whether a scanned text is a computer's code, of any version: pass over every other code
/// the camera sees. Memory only.
#[uniffi::export]
pub fn is_phone_setup_code(text: String) -> bool {
    phone_setup::is_code(&text)
}

/// A calendar account or link that came from a computer, before it is added.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PhoneCalendar {
    /// What the computer calls it.
    pub name: String,
    /// Whether its sign-in came with it. One of Google's never does: `keep_phone_sign_ins`
    /// says whether it can be signed in to here, or is left out.
    pub signed_in: bool,
}

/// One scan. Make another for the next.
#[derive(Default, uniffi::Object)]
pub struct PhoneSetup {
    cancelled: AtomicBool,
    number: Mutex<Option<String>>,
    /// Never handed to the app: `keep_phone_sign_ins` puts them in its Keychain.
    sign_ins: Mutex<SignIns>,
}

#[uniffi::export]
impl PhoneSetup {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// The settings of the computer showing `code`, as a backup's bytes for
    /// `Engine::review_settings_backup` and `import_settings_backup`. `device_name` is what
    /// the computer shows this phone as. Changes nothing here. Local network: it blocks for
    /// over half a minute while the computer does not answer (the first time, iOS asks
    /// whether the app may use the local network meanwhile), and as long again on a slow
    /// network: never on the main thread. A computer that gives the sign-ins too asks its user
    /// first, which can take a minute and a half more: show `number` meanwhile.
    pub fn receive(&self, code: String, device_name: String) -> Result<Vec<u8>, PhoneSetupError> {
        let asked = |number: &str| *locked(&self.number) = Some(number.to_string());
        let received = phone_setup::receive(&code, &device_name, &self.cancelled, asked);
        *locked(&self.number) = None;
        let received = received?;
        *locked(&self.sign_ins) = received.sign_ins;
        Ok(received.settings)
    }

    /// While `receive` waits for the computer's user: the number both screens show ("482
    /// 913"), for them to compare. `None` before and after, and for a computer that does not
    /// ask. Look again a few times a second. Memory only.
    pub fn number(&self) -> Option<String> {
        locked(&self.number).clone()
    }

    /// Once `receive` is done: the addresses whose sign-ins came with the settings. Memory
    /// only.
    pub fn signed_in(&self) -> Vec<String> {
        let sign_ins = locked(&self.sign_ins);
        sign_ins.accounts.iter().map(|s| s.email.clone()).collect()
    }

    /// Once `receive` is done: the calendar accounts and links that came too, by what the
    /// computer calls them. Not those of a Microsoft mail account, which come with it. Memory
    /// only.
    pub fn calendars(&self) -> Vec<PhoneCalendar> {
        let sign_ins = locked(&self.sign_ins);
        let calendars = sign_ins.calendars.iter();
        let named = calendars.map(|calendar| PhoneCalendar {
            name: calendar.name().to_string(),
            signed_in: calendar.is_signed_in(),
        });
        named.collect()
    }

    /// Ends `receive`, from another thread: it then fails with `Cancelled`, within two seconds.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }
}

/// What `Engine::keep_phone_sign_ins` did.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct PhoneSignIns {
    /// The mail accounts that can be read now, by id.
    pub accounts: Vec<String>,
    /// The calendar accounts and links added, by their source's id.
    pub calendars: Vec<String>,
    /// Calendar accounts added too, that need signing in to again first: Google's
    /// (`begin_calendar_sign_in`), and any whose sign-in the computer could not read
    /// (`set_calendar_password`, for `CalendarOrigin::Account`).
    pub calendars_to_sign_in: Vec<String>,
    /// Google's calendar accounts that were not added, by address: this app has no client id
    /// for Google's page (`EngineConfig`), and Google takes no password for calendars. Each
    /// can be added by its secret link.
    pub calendars_left_out: Vec<String>,
}

#[uniffi::export]
impl Engine {
    /// Keeps the sign-ins that came with a computer's settings in the Keychain, after
    /// `import_settings_backup` with what `setup` received, and adds its calendar accounts. A
    /// mail account that had a sign-in here keeps it, and one that is reached another way here
    /// than on the computer gets none; a calendar account that is here already stays as it is.
    /// A sign-in the server no longer takes shows when it is used (`SignedOut`, or the
    /// calendars' `problem`). Then call `bring_mail_calendars`, as after any Microsoft
    /// sign-in, and `sync_calendars`, which gives the calendars the names and colours they
    /// have on the computer. Each is kept once: `setup` has none left after. Keychain and
    /// disk.
    pub fn keep_phone_sign_ins(&self, setup: Arc<PhoneSetup>) -> PhoneSignIns {
        let given = std::mem::take(&mut *locked(&setup.sign_ins));
        let settings = locked(&self.settings).clone();
        let microsoft = self.microsoft.as_ref();
        let accounts = phone_setup::keep_sign_ins(&settings, &given.accounts, microsoft);
        for id in &accounts {
            locked(&self.open).remove(id);
            self.mail_signed_in(id);
        }
        let calendars = self.keep_phone_calendars(&settings, given);
        PhoneSignIns {
            accounts,
            calendars: calendars.added,
            calendars_to_sign_in: calendars.signed_out,
            calendars_left_out: calendars.no_way_in,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine_over, imap_account};
    use nimbra_core::phone_setup::{CalendarSignIn, Offer, OfferState, Secret, SignIn};
    use nimbra_core::servers;
    use nimbra_core::settings::Settings;
    use std::time::{Duration, Instant};

    fn until<T>(mut what: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(found) = what() {
                return found;
            }
            assert!(Instant::now() < end, "did not come");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_scan_brings_the_accounts_and_signs_in_to_those_the_computer_was_signed_in_to() {
        let computer = Settings {
            accounts: vec![
                imap_account("c0a1", "scan.one@example.com"),
                imap_account("c0a2", "scan.two@example.com"),
            ],
            ..Settings::default()
        };
        let sign_ins = SignIns {
            accounts: vec![SignIn {
                email: "scan.one@example.com".into(),
                secret: Secret::Password {
                    imap: "imap.example.com".into(),
                    smtp: "smtp.example.com".into(),
                    password: "open sesame".into(),
                    smtp_password: None,
                },
            }],
            calendars: vec![
                CalendarSignIn::Link {
                    name: "Holidays".into(),
                    url: "https://example.com/holidays.ics".into(),
                },
                CalendarSignIn::Google {
                    user: "scan@gmail.com".into(),
                    home: "https://apidata.googleusercontent.com/caldav/v2/scan/user".into(),
                },
            ],
            ..SignIns::default()
        };
        let offer = Offer::open_asking().unwrap();
        let setup = PhoneSetup::new();
        assert!(is_phone_setup_code(offer.code().into()));
        let (scan, code) = (setup.clone(), offer.code().to_string());
        let phone = std::thread::spawn(move || scan.receive(code, "Phone".into()));
        let number = until(|| match offer.state() {
            OfferState::Asking { number, .. } => Some(number),
            _ => None,
        });
        assert_eq!(until(|| setup.number()), number);
        assert!(setup.signed_in().is_empty());
        let settings = nimbra_core::backup::export(&computer, Default::default()).unwrap();
        offer.give(&number, settings, &sign_ins).unwrap();
        let settings = phone.join().unwrap().unwrap();
        assert_eq!(setup.number(), None);
        assert_eq!(setup.signed_in(), ["scan.one@example.com"]);
        let calendar = |name: &str, signed_in| PhoneCalendar {
            name: name.into(),
            signed_in,
        };
        let calendars = [
            calendar("Holidays", true),
            calendar("scan@gmail.com", false),
        ];
        assert_eq!(setup.calendars(), calendars);

        let engine = engine_over(Settings::default());
        // Before the accounts are here there is nothing to sign in to, so not in this order.
        let review = engine.review_settings_backup(settings.clone()).unwrap();
        assert_eq!(review.added.len(), 2);
        engine.import_settings_backup(settings).unwrap();
        let accounts = locked(&engine.settings).accounts.clone();
        let kept = engine.keep_phone_sign_ins(setup.clone());
        assert_eq!(kept.accounts, [accounts[0].id.clone()]);
        let password = |n: usize| servers::stored_password(&accounts[n].id).unwrap();
        assert_eq!(password(0).as_deref(), Some("open sesame"));
        assert_eq!(password(1), None);
        assert!(setup.signed_in().is_empty());
        assert_eq!(engine.keep_phone_sign_ins(setup), PhoneSignIns::default());
    }

    #[test]
    fn a_cancelled_or_unknown_code_says_which() {
        let setup = PhoneSetup::new();
        let other = setup.receive("https://nimbra.me".into(), "Phone".into());
        assert_eq!(other, Err(PhoneSetupError::NotACode));
        assert!(!is_phone_setup_code("https://nimbra.me".into()));
        setup.cancel();
        let key = "A".repeat(43);
        let code = format!("nimbra-setup:1:{key}:9:127.0.0.1");
        assert!(is_phone_setup_code(code.clone()));
        let cancelled = setup.receive(code, "Phone".into());
        assert_eq!(cancelled, Err(PhoneSetupError::Cancelled));
    }
}
