//! Setting up this phone from a computer (`mirador_core::phone_setup`): the app's own camera
//! reads the code Mirador shows there, and `PhoneSetup` fetches the settings over the local
//! network. What comes back is a settings backup: `Engine::review_computer_settings` says what
//! it does, `import_computer_settings` puts it in place, and `keep_phone_sign_ins` then signs
//! in to the accounts whose sign-ins came with it (`PhoneSetup::signed_in`). The others need
//! signing in to. Never take a code from a link or a message: only from the camera.
//!
//! From then on the two are paired (`Engine::paired_computers`): an account added on the
//! computer later comes by `new_from_computers`, once its user there said it should.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mirador_core::phone_setup::{self, Hello, PairedComputer, SetupError, SignIns};

use crate::engine::{Engine, locked};
use crate::error::Result;

/// Why the settings did not come, for the app to say in its own words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Error)]
pub enum PhoneSetupError {
    /// Not a code from Mirador on a computer.
    NotACode,
    /// Made by a newer version of Mirador: update this app.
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
    /// What this phone has (`Engine::tell_phone_setup`).
    hello: Mutex<Hello>,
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
    /// `Engine::review_computer_settings` and `import_computer_settings`. `device_name` is what
    /// the computer shows this phone as. Call `Engine::tell_phone_setup` first: the computer
    /// then offers what is not here yet. Changes nothing here. Local network: it blocks for
    /// over half a minute while the computer does not answer (the first time, iOS asks
    /// whether the app may use the local network meanwhile), and as long again on a slow
    /// network: never on the main thread. A computer that gives the sign-ins too asks its user
    /// first, which can take a minute and a half more: show `number` meanwhile.
    pub fn receive(
        &self,
        code: String,
        device_name: String,
    ) -> std::result::Result<Vec<u8>, PhoneSetupError> {
        let asked = |number: &str| *locked(&self.number) = Some(number.to_string());
        let hello = Hello {
            name: device_name,
            ..locked(&self.hello).clone()
        };
        let received = phone_setup::receive(&code, &hello, &self.cancelled, asked);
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

    /// Once `receive` is done: the computer this phone stays paired with after
    /// `Engine::keep_phone_sign_ins`. `None` for one that does not pair (an older Mirador).
    /// Memory only.
    pub fn computer(&self) -> Option<PhoneComputer> {
        let sign_ins = locked(&self.sign_ins);
        let pairing = sign_ins.pairing.as_ref();
        pairing.map(|pairing| (&PairedComputer::of(pairing)).into())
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

/// A computer this phone was set up from, that it asks for accounts added there since.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct PhoneComputer {
    pub id: String,
    /// "MacBook Pro"; empty when its system gave none.
    pub name: String,
}

/// What a computer gave of what was added there (`Engine::new_from_computers`).
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct FromComputer {
    pub computer: PhoneComputer,
    /// The mail accounts added here, by address: signed in to when they are among those of
    /// `sign_ins`, else they need signing in to, as after a scan.
    pub added: Vec<String>,
    /// Those that could not be added (`BackupReview::missing`).
    pub missing: Vec<String>,
    pub sign_ins: PhoneSignIns,
}

impl From<&PairedComputer> for PhoneComputer {
    fn from(computer: &PairedComputer) -> Self {
        PhoneComputer {
            id: computer.id.clone(),
            name: computer.name.clone(),
        }
    }
}

impl Engine {
    /// What this phone has, for a computer: by marks that say nothing to one that does not
    /// have the same. Disk and Keychain the first time.
    fn hello(&self) -> Hello {
        let settings = locked(&self.settings).clone();
        let accounts = settings.accounts.iter();
        let mail = accounts.map(|account| phone_setup::mail_mark(&account.email));
        Hello {
            has: mail.chain(self.calendar_marks()).collect(),
            pairings: settings
                .paired_computers
                .into_iter()
                .map(|c| c.id)
                .collect(),
            google: self.google.is_some(),
            ..Hello::default()
        }
    }

    /// Keeps the pairing that came with a computer's sign-ins: where it is may be new for one
    /// that is kept already. Keychain and disk.
    fn keep_computer(&self, sign_ins: &mut SignIns) {
        let Some(pairing) = sign_ins.pairing.take() else {
            return;
        };
        let kept = phone_setup::keep_pairing(&pairing).and_then(|()| {
            let computer = PairedComputer::of(&pairing);
            Ok(self.change_settings(|settings| {
                let computers = &mut settings.paired_computers;
                match computers.iter_mut().find(|c| c.id == computer.id) {
                    Some(kept) => *kept = computer,
                    None => computers.push(computer),
                }
                Ok(())
            })?)
        });
        if let Err(why) = kept {
            // Its accounts are here all the same; the next scan pairs them.
            eprintln!("mirador: the pairing with the computer was not kept: {why:#}");
        }
    }

    /// Puts what a paired computer gave in place, and says what this phone has then.
    fn keep_parcel(
        &self,
        computer: &PairedComputer,
        received: phone_setup::Received,
        name: &str,
    ) -> (Option<FromComputer>, Hello) {
        let review = self.add_from_computer(received.settings);
        let given = review.map(|review| FromComputer {
            computer: computer.into(),
            added: review.added,
            missing: review.missing,
            sign_ins: self.keep_given(received.sign_ins),
        });
        let given = given.inspect_err(|why| {
            eprintln!("mirador: what a computer gave was not kept: {why}");
        });
        let hello = Hello {
            name: name.to_string(),
            ..self.hello()
        };
        (given.ok(), hello)
    }

    fn keep_given(&self, mut given: SignIns) -> PhoneSignIns {
        self.keep_computer(&mut given);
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

#[uniffi::export]
impl Engine {
    /// Tells `setup` what is here already, before `PhoneSetup::receive`: the computer shows
    /// its user those as there, and offers the others. It learns no address it does not have
    /// itself. Disk and Keychain the first time.
    pub fn tell_phone_setup(&self, setup: Arc<PhoneSetup>) {
        *locked(&setup.hello) = self.hello();
    }

    /// The computers this phone was set up from and stays paired with. Memory only.
    pub fn paired_computers(&self) -> Vec<PhoneComputer> {
        let settings = locked(&self.settings);
        settings.paired_computers.iter().map(Into::into).collect()
    }

    /// Ends the pairing with a computer: it is not asked again, and the accounts that came
    /// from it stay. Keychain and disk.
    pub fn forget_computer(&self, id: String) -> Result<()> {
        phone_setup::forget_pairing(&id);
        self.change_settings(|settings| {
            settings.paired_computers.retain(|c| c.id != id);
            Ok(())
        })
    }

    /// Asks the paired computers for what their users picked for this phone since, adds it and
    /// signs in to it, as after a scan: `added` is what was new. Changes nothing else here.
    /// Empty when none has anything, is on, or is on this network: that is the usual answer,
    /// and nothing to tell the user. Call it when the app comes to the front, not more than
    /// once a minute or so, and when the user asks. Afterwards as after `keep_phone_sign_ins`.
    /// Local network, Keychain and disk: it blocks for some seconds a computer.
    pub fn new_from_computers(&self, device_name: String) -> Vec<FromComputer> {
        let computers = locked(&self.settings).paired_computers.clone();
        let mut given = Vec::new();
        for computer in &computers {
            // What the one before gave is here now.
            let hello = Hello {
                name: device_name.clone(),
                ..self.hello()
            };
            let goes_on = AtomicBool::new(false);
            // Whatever the reason it gives nothing, it is asked again the next time.
            let _ = phone_setup::collect(computer, &hello, &goes_on, |received| {
                let (kept, now) = self.keep_parcel(computer, received, &device_name);
                given.extend(kept);
                now
            });
        }
        given
    }

    /// Keeps the sign-ins that came with a computer's settings in the Keychain, after
    /// `import_computer_settings` with what `setup` received, and adds its calendar accounts. A
    /// mail account that had a sign-in here keeps it, and one that is reached another way here
    /// than on the computer gets none; a calendar account that is here already stays as it is.
    /// A sign-in the server no longer takes shows when it is used (`SignedOut`, or the
    /// calendars' `problem`). Then call `bring_mail_calendars`, as after any Microsoft
    /// sign-in, and `sync_calendars`, which gives the calendars the names and colours they
    /// have on the computer. Each is kept once: `setup` has none left after. The computer stays
    /// paired with this phone from here on: ask it once now too (`new_from_computers`), which
    /// tells it what was kept. Keychain and disk.
    pub fn keep_phone_sign_ins(&self, setup: Arc<PhoneSetup>) -> PhoneSignIns {
        let given = std::mem::take(&mut *locked(&setup.sign_ins));
        self.keep_given(given)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tests::{engine_over, imap_account};
    use mirador_core::phone_setup::{
        CalendarSignIn, Delivery, Offer, OfferState, Pairing, Parcel, Reply, Secret, SignIn,
    };
    use mirador_core::servers;
    use mirador_core::settings::Settings;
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
        let settings = mirador_core::backup::export(&computer, Default::default()).unwrap();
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

    fn password(email: &str) -> SignIn {
        SignIn {
            email: email.into(),
            secret: Secret::Password {
                imap: "imap.example.com".into(),
                smtp: "smtp.example.com".into(),
                password: "open sesame".into(),
                smtp_password: None,
            },
        }
    }

    /// `setup` scans a code of `computer`'s, which gives `sign_ins`. What the computer was
    /// told, and what the phone got.
    fn scan(setup: &Arc<PhoneSetup>, computer: &Settings, sign_ins: &SignIns) -> (Hello, Vec<u8>) {
        let offer = Offer::open_asking().unwrap();
        let (scan, code) = (setup.clone(), offer.code().to_string());
        let phone = std::thread::spawn(move || scan.receive(code, "Phone".into()));
        let number = until(|| match offer.state() {
            OfferState::Asking { number, .. } => Some(number),
            _ => None,
        });
        let hello = offer.hello().unwrap();
        let settings = mirador_core::backup::export(computer, Default::default()).unwrap();
        offer.give(&number, settings, sign_ins).unwrap();
        (hello, phone.join().unwrap().unwrap())
    }

    /// A computer with one parcel for its phones, and what they said they have.
    struct Desk(Mutex<Option<Parcel>>, Arc<Mutex<Vec<Hello>>>);

    impl Reply for Desk {
        fn parcel(&self, _: &str, hello: &Hello) -> Option<Parcel> {
            locked(&self.1).push(hello.clone());
            locked(&self.0).take()
        }
        fn kept(&self, _: &str, hello: &Hello) {
            locked(&self.1).push(hello.clone());
        }
    }

    #[test]
    fn a_paired_computer_adds_what_is_new_and_changes_nothing_else() {
        const ONE: &str = "pair.one@example.com";
        const TWO: &str = "pair.two@example.com";
        const THREE: &str = "pair.three@example.com";
        let with = |emails: &[&str]| Settings {
            accounts: emails
                .iter()
                .map(|email| imap_account(&format!("d-{email}"), email))
                .collect(),
            check_every: 900,
            ..Settings::default()
        };
        let mark = mirador_core::phone_setup::mail_mark;
        let engine = engine_over(Settings::default());

        // The first scan of an empty phone brings everything, the preferences too.
        let port = phone_setup::free_port().unwrap();
        let pairing = Pairing::new(port).unwrap();
        let setup = PhoneSetup::new();
        engine.tell_phone_setup(setup.clone());
        let sign_ins = SignIns {
            accounts: vec![password(ONE)],
            pairing: Some(pairing.clone()),
            ..SignIns::default()
        };
        let (hello, settings) = scan(&setup, &with(&[ONE]), &sign_ins);
        assert_eq!((hello.name.as_str(), hello.pairings.len()), ("Phone", 0));
        assert!(!hello.has.contains(&mark(ONE)));
        engine.import_computer_settings(settings).unwrap();
        assert_eq!(locked(&engine.settings).check_every, 900);
        let computer = setup.computer().unwrap();
        engine.keep_phone_sign_ins(setup);
        let computers = engine.paired_computers();
        assert_eq!(computers[..], [computer]);
        assert_eq!(computers.len(), 1);
        assert_eq!(computers[0].id, pairing.id);

        // Its user sets it up in their own way.
        engine
            .change_settings(|settings| {
                settings.check_every = 60;
                settings.accounts[0].set_name("Mine");
                Ok(())
            })
            .unwrap();

        // Scanned again: what is here is named, and only the new one is added.
        let setup = PhoneSetup::new();
        engine.tell_phone_setup(setup.clone());
        let sign_ins = SignIns {
            accounts: vec![password(TWO)],
            pairing: Some(pairing.clone()),
            ..SignIns::default()
        };
        let (hello, settings) = scan(&setup, &with(&[ONE, TWO]), &sign_ins);
        assert!(hello.has.contains(&mark(ONE)) && !hello.has.contains(&mark(TWO)));
        assert!(hello.pairings.contains(&pairing.id));
        let review = engine.review_computer_settings(settings.clone()).unwrap();
        assert_eq!(
            (&review.accounts[..], &review.added[..]),
            (&[ONE.into()][..], &[TWO.into()][..])
        );
        assert_eq!(engine.import_computer_settings(settings).unwrap(), review);
        assert_eq!(engine.keep_phone_sign_ins(setup).accounts.len(), 1);
        assert_eq!(engine.paired_computers(), computers, "the same one");

        // Nobody waits for it: nothing to say.
        assert_eq!(engine.new_from_computers("Phone".into()), []);

        // One added on the computer later comes by itself.
        let parcel = Parcel {
            settings: mirador_core::backup::export(&with(&[THREE]), Default::default()).unwrap(),
            sign_ins: SignIns {
                accounts: vec![password(THREE)],
                ..SignIns::default()
            },
        };
        let said = Arc::new(Mutex::new(Vec::new()));
        let desk = Desk(Mutex::new(Some(parcel)), said.clone());
        phone_setup::keep_pairing(&pairing).unwrap();
        let _delivery = Delivery::open(port, std::slice::from_ref(&pairing.id), desk).unwrap();
        let given = engine.new_from_computers("Phone".into());
        assert_eq!(given.len(), 1);
        assert_eq!(given[0].added, [THREE]);
        assert_eq!(given[0].computer, computers[0]);
        let settings = locked(&engine.settings).clone();
        let id = settings.accounts[2].id.clone();
        assert_eq!(given[0].sign_ins.accounts, std::slice::from_ref(&id));
        let kept = servers::stored_password(&id).unwrap();
        assert_eq!(kept.as_deref(), Some("open sesame"));
        assert_eq!(
            (settings.check_every, settings.accounts[0].name.as_str()),
            (60, "Mine")
        );
        let now = until(|| locked(&said).get(1).cloned());
        assert!(!locked(&said)[0].has.contains(&mark(THREE)));
        assert!(now.has.contains(&mark(THREE)) && now.name == "Phone");
        assert_eq!(
            engine.new_from_computers("Phone".into()),
            [],
            "it has it all"
        );

        // Forgotten: not asked again, and its accounts stay.
        engine.forget_computer(pairing.id.clone()).unwrap();
        assert_eq!(engine.paired_computers(), []);
        assert_eq!(engine.new_from_computers("Phone".into()), []);
        assert_eq!(engine.accounts().len(), 3);
    }

    #[test]
    fn a_cancelled_or_unknown_code_says_which() {
        let setup = PhoneSetup::new();
        let other = setup.receive("https://mirador.example".into(), "Phone".into());
        assert_eq!(other, Err(PhoneSetupError::NotACode));
        assert!(!is_phone_setup_code("https://mirador.example".into()));
        setup.cancel();
        let key = "A".repeat(43);
        let code = format!("mirador-setup:1:{key}:9:127.0.0.1");
        assert!(is_phone_setup_code(code.clone()));
        let cancelled = setup.receive(code, "Phone".into());
        assert_eq!(cancelled, Err(PhoneSetupError::Cancelled));
    }
}
