//! Setting up a computer from this phone (`mirador_core::phone_setup::Request`): Mirador on a
//! computer without accounts shows a code, this app's camera reads it, and once the user here
//! said that both screens show the same number, `Engine::give_to_computer` hands over the
//! accounts they picked with their sign-ins, over the local network.
//!
//! The same camera reads the codes of both ways: `is_computer_request_code` tells this one from
//! that of a computer with accounts (`PhoneSetup`). Never take either from a link or a message.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use mirador_core::accounts::Kind;
use mirador_core::phone_setup::{self, Handover, Hello, SetupError, SignIns};

use crate::engine::{Engine, locked};
use crate::phone_setup::PhoneSetupError;

/// Whether a scanned text is the code of a computer that asks for this phone's accounts: for
/// `ComputerSetup`, and not `PhoneSetup`. Memory only.
#[uniffi::export]
pub fn is_computer_request_code(text: String) -> bool {
    phone_setup::is_request(&text)
}

/// The computer that asks, for the user to say whether it is theirs.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct AskingComputer {
    /// "Office PC"; empty when its system gave none.
    pub name: String,
    /// What it shows too: "482 913".
    pub number: String,
}

/// A mail account, a calendar account or a calendar's link that can go to a computer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct ForComputer {
    /// Its id here, for `Engine::give_to_computer`.
    pub id: String,
    /// The mail account's address, or what the calendar account or link is called.
    pub name: String,
    /// Not a mail account.
    pub calendar: bool,
    /// The computer has it already: it need not go.
    pub there: bool,
    /// It is signed in to on Google's page, so it has to be again on the computer.
    pub signs_in_again: bool,
    /// The mail account whose sign-in a calendar account uses, by id: it goes with that one, and
    /// by itself only to a computer that has that one.
    pub with_account: Option<String>,
}

/// One scan. Make another for the next.
#[derive(Default, uniffi::Object)]
pub struct ComputerSetup {
    cancelled: AtomicBool,
    handover: Mutex<Option<Handover>>,
}

#[uniffi::export]
impl ComputerSetup {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Connects to the computer that shows `code`, and says who asks: show its `number` and ask
    /// whether the computer shows the same. `device_name` is what the computer shows this phone
    /// as. Nothing of the accounts goes before `Engine::give_to_computer`. Local network: it
    /// blocks for over half a minute while the computer does not answer (the first time, iOS
    /// asks whether the app may use the local network meanwhile): never on the main thread.
    pub fn connect(
        &self,
        code: String,
        device_name: String,
    ) -> std::result::Result<AskingComputer, PhoneSetupError> {
        let met = Handover::connect(&code, &device_name, &self.cancelled)?;
        let computer = AskingComputer {
            name: met.computer().name.clone(),
            number: met.number(),
        };
        let mut handover = locked(&self.handover);
        if self.cancelled.load(Ordering::SeqCst) {
            return Err(PhoneSetupError::Cancelled);
        }
        *handover = Some(met);
        Ok(computer)
    }

    /// Whether the computer still waits for the user here: not once its code was closed, it is
    /// out of reach, or a minute and a half went by since `connect`. Look again about once a
    /// second while asking. Memory only.
    pub fn is_open(&self) -> bool {
        locked(&self.handover)
            .as_ref()
            .is_some_and(Handover::is_open)
    }

    /// The user said no, or left: ends the connection, and `connect` or `give_to_computer` on
    /// another thread, within two seconds. The computer's code can be scanned again.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        locked(&self.handover).take();
    }
}

#[uniffi::export]
impl Engine {
    /// What this phone can give to the computer `setup` connected to, the mail accounts first:
    /// for the user to pick from, with those that are not `there` picked already. Calendars kept
    /// on this phone alone, and those that come with a Microsoft account's mail, are not among
    /// them. Disk and Keychain the first time.
    pub fn offered_to_computer(&self, setup: Arc<ComputerSetup>) -> Vec<ForComputer> {
        let handover = locked(&setup.handover);
        let has = |mark: &String| {
            let computer = handover.as_ref().map(Handover::computer);
            computer.is_some_and(|computer: &Hello| computer.has.contains(mark))
        };
        let settings = locked(&self.settings).clone();
        let accounts = settings.accounts.iter().map(|account| ForComputer {
            id: account.id.clone(),
            name: account.email.clone(),
            calendar: false,
            there: has(&phone_setup::mail_mark(&account.email)),
            signs_in_again: account.kind() == Kind::Gmail,
            with_account: None,
        });
        let calendars = self.calendars_to_give().into_iter();
        let calendars = calendars.map(|calendar| ForComputer {
            there: has(&calendar.mark),
            id: calendar.id,
            name: calendar.name,
            calendar: true,
            signs_in_again: calendar.google,
            with_account: calendar.mail,
        });
        accounts.chain(calendars).collect()
    }

    /// The user said that the computer shows the same number: gives it the accounts and calendars
    /// of `ids` (`ForComputer::id`) with their sign-ins, and this app's preferences, which a
    /// computer in use leaves out. Whether the computer said that it has them: when `false`,
    /// the connection was lost after they went, so it may have them all the same: say to look
    /// there. After an error it has nothing, and its code can be scanned again. Changes nothing
    /// here. Local network, Keychain and disk: it blocks for up to half a minute.
    pub fn give_to_computer(
        &self,
        setup: Arc<ComputerSetup>,
        ids: Vec<String>,
    ) -> std::result::Result<bool, PhoneSetupError> {
        let handover = locked(&setup.handover).take();
        let gone = match setup.cancelled.load(Ordering::SeqCst) {
            true => SetupError::Cancelled,
            false => SetupError::Interrupted,
        };
        let handover = handover.ok_or(gone)?;
        let settings = self.export_of(|id| ids.iter().any(|i| i == id));
        let settings = settings.map_err(|why| {
            eprintln!("mirador: the settings for a computer could not be made: {why}");
            PhoneSetupError::Interrupted
        })?;
        let sign_ins = self.sign_ins_to_give(&ids);
        Ok(handover.give(&settings, &sign_ins, &setup.cancelled)?)
    }
}

impl Engine {
    fn sign_ins_to_give(&self, ids: &[String]) -> SignIns {
        let mut accounts = locked(&self.settings).accounts.clone();
        let (calendars, looks) = self.give_calendars(ids, &accounts);
        accounts.retain(|account| ids.contains(&account.id));
        SignIns {
            accounts: phone_setup::stored_sign_ins(&accounts, self.microsoft.as_ref()),
            calendars,
            looks,
            pairing: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendars::tests::without_calendars;
    use crate::engine::tests::{engine_over, imap_account};
    use mirador_core::backup::Backup;
    use mirador_core::phone_setup::{
        CalendarLook, CalendarPassword, CalendarSignIn, Request, RequestState, Secret, SignIn,
        mail_mark,
    };
    use mirador_core::servers;
    use mirador_core::settings::Settings;
    use std::sync::MutexGuard;
    use std::time::{Duration, Instant};

    const ONE: &str = "give.one@example.com";
    const TWO: &str = "give.two@example.com";
    const LINK: &str = "https://example.com/shifts.ics";

    fn until(what: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !what() {
            assert!(Instant::now() < end, "did not come");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A phone with two accounts, the first one signed in to, a calendar account of its own and
    /// a link. The second account's password opens another calendar account.
    fn phone() -> (Engine, MutexGuard<'static, ()>) {
        let accounts = vec![imap_account("9e01", ONE), imap_account("9e02", TWO)];
        let engine = engine_over(Settings {
            accounts,
            check_every: 900,
            ..Settings::default()
        });
        let alone = without_calendars(&engine);
        servers::store_password("9e01", "open sesame").unwrap();
        servers::store_password("9e02", "second").unwrap();
        let dav = |home: &str, user: &str, password| CalendarSignIn::Dav {
            name: user.into(),
            address: "https://cal.example.com/".into(),
            home: format!("https://cal.example.com{home}"),
            user: user.into(),
            emails: vec![user.into()],
            invites: true,
            password: Some(password),
        };
        let calendars = SignIns {
            calendars: vec![
                dav("/own/", "own", CalendarPassword::Own("hers".into())),
                dav("/two/", TWO, CalendarPassword::OfMail(TWO.into())),
                CalendarSignIn::Link {
                    name: "Shifts".into(),
                    url: LINK.into(),
                },
            ],
            looks: vec![CalendarLook {
                url: LINK.into(),
                name: Some("Rota".into()),
                color: Some(0x00aa55),
                hidden: true,
            }],
            ..SignIns::default()
        };
        let settings = locked(&engine.settings).clone();
        engine.keep_phone_calendars(&settings, calendars);
        (engine, alone)
    }

    fn computer(has: &[&str]) -> Request {
        let hello = Hello {
            has: has.iter().map(|email| mail_mark(email)).collect(),
            computer: true,
            ..Hello::named("Office PC")
        };
        Request::open(&hello).unwrap()
    }

    fn scan(request: &Request) -> (Arc<ComputerSetup>, AskingComputer) {
        let setup = ComputerSetup::new();
        assert!(is_computer_request_code(request.code().into()));
        assert!(crate::phone_setup::is_phone_setup_code(
            request.code().into()
        ));
        let asks = setup
            .connect(request.code().into(), "Phone".into())
            .unwrap();
        (setup, asks)
    }

    #[test]
    fn a_scan_gives_a_computer_what_was_picked_with_its_sign_ins_and_nothing_else() {
        let (engine, _alone) = phone();
        let request = computer(&[TWO]);
        let (setup, asks) = scan(&request);
        assert_eq!(asks.name, "Office PC");
        let asked = RequestState::Asked {
            device: "Phone".into(),
            number: asks.number,
        };
        assert_eq!(request.state(), asked);
        assert!(setup.is_open());

        let offered = engine.offered_to_computer(setup.clone());
        let said: Vec<_> = offered
            .iter()
            .map(|o| (o.name.as_str(), o.calendar, o.there, o.signs_in_again))
            .collect();
        let expected = [
            (ONE, false, false, false),
            (TWO, false, true, false),
            ("own", true, false, false),
            (TWO, true, false, false),
            ("Rota", true, false, false),
        ];
        assert_eq!(said, expected);
        assert_eq!(offered[3].with_account.as_deref(), Some("9e02"));

        let picked = |n: usize| offered[n].id.clone();
        let ids = vec![picked(0), picked(4)];
        assert_eq!(engine.give_to_computer(setup.clone(), ids), Ok(true));
        assert!(!setup.is_open());
        let got = request.take().unwrap();
        let backup = Backup::read(&got.settings).unwrap();
        let emails: Vec<&str> = backup.accounts.iter().map(|a| a.email.as_str()).collect();
        assert_eq!(emails, [ONE]);
        let whole = String::from_utf8_lossy(&got.settings).into_owned();
        assert!(whole.contains("900") && !whole.contains(TWO) && !whole.contains("sesame"));
        let secret = Secret::Password {
            imap: "imap.example.com".into(),
            smtp: "smtp.example.com".into(),
            password: "open sesame".into(),
            smtp_password: None,
        };
        let email = ONE.to_string();
        assert_eq!(got.sign_ins.accounts, [SignIn { email, secret }]);
        let link = CalendarSignIn::Link {
            name: "Rota".into(),
            url: LINK.into(),
        };
        assert_eq!(got.sign_ins.calendars, [link]);
        let [look] = &got.sign_ins.looks[..] else {
            panic!("{:?}", got.sign_ins.looks)
        };
        assert_eq!((look.color, look.hidden), (Some(0x00aa55), true));
        assert_eq!(got.sign_ins.pairing, None);

        // Everything is still here, and it was given once.
        assert_eq!(locked(&engine.settings).accounts.len(), 2);
        let again = engine.give_to_computer(setup, vec![picked(1)]);
        assert_eq!(again, Err(PhoneSetupError::Interrupted));
    }

    #[test]
    fn a_calendar_account_goes_with_the_mail_whose_password_it_has_or_by_itself() {
        let (engine, _alone) = phone();
        let gives = |pick: &dyn Fn(&ForComputer) -> bool| {
            let request = computer(&[]);
            let (setup, _) = scan(&request);
            let offered = engine.offered_to_computer(setup.clone()).into_iter();
            let ids = offered.filter(|o| pick(o)).map(|o| o.id).collect();
            assert_eq!(engine.give_to_computer(setup, ids), Ok(true));
            let given = request.take().unwrap().sign_ins;
            let passwords = given.calendars.into_iter().map(|c| match c {
                CalendarSignIn::Dav { password, .. } => password.unwrap(),
                other => panic!("{other:?}"),
            });
            let passwords: Vec<CalendarPassword> = passwords.collect();
            (given.accounts.len(), passwords)
        };
        let of_two = CalendarPassword::OfMail(TWO.into());
        let with_mail = gives(&|o| o.name == TWO && !o.calendar);
        // Not `assert_eq`: a password is never printed.
        assert!(with_mail == (1, vec![of_two.clone()]));
        // To a computer that has the mail account.
        let alone = gives(&|o| o.name == TWO && o.calendar);
        assert!(alone == (0, vec![of_two]));
        let own = gives(&|o| o.name == "own");
        assert!(own == (0, vec![CalendarPassword::Own("hers".into())]));
    }

    #[test]
    fn a_no_gives_nothing_and_the_code_can_be_scanned_again() {
        let (engine, _alone) = phone();
        let request = computer(&[]);
        let (setup, asks) = scan(&request);
        setup.cancel();
        assert!(!setup.is_open());
        let gave = engine.give_to_computer(setup.clone(), vec!["9e01".into()]);
        assert_eq!(gave, Err(PhoneSetupError::Cancelled));
        until(|| request.state() == RequestState::Waiting);
        assert_eq!(request.take(), None);
        // The one that was cancelled goes nowhere again.
        let again = setup.connect(request.code().into(), "Phone".into());
        assert_eq!(again, Err(PhoneSetupError::Cancelled));
        let (setup, new) = scan(&request);
        assert_ne!(new.number, asks.number);
        // The computer's user closed the code.
        request.close();
        until(|| !setup.is_open());
        let gave = engine.give_to_computer(setup, vec!["9e01".into()]);
        assert_eq!(gave, Err(PhoneSetupError::Interrupted));
    }
}
