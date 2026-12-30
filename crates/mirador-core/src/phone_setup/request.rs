//! The other way round: a computer without accounts shows a code, and the phone that scans it
//! gives it its own. The computer needs no camera, and nothing is typed.
//!
//! 1. The computer (`Request`) listens, and greets a connection as an `Offer` does: with
//!    `MAGIC_REQUEST` and the hash of its half of a secret, which it shows once it has the
//!    phone's.
//! 2. The phone (`Handover::connect`) says its name, sealed. So it has the code: until then the
//!    computer shows nothing of a connection, nor says anything about itself.
//! 3. The computer says, sealed, its name and what it has already (`Hello`).
//! 4. Both show the same number, and the phone asks its user. Nothing leaves it, nor is a
//!    password read, before they say yes (`Handover::give`); a no closes the connection, and
//!    the code can be scanned again.
//! 5. The computer checks that they are settings and says so.
//!
//! A picture of the code is not enough to get the accounts, as with an `Offer`: whoever puts
//! themselves in between shows the phone's user another number than the computer does. It is
//! enough to give the computer other accounts, so the computer shows whose phone it was and
//! which came.
//!
//! The two are not paired by it: what is added on either later stays there.

use super::*;

const GIVER: &[u8] = b"mirador phone setup 4: giver";
const TAKER: &[u8] = b"mirador phone setup 4: taker";
const GIVEN: &[u8] = b"mirador phone setup 4: settings";
const GIVEN_SIGN_INS: &[u8] = b"mirador phone setup 4: sign-ins";
const HAS_THEM: &[u8] = b"mirador phone setup 4: received";

/// Whether `text` is the code of a computer that asks for accounts, for `Handover::connect`
/// and not `receive`. One camera can look for both.
pub fn is_request(text: &str) -> bool {
    wanted(text).is_ok()
}

fn wanted(text: &str) -> Result<Code, SetupError> {
    let code = Code::scanned(text)?;
    match code.way {
        Way::Request => Ok(code),
        _ => Err(SetupError::NotACode),
    }
}

// ---------------------------------------------------------------- The computer

/// Where a request is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestState {
    /// The code can be scanned.
    Waiting,
    /// The phone of this name scanned the code, and asks its user with this number: show it, to
    /// be compared. If the phone leaves or its user says no it is `Waiting` again.
    Asked { device: String, number: String },
    /// The phone of this name gave its accounts (`Request::take`). The code no longer works.
    Given { device: String },
    /// Two minutes went by, or it was closed: make another.
    Expired,
}

struct Arrived {
    state: RequestState,
    received: Option<Received>,
}

struct Asking {
    key: [u8; KEY],
    /// What a phone is told of this computer.
    hello: Vec<u8>,
    until: Deadline,
    arrived: Mutex<Arrived>,
    /// Every connection stops.
    over: AtomicBool,
    places: Places,
}

/// The computer's side: listens from `open` until a phone gave its accounts, two minutes
/// passed, or it is dropped.
pub struct Request {
    code: String,
    asking: Arc<Asking>,
}

impl Request {
    /// Starts asking for a phone's accounts on the local network. `hello` is this computer's
    /// name (`this_computer`) and what it has already, told to a phone that scanned the code.
    /// An error says there is no network to do it on, or that listening was refused.
    pub fn open(hello: &Hello) -> Result<Request> {
        let hosts = local_hosts();
        if hosts.is_empty() {
            bail!("not connected to a local network");
        }
        Request::open_on(hello, hosts, LIFETIME)
    }

    fn open_on(hello: &Hello, hosts: Vec<Ipv4Addr>, lifetime: Duration) -> Result<Request> {
        let listener = typed::listener()?;
        let port = listener.local_addr()?.port();
        let key = random()?;
        let asking = Arc::new(Asking {
            key,
            hello: hello.write()?,
            until: Deadline::after(lifetime),
            arrived: Mutex::new(Arrived {
                state: RequestState::Waiting,
                received: None,
            }),
            over: AtomicBool::new(false),
            places: Places::default(),
        });
        let code = Code::write(Way::Request, &key, port, &hosts);
        listen(listener, hosts, asking.clone())?;
        Ok(Request { code, asking })
    }

    /// What the QR code says. It holds the key: never log it.
    pub fn code(&self) -> &str {
        &self.code
    }

    pub fn state(&self) -> RequestState {
        locked(&self.asking.arrived).state.clone()
    }

    /// What the phone gave, once `Given`: only the first time.
    pub fn take(&self) -> Option<Received> {
        locked(&self.asking.arrived).received.take()
    }

    /// How long the code still works.
    pub fn time_left(&self) -> Duration {
        self.asking.until.left()
    }

    /// Stops asking, and takes nothing more from a phone that is giving. Dropping it does the
    /// same.
    pub fn close(&self) {
        self.asking.finish(RequestState::Expired);
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        self.close();
    }
}

impl Asking {
    fn is_open(&self) -> bool {
        let arrived = locked(&self.arrived);
        !matches!(
            arrived.state,
            RequestState::Given { .. } | RequestState::Expired
        )
    }

    fn finish(&self, state: RequestState) {
        let mut arrived = locked(&self.arrived);
        if !matches!(arrived.state, RequestState::Given { .. }) {
            arrived.state = state;
        }
        self.over.store(true, Ordering::SeqCst);
    }

    /// What the phone at the other end gives, from the word that it is here on.
    fn received(&self, line: &mut Line, agreed: &Agreed) -> Result<Received> {
        line.until = Deadline::after(EXCHANGE);
        line.send(&agreed.sealer(TAKER), &self.hello)?;
        line.until = Deadline::after(ANSWER + EXCHANGE);
        let settings = line.take(&agreed.sealer(GIVEN), backup::MAX_BYTES)?;
        let sign_ins = line.take(&agreed.sealer(GIVEN_SIGN_INS), sign_ins::MAX_BYTES)?;
        Backup::read(&settings)?;
        Ok(Received {
            settings,
            sign_ins: sign_ins::read(&sign_ins)?,
        })
    }
}

impl Open for Asking {
    fn goes_on(&self) -> bool {
        // A phone that came in time is let finish.
        let mut arrived = locked(&self.arrived);
        if self.until.passed() && arrived.state == RequestState::Waiting {
            arrived.state = RequestState::Expired;
            self.over.store(true, Ordering::SeqCst);
        }
        drop(arrived);
        self.is_open()
    }

    fn places(&self) -> &Places {
        &self.places
    }

    fn answer(&self, stream: TcpStream) -> Result<()> {
        let mut line = Line::new(stream, Deadline::after(GREETING), &self.over)?;
        let agreed = greet_with_halves(&mut line, Way::Request)?.agreed(&self.key);
        let giver = Hello::read(&line.take(&agreed.sealer(GIVER), MAX_HELLO)?)?;
        let device = giver.name;
        {
            let mut arrived = locked(&self.arrived);
            if arrived.state != RequestState::Waiting || self.until.passed() {
                bail!("another phone is here, or it is over");
            }
            arrived.state = RequestState::Asked {
                device: device.clone(),
                number: agreed.number(),
            };
        }
        let received = self.received(&mut line, &agreed);
        {
            let mut arrived = locked(&self.arrived);
            // Closed meanwhile: its user no longer wants them.
            if !matches!(arrived.state, RequestState::Asked { .. }) {
                bail!("closed");
            }
            match received {
                Ok(received) => {
                    arrived.received = Some(received);
                    arrived.state = RequestState::Given { device };
                }
                // The next may have a turn.
                Err(why) => {
                    arrived.state = RequestState::Waiting;
                    return Err(why);
                }
            }
        }
        // They are here, whether or not the phone hears it.
        line.until = Deadline::after(GREETING);
        line.send(&agreed.sealer(HAS_THEM), &[])
    }
}

// ---------------------------------------------------------------- The phone

/// The phone's side: a connection to the computer whose code was scanned, open while the
/// phone's user is asked. Dropping it is a no, and the computer's code can be scanned again.
pub struct Handover {
    stream: TcpStream,
    until: Deadline,
    agreed: Agreed,
    computer: Hello,
}

impl std::fmt::Debug for Handover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Handover({})", self.computer.name)
    }
}

impl Handover {
    /// Connects to the computer that shows `code` (`is_request`), which then shows `name` as
    /// this phone's, and `number`. Goes to the local network and blocks: over half a minute
    /// when nothing answers. Setting `cancel` ends that early, within two seconds.
    pub fn connect(code: &str, name: &str, cancel: &AtomicBool) -> Result<Handover, SetupError> {
        let code = wanted(code)?;
        let stream = connect(&code, cancel, LOOK_FOR)?;
        let met = Handover::meet(stream, &code, name, cancel);
        met.map_err(|_| interrupted(cancel))
    }

    fn meet(stream: TcpStream, code: &Code, name: &str, cancel: &AtomicBool) -> Result<Handover> {
        let Known::Scanned(key) = &code.known else {
            bail!("only a code that is scanned asks for accounts");
        };
        let mut line = Line::new(stream, Deadline::after(EXCHANGE), cancel)?;
        let agreed = answer_greeting(&mut line, code)?.agreed(key);
        line.send(&agreed.sealer(GIVER), &Hello::named(name).write()?)?;
        let computer = Hello::read(&line.take(&agreed.sealer(TAKER), MAX_HELLO)?)?;
        Ok(Handover {
            stream: line.stream,
            until: Deadline::after(ANSWER),
            agreed,
            computer,
        })
    }

    /// The computer's name, and what it has already: that need not be given again.
    pub fn computer(&self) -> &Hello {
        &self.computer
    }

    /// What both show: "482 913". Ask whether the computer shows the same.
    pub fn number(&self) -> String {
        self.agreed.number()
    }

    /// Whether the computer still waits for a yes: not once its user closed the code, it is
    /// out of reach, or a minute and a half went by.
    pub fn is_open(&self) -> bool {
        !self.until.passed() && !left(&self.stream)
    }

    /// The user said yes to `number`: gives the computer `settings` (`backup::export_with`'s
    /// bytes) and the sign-ins of their accounts and calendars (`stored_sign_ins`). Whether
    /// the computer said that it has them: `false` when the connection was lost after they
    /// went, so it may have them all the same. An error says that it doesn't. Blocks for up to
    /// half a minute on a slow network; `cancel` ends it early.
    pub fn give(
        self,
        settings: &[u8],
        sign_ins: &SignIns,
        cancel: &AtomicBool,
    ) -> Result<bool, SetupError> {
        self.hand_over(settings, sign_ins, cancel)
            .map_err(|_| interrupted(cancel))
    }

    fn hand_over(self, settings: &[u8], sign_ins: &SignIns, cancel: &AtomicBool) -> Result<bool> {
        let sign_ins = sign_ins::write(sign_ins)?;
        if too_large(settings) || sign_ins.len() > sign_ins::MAX_BYTES {
            bail!("the settings are too large to hand over");
        }
        if !self.is_open() {
            bail!("the computer is not there any more");
        }
        let mut line = Line::new(self.stream, Deadline::after(EXCHANGE), cancel)?;
        line.send(&self.agreed.sealer(GIVEN), settings)?;
        line.send(&self.agreed.sealer(GIVEN_SIGN_INS), &sign_ins)?;
        // A later version may say more here.
        let word = line.take(&self.agreed.sealer(HAS_THEM), MAX_HELLO);
        Ok(word.is_ok())
    }
}

fn interrupted(cancel: &AtomicBool) -> SetupError {
    match cancel.load(Ordering::SeqCst) {
        true => SetupError::Cancelled,
        false => SetupError::Interrupted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::Settings;

    const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn no() -> AtomicBool {
        AtomicBool::new(false)
    }

    fn settings(undo_send: u32) -> Vec<u8> {
        let settings = Settings {
            undo_send,
            ..Settings::default()
        };
        backup::export(&settings, Default::default()).unwrap()
    }

    fn sign_ins() -> SignIns {
        SignIns {
            accounts: vec![SignIn {
                email: "camille@example.com".into(),
                secret: Secret::Jmap {
                    session_url: "https://jmap.example.com".into(),
                    token: "open sesame".into(),
                },
            }],
            ..SignIns::default()
        }
    }

    fn office() -> Hello {
        Hello {
            has: [mail_mark("camille@example.com")].into(),
            computer: true,
            ..Hello::named("Office PC")
        }
    }

    fn request() -> Request {
        Request::open_on(&office(), vec![HERE], LIFETIME).unwrap()
    }

    fn phone(request: &Request) -> Handover {
        Handover::connect(request.code(), "Camille's iPhone", &no()).unwrap()
    }

    /// `Handover::connect` without the half minute it looks for a computer that is not there.
    fn reach(code: &str) -> Result<TcpStream, SetupError> {
        connect(&wanted(code)?, &no(), Duration::ZERO)
    }

    fn wait_for(what: impl Fn() -> bool) {
        let until = Instant::now() + Duration::from_secs(5);
        while !what() {
            assert!(Instant::now() < until, "did not come");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn asked(number: &str) -> RequestState {
        RequestState::Asked {
            device: "Camille's iPhone".into(),
            number: number.into(),
        }
    }

    fn given() -> RequestState {
        RequestState::Given {
            device: "Camille's iPhone".into(),
        }
    }

    #[test]
    fn a_phone_that_scans_the_code_gives_its_accounts_once_its_user_says_yes() {
        let request = request();
        assert_eq!(request.state(), RequestState::Waiting);
        let phone = phone(&request);
        assert_eq!(phone.computer(), &office());
        let number = phone.number();
        assert_eq!(number.len(), 7);
        assert_eq!(request.state(), asked(&number));
        assert!(phone.is_open());
        assert_eq!(request.take(), None);

        assert_eq!(phone.give(&settings(20), &sign_ins(), &no()), Ok(true));
        assert_eq!(request.state(), given());
        let got = request.take().unwrap();
        assert_eq!((got.settings, got.sign_ins), (settings(20), sign_ins()));
        assert_eq!(request.take(), None);
        // It works once.
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(reach(request.code()).err(), Some(SetupError::NotFound));
        // Closing it, as its window does, changes nothing about what came.
        request.close();
        assert_eq!(request.state(), given());
    }

    #[test]
    fn a_no_leaves_the_code_for_another_scan_with_another_number() {
        let request = request();
        let first = phone(&request);
        let old = first.number();
        drop(first);
        wait_for(|| request.state() == RequestState::Waiting);
        assert_eq!(request.take(), None);
        let second = phone(&request);
        assert_ne!(second.number(), old);
        assert_eq!(request.state(), asked(&second.number()));
        assert_eq!(second.give(&settings(5), &sign_ins(), &no()), Ok(true));
        assert_eq!(request.take().unwrap().settings, settings(5));
    }

    #[test]
    fn a_computer_shows_nothing_of_one_that_does_not_have_the_code() {
        let request = request();
        let real = wanted(request.code()).unwrap();
        let guess = Code::write(Way::Request, &[7; KEY], real.port, &real.hosts);
        let refused = Handover::connect(&guess, "Someone", &no());
        assert_eq!(refused.err(), Some(SetupError::Interrupted));
        // Nor of one that only knocks.
        let _stray = TcpStream::connect((HERE, real.port)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(request.state(), RequestState::Waiting);
        assert!(phone(&request).is_open());
    }

    #[test]
    fn a_second_phone_cannot_take_the_place_of_the_first() {
        let request = request();
        let first = phone(&request);
        let second = Handover::connect(request.code(), "Someone", &no());
        assert_eq!(second.err(), Some(SetupError::Interrupted));
        assert_eq!(request.state(), asked(&first.number()));
        assert_eq!(first.give(&settings(5), &sign_ins(), &no()), Ok(true));
    }

    #[test]
    fn someone_in_between_shows_the_phone_another_number() {
        // They have a picture of the code, and answer the phone in the computer's place.
        let computer = request();
        let real = wanted(computer.code()).unwrap();
        let Known::Scanned(key) = real.known else {
            panic!("a code that is scanned")
        };
        let mut between = Asking {
            key,
            hello: office().write().unwrap(),
            until: Deadline::after(LIFETIME),
            arrived: Mutex::new(Arrived {
                state: RequestState::Waiting,
                received: None,
            }),
            over: no(),
            places: Places::default(),
        };
        between.key = key;
        let listener = TcpListener::bind((HERE, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listen(listener, vec![HERE], Arc::new(between)).unwrap();
        let theirs = Code::write(Way::Request, &key, port, &[HERE]);
        let fooled = Handover::connect(&theirs, "Camille's iPhone", &no()).unwrap();
        let theirs = Handover::connect(computer.code(), "Camille's iPhone", &no()).unwrap();
        assert_eq!(computer.state(), asked(&theirs.number()));
        assert_ne!(fooled.number(), theirs.number());
    }

    #[test]
    fn a_closed_request_takes_nothing_and_the_phone_sees_it() {
        let request = request();
        let phone = phone(&request);
        request.close();
        assert_eq!(request.state(), RequestState::Expired);
        wait_for(|| !phone.is_open());
        let gave = phone.give(&settings(5), &sign_ins(), &no());
        assert_eq!(gave, Err(SetupError::Interrupted));
        assert_eq!(request.take(), None);
    }

    #[test]
    fn a_code_stops_working_when_its_time_is_up() {
        let brief = Request::open_on(&office(), vec![HERE], Duration::from_millis(100)).unwrap();
        wait_for(|| brief.state() == RequestState::Expired);
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(reach(brief.code()).err(), Some(SetupError::NotFound));
    }

    #[test]
    fn a_phone_that_came_in_time_is_let_finish() {
        let short = Duration::from_millis(1500);
        let request = Request::open_on(&office(), vec![HERE], short).unwrap();
        let phone = phone(&request);
        wait_for(|| request.time_left().is_zero());
        std::thread::sleep(ACCEPT_EVERY * 4);
        assert_eq!(phone.give(&settings(5), &sign_ins(), &no()), Ok(true));
        assert_eq!(request.state(), given());
    }

    #[test]
    fn what_is_not_settings_is_not_taken() {
        let request = request();
        let gave = phone(&request).give(b"{\"kind\":\"other\"}", &sign_ins(), &no());
        // It went, and the computer never said that it has it.
        assert_eq!(gave, Ok(false));
        wait_for(|| request.state() == RequestState::Waiting);
        assert_eq!(request.take(), None);
    }

    #[test]
    fn more_than_a_computer_takes_is_not_sent() {
        let request = request();
        let large = vec![b' '; backup::MAX_BYTES + 1];
        let gave = phone(&request).give(&large, &sign_ins(), &no());
        assert_eq!(gave, Err(SetupError::Interrupted));
        wait_for(|| request.state() == RequestState::Waiting);
    }

    #[test]
    fn a_cancelled_phone_says_so() {
        let request = request();
        let cancelled = AtomicBool::new(true);
        let met = Handover::connect(request.code(), "Gone", &cancelled);
        assert_eq!(met.err(), Some(SetupError::Cancelled));
        let gave = phone(&request).give(&settings(5), &sign_ins(), &cancelled);
        assert_eq!(gave, Err(SetupError::Cancelled));
    }

    #[test]
    fn each_kind_of_code_is_for_its_own_side() {
        let request = request();
        let offer = Offer::open_on(None, vec![HERE], LIFETIME).unwrap();
        assert!(is_code(request.code()) && is_request(request.code()));
        assert!(is_code(offer.code()) && !is_request(offer.code()));
        assert!(!is_request(offer.typed().unwrap()) && !is_request("mirador-setup:4:other"));
        // Neither goes anywhere with the other's.
        let hello = Hello::named("Office PC");
        let got = receive(request.code(), &hello, &no(), |_| panic!("no number"));
        assert_eq!(got, Err(SetupError::NotACode));
        assert_eq!(typed_code(request.code()), TypedCode::Wrong);
        let met = Handover::connect(offer.code(), "Phone", &no());
        assert_eq!(met.err(), Some(SetupError::NotACode));
        let later = Handover::connect("mirador-setup:5:other", "Phone", &no());
        assert_eq!(later.err(), Some(SetupError::Newer));
    }
}
