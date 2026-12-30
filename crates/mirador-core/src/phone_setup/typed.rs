//! A code short enough to type, for another computer: a screen's QR code is no use to one
//! without a camera. It is sixteen letters and digits in groups of four ("K7F4 9QXM 2RTB 6HWD"),
//! the same offer as the QR code beside it (`Offer::typed`), and `receive` takes either.
//!
//! It has one address of the computer's, a port out of `PORTS`, a secret of 41 bits, and a
//! letter that tells a slip. So few bits could be tried one by one by someone who put
//! themselves in between, so what seals the exchange is made from them slowly and anew for
//! each connection (`stretched`): not to be done for all of them in the two minutes a code
//! works. The number both sides show is there all the same.

use aws_lc_rs::pbkdf2;

use super::*;

/// Crockford's letters and digits: none that look like another.
const LETTERS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// How many a code has.
pub const TYPED_LETTERS: usize = 16;
const GROUP: usize = 4;

const PORT_BITS: u32 = 9;
const PLACE_BITS: u32 = 25;
const SECRET_BITS: u32 = 41;
/// The ports an offer with a code to type may be on: under those that systems give out by
/// themselves.
const PORTS: std::ops::Range<u16> = 28_100..28_100 + (1 << PORT_BITS);

/// How often the secret is hashed. A tenth of a second or so, for each side.
const ROUNDS: std::num::NonZeroU32 = std::num::NonZeroU32::new(200_000).unwrap();
const STRETCHED: &[u8] = b"mirador phone setup 3: typed";
/// How many connections may show a wrong code before no other is tried: each costs that time.
const MAX_WRONG: usize = 24;

/// The local networks a code can name an address of, one after the other: where each starts,
/// and how many of the address's last bits tell its addresses apart.
const NETWORKS: [(Ipv4Addr, u32); 5] = [
    (Ipv4Addr::new(10, 0, 0, 0), 24),
    (Ipv4Addr::new(100, 64, 0, 0), 22),
    (Ipv4Addr::new(172, 16, 0, 0), 20),
    (Ipv4Addr::new(192, 168, 0, 0), 16),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
];
/// The address after them all: this machine's own, for the tests (`is_local`).
const AFTER: u32 = (1 << 24) + (1 << 22) + (1 << 20) + (1 << 17);

/// What a code to type says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Typed {
    pub(super) secret: u64,
    pub(super) host: Ipv4Addr,
    pub(super) port: u16,
}

/// Something typed or pasted as a code, as far as it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TypedCode {
    /// Shorter than a code is.
    Unfinished,
    /// As long as one, or longer, and none: a letter or digit is wrong.
    Wrong,
    /// A code, for `receive`.
    Whole,
}

/// How far `text` is a code to type, or the QR code's own text, pasted.
pub fn typed_code(text: &str) -> TypedCode {
    match (Code::read(text), typed_letters(text)) {
        (Ok(_), _) => TypedCode::Whole,
        (_, Some(letters)) if letters.chars().count() < TYPED_LETTERS => TypedCode::Unfinished,
        _ => TypedCode::Wrong,
    }
}

/// The letters and digits of a code in `text`, however it is written: without spaces and
/// dashes, in capitals, and each that can be taken for another as the one that codes have.
/// `None` with anything in it that no code has.
pub fn typed_letters(text: &str) -> Option<String> {
    let letters = text
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, '-' | '\u{2010}'..='\u{2015}'));
    letters
        .map(|letter| match letter.to_ascii_uppercase() {
            'O' => Some('0'),
            'I' | 'L' => Some('1'),
            letter => LETTERS
                .contains(&u8::try_from(letter).ok()?)
                .then_some(letter),
        })
        .collect()
}

/// Letters of a code as they are shown, in groups.
pub fn typed_groups(letters: &str) -> String {
    let mut shown = String::new();
    for (at, letter) in letters.chars().enumerate() {
        if at > 0 && at % GROUP == 0 {
            shown.push(' ');
        }
        shown.push(letter);
    }
    shown
}

impl Typed {
    /// One for an offer at `host`, on `port`. `None` when a code can't name them.
    pub(super) fn new(host: Ipv4Addr, port: u16) -> Result<Option<Typed>> {
        if place(host).is_none() || !PORTS.contains(&port) {
            return Ok(None);
        }
        let secret = u64::from_be_bytes(random()?) >> (u64::BITS - SECRET_BITS);
        Ok(Some(Typed { secret, host, port }))
    }

    /// As it is shown. The secret comes first, so that no two codes start the same.
    pub(super) fn write(&self) -> String {
        let place = place(self.host).expect("`new` and `read` take no other");
        let port = self.port - PORTS.start;
        let bits = (u128::from(self.secret) << (PLACE_BITS + PORT_BITS))
            | (u128::from(place) << PORT_BITS)
            | u128::from(port);
        let mut values: Vec<u8> = (0..TYPED_LETTERS - 1)
            .rev()
            .map(|at| (bits >> (5 * at)) as u8 & 31)
            .collect();
        values.push(check(&values));
        let letters: String = values
            .iter()
            .map(|value| char::from(LETTERS[usize::from(*value)]))
            .collect();
        typed_groups(&letters)
    }

    pub(super) fn read(text: &str) -> Option<Typed> {
        let letters = typed_letters(text)?;
        let value = |letter: u8| LETTERS.iter().position(|l| *l == letter);
        let values: Vec<u8> = letters
            .bytes()
            .filter_map(|letter| u8::try_from(value(letter)?).ok())
            .collect();
        if values.len() != TYPED_LETTERS {
            return None;
        }
        let (last, rest) = values.split_last()?;
        if check(rest) != *last {
            return None;
        }
        let bits = rest
            .iter()
            .fold(0_u128, |bits, value| (bits << 5) | u128::from(*value));
        let part = |from: u32, long: u32| (bits >> from) & ((1 << long) - 1);
        Some(Typed {
            secret: part(PLACE_BITS + PORT_BITS, SECRET_BITS) as u64,
            host: address(part(PORT_BITS, PLACE_BITS) as u32).filter(is_local)?,
            port: PORTS.start + part(0, PORT_BITS) as u16,
        })
    }
}

/// The letter that tells a slip: any one letter that is wrong, and any two that changed
/// places, give another. Each counts as its own power of two, in the field of 32.
fn check(values: &[u8]) -> u8 {
    values.iter().fold(0, |sum, value| {
        let twice = (sum ^ value) << 1;
        if twice & 32 == 0 { twice } else { twice ^ 0x25 }
    })
}

/// Which of the addresses a code can name `host` is.
fn place(host: Ipv4Addr) -> Option<u32> {
    let mut before = 0;
    for (network, bits) in NETWORKS {
        let at = u32::from(host) ^ u32::from(network);
        if at < 1 << bits {
            return Some(before + at);
        }
        before += 1 << bits;
    }
    host.is_loopback().then_some(AFTER)
}

fn address(place: u32) -> Option<Ipv4Addr> {
    let mut at = place;
    for (network, bits) in NETWORKS {
        if at < 1 << bits {
            return Some(Ipv4Addr::from(u32::from(network) | at));
        }
        at -= 1 << bits;
    }
    (at == 0).then_some(Ipv4Addr::LOCALHOST)
}

/// The key a typed secret stands for in one exchange, whose `salts` are both sides' halves.
pub(super) fn stretched(secret: u64, salts: &[u8]) -> [u8; KEY] {
    let mut key = [0; KEY];
    let salts = [STRETCHED, salts].concat();
    let secret = secret.to_be_bytes();
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        ROUNDS,
        &salts,
        &secret,
        &mut key,
    );
    key
}

/// The secret of an offer's typed code, for as long as it is not guessed at.
pub(super) struct Guarded {
    secret: u64,
    /// The wrong ones so far. Held while one is tried, so that they are one after the other.
    wrong: Mutex<usize>,
}

impl Guarded {
    pub(super) fn new(typed: &Typed) -> Guarded {
        Guarded {
            secret: typed.secret,
            wrong: Mutex::new(0),
        }
    }

    #[cfg(test)]
    pub(super) fn is_spent(&self) -> bool {
        *locked(&self.wrong) >= MAX_WRONG
    }

    /// What `open` makes of the key that whoever typed the code has too.
    pub(super) fn try_with<T>(
        &self,
        salts: &[u8],
        open: impl FnOnce(&[u8; KEY]) -> Option<T>,
    ) -> Option<T> {
        let mut wrong = locked(&self.wrong);
        if *wrong >= MAX_WRONG {
            return None;
        }
        let opened = open(&stretched(self.secret, salts));
        if opened.is_none() {
            *wrong += 1;
        }
        opened
    }
}

/// A listener on one of the ports a code can name, or on any when none of them is free: the
/// QR code names them all.
pub(super) fn listener() -> Result<TcpListener> {
    let first = u16::from_be_bytes(random()?) % PORTS.len() as u16;
    for at in 0..PORTS.len() as u16 {
        let port = PORTS.start + (first + at) % PORTS.len() as u16;
        if let Ok(listener) = TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)) {
            return Ok(listener);
        }
    }
    Ok(TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0))?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HERE: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn typed(host: [u8; 4], port: u16, secret: u64) -> Typed {
        Typed {
            secret,
            host: host.into(),
            port,
        }
    }

    #[test]
    fn a_code_says_the_address_the_port_and_the_secret() {
        let most = (1 << SECRET_BITS) - 1;
        for host in [
            [10, 0, 0, 0],
            [10, 255, 255, 255],
            [100, 64, 0, 1],
            [100, 127, 255, 255],
            [172, 16, 0, 1],
            [172, 31, 255, 254],
            [192, 168, 0, 0],
            [192, 168, 1, 24],
            [192, 168, 255, 255],
            [169, 254, 9, 9],
            [127, 0, 0, 1],
        ] {
            for (port, secret) in [
                (PORTS.start, 0),
                (PORTS.start + 77, 0x123_4567_89ab),
                (PORTS.end - 1, most),
            ] {
                let code = typed(host, port, secret & most);
                let text = code.write();
                assert_eq!(text.len(), TYPED_LETTERS + 3, "{text}");
                assert_eq!(Typed::read(&text), Some(code), "{text}");
            }
        }
    }

    #[test]
    fn only_addresses_of_a_local_network_have_one() {
        for host in [
            [8, 8, 8, 8],
            [11, 0, 0, 1],
            [100, 128, 0, 1],
            [172, 32, 0, 1],
            [192, 169, 0, 1],
            [198, 18, 0, 1],
            [224, 0, 0, 1],
            [0, 0, 0, 0],
        ] {
            assert_eq!(place(host.into()), None, "{host:?}");
        }
        // And none past them can be read out of one.
        assert_eq!(address(AFTER), Some(HERE));
        assert_eq!(address(AFTER + 1), None);
        assert_eq!(address((1 << PLACE_BITS) - 1), None);
        let far = Typed::new([192, 168, 1, 4].into(), 5000).unwrap();
        assert_eq!(far, None, "not one of the ports a code can name");
    }

    #[test]
    fn it_is_read_however_it_is_written() {
        let code = typed([192, 168, 1, 24], PORTS.start + 9, 0x1c0_ffee_1001);
        let text = code.write();
        let dashes = text.replace(' ', "-").to_lowercase();
        let long = text.replace(' ', " \u{2013} ");
        let bare = text.replace(' ', "");
        let taken_for = bare.replace('0', "o").replace('1', "l");
        for written in [dashes, long, bare, taken_for, format!("\n{text} ")] {
            assert_eq!(Typed::read(&written), Some(code), "{written}");
            assert_eq!(typed_code(&written), TypedCode::Whole);
        }
        let letters = typed_letters(&text).unwrap();
        assert_eq!(typed_groups(&letters), text);
        assert_eq!(typed_groups(&letters[..6]), &text[..7]);
    }

    #[test]
    fn a_slip_is_told_before_anything_is_asked() {
        let text = typed([10, 1, 2, 3], PORTS.start + 300, 0x0f0_1234_5678).write();
        let letters = typed_letters(&text).unwrap();
        for at in 0..TYPED_LETTERS {
            for other in LETTERS {
                let mut slip = letters.clone().into_bytes();
                if slip[at] == *other {
                    continue;
                }
                slip[at] = *other;
                let slip = String::from_utf8(slip).unwrap();
                assert_eq!(typed_code(&slip), TypedCode::Wrong, "{slip}");
            }
            for with in at + 1..TYPED_LETTERS {
                let mut slip = letters.clone().into_bytes();
                slip.swap(at, with);
                let slip = String::from_utf8(slip).unwrap();
                if slip != letters {
                    assert_eq!(typed_code(&slip), TypedCode::Wrong, "{slip}");
                }
            }
        }
        assert_eq!(typed_code(""), TypedCode::Unfinished);
        assert_eq!(typed_code(&text[..12]), TypedCode::Unfinished);
        assert_eq!(typed_code(&format!("{text}0")), TypedCode::Wrong);
        assert_eq!(typed_code("K7F4 9QX!"), TypedCode::Wrong);
        assert_eq!(typed_code("K7F4 9QXU"), TypedCode::Wrong);
    }

    #[test]
    fn the_same_secret_is_another_key_in_every_exchange() {
        let start = Instant::now();
        let one = stretched(7, b"one");
        // Slow for who tries them all, not for who has it.
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(one, stretched(7, b"one"));
        assert_ne!(one, stretched(7, b"another"));
        assert_ne!(one, stretched(8, b"one"));
    }

    #[test]
    fn a_code_that_is_guessed_at_is_tried_no_more() {
        let guarded = Guarded::new(&typed([10, 0, 0, 1], PORTS.start, 7));
        for _ in 0..MAX_WRONG {
            assert_eq!(guarded.try_with(b"", |_| None::<()>), None);
        }
        let tried = guarded.try_with(b"", |_| -> Option<()> { panic!("tried again") });
        assert_eq!(tried, None);
    }
}
