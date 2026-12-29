//! Whether a subject says the mail is about something the account did: an order, a
//! payment, a delivery, a sign-in, a booking, a message someone sent. Read only to take
//! mail sent in bulk (`Shape::Bulk`, `Shape::Listed`) out of the newsletters, as some
//! shops send their receipts as they send their offers; never to put mail in them.
//!
//! A phrase says it only as a statement about the account's own ("your order", "has
//! shipped"), never a bare word ("order", which "Order now" has), and only when nothing
//! in the subject sells (`SELLS`: a discount, a sale, "free", a next order, a cart) and it
//! is no reply or forward (`composing::marked`), as a list's discussion of an invoice is.
//! In every language the app speaks.

/// A statement about the account's own order, payment or delivery, by language: what a
/// receipt says (`about_order`).
const ORDERS: &[&str] = &[
    // English
    "your order",
    "order confirmed",
    "order confirmation",
    "order received",
    "order number",
    "order #",
    "we got your order",
    "receipt",
    "invoice",
    "your payment",
    "payment received",
    "payment confirmation",
    "has shipped",
    "have shipped",
    "has been shipped",
    "was delivered",
    "has been delivered",
    "out for delivery",
    "your package",
    "your shipment",
    "your delivery",
    "tracking number",
    "your refund",
    "refund issued",
    "refund processed",
    // Spanish
    "tu pedido",
    "su pedido",
    "pedido confirmado",
    "recibo",
    "factura",
    "tu pago",
    "su pago",
    "pago recibido",
    "ha sido enviado",
    "ha sido entregado",
    "tu paquete",
    "tu envío",
    "tu reembolso",
    // French
    "votre commande",
    "commande confirmée",
    "reçu",
    "facture",
    "votre paiement",
    "paiement reçu",
    "a été expédié",
    "a été expédiée",
    "a été livré",
    "a été livrée",
    "votre colis",
    "votre livraison",
    "votre remboursement",
    // German
    "ihre bestellung",
    "deine bestellung",
    "bestellbestätigung",
    "bestellung bestätigt",
    "quittung",
    "rechnung",
    "ihre zahlung",
    "deine zahlung",
    "zahlung erhalten",
    "wurde versandt",
    "wurde zugestellt",
    "ihr paket",
    "dein paket",
    "rückerstattung",
    // Italian
    "il tuo ordine",
    "ordine confermato",
    "ricevuta",
    "fattura",
    "il tuo pagamento",
    "pagamento ricevuto",
    "è stato spedito",
    "è stato consegnato",
    "il tuo pacco",
    "il tuo rimborso",
    // Portuguese
    "seu pedido",
    "pedido confirmado",
    "fatura",
    "seu pagamento",
    "pagamento recebido",
    "foi enviado",
    "foi entregue",
    "sua encomenda",
    "a sua encomenda",
    "seu reembolso",
    // Dutch
    "je bestelling",
    "uw bestelling",
    "bestelling bevestigd",
    "ontvangstbewijs",
    "factuur",
    "je betaling",
    "uw betaling",
    "betaling ontvangen",
    "is verzonden",
    "is bezorgd",
    "je pakket",
    "uw pakket",
    "je terugbetaling",
    // Swedish
    "din beställning",
    "din order",
    "orderbekräftelse",
    "kvitto",
    "faktura",
    "din betalning",
    "betalning mottagen",
    "har skickats",
    "har levererats",
    "ditt paket",
    "din återbetalning",
    // Danish and Norwegian
    "din ordre",
    "din bestilling",
    "ordrebekræftelse",
    "ordrebekreftelse",
    "kvittering",
    "din betaling",
    "betaling modtaget",
    "betaling mottatt",
    "er afsendt",
    "er leveret",
    "er levert",
    "din pakke",
    "din refusion",
    "din refusjon",
    // Finnish
    "tilauksesi",
    "tilausvahvistus",
    "kuitti",
    "lasku",
    "maksusi",
    "maksu vastaanotettu",
    "on lähetetty",
    "on toimitettu",
    "pakettisi",
    "hyvityksesi",
    // Polish
    "twoje zamówienie",
    "potwierdzenie zamówienia",
    "zamówienie potwierdzone",
    "paragon",
    "twoja płatność",
    "płatność otrzymana",
    "zostało wysłane",
    "zostało dostarczone",
    "twoja paczka",
    "twoja przesyłka",
    "zwrot środków",
    // Czech
    "vaše objednávka",
    "tvoje objednávka",
    "potvrzení objednávky",
    "účtenka",
    "vaše platba",
    "platba přijata",
    "byla odeslána",
    "byla doručena",
    "váš balík",
    "vrácení peněz",
    // Russian
    "ваш заказ",
    "заказ подтвержден",
    "заказ подтверждён",
    "чек",
    "счет",
    "счёт",
    "ваш платеж",
    "ваш платёж",
    "платеж получен",
    "платёж получен",
    "заказ отправлен",
    "заказ доставлен",
    "ваша посылка",
    "возврат средств",
    // Ukrainian
    "ваше замовлення",
    "замовлення підтверджено",
    "рахунок",
    "ваш платіж",
    "платіж отримано",
    "замовлення відправлено",
    "замовлення доставлено",
    "ваша посилка",
    "повернення коштів",
    // Turkish
    "siparişiniz",
    "sipariş onayı",
    "makbuz",
    "fatura",
    "ödemeniz",
    "ödeme alındı",
    "kargoya verildi",
    "teslim edildi",
    "paketiniz",
    "iadeniz",
    // Romanian
    "comanda ta",
    "comanda dvs",
    "comanda dumneavoastră",
    "comandă confirmată",
    "chitanță",
    "factură",
    "plata ta",
    "plată primită",
    "a fost expediată",
    "a fost livrată",
    "coletul tău",
    "rambursare",
    // Hungarian
    "rendelésed",
    "rendelése",
    "rendelés visszaigazolás",
    "nyugta",
    "számla",
    "fizetésed",
    "fizetés beérkezett",
    "kézbesítve",
    "csomagod",
    "visszatérítés",
    // Greek
    "η παραγγελία σας",
    "επιβεβαίωση παραγγελίας",
    "απόδειξη",
    "τιμολόγιο",
    "η πληρωμή σας",
    "έχει αποσταλεί",
    "παραδόθηκε",
    "το δέμα σας",
    "επιστροφή χρημάτων",
    // Albanian
    "porosia juaj",
    "porosia u konfirmua",
    "faturë",
    "pagesa juaj",
    "pagesa u mor",
    "pakoja juaj",
    "rimbursim",
    // Japanese
    "ご注文",
    "注文確認",
    "注文を受け付け",
    "領収書",
    "請求書",
    "お支払い",
    "支払い完了",
    "発送しました",
    "発送のお知らせ",
    "配達完了",
    "お届け予定",
    "返金",
    // Chinese
    "您的订单",
    "你的订单",
    "订单确认",
    "订单已",
    "收据",
    "发票",
    "付款成功",
    "您的付款",
    "已发货",
    "已送达",
    "您的包裹",
    "退款",
    "您的訂單",
    "訂單確認",
    "訂單已",
    "收據",
    "發票",
    "已出貨",
    "已送達",
    // Korean
    "주문하신",
    "주문 확인",
    "주문이 완료",
    "영수증",
    "청구서",
    "결제 완료",
    "결제가 완료",
    "발송되었습니다",
    "배송 완료",
    "배송이 완료",
    "환불",
];

/// A statement about the account's own code, sign-in, booking, statement or message, by
/// language.
const NOTICES: &[&str] = &[
    // English
    "your statement",
    "statement is ready",
    "your bill",
    "verification code",
    "security code",
    "one time code",
    "login code",
    "sign in code",
    "your code",
    "password reset",
    "reset your password",
    "new sign in",
    "new login",
    "new device",
    "your booking",
    "booking confirmed",
    "booking confirmation",
    "your reservation",
    "reservation confirmed",
    "your itinerary",
    "boarding pass",
    "your ticket",
    "your tickets",
    "your voucher",
    "sent you a message",
    "you received a message",
    "new message from",
    "your appointment",
    "appointment confirmed",
    // Spanish
    "código de verificación",
    "código de seguridad",
    "tu código",
    "nuevo inicio de sesión",
    "tu reserva",
    "reserva confirmada",
    "tu billete",
    "tus entradas",
    "te ha enviado un mensaje",
    "tu cita",
    "estado de cuenta",
    // French
    "code de vérification",
    "code de sécurité",
    "votre code",
    "nouvelle connexion",
    "votre réservation",
    "réservation confirmée",
    "votre billet",
    "vos billets",
    "vous a envoyé un message",
    "votre rendez vous",
    "votre relevé",
    // German
    "bestätigungscode",
    "sicherheitscode",
    "ihr code",
    "dein code",
    "neue anmeldung",
    "ihre buchung",
    "deine buchung",
    "buchungsbestätigung",
    "ihr ticket",
    "dein ticket",
    "hat dir eine nachricht gesendet",
    "ihr termin",
    "kontoauszug",
    // Italian
    "codice di verifica",
    "codice di sicurezza",
    "il tuo codice",
    "nuovo accesso",
    "la tua prenotazione",
    "prenotazione confermata",
    "il tuo biglietto",
    "i tuoi biglietti",
    "ti ha inviato un messaggio",
    "estratto conto",
    // Portuguese
    "código de verificação",
    "código de segurança",
    "seu código",
    "novo login",
    "nova sessão",
    "sua reserva",
    "seu bilhete",
    "seu ingresso",
    "enviou uma mensagem",
    "extrato",
    // Dutch
    "verificatiecode",
    "beveiligingscode",
    "je code",
    "nieuwe aanmelding",
    "je boeking",
    "uw boeking",
    "boeking bevestigd",
    "je ticket",
    "heeft je een bericht gestuurd",
    "rekeningoverzicht",
    // Swedish
    "verifieringskod",
    "säkerhetskod",
    "din kod",
    "ny inloggning",
    "din bokning",
    "bokningsbekräftelse",
    "din biljett",
    "har skickat ett meddelande",
    "kontoutdrag",
    // Danish and Norwegian
    "bekræftelseskode",
    "bekreftelseskode",
    "sikkerhedskode",
    "sikkerhetskode",
    "din kode",
    "nyt login",
    "ny pålogging",
    "din booking",
    "din billet",
    "din billett",
    "har sendt dig en besked",
    "har sendt deg en melding",
    "kontoudtog",
    "kontoutskrift",
    // Finnish
    "vahvistuskoodi",
    "turvakoodi",
    "koodisi",
    "uusi kirjautuminen",
    "varauksesi",
    "varausvahvistus",
    "lippusi",
    "lähetti sinulle viestin",
    "tiliote",
    // Polish
    "kod weryfikacyjny",
    "kod bezpieczeństwa",
    "twój kod",
    "nowe logowanie",
    "twoja rezerwacja",
    "potwierdzenie rezerwacji",
    "twój bilet",
    "wysłał ci wiadomość",
    "wyciąg",
    // Czech
    "ověřovací kód",
    "bezpečnostní kód",
    "váš kód",
    "nové přihlášení",
    "vaše rezervace",
    "potvrzení rezervace",
    "vaše vstupenka",
    "vám poslal zprávu",
    "výpis",
    // Russian
    "код подтверждения",
    "код безопасности",
    "ваш код",
    "новый вход",
    "ваше бронирование",
    "бронирование подтверждено",
    "ваш билет",
    "отправил вам сообщение",
    "выписка",
    // Ukrainian
    "код підтвердження",
    "код безпеки",
    "новий вхід",
    "ваше бронювання",
    "ваш квиток",
    "надіслав вам повідомлення",
    "виписка",
    // Turkish
    "doğrulama kodu",
    "güvenlik kodu",
    "kodunuz",
    "yeni giriş",
    "rezervasyonunuz",
    "biletiniz",
    "size bir mesaj gönderdi",
    "hesap özeti",
    // Romanian
    "cod de verificare",
    "cod de securitate",
    "codul tău",
    "autentificare nouă",
    "rezervarea ta",
    "biletul tău",
    "ți a trimis un mesaj",
    "extras de cont",
    // Hungarian
    "ellenőrző kód",
    "biztonsági kód",
    "kódod",
    "új bejelentkezés",
    "foglalásod",
    "foglalás visszaigazolás",
    "jegyed",
    "üzenetet küldött",
    "számlakivonat",
    // Greek
    "κωδικός επαλήθευσης",
    "κωδικός ασφαλείας",
    "ο κωδικός σας",
    "νέα σύνδεση",
    "η κράτησή σας",
    "επιβεβαίωση κράτησης",
    "το εισιτήριό σας",
    "σας έστειλε μήνυμα",
    // Albanian
    "kodi i verifikimit",
    "kodi i sigurisë",
    "kodi juaj",
    "hyrje e re",
    "rezervimi juaj",
    "bileta juaj",
    "ju dërgoi një mesazh",
    // Japanese
    "確認コード",
    "認証コード",
    "セキュリティコード",
    "新しいログイン",
    "ご予約",
    "予約確認",
    "メッセージが届きました",
    "ご利用明細",
    // Chinese
    "验证码",
    "安全码",
    "新登录",
    "您的预订",
    "预订确认",
    "给你发了消息",
    "账单",
    "驗證碼",
    "安全碼",
    "新登入",
    "您的預訂",
    "預訂確認",
    "傳送了訊息",
    "帳單",
    // Korean
    "인증 코드",
    "인증번호",
    "보안 코드",
    "새 로그인",
    "예약 확인",
    "예약이 완료",
    "메시지를 보냈습니다",
    "명세서",
];

/// What says the mail sells, which no lift outweighs: a discount, a sale, something free,
/// an order still to come or left in a cart, a call to get or claim something.
const SELLS: &[&str] = &[
    "%",
    // English
    "off",
    "sale",
    "save",
    "savings",
    "deal",
    "deals",
    "discount",
    "coupon",
    "promo",
    "offer",
    "offers",
    "free",
    "win",
    "giveaway",
    "limited time",
    "today only",
    "next order",
    "first order",
    "complete your order",
    "finish your order",
    "cart",
    "get your",
    "sweepstakes",
    "enter to win",
    "newsletter",
    "digest",
    "sponsored",
    "grab your",
    "claim your",
    "redeem your",
    "unlock your",
    "book your",
    "order your",
    // Spanish, Portuguese
    "oferta",
    "ofertas",
    "rebaja",
    "rebajas",
    "descuento",
    "gratis",
    "próximo pedido",
    "primer pedido",
    "carrito",
    "desconto",
    "promoção",
    "grátis",
    "carrinho",
    // French
    "soldes",
    "réduction",
    "gratuit",
    "gratuite",
    "offre",
    "prochaine commande",
    "première commande",
    "panier",
    // German
    "rabatt",
    "angebot",
    "angebote",
    "kostenlos",
    "gutschein",
    "nächste bestellung",
    "warenkorb",
    // Italian
    "sconto",
    "offerta",
    "saldi",
    "prossimo ordine",
    "carrello",
    // Dutch
    "korting",
    "aanbieding",
    "uitverkoop",
    "volgende bestelling",
    "winkelwagen",
    // Swedish, Danish, Norwegian
    "erbjudande",
    "rea",
    "nästa beställning",
    "varukorg",
    "rabat",
    "tilbud",
    "udsalg",
    "salg",
    "kurv",
    "handlekurv",
    // Finnish
    "alennus",
    "tarjous",
    "ilmainen",
    "ale",
    "ostoskori",
    // Polish, Czech
    "rabat",
    "promocja",
    "zniżka",
    "za darmo",
    "koszyk",
    "sleva",
    "akce",
    "zdarma",
    "výprodej",
    "košík",
    // Russian, Ukrainian
    "скидка",
    "скидки",
    "акция",
    "бесплатно",
    "распродажа",
    "корзина",
    "знижка",
    "знижки",
    "акція",
    "безкоштовно",
    "розпродаж",
    "кошик",
    // Turkish, Romanian, Hungarian
    "indirim",
    "kampanya",
    "ücretsiz",
    "fırsat",
    "sepet",
    "reducere",
    "ofertă",
    "gratuit",
    "promoție",
    "coș",
    "kedvezmény",
    "akció",
    "ingyenes",
    "leárazás",
    "kosár",
    // Greek, Albanian
    "έκπτωση",
    "εκπτώσεις",
    "προσφορά",
    "δωρεάν",
    "καλάθι",
    "zbritje",
    "ofertë",
    "falas",
    "shportë",
    // Japanese, Chinese, Korean
    "セール",
    "割引",
    "無料",
    "クーポン",
    "キャンペーン",
    "カート",
    "优惠",
    "折扣",
    "促销",
    "免费",
    "特价",
    "购物车",
    "優惠",
    "促銷",
    "免費",
    "特價",
    "購物車",
    "할인",
    "특가",
    "무료",
    "쿠폰",
    "세일",
    "장바구니",
];

/// What a newsletter calls itself in its subject. Two of them are in `SELLS` too, as they
/// also say the mail is not about the account's own.
const LETTERS: &[&str] = &[
    "newsletter",
    "digest",
    "weekly",
    "roundup",
    "round up",
    "boletín",
    "boletim",
    "infolettre",
    "lettre d information",
    "nieuwsbrief",
    "nyhetsbrev",
    "nyhedsbrev",
    "uutiskirje",
    "biuletyn",
    "zpravodaj",
    "рассылка",
    "розсилка",
    "bülten",
    "buletin informativ",
    "hírlevél",
    "ενημερωτικό δελτίο",
    "ニュースレター",
    "メールマガジン",
    "メルマガ",
    "电子报",
    "電子報",
    "뉴스레터",
];

/// What says a payment or an order needs the account to do something: never put away with
/// the receipts (`about_order`).
const TROUBLE: &[&str] = &[
    // English
    "failed",
    "declined",
    "unsuccessful",
    "problem",
    "issue with",
    "overdue",
    "past due",
    "due",
    "action required",
    "action needed",
    "update your",
    "on hold",
    "canceled",
    "cancelled",
    "delayed",
    // Spanish, Portuguese
    "rechazado",
    "fallido",
    "vencida",
    "vencido",
    "problema",
    "recusado",
    "falhou",
    "cancelado",
    // French
    "refusé",
    "échoué",
    "impayée",
    "problème",
    "en retard",
    "annulée",
    // German
    "fehlgeschlagen",
    "abgelehnt",
    "überfällig",
    "mahnung",
    "zahlungserinnerung",
    "problem mit",
    "storniert",
    // Italian
    "rifiutato",
    "non riuscito",
    "scaduta",
    "annullato",
    // Dutch
    "mislukt",
    "geweigerd",
    "herinnering",
    "geannuleerd",
    // Swedish, Danish, Norwegian, Finnish
    "misslyckades",
    "påminnelse",
    "mislykkedes",
    "påmindelse",
    "mislyktes",
    "purring",
    "epäonnistui",
    "maksumuistutus",
    // Polish, Czech
    "nieudana",
    "odrzucona",
    "zaległa",
    "nezdařila",
    "zamítnuta",
    "po splatnosti",
    // Russian, Ukrainian
    "не прошел",
    "не прошёл",
    "отклонен",
    "отклонён",
    "просрочен",
    "не пройшов",
    "відхилено",
    "прострочен",
    // Turkish, Romanian, Hungarian
    "başarısız",
    "reddedildi",
    "gecikmiş",
    "eșuată",
    "respinsă",
    "restantă",
    "sikertelen",
    "elutasítva",
    "lejárt",
    // Greek, Albanian
    "απέτυχε",
    "απορρίφθηκε",
    "ληξιπρόθεσμο",
    "dështoi",
    "refuzua",
    // Japanese, Chinese, Korean
    "失敗",
    "お支払い期限",
    "未払い",
    "失败",
    "逾期",
    "被拒",
    "실패",
    "연체",
    "거절",
];

/// Whether `subject` says the mail is about something of the account's own (`ORDERS`,
/// `NOTICES`) and nothing in it sells (`SELLS`), and it is no reply or forward.
pub(super) fn about_own(subject: &str) -> bool {
    if answered(subject) {
        return false;
    }
    let text = words(subject);
    let has = |phrase: &&str| holds(&text, phrase);
    (ORDERS.iter().any(has) || NOTICES.iter().any(has)) && !SELLS.iter().any(has)
}

/// Whether `subject` says the mail is a receipt: about the account's own order, payment or
/// delivery (`ORDERS`), with no code, sign-in or booking in it (`NOTICES`) and nothing the
/// account has to see to (`TROUBLE`). Read of a system's mail to the account alone.
pub(super) fn about_order(subject: &str) -> bool {
    if answered(subject) {
        return false;
    }
    let text = words(subject);
    let has = |phrase: &&str| holds(&text, phrase);
    ORDERS.iter().any(has) && !NOTICES.iter().any(has) && !TROUBLE.iter().any(has)
}

/// Whether `subject` says something the account has to see to (`TROUBLE`).
pub(super) fn in_trouble(subject: &str) -> bool {
    let text = words(subject);
    TROUBLE.iter().any(|phrase| holds(&text, phrase))
}

/// Whether the subject of mail sent in bulk sells something (`SELLS`, or a percentage).
pub(super) fn sells(subject: &str) -> bool {
    let text = words(subject);
    subject.contains(['%', '％'])
        || SELLS
            .iter()
            .any(|phrase| !LETTERS.contains(phrase) && holds(&text, phrase))
}

/// Whether the subject of mail sent in bulk calls it a newsletter (`LETTERS`).
pub(super) fn letter(subject: &str) -> bool {
    let text = words(subject);
    LETTERS.iter().any(|phrase| holds(&text, phrase))
}

fn answered(subject: &str) -> bool {
    crate::composing::marked(subject, false) || crate::composing::marked(subject, true)
}

/// `text` in lower case, with every mark between words (but `%` and `#`) a space, and a
/// space at each end: a phrase is found as whole words (`holds`).
fn words(text: &str) -> String {
    let mut out = String::from(" ");
    for c in text.to_lowercase().chars() {
        if c.is_alphanumeric() || c == '%' || c == '#' {
            out.push(c);
        } else if !out.ends_with(' ') {
            out.push(' ');
        }
    }
    if !out.ends_with(' ') {
        out.push(' ');
    }
    out
}

/// Whether `phrase` is in `text` (`words`): as whole words, but in a script written without
/// spaces between words (Japanese, Chinese, Korean's endings), anywhere.
fn holds(text: &str, phrase: &str) -> bool {
    let phrase = words(phrase);
    let unspaced = phrase.chars().any(|c| {
        matches!(c as u32,
            0x3040..=0x30FF | 0x3400..=0x9FFF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF)
    });
    if unspaced {
        text.contains(phrase.trim())
    } else {
        text.contains(&phrase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_receipt_is_no_code_booking_or_payment_to_see_to() {
        for subject in [
            "Your order #1042 is confirmed",
            "Receipt from Paper Shop",
            "Your package has shipped",
            "Ihre Rechnung vom Mai",
            "Votre commande est en route",
            "ご注文ありがとうございます",
            "您的订单已发货",
        ] {
            assert!(about_order(subject), "{subject}");
        }
        for subject in [
            "Your verification code",
            "New sign-in to your account",
            "Your booking is confirmed",
            "Your order: your security code",
            "Your payment failed",
            "Your payment was declined",
            "Invoice 88 is overdue",
            "Mahnung: Rechnung 88",
            "Re: Your order #1042",
            "Lunch on Friday?",
        ] {
            assert!(!about_order(subject), "{subject}");
        }
    }

    #[test]
    fn an_offer_sells_and_a_newsletter_calls_itself_one() {
        for subject in [
            "20% off everything",
            "Last chance: free shipping",
            "Nur heute: Rabatt",
        ] {
            assert!(sells(subject), "{subject}");
            assert!(!letter(subject), "{subject}");
        }
        for subject in ["The Friday newsletter", "Your weekly digest", "Nyhetsbrev"] {
            assert!(letter(subject), "{subject}");
            assert!(!sells(subject), "{subject}");
        }
        assert!(!sells("What we read this month") && !letter("What we read this month"));
    }

    #[test]
    fn receipts_orders_and_codes_say_so_in_any_language() {
        for subject in [
            "Success, we got your order.",
            "Hi David, your voucher is ready when you are",
            "You received a message on KSL.com",
            "Your verification code is 728842",
            "Your order is now ready for pickup",
            "Receipt from Anthropic, PBC #2130-1995-3286",
            "Tu pedido ha sido enviado",
            "Votre commande a été expédiée",
            "Ihre Bestellung wurde versandt",
            "ご注文ありがとうございます",
            "您的订单已发货",
            "주문하신 상품이 발송되었습니다",
            "Ваш заказ отправлен",
        ] {
            assert!(about_own(subject), "{subject}");
        }
    }

    #[test]
    fn offers_and_bare_words_do_not() {
        for subject in [
            "Order now and get it by Friday",
            "20% off your next order",
            "Get free delivery on your order",
            "Complete your order before it's gone",
            "You left something in your cart",
            "Claim your voucher today",
            "David, get ready for tax season",
            "Doom for Disney",
            "Re: Invoice template question",
            "Fwd: your order",
            "Rebajas: 30% de descuento en tu pedido",
            "Ihre Bestellung: 10 € Rabatt",
            "ご注文で送料無料",
            "Your weekly update",
            "Your Daily Digest for Sat, 12/19 is ready to view",
            "Enter to win: your ticket to the finals",
        ] {
            assert!(!about_own(subject), "{subject}");
        }
    }

    #[test]
    fn a_phrase_is_whole_words() {
        // Not inside another word: "receipt" in "receiptless", "code" in "codebase".
        assert!(!about_own("Our officer's receiptless policy"));
        assert!(!about_own("Introducing our new codebase"));
    }
}
