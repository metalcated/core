//! What this engine wrote before it had Mirador's name, which mail and files keep: drafts,
//! settings backups and links from then, when it was still
//! [Nimbra](https://github.com/nimbra-mail/core)'s, are read as its own. Nothing here is
//! written any more.

// nimbra:keep
/// The scheme of the links to an email (`links`).
pub(crate) const LINK_SCHEME: &str = "nimbra";
/// The class of the signature in a draft (`composing::split_signature`).
pub(crate) const SIGNATURE_CLASS: &str = "nimbra-signature";
/// How the block quoted under a draft starts (`composing::own_html`).
pub(crate) const QUOTE: &str = "class=\"nimbra-quote";
/// What the classes of a message we wrote start with (`signature::clean_message`).
pub(crate) const CLASS_PREFIX: &str = "nimbra-";
/// The header a draft notes its protection in (`protection::PROTECTION_HEADER`).
pub(crate) const PROTECTION_HEADER: &str = "X-Nimbra-Protection";
/// The header of a part whose content was left out (`mime::LEFT_OUT`).
pub(crate) const LEFT_OUT: &str = "X-Nimbra-Left-Out";
/// What a settings backup says it is (`backup::KIND`).
pub(crate) const BACKUP_KIND: &str = "nimbra-settings";
/// The attachment that is the whole message (`mail::ORIGINAL`).
const ORIGINAL: &str = "nimbra-original";
/// The end of a Message-ID made up for a message without one (`imap_mail`).
pub(crate) const MADE_UP_ID_END: &str = "@nimbra.invalid>";
/// How a signature pointed to a kept picture (`signature_pictures::SCHEME`).
const PICTURE_SCHEME: &str = "nimbra-sig:";
// nimbra:end

/// Whether `attachment_id` is the whole message (`mail::ORIGINAL`), kept under either name.
pub(crate) fn is_original(attachment_id: &str) -> bool {
    attachment_id == crate::mail::ORIGINAL || attachment_id == ORIGINAL
}

/// A settings file's bytes, or a backup's, with the pictures in its signatures pointed to
/// as they are now. The bytes themselves when there is nothing to change.
pub(crate) fn settings(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    match std::str::from_utf8(bytes) {
        Ok(text) if text.contains(PICTURE_SCHEME) => text
            .replace(PICTURE_SCHEME, crate::signature_pictures::SCHEME)
            .into_bytes()
            .into(),
        _ => bytes.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_draft_saved_under_the_old_name_opens_as_one_of_ours() {
        // nimbra:keep
        let own = "<div dir=\"ltr\"><div>Hi</div><br><div class=\"nimbra-signature\"><b>Ana</b></div></div>";
        let quoted = "<div>Yes</div><br><div class=\"nimbra-quote\">On Tue, Ben wrote:</div>";
        // nimbra:end
        let (written, signature) = crate::composing::split_signature(own);
        assert_eq!(signature.as_deref(), Some("<b>Ana</b>"));
        assert!(!written.contains("Ana"), "{written}");
        let (written, quote) = crate::composing::draft_parts(quoted).unwrap();
        assert_eq!(written, "<div>Yes</div>");
        assert!(quote.contains("On Tue"));
    }

    #[test]
    fn a_drafts_protection_is_read_from_the_old_header() {
        let raw = format!(
            "From: Ana <ana@example.com>\r\nSubject: Hi\r\n{PROTECTION_HEADER}: openpgp, sign\r\n\r\nHi\r\n"
        );
        let draft = crate::mime::draft(raw.as_bytes(), "1", "k", "t", &Default::default()).unwrap();
        assert!(draft.protection.sign && !draft.protection.encrypt);
        assert!(matches!(
            draft.protection.scheme,
            crate::protection::Scheme::OpenPgp
        ));
    }

    #[test]
    fn settings_and_backups_keep_the_pictures_in_their_signatures() {
        let id = "a".repeat(64);
        let html = format!("<img src=\\\"{PICTURE_SCHEME}{id}\\\">");
        let file = format!(r#"{{"signatures":[{{"id":"s","name":"Work","html":"{html}"}}]}}"#);
        let read = settings(file.as_bytes());
        let read = std::str::from_utf8(&read).unwrap();
        assert!(read.contains(&crate::signature_pictures::src(&id)));
        assert!(!read.contains(PICTURE_SCHEME));
        assert!(matches!(settings(b"{}"), std::borrow::Cow::Borrowed(_)));

        let backup = format!(r#"{{"kind":"{BACKUP_KIND}","format":1,"accounts":[]}}"#);
        assert!(crate::backup::Backup::read(backup.as_bytes()).is_ok());
    }

    #[test]
    fn an_old_link_still_names_its_email() {
        use crate::links::{Link, is_link, parse};
        for link in [
            format!("{LINK_SCHEME}://message/a@example.com"),
            format!("{LINK_SCHEME}:message/%3Ca@example.com%3E"),
        ] {
            assert!(is_link(&link));
            assert_eq!(parse(&link), Some(Link::Message("<a@example.com>".into())));
        }
        assert_eq!(
            crate::links::message_link("a@example.com").as_deref(),
            Some("mirador://message/%3Ca@example.com%3E")
        );
    }

    #[test]
    fn the_whole_message_is_known_by_either_name() {
        assert!(is_original(ORIGINAL) && is_original(crate::mail::ORIGINAL));
        assert!(!is_original("3"));
    }
}
