//! The requests a calendar's servers are asked with (CalDAV and calendars by link), for the
//! apps' calendar engine, which has no network of its own: any method, every status handed
//! back with its answer, and no redirect followed. HTTPS on the engine's own TLS settings,
//! as every other request. Blocking.

use std::io::Read as _;
use std::time::Duration;

use crate::http::{self, Agent, Error};

/// The most an answer may be: a first sync brings every event of a calendar at once.
const MOST_BYTES: u64 = 200 * 1024 * 1024;

/// What a server said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: u16,
    /// Those that are text, in the order they came.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Requests made from one share its connections.
pub struct Client(Agent);

impl Client {
    pub fn new() -> Self {
        let config = http::settings()
            .max_redirects(0)
            // PROPFIND, REPORT and MKCALENDAR.
            .allow_non_standard_methods(true)
            .user_agent(concat!("Mirador/", env!("CARGO_PKG_VERSION")))
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(Duration::from_secs(180)))
            .build();
        Client(http::build(config, None))
    }

    /// Asks, and brings the answer whatever its status. An error is no answer at all, in
    /// words without anything secret: they name neither the headers nor the body sent.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<Answer, String> {
        let request = headers
            .iter()
            .fold(self.0.request(method, url), |request, (name, value)| {
                request.set(name, value)
            });
        let answered = match body {
            Some(body) => request.send_bytes(body.as_bytes()),
            None => request.call(),
        };
        let response = match answered {
            Ok(response) | Err(Error::Status(_, response)) => response,
            Err(Error::Transport(error)) => return Err(error.to_string()),
        };
        let status = response.status();
        let headers = response.headers();
        let mut body = Vec::new();
        let read = response
            .into_reader()
            .take(MOST_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|e| e.to_string())?;
        if read as u64 > MOST_BYTES {
            return Err("the answer is too large".into());
        }
        Ok(Answer {
            status,
            headers,
            body,
        })
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fetching::serve::{Reply, Server};

    #[test]
    fn every_status_comes_back_with_its_answer() {
        let server = Server::start(&["cal.example.com"]);
        let client = Client::new();
        for status in [207, 301, 401, 412, 503] {
            server.reply("/dav/", Reply::status(status));
            let answer = client
                .send(
                    "PROPFIND",
                    "https://cal.example.com/dav/",
                    &[("Depth", "0")],
                    Some("<propfind/>"),
                )
                .unwrap();
            assert_eq!(answer.status, status);
        }
    }

    #[test]
    fn no_server_is_an_error_and_says_nothing_secret() {
        let client = Client::new();
        let headers = [("Authorization", "Basic c2VjcmV0")];
        let why = client
            .send("REPORT", "https://nowhere.example.com/", &headers, None)
            .unwrap_err();
        assert!(!why.contains("c2VjcmV0"), "{why}");
    }
}
