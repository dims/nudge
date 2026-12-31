// SPDX-License-Identifier: Apache-2.0

//! The state of a login that is under way. It travels in a signed cookie, so the server
//! keeps nothing until GitHub has issued a token, and nobody can fill a table of logins.

use crate::github::base64;
use crate::sync::Locked;
use aws_lc_rs::hmac;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct LoginState {
    pub state: String,
    /// The PKCE secret.
    pub verifier: String,
    /// Where the browser goes after the login; a checked path on this server.
    pub next: String,
    /// Seconds since 1970 when the login started.
    pub issued: i64,
}

pub struct Signer {
    key: hmac::Key,
    used: Mutex<HashMap<String, Instant>>,
}

/// The state values of completed logins that are remembered at most.
const USED_CAP: usize = 20_000;

fn unbase64url(text: &str) -> Option<Vec<u8>> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.as_bytes().chunks(4) {
        if chunk.len() == 1 {
            return None;
        }
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= u32::from(value(*c)?) << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

impl Signer {
    pub fn new() -> Signer {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).expect("the operating system has no random numbers");
        Signer { key: hmac::Key::new(hmac::HMAC_SHA256, &key), used: Mutex::default() }
    }

    /// The cookie value for a login. `next` must not hold a line break.
    pub fn seal(&self, login: &LoginState) -> String {
        let payload = format!("1\n{}\n{}\n{}\n{}", login.issued, login.state, login.verifier, login.next);
        let tag = hmac::sign(&self.key, payload.as_bytes());
        format!("{}.{}", base64(payload.as_bytes(), true), base64(tag.as_ref(), true))
    }

    /// The login in a cookie that this server signed at most `max_age` seconds before `now`.
    /// The age is checked here, because a browser can keep a cookie past its lifetime.
    pub fn open(&self, cookie: &str, now: i64, max_age: i64) -> Option<LoginState> {
        let (payload, tag) = cookie.split_once('.')?;
        let (payload, tag) = (unbase64url(payload)?, unbase64url(tag)?);
        hmac::verify(&self.key, &payload, &tag).ok()?;
        let text = String::from_utf8(payload).ok()?;
        let mut parts = text.splitn(5, '\n');
        if parts.next()? != "1" {
            return None;
        }
        let issued: i64 = parts.next()?.parse().ok()?;
        let (state, verifier, next) = (parts.next()?, parts.next()?, parts.next()?);
        (issued <= now + 60 && now - issued <= max_age).then(|| LoginState {
            state: state.to_string(),
            verifier: verifier.to_string(),
            next: next.to_string(),
            issued,
        })
    }

    /// Whether a login with this state value was completed in the last `keep`.
    pub fn was_used(&self, state: &str, keep: Duration) -> bool {
        self.used.locked().get(state).is_some_and(|at| at.elapsed() < keep)
    }

    /// Remembers the state value of a completed login, so that a copied cookie cannot be
    /// used a second time. Only a login that GitHub accepted comes here.
    pub fn mark_used(&self, state: &str, keep: Duration) {
        let mut used = self.used.locked();
        used.retain(|_, at| at.elapsed() < keep);
        if used.len() < USED_CAP {
            used.insert(state.to_string(), Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(next: &str) -> LoginState {
        LoginState { state: "s".repeat(64), verifier: "v".repeat(43), next: next.to_string(), issued: 1_000_000 }
    }

    #[test]
    fn a_cookie_opens_only_with_its_signature_and_within_its_age() {
        let signer = Signer::new();
        let cookie = signer.seal(&login("/?q=is%3Aopen&sort=-score"));
        let opened = signer.open(&cookie, 1_000_300, 600).unwrap();
        assert_eq!((opened.state.len(), opened.verifier.len(), opened.next.as_str()), (64, 43, "/?q=is%3Aopen&sort=-score"));
        assert!(signer.open(&cookie, 1_000_601, 600).is_none(), "too old");
        assert!(signer.open(&cookie, 999_000, 600).is_none(), "from the future");
        assert!(Signer::new().open(&cookie, 1_000_300, 600).is_none(), "signed with another key");
        let (payload, tag) = cookie.split_once('.').unwrap();
        let other = signer.seal(&login("/evil"));
        let forged = format!("{}.{tag}", other.split_once('.').unwrap().0);
        assert!(signer.open(&forged, 1_000_300, 600).is_none(), "the signature of another payload");
        for broken in ["", ".", payload, "a.b", "!!.??", &format!("{payload}.")] {
            assert!(signer.open(broken, 1_000_300, 600).is_none(), "{broken}");
        }
    }

    #[test]
    fn a_long_address_still_fits_a_cookie() {
        let signer = Signer::new();
        let cookie = signer.seal(&login(&format!("/?q={}", "x".repeat(1990))));
        assert!(cookie.len() < 3600, "{}", cookie.len());
        assert_eq!(signer.open(&cookie, 1_000_000, 600).unwrap().next.len(), 1994);
    }

    #[test]
    fn a_completed_login_is_remembered_for_a_while() {
        let signer = Signer::new();
        assert!(!signer.was_used("abc", Duration::from_secs(600)));
        signer.mark_used("abc", Duration::from_secs(600));
        assert!(signer.was_used("abc", Duration::from_secs(600)));
        assert!(!signer.was_used("abc", Duration::ZERO), "forgotten after the time");
    }

    #[test]
    fn base64url_round_trip() {
        for plain in ["", "f", "fo", "foo", "foob", "fooba", "foobar", "\u{fb}\u{ff}~"] {
            assert_eq!(unbase64url(&base64(plain.as_bytes(), true)).unwrap(), plain.as_bytes());
        }
        assert!(unbase64url("a").is_none() && unbase64url("a+b/").is_none());
    }
}
