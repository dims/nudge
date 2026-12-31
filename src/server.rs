// SPDX-License-Identifier: Apache-2.0

//! The web server: the page, the search endpoint with its caches, and the GitHub login.

use crate::admit::{Admission, Asks, Decision, RULE_DENY, RULE_INVITE};
use crate::cache::{Cached, Details};
use crate::classify::{classify, Row, Who};
use crate::github::{self, base64, Access, Hit, Http, Pr, Token, DETAIL_BATCH};
use crate::limits::{Refused, Searches, TokenBudget};
use crate::owners::{Owners, Store};
use crate::state::{LoginState, Signer};
use crate::sync::Locked;
use crate::teams::Files;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, TrySendError};
use std::sync::{Arc, Condvar, Mutex, TryLockError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tiny_http::{Header, Method, Request, Response};

pub const DEFAULT_QUERY: &str = "is:open (review-requested:@me OR assignee:@me OR mentions:@me) -author:@me";
/// GitHub search returns at most this many results for one query.
const SEARCH_CAP: usize = 1000;
const FILES_CAP: usize = 500;
/// Base branches whose OWNERS files are loaded for one search.
const BRANCH_CAP: usize = 6;
/// Check runs do not change `updatedAt`, so details are refetched after this long anyway.
const DETAIL_TTL: Duration = Duration::from_secs(10 * 60);
const REFRESH_TTL: Duration = Duration::from_secs(60);
const TEAMS_TTL: Duration = Duration::from_secs(60 * 60);
/// A session ends this long after the login, also when it is in use.
const SESSION_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
const LOGIN_TTL: Duration = Duration::from_secs(10 * 60);
/// After a refresh or an admission check failed for a passing reason, the next try waits this long.
const RETRY_PAUSE: Duration = Duration::from_secs(30);
/// GitHub keeps ten tokens for one account, app and scope. The limit stays below that.
const SESSIONS_PER_ACCOUNT: usize = 5;
const SESSIONS_CAP: usize = 2000;
/// Threads that answer requests. tiny_http reads the requests on threads of its own.
const WORKERS: usize = 32;
/// Requests that may wait for a worker. Above it, nudge answers that it is busy.
const BACKLOG: usize = 64;
/// Workers that searches may hold, so that the page and the login always find a free one.
const SEARCH_WORKERS: usize = 24;
/// The longest address that a login returns to. The login cookie holds it and must stay small.
const NEXT_LIMIT: usize = 2000;
/// What the detail cache may hold for one account and in all, counted as the size of GitHub's answers.
const DETAIL_BUDGET_PER_ACCOUNT: usize = 32 << 20;
const DETAIL_BUDGET: usize = 256 << 20;
const TEAMS_CAP: usize = 2000;
/// What the kept file lists of large pull requests may hold in all, counted like the detail cache.
const BIG_FILES_BUDGET: usize = 64 << 20;
/// Search requests that one account may have under way: one that runs, two that wait for
/// a turn and one that joined a search which runs already.
const ASKING_PER_ACCOUNT: usize = 4;
const TOO_MANY: &str = "This account has searches waiting already. Let them finish first.";
/// A token that GitHub did not delete is tried again for this long. GitHub ends an access
/// token 8 hours after it was issued.
const LEFTOVER_FOR: Duration = Duration::from_secs(8 * 3600);
const LEFTOVER_CAP: usize = 1000;
/// An orderly stop takes at most this long.
const STOP_LIMIT: Duration = Duration::from_secs(60);
/// The page's script sets this header on its requests. A page of another site cannot set
/// it without a preflight request, which nudge does not answer.
const PAGE_HEADER: &str = "X-Nudge-Page";
const DENIED: &str = "This account cannot use this nudge.";

/// Set when the process is asked to stop.
pub static STOP: AtomicBool = AtomicBool::new(false);

const INDEX_HTML: &str = include_str!("../ui/index.html");
const APP_JS: &str = include_str!("../ui/app.js");
const STYLE_CSS: &str = include_str!("../ui/style.css");
const FAVICON: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16" fill="#333"/><path d="M4 12V4h2l4 5V4h2v8h-2L6 7v5z" fill="#fff"/></svg>"##;

pub struct OAuth {
    pub client_id: String,
    pub client_secret: String,
    pub scope: String,
}

pub struct Limits {
    /// Accounts that may search at once, and accounts that may wait for a turn.
    pub max_active: usize,
    pub max_waiting: usize,
    pub search_deadline: Duration,
    /// Token requests that go to GitHub in an hour, and the part of them that logins may use.
    pub token_requests: usize,
    pub login_requests: usize,
    /// A session ends after this long without a request.
    pub session_idle: Duration,
    /// A token is replaced this long before it expires, which should be longer than a search may take.
    pub refresh_ahead: Duration,
}

pub struct Config {
    pub repos: Vec<String>,
    pub user: String,
    /// Only `repos` may be searched: on an address that is not loopback, and with --require-login.
    pub locked: bool,
    pub public_repos: bool,
    /// Where browsers reach nudge: scheme, host and port, without a trailing slash.
    pub base_url: String,
    /// Only requests for the host of `base_url` are answered.
    pub strict_host: bool,
    pub cache_dir: PathBuf,
    pub oauth: Option<OAuth>,
    /// The operator's token, used for every visitor when there is no OAuth app.
    pub token: Option<String>,
    /// Whether the operator's token may read the name of a team, as far as its scopes say.
    pub token_reads_orgs: bool,
    pub ui_dir: Option<PathBuf>,
    pub admission: Admission,
    /// The public team files of an organization, for visitors whose token GitHub shows no team to.
    pub team_files: Option<Files>,
    pub limits: Limits,
    /// Unix sockets to remove at an orderly stop.
    pub sockets: Vec<PathBuf>,
}

struct Session {
    /// The numeric id of the GitHub account.
    id: u64,
    login: String,
    token: Token,
    refresh_token: Option<String>,
    token_expires: Option<Instant>,
    /// Whether the token may read the name of a team.
    read_org: Arc<AtomicBool>,
    expires: Instant,
    last_used: Instant,
    /// The rule that admitted the account, and until when the admission holds.
    rule: &'static str,
    admitted_until: Option<Instant>,
    /// No refresh and no admission check before this time, after one failed for a passing reason.
    retry_at: Instant,
    ended: bool,
}

/// A session in the table, with what the limit per account needs without the session's lock.
struct Held {
    id: u64,
    created: Instant,
    session: Arc<Mutex<Session>>,
}

/// What the file list of a pull request hangs on. GitHub does not give the merge base, so the
/// mark holds the head commit, the base commit GitHub stored and the tip of the base branch,
/// and with them the counts of files and lines.
type FilesMark = (String, String, String, [u64; 3]);

#[derive(Clone, Default)]
struct Progress {
    phase: &'static str,
    done: usize,
    total: usize,
}

type Report<'a> = &'a (dyn Fn(&'static str, usize, usize) + Sync);

/// Who is asking, and with which GitHub token.
struct Viewer {
    access: Access,
    /// The GitHub login behind the token; empty when the operator's token could not be asked.
    login: String,
    /// The numeric id of the account; zero for the operator's token.
    id: u64,
    /// Separates cached data and the limits of different accounts; empty for the operator's token.
    key: String,
    /// Whether the token may read the name of a team. A refusal by GitHub turns it off.
    read_org: Arc<AtomicBool>,
}

/// The team slugs of a user, or why they could not be read, and when that was learned.
type TeamsAnswer = (Instant, Result<Arc<HashSet<String>>, String>);

/// One search as the visitor asked for it.
struct Asked<'a> {
    repo: &'a str,
    user: &'a str,
    query: &'a str,
    refresh: bool,
}

/// How a search ended: the answer, or the status and the text of the failure.
type Outcome = Result<Arc<Value>, (u16, String)>;

/// The outcome of a search that identical searches wait for.
#[derive(Default)]
struct Shared {
    done: Mutex<Option<Outcome>>,
    cv: Condvar,
}

/// The questions of the admission rules, asked with the visitor's token.
struct Asker<'a> {
    http: &'a Http,
    who: Access,
}

impl Asks for Asker<'_> {
    fn membership(&self, org: &str) -> Result<(u16, String), github::Error> {
        self.http.get(&self.who, &format!("/user/memberships/orgs/{org}"))
    }

    fn public_member(&self, org: &str, login: &str) -> Result<(u16, String), github::Error> {
        self.http.get(&self.who, &format!("/orgs/{org}/public_members/{login}"))
    }

    fn member_file(&self, repo: &str, path: &str) -> Result<String, github::Error> {
        self.http.raw_file(&self.who, repo, path)
    }
}

pub struct App {
    cfg: Config,
    http: Http,
    owners: Store,
    details: Mutex<Details>,
    big_files: Mutex<HashMap<String, (FilesMark, github::Files)>>,
    teams: Mutex<HashMap<String, TeamsAnswer>>,
    progress: Mutex<HashMap<String, Progress>>,
    sessions: Mutex<HashMap<String, Held>>,
    signer: Signer,
    token_budget: TokenBudget,
    searches: Searches,
    shared: Mutex<HashMap<String, Arc<Shared>>>,
    /// Workers that are busy with a search.
    searching: AtomicUsize,
    /// The search requests under way for each account.
    asking: Mutex<HashMap<String, usize>>,
    /// Threads that hold a token which is in no session: a login under way, a session that
    /// ends, a deletion that is tried again. A stop waits for them.
    in_hand: AtomicUsize,
    /// Tokens that GitHub did not delete when it was asked to.
    leftover: Mutex<VecDeque<Leftover>>,
    operator: Option<Token>,
    operator_reads_orgs: Arc<AtomicBool>,
}

/// A token of an ended session that GitHub did not delete yet.
struct Leftover {
    id: u64,
    token: String,
    since: Instant,
    tries: u32,
    next: Instant,
}

/// Counts a search request of an account in for as long as the value lives.
struct Asking<'a>(&'a App, &'a str);

impl Drop for Asking<'_> {
    fn drop(&mut self) {
        let mut asking = self.0.asking.locked();
        if let Some(mine) = asking.get_mut(self.1) {
            *mine -= 1;
            if *mine == 0 {
                asking.remove(self.1);
            }
        }
    }
}

struct ApiError {
    status: u16,
    message: String,
}

impl ApiError {
    fn new(status: u16, message: impl Into<String>) -> ApiError {
        ApiError { status, message: short(&message.into()) }
    }
}

impl From<github::Error> for ApiError {
    fn from(e: github::Error) -> ApiError {
        let status = match e {
            github::Error::Unauthorized => 401,
            github::Error::Api(_) | github::Error::BadGrant(_) => 422,
            github::Error::RateLimited(_) => 429,
            github::Error::Deadline => 504,
            _ => 502,
        };
        ApiError::new(status, e.to_string())
    }
}

fn log(line: &str) {
    eprintln!("nudge: {line}");
}

/// A text for a visitor: one line of at most 300 characters.
fn short(text: &str) -> String {
    let line: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    match line.char_indices().nth(300) {
        Some((at, _)) => format!("{}…", &line[..at]),
        None => line,
    }
}

/// Counts a worker in for as long as the value lives.
struct Slot<'a>(&'a AtomicUsize);

impl<'a> Slot<'a> {
    fn take(counter: &'a AtomicUsize, limit: usize) -> Option<Slot<'a>> {
        let slot = Slot(counter);
        // The count goes down again when `slot` is dropped, also on the early return.
        (counter.fetch_add(1, Ordering::SeqCst) < limit).then_some(slot)
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Runs the handler of one request. A panic in it becomes status 500 for that request
/// and does not reach the thread, the counters or the other requests.
fn catching(route: impl FnOnce() -> Reply) -> Reply {
    catch_unwind(AssertUnwindSafe(route)).unwrap_or_else(|_| {
        log("error: a request failed unexpectedly, see the line above");
        Reply::text(500, "nudge hit an unexpected error")
    })
}

fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("the operating system has no random numbers");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() && hex(bytes[i + 1]).is_some() && hex(bytes[i + 2]).is_some() => {
                out.push((hex(bytes[i + 1]).unwrap() * 16 + hex(bytes[i + 2]).unwrap()) as u8);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_encode(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn parse_query(query: &str) -> HashMap<String, String> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| p.split_once('=').unwrap_or((p, "")))
        .map(|(k, v)| (percent_decode(k), percent_decode(v)))
        .collect()
}

pub fn valid_repo(repo: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.len() <= 100
            && p != "."
            && p != ".."
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    repo.split_once('/').is_some_and(|(owner, name)| part(owner) && part(name))
}

pub fn valid_login(login: &str) -> bool {
    !login.is_empty()
        && login.len() <= 39
        && !login.starts_with('-')
        && login.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The query sent to GitHub: the text of the box, scoped to one repository, with `@me`
/// standing for `user`. The text is otherwise GitHub's own search syntax, untouched.
pub fn build_query(repo: &str, user: &str, text: &str) -> Result<String, String> {
    let text = text.trim();
    if text.len() > 1000 {
        return Err("the query is longer than 1000 characters".into());
    }
    let chars: Vec<char> = text.chars().collect();
    let (mut out, mut word, mut depth, mut quoted) = (String::new(), String::new(), 0i32, false);
    let check = |word: &str| {
        let bare = word.trim_start_matches('-').to_lowercase();
        match ["repo:", "org:", "user:", "owner:"].iter().find(|scope| bare.starts_with(**scope)) {
            Some(_) => Err(format!("the repository field sets where nudge looks, so `{word}` cannot be part of the query")),
            None => Ok(()),
        }
    };
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            quoted = !quoted;
        }
        let ends_word = !quoted && (c.is_whitespace() || c == '(' || c == ')');
        if ends_word {
            check(&word)?;
            word.clear();
            depth += i32::from(c == '(') - i32::from(c == ')');
            if depth < 0 {
                return Err("the query has a `)` without a `(` before it".into());
            }
        } else {
            word.push(c);
        }
        let me = !quoted
            && c == '@'
            && chars.get(i + 1..i + 3).is_some_and(|m| m.iter().collect::<String>().eq_ignore_ascii_case("me"));
        if me && chars.get(i + 3).is_none_or(|n| n.is_whitespace() || *n == ')') {
            out.push_str(user);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    check(&word)?;
    if quoted {
        return Err("the query has a `\"` that is not closed".into());
    }
    if depth != 0 {
        // GitHub answers an unbalanced query with zero results and no error.
        return Err("the query has a `(` that is not closed".into());
    }
    Ok(if out.is_empty() { format!("repo:{repo} is:pr") } else { format!("repo:{repo} is:pr ({out})") })
}

/// `next` comes back from GitHub's redirect; only a path on this server is accepted. It
/// goes into a header and into the login cookie, so it is ASCII without blanks and short.
fn safe_next(next: &str) -> String {
    let ok = next.len() <= NEXT_LIMIT
        && next.starts_with('/')
        && !next.starts_with("//")
        && !next.contains('\\')
        && next.bytes().all(|b| (0x21..=0x7e).contains(&b));
    if ok {
        next.to_string()
    } else {
        "/".to_string()
    }
}

fn host_of(url_or_host: &str) -> &str {
    let rest = url_or_host.split_once("://").map_or(url_or_host, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(v6),
        None => authority.rsplit_once(':').map_or(authority, |(h, _)| h),
    }
}

/// Whether the host of an address or URL reaches only this machine. A name counts by what
/// it resolves to, and a name that does not resolve counts as reachable from outside.
pub fn is_loopback(addr: &str) -> bool {
    use std::net::ToSocketAddrs;
    (host_of(addr), 0).to_socket_addrs().is_ok_and(|found| {
        let ips: Vec<std::net::IpAddr> = found.map(|s| s.ip()).collect();
        !ips.is_empty() && ips.iter().all(|ip| ip.is_loopback())
    })
}

/// A header, or nothing when the value has a line break or text that is not ASCII. Such a
/// value must not get into a header, and it must not stop the request either.
fn header(name: &str, value: &str) -> Option<Header> {
    let fits = value.bytes().all(|b| (0x20..=0x7e).contains(&b));
    Header::from_bytes(name.as_bytes(), value.as_bytes()).ok().filter(|_| fits)
}

struct Reply {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    headers: Vec<Header>,
}

impl Reply {
    fn new(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Reply {
        Reply { status, content_type, body: body.into(), headers: Vec::new() }
    }

    fn json(status: u16, value: &Value) -> Reply {
        Reply::new(status, "application/json", value.to_string())
    }

    fn text(status: u16, message: &str) -> Reply {
        Reply::new(status, "text/plain; charset=utf-8", message)
    }

    fn redirect(to: &str) -> Reply {
        match header("Location", to) {
            Some(location) => {
                let mut reply = Reply::text(302, "");
                reply.headers.push(location);
                reply
            }
            None => Reply::text(400, "the address has characters that cannot be used here"),
        }
    }

    fn with(mut self, name: &str, value: &str) -> Reply {
        self.headers.extend(header(name, value));
        self
    }
}

impl App {
    pub fn new(cfg: Config, http: Http) -> App {
        App {
            owners: Store::new(cfg.cache_dir.clone()),
            details: Mutex::new(Details::new(DETAIL_BUDGET_PER_ACCOUNT, DETAIL_BUDGET)),
            big_files: Mutex::default(),
            teams: Mutex::default(),
            progress: Mutex::default(),
            sessions: Mutex::default(),
            signer: Signer::new(),
            token_budget: TokenBudget::new(cfg.limits.token_requests, cfg.limits.login_requests, Duration::from_secs(3600)),
            searches: Searches::new(cfg.limits.max_active, cfg.limits.max_waiting),
            shared: Mutex::default(),
            searching: AtomicUsize::new(0),
            asking: Mutex::default(),
            in_hand: AtomicUsize::new(0),
            leftover: Mutex::default(),
            operator: cfg.token.as_deref().map(Token::new),
            operator_reads_orgs: Arc::new(AtomicBool::new(cfg.token_reads_orgs)),
            cfg,
            http,
        }
    }

    fn https(&self) -> bool {
        self.cfg.base_url.starts_with("https://")
    }

    /// The names of the session cookie and of the login cookie. Over https they carry the
    /// `__Host-` prefix, which makes a browser refuse such a cookie from another host or path.
    fn sid_cookie(&self) -> &'static str {
        if self.https() {
            "__Host-nudge_sid"
        } else {
            "nudge_sid"
        }
    }

    fn login_cookie(&self) -> &'static str {
        if self.https() {
            "__Host-nudge_login"
        } else {
            "nudge_login"
        }
    }

    fn cookie(&self, name: &str, value: &str, max_age: u64) -> String {
        let secure = if self.https() { "; Secure" } else { "" };
        format!("{name}={value}; Max-Age={max_age}; Path=/; HttpOnly; SameSite=Lax{secure}")
    }

    /// Ends a session and deletes its token at GitHub. Forgetting the session alone would
    /// leave the token alive.
    fn end_session(&self, sid: &str, why: &'static str) {
        // Counted before the session leaves the table, so that a stop waits for the deletion.
        let _busy = Slot::take(&self.in_hand, usize::MAX);
        let held = self.sessions.locked().remove(sid);
        if let Some(held) = held {
            self.retire(&held, why);
        }
    }

    fn retire(&self, held: &Held, why: &'static str) {
        let token = {
            let mut s = held.session.locked();
            s.ended = true;
            s.token.get()
        };
        let deleted = self.delete_token(held.id, &token);
        log(&format!("session-end id={} why={why} token-deleted={deleted}", held.id));
    }

    /// Asks GitHub to delete a token. GitHub answers 204 for a token that worked until now
    /// and 404 for one that was gone already, and any other outcome leaves the token alive.
    fn ask_delete(&self, oauth: &OAuth, token: &str) -> (bool, String) {
        match self.http.revoke(&oauth.client_id, &oauth.client_secret, token) {
            Ok(status) => (matches!(status, 204 | 404), status.to_string()),
            Err(_) => (false, "failed".to_string()),
        }
    }

    /// Deletes a token at GitHub and returns what the log says about it. A token that
    /// GitHub did not delete is kept and tried again, because nothing else would end it.
    fn delete_token(&self, id: u64, token: &str) -> String {
        let Some(oauth) = &self.cfg.oauth else { return "-".to_string() };
        let (deleted, said) = self.ask_delete(oauth, token);
        if !deleted {
            let now = Instant::now();
            let mut leftover = self.leftover.locked();
            if leftover.len() >= LEFTOVER_CAP {
                leftover.pop_front();
                log("token-retry gave-up why=too-many");
            }
            leftover.push_back(Leftover { id, token: token.to_string(), since: now, tries: 0, next: now + self.sweep_every() });
        }
        said
    }

    /// Tries again to delete the tokens that GitHub did not delete, a few for each call.
    fn retry_leftover(&self) {
        let Some(oauth) = &self.cfg.oauth else { return };
        for _ in 0..4 {
            let _busy = Slot::take(&self.in_hand, usize::MAX);
            if STOP.load(Ordering::SeqCst) {
                return;
            }
            let now = Instant::now();
            let due = {
                let mut leftover = self.leftover.locked();
                leftover.iter().position(|left| left.next <= now).and_then(|at| leftover.remove(at))
            };
            let Some(mut left) = due else { return };
            let (deleted, said) = self.ask_delete(oauth, &left.token);
            left.tries += 1;
            if deleted {
                log(&format!("token-retry id={} token-deleted={said} tries={}", left.id, left.tries));
            } else if left.since.elapsed() >= LEFTOVER_FOR {
                log(&format!("token-retry id={} gave-up tries={}", left.id, left.tries));
            } else {
                // The pause doubles up to ten minutes.
                let pause = self.sweep_every() * 2u32.pow(left.tries.min(10));
                left.next = Instant::now() + pause.min(Duration::from_secs(600));
                self.leftover.locked().push_back(left);
            }
        }
    }

    /// How often the sessions are looked through.
    fn sweep_every(&self) -> Duration {
        (self.cfg.limits.session_idle / 4).clamp(Duration::from_millis(200), Duration::from_secs(30))
    }

    /// The session behind the request's cookie, with a token that still works and an
    /// admission that still holds.
    fn session(&self, oauth: &OAuth, cookies: &HashMap<String, String>) -> Result<Viewer, ApiError> {
        let need_login = || ApiError::new(401, "log in with GitHub first");
        let sid = cookies.get(self.sid_cookie()).ok_or_else(need_login)?;
        let session = self.sessions.locked().get(sid).map(|held| held.session.clone()).ok_or_else(need_login)?;
        let mut s = session.locked();
        let now = Instant::now();
        if s.ended {
            return Err(need_login());
        }
        if now >= s.expires || now.duration_since(s.last_used) >= self.cfg.limits.session_idle {
            drop(s);
            self.end_session(sid, "idle");
            return Err(need_login());
        }
        // A deny file that changed applies to the sessions that exist.
        if self.cfg.admission.denied(s.id) {
            let id = s.id;
            drop(s);
            log(&format!("refused route=session id={id} rule={RULE_DENY}"));
            self.end_session(sid, RULE_DENY);
            return Err(ApiError::new(403, DENIED));
        }
        if s.token_expires.is_some_and(|t| t < now + self.cfg.limits.refresh_ahead) && now >= s.retry_at {
            let renewed = match &s.refresh_token {
                // A refresh that the hourly cap holds back is tried again later.
                Some(refresh) if self.token_budget.take(true) => {
                    Some(self.http.refresh(&oauth.client_id, &oauth.client_secret, refresh))
                }
                _ => None,
            };
            match renewed {
                Some(Ok(grant)) => {
                    // The token from before the refresh is dropped at once.
                    s.token.set(grant.access_token);
                    s.refresh_token = grant.refresh_token;
                    s.token_expires = grant.expires_in.map(|secs| Instant::now() + Duration::from_secs(secs));
                    log(&format!("token-refresh id={} status=ok", s.id));
                    if !github::within(&grant.scope, &oauth.scope) {
                        let id = s.id;
                        drop(s);
                        log(&format!("refused route=session id={id} rule=scope"));
                        self.end_session(sid, "scope");
                        return Err(need_login());
                    }
                }
                Some(Err(github::Error::BadGrant(_))) => {
                    drop(s);
                    self.end_session(sid, "refresh-refused");
                    return Err(need_login());
                }
                // A failure that can pass does not end a session whose token is still good.
                other => {
                    let why = if other.is_some() { "failed" } else { "held-back" };
                    log(&format!("token-refresh id={} status={why}", s.id));
                    s.retry_at = now + RETRY_PAUSE;
                }
            }
        }
        if s.token_expires.is_some_and(|t| t <= Instant::now()) {
            if s.refresh_token.is_none() {
                drop(s);
                self.end_session(sid, "token-expired");
                return Err(need_login());
            }
            return Err(ApiError::new(503, "GitHub did not renew this login yet. Try again in a moment."));
        }
        let access =
            Access { token: s.token.clone(), account: s.id.to_string(), deadline: None, auth: false, usage: Arc::default() };
        let stale =
            s.admitted_until.is_some_and(|until| until <= now) || (s.rule == RULE_INVITE && !self.cfg.admission.invited(s.id));
        if stale {
            let unknown =
                || ApiError::new(503, "GitHub did not say whether this account may still use this nudge. Try again later.");
            if now < s.retry_at {
                return Err(unknown());
            }
            let asker =
                Asker { http: &self.http, who: Access { deadline: Access::auth("").deadline, auth: true, ..access.clone() } };
            match self.cfg.admission.decide(&asker, s.id, &s.login, s.read_org.load(Ordering::Relaxed)) {
                Decision::Admit { rule, until } => {
                    s.rule = rule;
                    s.admitted_until = until;
                }
                Decision::Refuse { rule, message } => {
                    let id = s.id;
                    drop(s);
                    log(&format!("refused route=session id={id} rule={rule}"));
                    self.end_session(sid, rule);
                    return Err(ApiError::new(403, message));
                }
                Decision::Unauthorized => {
                    drop(s);
                    self.end_session(sid, "token-rejected");
                    return Err(need_login());
                }
                // The admission ran out and is not extended without an answer.
                Decision::Later(_) => {
                    s.retry_at = now + RETRY_PAUSE;
                    return Err(unknown());
                }
            }
        }
        s.last_used = now;
        Ok(Viewer { access, login: s.login.clone(), id: s.id, key: s.id.to_string(), read_org: s.read_org.clone() })
    }

    fn viewer(&self, cookies: &HashMap<String, String>) -> Result<Viewer, ApiError> {
        match (&self.cfg.oauth, &self.operator) {
            (Some(oauth), _) => self.session(oauth, cookies),
            (None, Some(token)) => Ok(Viewer {
                access: Access {
                    token: token.clone(),
                    account: String::new(),
                    deadline: None,
                    auth: false,
                    usage: Arc::default(),
                },
                login: self.cfg.user.clone(),
                id: 0,
                key: String::new(),
                read_org: self.operator_reads_orgs.clone(),
            }),
            (None, None) => Err(ApiError::new(500, "nudge has no GitHub token")),
        }
    }

    fn repo_allowed(&self, who: &Access, repo: &str) -> Result<(), ApiError> {
        if !self.cfg.locked || self.cfg.repos.iter().any(|r| r.eq_ignore_ascii_case(repo)) {
            return Ok(());
        }
        // Asked every time: a repository that was public can be private by now.
        if self.cfg.public_repos && !self.http.repo_info(who, repo)?.is_private {
            return Ok(());
        }
        Err(ApiError::new(
            403,
            format!("this nudge serves only {}; its operator can start it with more --repo flags", self.cfg.repos.join(", ")),
        ))
    }

    fn teams_of(&self, viewer: &Viewer, who: &Access, org: &str, user: &str) -> Result<Arc<HashSet<String>>, String> {
        let key = format!("{}\n{org}\n{user}", viewer.key);
        if let Some((at, known)) = self.teams.locked().get(&key) {
            if at.elapsed() < TEAMS_TTL {
                return known.clone();
            }
        }
        let found = match self.http.teams(who, org, user) {
            Ok(slugs) => Ok(Arc::new(slugs.into_iter().collect())),
            // A repository of a person has no teams.
            Err(github::Error::Api(m)) if m.contains("Could not resolve to an Organization") => Ok(Arc::default()),
            Err(e) => Err(short(&format!("the teams of {user} in {org} could not be read, so requests through a team and CODEOWNERS teams are not matched ({e})"))),
        };
        let mut teams = self.teams.locked();
        if teams.len() >= TEAMS_CAP {
            teams.retain(|_, (at, _)| at.elapsed() < TEAMS_TTL);
        }
        if teams.len() >= TEAMS_CAP {
            teams.clear();
        }
        teams.insert(key, (Instant::now(), found.clone()));
        found
    }

    /// The teams of the searched user from the team files of the repository's organization.
    /// `None` when there are no such files, or when the token can ask GitHub for teams.
    fn file_teams(&self, viewer: &Viewer, who: &Access, asked: &Asked) -> Option<Result<Arc<HashSet<String>>, String>> {
        let org = asked.repo.split('/').next().unwrap_or("");
        let files = self.cfg.team_files.as_ref().filter(|f| f.org().eq_ignore_ascii_case(org))?;
        if viewer.read_org.load(Ordering::Relaxed) {
            return None;
        }
        Some(files.of(asked.user, who.deadline, &|repo, dir| self.http.yaml_files(who, repo, dir)))
    }

    /// Fills in the teams behind the reviewers that GitHub's GraphQL answer did not show.
    /// An error is one that the rest of the search would meet too.
    fn show_teams(&self, who: &Access, repo: &str, pr: &mut Pr) -> Result<(), github::Error> {
        let Some(requests) = pr.review_requests.as_mut() else { return Ok(()) };
        if requests.nodes.iter().all(|r| r.requested_reviewer.is_some()) {
            return Ok(());
        }
        let mut slugs = match self.http.requested_teams(who, repo, pr.number) {
            Ok(slugs) => slugs.into_iter().map(|slug| Some(github::Party { login: None, slug: Some(slug) })),
            Err(e @ (github::Error::Unauthorized | github::Error::Deadline)) => return Err(e),
            // Without an answer the reviewers stay hidden, and the note counts them.
            Err(_) => return Ok(()),
        };
        for request in requests.nodes.iter_mut().filter(|r| r.requested_reviewer.is_none()) {
            let Some(team) = slugs.next() else { break };
            request.requested_reviewer = team;
        }
        // GraphQL was asked for the first requests only, so a team can be past them.
        requests.nodes.extend(slugs.map(|team| github::ReviewRequest { requested_reviewer: team }));
        Ok(())
    }

    /// Details for every hit, from the cache where the pull request has not changed.
    fn load_details(
        &self,
        viewer: &Viewer,
        who: &Access,
        asked: &Asked,
        hits: &[Hit],
        report: Report,
        warnings: &mut Vec<String>,
    ) -> Result<(Vec<Arc<Pr>>, usize, u64), ApiError> {
        let user = asked.user;
        let max_age = if asked.refresh { REFRESH_TTL } else { DETAIL_TTL };
        let key = |id: &str| format!("{}\n{user}\n{id}", viewer.key);
        let mut found: HashMap<&str, Arc<Pr>> = HashMap::new();
        let mut oldest = Duration::ZERO;
        let mut missing: Vec<&Hit> = Vec::new();
        {
            let cache = self.details.locked();
            for hit in hits {
                match cache.get(&key(&hit.id)) {
                    Some(c) if c.updated_at == hit.updated_at && c.fetched.elapsed() < max_age => {
                        oldest = oldest.max(c.fetched.elapsed());
                        found.insert(&hit.id, c.pr.clone());
                    }
                    _ => missing.push(hit),
                }
            }
        }
        let batches: Vec<&[&Hit]> = missing.chunks(DETAIL_BATCH).collect();
        let (next, done) = (AtomicUsize::new(0), AtomicUsize::new(0));
        let fetched: Mutex<Vec<Pr>> = Mutex::default();
        let failure: Mutex<Option<github::Error>> = Mutex::default();
        let fetch = |ids: &[String]| {
            let teams = viewer.read_org.load(Ordering::Relaxed);
            match self.http.details(who, ids, user, teams) {
                // The token cannot read the name of a team after all, and the query without it works.
                Err(e) if teams && github::team_name_refused(&e) => {
                    viewer.read_org.store(false, Ordering::Relaxed);
                    self.http.details(who, ids, user, false)
                }
                other => other,
            }
        };
        // A hidden reviewer is a team, which concerns only a user who is in a team.
        let in_a_team =
            !missing.is_empty() && self.file_teams(viewer, who, asked).is_some_and(|t| t.is_ok_and(|t| !t.is_empty()));
        report("loading pull requests", 0, missing.len());
        std::thread::scope(|scope| {
            for _ in 0..batches.len().min(4) {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    // After a failure that the next batch would meet too, the rest is not asked for.
                    let stop = matches!(
                        *failure.locked(),
                        Some(github::Error::Unauthorized | github::Error::Deadline | github::Error::RateLimited(_))
                    );
                    if i >= batches.len() || stop {
                        return;
                    }
                    let ids: Vec<String> = batches[i].iter().map(|h| h.id.clone()).collect();
                    match fetch(&ids) {
                        Ok(mut prs) => {
                            for pr in &mut prs {
                                // The weight was taken from GitHub's answer, which held the first 100 files.
                                let before = pr.files.as_ref().map_or(0, github::Files::weight);
                                self.more_files(viewer, who, pr);
                                pr.weight += pr.files.as_ref().map_or(0, github::Files::weight).saturating_sub(before);
                                if in_a_team {
                                    if let Err(e) = self.show_teams(who, asked.repo, pr) {
                                        *failure.locked() = Some(e);
                                    }
                                }
                            }
                            fetched.locked().extend(prs);
                        }
                        Err(e) => *failure.locked() = Some(e),
                    }
                    report("loading pull requests", done.fetch_add(ids.len(), Ordering::SeqCst) + ids.len(), missing.len());
                });
            }
        });
        let fetched = fetched.into_inner().unwrap_or_else(|p| p.into_inner());
        let fresh = fetched.len();
        if let Some(e) = failure.into_inner().unwrap_or_else(|p| p.into_inner()) {
            if fresh == 0 || matches!(e, github::Error::Unauthorized | github::Error::Deadline) {
                return Err(e.into());
            }
            warnings.push(short(&format!("{} pull requests could not be loaded: {e}", missing.len() - fresh)));
        } else if fresh < missing.len() {
            warnings.push(format!(
                "{} pull requests are missing from the list, because GitHub's answer for them could not be read",
                missing.len() - fresh
            ));
        }
        let fetched: Vec<Arc<Pr>> = fetched.into_iter().map(Arc::new).collect();
        let mut cache = self.details.locked();
        for pr in &fetched {
            let cached = Cached { updated_at: pr.updated_at.clone(), fetched: Instant::now(), pr: pr.clone() };
            cache.insert(&viewer.key, key(&pr.id), cached);
        }
        drop(cache);
        for pr in &fetched {
            found.insert(&pr.id, pr.clone());
        }
        Ok((hits.iter().filter_map(|h| found.get(h.id.as_str()).cloned()).collect(), fresh, oldest.as_secs()))
    }

    /// GitHub lists 100 changed files per call; a large pull request needs more calls.
    /// Each of them costs a GraphQL point, so the whole list is kept for as long as its mark holds.
    fn more_files(&self, viewer: &Viewer, who: &Access, pr: &mut Pr) {
        let key = format!("{}\n{}", viewer.key, pr.id);
        let base_tip = pr.base_ref.as_ref().and_then(|r| r.target.as_ref()).map(|t| t.oid.clone()).unwrap_or_default();
        let mark: FilesMark =
            (pr.head_ref_oid.clone(), pr.base_ref_oid.clone(), base_tip, [pr.changed_files, pr.additions, pr.deletions]);
        let Some(files) = pr.files.as_mut() else { return };
        if !files.page_info.has_next_page {
            return;
        }
        if let Some((_, kept)) = self.big_files.locked().get(&key).filter(|(m, _)| *m == mark) {
            *files = kept.clone();
            return;
        }
        while files.page_info.has_next_page && files.nodes.len() < FILES_CAP {
            let Some(cursor) = files.page_info.end_cursor.clone() else { return };
            let Ok(page) = self.http.more_files(who, &pr.id, &cursor) else { return };
            files.nodes.extend(page.nodes);
            files.page_info = page.page_info;
        }
        if !mark.0.is_empty() && !mark.2.is_empty() {
            let mut kept = self.big_files.locked();
            if kept.len() >= 500 || kept.values().map(|(_, files)| files.weight()).sum::<usize>() >= BIG_FILES_BUDGET {
                kept.clear();
            }
            kept.insert(key, (mark, files.clone()));
        }
    }

    fn search(&self, viewer: &Viewer, params: &HashMap<String, String>) -> Result<Arc<Value>, ApiError> {
        let started = Instant::now();
        let who =
            Access { deadline: Some(started + self.cfg.limits.search_deadline), usage: Arc::default(), ..viewer.access.clone() };
        let param = |name: &str| params.get(name).map(|v| v.trim()).filter(|v| !v.is_empty());
        let repo = param("repo").unwrap_or(&self.cfg.repos[0]);
        if !valid_repo(repo) {
            return Err(ApiError::new(400, "the repository must look like owner/name"));
        }
        self.repo_allowed(&who, repo)?;
        let user = param("user").unwrap_or(if viewer.login.is_empty() { &self.cfg.user } else { &viewer.login }).to_lowercase();
        if !valid_login(&user) {
            return Err(ApiError::new(400, "the user must be a GitHub login"));
        }
        let query =
            build_query(repo, &user, params.get("q").map_or(DEFAULT_QUERY, |q| q.as_str())).map_err(|m| ApiError::new(400, m))?;

        let progress_key = param("rid")
            .filter(|r| r.len() <= 32 && r.bytes().all(|b| b.is_ascii_alphanumeric()))
            .map(|r| format!("{}\n{r}", viewer.key));
        let report = |phase: &'static str, done: usize, total: usize| {
            if let Some(key) = &progress_key {
                self.progress.locked().insert(key.clone(), Progress { phase, done, total });
            }
        };
        struct Forget<'a>(&'a App, Option<String>);
        impl Drop for Forget<'_> {
            fn drop(&mut self) {
                if let Some(key) = &self.1 {
                    self.0.progress.locked().remove(key);
                }
            }
        }
        let _forget = Forget(self, progress_key.clone());

        let asked = Asked { repo, user: &user, query: &query, refresh: param("refresh").is_some() };
        let outcome = if self.cfg.oauth.is_some() {
            self.queued(viewer, &who, &asked, &report)
        } else {
            self.run_search(viewer, &who, &asked, &report).map(Arc::new)
        };
        // One line for a search: who, where, how it ended and what it cost. Never the query text.
        let count = |name: &str| outcome.as_ref().map_or(0, |v| v[name].as_u64().unwrap_or(0));
        log(&format!(
            "search route=/api/search id={} repo={repo} status={} prs={} requests={} points={} ms={} teams={} hidden={} resolved={}",
            viewer.id,
            outcome.as_ref().map_or_else(|e| e.status, |_| 200),
            outcome.as_ref().map_or(0, |v| v["rows"].as_array().map_or(0, Vec::len)),
            who.usage.requests.load(Ordering::Relaxed),
            who.usage.points.load(Ordering::Relaxed),
            started.elapsed().as_millis(),
            count("teams"),
            count("hidden"),
            count("resolved"),
        ));
        outcome
    }

    /// A search of a logged-in account: an identical search that runs already is joined,
    /// and any other search waits for the account's turn.
    fn queued(&self, viewer: &Viewer, who: &Access, asked: &Asked, report: Report) -> Result<Arc<Value>, ApiError> {
        let deadline = who.deadline.unwrap_or_else(Instant::now);
        // A search that joins another holds a worker too, so the account's requests are
        // counted here and not only where they wait for a turn.
        let _mine = {
            let mut asking = self.asking.locked();
            let mine = asking.entry(viewer.key.clone()).or_default();
            if *mine >= ASKING_PER_ACCOUNT {
                return Err(ApiError::new(429, TOO_MANY));
            }
            *mine += 1;
            Asking(self, &viewer.key)
        };
        let key = format!("{}\n{}\n{}\n{}\n{}", viewer.key, asked.repo, asked.user, asked.query, asked.refresh);
        let (shared, first) = {
            let mut all = self.shared.locked();
            match all.get(&key) {
                Some(shared) => (shared.clone(), false),
                None => {
                    let shared = Arc::new(Shared::default());
                    all.insert(key.clone(), shared.clone());
                    (shared, true)
                }
            }
        };
        if !first {
            report("waiting for the same search in another tab", 0, 0);
            let mut done = shared.done.locked();
            loop {
                if let Some(result) = done.as_ref() {
                    return result.clone().map_err(|(status, message)| ApiError::new(status, message));
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(github::Error::Deadline.into());
                }
                done = shared.cv.wait_timeout(done, left).unwrap_or_else(|p| p.into_inner()).0;
            }
        }
        // Tells the searches that joined how this one ended, also when it ends in a panic.
        struct Finish<'a> {
            app: &'a App,
            key: String,
            shared: Arc<Shared>,
            result: Option<Outcome>,
        }
        impl Drop for Finish<'_> {
            fn drop(&mut self) {
                self.app.shared.locked().remove(&self.key);
                let result = self.result.take().unwrap_or_else(|| Err((500, "the search failed".to_string())));
                *self.shared.done.locked() = Some(result);
                self.shared.cv.notify_all();
            }
        }
        let mut finish = Finish { app: self, key, shared, result: None };
        let result = self.in_turn(viewer, who, asked, report, deadline);
        finish.result = Some(result.as_ref().map(Arc::clone).map_err(|e| (e.status, e.message.clone())));
        result
    }

    fn in_turn(
        &self,
        viewer: &Viewer,
        who: &Access,
        asked: &Asked,
        report: Report,
        deadline: Instant,
    ) -> Result<Arc<Value>, ApiError> {
        let told = |place: usize, waiting: usize| report("waiting for a turn, place", place, waiting);
        let _turn = self.searches.enter(&viewer.key, deadline, &told).map_err(|refused| match refused {
            Refused::Busy => {
                ApiError::new(503, "nudge is busy, and too many accounts wait for a turn already. Try again in a minute.")
            }
            Refused::TooMany => ApiError::new(429, TOO_MANY),
            Refused::Late => ApiError::new(504, "The search waited too long for its turn. Try again in a minute."),
        })?;
        // A deny file that changed while the search waited applies before the search runs.
        if self.cfg.admission.denied(viewer.id) {
            return Err(ApiError::new(403, DENIED));
        }
        self.run_search(viewer, who, asked, report).map(Arc::new)
    }

    fn run_search(&self, viewer: &Viewer, who: &Access, asked: &Asked, report: Report) -> Result<Value, ApiError> {
        let Asked { repo, user, query, .. } = *asked;
        let started = Instant::now();
        report("searching GitHub", 0, 0);
        let found = self.http.search(who, query, repo, SEARCH_CAP)?;
        let mut warnings: Vec<String> = Vec::new();
        let mut mentioned: HashSet<String> = HashSet::new();
        if !found.hits.is_empty() {
            // The whole thread is searched for a mention; the details read only its last comments.
            match self.http.search(who, &format!("{query} mentions:{user}"), repo, SEARCH_CAP) {
                Ok(m) => mentioned.extend(m.hits.into_iter().map(|h| h.id)),
                Err(e) => warnings.push(short(&format!("mentions could not be searched: {e}"))),
            }
        }
        // Read before the details, so that the note can give the reason of a read that failed.
        let from_files = if found.hits.is_empty() { None } else { self.file_teams(viewer, who, asked) };
        let (prs, fresh, oldest_secs) = self.load_details(viewer, who, asked, &found.hits, report, &mut warnings)?;

        let org = repo.split('/').next().unwrap_or("").to_lowercase();
        let reviewers = || prs.iter().filter_map(|pr| pr.review_requests.as_ref()).flat_map(|r| r.nodes.iter());
        let hidden = reviewers().filter(|r| r.requested_reviewer.is_none()).count();
        // Without read:org GraphQL names no team, so every team in the details came from show_teams.
        let named = || reviewers().filter(|r| r.requested_reviewer.as_ref().is_some_and(|p| p.slug.is_some())).count();
        let resolved = if from_files.is_some() { named() } else { 0 };
        let teams = if prs.is_empty() {
            Arc::default()
        } else if let Some(read) = from_files {
            match read {
                Ok(teams) => {
                    if hidden > 0 && !teams.is_empty() {
                        warnings.push(format!(
                            "{hidden} review requests in this list have a reviewer that GitHub does not show, so a request to a team of {user} can be missing."
                        ));
                    }
                    teams
                }
                Err(e) => {
                    warnings.push(short(&format!(
                        "Review requests to a team are not matched, because the team files of {org} could not be read ({e})"
                    )));
                    Arc::default()
                }
            }
        } else if !viewer.read_org.load(Ordering::Relaxed) {
            // A visitor cannot change the scope of the login, and the operator can change the token.
            let remedy = if viewer.id == 0 {
                "The token of this nudge needs the read:org scope for them."
            } else {
                "This nudge's login does not ask GitHub for your teams, so there is nothing to change on your side."
            };
            warnings.push(format!(
                "Review requests to a team are not matched, and {hidden} review requests in this list have a reviewer that GitHub does not show. {remedy}"
            ));
            Arc::default()
        } else {
            self.teams_of(viewer, who, &org, user).unwrap_or_else(|warning| {
                warnings.push(warning);
                Arc::default()
            })
        };

        // Prow and GitHub read owners files from the base branch of a pull request.
        let mut branch_count: HashMap<&str, usize> = HashMap::new();
        for pr in &prs {
            *branch_count.entry(pr.base_ref_name.as_str()).or_default() += 1;
        }
        let mut branches: Vec<(&str, usize)> = branch_count.into_iter().collect();
        branches.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        let mut owners: HashMap<&str, Arc<Owners>> = HashMap::new();
        for (branch, _) in branches.iter().take(BRANCH_CAP) {
            let told = |done: usize, total: usize| report("reading OWNERS files", done, total);
            match self.owners.get(&self.http, who, repo, branch, &told) {
                Ok((o, note)) => {
                    warnings.extend(note);
                    owners.insert(branch, o);
                }
                Err(github::Error::Deadline) => return Err(github::Error::Deadline.into()),
                Err(e) => warnings.push(short(&format!(
                    "the OWNERS files of branch {branch} could not be read, so owner roles are missing there ({e})"
                ))),
            }
        }
        if branches.len() > BRANCH_CAP {
            let skipped: usize = branches[BRANCH_CAP..].iter().map(|(_, n)| n).sum();
            warnings
                .push(format!("{skipped} pull requests target less common branches; owner roles were not worked out for them"));
        }
        let none = Arc::new(Owners::default());
        let now = now_epoch();
        let who_is = Who::new(user, &org, &teams, now);
        let rows: Vec<Row> = prs
            .iter()
            .map(|pr| classify(pr, &who_is, owners.get(pr.base_ref_name.as_str()).unwrap_or(&none), mentioned.contains(&pr.id)))
            .collect();
        let main = branches.first().and_then(|(b, _)| owners.get(b));
        Ok(json!({
            "repo": repo,
            "user": user,
            "query": query,
            "total": found.total,
            "capped": found.total as usize > found.hits.len(),
            "rows": rows,
            "took_ms": started.elapsed().as_millis() as u64,
            "fetched": fresh,
            "oldest_secs": oldest_secs,
            "rate": found.rate,
            "owners": { "kind": main.map_or("none", |o| o.kind()), "files": main.map_or(0, |o| o.owners_files), "unparsed": main.map_or(0, |o| o.unparsed) },
            "teams": teams.len(),
            // Reviewers that GitHub's GraphQL answer did not show, and those of them that were found.
            "hidden": hidden + resolved,
            "resolved": resolved,
            "warnings": warnings,
            "now": now,
        }))
    }

    fn login(&self, path_and_query: &str, params: &HashMap<String, String>, host: &str) -> Reply {
        let Some(oauth) = &self.cfg.oauth else { return Reply::text(404, "this nudge has no GitHub login") };
        // The login cookie and the callback must be on the same host.
        if !host.eq_ignore_ascii_case(self.cfg.base_url.split_once("://").map_or("", |(_, h)| h)) {
            return Reply::redirect(&format!("{}{path_and_query}", self.cfg.base_url));
        }
        let state = random_hex(32);
        let mut secret = [0u8; 32];
        getrandom::fill(&mut secret).expect("the operating system has no random numbers");
        let verifier = base64(&secret, true);
        let challenge = base64(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, verifier.as_bytes()).as_ref(), true);
        let next = safe_next(params.get("next").map_or("/", |n| n.as_str()));
        // Nothing is kept on the server until GitHub has issued a token: the login travels
        // in a cookie that only this server can have signed.
        let sealed = self.signer.seal(&LoginState { state: state.clone(), verifier, next, issued: now_epoch() });
        let scope = if oauth.scope.is_empty() { String::new() } else { format!("&scope={}", percent_encode(&oauth.scope)) };
        let to = format!(
            "{}/login/oauth/authorize?client_id={}&redirect_uri={}{scope}&state={state}&code_challenge={challenge}&code_challenge_method=S256",
            self.http.web(),
            percent_encode(&oauth.client_id),
            percent_encode(&format!("{}/auth/callback", self.cfg.base_url)),
        );
        Reply::redirect(&to).with("Set-Cookie", &self.cookie(self.login_cookie(), &sealed, LOGIN_TTL.as_secs()))
    }

    fn callback(&self, params: &HashMap<String, String>, cookies: &HashMap<String, String>) -> Reply {
        let started = Instant::now();
        let Some(oauth) = &self.cfg.oauth else { return Reply::text(404, "this nudge has no GitHub login") };
        let again = format!("Start again at {}/", self.cfg.base_url);
        let clear = self.cookie(self.login_cookie(), "", 0);
        let fail = |status: u16, text: &str| Reply::text(status, &format!("{} {again}", short(text))).with("Set-Cookie", &clear);
        if let Some(error) = params.get("error") {
            // The text comes from the address, so only a code of GitHub's own shape is shown.
            let code: String = error.chars().filter(|c| c.is_ascii_lowercase() || *c == '_').take(40).collect();
            return fail(
                400,
                &match code.as_str() {
                    "access_denied" => {
                        "The GitHub login did not go through, because the access was denied at GitHub.".to_string()
                    }
                    _ => format!("The GitHub login did not go through (GitHub's reason: {code})."),
                },
            );
        }
        let (Some(code), Some(state)) = (params.get("code"), params.get("state")) else {
            return fail(400, "The login answer from GitHub is incomplete.");
        };
        // The state must be the one in this browser's signed cookie, which is at most 10 minutes old.
        let pending = cookies
            .get(self.login_cookie())
            .and_then(|sealed| self.signer.open(sealed, now_epoch(), LOGIN_TTL.as_secs() as i64))
            .filter(|login| login.state == *state);
        let Some(pending) = pending else {
            return fail(400, "This login was not started from this browser, or it took longer than 10 minutes.");
        };
        if self.signer.was_used(state, LOGIN_TTL) {
            return fail(400, "This login was completed already.");
        }
        // Every callback makes nudge ask GitHub for a token, and anyone can send callbacks.
        if !self.token_budget.take(false) {
            log("refused route=/auth/callback rule=token-cap");
            return fail(503, "Too many logins are under way. Try again in a few minutes.");
        }
        // Counted from before the token exists. A stop waits until the token is in a session
        // or deleted, and a login that arrives after the stop began asks for no token.
        let _busy = Slot::take(&self.in_hand, usize::MAX);
        if STOP.load(Ordering::SeqCst) {
            return fail(503, "nudge is stopping.");
        }
        let redirect_uri = format!("{}/auth/callback", self.cfg.base_url);
        let grant = match self.http.exchange_code(&oauth.client_id, &oauth.client_secret, code, &redirect_uri, &pending.verifier)
        {
            Ok(grant) => grant,
            Err(e) => return fail(502, &format!("The login could not be completed: {e}.")),
        };
        self.signer.mark_used(state, LOGIN_TTL);
        // From here on a token exists at GitHub. Every way out that makes no session deletes it.
        let discard = |id: u64| {
            self.delete_token(id, &grant.access_token);
        };
        if !github::within(&grant.scope, &oauth.scope) {
            discard(0);
            log("refused route=/auth/callback rule=scope");
            return fail(
                403,
                &format!(
                    "GitHub gave this login more access than nudge asks for. Remove nudge at {} first.",
                    self.revoke_url(oauth)
                ),
            );
        }
        let who = Access::auth(&grant.access_token);
        let (login, id) = match self.http.account(&who) {
            Ok(account) => account,
            Err(e) => {
                discard(0);
                return fail(502, &format!("The login could not be completed: {e}."));
            }
        };
        let read_org = github::reads_orgs(&grant.scope);
        let asker = Asker { http: &self.http, who: who.clone() };
        let (rule, admitted_until) = match self.cfg.admission.decide(&asker, id, &login, read_org) {
            Decision::Admit { rule, until } => (rule, until),
            Decision::Refuse { rule, message } => {
                discard(id);
                log(&format!("refused route=/auth/callback id={id} rule={rule}"));
                return Reply::text(403, &short(&message)).with("Set-Cookie", &clear);
            }
            Decision::Later(why) => {
                discard(id);
                log(&format!("refused route=/auth/callback id={id} rule=no-answer"));
                return fail(503, &format!("{why}. Try again later."));
            }
            Decision::Unauthorized => {
                discard(id);
                return fail(502, "GitHub rejected the new token.");
            }
        };
        let sid = random_hex(32);
        let now = Instant::now();
        let session = Session {
            id,
            login,
            token: Token::new(grant.access_token.as_str()),
            refresh_token: grant.refresh_token.clone(),
            token_expires: grant.expires_in.map(|secs| now + Duration::from_secs(secs)),
            read_org: Arc::new(AtomicBool::new(read_org)),
            expires: now + SESSION_TTL,
            last_used: now,
            rule,
            admitted_until,
            retry_at: now,
            ended: false,
        };
        let mut retired: Vec<(Held, &'static str)> = Vec::new();
        let refused = {
            let mut sessions = self.sessions.locked();
            // A new login in a browser ends the session that the browser had before.
            if let Some(before) = cookies.get(self.sid_cookie()).and_then(|before| sessions.remove(before)) {
                retired.push((before, "replaced"));
            }
            // An account has at most 5 sessions, and one more login ends the oldest.
            loop {
                let mine = sessions.iter().filter(|(_, held)| held.id == id);
                let (count, oldest) = mine.fold((0, None::<(&String, Instant)>), |(count, oldest), (sid, held)| {
                    let older = oldest.is_none_or(|(_, created)| held.created < created);
                    (count + 1, if older { Some((sid, held.created)) } else { oldest })
                });
                let Some(oldest) = oldest.filter(|_| count >= SESSIONS_PER_ACCOUNT).map(|(sid, _)| sid.clone()) else { break };
                retired.extend(sessions.remove(&oldest).map(|held| (held, "limit")));
            }
            if sessions.len() >= SESSIONS_CAP {
                Some("Too many people are logged in to this nudge.")
            } else if STOP.load(Ordering::SeqCst) {
                // A stop empties the table once, so a session that enters later would keep its token.
                Some("nudge is stopping.")
            } else {
                sessions.insert(sid.clone(), Held { id, created: now, session: Arc::new(Mutex::new(session)) });
                None
            }
        };
        for (held, why) in &retired {
            self.retire(held, why);
        }
        if let Some(why) = refused {
            discard(id);
            return fail(503, why);
        }
        log(&format!("login route=/auth/callback id={id} rule={rule} ms={}", started.elapsed().as_millis()));
        Reply::redirect(&pending.next)
            .with("Set-Cookie", &self.cookie(self.sid_cookie(), &sid, SESSION_TTL.as_secs()))
            .with("Set-Cookie", &clear)
    }

    /// Where an account removes nudge's access at GitHub.
    fn revoke_url(&self, oauth: &OAuth) -> String {
        format!("{}/settings/connections/applications/{}", self.http.web(), oauth.client_id)
    }

    fn logout(&self, cookies: &HashMap<String, String>) -> Reply {
        if let Some(sid) = cookies.get(self.sid_cookie()) {
            self.end_session(sid, "logout");
        }
        Reply::text(204, "").with("Set-Cookie", &self.cookie(self.sid_cookie(), "", 0))
    }

    /// What the login page tells a visitor before the login: who may log in, what nudge
    /// reads, what it keeps and for how long.
    fn about(&self, oauth: &OAuth) -> Vec<String> {
        let reads = match oauth.scope.as_str() {
            "" => "The login asks GitHub for no scope. nudge reads public data of GitHub as you, and your GitHub rate limit pays for your searches.".to_string(),
            "read:org" => "The login asks GitHub for the read:org scope. nudge uses it to read your teams in the organization of the repository you search. The same scope lets a token read the names of your private organizations and teams, and nudge does not ask for those.".to_string(),
            scope => format!("The login asks GitHub for these scopes: {scope}."),
        };
        let hours = self.cfg.limits.session_idle.as_secs().div_ceil(3600);
        vec![
            self.cfg.admission.describe(github::reads_orgs(&oauth.scope)),
            reads,
            format!("nudge keeps your GitHub token in memory on its server and never sends it to the browser. It deletes the token at GitHub when you log out, after {hours} hours without use, and after 7 days at the latest."),
            "nudge keeps pull request data in memory for up to 10 minutes, and OWNERS files on disk. It writes one log line for a login and for a search, with your account id and without the search text.".to_string(),
        ]
    }

    fn config(&self, cookies: &HashMap<String, String>) -> Value {
        let (viewer, problem) = match self.viewer(cookies) {
            Ok(viewer) => (Some(viewer), None),
            Err(e) if e.status == 401 => (None, None),
            Err(e) => (None, Some(e.message)),
        };
        let login = viewer.as_ref().map(|v| v.login.clone()).filter(|l| !l.is_empty());
        let oauth = self.cfg.oauth.as_ref();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "repo": self.cfg.repos[0],
            "repos": self.cfg.repos,
            "locked": self.cfg.locked,
            "public_repos": self.cfg.public_repos,
            "user": if oauth.is_some() { login.clone().unwrap_or_default() } else { self.cfg.user.clone() },
            "query": DEFAULT_QUERY,
            "auth": if oauth.is_some() { "oauth" } else { "token" },
            "login": login,
            "login_url": format!("{}/auth/login", self.cfg.base_url),
            "problem": problem,
            "about": oauth.map(|o| self.about(o)),
            // The client id of an OAuth app is public.
            "revoke_url": oauth.map(|o| self.revoke_url(o)),
        })
    }

    fn asset(&self, name: &str, embedded: &'static str, content_type: &'static str) -> Reply {
        let body = self
            .cfg
            .ui_dir
            .as_ref()
            .and_then(|dir| std::fs::read(dir.join(name)).ok())
            .unwrap_or_else(|| embedded.as_bytes().to_vec());
        Reply::new(200, content_type, body).with("Cache-Control", "no-cache")
    }

    /// A page of another site that points a DNS name at this server must not get answers,
    /// so a host that is a name has to be the one given with --url. A public nudge answers
    /// only for the host of --url, with or without the port that its scheme implies.
    fn host_ok(&self, host: &str) -> bool {
        if self.cfg.strict_host {
            let (scheme, authority) = self.cfg.base_url.split_once("://").unwrap_or(("", ""));
            let port = if scheme == "https" { ":443" } else { ":80" };
            return host.eq_ignore_ascii_case(authority)
                || host.strip_suffix(port).is_some_and(|name| name.eq_ignore_ascii_case(authority));
        }
        let name = host_of(host);
        name == "localhost" || name.parse::<std::net::IpAddr>().is_ok() || name.eq_ignore_ascii_case(host_of(&self.cfg.base_url))
    }

    /// Whether a request that changes something comes from nudge's own page. A browser
    /// names the page's origin in the `Origin` header of such a request.
    fn same_origin(&self, origin: &str, host: &str) -> bool {
        if self.cfg.strict_host {
            return origin.eq_ignore_ascii_case(&self.cfg.base_url);
        }
        origin.split_once("://").is_some_and(|(_, authority)| authority.eq_ignore_ascii_case(host))
    }

    fn route(&self, request: &Request) -> Reply {
        let find = |name: &'static str| {
            request.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str().to_string()).unwrap_or_default()
        };
        let host = find("Host");
        if !self.host_ok(&host) {
            return Reply::text(421, "nudge was not started for this host name; give it with --url");
        }
        let cookies: HashMap<String, String> = find("Cookie")
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let url = request.url().to_string();
        let (path, query) = url.split_once('?').unwrap_or((&url, ""));
        if query.len() > 8000 {
            return Reply::text(414, "the address is too long");
        }
        let params = parse_query(query);
        let failed = |e: ApiError| {
            Reply::json(e.status, &json!({ "error": e.message, "login": e.status == 401 && self.cfg.oauth.is_some() }))
        };
        let from_page = !find(PAGE_HEADER).is_empty();
        match (request.method(), path) {
            (Method::Get, "/") => self.asset("index.html", INDEX_HTML, "text/html; charset=utf-8").with(
                "Content-Security-Policy",
                "default-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            ),
            (Method::Get, "/app.js") => self.asset("app.js", APP_JS, "text/javascript; charset=utf-8"),
            (Method::Get, "/style.css") => self.asset("style.css", STYLE_CSS, "text/css; charset=utf-8"),
            (Method::Get, "/favicon.svg") => Reply::new(200, "image/svg+xml", FAVICON).with("Cache-Control", "max-age=86400"),
            (Method::Get, "/api/config") => Reply::json(200, &self.config(&cookies)),
            (Method::Get, "/api/search" | "/api/progress") if !from_page => {
                failed(ApiError::new(403, "this address answers only to nudge's own page"))
            }
            (Method::Get, "/api/search") => {
                let Some(_slot) = Slot::take(&self.searching, SEARCH_WORKERS) else {
                    return failed(ApiError::new(503, "nudge is busy with other searches. Try again in a moment."));
                };
                let found = self.viewer(&cookies).and_then(|viewer| self.search(&viewer, &params));
                match found {
                    Ok(value) => Reply::json(200, &value),
                    Err(e) => {
                        // GitHub rejected the token of the session, so the session is of no use any more.
                        if let (401, Some(sid)) = (e.status, cookies.get(self.sid_cookie())) {
                            self.end_session(sid, "token-rejected");
                        }
                        failed(e)
                    }
                }
            }
            (Method::Get, "/api/progress") => match self.viewer(&cookies) {
                Ok(viewer) => {
                    let key = format!("{}\n{}", viewer.key, params.get("rid").map_or("", |r| r.as_str()));
                    let p = self.progress.locked().get(&key).cloned().unwrap_or_default();
                    Reply::json(200, &json!({ "phase": p.phase, "done": p.done, "total": p.total }))
                }
                Err(e) => failed(e),
            },
            (Method::Get, "/auth/login") => self.login(&url, &params, &host),
            (Method::Get, "/auth/callback") => self.callback(&params, &cookies),
            (Method::Post, "/auth/logout") if !self.same_origin(&find("Origin"), &host) => {
                Reply::text(403, "a logout must come from nudge's own page")
            }
            (Method::Post, "/auth/logout") => self.logout(&cookies),
            (Method::Get, _) => Reply::text(404, "not found"),
            _ => Reply::text(405, "method not allowed"),
        }
    }

    fn handle(&self, request: Request) {
        let reply =
            if STOP.load(Ordering::SeqCst) { Reply::text(503, "nudge is stopping") } else { catching(|| self.route(&request)) };
        let mut response = Response::from_data(reply.body).with_status_code(reply.status);
        let mut fixed = vec![
            header("Content-Type", reply.content_type),
            header("X-Content-Type-Options", "nosniff"),
            header("Referrer-Policy", "no-referrer"),
        ];
        if !reply.headers.iter().any(|h| h.field.equiv("Cache-Control")) {
            fixed.push(header("Cache-Control", "no-store"));
        }
        if self.https() {
            fixed.push(header("Strict-Transport-Security", "max-age=31536000"));
        }
        for h in fixed.into_iter().flatten().chain(reply.headers) {
            response.add_header(h);
        }
        let _ = request.respond(response);
    }

    /// Ends the sessions that were not used for too long, so that their tokens do not
    /// stay alive at GitHub.
    fn sweep(&self) {
        let now = Instant::now();
        let stale: Vec<String> = self
            .sessions
            .locked()
            .iter()
            .filter(|(_, held)| {
                let session = match held.session.try_lock() {
                    Ok(session) => session,
                    Err(TryLockError::Poisoned(p)) => p.into_inner(),
                    // A session that a request holds is in use.
                    Err(TryLockError::WouldBlock) => return false,
                };
                now >= session.expires || now.duration_since(session.last_used) >= self.cfg.limits.session_idle
            })
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in stale {
            if STOP.load(Ordering::SeqCst) {
                return;
            }
            self.end_session(&sid, "idle");
        }
    }

    /// An orderly stop. The sessions end with the process, so their tokens are deleted at GitHub.
    fn stop(&self) -> ! {
        let give_up = Instant::now() + STOP_LIMIT;
        let held: Vec<Held> = self.sessions.locked().drain().map(|(_, held)| held).collect();
        let left: Vec<Leftover> = self.leftover.locked().drain(..).collect();
        log(&format!("stopping, {} sessions end", held.len()));
        let (next, alive) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            for _ in 0..(held.len() + left.len()).min(4) {
                scope.spawn(|| loop {
                    let at = next.fetch_add(1, Ordering::SeqCst);
                    if at >= held.len() + left.len() {
                        return;
                    }
                    if Instant::now() >= give_up {
                        alive.fetch_add(1, Ordering::SeqCst);
                    } else if let Some(held) = held.get(at) {
                        self.retire(held, "stop");
                    } else if let Some(oauth) = &self.cfg.oauth {
                        let left = &left[at - held.len()];
                        let (deleted, said) = self.ask_delete(oauth, &left.token);
                        log(&format!("token-retry id={} token-deleted={said} tries={}", left.id, left.tries + 1));
                        alive.fetch_add(usize::from(!deleted), Ordering::SeqCst);
                    }
                });
            }
        });
        // A login or a session end that was under way when the stop began deletes its own token.
        while self.in_hand.load(Ordering::SeqCst) > 0 && Instant::now() < give_up {
            std::thread::sleep(Duration::from_millis(20));
        }
        let alive = alive.into_inner() + self.leftover.locked().len() + self.in_hand.load(Ordering::SeqCst);
        if alive > 0 {
            log(&format!("stopping, tokens left alive at GitHub: {alive}"));
        }
        for socket in &self.cfg.sockets {
            let _ = std::fs::remove_file(socket);
        }
        std::process::exit(0)
    }

    /// Serves until the process ends.
    pub fn serve(self: Arc<Self>, servers: Vec<tiny_http::Server>) {
        let (queue, waiting) = sync_channel::<Request>(BACKLOG);
        let waiting = Arc::new(Mutex::new(waiting));
        for _ in 0..WORKERS {
            let (app, waiting) = (self.clone(), waiting.clone());
            std::thread::spawn(move || loop {
                let next = waiting.locked().recv();
                let Ok(request) = next else { return };
                // The reply is written inside, so a worker is busy until the reply is out.
                let _ = catch_unwind(AssertUnwindSafe(|| app.handle(request)));
            });
        }
        // The stop has a thread of its own, so that it never waits behind a slow answer to a sweep.
        let app = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(100));
            if STOP.load(Ordering::SeqCst) {
                app.stop();
            }
        });
        let app = self.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(app.sweep_every());
            if STOP.load(Ordering::SeqCst) {
                return;
            }
            let _ = catch_unwind(AssertUnwindSafe(|| {
                app.sweep();
                app.retry_leftover();
            }));
        });
        let handles: Vec<_> = servers
            .into_iter()
            .map(|server| {
                let queue = queue.clone();
                std::thread::spawn(move || loop {
                    match server.recv() {
                        Ok(request) => {
                            if let Err(TrySendError::Full(request)) = queue.try_send(request) {
                                let busy = Response::from_string("nudge is busy; try again in a moment").with_status_code(503);
                                let _ = request.respond(busy);
                            }
                        }
                        // One failed accept must not end the server.
                        Err(_) => std::thread::sleep(Duration::from_millis(50)),
                    }
                })
            })
            .collect();
        for handle in handles {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_is_scoped_to_the_repository_and_me_becomes_the_user() {
        assert_eq!(
            build_query("kubernetes/kubernetes", "dims", DEFAULT_QUERY).unwrap(),
            "repo:kubernetes/kubernetes is:pr (is:open (review-requested:dims OR assignee:dims OR mentions:dims) -author:dims)"
        );
        assert_eq!(build_query("o/r", "dims", "  ").unwrap(), "repo:o/r is:pr");
        // A top-level OR must not reach past the repository, so the text is always wrapped.
        assert_eq!(build_query("o/r", "dims", "label:a OR label:b").unwrap(), "repo:o/r is:pr (label:a OR label:b)");
        assert_eq!(
            build_query("o/r", "dims", "author:@ME sort:updated-desc").unwrap(),
            "repo:o/r is:pr (author:dims sort:updated-desc)"
        );
    }

    #[test]
    fn me_is_replaced_only_as_a_whole_word_outside_quotes() {
        assert_eq!(build_query("o/r", "dims", "mentions:@member").unwrap(), "repo:o/r is:pr (mentions:@member)");
        assert_eq!(build_query("o/r", "dims", "mentions:@me-too").unwrap(), "repo:o/r is:pr (mentions:@me-too)");
        assert_eq!(
            build_query("o/r", "dims", "\"ask @me first\" (assignee:@me)").unwrap(),
            "repo:o/r is:pr (\"ask @me first\" (assignee:dims))"
        );
    }

    #[test]
    fn queries_that_would_leave_the_repository_or_return_nothing_are_refused() {
        for bad in ["repo:other/repo is:open", "is:open -org:kubernetes", "(User:dims)", "is:open owner:x"] {
            assert!(build_query("o/r", "dims", bad).unwrap_err().contains("repository field"), "{bad}");
        }
        assert!(build_query("o/r", "dims", "is:open (assignee:@me").unwrap_err().contains("not closed"));
        assert!(build_query("o/r", "dims", "is:open) OR (is:closed").unwrap_err().contains("without"));
        assert!(build_query("o/r", "dims", "\"half a phrase").unwrap_err().contains("not closed"));
        // The word is allowed inside a phrase, where it is text and not a qualifier.
        assert!(build_query("o/r", "dims", "\"repo: cleanup\" in:title").is_ok());
    }

    #[test]
    fn repository_and_login_shapes() {
        assert!(valid_repo("kubernetes/kubernetes") && valid_repo("kubernetes-sigs/cri-tools") && valid_repo("a/b.c_d"));
        for bad in ["kubernetes", "a/b/c", "../x", "a/..", "a/", "/b", "a b/c", "a/b?x"] {
            assert!(!valid_repo(bad), "{bad}");
        }
        assert!(valid_login("dims") && valid_login("k8s-ci-robot"));
        assert!(
            !valid_login("") && !valid_login("-x") && !valid_login("a b") && !valid_login("a/b") && !valid_login(&"x".repeat(40))
        );
    }

    #[test]
    fn only_paths_on_this_server_are_followed_after_login() {
        assert_eq!(safe_next("/?q=is%3Aopen&sort=-score"), "/?q=is%3Aopen&sort=-score");
        for bad in ["//evil.example/x", "https://evil.example", "/\\evil.example", "x", ""] {
            assert_eq!(safe_next(bad), "/", "{bad}");
        }
        // Text that is not ASCII, a blank or a line break cannot go into a header.
        for bad in ["/?q=caf\u{e9}", "/?q=a b", "/x\r\nSet-Cookie: a=b", "/\u{1f600}"] {
            assert_eq!(safe_next(bad), "/", "{bad}");
        }
        assert_eq!(safe_next(&format!("/?q={}", "x".repeat(NEXT_LIMIT))), "/", "a long address is not kept");
        assert_eq!(safe_next(&format!("/?q={}", "x".repeat(NEXT_LIMIT - 4))).len(), NEXT_LIMIT);
    }

    #[test]
    fn a_panic_in_one_request_becomes_status_500() {
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let reply = catching(|| panic!("a request went wrong"));
        std::panic::set_hook(hook);
        assert_eq!((reply.status, String::from_utf8(reply.body).unwrap().as_str()), (500, "nudge hit an unexpected error"));
        assert_eq!(catching(|| Reply::text(200, "fine")).status, 200);
    }

    #[test]
    fn header_values_that_cannot_be_sent_are_left_out() {
        assert!(header("Location", "/?q=is%3Aopen").is_some());
        for bad in ["/caf\u{e9}", "/x\r\nSet-Cookie: a=b", "/x\ny", "/\u{0}"] {
            assert!(header("Location", bad).is_none(), "{bad:?}");
            assert_eq!(Reply::redirect(bad).status, 400);
            assert!(Reply::text(200, "").with("X-Test", bad).headers.is_empty());
        }
        assert_eq!(Reply::redirect("/ok").status, 302);
    }

    #[test]
    fn texts_for_visitors_are_one_short_line() {
        assert_eq!(short("a\nb\tc"), "a b c");
        let long = short(&"\u{e9}".repeat(400));
        assert_eq!(long.chars().count(), 301);
        assert!(long.ends_with('\u{2026}'));
        assert_eq!(ApiError::new(500, "x".repeat(900)).message.chars().count(), 301);
    }

    #[test]
    fn a_slot_is_given_back_when_it_is_refused_or_dropped() {
        let counter = AtomicUsize::new(0);
        let first = Slot::take(&counter, 1);
        assert!(first.is_some() && Slot::take(&counter, 1).is_none());
        assert_eq!(counter.load(Ordering::SeqCst), 1, "the refused one does not stay counted");
        drop(first);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
        // A panic while the slot is held gives it back too.
        let hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let _ = catch_unwind(AssertUnwindSafe(|| {
            let _slot = Slot::take(&counter, 1);
            panic!("in a request");
        }));
        std::panic::set_hook(hook);
        assert_eq!(counter.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hosts_and_query_strings() {
        assert_eq!(host_of("http://192.0.2.75:6090/x"), "192.0.2.75");
        assert_eq!(host_of("[::1]:6090"), "::1");
        assert_eq!(host_of("nudge.example"), "nudge.example");
        assert!(is_loopback("127.0.0.1:6090") && is_loopback("localhost:1") && is_loopback("[::1]:6090"));
        assert!(!is_loopback("192.0.2.75:6090") && !is_loopback("0.0.0.0:6090"));
        assert!(
            is_loopback("http://127.0.0.1:6090/x") && !is_loopback("https://192.0.2.7") && !is_loopback("[2001:db8::1]:6090")
        );
        let q = parse_query("q=is%3Aopen+label%3A%22good+first+issue%22&user=dims&x");
        assert_eq!(q["q"], "is:open label:\"good first issue\"");
        assert_eq!((q["user"].as_str(), q["x"].as_str()), ("dims", ""));
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_encode("read:org repo"), "read%3Aorg%20repo");
    }
}
