// SPDX-License-Identifier: Apache-2.0

//! GitHub client: GraphQL search and pull request details, the git tree and blobs for
//! OWNERS files, team membership, and the OAuth code exchange.

use crate::limits::Gate;
use crate::sync::Locked;
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// GitHub answers a detail query for about this many pull requests in under 3 seconds;
/// 25 take 8 seconds and 50 time out.
pub const DETAIL_BATCH: usize = 10;
const SEARCH_PAGE: usize = 100;
/// The largest answer read from GitHub. The file list of kubernetes/kubernetes is about 10 MiB.
const MAX_ANSWER: u64 = 32 << 20;
/// The longest that a request waits when GitHub names a time to wait.
const MAX_PAUSE: Duration = Duration::from_secs(60);
const TIMEOUT: Duration = Duration::from_secs(40);
/// How long a request of a login, a refresh or a logout may take in all.
const AUTH_DEADLINE: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// GitHub answered and refused. The text is GitHub's own.
    Api(String),
    /// The token is missing, expired or revoked.
    Unauthorized,
    /// GitHub gave up on the query (502 or 504), which it does after about 10 seconds.
    TooSlow,
    Transport(String),
    /// GitHub refused a login code or a refresh token, and asking again does not help.
    BadGrant(String),
    /// GitHub's rate limit, with the seconds GitHub asks to wait.
    RateLimited(u64),
    /// The search that the request belongs to ran out of time.
    Deadline,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Api(m) | Error::BadGrant(m) => write!(f, "GitHub: {m}"),
            Error::Unauthorized => {
                write!(f, "GitHub rejected the token (401). Log in again, or restart nudge with a valid token.")
            }
            Error::TooSlow => write!(f, "GitHub timed out on the query (502). Try again, or narrow the search."),
            Error::Transport(m) => write!(f, "could not reach GitHub: {m}"),
            Error::RateLimited(secs) if *secs >= 120 => {
                write!(f, "GitHub's rate limit for this account is used up. Try again in {} minutes.", secs.div_ceil(60))
            }
            Error::RateLimited(secs) => {
                write!(f, "GitHub's rate limit for this account is used up. Try again in {secs} seconds.")
            }
            Error::Deadline => write!(f, "the search took too long and was stopped. Try again, or narrow the search."),
        }
    }
}

/// A GitHub token that a refresh can replace while requests with it are under way.
#[derive(Clone)]
pub struct Token(Arc<Mutex<String>>);

impl Token {
    pub fn new(token: impl Into<String>) -> Token {
        Token(Arc::new(Mutex::new(token.into())))
    }

    pub fn get(&self) -> String {
        self.0.locked().clone()
    }

    pub fn set(&self, token: String) {
        *self.0.locked() = token;
    }
}

/// What a search cost at GitHub.
#[derive(Default)]
pub struct Usage {
    pub requests: AtomicU64,
    /// GraphQL points, as GitHub reports them for each query.
    pub points: AtomicU64,
}

/// For whom a request goes to GitHub.
#[derive(Clone)]
pub struct Access {
    pub token: Token,
    /// The account the request counts against; empty for the operator's token.
    pub account: String,
    /// When the search that the request belongs to gives up.
    pub deadline: Option<Instant>,
    /// A request of a login, a refresh or a logout, which has slots that searches cannot use.
    pub auth: bool,
    pub usage: Arc<Usage>,
}

impl Access {
    /// For a request of a login, a refresh or a logout.
    pub fn auth(token: &str) -> Access {
        Access {
            token: Token::new(token),
            account: String::new(),
            deadline: Some(Instant::now() + AUTH_DEADLINE),
            auth: true,
            usage: Arc::default(),
        }
    }

    /// For a request with the operator's token.
    pub fn operator(token: &str) -> Access {
        Access { token: Token::new(token), account: String::new(), deadline: None, auth: false, usage: Arc::default() }
    }
}

pub struct Http {
    agent: ureq::Agent,
    gate: Gate,
    api: String,
    web: String,
    /// Until when GitHub asked an account to wait.
    pauses: Mutex<HashMap<String, Instant>>,
}

struct Answer {
    status: u16,
    text: String,
    /// The seconds GitHub asks to wait, from `Retry-After` or from a rate limit that is used up.
    wait: Option<u64>,
    /// The scopes GitHub lists for the token.
    scopes: Option<String>,
}

pub struct Reply {
    pub data: Value,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Rate {
    pub remaining: u64,
    pub reset_at: String,
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub id: String,
    pub updated_at: String,
}

pub struct Found {
    pub hits: Vec<Hit>,
    /// What GitHub says matches; `hits` stops at the cap.
    pub total: u64,
    pub rate: Option<Rate>,
}

pub struct RepoInfo {
    pub is_private: bool,
}

/// What GitHub hands out for an authorization code or a refresh token.
pub struct Grant {
    pub access_token: String,
    /// Seconds until the access token stops working; `None` for a token that does not expire.
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    /// The scopes GitHub gave the token, separated by commas.
    pub scope: String,
}

fn skip_nulls<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<Option<T>>>::deserialize(d)?.unwrap_or_default().into_iter().flatten().collect())
}

#[derive(Deserialize, Debug, Clone)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct Nodes<T> {
    #[serde(deserialize_with = "skip_nulls", default = "Vec::new")]
    pub nodes: Vec<T>,
    #[serde(rename = "totalCount", default)]
    pub total_count: u64,
}

impl<T> Default for Nodes<T> {
    fn default() -> Self {
        Nodes { nodes: Vec::new(), total_count: 0 }
    }
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Actor {
    #[serde(rename = "__typename", default)]
    pub typename: String,
    #[serde(default)]
    pub login: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Label {
    pub name: String,
    #[serde(default)]
    pub color: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Titled {
    pub title: String,
}

/// A user, bot or team that a review was requested from, or an assignee.
#[derive(Deserialize, Debug, Clone, Default)]
pub struct Party {
    pub login: Option<String>,
    pub slug: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct ReviewRequest {
    #[serde(rename = "requestedReviewer")]
    pub requested_reviewer: Option<Party>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Oid {
    pub oid: String,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Review {
    pub author: Option<Actor>,
    pub state: String,
    #[serde(rename = "submittedAt")]
    pub submitted_at: Option<String>,
    /// The head of the pull request when the review was submitted.
    #[serde(default)]
    pub commit: Option<Oid>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Comment {
    pub author: Option<Actor>,
    #[serde(rename = "createdAt")]
    pub created_at: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub url: String,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Check {
    pub context: Option<String>,
    pub state: Option<String>,
    pub name: Option<String>,
    pub conclusion: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Rollup {
    #[serde(default)]
    pub contexts: Nodes<Check>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Commit {
    #[serde(rename = "committedDate")]
    pub committed_date: String,
    #[serde(rename = "statusCheckRollup")]
    pub status_check_rollup: Option<Rollup>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct CommitNode {
    pub commit: Commit,
}

#[derive(Deserialize, Debug, Clone)]
pub struct File {
    pub path: String,
    #[serde(default)]
    pub additions: u64,
    #[serde(default)]
    pub deletions: u64,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct PageInfo {
    #[serde(rename = "hasNextPage", default)]
    pub has_next_page: bool,
    #[serde(rename = "endCursor")]
    pub end_cursor: Option<String>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Ref {
    pub target: Option<Oid>,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Files {
    #[serde(deserialize_with = "skip_nulls", default)]
    pub nodes: Vec<File>,
    #[serde(rename = "pageInfo", default)]
    pub page_info: PageInfo,
}

impl Files {
    /// About the size of the list in GitHub's answer, which is what the caches count.
    pub fn weight(&self) -> usize {
        self.nodes.iter().map(|file| file.path.len() + 40).sum()
    }
}

#[derive(Deserialize, Debug, Clone)]
pub struct Thread {
    #[serde(rename = "isResolved", default)]
    pub is_resolved: bool,
}

#[derive(Deserialize, Debug, Clone, Default)]
pub struct Timeline {
    #[serde(deserialize_with = "skip_nulls", default)]
    pub nodes: Vec<Event>,
    /// How many events of the asked kinds exist; more than `nodes` holds when the history is long.
    #[serde(rename = "filteredCount", default)]
    pub filtered_count: u64,
}

// The variants carry GitHub's type names, which serde matches on.
#[allow(clippy::enum_variant_names)]
#[derive(Deserialize, Debug, Clone)]
#[serde(tag = "__typename")]
pub enum Event {
    ReviewRequestedEvent {
        #[serde(rename = "createdAt")]
        created_at: String,
        #[serde(rename = "requestedReviewer")]
        requested_reviewer: Option<Party>,
    },
    AssignedEvent {
        #[serde(rename = "createdAt")]
        created_at: String,
        assignee: Option<Party>,
    },
    HeadRefForcePushedEvent {
        #[serde(rename = "createdAt")]
        created_at: String,
    },
    ReadyForReviewEvent {
        #[serde(rename = "createdAt")]
        created_at: String,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Pr {
    pub id: String,
    pub number: u64,
    pub title: String,
    pub url: String,
    #[serde(default)]
    pub is_draft: bool,
    pub created_at: String,
    pub updated_at: String,
    pub author: Option<Actor>,
    #[serde(default)]
    pub author_association: String,
    #[serde(default)]
    pub additions: u64,
    #[serde(default)]
    pub deletions: u64,
    #[serde(default)]
    pub changed_files: u64,
    #[serde(default)]
    pub base_ref_name: String,
    #[serde(default)]
    pub head_ref_oid: String,
    /// The base commit GitHub stored at the last push, and the base branch as it is now.
    #[serde(default)]
    pub base_ref_oid: String,
    pub base_ref: Option<Ref>,
    #[serde(default)]
    pub mergeable: String,
    pub review_decision: Option<String>,
    pub milestone: Option<Titled>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub labels: Option<Nodes<Label>>,
    #[serde(default)]
    pub assignees: Nodes<Actor>,
    #[serde(default)]
    pub review_requests: Option<Nodes<ReviewRequest>>,
    #[serde(default)]
    pub latest_reviews: Option<Nodes<Review>>,
    #[serde(default)]
    pub my_reviews: Option<Nodes<Review>>,
    #[serde(default)]
    pub comments: Nodes<Comment>,
    #[serde(default)]
    pub commits: Nodes<CommitNode>,
    #[serde(default)]
    pub files: Option<Files>,
    #[serde(default)]
    pub review_threads: Option<Nodes<Thread>>,
    #[serde(default)]
    pub timeline_items: Timeline,
    /// The size of GitHub's answer for the pull request, which the cache budgets count.
    #[serde(skip)]
    pub weight: usize,
}

const SEARCH_QUERY: &str = "query($q: String!, $n: Int!, $after: String) {
  rateLimit { cost remaining resetAt }
  search(query: $q, type: ISSUE_ADVANCED, first: $n, after: $after) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes { ... on PullRequest { id updatedAt repository { nameWithOwner } } }
  }
}";

const DETAIL_QUERY: &str = "query($ids: [ID!]!, $user: String!) {
  rateLimit { cost }
  nodes(ids: $ids) {
    ... on PullRequest {
      id number title url isDraft createdAt updatedAt headRefOid baseRefOid baseRef { target { oid } }
      author { __typename login }
      authorAssociation additions deletions changedFiles baseRefName mergeable reviewDecision
      milestone { title }
      body
      labels(first: 60) { nodes { name color } }
      assignees(first: 20) { nodes { login } }
      reviewRequests(first: 30) { nodes { requestedReviewer { ... on User { login } ... on Bot { login } ... on Mannequin { login } ... on Team { slug } } } }
      latestReviews(first: 30) { nodes { author { __typename login } state submittedAt } }
      myReviews: reviews(author: $user, last: 1) { totalCount nodes { state submittedAt commit { oid } } }
      comments(last: 30) { totalCount nodes { author { __typename login } createdAt body url } }
      commits(last: 1) { totalCount nodes { commit { committedDate statusCheckRollup { contexts(first: 100) { totalCount nodes { ... on StatusContext { context state } ... on CheckRun { name conclusion } } } } } } }
      files(first: 100) { pageInfo { hasNextPage endCursor } nodes { path additions deletions } }
      reviewThreads(first: 60) { totalCount nodes { isResolved } }
      timelineItems(last: 60, itemTypes: [REVIEW_REQUESTED_EVENT, ASSIGNED_EVENT, HEAD_REF_FORCE_PUSHED_EVENT, READY_FOR_REVIEW_EVENT]) {
        filteredCount
        nodes {
          __typename
          ... on ReviewRequestedEvent { createdAt requestedReviewer { ... on User { login } ... on Bot { login } ... on Mannequin { login } ... on Team { slug } } }
          ... on AssignedEvent { createdAt assignee { ... on User { login } ... on Bot { login } ... on Mannequin { login } } }
          ... on HeadRefForcePushedEvent { createdAt }
          ... on ReadyForReviewEvent { createdAt }
        }
      }
    }
  }
}";

const FILES_QUERY: &str = "query($id: ID!, $after: String) {
  rateLimit { cost }
  node(id: $id) { ... on PullRequest { files(first: 100, after: $after) { pageInfo { hasNextPage endCursor } nodes { path additions deletions } } } }
}";

const REVIEWER: &str =
    "requestedReviewer { ... on User { login } ... on Bot { login } ... on Mannequin { login } ... on Team { slug } }";

/// The detail query for a token without `read:org`. GitHub refuses the whole query when
/// such a token asks for the name of a team.
static DETAIL_QUERY_NO_TEAM: LazyLock<String> = LazyLock::new(|| {
    DETAIL_QUERY.replace(
        REVIEWER,
        "requestedReviewer { __typename ... on User { login } ... on Bot { login } ... on Mannequin { login } }",
    )
});

/// Whether GitHub refused a query because the token may not read the name of a team.
pub fn team_name_refused(e: &Error) -> bool {
    matches!(e, Error::Api(m) if m.contains("'slug' field requires"))
}

/// Whether a token with these scopes can read the teams of an organization.
pub fn reads_orgs(scopes: &str) -> bool {
    scopes.split([',', ' ']).any(|s| matches!(s.trim(), "read:org" | "write:org" | "admin:org"))
}

/// Whether every scope that GitHub gave a token is one that the login asked for.
pub fn within(granted: &str, asked: &str) -> bool {
    let asked: Vec<&str> = asked.split([',', ' ']).collect();
    granted.split([',', ' ']).filter(|scope| !scope.is_empty()).all(|scope| asked.contains(&scope))
}

impl Http {
    pub fn new(api: &str, web: &str, gate: Gate) -> Http {
        let tls = ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build();
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(TIMEOUT))
            .http_status_as_error(false)
            .user_agent(concat!("nudge/", env!("CARGO_PKG_VERSION")))
            .max_idle_connections_per_host(gate.total())
            .tls_config(tls)
            .build();
        Http {
            agent: ureq::Agent::new_with_config(config),
            gate,
            api: api.trim_end_matches('/').to_string(),
            web: web.trim_end_matches('/').to_string(),
            pauses: Mutex::default(),
        }
    }

    pub fn web(&self) -> &str {
        &self.web
    }

    fn read(resp: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Answer, Error> {
        let mut resp = resp.map_err(|e| Error::Transport(e.to_string()))?;
        let status = resp.status().as_u16();
        let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        let number = |name: &str| header(name).and_then(|v| v.trim().parse::<u64>().ok());
        let wait = number("retry-after").or_else(|| {
            let reset = number("x-ratelimit-reset").filter(|_| number("x-ratelimit-remaining") == Some(0))?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            Some(reset.saturating_sub(now) + 1)
        });
        let scopes = header("x-oauth-scopes");
        let text =
            resp.body_mut().with_config().limit(MAX_ANSWER).read_to_string().map_err(|e| Error::Transport(e.to_string()))?;
        Ok(Answer { status, text, wait, scopes })
    }

    fn refusal(status: u16, text: &str) -> Error {
        match status {
            401 => Error::Unauthorized,
            502 | 504 => Error::TooSlow,
            _ => {
                let said = serde_json::from_str::<Value>(text).ok().and_then(|v| v["message"].as_str().map(str::to_string));
                Error::Api(said.unwrap_or_else(|| format!("HTTP {status}")))
            }
        }
    }

    /// Waits until the time GitHub named for the account has passed, when the wait is short.
    fn wait_out(&self, who: &Access) -> Result<(), Error> {
        if who.auth {
            return Ok(());
        }
        let Some(until) = self.pauses.locked().get(&who.account).copied() else { return Ok(()) };
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        if left > MAX_PAUSE || who.deadline.is_some_and(|d| until >= d) {
            return Err(Error::RateLimited(left.as_secs().max(1)));
        }
        std::thread::sleep(left);
        Ok(())
    }

    /// Sends one request for `who` when its turn comes. `send` gets the token and the time
    /// the request may take. `again` allows one more try after a dropped connection.
    fn call(&self, who: &Access, again: bool, send: &dyn Fn(&str, Duration) -> Result<Answer, Error>) -> Result<Answer, Error> {
        let (mut waited, mut renewed) = (false, false);
        loop {
            self.wait_out(who)?;
            let left = |who: &Access| who.deadline.map(|d| d.saturating_duration_since(Instant::now()));
            if left(who).is_some_and(|l| l.is_zero()) {
                return Err(Error::Deadline);
            }
            let permit = if who.auth { self.gate.auth(who.deadline) } else { self.gate.search(&who.account, who.deadline) };
            let Some(permit) = permit else { return Err(Error::Deadline) };
            let timeout = |who: &Access| left(who).map_or(TIMEOUT, |l| l.clamp(Duration::from_secs(1), TIMEOUT));
            let token = who.token.get();
            who.usage.requests.fetch_add(1, Ordering::Relaxed);
            let mut answer = send(&token, timeout(who));
            if answer.is_err() && again {
                // One more try for a dropped connection; a refusal is final.
                answer = send(&token, timeout(who));
            }
            drop(permit);
            let answer = answer?;
            // A refresh replaced the token while the request was under way.
            if answer.status == 401 && !renewed && who.token.get() != token {
                renewed = true;
                continue;
            }
            if let (403 | 429, Some(secs)) = (answer.status, answer.wait) {
                if who.auth || waited {
                    return Err(Error::RateLimited(secs));
                }
                let now = Instant::now();
                let mut pauses = self.pauses.locked();
                pauses.retain(|_, until| *until > now);
                pauses.insert(who.account.clone(), now + Duration::from_secs(secs));
                drop(pauses);
                // The next round waits out the time, or gives up when the time is long.
                waited = true;
                continue;
            }
            return Ok(answer);
        }
    }

    pub fn graphql(&self, who: &Access, query: &str, vars: Value) -> Result<Reply, Error> {
        let body = json!({ "query": query, "variables": vars });
        let url = format!("{}/graphql", self.api);
        let answer = self.call(who, true, &|token, timeout| {
            Self::read(
                self.agent
                    .post(&url)
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .header("Authorization", format!("Bearer {token}"))
                    .send_json(&body),
            )
        })?;
        if answer.status != 200 {
            return Err(Self::refusal(answer.status, &answer.text));
        }
        let mut v: Value = serde_json::from_str(&answer.text)
            .map_err(|e| Error::Transport(format!("GitHub sent an answer that is not JSON: {e}")))?;
        let errors: Vec<String> = v["errors"]
            .as_array()
            .map(|a| a.iter().filter_map(|e| e["message"].as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        let data = v["data"].take();
        if data.is_null() {
            return Err(Error::Api(if errors.is_empty() { "empty answer".into() } else { errors.join("; ") }));
        }
        if let Some(cost) = data["rateLimit"]["cost"].as_u64() {
            who.usage.points.fetch_add(cost, Ordering::Relaxed);
        }
        Ok(Reply { data, errors })
    }

    fn send_get(&self, who: &Access, path: &str, accept: &str) -> Result<Answer, Error> {
        let url = format!("{}{path}", self.api);
        self.call(who, true, &|token, timeout| {
            Self::read(
                self.agent
                    .get(&url)
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .header("Authorization", format!("Bearer {token}"))
                    .header("Accept", accept)
                    .call(),
            )
        })
    }

    /// A GET on the REST API: the status and the text of the answer, whatever the status is.
    pub fn get(&self, who: &Access, path: &str) -> Result<(u16, String), Error> {
        let answer = self.send_get(who, path, "application/vnd.github+json")?;
        Ok((answer.status, answer.text))
    }

    fn rest_get(&self, who: &Access, path: &str) -> Result<Value, Error> {
        let (status, text) = self.get(who, path)?;
        if status != 200 {
            return Err(Self::refusal(status, &text));
        }
        serde_json::from_str(&text).map_err(|e| Error::Transport(format!("GitHub sent an answer that is not JSON: {e}")))
    }

    /// The text of a file at the tip of the default branch of `repo`.
    pub fn raw_file(&self, who: &Access, repo: &str, path: &str) -> Result<String, Error> {
        let answer = self.send_get(who, &format!("/repos/{repo}/contents/{path}"), "application/vnd.github.raw")?;
        if answer.status != 200 {
            return Err(Self::refusal(answer.status, &answer.text));
        }
        Ok(answer.text)
    }

    /// Runs `query` and returns the ids of the pull requests of `repo` that match, at most `cap`.
    pub fn search(&self, who: &Access, query: &str, repo: &str, cap: usize) -> Result<Found, Error> {
        let mut found = Found { hits: Vec::new(), total: 0, rate: None };
        let mut after: Option<String> = None;
        loop {
            let reply = self.graphql(who, SEARCH_QUERY, json!({ "q": query, "n": SEARCH_PAGE, "after": after }))?;
            let search = &reply.data["search"];
            if search.is_null() {
                return Err(Error::Api(if reply.errors.is_empty() {
                    "the search returned nothing".into()
                } else {
                    reply.errors.join("; ")
                }));
            }
            found.total = search["issueCount"].as_u64().unwrap_or(0);
            found.rate = serde_json::from_value::<Value>(reply.data["rateLimit"].clone())
                .ok()
                .and_then(|r| Some(Rate { remaining: r["remaining"].as_u64()?, reset_at: r["resetAt"].as_str()?.to_string() }));
            for n in search["nodes"].as_array().into_iter().flatten() {
                // A query cannot widen the scope past `repo`, whatever it contains.
                let same_repo = n["repository"]["nameWithOwner"].as_str().is_some_and(|r| r.eq_ignore_ascii_case(repo));
                if let (true, Some(id), Some(updated)) = (same_repo, n["id"].as_str(), n["updatedAt"].as_str()) {
                    found.hits.push(Hit { id: id.to_string(), updated_at: updated.to_string() });
                }
            }
            after = search["pageInfo"]["endCursor"].as_str().map(str::to_string);
            let more = search["pageInfo"]["hasNextPage"].as_bool().unwrap_or(false);
            if !more || after.is_none() || found.hits.len() >= cap {
                found.hits.truncate(cap);
                return Ok(found);
            }
        }
    }

    /// Details for `ids`. A batch that GitHub times out on is split in two and tried again.
    /// `teams` asks for the name of a requested team, which needs a token with `read:org`.
    pub fn details(&self, who: &Access, ids: &[String], user: &str, teams: bool) -> Result<Vec<Pr>, Error> {
        let query = if teams { DETAIL_QUERY } else { DETAIL_QUERY_NO_TEAM.as_str() };
        match self.graphql(who, query, json!({ "ids": ids, "user": user })) {
            Ok(reply) => {
                let nodes = reply.data["nodes"].as_array().cloned().unwrap_or_default();
                Ok(nodes
                    .into_iter()
                    .filter(|n| n.is_object() && n.get("id").is_some())
                    .filter_map(|n| {
                        let weight = n.to_string().len();
                        let mut pr: Pr = serde_json::from_value(n).ok()?;
                        pr.weight = weight;
                        Some(pr)
                    })
                    .collect())
            }
            Err(Error::TooSlow) if ids.len() > 1 => {
                let (a, b) = ids.split_at(ids.len() / 2);
                let mut out = self.details(who, a, user, teams)?;
                out.extend(self.details(who, b, user, teams)?);
                Ok(out)
            }
            Err(e) => Err(e),
        }
    }

    /// The next page of changed files of one pull request.
    pub fn more_files(&self, who: &Access, id: &str, after: &str) -> Result<Files, Error> {
        let reply = self.graphql(who, FILES_QUERY, json!({ "id": id, "after": after }))?;
        serde_json::from_value(reply.data["node"]["files"].clone()).map_err(|e| Error::Api(format!("unexpected file list: {e}")))
    }

    /// The login behind the token.
    pub fn viewer(&self, who: &Access) -> Result<String, Error> {
        let reply = self.graphql(who, "query { rateLimit { cost } viewer { login } }", json!({}))?;
        reply.data["viewer"]["login"].as_str().map(str::to_string).ok_or_else(|| Error::Api("no viewer in the answer".into()))
    }

    /// The login and the numeric id of the account behind the token.
    pub fn account(&self, who: &Access) -> Result<(String, u64), Error> {
        let v = self.rest_get(who, "/user")?;
        match (v["login"].as_str(), v["id"].as_u64()) {
            (Some(login), Some(id)) => Ok((login.to_string(), id)),
            _ => Err(Error::Api("GitHub did not say whose token it is".into())),
        }
    }

    pub fn repo_info(&self, who: &Access, repo: &str) -> Result<RepoInfo, Error> {
        let (owner, name) = repo.split_once('/').unwrap_or((repo, ""));
        let query = "query($owner: String!, $name: String!) { rateLimit { cost } repository(owner: $owner, name: $name) {
            isPrivate } }";
        let reply = self.graphql(who, query, json!({ "owner": owner, "name": name }))?;
        let r = &reply.data["repository"];
        if r.is_null() {
            return Err(Error::Api(format!("repository {repo} was not found, or the token cannot see it")));
        }
        Ok(RepoInfo { is_private: r["isPrivate"].as_bool().unwrap_or(true) })
    }

    /// The tree at the tip of `branch`, or `None` when the branch is gone.
    pub fn branch_tree(&self, who: &Access, repo: &str, branch: &str) -> Result<Option<String>, Error> {
        let (owner, name) = repo.split_once('/').unwrap_or((repo, ""));
        let query =
            "query($owner: String!, $name: String!, $ref: String!) { rateLimit { cost } repository(owner: $owner, name: $name) {
            ref(qualifiedName: $ref) { target { ... on Commit { tree { oid } } } } } }";
        let reply = self.graphql(who, query, json!({ "owner": owner, "name": name, "ref": format!("refs/heads/{branch}") }))?;
        Ok(reply.data["repository"]["ref"]["target"]["tree"]["oid"].as_str().map(str::to_string))
    }

    /// Every blob of the tree as (path, sha), and whether GitHub cut the list short.
    pub fn tree(&self, who: &Access, repo: &str, tree_oid: &str) -> Result<(Vec<(String, String)>, bool), Error> {
        let v = self.rest_get(who, &format!("/repos/{repo}/git/trees/{tree_oid}?recursive=1"))?;
        let blobs = v["tree"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| e["type"].as_str() == Some("blob"))
            .filter_map(|e| Some((e["path"].as_str()?.to_string(), e["sha"].as_str()?.to_string())))
            .collect();
        Ok((blobs, v["truncated"].as_bool().unwrap_or(false)))
    }

    /// The text of each blob, in the order of `shas`; `None` for a blob that is binary or gone.
    pub fn blobs(&self, who: &Access, repo: &str, shas: &[String]) -> Result<Vec<Option<String>>, Error> {
        let (owner, name) = repo.split_once('/').unwrap_or((repo, ""));
        let mut out = Vec::with_capacity(shas.len());
        for chunk in shas.chunks(100) {
            // A sha is hex, so it can go into the query text as it is.
            let fields: String = chunk
                .iter()
                .enumerate()
                .filter(|(_, sha)| sha.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(|(i, sha)| format!("b{i}: object(oid: \"{sha}\") {{ ... on Blob {{ text }} }} "))
                .collect();
            let query = format!(
                "query($owner: String!, $name: String!) {{ rateLimit {{ cost }} repository(owner: $owner, name: $name) {{ {fields} }} }}"
            );
            let reply = self.graphql(who, &query, json!({ "owner": owner, "name": name }))?;
            for i in 0..chunk.len() {
                out.push(reply.data["repository"][format!("b{i}")]["text"].as_str().map(str::to_string));
            }
        }
        Ok(out)
    }

    /// The scopes GitHub lists for a classic or OAuth token. `None` when GitHub lists none,
    /// as for a fine-grained token. GitHub does not count this request against a rate limit.
    pub fn scopes(&self, who: &Access) -> Result<Option<Vec<String>>, Error> {
        let answer = self.send_get(who, "/rate_limit", "application/vnd.github+json")?;
        if answer.status != 200 {
            return Err(Self::refusal(answer.status, ""));
        }
        Ok(answer.scopes.map(|l| l.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()))
    }

    /// Slugs of the teams of `org` that `user` is in, as far as the token can see.
    pub fn teams(&self, who: &Access, org: &str, user: &str) -> Result<Vec<String>, Error> {
        let query = "query($org: String!, $user: String!, $after: String) { rateLimit { cost } organization(login: $org) {
            teams(first: 100, userLogins: [$user], after: $after) { pageInfo { hasNextPage endCursor } nodes { slug } } } }";
        let mut slugs = Vec::new();
        let mut after: Option<String> = None;
        loop {
            let reply = self.graphql(who, query, json!({ "org": org, "user": user, "after": after }))?;
            let teams = &reply.data["organization"]["teams"];
            if teams.is_null() {
                return Err(Error::Api(reply.errors.first().cloned().unwrap_or_else(|| format!("no team list for {org}"))));
            }
            slugs.extend(
                teams["nodes"].as_array().into_iter().flatten().filter_map(|n| n["slug"].as_str().map(str::to_lowercase)),
            );
            after = teams["pageInfo"]["endCursor"].as_str().map(str::to_string);
            if !teams["pageInfo"]["hasNextPage"].as_bool().unwrap_or(false) || after.is_none() {
                return Ok(slugs);
            }
        }
    }

    /// The text of every YAML file in `dir` of `repo` and in the directories right below it,
    /// at the tip of the default branch.
    pub fn yaml_files(&self, who: &Access, repo: &str, dir: &str) -> Result<Vec<String>, Error> {
        let (owner, name) = repo.split_once('/').unwrap_or((repo, ""));
        let query =
            "query($owner: String!, $name: String!, $dir: String!) { rateLimit { cost } repository(owner: $owner, name: $name) {
            object(expression: $dir) { ... on Tree { entries { name type object { ... on Blob { text isTruncated }
            ... on Tree { entries { name object { ... on Blob { text isTruncated } } } } } } } } } }";
        let reply = self.graphql(who, query, json!({ "owner": owner, "name": name, "dir": format!("HEAD:{dir}") }))?;
        // An answer with a part missing must not pass for the whole directory.
        if let Some(error) = reply.errors.first() {
            return Err(Error::Api(error.clone()));
        }
        let Some(top) = reply.data["repository"]["object"]["entries"].as_array() else {
            return Err(Error::Api(format!("{repo} has no directory {dir}")));
        };
        if top.iter().any(|e| e["type"].as_str() == Some("tree") && !e["object"]["entries"].is_array()) {
            return Err(Error::Api(format!("GitHub did not list a directory in {dir} of {repo}")));
        }
        let below = top.iter().flat_map(|e| e["object"]["entries"].as_array().into_iter().flatten());
        let mut texts = Vec::new();
        for file in top.iter().chain(below).filter(|e| e["name"].as_str().is_some_and(|n| n.ends_with(".yaml"))) {
            match (file["object"]["text"].as_str(), file["object"]["isTruncated"].as_bool()) {
                (Some(text), Some(false)) => texts.push(text.to_string()),
                _ => return Err(Error::Api(format!("GitHub did not send the whole text of a file in {dir} of {repo}"))),
            }
        }
        Ok(texts)
    }

    /// Slugs of the teams that a pull request asks for a review. This call names a team to a
    /// token without `read:org`, which the pull request itself does not.
    pub fn requested_teams(&self, who: &Access, repo: &str, number: u64) -> Result<Vec<String>, Error> {
        let v = self.rest_get(who, &format!("/repos/{repo}/pulls/{number}/requested_reviewers?per_page=100"))?;
        Ok(v["teams"].as_array().into_iter().flatten().filter_map(|t| t["slug"].as_str().map(str::to_lowercase)).collect())
    }

    /// Asks GitHub for a token. The request is sent once: GitHub accepts a code or a
    /// refresh token one time, so a second try after a lost answer could only fail.
    fn grant(&self, form: &[(&str, &str)]) -> Result<Grant, Error> {
        let url = format!("{}/login/oauth/access_token", self.web);
        let answer = self.call(&Access::auth(""), false, &|_, timeout| {
            Self::read(
                self.agent
                    .post(&url)
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .header("Accept", "application/json")
                    .send_form(form.iter().copied()),
            )
        })?;
        let v: Value = serde_json::from_str(&answer.text).unwrap_or(Value::Null);
        // GitHub's description of a refused request could repeat what the request held, and the
        // text ends up in a browser. Only an error code of GitHub's own shape is passed on.
        let said = v["error"]
            .as_str()
            .filter(|code| !code.is_empty() && code.len() <= 40 && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        match (v["access_token"].as_str(), v["error"].as_str()) {
            (Some(token), _) if answer.status == 200 && !token.is_empty() => Ok(Grant {
                access_token: token.to_string(),
                expires_in: v["expires_in"].as_u64(),
                refresh_token: v["refresh_token"].as_str().map(str::to_string),
                scope: v["scope"].as_str().unwrap_or("").to_string(),
            }),
            (
                _,
                Some("bad_verification_code" | "bad_refresh_token" | "incorrect_client_credentials" | "redirect_uri_mismatch"),
            ) => Err(Error::BadGrant(format!("the login was refused ({})", said.unwrap_or("no reason")))),
            _ => Err(Error::Api(match said {
                Some(code) => format!("no token was issued ({code})"),
                None => format!("no token was issued (HTTP {})", answer.status),
            })),
        }
    }

    /// Trades the code that GitHub sent to the callback for an access token.
    pub fn exchange_code(
        &self,
        client_id: &str,
        client_secret: &str,
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<Grant, Error> {
        self.grant(&[
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ])
    }

    /// A new access token for one that is about to expire. The old pair stops working.
    pub fn refresh(&self, client_id: &str, client_secret: &str, refresh_token: &str) -> Result<Grant, Error> {
        self.grant(&[
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ])
    }

    /// Deletes the token at GitHub and returns GitHub's status: 204 for a token that
    /// worked until now, 404 for one that was gone already.
    pub fn revoke(&self, client_id: &str, client_secret: &str, token: &str) -> Result<u16, Error> {
        let basic = base64(format!("{client_id}:{client_secret}").as_bytes(), false);
        let url = format!("{}/applications/{client_id}/token", self.api);
        let body = json!({ "access_token": token });
        let answer = self.call(&Access::auth(""), true, &|_, timeout| {
            Self::read(
                self.agent
                    .delete(&url)
                    .config()
                    .timeout_global(Some(timeout))
                    .build()
                    .header("Authorization", format!("Basic {basic}"))
                    .header("Accept", "application/vnd.github+json")
                    .force_send_body()
                    .send_json(&body),
            )
        })?;
        Ok(answer.status)
    }
}

/// Base64, or with `url` the URL-safe alphabet without padding that PKCE asks for.
pub fn base64(input: &[u8], url: bool) -> String {
    let alphabet: &[u8; 64] = if url {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    } else {
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    };
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let n =
            (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else if !url {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes(), false), encoded);
        }
        assert_eq!(base64(&[0xfb, 0xff], false), "+/8=");
        assert_eq!(base64(&[0xfb, 0xff], true), "-_8");
    }

    #[test]
    fn the_query_without_the_team_name_differs_only_in_the_reviewer() {
        assert_eq!(DETAIL_QUERY.matches(REVIEWER).count(), 2);
        assert_eq!(DETAIL_QUERY.matches("Team").count(), 2);
        assert!(!DETAIL_QUERY_NO_TEAM.contains("Team") && !DETAIL_QUERY_NO_TEAM.contains("slug"));
        assert_eq!(DETAIL_QUERY_NO_TEAM.matches("requestedReviewer { __typename ... on User { login }").count(), 2);
        assert_eq!(DETAIL_QUERY_NO_TEAM.len(), DETAIL_QUERY.len() - 2 * (" ... on Team { slug }".len() - " __typename".len()));
    }

    #[test]
    fn scopes_and_the_refusal_of_a_team_name() {
        assert!(reads_orgs("read:org") && reads_orgs("repo, read:org") && reads_orgs("admin:org"));
        assert!(!reads_orgs("") && !reads_orgs("repo,read:user") && !reads_orgs("read:organization"));
        let refused = Error::Api("The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion']".into());
        assert!(team_name_refused(&refused) && !team_name_refused(&Error::Api("FORBIDDEN".into())));
    }

    #[test]
    fn a_token_must_not_have_a_scope_that_was_not_asked_for() {
        assert!(within("", "") && within("", "read:org") && within("read:org", "read:org"));
        assert!(within("repo,read:org", "read:org repo") && within("read:org, repo", "repo,read:org"));
        assert!(!within("read:org", "") && !within("read:org,repo", "read:org") && !within("admin:org", "read:org"));
    }

    #[test]
    fn pull_request_with_nulls_and_unknown_events_parses() {
        let pr: Pr = serde_json::from_value(json!({
            "id": "PR_1", "number": 7, "title": "t", "url": "https://github.com/o/r/pull/7",
            "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-02T00:00:00Z",
            "author": null, "reviewDecision": null, "milestone": null,
            "labels": {"nodes": [{"name": "lgtm", "color": "00ff00"}, null]},
            "reviewRequests": {"nodes": [{"requestedReviewer": null}, {"requestedReviewer": {"slug": "dep-approvers"}}]},
            "commits": {"totalCount": 3, "nodes": [{"commit": {"committedDate": "2026-01-01T00:00:00Z", "statusCheckRollup": null}}]},
            "timelineItems": {"nodes": [
                {"__typename": "ReviewRequestedEvent", "createdAt": "2026-01-01T00:00:00Z", "requestedReviewer": {"login": "dims"}},
                {"__typename": "SomethingNew"},
                null
            ]}
        }))
        .unwrap();
        assert_eq!(pr.labels.unwrap().nodes.len(), 1);
        assert_eq!(pr.commits.total_count, 3);
        assert_eq!(pr.timeline_items.nodes.len(), 2);
        assert_eq!(pr.timeline_items.filtered_count, 0);
        assert!(matches!(pr.timeline_items.nodes[1], Event::Other));
        assert_eq!(
            pr.review_requests.unwrap().nodes[1].requested_reviewer.as_ref().unwrap().slug.as_deref(),
            Some("dep-approvers")
        );
    }
}
