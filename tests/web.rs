// SPDX-License-Identifier: Apache-2.0

//! Tests of the built binary against a stand-in for GitHub. nudge listens on a unix
//! socket, and the stand-in on a loopback port that nudge reaches over a few kept connections.

use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const HOST: &str = "127.0.0.1:6199";
const SECRET: &str = "shh-client-secret";
const NOT_APPROVED: &str = "{\"message\":\"Although you appear to have the correct authorization credentials, the `o` organization has enabled OAuth App access restrictions, meaning that data access to third-parties is limited.\"}";
const SLUG_REFUSED: &str = "The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: [''] scopes.";

/// The tests run one after the other, so that few connections are open at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static COUNT: AtomicUsize = AtomicUsize::new(0);

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Clone)]
struct Seen {
    path: String,
    token: String,
    kind: &'static str,
    body: String,
    at: Instant,
}

struct Issued {
    login: String,
    id: u64,
    scope: String,
    alive: bool,
}

/// What the stand-in for GitHub knows and how it is told to answer.
#[derive(Default)]
struct World {
    /// The scope that a new token gets.
    scope: String,
    tokens: HashMap<String, Issued>,
    /// A refresh token and the access token it came with.
    refresh: HashMap<String, String>,
    issued: usize,
    seen: Vec<Seen>,
    prs: usize,
    expires_in: Option<u64>,
    /// The answer to the membership call, by login. Without one the answer is 404.
    membership: HashMap<String, (u16, String)>,
    public_members: HashSet<String>,
    public_members_status: Option<u16>,
    member_file: Option<String>,
    /// The text of the one team file; without it the directory of the team files is missing.
    team_file: Option<String>,
    /// The teams that the call for the requested reviewers of a pull request names, or its status.
    requested_teams: Vec<String>,
    requested_status: Option<u16>,
    /// The answer for the team files lacks the directory below the top: with an error beside it, or without.
    team_dir_lost: Option<bool>,
    token_endpoint_down: bool,
    refuse_refresh: bool,
    /// The next search query gets status 429 with this `Retry-After`.
    retry_after_once: Option<u64>,
    /// Every GraphQL query takes this long.
    delay: Duration,
    /// The call that names the account of a token takes this long.
    user_delay: Duration,
    /// This many of the next requests to delete a token get status 503, and the token stays.
    delete_fails: usize,
    in_flight: HashMap<String, usize>,
    peak: HashMap<String, usize>,
    peak_total: usize,
}

struct Stub {
    port: u16,
    world: Arc<Mutex<World>>,
}

fn account_id(login: &str) -> Option<u64> {
    ["alice", "bob", "carol", "dave", "erin"].iter().position(|l| *l == login).map(|i| 101 + i as u64)
}

fn pr_node(i: &str, team: Value) -> Value {
    json!({
        "id": i, "number": 7, "title": format!("change {i}"), "url": "https://github.com/o/r/pull/7",
        "isDraft": false, "createdAt": "2026-12-01T00:00:00Z", "updatedAt": "2026-12-20T00:00:00Z",
        "headRefOid": "h", "baseRefOid": "b", "baseRef": {"target": {"oid": "t"}},
        "author": {"__typename": "User", "login": "carol"}, "authorAssociation": "MEMBER",
        "additions": 10, "deletions": 2, "changedFiles": 1, "baseRefName": "master", "mergeable": "MERGEABLE",
        "reviewDecision": null, "milestone": null, "body": "text",
        "labels": {"nodes": []}, "assignees": {"nodes": []},
        "reviewRequests": {"nodes": [{"requestedReviewer": {"login": "alice"}}, {"requestedReviewer": team}]},
        "latestReviews": {"nodes": []}, "myReviews": {"totalCount": 0, "nodes": []},
        "comments": {"totalCount": 0, "nodes": []},
        "commits": {"totalCount": 1, "nodes": [{"commit": {"committedDate": "2026-12-19T00:00:00Z", "statusCheckRollup": null}}]},
        "files": {"pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": [{"path": "pkg/a.go", "additions": 10, "deletions": 2}]},
        "reviewThreads": {"totalCount": 0, "nodes": []},
        "timelineItems": {"filteredCount": 0, "nodes": []}
    })
}

fn form(body: &str) -> HashMap<String, String> {
    body.split('&')
        .filter_map(|p| p.split_once('='))
        .map(|(k, v)| (k.to_string(), v.replace("%3A", ":").replace("%2F", "/")))
        .collect()
}

type Answer = (u16, Vec<(&'static str, String)>, String);

fn ok(value: Value) -> Answer {
    (200, Vec::new(), value.to_string())
}

fn graphql(world: &mut World, token: &str, body: &str) -> (&'static str, Answer) {
    let v: Value = serde_json::from_str(body).unwrap_or(Value::Null);
    let (query, vars) = (v["query"].as_str().unwrap_or(""), &v["variables"]);
    let reads_orgs = world.tokens.get(token).is_some_and(|t| t.scope.contains("read:org"));
    let rate = json!({"cost": 1, "remaining": 4990, "resetAt": "2027-01-01T00:00:00Z"});
    let refused = || ok(json!({"errors": [{"type": "INSUFFICIENT_SCOPES", "message": SLUG_REFUSED}]}));
    if query.contains("nodes(ids:") {
        if query.contains("Team") && !reads_orgs {
            return ("details", refused());
        }
        let team = if query.contains("Team") { json!({"slug": "sig-x"}) } else { Value::Null };
        let nodes: Vec<Value> =
            vars["ids"].as_array().into_iter().flatten().map(|id| pr_node(id.as_str().unwrap_or(""), team.clone())).collect();
        return ("details", ok(json!({"data": {"rateLimit": rate, "nodes": nodes}})));
    }
    if query.contains("search(query:") {
        if let Some(secs) = world.retry_after_once.take() {
            return (
                "search",
                (
                    429,
                    vec![("Retry-After", secs.to_string())],
                    "{\"message\":\"You have exceeded a secondary rate limit.\"}".into(),
                ),
            );
        }
        let text = vars["q"].as_str().unwrap_or("");
        let repo = text.strip_prefix("repo:").and_then(|r| r.split(' ').next()).unwrap_or("");
        // The second search of nudge asks for mentions; the stand-in knows none.
        let n = if text.contains(" mentions:")
            && text.ends_with(|c: char| c.is_ascii_alphanumeric())
            && text.matches("mentions:").count() > 1
        {
            0
        } else {
            world.prs
        };
        let nodes: Vec<Value> = (0..n)
            .map(|i| json!({"id": format!("PR_{i}"), "updatedAt": "2026-12-20T00:00:00Z", "repository": {"nameWithOwner": repo}}))
            .collect();
        let search = json!({"issueCount": n, "pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": nodes});
        return ("search", ok(json!({"data": {"rateLimit": rate, "search": search}})));
    }
    if query.contains("teams(first:") {
        if !reads_orgs {
            return ("teams", refused());
        }
        let teams = json!({"pageInfo": {"hasNextPage": false, "endCursor": null}, "nodes": [{"slug": "sig-x"}]});
        return ("teams", ok(json!({"data": {"rateLimit": rate, "organization": {"teams": teams}}})));
    }
    if query.contains("ref(qualifiedName:") {
        let tree = json!({"ref": {"target": {"tree": {"oid": "aaaa1111"}}}});
        return ("branch", ok(json!({"data": {"rateLimit": rate, "repository": tree}})));
    }
    if query.contains("object(expression:") {
        let file = |name: &str, text: &str| json!({"name": name, "type": "blob", "object": {"text": text, "isTruncated": false}});
        let dir = world.team_file.as_ref().map(|text| {
            let below = match world.team_dir_lost {
                Some(_) => Value::Null,
                None => json!({"entries": [file("OWNERS", "approvers:\n- alice\n"), file("teams.yaml", text)]}),
            };
            let top = file("teams.yaml", "teams:\n  top-team:\n    members:\n    - zed\n");
            json!({"entries": [file("OWNERS", "approvers:\n- alice\n"), top, {"name": "sig-x", "type": "tree", "object": below}]})
        });
        let mut reply = json!({"data": {"rateLimit": rate, "repository": {"object": dir}}});
        if world.team_dir_lost == Some(true) {
            reply["errors"] = json!([{"message": "Something went wrong while executing your query."}]);
        }
        return ("team-files", ok(reply));
    }
    if query.contains("object(oid:") {
        let blobs = json!({"b0": {"text": "approvers:\n- alice\nreviewers:\n- bob\n"}});
        return ("blobs", ok(json!({"data": {"rateLimit": rate, "repository": blobs}})));
    }
    if query.contains("isPrivate") {
        let private = vars["name"].as_str() == Some("secret");
        return ("repo", ok(json!({"data": {"rateLimit": rate, "repository": {"isPrivate": private}}})));
    }
    let login = world.tokens.get(token).map(|t| t.login.clone()).unwrap_or_default();
    ("viewer", ok(json!({"data": {"rateLimit": rate, "viewer": {"login": login}}})))
}

fn token_endpoint(world: &mut World, body: &str) -> Answer {
    if world.token_endpoint_down {
        return (503, Vec::new(), "upstream is down".into());
    }
    let form = form(body);
    let bad = |code: &str, text: &str| ok(json!({"error": code, "error_description": text}));
    let login = if form.get("grant_type").map(String::as_str) == Some("refresh_token") {
        let before = form.get("refresh_token").and_then(|r| world.refresh.remove(r));
        let Some(before) = before.filter(|_| !world.refuse_refresh) else {
            return bad("bad_refresh_token", "The refresh token passed is incorrect or expired.");
        };
        // The token from before the refresh stops working.
        let old = world.tokens.get_mut(&before).unwrap();
        old.alive = false;
        old.login.clone()
    } else {
        let code = form.get("code").map(String::as_str).unwrap_or("");
        match code.strip_prefix("code-").filter(|login| account_id(login).is_some()) {
            Some(login) if form.contains_key("code_verifier") => login.to_string(),
            // The text repeats the code, which GitHub does not do, to show that nudge does not pass it on.
            _ => return bad("bad_verification_code", &format!("The code {code} is incorrect or expired.")),
        }
    };
    world.issued += 1;
    let (token, refresh) = (format!("gho_{login}_{}", world.issued), format!("ghr_{login}_{}", world.issued));
    let issued = Issued { id: account_id(&login).unwrap(), login, scope: world.scope.clone(), alive: true };
    world.tokens.insert(token.clone(), issued);
    let mut grant = json!({"access_token": token, "token_type": "bearer", "scope": world.scope});
    if let Some(secs) = world.expires_in {
        world.refresh.insert(refresh.clone(), token);
        grant["expires_in"] = json!(secs);
        grant["refresh_token"] = json!(refresh);
        grant["refresh_token_expires_in"] = json!(15_638_400);
    }
    ok(grant)
}

fn answer(world: &Mutex<World>, method: &str, url: &str, auth: &str, body: &str) -> Answer {
    let token = auth.strip_prefix("Bearer ").unwrap_or("").to_string();
    let path = url.split('?').next().unwrap_or(url);
    let mut w = world.lock().unwrap();
    let mut seen = Seen { path: url.into(), token: token.clone(), kind: "rest", body: body.into(), at: Instant::now() };
    let known = w.tokens.get(&token).filter(|t| t.alive).map(|t| (t.login.clone(), t.id, t.scope.clone()));
    let not_found = || (404, Vec::new(), "{\"message\":\"Not Found\"}".to_string());
    let reply = match (method, path) {
        ("POST", "/login/oauth/access_token") => {
            seen.kind = "token";
            token_endpoint(&mut w, body)
        }
        ("DELETE", p) if p.starts_with("/applications/") => {
            seen.kind = "delete";
            let fails = w.delete_fails > 0;
            w.delete_fails = w.delete_fails.saturating_sub(1);
            let named = serde_json::from_str::<Value>(body).ok().and_then(|v| v["access_token"].as_str().map(str::to_string));
            match named.and_then(|t| w.tokens.get_mut(&t)).filter(|t| t.alive) {
                _ if fails => (503, Vec::new(), "upstream is down".into()),
                Some(t) if auth.starts_with("Basic ") => {
                    t.alive = false;
                    (204, Vec::new(), String::new())
                }
                _ => not_found(),
            }
        }
        _ if known.is_none() => (401, Vec::new(), "{\"message\":\"Bad credentials\"}".into()),
        ("POST", "/graphql") => {
            let (kind, reply) = graphql(&mut w, &token, body);
            seen.kind = kind;
            reply
        }
        ("GET", "/user") => {
            let (login, id, _) = known.clone().unwrap();
            ok(json!({"login": login, "id": id}))
        }
        // GitHub lists no scopes for a fine-grained token.
        ("GET", "/rate_limit") if token.starts_with("github_pat_") => (200, Vec::new(), "{}".into()),
        ("GET", "/rate_limit") => (200, vec![("X-OAuth-Scopes", known.clone().unwrap().2)], "{}".into()),
        ("GET", p) if p.starts_with("/user/memberships/orgs/") => {
            seen.kind = "membership";
            w.membership
                .get(&known.clone().unwrap().0)
                .cloned()
                .map_or_else(not_found, |(status, text)| (status, Vec::new(), text))
        }
        ("GET", p) if p.contains("/public_members/") => {
            seen.kind = "public";
            let login = p.rsplit('/').next().unwrap_or("");
            match w.public_members_status {
                Some(status) => (status, Vec::new(), String::new()),
                None if w.public_members.contains(login) => (204, Vec::new(), String::new()),
                None => not_found(),
            }
        }
        ("GET", p) if p.ends_with("/requested_reviewers") => {
            seen.kind = "requested";
            let teams: Vec<Value> = w.requested_teams.iter().map(|slug| json!({"slug": slug})).collect();
            match w.requested_status {
                Some(status) => (status, Vec::new(), NOT_APPROVED.into()),
                None => ok(json!({"users": [{"login": "alice"}], "teams": teams})),
            }
        }
        ("GET", p) if p.contains("/contents/") => {
            seen.kind = "member-file";
            w.member_file.clone().map_or_else(not_found, |text| (200, Vec::new(), text))
        }
        ("GET", p) if p.contains("/git/trees/") => {
            seen.kind = "tree";
            ok(
                json!({"truncated": false, "tree": [{"path": "OWNERS", "type": "blob", "sha": "bbbb2222"}, {"path": "pkg/a.go", "type": "blob", "sha": "cccc3333"}]}),
            )
        }
        _ => not_found(),
    };
    w.seen.push(seen);
    reply
}

impl Stub {
    fn start() -> Stub {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let port = server.server_addr().to_ip().unwrap().port();
        let world = Arc::new(Mutex::new(World { prs: 3, ..World::default() }));
        let shared = world.clone();
        std::thread::spawn(move || {
            for mut request in server.incoming_requests() {
                let world = shared.clone();
                std::thread::spawn(move || {
                    let mut body = String::new();
                    let _ = request.as_reader().read_to_string(&mut body);
                    let auth = request
                        .headers()
                        .iter()
                        .find(|h| h.field.equiv("Authorization"))
                        .map(|h| h.value.as_str().to_string())
                        .unwrap_or_default();
                    let (method, url) = (request.method().to_string(), request.url().to_string());
                    // The requests in flight are counted by token, to see what nudge allows at once.
                    let delay = {
                        let mut w = world.lock().unwrap();
                        let mine = *w.in_flight.entry(auth.clone()).and_modify(|n| *n += 1).or_insert(1);
                        let peak = w.peak.entry(auth.clone()).or_default();
                        *peak = (*peak).max(mine);
                        let total: usize = w.in_flight.values().sum();
                        w.peak_total = w.peak_total.max(total);
                        match url.as_str() {
                            "/graphql" => w.delay,
                            "/user" => w.user_delay,
                            _ => Duration::ZERO,
                        }
                    };
                    std::thread::sleep(delay);
                    let (status, headers, text) = answer(&world, &method, &url, &auth, &body);
                    *world.lock().unwrap().in_flight.get_mut(&auth).unwrap() -= 1;
                    let mut response = tiny_http::Response::from_string(text).with_status_code(status);
                    for (name, value) in headers {
                        response.add_header(tiny_http::Header::from_bytes(name.as_bytes(), value.as_bytes()).unwrap());
                    }
                    let _ = request.respond(response);
                });
            }
        });
        Stub { port, world }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap()
    }

    fn seen(&self, kind: &str) -> Vec<Seen> {
        self.world().seen.iter().filter(|s| s.kind == kind).cloned().collect()
    }

    /// The tokens that still work at the stand-in.
    fn alive(&self) -> Vec<String> {
        let mut alive: Vec<String> =
            self.world().tokens.iter().filter(|(_, t)| t.alive).map(|(token, _)| token.clone()).collect();
        alive.sort();
        alive
    }
}

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }
}

fn http(sock: &Path, method: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
    let mut stream = UnixStream::connect(sock).unwrap_or_else(|e| panic!("cannot connect to {}: {e}", sock.display()));
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut request = format!("{method} {path} HTTP/1.0\r\n");
    for (name, value) in headers {
        request += &format!("{name}: {value}\r\n");
    }
    if method != "GET" {
        request += "Content-Length: 0\r\n";
    }
    stream.write_all(format!("{request}\r\n").as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    let headers = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_string(), v.trim().to_string())).collect();
    Resp { status, headers, body: body.to_string() }
}

/// A browser as far as nudge can tell: it keeps cookies and sends them back.
#[derive(Clone)]
struct Browser {
    sock: PathBuf,
    host: String,
    jar: BTreeMap<String, String>,
}

impl Browser {
    fn send(&mut self, method: &str, path: &str, extra: &[(&str, &str)]) -> Resp {
        let cookies = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        let mut headers = vec![("Host", self.host.as_str())];
        if !cookies.is_empty() {
            headers.push(("Cookie", cookies.as_str()));
        }
        headers.extend_from_slice(extra);
        let resp = http(&self.sock, method, path, &headers);
        for (_, value) in resp.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie")) {
            let (pair, attrs) = value.split_once(';').unwrap_or((value, ""));
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            if attrs.contains("Max-Age=0") {
                self.jar.remove(name);
            } else {
                self.jar.insert(name.to_string(), value.to_string());
            }
        }
        resp
    }

    fn get(&mut self, path: &str) -> Resp {
        self.send("GET", path, &[])
    }

    /// A request as the page's script sends it.
    fn api(&mut self, path: &str) -> Resp {
        self.send("GET", path, &[("X-Nudge-Page", "1")])
    }

    fn search(&mut self, more: &str) -> Resp {
        self.api(&format!("/api/search?repo=o/r{more}"))
    }

    /// Starts a login and returns the state value that nudge sent to GitHub.
    fn begin(&mut self, next: &str) -> String {
        let resp = self.get(&format!("/auth/login?next={next}"));
        assert_eq!(resp.status, 302, "{}", resp.body);
        let to = resp.header("Location").unwrap().to_string();
        assert!(to.contains("/login/oauth/authorize?client_id=cid&") && to.contains("code_challenge_method=S256"), "{to}");
        to.split("state=").nth(1).and_then(|s| s.split('&').next()).unwrap().to_string()
    }

    /// A whole login with the code that the stand-in takes for `login`.
    fn login(&mut self, login: &str) -> Resp {
        let state = self.begin("/");
        self.get(&format!("/auth/callback?code=code-{login}&state={state}"))
    }
}

struct Nudge {
    child: Child,
    dir: PathBuf,
    sock: PathBuf,
}

fn scratch() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nudge-it-{}-{}", std::process::id(), COUNT.fetch_add(1, Ordering::SeqCst)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn command(dir: &Path, envs: &[(&str, &str)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nudge"));
    command.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", dir).envs(envs.iter().copied());
    command
}

impl Nudge {
    /// Starts nudge with a GitHub login that points at the stand-in.
    fn start(stub: &Stub, args: &[&str]) -> Nudge {
        let url = stub.url();
        Nudge::start_with(
            args,
            &[
                ("NUDGE_GITHUB_API", &url),
                ("NUDGE_GITHUB_WEB", &url),
                ("NUDGE_OAUTH_CLIENT_ID", "cid"),
                ("NUDGE_OAUTH_CLIENT_SECRET", SECRET),
            ],
            &format!("http://{HOST}"),
        )
    }

    fn start_with(args: &[&str], envs: &[(&str, &str)], url: &str) -> Nudge {
        let dir = scratch();
        let sock = dir.join("n.sock");
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let child = command(&dir, envs)
            .args(["--addr", &format!("unix:{}", sock.display()), "--url", url, "--repo", "o/r"])
            .args(["--cache-dir", dir.join("cache").to_str().unwrap()])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let nudge = Nudge { child, dir, sock };
        let until = Instant::now() + Duration::from_secs(10);
        while !nudge.sock.exists() {
            assert!(Instant::now() < until, "nudge did not start: {}", nudge.log());
            std::thread::sleep(Duration::from_millis(20));
        }
        nudge
    }

    fn browser(&self) -> Browser {
        Browser { sock: self.sock.clone(), host: HOST.to_string(), jar: BTreeMap::new() }
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
    }

    /// Asks nudge to stop, as systemd does.
    fn term(&self) {
        assert!(Command::new("kill").args(["-TERM", &self.child.id().to_string()]).status().unwrap().success());
    }

    /// Waits for nudge to end and returns its exit code.
    fn exit(&mut self) -> Option<i32> {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.code();
            }
            assert!(Instant::now() < until, "nudge did not stop: {}", self.log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn file(&self, name: &str, text: &str) -> String {
        let path = self.dir.join(name);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    }
}

impl Drop for Nudge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Waits until `check` holds, for at most `secs` seconds.
fn eventually(secs: u64, what: &str, check: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while !check() {
        assert!(Instant::now() < until, "did not happen in {secs}s: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn rows(resp: &Resp) -> usize {
    resp.json()["rows"].as_array().map_or(0, Vec::len)
}

#[test]
fn a_public_nudge_refuses_to_start_in_an_unsafe_state() {
    let _serial = serial();
    let dir = scratch();
    let invite = dir.join("invite");
    std::fs::write(&invite, "101 # alice\n").unwrap();
    let invite = invite.to_str().unwrap();
    let sock = format!("unix:{}", dir.join("n.sock").display());
    let oauth = [("NUDGE_OAUTH_CLIENT_ID", "cid"), ("NUDGE_OAUTH_CLIENT_SECRET", SECRET)];
    let refused = |args: &[&str], envs: &[(&str, &str)], why: &str| {
        let out = command(&dir, envs).args(["--addr", &sock, "--require-login"]).args(args).output().unwrap();
        let said = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(2), "{args:?} started: {said}");
        assert!(said.contains(why), "{args:?}: {said}");
        assert!(!dir.join("n.sock").exists(), "nothing listens after a refused start");
    };
    let good = ["--url", "https://nudge.example", "--invite-file", invite];
    // Without the OAuth settings nudge does not fall back to a token that it could find.
    refused(&good, &[("GITHUB_TOKEN", "ghp_canary"), ("GH_TOKEN", "ghp_canary")], "NUDGE_OAUTH_CLIENT_ID");
    refused(&good, &[("NUDGE_OAUTH_CLIENT_ID", "cid")], "NUDGE_OAUTH_CLIENT_SECRET");
    refused(&["--invite-file", invite], &oauth, "needs --url");
    refused(&["--url", "http://10.1.2.3:6090", "--invite-file", invite], &oauth, "plain http");
    refused(&["--url", "https://nudge.example"], &oauth, "who may log in");
    refused(&["--url", "https://nudge.example", "--invite-file", "/nonexistent/invite"], &oauth, "cannot read");
    refused(&["--url", "https://nudge.example", "--org", "o", "--deny-file", "/nonexistent/deny"], &oauth, "cannot read");
    for scope in ["repo", "read:org repo", "read:org,user", "admin:org"] {
        refused(&[&good[..], &["--scope", scope]].concat(), &oauth, "no scope or read:org");
    }
    for stand_in in ["NUDGE_GITHUB_API", "NUDGE_GITHUB_WEB"] {
        refused(&good, &[&oauth[..], &[(stand_in, "http://127.0.0.1:9")]].concat(), stand_in);
    }
    refused(&["--url", "https://nudge.example/path", "--invite-file", invite], &oauth, "without a path");
    let _ = std::fs::remove_dir_all(dir);

    // With everything in place it starts, also over http on loopback, and serves only its own host.
    let nudge = Nudge::start_with(
        &["--require-login", "--org", "o", "--scope", "read:org"],
        &[&oauth[..], &[("GITHUB_TOKEN", "ghp_canary")]].concat(),
        &format!("http://{HOST}"),
    );
    let config = http(&nudge.sock, "GET", "/api/config", &[("Host", HOST)]);
    assert_eq!(config.status, 200);
    let config = config.json();
    assert_eq!(
        (config["auth"].as_str(), config["locked"].as_bool(), config["login"].as_str()),
        (Some("oauth"), Some(true), None)
    );
    for other in ["localhost:6199", "127.0.0.1", "127.0.0.1:6090", "192.0.2.75:6199", "evil.example"] {
        assert_eq!(http(&nudge.sock, "GET", "/api/config", &[("Host", other)]).status, 421, "{other}");
    }
    assert!(!nudge.log().contains("canary"));
}

#[test]
fn a_token_in_the_environment_is_never_used_in_login_mode() {
    let _serial = serial();
    let stub = Stub::start();
    let dir = scratch();
    // A `gh` that would hand out a token, in front of everything else on the PATH.
    let gh = dir.join("gh");
    std::fs::write(&gh, "#!/bin/sh\necho ghp_canary_from_gh\n").unwrap();
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (url, path) = (stub.url(), format!("{}:/usr/bin:/bin", dir.display()));
    let nudge = Nudge::start_with(
        &[],
        &[
            ("NUDGE_GITHUB_API", &url),
            ("NUDGE_GITHUB_WEB", &url),
            ("NUDGE_OAUTH_CLIENT_ID", "cid"),
            ("NUDGE_OAUTH_CLIENT_SECRET", SECRET),
            ("GITHUB_TOKEN", "ghp_canary_env"),
            ("GH_TOKEN", "ghp_canary_env"),
            ("PATH", &path),
        ],
        &format!("http://{HOST}"),
    );
    let mut browser = nudge.browser();
    assert_eq!(browser.search("").status, 401, "no login, no search");
    assert_eq!(browser.login("alice").status, 302);
    assert_eq!(rows(&browser.search("")), 3);
    let world = stub.world();
    assert!(world.seen.len() >= 6, "the stand-in saw the login and the search");
    for seen in &world.seen {
        assert!(!seen.token.contains("canary") && !seen.body.contains("canary") && !seen.path.contains("canary"));
        assert!(
            seen.kind == "token" || seen.kind == "delete" || seen.token.starts_with("gho_alice_"),
            "{} {}",
            seen.kind,
            seen.path
        );
    }
    drop(world);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_login_needs_the_state_of_its_own_browser_and_works_once() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let mut browser = nudge.browser();
    // The page sends the address of the view, encoded once more.
    let state = browser.begin("%2F%3Fq%3Dis%253Aopen");
    let cookie = browser.jar["nudge_login"].clone();
    let tokens = |stub: &Stub| stub.seen("token").len();

    // Another browser has no cookie; a wrong or missing state does not match the cookie.
    let mut other = nudge.browser();
    assert_eq!(other.get(&format!("/auth/callback?code=code-alice&state={state}")).status, 400);
    assert_eq!(browser.get("/auth/callback?code=code-alice&state=0000").status, 400);
    assert_eq!(browser.get("/auth/callback?code=code-alice").status, 400);
    // A cookie that was changed, or that another server signed, does not open.
    for forged in [format!("{cookie}x"), format!("x{cookie}"), cookie.replacen('.', "A.", 1), "a.b".to_string()] {
        let mut forger = nudge.browser();
        forger.jar.insert("nudge_login".into(), forged);
        assert_eq!(forger.get(&format!("/auth/callback?code=code-alice&state={state}")).status, 400);
    }
    assert_eq!(tokens(&stub), 0, "none of these made nudge ask GitHub for a token");

    // The login itself, then the same cookie and state once more.
    let mut again = nudge.browser();
    again.jar.insert("nudge_login".into(), cookie.clone());
    let done = again.get(&format!("/auth/callback?code=code-alice&state={state}"));
    assert_eq!((done.status, done.header("Location")), (302, Some("/?q=is%3Aopen")));
    assert!(!again.jar.contains_key("nudge_login") && again.jar.contains_key("nudge_sid"));
    let mut replay = nudge.browser();
    replay.jar.insert("nudge_login".into(), cookie);
    let second = replay.get(&format!("/auth/callback?code=code-alice&state={state}"));
    assert_eq!(second.status, 400);
    assert!(second.body.contains("completed already"), "{}", second.body);
    assert_eq!(tokens(&stub), 1, "the second use did not reach GitHub");
    // A code that GitHub refuses leaves no session, and its state can be used for a real login.
    let mut wrong = nudge.browser();
    let state = wrong.begin("/");
    let refused = wrong.get(&format!("/auth/callback?code=made-up&state={state}"));
    assert_eq!(refused.status, 502);
    // The stand-in repeats the code in its description, and nudge passes on GitHub's error code only.
    assert!(refused.body.contains("bad_verification_code") && !refused.body.contains("made-up"), "{}", refused.body);
    assert!(!wrong.jar.contains_key("nudge_sid"));
    // GitHub's own error comes back as a short text, whatever the address says.
    let denied = wrong.get("/auth/callback?error=access_denied&error_description=%3Cb%3Eclick+https%3A%2F%2Fevil.example");
    assert_eq!(denied.status, 400);
    assert!(!denied.body.contains("evil") && denied.body.contains("denied"), "{}", denied.body);
}

#[test]
fn an_address_that_is_not_ascii_does_not_stop_the_server() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let mut browser = nudge.browser();
    // The old code panicked when the redirect after a login held text that is not ASCII,
    // and every panic kept one of its 64 request slots. 70 such logins are more than it had.
    for _ in 0..70 {
        let state = browser.begin("/%C3%A9%F0%9F%98%80");
        let done = browser.get(&format!("/auth/callback?code=code-alice&state={state}"));
        assert_eq!((done.status, done.header("Location")), (302, Some("/")));
    }
    // A line break or a blank cannot get into a header either.
    for next in ["/%0d%0aSet-Cookie:%20x=y", "/a%20b", "/%00"] {
        let state = browser.begin(next);
        let done = browser.get(&format!("/auth/callback?code=code-alice&state={state}"));
        assert_eq!((done.status, done.header("Location")), (302, Some("/")), "{next}");
        assert!(!done.headers.iter().any(|(_, v)| v.contains("x=y")));
    }
    // A login that starts on another name of the server moves to the name of --url.
    let moved = http(&nudge.sock, "GET", "/auth/login?next=/%C3%A9", &[("Host", "localhost:6199")]);
    assert_eq!((moved.status, moved.header("Location")), (302, Some("http://127.0.0.1:6199/auth/login?next=/%C3%A9")));
    assert_eq!(rows(&browser.search("")), 3, "the server still answers");
    assert!(!nudge.log().contains("panic"), "{}", nudge.log());
}

#[test]
fn the_api_answers_only_to_the_page_and_a_logout_only_to_its_origin() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let mut browser = nudge.browser();
    assert_eq!(browser.login("alice").status, 302);
    let seen_before = stub.seen("search").len();
    for path in ["/api/search?repo=o/r", "/api/progress?rid=abc"] {
        let plain = browser.get(path);
        assert_eq!(plain.status, 403, "{path}");
        assert!(plain.json()["error"].as_str().unwrap().contains("own page"));
    }
    assert_eq!(stub.seen("search").len(), seen_before, "a request without the header costs no points");
    assert_eq!(browser.api("/api/progress?rid=abc").status, 200);
    assert_eq!(rows(&browser.search("")), 3);
    // The address of a view is the page, which stays open to a plain request.
    assert_eq!(browser.get("/?q=is%3Aopen&sort=-score").status, 200);

    let token = stub.alive();
    assert_eq!(token.len(), 1);
    for origin in [None, Some("https://evil.example"), Some("http://127.0.0.1:6198"), Some("null")] {
        let headers: Vec<(&str, &str)> = origin.iter().map(|o| ("Origin", *o)).collect();
        assert_eq!(browser.send("POST", "/auth/logout", &headers).status, 403, "{origin:?}");
    }
    assert_eq!(rows(&browser.search("")), 3, "the session is still there");
    assert_eq!(browser.send("POST", "/auth/logout", &[("Origin", &format!("http://{HOST}"))]).status, 204);
    assert_eq!(browser.search("").status, 401);
    assert!(stub.alive().is_empty(), "the logout deleted the token at GitHub");
}

#[test]
fn a_token_without_read_org_gets_the_query_without_the_team_name() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let mut browser = nudge.browser();
    assert_eq!(browser.login("alice").status, 302);
    let found = browser.search("");
    assert_eq!(rows(&found), 3);
    let details = stub.seen("details");
    assert_eq!(details.len(), 1);
    assert!(
        !details[0].body.contains("Team")
            && !details[0].body.contains("slug")
            && details[0].body.contains("__typename ... on User")
    );
    assert!(stub.seen("teams").is_empty(), "the teams are not asked for");
    let warnings = found.json()["warnings"].to_string();
    assert!(warnings.contains("3 review requests") && warnings.contains("nothing to change on your side"), "{warnings}");
    assert_eq!(found.json()["teams"], 0);

    // With read:org the query names the team, and the teams of the user are read.
    stub.world().scope = "read:org".into();
    let nudge = Nudge::start(&stub, &["--scope", "read:org"]);
    let mut scoped = nudge.browser();
    assert_eq!(scoped.login("bob").status, 302);
    let found = scoped.search("");
    assert_eq!(rows(&found), 3);
    let details = stub.seen("details");
    assert!(details[1].token.starts_with("gho_bob_") && details[1].body.contains("... on Team { slug }"));
    assert_eq!(stub.seen("teams").len(), 1);
    assert!(!found.json()["warnings"].to_string().contains("hides"));
    assert_eq!(found.json()["teams"], 1);
    // Every query was answered at once: none was refused and sent a second time.
    assert_eq!(stub.seen("details").len(), 2);
}

#[test]
fn an_operator_token_that_cannot_read_team_names_falls_back_to_the_second_query() {
    let _serial = serial();
    let stub = Stub::start();
    // GitHub lists no scopes for a fine-grained token, so nudge learns it from the refusal.
    stub.world()
        .tokens
        .insert("github_pat_op".into(), Issued { login: "alice".into(), id: 101, scope: String::new(), alive: true });
    let url = stub.url();
    let nudge = Nudge::start_with(
        &[],
        &[("NUDGE_GITHUB_API", &url), ("NUDGE_GITHUB_WEB", &url), ("GITHUB_TOKEN", "github_pat_op")],
        &format!("http://{HOST}"),
    );
    let mut browser = nudge.browser();
    let found = browser.search("");
    assert_eq!(rows(&found), 3, "{}", found.body);
    let details = stub.seen("details");
    assert_eq!(details.len(), 2, "one refused query and one without the team name");
    assert!(details[0].body.contains("Team") && !details[1].body.contains("Team"));
    assert!(found.json()["warnings"].to_string().contains("The token of this nudge needs the read:org scope"));
    assert_eq!(rows(&browser.search("&refresh=1")), 3);
    assert!(stub.seen("teams").is_empty());
    // Token mode has no login and no queue; the page header is still required.
    assert_eq!(browser.get("/api/search?repo=o/r").status, 403);
    assert_eq!(browser.get("/auth/login").status, 404);
}

/// A stand-in where alice and bob may log in, with a team file that lists alice, dave and erin.
fn stub_with_team_file() -> Stub {
    let stub = Stub::start();
    {
        let mut world = stub.world();
        world.public_members.extend(["alice".to_string(), "bob".to_string()]);
        world.team_file = Some("teams:\n  SIG X:\n    members:\n    - Alice\n    - dave\n    maintainers:\n    - erin\n".into());
        world.requested_teams = vec!["Sig-X".into()];
    }
    stub
}

const TEAM_FILES: [&str; 4] = ["--org", "o", "--team-files", "o/org:config/o"];

#[test]
fn without_read_org_the_team_files_and_the_requested_reviewers_give_the_team_requests() {
    let _serial = serial();
    let stub = stub_with_team_file();
    let nudge = Nudge::start(&stub, &TEAM_FILES);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    // erin is asked only through the team, so the team is the ping of every row.
    let found = alice.search("&user=erin");
    assert_eq!(rows(&found), 3, "{}", found.body);
    let json = found.json();
    for row in json["rows"].as_array().unwrap() {
        assert_eq!(row["ping"], "team", "{row}");
        assert!(row["evidence"].as_array().unwrap().iter().any(|e| e["kind"] == "team" && e["by"] == "sig-x"), "{row}");
    }
    assert_eq!((&json["teams"], &json["hidden"], &json["resolved"]), (&json!(1), &json!(3), &json!(3)));
    assert_eq!(json["warnings"], json!([]), "no note when every hidden reviewer was found");
    let requested = stub.seen("requested");
    assert_eq!(requested.len(), 3);
    let path = "/repos/o/r/pulls/7/requested_reviewers?per_page=100";
    assert!(requested.iter().all(|r| r.path == path && r.token.starts_with("gho_alice_")));
    let files = stub.seen("team-files");
    assert_eq!(files.len(), 1);
    assert!(files[0].body.contains("HEAD:config/o") && files[0].token.starts_with("gho_alice_"), "{}", files[0].body);
    // The query of the details is still the one without the team name.
    assert!(stub.seen("details").iter().all(|d| !d.body.contains("Team")) && stub.seen("teams").is_empty());

    // The teams are kept with the details: the same search asks GitHub for neither again.
    assert_eq!(alice.search("&user=erin").json()["resolved"], 3);
    assert_eq!((stub.seen("requested").len(), stub.seen("details").len()), (3, 1));
    // alice is asked by name and through the team.
    let own = alice.search("").json();
    assert_eq!(own["rows"][0]["reasons"], json!(["requested", "team", "owner"]), "{own}");

    // carol is in no team, so no hidden reviewer can be a team of carol: nothing is asked, and there is no note.
    let mut bob = nudge.browser();
    assert_eq!(bob.login("bob").status, 302);
    let found = bob.search("&user=carol").json();
    assert_eq!((&found["teams"], &found["hidden"], &found["resolved"]), (&json!(0), &json!(3), &json!(0)));
    assert_eq!(found["warnings"], json!([]));
    assert_eq!(stub.seen("requested").len(), 6, "three for each user that alice searched for, none for carol");
    assert_eq!(stub.seen("team-files").len(), 1, "the copy of the team files serves every visitor");
    let log = nudge.log();
    assert!(log.contains("search route=/api/search id=101 repo=o/r status=200 prs=3"), "{log}");
    assert!(log.contains(" teams=1 hidden=3 resolved=3\n") && log.contains(" teams=0 hidden=3 resolved=0\n"), "{log}");

    // GitHub names more teams than the details had hidden reviewers: none of them is dropped.
    stub.world().requested_teams = vec!["other-team".into(), "sig-x".into()];
    let found = alice.search("&user=dave").json();
    assert_eq!((&found["rows"][0]["ping"], &found["resolved"]), (&json!("team"), &json!(6)), "{found}");
    assert_eq!(found["warnings"], json!([]));
}

#[test]
fn a_hidden_reviewer_that_github_names_no_team_for_stays_in_the_note() {
    let _serial = serial();
    let stub = stub_with_team_file();
    stub.world().requested_teams.clear();
    let nudge = Nudge::start(&stub, &TEAM_FILES);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    let found = alice.search("&user=erin").json();
    assert_eq!((found["rows"].as_array().unwrap().len(), &found["rows"][0]["ping"]), (3, &json!("none")));
    let warnings = found["warnings"].to_string();
    assert!(warnings.contains("3 review requests in this list have a reviewer that GitHub does not show"), "{warnings}");
    assert!(warnings.contains("a team of erin") && !warnings.contains("not matched"), "{warnings}");
    assert_eq!((&found["teams"], &found["hidden"], &found["resolved"]), (&json!(1), &json!(3), &json!(0)));

    // The same holds when GitHub refuses the call, as an organization can for an app it has not approved.
    stub.world().requested_status = Some(403);
    let found = alice.search("").json();
    assert_eq!(found["rows"][0]["reasons"], json!(["requested", "owner"]), "{found}");
    assert!(found["warnings"].to_string().contains("3 review requests in this list"), "{found}");
    assert_eq!(stub.seen("requested").len(), 6);

    // A token that GitHub rejects at this call ends the session, as it does at any other call.
    stub.world().requested_status = Some(401);
    let rejected = alice.search("&user=dave");
    assert_eq!(rejected.status, 401, "{}", rejected.body);
    assert!(nudge.log().contains("session-end id=101 why=token-rejected"), "{}", nudge.log());
    assert_eq!(alice.get("/api/config").json()["login"], Value::Null);
}

#[test]
fn team_files_that_cannot_be_read_leave_the_team_requests_unmatched_and_say_so() {
    let _serial = serial();
    let stub = stub_with_team_file();
    stub.world().team_file = None;
    let nudge = Nudge::start(&stub, &TEAM_FILES);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    let found = alice.search("&user=erin").json();
    assert_eq!((found["rows"].as_array().unwrap().len(), &found["rows"][0]["ping"]), (3, &json!("none")));
    let warnings = found["warnings"].to_string();
    assert!(warnings.contains("the team files of o could not be read (GitHub: o/org has no directory config/o)"), "{warnings}");
    assert_eq!((&found["teams"], &found["hidden"], &found["resolved"]), (&json!(0), &json!(3), &json!(0)));
    // The read is not tried again at once, and without the teams of a user no pull request is asked about.
    let again = alice.search("").json()["warnings"].to_string();
    assert!(again.contains("an earlier read failed"), "{again}");
    assert_eq!((stub.seen("team-files").len(), stub.seen("requested").len()), (1, 0));

    // An answer that lacks a directory is not taken for the whole, with an error beside it or without.
    stub.world().team_file = Some("teams:\n  SIG X:\n    members:\n    - erin\n".into());
    for (with_error, said) in [(true, "Something went wrong"), (false, "did not list a directory in config/o of o/org")] {
        stub.world().team_dir_lost = Some(with_error);
        let nudge = Nudge::start(&stub, &TEAM_FILES);
        let mut alice = nudge.browser();
        assert_eq!(alice.login("alice").status, 302);
        let found = alice.search("&user=zed").json();
        assert!(found["warnings"].to_string().contains(said), "{found}");
        assert_eq!(found["teams"], 0, "zed is in a team of the part that GitHub did send");
    }

    // The flag belongs to the organization rule of the login.
    let out = command(&nudge.dir, &[]).args(["--team-files", "o/org:config/o"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("--team-files needs --org"), "{out:?}");
    let out = command(&nudge.dir, &[]).args(["--org", "o", "--team-files", "config/o"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains("must look like owner/name:path"), "{out:?}");
}

#[test]
fn admission_without_a_scope_asks_for_public_membership_and_then_the_member_file() {
    let _serial = serial();
    let stub = Stub::start();
    {
        let mut world = stub.world();
        world.public_members.insert("alice".into());
        world.member_file = Some("admins:\n- Bob\nmembers:\n- erin\n".into());
        world.membership.insert("alice".into(), (200, "{\"state\":\"active\"}".into()));
    }
    let nudge = Nudge::start(&stub, &["--org", "o", "--member-file", "o/org:config/o/org.yaml"]);
    let login = |who: &str| {
        let mut browser = nudge.browser();
        let resp = browser.login(who);
        (resp.status, resp.body, browser)
    };
    let (status, _, mut alice) = login("alice");
    assert_eq!(status, 302);
    assert_eq!(rows(&alice.search("")), 3);
    let (status, _, mut bob) = login("bob");
    assert_eq!(status, 302, "listed in the member file, with another case");
    assert_eq!(rows(&bob.search("")), 3);
    assert_eq!(stub.seen("member-file").len(), 1);
    assert!(stub.seen("member-file")[0].path.starts_with("/repos/o/org/contents/config/o/org.yaml"));

    let (status, body, carol) = login("carol");
    assert_eq!(status, 403);
    assert!(body.contains("public member file") && !carol.jar.contains_key("nudge_sid"), "{body}");
    assert_eq!(stub.seen("member-file").len(), 1, "the copy of the member file is used again");
    // No answer about public membership is no decision, also for a listed name.
    stub.world().public_members_status = Some(500);
    let (status, body, erin) = login("erin");
    assert_eq!(status, 503);
    assert!(body.contains("Try again later") && !erin.jar.contains_key("nudge_sid"), "{body}");
    stub.world().public_members_status = None;

    assert!(stub.seen("membership").is_empty(), "the membership call is not sent without read:org");
    assert_eq!(stub.alive().len(), 2, "the tokens of the two refused logins were deleted at once: {:?}", stub.alive());
    let log = nudge.log();
    for line in [
        "login route=/auth/callback id=101 rule=public-membership",
        "login route=/auth/callback id=102 rule=member-file",
        "refused route=/auth/callback id=103 rule=member-file",
        "refused route=/auth/callback id=105 rule=no-answer",
        "search route=/api/search id=101 repo=o/r status=200 prs=3",
    ] {
        assert!(log.contains(line), "{line} is missing in:\n{log}");
    }
    let about = alice.get("/api/config").json()["about"].to_string();
    assert!(about.contains("public member file") && about.contains("no scope"), "{about}");
}

#[test]
fn admission_with_read_org_follows_githubs_answer_about_membership() {
    let _serial = serial();
    let stub = Stub::start();
    {
        let mut world = stub.world();
        world.scope = "read:org".into();
        world.member_file = Some("members:\n- bob\n- carol\n- dave\n- erin\n".into());
        world.membership.insert("alice".into(), (200, "{\"state\":\"active\"}".into()));
        world.membership.insert("bob".into(), (200, "{\"state\":\"pending\"}".into()));
        world.membership.insert("dave".into(), (403, NOT_APPROVED.into()));
        world.membership.insert("erin".into(), (500, "{}".into()));
    }
    let nudge = Nudge::start(&stub, &["--org", "o", "--member-file", "o/org:config/o/org.yaml", "--scope", "read:org"]);
    let login = |who: &str| {
        let mut browser = nudge.browser();
        let resp = browser.login(who);
        (resp.status, resp.body)
    };
    assert_eq!(login("alice").0, 302);
    // Pending and not found are definite: the member file lists both names and is not read.
    let (status, body) = login("bob");
    assert_eq!(status, 403);
    assert!(body.contains("not accepted yet"), "{body}");
    let (status, body) = login("carol");
    assert_eq!(status, 403);
    assert!(body.contains("is not a member"), "{body}");
    assert!(stub.seen("public").is_empty() && stub.seen("member-file").is_empty());
    // The recorded answer of an app that the organization has not approved goes on to the file.
    assert_eq!(login("dave").0, 302);
    assert_eq!((stub.seen("public").len(), stub.seen("member-file").len()), (1, 1));
    // A server error is no decision.
    assert_eq!(login("erin").0, 503);
    assert_eq!((stub.seen("public").len(), stub.seen("member-file").len()), (1, 1));
    assert_eq!(stub.alive(), ["gho_alice_1", "gho_dave_4"]);
    let log = nudge.log();
    assert!(log.contains("id=101 rule=membership") && log.contains("id=104 rule=member-file"), "{log}");
    assert!(log.contains("refused route=/auth/callback id=102 rule=membership"), "{log}");
}

#[test]
fn the_deny_file_wins_and_a_changed_file_applies_to_sessions_and_waiting_searches() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().public_members.insert("carol".into());
    let dir = scratch();
    let (invite, deny) = (dir.join("invite"), dir.join("deny"));
    std::fs::write(&invite, "101 # alice\n102 # bob\n").unwrap();
    std::fs::write(&deny, "102 # bob\n").unwrap();
    let nudge = Nudge::start(
        &stub,
        &["--org", "o", "--invite-file", invite.to_str().unwrap(), "--deny-file", deny.to_str().unwrap(), "--max-in-flight", "2"],
    );
    let (mut alice, mut bob, mut carol, mut dave) = (nudge.browser(), nudge.browser(), nudge.browser(), nudge.browser());
    assert_eq!(alice.login("alice").status, 302, "invited");
    let denied = bob.login("bob");
    assert_eq!(denied.status, 403, "denied although invited");
    assert!(denied.body.contains("cannot use this nudge"));
    assert_eq!(carol.login("carol").status, 302, "a public member");
    assert_eq!(dave.login("dave").status, 403, "neither invited nor a member");
    assert_eq!(stub.alive(), ["gho_alice_1", "gho_carol_3"]);
    assert_eq!(stub.seen("public").len(), 2, "the files decide for alice and bob without a question to GitHub");

    // The deny file changes while carol's search waits behind alice's.
    stub.world().delay = Duration::from_millis(1500);
    let first = std::thread::spawn({
        let mut alice = alice.clone();
        move || alice.search("").status
    });
    std::thread::sleep(Duration::from_millis(300));
    let waiting = std::thread::spawn({
        let mut carol = carol.clone();
        move || carol.search("")
    });
    std::thread::sleep(Duration::from_millis(300));
    std::fs::write(&deny, "102 # bob\n103 # carol, added\n").unwrap();
    assert_eq!(first.join().unwrap(), 200);
    let waited = waiting.join().unwrap();
    assert_eq!(waited.status, 403, "{}", waited.body);
    assert!(stub.seen("search").iter().all(|s| !s.token.starts_with("gho_carol")), "the search that waited never ran");
    stub.world().delay = Duration::ZERO;
    // The session of the denied account ends with its next request, and its token is deleted.
    assert_eq!(carol.api("/api/progress?rid=x").status, 403);
    eventually(5, "carol's token is deleted", || stub.alive() == ["gho_alice_1"]);
    assert_eq!(carol.search("").status, 401);

    // A file that cannot be read keeps the last good copy; an account taken off the invite
    // file is asked about again, and alice is no member.
    std::fs::write(&deny, "this is not a list of ids\n").unwrap();
    std::fs::write(&invite, "102 # bob\n").unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(carol.login("carol").status, 403, "still denied");
    let gone = alice.search("");
    assert_eq!(gone.status, 403, "{}", gone.body);
    eventually(5, "alice's token is deleted", || stub.alive().is_empty());
    let log = nudge.log();
    assert!(log.contains("the last good copy with 2 accounts stays in use"), "{log}");
    assert!(
        log.contains("refused route=session id=103 rule=deny-file")
            && log.contains("session-end id=103 why=deny-file token-deleted=204"),
        "{log}"
    );
    assert!(log.contains("refused route=session id=101 rule=public-membership"), "{log}");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn every_way_a_session_ends_deletes_its_token_at_github() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &["--session-idle", "3"]);
    // A new login in a browser ends the session that the browser had before.
    let mut browser = nudge.browser();
    assert_eq!(browser.login("alice").status, 302);
    assert_eq!(browser.login("alice").status, 302);
    assert_eq!(stub.alive(), ["gho_alice_2"]);
    // An account has at most 5 sessions, and one more login ends the oldest.
    let mut others: Vec<Browser> = (0..5).map(|_| nudge.browser()).collect();
    for other in &mut others {
        assert_eq!(other.login("alice").status, 302);
    }
    assert_eq!(stub.alive(), ["gho_alice_3", "gho_alice_4", "gho_alice_5", "gho_alice_6", "gho_alice_7"]);
    assert_eq!(browser.search("").status, 401, "the oldest session is gone");
    assert_eq!(rows(&others[4].search("")), 3);
    // Another account is not counted against alice.
    let mut bob = nudge.browser();
    assert_eq!(bob.login("bob").status, 302);
    assert_eq!(stub.alive().len(), 6);
    // A session that is not used ends by itself.
    eventually(10, "the idle sessions end", || stub.alive().is_empty());
    assert_eq!(others[4].search("").status, 401);
    let log = nudge.log();
    for (why, count) in [("replaced", 1), ("limit", 1), ("idle", 6)] {
        assert_eq!(log.matches(&format!("why={why} token-deleted=204")).count(), count, "{why}:\n{log}");
    }
}

#[test]
fn an_admission_is_checked_again_when_its_time_has_passed() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().public_members.extend(["alice".to_string(), "bob".to_string()]);
    // An answer of GitHub admits for one second here, and for one hour by default.
    let nudge = Nudge::start(&stub, &["--org", "o", "--recheck", "1"]);
    let (mut alice, mut bob) = (nudge.browser(), nudge.browser());
    assert_eq!(alice.login("alice").status, 302);
    assert_eq!(bob.login("bob").status, 302);
    assert_eq!(rows(&alice.search("")), 3);
    assert_eq!(stub.seen("public").len(), 2, "one question for each login, none for the search");
    std::thread::sleep(Duration::from_millis(1200));
    assert_eq!(rows(&alice.search("")), 3, "still a public member");
    assert_eq!(stub.seen("public").len(), 3, "asked again after the time had passed");

    // Alice hides or loses her membership: the next check refuses her and deletes her token.
    stub.world().public_members.remove("alice");
    std::thread::sleep(Duration::from_millis(1200));
    let refused = alice.search("");
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert!(refused.json()["error"].as_str().unwrap().contains("does not show a membership"));
    assert_eq!(stub.alive(), ["gho_bob_2"]);
    assert_eq!(alice.search("").status, 401);

    // GitHub gives no answer for bob: the admission that ran out is not extended, and the
    // session is not ended either.
    stub.world().public_members_status = Some(500);
    let unknown = bob.search("");
    assert_eq!(unknown.status, 503, "{}", unknown.body);
    assert!(unknown.json()["error"].as_str().unwrap().contains("Try again later"));
    assert_eq!(stub.alive(), ["gho_bob_2"]);
    let asked = stub.seen("public").len();
    assert_eq!(bob.search("").status, 503);
    assert_eq!(stub.seen("public").len(), asked, "the question is not repeated at once");
    let log = nudge.log();
    assert!(log.contains("refused route=session id=101 rule=public-membership") && !log.contains("session-end id=102"), "{log}");
}

#[test]
fn a_token_that_github_rejects_ends_the_session() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    assert_eq!(rows(&alice.search("")), 3);
    // The visitor withdraws the access at GitHub.
    stub.world().tokens.get_mut("gho_alice_1").unwrap().alive = false;
    let rejected = alice.search("&refresh=1");
    assert_eq!(rejected.status, 401, "{}", rejected.body);
    assert_eq!(rejected.json()["login"], true);
    assert!(nudge.log().contains("session-end id=101 why=token-rejected token-deleted=404"), "{}", nudge.log());
    assert_eq!(alice.get("/api/config").json()["login"], Value::Null);
}

#[test]
fn an_orderly_stop_deletes_every_token_and_removes_the_socket() {
    let _serial = serial();
    let stub = Stub::start();
    let mut nudge = Nudge::start(&stub, &[]);
    for who in ["alice", "bob", "carol"] {
        assert_eq!(nudge.browser().login(who).status, 302);
    }
    assert_eq!(stub.alive().len(), 3);
    nudge.term();
    assert_eq!(nudge.exit(), Some(0));
    assert!(stub.alive().is_empty(), "{:?}", stub.alive());
    assert!(!nudge.sock.exists(), "the socket is removed");
    let log = nudge.log();
    assert!(log.contains("stopping, 3 sessions end") && log.matches("why=stop token-deleted=204").count() == 3, "{log}");
}

#[test]
fn a_stop_waits_for_a_login_that_is_under_way() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().user_delay = Duration::from_millis(1500);
    let mut nudge = Nudge::start(&stub, &[]);
    assert_eq!(nudge.browser().login("bob").status, 302);
    // The login of alice has its token and waits for GitHub to name the account when the stop comes.
    let mut alice = nudge.browser();
    let login = std::thread::spawn(move || alice.login("alice"));
    eventually(5, "the token of the second login", || stub.seen("token").len() == 2);
    assert_eq!(stub.alive().len(), 2);
    nudge.term();
    let late = login.join().unwrap();
    assert_eq!(late.status, 503, "{}", late.body);
    assert!(late.body.contains("stopping") && late.header("Set-Cookie").is_none_or(|c| !c.contains("nudge_sid")));
    assert_eq!(nudge.exit(), Some(0));
    assert!(stub.alive().is_empty(), "the token of the login under way is deleted too: {:?}", stub.alive());
    assert!(!nudge.log().contains("tokens left alive"), "{}", nudge.log());
}

#[test]
fn a_token_that_github_did_not_delete_is_tried_again() {
    let _serial = serial();
    let stub = Stub::start();
    // The sessions are looked through every 750 ms with this idle time, and so are the leftover tokens.
    let mut nudge = Nudge::start(&stub, &["--session-idle", "3"]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    stub.world().delete_fails = 2;
    assert_eq!(alice.send("POST", "/auth/logout", &[("Origin", &format!("http://{HOST}"))]).status, 204);
    assert_eq!(alice.search("").status, 401, "the session is over whatever GitHub answered");
    assert_eq!(stub.alive(), ["gho_alice_1"]);
    eventually(10, "the deletion at the third request", || stub.alive().is_empty());
    assert_eq!(stub.seen("delete").len(), 3);
    eventually(5, "the log line of the retry", || nudge.log().contains("token-retry id=101 token-deleted=204 tries=2"));
    assert!(nudge.log().contains("session-end id=101 why=logout token-deleted=503"), "{}", nudge.log());

    // A stop says how many tokens GitHub did not delete.
    assert_eq!(nudge.browser().login("bob").status, 302);
    stub.world().delete_fails = 100;
    nudge.term();
    assert_eq!(nudge.exit(), Some(0));
    assert_eq!(stub.alive(), ["gho_bob_2"]);
    assert!(nudge.log().contains("stopping, tokens left alive at GitHub: 1"), "{}", nudge.log());
}

#[test]
fn a_token_with_a_scope_that_was_not_asked_for_is_deleted() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().expires_in = Some(200);
    let nudge = Nudge::start(&stub, &[]);
    // nudge asks for no scope, and GitHub answers with a token that has one.
    stub.world().scope = "read:org".into();
    let mut alice = nudge.browser();
    let refused = alice.login("alice");
    assert_eq!(refused.status, 403, "{}", refused.body);
    assert!(refused.body.contains("/settings/connections/applications/cid"), "{}", refused.body);
    assert!(!alice.jar.contains_key("nudge_sid") && stub.alive().is_empty());
    assert!(stub.seen("rest").is_empty(), "the token was not used");

    // The same holds for the token of a refresh.
    stub.world().scope = String::new();
    let mut bob = nudge.browser();
    assert_eq!(bob.login("bob").status, 302);
    stub.world().scope = "repo".into();
    let ended = bob.search("");
    assert_eq!((ended.status, ended.json()["login"].as_bool()), (401, Some(true)));
    assert!(stub.alive().is_empty(), "{:?}", stub.alive());
    let log = nudge.log();
    assert!(log.contains("refused route=/auth/callback rule=scope") && log.contains("refused route=session id=102 rule=scope"));
    assert!(log.contains("session-end id=102 why=scope token-deleted=204"), "{log}");
}

#[test]
fn a_token_is_renewed_before_it_expires_and_a_passing_failure_keeps_the_session() {
    let _serial = serial();
    let stub = Stub::start();
    // Less than the five minutes before the end at which nudge renews, so the next request renews.
    stub.world().expires_in = Some(200);
    let nudge = Nudge::start(&stub, &[]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    // GitHub does not answer token requests: the session goes on with the token it has.
    stub.world().token_endpoint_down = true;
    assert_eq!(rows(&alice.search("")), 3);
    assert_eq!(stub.seen("token").len(), 2, "the login and one refresh that failed");
    assert_eq!(rows(&alice.search("&refresh=1")), 3);
    assert_eq!(stub.seen("token").len(), 2, "the refresh is not tried again at once");
    assert_eq!(stub.alive(), ["gho_alice_1"]);
    stub.world().token_endpoint_down = false;

    // A refresh that works replaces the token, and the old one is never sent again.
    let mut bob = nudge.browser();
    assert_eq!(bob.login("bob").status, 302);
    assert_eq!(rows(&bob.search("")), 3);
    assert_eq!(stub.alive(), ["gho_alice_1", "gho_bob_3"]);
    let world = stub.world();
    let of_bob: Vec<&Seen> = world.seen.iter().filter(|s| s.token.contains("bob")).collect();
    assert!(of_bob.iter().filter(|s| s.kind != "rest").all(|s| s.token == "gho_bob_3"), "the search used the new token");
    assert!(of_bob.iter().any(|s| s.token == "gho_bob_2" && s.path == "/user"), "the login used the first token");
    drop(world);

    // A refresh that GitHub refuses for good ends the session.
    stub.world().refuse_refresh = true;
    let mut carol = nudge.browser();
    assert_eq!(carol.login("carol").status, 302);
    let refused = carol.search("");
    assert_eq!(refused.status, 401);
    assert_eq!(refused.json()["login"], true);
    assert_eq!(stub.alive(), ["gho_alice_1", "gho_bob_3"]);
    let log = nudge.log();
    assert!(log.contains("session-end id=103 why=refresh-refused token-deleted=204"), "{log}");
    assert!(log.contains("token-refresh id=101 status=failed") && log.contains("token-refresh id=102 status=ok"), "{log}");
    drop(nudge);

    // The time before the expiry at which nudge renews is a setting.
    stub.world().refuse_refresh = false;
    let nudge = Nudge::start(&stub, &["--refresh-ahead", "100"]);
    let mut dave = nudge.browser();
    assert_eq!(dave.login("dave").status, 302);
    let before = stub.seen("token").len();
    assert_eq!(rows(&dave.search("")), 3);
    assert_eq!(stub.seen("token").len(), before, "a token with 200 seconds left is not renewed 100 seconds ahead");
}

#[test]
fn a_flood_of_made_up_login_codes_stops_at_the_cap_and_a_refresh_still_works() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().expires_in = Some(200);
    // Six token requests an hour: four for logins, and two that only refreshes may use.
    let nudge = Nudge::start(&stub, &["--token-requests", "6"]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    let mut flood = nudge.browser();
    let statuses: Vec<u16> = (0..10)
        .map(|i| {
            let state = flood.begin("/");
            flood.get(&format!("/auth/callback?code=made-up-{i}&state={state}")).status
        })
        .collect();
    assert_eq!(statuses, [502, 502, 502, 503, 503, 503, 503, 503, 503, 503]);
    assert_eq!(stub.seen("token").len(), 4, "the flood reached GitHub three times and then stopped");
    // A real login waits too, until the hour has moved on.
    let mut bob = nudge.browser();
    let held = bob.login("bob");
    assert_eq!(held.status, 503);
    assert!(held.body.contains("Too many logins"), "{}", held.body);
    assert_eq!(stub.seen("token").len(), 4);
    // The person who is logged in is not locked out: the refresh goes out and works.
    assert_eq!(rows(&alice.search("")), 3);
    let tokens = stub.seen("token");
    assert_eq!(tokens.len(), 5);
    assert!(tokens[4].body.contains("grant_type=refresh_token"));
    assert_eq!(stub.alive(), ["gho_alice_2"]);
    assert!(nudge.log().contains("refused route=/auth/callback rule=token-cap"));
}

#[test]
fn two_accounts_search_at_once_and_each_stays_within_its_share() {
    let _serial = serial();
    let stub = Stub::start();
    {
        let mut world = stub.world();
        world.prs = 60;
        world.delay = Duration::from_millis(120);
    }
    // One request is kept for logins, which leaves four for searches and two accounts at once.
    let nudge = Nudge::start(&stub, &["--max-in-flight", "5", "--per-account", "2"]);
    let (mut alice, mut bob) = (nudge.browser(), nudge.browser());
    assert_eq!(alice.login("alice").status, 302);
    assert_eq!(bob.login("bob").status, 302);
    let searches: Vec<_> = [alice, bob].into_iter().map(|mut b| std::thread::spawn(move || b.search(""))).collect();
    for search in searches {
        let found = search.join().unwrap();
        assert_eq!((found.status, rows(&found)), (200, 60), "{}", found.body);
    }
    let world = stub.world();
    assert_eq!(world.peak["Bearer gho_alice_1"], 2, "six batches of details wait for two requests at a time");
    assert_eq!(world.peak["Bearer gho_bob_2"], 2);
    assert!(world.peak_total <= 4, "{}", world.peak_total);
    // The two searches ran at the same time, not one after the other.
    let span = |who: &str| {
        let times: Vec<Instant> =
            world.seen.iter().filter(|s| s.kind != "rest" && s.kind != "token" && s.token.contains(who)).map(|s| s.at).collect();
        (*times.iter().min().unwrap(), *times.iter().max().unwrap())
    };
    let ((a_first, a_last), (b_first, b_last)) = (span("alice"), span("bob"));
    assert!(a_first < b_last && b_first < a_last);
}

#[test]
fn one_account_runs_one_search_shares_an_identical_one_and_queues_two_more() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().delay = Duration::from_millis(400);
    let nudge = Nudge::start(&stub, &["--max-in-flight", "5"]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    let start = |more: &'static str| {
        let mut alice = alice.clone();
        let handle = std::thread::spawn(move || alice.search(more));
        std::thread::sleep(Duration::from_millis(100));
        handle
    };
    let running = start("&q=is:open&rid=aaa");
    let same = start("&q=is:open&rid=sss");
    let second = start("&q=is:closed&rid=bbb");
    let third = start("&q=is:merged&rid=ccc");
    // A fourth search of the account is turned away at once.
    let fourth = alice.search("&q=is:draft");
    assert_eq!(fourth.status, 429, "{}", fourth.body);
    // While they wait, the page can show the place in the queue.
    let place = alice.api("/api/progress?rid=bbb").json();
    assert_eq!(
        (place["phase"].as_str(), place["done"].as_u64(), place["total"].as_u64()),
        (Some("waiting for a turn, place"), Some(1), Some(2))
    );
    assert!(alice.api("/api/progress?rid=sss").json()["phase"].as_str().unwrap().contains("same search"));
    for search in [running, same, second, third] {
        let found = search.join().unwrap();
        assert_eq!((found.status, rows(&found)), (200, 3), "{}", found.body);
    }
    let world = stub.world();
    let searches: Vec<&Seen> = world.seen.iter().filter(|s| s.kind == "search").collect();
    assert_eq!(searches.len(), 6, "three searches ran with two queries each, and the identical one sent nothing");
    // One search of the account ran at a time: the queries of the three do not interleave.
    let order: Vec<&str> = searches
        .iter()
        .map(|s| ["is:open", "is:closed", "is:merged"].into_iter().find(|q| s.body.contains(q)).unwrap())
        .collect();
    assert_eq!(order, ["is:open", "is:open", "is:closed", "is:closed", "is:merged", "is:merged"]);
    // The three searches find the same pull requests, so the second and third read them from the cache.
    assert_eq!(world.seen.iter().filter(|s| s.kind == "details").count(), 1);
}

#[test]
fn identical_searches_of_one_account_do_not_take_the_workers_from_another_account() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().delay = Duration::from_millis(500);
    let nudge = Nudge::start(&stub, &["--max-in-flight", "5"]);
    let (mut alice, mut bob) = (nudge.browser(), nudge.browser());
    assert_eq!(alice.login("alice").status, 302);
    assert_eq!(bob.login("bob").status, 302);
    // More identical searches than nudge has workers for searches.
    let many: Vec<_> = (0..30)
        .map(|i| {
            let mut alice = alice.clone();
            let handle = std::thread::spawn(move || alice.search("&q=is:open"));
            // In order, so that the first one runs and the others find it.
            std::thread::sleep(Duration::from_millis(if i == 0 { 100 } else { 10 }));
            handle
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100));
    let other = bob.search("&q=is:open");
    assert_eq!((other.status, rows(&other)), (200, 3), "{}", other.body);
    let statuses: Vec<u16> = many.into_iter().map(|search| search.join().unwrap().status).collect();
    let count = |status: u16| statuses.iter().filter(|s| **s == status).count();
    assert_eq!((count(200), count(429)), (4, 26), "one search ran, three joined it, the rest were turned away: {statuses:?}");
    let world = stub.world();
    let of_alice = world.seen.iter().filter(|s| s.kind == "search" && s.token.contains("alice")).count();
    assert_eq!(of_alice, 2, "the identical searches sent nothing to GitHub");
}

#[test]
fn a_rate_limit_answer_is_waited_out_for_the_time_github_names() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    stub.world().retry_after_once = Some(2);
    assert_eq!(rows(&alice.search("")), 3);
    let searches = stub.seen("search");
    assert_eq!(searches.len(), 3, "the refused query, the same query again, and the query for mentions");
    assert!(searches[1].at.duration_since(searches[0].at) >= Duration::from_secs(2), "nudge waited the 2 seconds");
    let world = stub.world();
    let between = world.seen.iter().filter(|s| s.at > searches[0].at && s.at < searches[1].at).count();
    assert_eq!(between, 0, "nothing was sent while waiting");
    drop(world);

    // A long wait is not waited out. The search fails with the time, and so does the next
    // one, without a request to GitHub.
    stub.world().retry_after_once = Some(600);
    let refused = alice.search("&refresh=1");
    assert_eq!(refused.status, 429);
    assert!(refused.json()["error"].as_str().unwrap().contains("Try again in 10 minutes"), "{}", refused.body);
    let sent = stub.world().seen.len();
    assert_eq!(alice.search("&refresh=1").status, 429);
    assert_eq!(stub.world().seen.len(), sent);
    // Another account is not held back by it.
    let mut bob = nudge.browser();
    assert_eq!(bob.login("bob").status, 302);
    assert_eq!(rows(&bob.search("")), 3);
}

#[test]
fn an_account_that_searches_after_another_reads_github_with_its_own_token() {
    let _serial = serial();
    let stub = Stub::start();
    let nudge = Nudge::start(&stub, &[]);
    let (mut alice, mut bob) = (nudge.browser(), nudge.browser());
    assert_eq!(alice.login("alice").status, 302);
    assert_eq!(rows(&alice.search("&user=carol")), 3);
    assert_eq!(bob.login("bob").status, 302);
    let before = stub.world().seen.len();
    let found = bob.search("&user=carol");
    assert_eq!(rows(&found), 3);
    assert_eq!(found.json()["fetched"], 3, "bob's search did not read alice's cached pull requests");
    assert!(stub.world().seen[before..].iter().all(|s| s.token == "gho_bob_2"), "bob's search carries bob's token only");
    let details = stub.seen("details");
    assert_eq!(details.len(), 2);
    assert!(details[0].token.starts_with("gho_alice") && details[1].token.starts_with("gho_bob"));
    // The OWNERS files are public and the same for everyone, so they are read once.
    assert_eq!((stub.seen("branch").len(), stub.seen("tree").len(), stub.seen("blobs").len()), (1, 1, 1));
    assert_eq!(found.json()["owners"]["files"], 1);
    // Alice's own second search comes from her cache.
    let again = alice.search("&user=carol");
    assert_eq!((rows(&again), again.json()["fetched"].as_u64()), (3, Some(0)));
    assert_eq!(stub.seen("details").len(), 2);
}

#[test]
fn a_search_stops_at_its_deadline() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().delay = Duration::from_millis(700);
    let nudge = Nudge::start(&stub, &["--search-deadline", "1"]);
    let mut alice = nudge.browser();
    assert_eq!(alice.login("alice").status, 302);
    let started = Instant::now();
    let late = alice.search("");
    assert_eq!(late.status, 504, "{}", late.body);
    assert!(late.json()["error"].as_str().unwrap().contains("took too long"));
    assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
    assert!(stub.seen("details").is_empty(), "nothing was asked for after the deadline");
    assert!(nudge.log().contains("status=504"));
    // The server goes on: a search that is fast enough works.
    stub.world().delay = Duration::ZERO;
    assert_eq!(rows(&alice.search("")), 3);
}

#[test]
fn over_https_cookies_are_bound_to_the_host_and_only_the_repo_list_is_served() {
    let _serial = serial();
    let stub = Stub::start();
    let url = stub.url();
    let nudge = Nudge::start_with(
        &[],
        &[
            ("NUDGE_GITHUB_API", &url),
            ("NUDGE_GITHUB_WEB", &url),
            ("NUDGE_OAUTH_CLIENT_ID", "cid"),
            ("NUDGE_OAUTH_CLIENT_SECRET", SECRET),
        ],
        "https://nudge.example",
    );
    let mut browser = Browser { host: "nudge.example".into(), ..nudge.browser() };
    let page = browser.get("/");
    assert_eq!((page.status, page.header("Strict-Transport-Security")), (200, Some("max-age=31536000")));
    // Only the public name is served, with or without the port of https.
    for (host, status) in [
        ("nudge.example:443", 200),
        ("NUDGE.example", 200),
        ("localhost", 421),
        ("127.0.0.1:6199", 421),
        ("nudge.example:80", 421),
        ("x.nudge.example", 421),
    ] {
        assert_eq!(http(&nudge.sock, "GET", "/api/config", &[("Host", host)]).status, status, "{host}");
    }
    let start = browser.get("/auth/login?next=/");
    let to = start.header("Location").unwrap();
    assert!(to.contains("redirect_uri=https%3A%2F%2Fnudge.example%2Fauth%2Fcallback") && !to.contains("scope="), "{to}");
    let cookie = start.header("Set-Cookie").unwrap();
    assert!(
        cookie.starts_with("__Host-nudge_login=") && cookie.ends_with("; Path=/; HttpOnly; SameSite=Lax; Secure"),
        "{cookie}"
    );
    assert!(cookie.len() < 600, "the login cookie is small: {}", cookie.len());
    let state = to.split("state=").nth(1).and_then(|s| s.split('&').next()).unwrap().to_string();
    let done = browser.get(&format!("/auth/callback?code=code-alice&state={state}"));
    assert_eq!(done.status, 302);
    let session =
        done.headers.iter().find(|(k, v)| k.eq_ignore_ascii_case("Set-Cookie") && v.starts_with("__Host-nudge_sid=")).unwrap();
    assert!(session.1.ends_with("; Path=/; HttpOnly; SameSite=Lax; Secure"));
    assert_eq!(rows(&browser.search("")), 3);
    // A login is locked to the --repo list as a token is.
    let other = browser.api("/api/search?repo=o/other");
    assert_eq!(other.status, 403);
    assert!(other.json()["error"].as_str().unwrap().contains("serves only o/r"));
    assert!(stub.seen("search").iter().all(|s| !s.body.contains("o/other")));
    // What the login page tells a visitor, and where the access can be withdrawn.
    let config = browser.get("/api/config").json();
    assert_eq!(config["revoke_url"], format!("{url}/settings/connections/applications/cid"));
    assert_eq!(config["about"].as_array().unwrap().len(), 4);
    assert!(config["about"].to_string().contains("deletes the token at GitHub when you log out, after 24 hours without use"));
    assert_eq!(browser.send("POST", "/auth/logout", &[("Origin", "http://nudge.example")]).status, 403);
    assert_eq!(browser.send("POST", "/auth/logout", &[("Origin", "https://nudge.example")]).status, 204);
    assert!(stub.alive().is_empty());
}

#[test]
fn the_unix_socket_is_for_owner_and_group_and_a_stale_one_is_replaced() {
    let _serial = serial();
    let stub = Stub::start();
    let mut nudge = Nudge::start(&stub, &[]);
    let mode = std::fs::metadata(&nudge.sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);
    let url = stub.url();
    let envs = [
        ("NUDGE_GITHUB_API", url.as_str()),
        ("NUDGE_GITHUB_WEB", &url),
        ("NUDGE_OAUTH_CLIENT_ID", "cid"),
        ("NUDGE_OAUTH_CLIENT_SECRET", SECRET),
    ];
    let addr = format!("unix:{}", nudge.sock.display());
    let second = command(&nudge.dir, &envs).args(["--addr", &addr, "--url", "http://127.0.0.1:6199"]).output().unwrap();
    assert_eq!(second.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&second.stderr).contains("another process listens"));
    assert_eq!(http(&nudge.sock, "GET", "/api/config", &[("Host", HOST)]).status, 200, "the first one still serves");
    // Without --url nobody can say how browsers reach a unix socket.
    let no_url =
        command(&nudge.dir, &envs).args(["--addr", &format!("unix:{}", nudge.dir.join("b.sock").display())]).output().unwrap();
    assert!(String::from_utf8_lossy(&no_url.stderr).contains("needs --url"));
    // A file that is not a socket is left alone.
    let file = nudge.file("plain", "keep me");
    let in_the_way =
        command(&nudge.dir, &envs).args(["--addr", &format!("unix:{file}"), "--url", "http://127.0.0.1:6199"]).output().unwrap();
    assert!(String::from_utf8_lossy(&in_the_way.stderr).contains("is not a socket"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "keep me");
    // A killed process leaves its socket behind, and the next start takes the place.
    nudge.child.kill().unwrap();
    nudge.child.wait().unwrap();
    assert!(nudge.sock.exists());
    let mut next = command(&nudge.dir, &envs)
        .args(["--addr", &addr, "--url", "http://127.0.0.1:6199"])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    eventually(10, "the new process answers on the old path", || {
        UnixStream::connect(&nudge.sock).is_ok() && http(&nudge.sock, "GET", "/api/config", &[("Host", HOST)]).status == 200
    });
    next.kill().unwrap();
    next.wait().unwrap();
}

#[test]
fn the_log_names_accounts_by_id_and_holds_no_secret() {
    let _serial = serial();
    let stub = Stub::start();
    stub.world().expires_in = Some(200);
    let nudge = Nudge::start(&stub, &[]);
    let mut alice = nudge.browser();
    let state = alice.begin("/");
    let login_cookie = alice.jar["nudge_login"].clone();
    assert_eq!(alice.get(&format!("/auth/callback?code=code-alice&state={state}")).status, 302);
    let session_cookie = alice.jar["nudge_sid"].clone();
    assert_eq!(rows(&alice.search("&q=label:quiet-query-text")), 3);
    assert_eq!(alice.search("&q=(((").status, 400);
    assert_eq!(alice.get("/auth/callback?code=code-leak&state=state-leak").status, 400);
    assert_eq!(alice.send("POST", "/auth/logout", &[("Origin", &format!("http://{HOST}"))]).status, 204);
    let log = nudge.log();
    for line in [
        "login route=/auth/callback id=101 rule=any-account ms=",
        "search route=/api/search id=101 repo=o/r status=200 prs=3 requests=",
        "session-end id=101 why=logout token-deleted=204",
    ] {
        assert!(log.contains(line), "{line} is missing in:\n{log}");
    }
    // Five GraphQL queries at one point each, and the file list over REST.
    assert!(
        log.lines().any(|l| l.contains("status=200 prs=3 requests=6 points=5 ms=")),
        "requests and points are counted:\n{log}"
    );
    let world = stub.world();
    let mut secrets: Vec<String> = world.tokens.keys().cloned().collect();
    secrets.extend(world.refresh.keys().cloned());
    secrets.extend([SECRET.to_string(), state, login_cookie, session_cookie]);
    secrets.extend(
        ["ghr_", "code-alice", "code-leak", "state-leak", "quiet-query-text", "alice", "GET /", "nudge_sid"].map(String::from),
    );
    for secret in &secrets {
        assert!(!log.contains(secret.as_str()), "the log holds {secret}:\n{log}");
    }
    assert!(secrets.len() >= 14);
}
