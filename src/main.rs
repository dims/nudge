// SPDX-License-Identifier: Apache-2.0

mod admit;
mod cache;
mod classify;
mod github;
mod limits;
mod owners;
mod server;
mod state;
mod sync;
mod teams;

use admit::Admission;
use github::Access;
use server::{is_loopback, valid_login, valid_repo, App, Config, Limits, OAuth};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const USAGE: &str = "nudge: rank the pull requests you are pinged on

Usage:
  nudge [flags]

Flags:
  --addr HOST:PORT    address to listen on; repeat for more (default 127.0.0.1:6090).
                      unix:/PATH listens on a unix socket and needs --url
  --repo OWNER/NAME   repository shown at start; repeat to allow more (default kubernetes/kubernetes)
  --user LOGIN        whose queue is shown at start (default: the login of the token)
  --public-repos      when locked to the --repo list, also allow every public repository
  --url URL           how browsers reach nudge: scheme, host and port, without a path
                      (default http://<first --addr>)
  --cache-dir DIR     where OWNERS files are kept (default ~/.cache/nudge)
  --open              open the page in a browser
  --version

GitHub access, one of:
  The token in GITHUB_TOKEN or GH_TOKEN, or else the one `gh auth token` prints. Every
  visitor then reads GitHub as you. When an --addr or the --url is not loopback, only the
  --repo repositories can be searched, so that your private repositories stay private.

  A GitHub OAuth app, with NUDGE_OAUTH_CLIENT_ID and NUDGE_OAUTH_CLIENT_SECRET set. Every
  visitor then logs in with GitHub and reads it as themselves. Register the app with the
  callback URL <--url>/auth/callback.

Flags for the GitHub login:
  --scope SCOPES      what the login asks for (default: no scope, which reads public data;
                      read:org adds the teams of the visitor; repo adds private repositories)
  --org NAME          only members of the organization may log in. Without read:org, GitHub
                      answers only for members who show their membership
  --member-file REPO:PATH
                      with --org: also admit the accounts that the organization's public
                      member file lists, for example kubernetes/org:config/kubernetes/org.yaml
  --team-files REPO:DIR
                      with --org: when the login has no read:org, take the teams of a user
                      from the organization's public team files, which are the YAML files in
                      DIR and in the directories right below it, and so match review requests
                      to a team, for example kubernetes/org:config/kubernetes
  --invite-file FILE  admit the accounts in FILE: one numeric id per line, the login after a #
  --deny-file FILE    refuse the accounts in FILE, whatever else admits them
  --recheck SECS      how long an answer of GitHub admits an account (default 3600)
  --session-idle SECS a login ends after this long without use (default 86400)
  --refresh-ahead SECS
                      a token is replaced this long before it expires (default 300)
  --token-requests N  token requests sent to GitHub in an hour; a third is kept for
                      people who are logged in (default 600)
  --require-login     for a public nudge: refuse to start without the OAuth app, an https
                      --url (http only on loopback), --org or --invite-file, and a scope
                      that is empty or read:org. No token of yours is read

Limits:
  --max-in-flight N   GitHub requests in flight at once, for all visitors (default 4)
  --per-account N     GitHub requests in flight at once for one account (default 4)
  --max-waiting N     searches that may wait for a turn, for all visitors (default 20)
  --search-deadline SECS
                      a search stops after this long (default 120)
";

fn fail(message: &str) -> ! {
    eprintln!("nudge: {message}");
    exit(2)
}

fn token_from_gh() -> Option<String> {
    let out = Command::new("gh").args(["auth", "token"]).output().ok()?;
    let token = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (out.status.success() && !token.is_empty()).then_some(token)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn number(flag: &str, value: &str, least: u64) -> u64 {
    match value.parse::<u64>() {
        Ok(n) if n >= least => n,
        _ => fail(&format!("{flag} {value} must be a whole number of at least {least}")),
    }
}

/// A --url must be an origin: nudge builds the callback address from it and, when public,
/// answers only for its host.
fn valid_origin(url: &str) -> bool {
    let Some((scheme, authority)) = url.split_once("://") else { return false };
    matches!(scheme, "http" | "https")
        && !authority.is_empty()
        && authority.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b))
}

fn listen(addr: &str) -> tiny_http::Server {
    let Some(path) = addr.strip_prefix("unix:") else {
        return tiny_http::Server::http(addr).unwrap_or_else(|e| fail(&format!("cannot listen on {addr}: {e}")));
    };
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let path = Path::new(path);
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            fail(&format!("{} exists and is not a socket", path.display()));
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            fail(&format!("another process listens on {}", path.display()));
        }
        // A socket that nobody listens on is left over from a process that was killed.
        let _ = std::fs::remove_file(path);
    }
    let server =
        tiny_http::Server::http_unix(path).unwrap_or_else(|e| fail(&format!("cannot listen on {}: {e}", path.display())));
    // The group of the socket's directory decides who may connect, for example a proxy.
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660)) {
        fail(&format!("cannot set the mode of {}: {e}", path.display()));
    }
    server
}

extern "C" fn on_signal(_: libc::c_int) {
    server::STOP.store(true, Ordering::SeqCst);
}

fn main() {
    let (mut addrs, mut repos): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    let (mut user, mut url, mut cache_dir, mut ui_dir): (Option<String>, Option<String>, Option<String>, Option<String>) =
        (None, None, None, None);
    let (mut org, mut member_file, mut invite_file, mut deny_file): (
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
    ) = (None, None, None, None);
    let mut team_files: Option<String> = None;
    let (mut scope, mut public_repos, mut open, mut require_login) = (String::new(), false, false, false);
    let (mut max_in_flight, mut per_account, mut max_waiting, mut search_deadline) = (4, 4, 20, 120);
    let (mut recheck, mut session_idle, mut token_requests, mut refresh_ahead) = (3600, 24 * 3600, 600, 300);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())),
            _ => (arg.clone(), None),
        };
        let mut value = || inline.clone().or_else(|| args.next()).unwrap_or_else(|| fail(&format!("{flag} needs a value")));
        match flag.as_str() {
            "--addr" => addrs.push(value()),
            "--repo" => repos.push(value()),
            "--user" => user = Some(value()),
            "--url" => url = Some(value().trim_end_matches('/').to_string()),
            "--scope" => scope = value().trim().to_string(),
            "--cache-dir" => cache_dir = Some(value()),
            "--ui-dir" => ui_dir = Some(value()),
            "--org" => org = Some(value()),
            "--member-file" => member_file = Some(value()),
            "--team-files" => team_files = Some(value()),
            "--invite-file" => invite_file = Some(value()),
            "--deny-file" => deny_file = Some(value()),
            "--recheck" => recheck = number(&flag, &value(), 1),
            "--session-idle" => session_idle = number(&flag, &value(), 1),
            "--refresh-ahead" => refresh_ahead = number(&flag, &value(), 1),
            "--token-requests" => token_requests = number(&flag, &value(), 3),
            "--max-in-flight" => max_in_flight = number(&flag, &value(), 1),
            "--per-account" => per_account = number(&flag, &value(), 1),
            "--max-waiting" => max_waiting = number(&flag, &value(), 0),
            "--search-deadline" => search_deadline = number(&flag, &value(), 1),
            "--public-repos" => public_repos = true,
            "--require-login" => require_login = true,
            "--open" => open = true,
            "-h" | "--help" => return print!("{USAGE}"),
            "--version" => return println!("nudge {}", env!("CARGO_PKG_VERSION")),
            other => fail(&format!("unknown flag {other}; see nudge --help")),
        }
    }
    if addrs.is_empty() {
        addrs.push("127.0.0.1:6090".into());
    }
    if repos.is_empty() {
        repos.push("kubernetes/kubernetes".into());
    }
    if let Some(bad) = repos.iter().find(|r| !valid_repo(r)) {
        fail(&format!("--repo {bad} does not look like owner/name"));
    }
    if let Some(bad) = user.as_ref().filter(|u| !valid_login(u)) {
        fail(&format!("--user {bad} is not a GitHub login"));
    }
    if let Some(bad) = url.as_ref().filter(|u| !valid_origin(u)) {
        fail(&format!("--url {bad} must be http:// or https://, a host and maybe a port, without a path"));
    }
    if let Some(bad) = org.as_ref().filter(|o| !valid_login(o)) {
        fail(&format!("--org {bad} is not the name of a GitHub organization"));
    }
    let in_repo = |flag: &str, given: String| match given.split_once(':') {
        Some((repo, path))
            if valid_repo(repo)
                && !path.is_empty()
                && !path.starts_with('/')
                && !path.contains("..")
                && path.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b)) =>
        {
            (repo.to_string(), path.to_string())
        }
        _ => fail(&format!("{flag} {given} must look like owner/name:path/in/the/repository")),
    };
    let member_file = member_file.map(|given| in_repo("--member-file", given));
    if member_file.is_some() && org.is_none() {
        fail("--member-file needs --org, the organization whose members the file lists");
    }
    let team_files = team_files.map(|given| in_repo("--team-files", given));
    let team_files = match (team_files, &org) {
        (Some((repo, dir)), Some(org)) => Some(teams::Files::new(org, repo, dir.trim_end_matches('/').to_string())),
        (Some(_), None) => fail("--team-files needs --org, the organization whose teams the files list"),
        (None, _) => None,
    };

    let oauth_env = (env("NUDGE_OAUTH_CLIENT_ID"), env("NUDGE_OAUTH_CLIENT_SECRET"));
    if require_login {
        // The checks come before anything is read or sent, so that a public nudge either
        // starts as planned or does not start.
        if oauth_env.0.is_none() || oauth_env.1.is_none() {
            fail(
                "--require-login needs NUDGE_OAUTH_CLIENT_ID and NUDGE_OAUTH_CLIENT_SECRET; nudge does not fall back to a token",
            );
        }
        match &url {
            None => fail("--require-login needs --url, the address that browsers use"),
            Some(u) if u.starts_with("http://") && !is_loopback(u) => {
                fail(&format!("--require-login needs an https --url; {u} is plain http and not loopback"))
            }
            Some(_) => {}
        }
        if org.is_none() && invite_file.is_none() {
            fail("--require-login needs a rule for who may log in: --org, --invite-file or both");
        }
        if !matches!(scope.as_str(), "" | "read:org") {
            fail(&format!("--require-login allows no scope or read:org, not --scope {scope}"));
        }
        for name in ["NUDGE_GITHUB_API", "NUDGE_GITHUB_WEB"] {
            if std::env::var_os(name).is_some() {
                fail(&format!("--require-login does not start with {name} set, which points nudge away from GitHub"));
            }
        }
    }
    let oauth = match oauth_env {
        (Some(client_id), Some(client_secret)) => Some(OAuth { client_id, client_secret, scope }),
        (None, None) => None,
        _ => fail("set both NUDGE_OAUTH_CLIENT_ID and NUDGE_OAUTH_CLIENT_SECRET, or neither"),
    };
    let admission = Admission::open(
        org,
        invite_file.as_deref().map(Path::new),
        deny_file.as_deref().map(Path::new),
        member_file,
        Duration::from_secs(recheck),
    )
    .unwrap_or_else(|e| fail(&e));
    if oauth.is_none() && (admission.has_rule() || deny_file.is_some()) {
        fail("--org, --invite-file and --deny-file are for the GitHub login; set NUDGE_OAUTH_CLIENT_ID and NUDGE_OAUTH_CLIENT_SECRET");
    }

    // Logins, refreshes and logouts have a share of the requests that searches cannot use.
    let auth_share = if oauth.is_some() { (max_in_flight / 4).max(1) } else { 0 };
    let gate = limits::Gate::new(max_in_flight as usize, per_account as usize, auth_share as usize);
    let http = github::Http::new(
        &env("NUDGE_GITHUB_API").unwrap_or_else(|| "https://api.github.com".into()),
        &env("NUDGE_GITHUB_WEB").unwrap_or_else(|| "https://github.com".into()),
        gate,
    );
    let tcp: Vec<&String> = addrs.iter().filter(|a| !a.starts_with("unix:")).collect();
    // A --url that is not loopback means a proxy passes outside requests on to nudge.
    let exposed = tcp.iter().any(|a| !is_loopback(a)) || url.as_ref().is_some_and(|u| !is_loopback(u));
    let strict_host = require_login || url.as_ref().is_some_and(|u| !is_loopback(u));
    let base_url = url.unwrap_or_else(|| match tcp.iter().find(|a| !is_loopback(a)).or(tcp.first()) {
        Some(reachable) => format!("http://{reachable}"),
        None => fail("--addr unix:... needs --url, the address that browsers use"),
    });

    let (mut token, mut token_reads_orgs) = (None, true);
    if oauth.is_some() {
        if base_url.contains("://0.0.0.0") || base_url.contains("://[::]") {
            fail("the GitHub login needs the address browsers use; give it with --url");
        }
        if exposed && base_url.starts_with("http://") {
            eprintln!("nudge: warning: {base_url} is plain http, so session cookies can be read on the network. Put nudge behind HTTPS and pass --url https://... unless you trust this network.");
        }
    } else {
        let found = env("GITHUB_TOKEN")
            .map(|t| (t, "GITHUB_TOKEN"))
            .or_else(|| env("GH_TOKEN").map(|t| (t, "GH_TOKEN")))
            .or_else(|| token_from_gh().map(|t| (t, "`gh auth token`")));
        let (found, source) = found.unwrap_or_else(|| {
            fail("no GitHub token: set GITHUB_TOKEN, or log in with `gh auth login`, or set up an OAuth app (see nudge --help)")
        });
        let who = Access::operator(&found);
        match http.viewer(&who) {
            Ok(login) => user = user.or(Some(login)),
            Err(github::Error::Unauthorized) => {
                fail("GitHub rejected the token (401); check GITHUB_TOKEN or run `gh auth login`")
            }
            Err(e) => eprintln!("nudge: warning: the token could not be checked: {e}"),
        }
        let scopes = http.scopes(&who);
        match &scopes {
            Ok(Some(s)) if s.is_empty() => eprintln!("nudge: GitHub token from {source}, with no scopes"),
            Ok(Some(s)) => eprintln!("nudge: GitHub token from {source}, with the scopes: {}", s.join(", ")),
            Ok(None) => {
                eprintln!("nudge: GitHub token from {source}; GitHub lists no scopes for it, as for a fine-grained token")
            }
            Err(e) => eprintln!("nudge: GitHub token from {source}; its scopes could not be read: {e}"),
        }
        let scopes = scopes.ok().flatten();
        // A token whose scopes GitHub does not list is asked for team names until GitHub refuses.
        token_reads_orgs = scopes.as_ref().is_none_or(|s| github::reads_orgs(&s.join(",")));
        if exposed && scopes.is_some_and(|s| s.iter().any(|s| s == "repo")) {
            eprintln!("nudge: warning: the token has the repo scope, so it can read your private repositories. For public repositories a classic token with only read:org is enough (see the README).");
        }
        if exposed {
            eprintln!("nudge: visitors read GitHub with your token, so the repository field is locked to: {}", repos.join(", "));
            for repo in &repos {
                if http.repo_info(&who, repo).is_ok_and(|info| info.is_private) {
                    eprintln!("nudge: warning: {repo} is private, and everyone who can reach this server can read its pull requests here");
                }
            }
        }
        token = Some(found);
    }

    let home = env("HOME").unwrap_or_else(|| ".".into());
    let cache_dir = cache_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| env("XDG_CACHE_HOME").map_or_else(|| PathBuf::from(home).join(".cache"), PathBuf::from).join("nudge"));
    let servers: Vec<tiny_http::Server> = addrs.iter().map(|addr| listen(addr)).collect();
    for addr in &addrs {
        match addr.strip_prefix("unix:") {
            Some(path) => eprintln!("nudge: serving {base_url}/ on the unix socket {path}"),
            None => eprintln!("nudge: serving http://{addr}/"),
        }
    }
    if open {
        let opener = if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
        let _ = Command::new(opener).arg(format!("{base_url}/")).spawn();
    }
    // A panic is logged with its place only: the text of a panic can hold data of a request.
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map_or_else(|| "an unknown place".to_string(), |l| format!("{}:{}", l.file(), l.line()));
        eprintln!("nudge: error: panic at {place}");
    }));
    // SIGTERM and SIGINT end the sessions first, so that their tokens are deleted at GitHub.
    // SAFETY: the handler only stores into an atomic, which is safe inside a signal handler.
    unsafe {
        let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
    let search_slots = (max_in_flight - auth_share).max(1);
    let config = Config {
        repos,
        user: user.unwrap_or_else(|| "dims".into()),
        // The lock applies to a login as it does to a token: a public nudge serves its --repo list.
        locked: exposed || require_login,
        public_repos,
        base_url,
        strict_host,
        cache_dir,
        oauth,
        token,
        token_reads_orgs,
        ui_dir: ui_dir.map(PathBuf::from),
        admission,
        team_files,
        limits: Limits {
            // An account uses up to 4 requests at the peak of a search, and about 2 on average.
            max_active: (search_slots as usize).div_ceil(2),
            max_waiting: max_waiting as usize,
            search_deadline: Duration::from_secs(search_deadline),
            token_requests: token_requests as usize,
            login_requests: (token_requests - token_requests / 3) as usize,
            session_idle: Duration::from_secs(session_idle),
            refresh_ahead: Duration::from_secs(refresh_ahead),
        },
        sockets: addrs.iter().filter_map(|a| a.strip_prefix("unix:")).map(PathBuf::from).collect(),
    };
    Arc::new(App::new(config, http)).serve(servers);
}
