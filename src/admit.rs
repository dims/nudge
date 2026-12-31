// SPDX-License-Identifier: Apache-2.0

//! Who may log in. Admission limits who can use the capacity of the server. It does not
//! protect data, because a visitor reads GitHub with their own token.

use crate::github::Error;
use crate::sync::Locked;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use yaml_rust2::{Yaml, YamlLoader};

/// A file of account ids is looked at again after this long.
const FILE_RECHECK: Duration = Duration::from_secs(1);
const FILE_LIMIT: u64 = 1 << 20;

pub const RULE_ANYONE: &str = "any-account";
pub const RULE_DENY: &str = "deny-file";
pub const RULE_INVITE: &str = "invite-file";
pub const RULE_MEMBER: &str = "membership";
pub const RULE_PUBLIC: &str = "public-membership";
pub const RULE_FILE: &str = "member-file";

/// The questions that admission puts to GitHub, with the visitor's token.
pub trait Asks {
    /// `GET /user/memberships/orgs/<org>`: the status and the text of the answer.
    fn membership(&self, org: &str) -> Result<(u16, String), Error>;
    /// `GET /orgs/<org>/public_members/<login>`.
    fn public_member(&self, org: &str, login: &str) -> Result<(u16, String), Error>;
    /// The text of the organization's public member file.
    fn member_file(&self, repo: &str, path: &str) -> Result<String, Error>;
}

#[derive(Debug, PartialEq)]
pub enum Decision {
    /// Admitted by `rule` until the time, or for as long as the rule's file says so.
    Admit { rule: &'static str, until: Option<Instant> },
    /// Refused by `rule`, with the text for the visitor.
    Refuse { rule: &'static str, message: String },
    /// GitHub gave no answer that decides. The text says why.
    Later(String),
    /// GitHub rejected the token.
    Unauthorized,
}

/// A file of numeric account ids, one per line, with the login name as a comment.
struct IdFile {
    path: PathBuf,
    state: Mutex<IdState>,
}

struct IdState {
    ids: Arc<HashSet<u64>>,
    /// The change time and the size of the file that `ids` came from.
    stamp: Option<(SystemTime, u64)>,
    looked: Instant,
    /// The stamp of a file that could not be read, so that one failure is logged once.
    failed: Option<(SystemTime, u64)>,
}

fn parse_ids(text: &str) -> Result<HashSet<u64>, String> {
    let mut ids = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let entry = line.split('#').next().unwrap_or("").trim();
        if entry.is_empty() {
            continue;
        }
        // A line that is not a number fails the whole file: a mistyped entry in a deny
        // file must not be skipped without a word.
        ids.insert(entry.parse::<u64>().map_err(|_| format!("line {} is not a numeric account id", n + 1))?);
    }
    Ok(ids)
}

fn stamp(path: &Path) -> Result<(SystemTime, u64), String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if meta.len() > FILE_LIMIT {
        return Err("the file is larger than 1 MiB".into());
    }
    Ok((meta.modified().map_err(|e| e.to_string())?, meta.len()))
}

impl IdFile {
    fn open(path: &Path) -> Result<IdFile, String> {
        let read = || -> Result<(HashSet<u64>, (SystemTime, u64)), String> {
            let stamp = stamp(path)?;
            Ok((parse_ids(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)?, stamp))
        };
        let (ids, stamp) = read().map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        Ok(IdFile {
            path: path.to_path_buf(),
            state: Mutex::new(IdState { ids: Arc::new(ids), stamp: Some(stamp), looked: Instant::now(), failed: None }),
        })
    }

    /// The ids of the file as it is now. When the file changed and cannot be read, the
    /// last good copy stays in use, so that a deny file never becomes empty by accident.
    fn ids(&self) -> Arc<HashSet<u64>> {
        let mut state = self.state.locked();
        if state.looked.elapsed() < FILE_RECHECK {
            return state.ids.clone();
        }
        state.looked = Instant::now();
        let now = stamp(&self.path);
        if now.as_ref().ok() == state.stamp.as_ref() {
            return state.ids.clone();
        }
        let read = now.clone().and_then(|stamp| {
            let text = std::fs::read_to_string(&self.path).map_err(|e| e.to_string())?;
            Ok((parse_ids(&text)?, stamp))
        });
        match read {
            Ok((ids, stamp)) => {
                eprintln!("nudge: read {} again, {} accounts", self.path.display(), ids.len());
                state.ids = Arc::new(ids);
                state.stamp = Some(stamp);
                state.failed = None;
            }
            Err(e) => {
                // A file that is gone has no stamp; the start of time stands for it.
                let mark = now.unwrap_or((SystemTime::UNIX_EPOCH, 0));
                if state.failed != Some(mark) {
                    eprintln!(
                        "nudge: warning: cannot read {} ({e}); the last good copy with {} accounts stays in use",
                        self.path.display(),
                        state.ids.len()
                    );
                }
                state.failed = Some(mark);
            }
        }
        state.ids.clone()
    }
}

struct MemberCopy {
    names: Arc<HashSet<String>>,
    read: Instant,
}

/// The login names under the top-level keys `admins` and `members` of the member file, in lower case.
pub fn member_names(text: &str) -> Result<HashSet<String>, String> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| format!("the member file is not YAML: {e}"))?;
    let doc = docs.first().ok_or("the member file is empty")?;
    let mut names = HashSet::new();
    for key in ["admins", "members"] {
        for entry in doc[key].as_vec().map(Vec::as_slice).unwrap_or_default() {
            match entry {
                Yaml::String(name) => names.insert(name.to_lowercase()),
                // A login made of digits comes as a number when it is not quoted.
                Yaml::Integer(n) => names.insert(n.to_string()),
                _ => false,
            };
        }
    }
    if names.is_empty() {
        return Err("the member file lists no admins and no members".into());
    }
    Ok(names)
}

pub struct Admission {
    org: Option<String>,
    invite: Option<IdFile>,
    deny: Option<IdFile>,
    /// The repository and the path of the organization's public member file.
    member_file: Option<(String, String)>,
    members: Mutex<Option<MemberCopy>>,
    /// How long an answer of GitHub admits an account, and how long a copy of the member file is used.
    ttl: Duration,
}

impl Admission {
    /// Reads the files once, so that a file that cannot be read stops the start.
    pub fn open(
        org: Option<String>,
        invite: Option<&Path>,
        deny: Option<&Path>,
        member_file: Option<(String, String)>,
        ttl: Duration,
    ) -> Result<Admission, String> {
        Ok(Admission {
            org: org.map(|o| o.to_lowercase()),
            invite: invite.map(IdFile::open).transpose()?,
            deny: deny.map(IdFile::open).transpose()?,
            member_file,
            members: Mutex::default(),
            ttl,
        })
    }

    /// Whether a rule limits who may log in.
    pub fn has_rule(&self) -> bool {
        self.org.is_some() || self.invite.is_some()
    }

    pub fn denied(&self, id: u64) -> bool {
        self.deny.as_ref().is_some_and(|f| f.ids().contains(&id))
    }

    pub fn invited(&self, id: u64) -> bool {
        self.invite.as_ref().is_some_and(|f| f.ids().contains(&id))
    }

    /// Who may log in, as a sentence for the login page. `read_org` says whether the login
    /// asks for the scope that lets GitHub answer about membership.
    pub fn describe(&self, read_org: bool) -> String {
        let mut who: Vec<String> = Vec::new();
        if let Some(org) = &self.org {
            who.push(if read_org {
                format!("members of the {org} organization")
            } else {
                format!("accounts that show their membership of the {org} organization on GitHub")
            });
            if self.member_file.is_some() {
                who.push("accounts listed in the organization's public member file".into());
            }
        }
        if self.invite.is_some() {
            who.push("invited accounts".into());
        }
        match who.len() {
            0 => "Anyone with a GitHub account can log in.".into(),
            1 => format!("Only {} can log in.", who[0]),
            _ => format!("Only {} and {} can log in.", who[..who.len() - 1].join(", "), who[who.len() - 1]),
        }
    }

    /// The member file as nudge last read it, or a new copy when that one ran out. A read
    /// that fails never extends a copy.
    fn members(&self, asks: &dyn Asks, repo: &str, path: &str) -> Result<(Arc<HashSet<String>>, Instant), String> {
        let mut copy = self.members.locked();
        if let Some(c) = copy.as_ref().filter(|c| c.read.elapsed() < self.ttl) {
            return Ok((c.names.clone(), c.read + self.ttl));
        }
        *copy = None;
        let text = asks.member_file(repo, path).map_err(|e| e.to_string())?;
        let fresh = MemberCopy { names: Arc::new(member_names(&text)?), read: Instant::now() };
        let found = (fresh.names.clone(), fresh.read + self.ttl);
        *copy = Some(fresh);
        Ok(found)
    }

    /// Applies the rules in order; the first rule that matches decides. `read_org` says
    /// whether the visitor's token has the scope that lets GitHub answer about membership.
    pub fn decide(&self, asks: &dyn Asks, id: u64, login: &str, read_org: bool) -> Decision {
        if self.denied(id) {
            return Decision::Refuse { rule: RULE_DENY, message: "This account cannot use this nudge.".into() };
        }
        if self.invited(id) {
            return Decision::Admit { rule: RULE_INVITE, until: None };
        }
        let Some(org) = &self.org else {
            if self.invite.is_none() {
                return Decision::Admit { rule: RULE_ANYONE, until: None };
            }
            return Decision::Refuse {
                rule: RULE_INVITE,
                message: format!("This nudge is open to invited accounts only, and {login} is not on the list."),
            };
        };
        let until = Some(Instant::now() + self.ttl);
        let later = |what: &str, why: String| Decision::Later(format!("GitHub did not say whether {login} {what} ({why})"));
        if read_org {
            match asks.membership(org) {
                Ok((200, text)) => {
                    let state = serde_json::from_str::<serde_json::Value>(&text).ok();
                    return match state.as_ref().and_then(|v| v["state"].as_str()) {
                        Some("active") => Decision::Admit { rule: RULE_MEMBER, until },
                        Some("pending") => Decision::Refuse {
                            rule: RULE_MEMBER,
                            message: format!("{login} has an invitation to {org} that is not accepted yet. Accept it at GitHub and log in again."),
                        },
                        _ => later("is a member", "the answer has no state".into()),
                    };
                }
                Ok((404, _)) => {
                    return Decision::Refuse { rule: RULE_MEMBER, message: format!("{login} is not a member of {org}.") }
                }
                Ok((401, _)) | Err(Error::Unauthorized) => return Decision::Unauthorized,
                // The organization has not approved the app, so GitHub gives no answer about
                // membership. Only this status with this text counts as that answer.
                Ok((403, text)) if text.contains("OAuth App access restrictions") => {}
                Ok((status, _)) => return later("is a member", format!("HTTP {status}")),
                Err(e) => return later("is a member", e.to_string()),
            }
        }
        match asks.public_member(org, login) {
            Ok((204, _)) => return Decision::Admit { rule: RULE_PUBLIC, until },
            Ok((404, _)) => {}
            Ok((401, _)) | Err(Error::Unauthorized) => return Decision::Unauthorized,
            Ok((status, _)) => return later("shows a membership", format!("HTTP {status}")),
            Err(e) => return later("shows a membership", e.to_string()),
        }
        let public = format!("{login} does not show a membership of {org} on GitHub");
        let how = format!("To show it, set the membership to public at https://github.com/orgs/{org}/people and log in again.");
        let Some((repo, path)) = &self.member_file else {
            return Decision::Refuse { rule: RULE_PUBLIC, message: format!("{public}. {how}") };
        };
        match self.members(asks, repo, path) {
            Ok((names, until)) if names.contains(&login.to_lowercase()) => {
                Decision::Admit { rule: RULE_FILE, until: Some(until) }
            }
            Ok(_) => Decision::Refuse {
                rule: RULE_FILE,
                message: format!("{public} and is not listed in the organization's public member file. {how}"),
            },
            Err(e) => Decision::Later(format!("the organization's public member file could not be read ({e})")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    struct Fake {
        membership: Result<(u16, String), Error>,
        public: Result<(u16, String), Error>,
        file: RefCell<Result<String, Error>>,
        asked: RefCell<Vec<&'static str>>,
        file_reads: Cell<usize>,
    }

    impl Fake {
        fn new(membership: Result<(u16, &str), Error>, public: Result<(u16, &str), Error>, file: Result<&str, Error>) -> Fake {
            Fake {
                membership: membership.map(|(s, t)| (s, t.to_string())),
                public: public.map(|(s, t)| (s, t.to_string())),
                file: RefCell::new(file.map(str::to_string)),
                asked: RefCell::default(),
                file_reads: Cell::new(0),
            }
        }
    }

    impl Asks for Fake {
        fn membership(&self, _: &str) -> Result<(u16, String), Error> {
            self.asked.borrow_mut().push("membership");
            self.membership.clone()
        }
        fn public_member(&self, _: &str, _: &str) -> Result<(u16, String), Error> {
            self.asked.borrow_mut().push("public");
            self.public.clone()
        }
        fn member_file(&self, _: &str, _: &str) -> Result<String, Error> {
            self.asked.borrow_mut().push("file");
            self.file_reads.set(self.file_reads.get() + 1);
            self.file.borrow().clone()
        }
    }

    const HOUR: Duration = Duration::from_secs(3600);
    const ORG_YAML: &str = "admins:\n- Alice\n- bob\nmembers:\n- carol\n- \"249043822\"\n- 12345\nteams: {}\n";
    const NOT_APPROVED: &str = "{\"message\":\"Although you appear to have the correct authorization credentials, the `kubernetes` organization has enabled OAuth App access restrictions, meaning that data access to third-parties is limited.\"}";

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nudge-admit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn org_rule(member_file: bool) -> Admission {
        let file = member_file.then(|| ("kubernetes/org".to_string(), "config/kubernetes/org.yaml".to_string()));
        Admission::open(Some("Kubernetes".into()), None, None, file, HOUR).unwrap()
    }

    fn rule_of(d: &Decision) -> (&'static str, bool) {
        match d {
            Decision::Admit { rule, .. } => (rule, true),
            Decision::Refuse { rule, .. } => (rule, false),
            other => panic!("no decision: {other:?}"),
        }
    }

    #[test]
    fn id_files_take_numbers_with_comments_and_fail_on_anything_else() {
        let ids = parse_ids("# people\n1001  # alice\n\n  1002 #erin\n42\n").unwrap();
        assert_eq!(ids, HashSet::from([1001, 1002, 42]));
        assert!(parse_ids("").unwrap().is_empty());
        assert_eq!(parse_ids("1001\nalice\n").unwrap_err(), "line 2 is not a numeric account id");
        assert!(parse_ids("-5\n").is_err() && parse_ids("12 34\n").is_err());
    }

    #[test]
    fn the_member_file_gives_admins_and_members_in_lower_case() {
        let names = member_names(ORG_YAML).unwrap();
        assert_eq!(names, ["alice", "bob", "carol", "249043822", "12345"].into_iter().map(String::from).collect());
        assert!(member_names("teams: {}\n").is_err() && member_names(": : :\n- [").is_err() && member_names("").is_err());
    }

    #[test]
    fn every_answer_about_membership_leads_to_its_own_decision() {
        let rule = org_rule(true);
        let ask = |membership: Result<(u16, &str), Error>| {
            let fake = Fake::new(membership, Ok((404, "")), Ok(ORG_YAML));
            (rule.decide(&fake, 7, "dave", true), fake.asked.into_inner())
        };
        let (d, asked) = ask(Ok((200, "{\"state\":\"active\"}")));
        assert_eq!((rule_of(&d), asked), ((RULE_MEMBER, true), vec!["membership"]));
        // Pending and not found are definite, and the member file is not consulted.
        let (d, asked) = ask(Ok((200, "{\"state\":\"pending\"}")));
        assert_eq!((rule_of(&d), asked), ((RULE_MEMBER, false), vec!["membership"]));
        let (d, asked) = ask(Ok((404, "{\"message\":\"Not Found\"}")));
        assert_eq!((rule_of(&d), asked), ((RULE_MEMBER, false), vec!["membership"]));
        assert_eq!(ask(Ok((401, ""))).0, Decision::Unauthorized);
        assert_eq!(ask(Err(Error::Unauthorized)).0, Decision::Unauthorized);
        // The recorded answer of an app that is not approved sends the decision to rule 4.
        let (d, asked) = ask(Ok((403, NOT_APPROVED)));
        assert_eq!((rule_of(&d), asked), ((RULE_FILE, false), vec!["membership", "public", "file"]));
        // Any other answer is no decision, and rule 4 is not tried.
        for passing in [
            Ok((403, "{\"message\":\"You do not have access to this organization membership.\"}")),
            Ok((500, "")),
            Ok((200, "{}")),
            Err(Error::RateLimited(30)),
            Err(Error::Transport("no answer".into())),
        ] {
            let (d, asked) = ask(passing.clone());
            assert!(matches!(d, Decision::Later(_)), "{passing:?}");
            assert_eq!(asked, vec!["membership"]);
        }
    }

    #[test]
    fn without_the_scope_the_public_membership_and_the_member_file_decide() {
        let rule = org_rule(true);
        let ask = |login: &str, public: Result<(u16, &str), Error>, file: Result<&str, Error>| {
            let fake = Fake::new(Ok((200, "{\"state\":\"active\"}")), public, file);
            (rule.decide(&fake, 7, login, false), fake.asked.into_inner())
        };
        // The membership call is never sent without the scope.
        let (d, asked) = ask("dave", Ok((204, "")), Ok(ORG_YAML));
        assert_eq!((rule_of(&d), asked), ((RULE_PUBLIC, true), vec!["public"]));
        let (d, asked) = ask("ALICE", Ok((404, "")), Ok(ORG_YAML));
        assert_eq!((rule_of(&d), asked), ((RULE_FILE, true), vec!["public", "file"]));
        let (d, _) = ask("dave", Ok((404, "")), Ok(ORG_YAML));
        assert_eq!(rule_of(&d), (RULE_FILE, false));
        let Decision::Refuse { message, .. } = d else { unreachable!() };
        assert!(message.contains("public member file") && !message.contains("not a member"), "{message}");
        assert_eq!(ask("dave", Ok((401, "")), Ok(ORG_YAML)).0, Decision::Unauthorized);
        for passing in [Ok((403, "")), Ok((500, "")), Ok((302, "")), Err(Error::Transport("no answer".into()))] {
            let (d, asked) = ask("alice", passing, Ok(ORG_YAML));
            assert!(matches!(d, Decision::Later(_)));
            assert_eq!(asked, vec!["public"], "a listed name is not admitted without GitHub's answer");
        }
    }

    #[test]
    fn the_member_file_copy_runs_out_and_a_failed_read_admits_nobody() {
        let mut rule = org_rule(true);
        rule.ttl = Duration::from_millis(60);
        let fake = Fake::new(Ok((500, "")), Ok((404, "")), Ok(ORG_YAML));
        let Decision::Admit { rule: by, until: Some(until) } = rule.decide(&fake, 7, "carol", false) else { panic!() };
        assert_eq!(by, RULE_FILE);
        assert!(until <= Instant::now() + Duration::from_millis(60), "the admission ends with the copy");
        assert!(matches!(rule.decide(&fake, 8, "bob", false), Decision::Admit { .. }));
        assert_eq!(fake.file_reads.get(), 1, "the copy is used while it is good");
        std::thread::sleep(Duration::from_millis(80));
        // The copy ran out and the next read fails: no decision, and the old copy is not used.
        *fake.file.borrow_mut() = Err(Error::Transport("no answer".into()));
        assert!(matches!(rule.decide(&fake, 7, "carol", false), Decision::Later(_)));
        *fake.file.borrow_mut() = Ok("admins: []\nmembers: [bob]\n".into());
        assert_eq!(rule_of(&rule.decide(&fake, 7, "carol", false)), (RULE_FILE, false));
        assert_eq!(rule_of(&rule.decide(&fake, 8, "bob", false)), (RULE_FILE, true));
        assert_eq!(fake.file_reads.get(), 3);
        // Without a member file, an account that hides its membership is refused.
        let fake = Fake::new(Ok((500, "")), Ok((404, "")), Ok(ORG_YAML));
        assert_eq!(rule_of(&org_rule(false).decide(&fake, 7, "carol", false)), (RULE_PUBLIC, false));
        assert_eq!(fake.file_reads.get(), 0);
    }

    #[test]
    fn the_deny_file_wins_over_the_invite_file_and_both_over_membership() {
        let dir = dir("order");
        let (invite, deny) = (dir.join("invite"), dir.join("deny"));
        std::fs::write(&invite, "1 # alice\n2 # bob\n").unwrap();
        std::fs::write(&deny, "2 # bob\n3 # carol\n").unwrap();
        let rule = Admission::open(Some("kubernetes".into()), Some(&invite), Some(&deny), None, HOUR).unwrap();
        let member = || Fake::new(Ok((200, "{\"state\":\"active\"}")), Ok((204, "")), Ok(ORG_YAML));
        let decide = |id: u64| {
            let fake = member();
            (rule_of(&rule.decide(&fake, id, "x", true)), fake.asked.into_inner().len())
        };
        assert_eq!(decide(1), ((RULE_INVITE, true), 0));
        assert_eq!(decide(2), ((RULE_DENY, false), 0), "denied although invited");
        assert_eq!(decide(3), ((RULE_DENY, false), 0), "denied although a member");
        assert_eq!(decide(4), ((RULE_MEMBER, true), 1));
        // With the invite file alone, an account that is not on it is refused.
        let only = Admission::open(None, Some(&invite), None, None, HOUR).unwrap();
        assert_eq!(rule_of(&only.decide(&member(), 1, "alice", false)), (RULE_INVITE, true));
        assert_eq!(rule_of(&only.decide(&member(), 9, "zed", false)), (RULE_INVITE, false));
        // With no rule at all, every account is admitted.
        let open = Admission::open(None, None, None, None, HOUR).unwrap();
        assert!(!open.has_rule() && rule.has_rule() && only.has_rule());
        assert_eq!(rule_of(&open.decide(&member(), 9, "zed", false)), (RULE_ANYONE, true));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_changed_file_applies_and_a_broken_one_keeps_the_last_good_copy() {
        let dir = dir("reload");
        let deny = dir.join("deny");
        std::fs::write(&deny, "5\n").unwrap();
        let rule = Admission::open(None, None, Some(&deny), None, HOUR).unwrap();
        assert!(rule.denied(5) && !rule.denied(6));
        let again = || std::thread::sleep(FILE_RECHECK + Duration::from_millis(50));
        std::fs::write(&deny, "5\n6 # added\n").unwrap();
        again();
        assert!(rule.denied(5) && rule.denied(6), "the change applies without a restart");
        std::fs::write(&deny, "5\n6\nnot a number at all\n").unwrap();
        again();
        assert!(rule.denied(5) && rule.denied(6), "a file that cannot be parsed changes nothing");
        std::fs::remove_file(&deny).unwrap();
        again();
        assert!(rule.denied(5) && rule.denied(6), "a file that is gone does not empty the list");
        std::fs::write(&deny, "7\n").unwrap();
        again();
        assert!(rule.denied(7) && !rule.denied(5), "a good file applies again");
        // A file that cannot be read at the start stops the start.
        assert!(Admission::open(None, Some(&dir.join("missing")), None, None, HOUR).is_err());
        std::fs::write(dir.join("bad"), "dims\n").unwrap();
        let e = Admission::open(None, None, Some(&dir.join("bad")), None, HOUR).err().unwrap();
        assert!(e.contains("line 1"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_login_page_names_the_rule_without_calling_the_file_rule_membership() {
        assert_eq!(
            Admission::open(None, None, None, None, HOUR).unwrap().describe(false),
            "Anyone with a GitHub account can log in."
        );
        assert_eq!(
            org_rule(true).describe(false),
            "Only accounts that show their membership of the kubernetes organization on GitHub and accounts listed in the organization's public member file can log in."
        );
        assert_eq!(org_rule(false).describe(true), "Only members of the kubernetes organization can log in.");
    }
}
