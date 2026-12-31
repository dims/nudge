// SPDX-License-Identifier: Apache-2.0

//! The teams of an organization as its public team files list them, for a token that
//! GitHub shows no team to.

use crate::github::Error;
use crate::sync::Locked;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};
use yaml_rust2::{Yaml, YamlLoader};

/// The slug that GitHub makes from the name of a team.
pub fn slug(name: &str) -> String {
    name.to_lowercase().chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '-' }).collect()
}

type ByUser = HashMap<String, HashSet<String>>;

/// Returns the text of the files of a repository and a directory in it.
pub type Read<'a> = &'a dyn Fn(&str, &str) -> Result<Vec<String>, Error>;

/// Adds the teams under the key `teams` of one file: for each login in lower case, the slugs
/// of the teams that list it under `members` or `maintainers`. GitHub counts a user into a
/// team only where the user is listed, so a team inside another team does not add its parent.
fn add(text: &str, by_user: &mut ByUser) -> Result<(), String> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| format!("a team file is not YAML: {e}"))?;
    if let Some(doc) = docs.first() {
        walk(&doc["teams"], by_user);
    }
    Ok(())
}

fn walk(teams: &Yaml, by_user: &mut ByUser) {
    for (name, team) in teams.as_hash().into_iter().flatten() {
        let Some(slug) = name.as_str().map(slug) else { continue };
        for key in ["members", "maintainers"] {
            for entry in team[key].as_vec().map(Vec::as_slice).unwrap_or_default() {
                let login = match entry {
                    Yaml::String(login) => login.to_lowercase(),
                    // A login made of digits comes as a number when it is not quoted.
                    Yaml::Integer(n) => n.to_string(),
                    _ => continue,
                };
                by_user.entry(login).or_default().insert(slug.clone());
            }
        }
        walk(&team["teams"], by_user);
    }
}

/// The team slugs of every login that the files list.
fn by_user(texts: &[String]) -> Result<HashMap<String, Arc<HashSet<String>>>, String> {
    let mut found = ByUser::new();
    for text in texts {
        add(text, &mut found)?;
    }
    if found.is_empty() {
        return Err("the team files list no team with a member".into());
    }
    Ok(found.into_iter().map(|(login, slugs)| (login, Arc::new(slugs))).collect())
}

struct Copy {
    by_user: HashMap<String, Arc<HashSet<String>>>,
    read: Instant,
}

#[derive(Default)]
struct State {
    copy: Option<Copy>,
    failed: Option<Instant>,
}

/// The team files of one organization. One copy serves all visitors, and the visitor whose
/// search finds it too old reads the next one.
pub struct Files {
    org: String,
    repo: String,
    dir: String,
    state: Mutex<State>,
    reading: Mutex<()>,
    /// A copy is read again after `fresh`. When the read fails, the copy is used until it is
    /// `keep` old, and the next read waits for `pause`.
    fresh: Duration,
    keep: Duration,
    pause: Duration,
}

impl Files {
    pub fn new(org: &str, repo: String, dir: String) -> Files {
        Files {
            org: org.to_lowercase(),
            repo,
            dir,
            state: Mutex::default(),
            reading: Mutex::default(),
            fresh: Duration::from_secs(3600),
            keep: Duration::from_secs(24 * 3600),
            pause: Duration::from_secs(60),
        }
    }

    /// The organization whose teams the files list, in lower case.
    pub fn org(&self) -> &str {
        &self.org
    }

    /// The teams of `user` in the copy, when the copy is younger than `age`.
    fn known(&self, user: &str, age: Duration) -> Option<Arc<HashSet<String>>> {
        let state = self.state.locked();
        let copy = state.copy.as_ref().filter(|c| c.read.elapsed() < age)?;
        Some(copy.by_user.get(user).cloned().unwrap_or_default())
    }

    /// The teams of `user`, which is a login in lower case. The search of the visitor ends at `deadline`.
    pub fn of(&self, user: &str, deadline: Option<Instant>, read: Read) -> Result<Arc<HashSet<String>>, String> {
        if let Some(teams) = self.known(user, self.fresh) {
            return Ok(teams);
        }
        // One read at a time. A search that meets another account's read uses the copy from
        // before, and without one it waits no longer than its own deadline.
        let _one_at_a_time = loop {
            match self.reading.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) => {
                    if let Some(teams) = self.known(user, self.keep) {
                        return Ok(teams);
                    }
                    if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err(Error::Deadline.to_string());
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        if let Some(teams) = self.known(user, self.fresh) {
            return Ok(teams);
        }
        let mut why = "an earlier read failed, and the next one comes within a minute".to_string();
        if self.state.locked().failed.is_none_or(|at| at.elapsed() >= self.pause) {
            let outcome = match read(&self.repo, &self.dir) {
                Ok(texts) => by_user(&texts).map_err(|e| (true, e)),
                // The token of this visitor failed, which says nothing about the files: the next visitor reads at once.
                Err(e @ (Error::Unauthorized | Error::RateLimited(_) | Error::Deadline)) => Err((false, e.to_string())),
                Err(e) => Err((true, e.to_string())),
            };
            let mut state = self.state.locked();
            match outcome {
                Ok(by_user) => *state = State { copy: Some(Copy { by_user, read: Instant::now() }), failed: None },
                Err((pause, e)) => {
                    state.failed = pause.then(Instant::now).or(state.failed);
                    why = e;
                }
            }
        }
        self.known(user, self.keep).ok_or(why)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const SIG: &str = "teams:
  SIG Node Leads:
    description: leads
    maintainers:
    - Alice
    members:
    - bob
    - 12345
    privacy: closed
    teams:
      k8s.io-admins:
        members:
        - carol
  empty-team:
    privacy: closed
";
    const ORG: &str = "admins:\n- zed\nmembers:\n- alice\n- bob\nteams:\n  release-managers:\n    members:\n    - Bob\n";

    fn teams(of: &HashMap<String, Arc<HashSet<String>>>, login: &str) -> Vec<String> {
        let mut slugs: Vec<String> = of.get(login).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        slugs.sort();
        slugs
    }

    #[test]
    fn members_and_maintainers_count_and_a_team_inside_a_team_does_not_add_its_parent() {
        let of = by_user(&[SIG.to_string(), ORG.to_string()]).unwrap();
        assert_eq!(teams(&of, "alice"), ["sig-node-leads"]);
        assert_eq!(teams(&of, "bob"), ["release-managers", "sig-node-leads"]);
        assert_eq!(teams(&of, "12345"), ["sig-node-leads"]);
        assert_eq!(teams(&of, "carol"), ["k8s-io-admins"]);
        // The members and admins of the organization are in no team for that alone.
        assert!(teams(&of, "zed").is_empty() && !of.contains_key("Alice"));
    }

    #[test]
    fn files_without_a_team_or_with_broken_yaml_are_an_error() {
        assert!(by_user(&["members:\n- alice\n".to_string()]).is_err());
        assert!(by_user(&[]).is_err());
        assert!(by_user(&[SIG.to_string(), ": : :\n- [".to_string()]).is_err());
    }

    #[test]
    fn a_copy_is_read_again_when_it_is_old_and_a_failed_read_keeps_it_for_a_while() {
        let (reads, answer) = (Cell::new(0), RefCell::new(Ok(vec![ORG.to_string()])));
        let read = |repo: &str, dir: &str| {
            assert_eq!((repo, dir), ("kubernetes/org", "config/kubernetes"));
            reads.set(reads.get() + 1);
            answer.borrow().clone()
        };
        let mut files = Files::new("Kubernetes", "kubernetes/org".into(), "config/kubernetes".into());
        assert_eq!(files.org(), "kubernetes");
        assert_eq!(files.of("bob", None, &read).unwrap().len(), 1);
        assert!(files.of("nobody", None, &read).unwrap().is_empty());
        assert_eq!(reads.get(), 1, "the copy serves the second question");

        // The copy is old and the read fails: the copy is used, and the read is not tried again at once.
        files.fresh = Duration::ZERO;
        *answer.borrow_mut() = Err(Error::Api("no such directory".into()));
        assert_eq!(files.of("bob", None, &read).unwrap().len(), 1);
        assert_eq!(files.of("bob", None, &read).unwrap().len(), 1);
        assert_eq!(reads.get(), 2);

        // Past the time a copy is kept, nobody has a team, and the reason is the one of the read.
        files.keep = Duration::ZERO;
        files.pause = Duration::ZERO;
        assert_eq!(files.of("bob", None, &read).unwrap_err(), "GitHub: no such directory");
        files.pause = Duration::from_secs(60);
        assert!(files.of("bob", None, &read).unwrap_err().contains("an earlier read failed"));
        assert_eq!(reads.get(), 3);

        // A read that works again replaces the copy.
        files.pause = Duration::ZERO;
        files.keep = Duration::from_secs(60);
        *answer.borrow_mut() = Ok(vec![SIG.to_string()]);
        assert_eq!(files.of("bob", None, &read).unwrap().iter().next().unwrap(), "sig-node-leads");
    }

    #[test]
    fn a_failure_of_one_visitors_token_does_not_stop_the_read_of_the_next_visitor() {
        let files = Files::new("o", "o/org".into(), "config/o".into());
        for own in [Error::Unauthorized, Error::RateLimited(600), Error::Deadline] {
            assert_eq!(files.of("bob", None, &|_, _| Err(own.clone())).unwrap_err(), own.to_string());
            assert!(files.state.locked().failed.is_none(), "{own:?}");
        }
        assert_eq!(files.of("bob", None, &|_, _| Ok(vec![ORG.to_string()])).unwrap().len(), 1);
        // Files that are not what they should be are a failure for every visitor.
        let broken = Files::new("o", "o/org".into(), "config/o".into());
        assert!(broken.of("bob", None, &|_, _| Ok(vec!["members: []\n".to_string()])).is_err());
        assert!(broken.of("bob", None, &|_, _| Ok(vec![ORG.to_string()])).unwrap_err().contains("an earlier read failed"));
    }

    #[test]
    fn a_search_that_meets_a_read_under_way_uses_the_old_copy_or_ends_at_its_deadline() {
        let mut files = Files::new("o", "o/org".into(), "config/o".into());
        let never = |_: &str, _: &str| -> Result<Vec<String>, Error> { panic!("no read while another one is under way") };
        {
            let _under_way = files.reading.lock().unwrap();
            let started = Instant::now();
            let late = files.of("bob", Some(started + Duration::from_millis(60)), &never);
            assert_eq!(late.unwrap_err(), Error::Deadline.to_string());
            assert!(started.elapsed() >= Duration::from_millis(60) && started.elapsed() < Duration::from_secs(5));
        }
        assert_eq!(files.of("bob", None, &|_, _| Ok(vec![ORG.to_string()])).unwrap().len(), 1);
        files.fresh = Duration::ZERO;
        let _under_way = files.reading.lock().unwrap();
        assert_eq!(files.of("bob", Some(Instant::now()), &never).unwrap().len(), 1);
    }
}
