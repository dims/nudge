// SPDX-License-Identifier: Apache-2.0

//! OWNERS, OWNERS_ALIASES and CODEOWNERS: loading them from GitHub and answering what
//! role a user has for a file. The OWNERS rules follow Prow's `repoowners` package.

use crate::github::{Access, Error, Http};
use crate::sync::Locked;
use regex::Regex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, TryLockError};
use std::time::{Duration, Instant};
use yaml_rust2::{Yaml, YamlLoader};

const CODEOWNERS_PLACES: [&str; 3] = [".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS"];
const RECHECK: Duration = Duration::from_secs(30 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    None,
    /// Named in an OWNERS file further up than the nearest one.
    Parent,
    /// Named in the nearest OWNERS file that has anyone, or in the matching CODEOWNERS line.
    Leaf,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FileRole {
    pub approver: Level,
    pub reviewer: Level,
    /// The file that names the nearest approvers, for example `pkg/kubelet/OWNERS`.
    pub owners_file: Option<String>,
    /// How many people that file lets approve this path.
    pub leaf_approvers: usize,
}

struct Rule {
    /// Matched against the path relative to the directory of the OWNERS file.
    filter: Option<Regex>,
    approvers: Vec<String>,
    reviewers: Vec<String>,
}

#[derive(Default)]
struct DirOwners {
    no_parent: bool,
    rules: Vec<Rule>,
}

struct CodeRule {
    pattern: Regex,
    owners: Vec<String>,
}

#[derive(Default)]
pub struct Owners {
    dirs: HashMap<String, DirOwners>,
    codeowners: Option<(String, Vec<CodeRule>)>,
    pub owners_files: usize,
    pub unparsed: usize,
}

fn parent_dir(path: &str) -> &str {
    path.rfind('/').map_or("", |i| &path[..i])
}

fn names(y: &Yaml) -> Vec<String> {
    let Yaml::Array(items) = y else { return Vec::new() };
    items
        .iter()
        .filter_map(|v| match v {
            Yaml::String(s) | Yaml::Real(s) => Some(s.to_lowercase()),
            Yaml::Integer(i) => Some(i.to_string()),
            _ => None,
        })
        .collect()
}

fn expand(list: Vec<String>, aliases: &HashMap<String, Vec<String>>) -> Vec<String> {
    let mut out = BTreeSet::new();
    for name in list {
        match aliases.get(&name) {
            Some(members) => out.extend(members.iter().cloned()),
            None => {
                out.insert(name);
            }
        }
    }
    out.into_iter().collect()
}

fn parse_aliases(text: &str) -> HashMap<String, Vec<String>> {
    let Ok(docs) = YamlLoader::load_from_str(text) else { return HashMap::new() };
    let Some(Yaml::Hash(aliases)) = docs.first().map(|d| &d["aliases"]) else { return HashMap::new() };
    aliases.iter().filter_map(|(k, v)| Some((k.as_str()?.to_lowercase(), names(v)))).collect()
}

/// `None` when the text is not an OWNERS file that can be read.
fn parse_owners(text: &str, aliases: &HashMap<String, Vec<String>>) -> Option<DirOwners> {
    let docs = YamlLoader::load_from_str(text).ok()?;
    let Some(doc) = docs.first() else { return Some(DirOwners::default()) };
    if !matches!(doc, Yaml::Hash(_) | Yaml::Null) {
        return None;
    }
    let rule = |filter: Option<Regex>, y: &Yaml| Rule {
        filter,
        approvers: expand(names(&y["approvers"]), aliases),
        reviewers: expand(names(&y["reviewers"]), aliases),
    };
    let mut dir = DirOwners { no_parent: doc["options"]["no_parent_owners"].as_bool().unwrap_or(false), rules: Vec::new() };
    // As in Prow: a file with top-level people or labels is a simple file and its filters are not read.
    let simple = ["approvers", "reviewers", "required_reviewers", "labels"].iter().any(|k| !names(&doc[*k]).is_empty());
    if simple {
        dir.rules.push(rule(None, doc));
    } else if let Yaml::Hash(filters) = &doc["filters"] {
        for (pattern, config) in filters {
            let Some(pattern) = pattern.as_str() else { continue };
            if pattern == ".*" {
                dir.rules.push(rule(None, config));
            } else if let Ok(re) = Regex::new(pattern) {
                dir.rules.push(rule(Some(re), config));
            }
        }
    }
    Some(dir)
}

/// Turns one CODEOWNERS pattern into a regex over repository paths.
fn codeowners_regex(pattern: &str) -> Option<Regex> {
    let dir_only = pattern.ends_with('/');
    let body = pattern.trim_end_matches('/');
    // A slash at the start or in the middle ties the pattern to the repository root.
    let anchored = body.contains('/');
    let body = body.trim_start_matches('/');
    if body.is_empty() {
        return None;
    }
    let mut re = String::from(if anchored { "^" } else { "^(?:.*/)?" });
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' if chars.get(i + 1) == Some(&'*') => {
                i += 1;
                if chars.get(i + 1) == Some(&'/') {
                    i += 1;
                    re.push_str("(?:.*/)?");
                } else {
                    re.push_str(".*");
                }
            }
            '*' => re.push_str("[^/]*"),
            '?' => re.push_str("[^/]"),
            c => re.push_str(&regex::escape(&c.to_string())),
        }
        i += 1;
    }
    if dir_only {
        re.push_str("/.*$");
    } else if body.ends_with("/*") {
        // `docs/*` owns the files in docs, not the ones in its subdirectories.
        re.push('$');
    } else {
        re.push_str("(?:/.*)?$");
    }
    Regex::new(&re).ok()
}

fn parse_codeowners(text: &str) -> Vec<CodeRule> {
    let mut rules = Vec::new();
    for line in text.lines() {
        let line = line.split(" #").next().unwrap_or("").trim();
        // Negation and an escaped leading `#` do not work in CODEOWNERS; GitHub skips such lines.
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') || line.starts_with("\\#") {
            continue;
        }
        let mut words = line.split_whitespace();
        let Some(pattern) = words.next().and_then(codeowners_regex) else { continue };
        let owners = words.filter_map(|w| w.strip_prefix('@')).map(str::to_lowercase).collect();
        rules.push(CodeRule { pattern, owners });
    }
    rules
}

/// Prow leaves these directories out when it looks for OWNERS files.
fn skipped_dir(dir: &str) -> bool {
    dir.ends_with(".git") || dir.ends_with("_output") || dir.split_once("vendor/").is_some_and(|(_, rest)| rest.contains('/'))
}

/// True for the paths this module wants the text of.
pub fn wanted(path: &str) -> bool {
    path == "OWNERS_ALIASES"
        || CODEOWNERS_PLACES.contains(&path)
        || (path.rsplit('/').next() == Some("OWNERS") && !skipped_dir(parent_dir(path)))
}

impl Owners {
    pub fn from_files(files: &[(String, String)]) -> Owners {
        let text_of = |path: &str| files.iter().find(|(p, _)| p == path).map(|(_, t)| t.as_str());
        let aliases = text_of("OWNERS_ALIASES").map(parse_aliases).unwrap_or_default();
        let mut owners = Owners::default();
        for (path, text) in files {
            if path.rsplit('/').next() != Some("OWNERS") || skipped_dir(parent_dir(path)) {
                continue;
            }
            match parse_owners(text, &aliases) {
                Some(dir) => {
                    owners.dirs.insert(parent_dir(path).to_string(), dir);
                    owners.owners_files += 1;
                }
                None => owners.unparsed += 1,
            }
        }
        // GitHub uses the first CODEOWNERS file it finds, in this order.
        owners.codeowners =
            CODEOWNERS_PLACES.iter().find_map(|place| Some((place.to_string(), parse_codeowners(text_of(place)?))));
        owners
    }

    pub fn kind(&self) -> &'static str {
        match (self.owners_files > 0, self.codeowners.is_some()) {
            (true, true) => "OWNERS and CODEOWNERS",
            (true, false) => "OWNERS",
            (false, true) => "CODEOWNERS",
            (false, false) => "none",
        }
    }

    /// Walks up from the file as Prow's `entriesForFile` does and returns the user's level,
    /// the nearest directory that names anyone, and how many people it names.
    fn walk(&self, path: &str, user: &str, pick: fn(&Rule) -> &Vec<String>) -> (Level, Option<String>, usize) {
        let (mut level, mut leaf_dir, mut leaf_size) = (Level::None, None, 0);
        let mut dir = parent_dir(path);
        loop {
            let found = self.dirs.get(dir);
            if let Some(d) = found {
                let relative = if dir.is_empty() { path } else { &path[dir.len() + 1..] };
                let people: BTreeSet<&String> = d
                    .rules
                    .iter()
                    .filter(|r| r.filter.as_ref().is_none_or(|re| re.is_match(relative)))
                    .flat_map(|r| pick(r).iter())
                    .collect();
                if !people.is_empty() {
                    let mine = people.iter().any(|p| p.as_str() == user);
                    if leaf_dir.is_none() {
                        leaf_dir = Some(dir.to_string());
                        leaf_size = people.len();
                        if mine {
                            level = Level::Leaf;
                        }
                    } else if mine && level == Level::None {
                        level = Level::Parent;
                    }
                }
            }
            // no_parent_owners ends the walk only once someone has been found.
            if dir.is_empty() || (found.is_some_and(|d| d.no_parent) && leaf_dir.is_some()) {
                return (level, leaf_dir, leaf_size);
            }
            dir = parent_dir(dir);
        }
    }

    /// Whether Prow lets `user` approve the file: an approver in its directory or in a parent.
    pub fn can_approve(&self, path: &str, user: &str) -> bool {
        self.walk(path, user, |r| &r.approvers).0 != Level::None
    }

    /// The role of `user` for one changed file. `teams` are the slugs of the user's teams in `org`.
    pub fn role(&self, path: &str, user: &str, org: &str, teams: &HashSet<String>) -> FileRole {
        let (approver, approver_dir, leaf_approvers) = self.walk(path, user, |r| &r.approvers);
        let (reviewer, _, _) = self.walk(path, user, |r| &r.reviewers);
        let join = |dir: String| if dir.is_empty() { "OWNERS".to_string() } else { format!("{dir}/OWNERS") };
        let mut role = FileRole { approver, reviewer, owners_file: approver_dir.map(join), leaf_approvers };
        if let Some((place, rules)) = &self.codeowners {
            // The last matching line wins, also when it names nobody.
            if let Some(rule) = rules.iter().rev().find(|r| r.pattern.is_match(path)) {
                let mine = rule.owners.iter().any(|o| match o.split_once('/') {
                    Some((o_org, slug)) => o_org == org && teams.contains(slug),
                    None => o == user,
                });
                if !self.dirs.is_empty() {
                    // With OWNERS files Prow decides who may approve; a code owner there is asked to review.
                    if mine {
                        role.reviewer = Level::Leaf;
                    }
                } else if !rule.owners.is_empty() {
                    role.approver = if mine { Level::Leaf } else { Level::None };
                    role.owners_file = Some(place.clone());
                    role.leaf_approvers = rule.owners.len();
                }
            }
        }
        role
    }
}

struct Entry {
    tree_oid: String,
    checked: Instant,
    owners: Arc<Owners>,
    note: Option<String>,
}

/// Branches whose owners data is kept in memory. The branch looked at longest ago goes first.
const LOADED_CAP: usize = 32;
/// The largest OWNERS file that is read; a larger one counts as empty.
const BLOB_LIMIT: usize = 1 << 20;
/// The largest list of owners files of one tree that is kept on disk.
const LISTING_LIMIT: usize = 8 << 20;
/// What the cache directory may hold. Above it, the files written longest ago are deleted.
const DISK_LIMIT: u64 = 256 << 20;

/// Owners data per repository and branch. File texts are kept on disk by blob sha, so a
/// second branch or a restart costs a tree listing and the few files that differ.
pub struct Store {
    cache_dir: PathBuf,
    loaded: Mutex<HashMap<String, Entry>>,
    loading: Mutex<()>,
    /// The bytes in the cache directory, counted when the first file is written.
    disk: Mutex<Option<u64>>,
    disk_limit: u64,
}

impl Store {
    pub fn new(cache_dir: PathBuf) -> Store {
        Store { cache_dir, loaded: Mutex::default(), loading: Mutex::default(), disk: Mutex::default(), disk_limit: DISK_LIMIT }
    }

    fn fresh(&self, key: &str) -> Option<(Arc<Owners>, Option<String>)> {
        let loaded = self.loaded.locked();
        loaded.get(key).filter(|e| e.checked.elapsed() < RECHECK).map(|e| (e.owners.clone(), e.note.clone()))
    }

    fn private_dir(&self, name: &str) -> PathBuf {
        let dir = self.cache_dir.join(name);
        if std::fs::create_dir_all(&dir).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&self.cache_dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        dir
    }

    /// The files of the cache directory as (time written, size, path).
    fn files(&self) -> Vec<(std::time::SystemTime, u64, PathBuf)> {
        ["trees", "blobs"]
            .iter()
            .filter_map(|name| std::fs::read_dir(self.cache_dir.join(name)).ok())
            .flatten()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let meta = entry.metadata().ok().filter(|m| m.is_file())?;
                Some((meta.modified().ok()?, meta.len(), entry.path()))
            })
            .collect()
    }

    /// Writes a cache file, and deletes the oldest files when the directory is over its limit.
    fn keep(&self, file: &std::path::Path, bytes: &[u8], limit: usize) {
        if bytes.len() > limit || std::fs::write(file, bytes).is_err() {
            return;
        }
        let mut disk = self.disk.locked();
        let used = match *disk {
            Some(used) => used + bytes.len() as u64,
            None => self.files().iter().map(|(_, size, _)| size).sum(),
        };
        *disk = Some(used);
        if used <= self.disk_limit {
            return;
        }
        let mut files = self.files();
        files.sort();
        let mut used: u64 = files.iter().map(|(_, size, _)| size).sum();
        for (_, size, path) in files {
            if used <= self.disk_limit / 4 * 3 {
                break;
            }
            if std::fs::remove_file(&path).is_ok() {
                used -= size;
            }
        }
        *disk = Some(used);
    }

    /// The (path, sha) list of the owners files of a tree, from disk or from GitHub.
    fn listing(&self, http: &Http, who: &Access, repo: &str, tree_oid: &str) -> Result<(Vec<(String, String)>, bool), Error> {
        let file = self.private_dir("trees").join(format!("{tree_oid}.json"));
        if let Some(list) = std::fs::read(&file).ok().and_then(|b| serde_json::from_slice::<Vec<(String, String)>>(&b).ok()) {
            return Ok((list, false));
        }
        let (blobs, truncated) = http.tree(who, repo, tree_oid)?;
        let list: Vec<(String, String)> = blobs.into_iter().filter(|(path, _)| wanted(path)).collect();
        if !truncated {
            self.keep(&file, &serde_json::to_vec(&list).unwrap_or_default(), LISTING_LIMIT);
        }
        Ok((list, truncated))
    }

    /// Owners data of `repo` as of the tip of `branch`. `report` is told how far a first load is.
    pub fn get(
        &self,
        http: &Http,
        who: &Access,
        repo: &str,
        branch: &str,
        report: &dyn Fn(usize, usize),
    ) -> Result<(Arc<Owners>, Option<String>), Error> {
        let key = format!("{}\n{branch}", repo.to_lowercase());
        if let Some(hit) = self.fresh(&key) {
            return Ok(hit);
        }
        // One load at a time. A search that waits for another account's load still ends at its own deadline.
        let _one_at_a_time = loop {
            match self.loading.try_lock() {
                Ok(guard) => break guard,
                Err(TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(TryLockError::WouldBlock) if who.deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                    return Err(Error::Deadline);
                }
                Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
            }
        };
        if let Some(hit) = self.fresh(&key) {
            return Ok(hit);
        }
        let Some(tree_oid) = http.branch_tree(who, repo, branch)? else {
            return Ok((
                Arc::new(Owners::default()),
                Some(format!("branch {branch} of {repo} was not found, so its OWNERS files were not read")),
            ));
        };
        {
            let mut loaded = self.loaded.locked();
            if let Some(e) = loaded.get_mut(&key).filter(|e| e.tree_oid == tree_oid) {
                e.checked = Instant::now();
                return Ok((e.owners.clone(), e.note.clone()));
            }
        }
        let (list, truncated) = self.listing(http, who, repo, &tree_oid)?;
        let blob_dir = self.private_dir("blobs");
        let hex = |sha: &str| !sha.is_empty() && sha.bytes().all(|b| b.is_ascii_hexdigit());
        let mut texts: HashMap<String, String> = HashMap::new();
        let mut missing: Vec<String> = Vec::new();
        for (_, sha) in list.iter().filter(|(_, sha)| hex(sha)) {
            match std::fs::read_to_string(blob_dir.join(sha)) {
                Ok(text) => {
                    texts.insert(sha.clone(), text);
                }
                Err(_) if !missing.contains(sha) => missing.push(sha.clone()),
                Err(_) => {}
            }
        }
        for (done, chunk) in missing.chunks(100).enumerate() {
            report(done * 100, missing.len());
            for (sha, text) in chunk.iter().zip(http.blobs(who, repo, chunk)?) {
                let text = text.filter(|t| t.len() <= BLOB_LIMIT).unwrap_or_default();
                self.keep(&blob_dir.join(sha), text.as_bytes(), BLOB_LIMIT);
                texts.insert(sha.clone(), text);
            }
        }
        let files: Vec<(String, String)> =
            list.into_iter().filter_map(|(path, sha)| Some((path, texts.get(&sha)?.clone()))).collect();
        let owners = Arc::new(Owners::from_files(&files));
        let note = truncated.then(|| {
            format!(
                "GitHub cut the file list of {repo} short, so some OWNERS files are missing and owner roles may be incomplete"
            )
        });
        let mut loaded = self.loaded.locked();
        if loaded.len() >= LOADED_CAP && !loaded.contains_key(&key) {
            if let Some(oldest) = loaded.iter().min_by_key(|(_, e)| e.checked).map(|(k, _)| k.clone()) {
                loaded.remove(&oldest);
            }
        }
        loaded.insert(key, Entry { tree_oid, checked: Instant::now(), owners: owners.clone(), note: note.clone() });
        Ok((owners, note))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cache_directory_stays_under_its_limit_and_loses_the_oldest_files() {
        let dir = std::env::temp_dir().join(format!("nudge-owners-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::new(dir.clone());
        store.disk_limit = 1000;
        let blobs = store.private_dir("blobs");
        for i in 0..9 {
            store.keep(&blobs.join(format!("{i:02}")), &[b'x'; 100], 200);
            // The file system keeps times in steps, and the order of the files hangs on them.
            std::thread::sleep(std::time::Duration::from_millis(15));
        }
        store.keep(&blobs.join("big"), &[b'x'; 201], 200);
        assert!(!blobs.join("big").exists(), "a file over the limit for one file is not written");
        assert_eq!(std::fs::read_dir(&blobs).unwrap().count(), 9);
        store.keep(&blobs.join("09"), &[b'x'; 100], 200);
        store.keep(&blobs.join("10"), &[b'x'; 100], 200);
        // 1100 bytes went over the limit of 1000, so the oldest files went until 750 were left.
        let mut left: Vec<String> =
            std::fs::read_dir(&blobs).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        left.sort();
        assert_eq!(left, ["04", "05", "06", "07", "08", "09", "10"]);
        assert_eq!(*store.disk.locked(), Some(700));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_load_that_waits_for_another_load_ends_at_its_deadline() {
        let dir = std::env::temp_dir().join(format!("nudge-owners-wait-{}", std::process::id()));
        let store = Store::new(dir.clone());
        // No request is sent: the call ends while it waits for the load that this test holds.
        let http = Http::new("http://127.0.0.1:9", "http://127.0.0.1:9", crate::limits::Gate::new(4, 4, 1));
        let _another_load = store.loading.locked();
        let who = Access { deadline: Some(Instant::now() + Duration::from_millis(80)), ..Access::operator("t") };
        let started = Instant::now();
        let got = store.get(&http, &who, "o/r", "main", &|_, _| {});
        assert!(matches!(got, Err(Error::Deadline)));
        assert!(started.elapsed() >= Duration::from_millis(80) && started.elapsed() < Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(dir);
    }

    fn build(files: &[(&str, &str)]) -> Owners {
        Owners::from_files(&files.iter().map(|(p, t)| (p.to_string(), t.to_string())).collect::<Vec<_>>())
    }

    fn role(owners: &Owners, path: &str, user: &str) -> FileRole {
        owners.role(path, user, "kubernetes", &HashSet::new())
    }

    const ALIASES: &str = "aliases:\n  dep-approvers:\n    - dims\n    - erin\n  sig-node-approvers:\n    - Dave1107\n";

    #[test]
    fn nearest_owners_file_is_the_leaf_and_parents_still_count() {
        let o = build(&[
            ("OWNERS", "approvers:\n- root\nreviewers: [rootrev]\n"),
            ("pkg/util/OWNERS", "approvers:\n- leaf\n- other\n"),
        ]);
        let r = role(&o, "pkg/util/sets/file.go", "leaf");
        assert_eq!((r.approver, r.owners_file.as_deref(), r.leaf_approvers), (Level::Leaf, Some("pkg/util/OWNERS"), 2));
        let r = role(&o, "pkg/util/sets/file.go", "root");
        assert_eq!((r.approver, r.owners_file.as_deref()), (Level::Parent, Some("pkg/util/OWNERS")));
        // pkg/util names no reviewers, so the root file is the nearest one for reviewers.
        assert_eq!(role(&o, "pkg/util/sets/file.go", "rootrev").reviewer, Level::Leaf);
        assert_eq!(role(&o, "cmd/x.go", "root").approver, Level::Leaf);
        assert_eq!(role(&o, "pkg/util/sets/file.go", "nobody").approver, Level::None);
    }

    #[test]
    fn filters_match_the_path_relative_to_the_owners_directory() {
        let root = "filters:\n  \".*\":\n    approvers:\n      - sig-arch\n  \"go\\\\.(mod|sum)$\":\n    approvers:\n      - dep-approvers\n";
        let o = build(&[
            ("OWNERS_ALIASES", ALIASES),
            ("OWNERS", root),
            ("staging/OWNERS", "filters:\n  \"^publishing/\":\n    approvers: [pub]\n"),
        ]);
        assert_eq!(role(&o, "go.mod", "dims").approver, Level::Leaf);
        assert_eq!(role(&o, "go.mod", "sig-arch").approver, Level::Leaf);
        assert_eq!(role(&o, "main.go", "dims").approver, Level::None);
        assert_eq!(role(&o, "main.go", "sig-arch").leaf_approvers, 1);
        // The filter of staging/OWNERS sees `publishing/rules.yaml`, not the full path.
        assert_eq!(role(&o, "staging/publishing/rules.yaml", "pub").approver, Level::Leaf);
        assert_eq!(role(&o, "staging/src/publishing/x", "pub").approver, Level::None);
        // staging/go.mod: staging/OWNERS names nobody for it, so the root filter is the leaf.
        let r = role(&o, "staging/go.mod", "erin");
        assert_eq!((r.approver, r.owners_file.as_deref(), r.leaf_approvers), (Level::Leaf, Some("OWNERS"), 3));
    }

    #[test]
    fn aliases_expand_and_logins_compare_in_lower_case() {
        let o =
            build(&[("OWNERS_ALIASES", ALIASES), ("pkg/kubelet/OWNERS", "approvers:\n  - sig-node-approvers\n  - SomeOne\n")]);
        assert_eq!(role(&o, "pkg/kubelet/kubelet.go", "dave1107").approver, Level::Leaf);
        assert_eq!(role(&o, "pkg/kubelet/kubelet.go", "someone").approver, Level::Leaf);
        assert_eq!(role(&o, "pkg/kubelet/kubelet.go", "sig-node-approvers").approver, Level::None);
    }

    #[test]
    fn no_parent_owners_stops_the_walk_only_after_someone_was_found() {
        let o = build(&[
            ("OWNERS", "approvers: [root]\nreviewers: [rootrev]\n"),
            ("a/OWNERS", "options:\n  no_parent_owners: true\napprovers: [alice]\n"),
            ("b/OWNERS", "options:\n  no_parent_owners: true\n"),
        ]);
        assert_eq!(role(&o, "a/x.go", "root").approver, Level::None);
        assert_eq!(role(&o, "a/x.go", "alice").approver, Level::Leaf);
        // a/OWNERS has no reviewers, so the reviewer walk goes on to the root.
        assert_eq!(role(&o, "a/x.go", "rootrev").reviewer, Level::Leaf);
        // b/OWNERS names nobody at all, so it does not cut off the root.
        assert_eq!(role(&o, "b/x.go", "root").approver, Level::Leaf);
    }

    #[test]
    fn a_simple_file_ignores_its_filters_and_emeritus_people_have_no_role() {
        let text = "approvers: [alice]\nemeritus_approvers: [old]\nfilters:\n  \".*\":\n    approvers: [bob]\n";
        let o = build(&[("OWNERS", text)]);
        assert_eq!(role(&o, "x.go", "alice").approver, Level::Leaf);
        assert_eq!(role(&o, "x.go", "bob").approver, Level::None);
        assert_eq!(role(&o, "x.go", "old").approver, Level::None);
    }

    #[test]
    fn owners_files_in_nested_vendor_directories_are_not_read() {
        assert!(wanted("vendor/OWNERS"));
        assert!(wanted("vendor/k8s.io/OWNERS"));
        assert!(!wanted("vendor/go.etcd.io/bbolt/OWNERS"));
        assert!(!wanted("staging/src/k8s.io/x/vendor/a/b/OWNERS"));
        assert!(wanted("third_party/forked/shell2junit/OWNERS"));
        assert!(
            wanted(".github/CODEOWNERS")
                && wanted("OWNERS_ALIASES")
                && !wanted("pkg/OWNERS_ALIASES")
                && !wanted("pkg/CODEOWNERS")
        );
        let o = build(&[("vendor/go.etcd.io/bbolt/OWNERS", "approvers: [x]\n"), ("bad/OWNERS", "- just\n- a list\n")]);
        assert_eq!((o.owners_files, o.unparsed), (0, 1));
    }

    #[test]
    fn codeowners_patterns_follow_the_examples_in_the_github_docs() {
        let matches = |pattern: &str, path: &str| codeowners_regex(pattern).unwrap().is_match(path);
        assert!(matches("*", "a/b/c.go"));
        assert!(matches("*.js", "src/deep/app.js") && !matches("*.js", "src/app.jsx"));
        assert!(matches("/build/logs/", "build/logs/x/y.log") && !matches("/build/logs/", "other/build/logs/x.log"));
        assert!(matches("docs/*", "docs/getting-started.md") && !matches("docs/*", "docs/build-app/troubleshooting.md"));
        assert!(matches("apps/", "apps/x.go") && matches("apps/", "src/apps/y/z.go"));
        assert!(matches("/docs/", "docs/a/b.md") && !matches("/docs/", "src/docs/a.md"));
        assert!(matches("/scripts/", "scripts/run.sh"));
        assert!(matches("**/logs", "build/logs/x.log") && matches("**/logs", "logs/x.log"));
        assert!(
            matches("/apps/github", "apps/github/x.go")
                && matches("/apps/github", "apps/github")
                && !matches("/apps/github", "apps/github2/x.go")
        );
        // Character ranges do not work in CODEOWNERS: the brackets are literal.
        assert!(!matches("file[ab].go", "filea.go") && matches("file[ab].go", "file[ab].go"));
    }

    #[test]
    fn codeowners_last_match_wins_and_teams_count_for_their_members() {
        let text =
            "# comment\n*       @global\n/apps/  @octocat @Kubernetes/Dep-Approvers # trailing note\n/apps/github\n!nope @x\n";
        let o = build(&[("docs/CODEOWNERS", "* @from-docs\n"), ("CODEOWNERS", text)]);
        assert_eq!(o.kind(), "CODEOWNERS");
        let teams: HashSet<String> = ["dep-approvers".to_string()].into();
        let r = o.role("apps/x.go", "dims", "kubernetes", &teams);
        assert_eq!((r.approver, r.owners_file.as_deref(), r.leaf_approvers), (Level::Leaf, Some("CODEOWNERS"), 2));
        assert_eq!(o.role("apps/x.go", "dims", "kubernetes", &HashSet::new()).approver, Level::None);
        assert_eq!(o.role("apps/x.go", "dims", "other-org", &teams).approver, Level::None);
        assert_eq!(role(&o, "apps/x.go", "octocat").approver, Level::Leaf);
        assert_eq!(role(&o, "lib/x.go", "global").approver, Level::Leaf);
        // The root file is found before docs/CODEOWNERS, and /apps/github has no owner.
        assert_eq!(role(&o, "lib/x.go", "from-docs").approver, Level::None);
        assert_eq!(role(&o, "apps/github/x.go", "octocat").approver, Level::None);
        assert_eq!(role(&o, "apps/github/x.go", "global").approver, Level::None);
    }

    #[test]
    fn a_code_owner_reviews_but_does_not_approve_where_owners_files_decide() {
        let o = build(&[("OWNERS", "approvers: [alice]\n"), ("CODEOWNERS", "* @dims\n")]);
        let r = role(&o, "pkg/x.go", "dims");
        assert_eq!((r.approver, r.reviewer, r.owners_file.as_deref()), (Level::None, Level::Leaf, Some("OWNERS")));
        assert_eq!(role(&o, "pkg/x.go", "alice").approver, Level::Leaf);
    }
}
