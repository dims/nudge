// SPDX-License-Identifier: Apache-2.0

//! Turns the facts of one pull request into the row the page shows: why the user is on it,
//! whose move it looks like, what blocks it, how big it is, and a score.
//!
//! "Ping" and "turn" are estimates. GitHub records that a review was requested, not why,
//! so each row carries the evidence the estimate rests on.

use crate::github::{Actor, Event, Pr};
use crate::owners::{Level, Owners};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

/// Seconds since 1970 for a GitHub timestamp such as `2026-12-30T12:34:56Z`.
pub fn epoch(ts: &str) -> Option<i64> {
    let num = |from: usize, to: usize| ts.get(from..to)?.parse::<i64>().ok();
    let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, min, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    let y = if m <= 2 { y - 1 } else { y };
    let (era, year_of_era) = (y.div_euclid(400), y.rem_euclid(400));
    let day_of_year = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    Some((era * 146_097 + day_of_era - 719_468) * 86_400 + h * 3600 + min * 60 + s)
}

/// The person whose queue is shown, in lower case.
pub struct Who<'a> {
    pub user: &'a str,
    pub org: &'a str,
    pub teams: &'a HashSet<String>,
    pub now: i64,
    mention: Regex,
}

impl<'a> Who<'a> {
    pub fn new(user: &'a str, org: &'a str, teams: &'a HashSet<String>, now: i64) -> Who<'a> {
        // `@user` as a word of its own: not part of an email, a longer login or a team name.
        // Prow's /cc and /assign also take the login without the `@`.
        let login = regex::escape(user);
        let mention = Regex::new(&format!(
            r"(?i)(?:^|[^A-Za-z0-9_/@-])@{login}(?:$|[^A-Za-z0-9/-])|^/(?:cc|assign)\b(?:.*[\s,@])?{login}(?:$|[\s,])"
        ))
        .expect("escaped login");
        Who { user, org, teams, now, mention }
    }
}

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Evidence {
    pub kind: &'static str,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub by: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub at: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct OwnerFile {
    pub file: String,
    pub role: &'static str,
    /// Changed files that this owners file covers.
    pub n: u64,
    /// People the owners file lets approve them.
    pub approvers: usize,
    /// The user may approve these files, as an approver here or in a parent directory.
    pub can_approve: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct OwnerOut {
    pub role: &'static str,
    pub files: Vec<OwnerFile>,
    /// Changed files for which the user is in the nearest owners file.
    pub leaf_files: u64,
}

#[derive(Serialize, Debug, Clone)]
pub struct Approval {
    /// OWNERS files that still need an approver, as Prow's approval comment lists them.
    pub pending: Vec<String>,
    /// The pending ones where an approval by the user covers a changed file that no approver covers yet.
    pub mine: Vec<String>,
    /// The ones of `mine` that the user's approval would clear: Prow wants an approver for every changed file.
    pub mine_whole: Vec<String>,
    /// How many of `mine` name the user in the OWNERS file itself.
    pub mine_leaf: usize,
    pub approved_by: Vec<String>,
    /// People the bot suggests to assign. Not approvals.
    pub suggested: Vec<String>,
}

#[derive(Serialize, Debug, Clone)]
pub struct Ci {
    pub state: &'static str,
    pub failing: Vec<String>,
    pub total: usize,
    /// More checks exist than were read, so `passing` covers only the ones read.
    pub partial: bool,
}

#[derive(Serialize, Debug, Clone)]
pub struct LabelOut {
    pub name: String,
    pub color: String,
}

#[derive(Serialize, Debug, Clone)]
pub struct Row {
    pub number: u64,
    pub title: String,
    pub url: String,
    pub author: String,
    pub author_kind: &'static str,
    pub created: String,
    pub updated: String,
    pub base: String,
    pub milestone: Option<String>,
    pub labels: Vec<LabelOut>,
    pub additions: u64,
    pub deletions: u64,
    pub files: u64,
    /// Changed lines without vendored, generated, lock and testdata files.
    pub real_lines: u64,
    pub size: &'static str,
    pub excluded: Vec<(String, u64)>,
    /// The file list was cut off, so sizes and owner roles are lower bounds.
    pub files_partial: bool,
    pub dirs: Vec<(String, u64)>,
    pub reasons: Vec<&'static str>,
    pub ping: &'static str,
    pub evidence: Vec<Evidence>,
    /// The thread is longer than what was read, so an older mention or request may be missing.
    pub history_partial: bool,
    pub owner: OwnerOut,
    pub turn: &'static str,
    pub turn_why: String,
    pub my_last: Option<String>,
    pub waiting_since: Option<String>,
    pub state: &'static str,
    pub blockers: Vec<String>,
    pub lgtm: bool,
    pub approved: bool,
    pub approval: Option<Approval>,
    pub ci: Ci,
    pub reviewers: Vec<(String, String)>,
    pub comments: u64,
    pub threads_open: u64,
    /// More review threads exist than were read.
    pub threads_partial: bool,
    pub score: i64,
    pub score_parts: Vec<(String, i64)>,
}

static EXCLUDED: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("vendored", r"(^|/)(vendor|node_modules)/"),
        (
            "generated",
            r"(^|/)(zz_generated[^/]*|generated\.proto|[^/]*\.pb\.go|[^/]*_generated\.go|[^/]*\.generated\.go)$|^api/(openapi-spec|api-rules)/|(^|/)applyconfigurations/",
        ),
        ("lock files", r"(^|/)(go\.sum|go\.work\.sum|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|Cargo\.lock|poetry\.lock|Gemfile\.lock)$"),
        ("testdata", r"(^|/)testdata/"),
        ("licenses", r"^LICENSES/"),
    ]
    .into_iter()
    .map(|(name, re)| (name, Regex::new(re).expect("static regex")))
    .collect()
});

static NOTIFIER_LINK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<a [^>]*>([^<]+)</a>").expect("static regex"));
static NOTIFIER_FILE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^- (~~|\*\*)\[([^\]]+)\]\(").expect("static regex"));
static NOTIFIER_META: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<!-- META=(\{.*\}) -->").expect("static regex"));
static WIP_TITLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s*(\[wip\]|wip\b|\[draft\]|\(wip\))").expect("static regex"));

const MACHINE_USERS: [&str; 7] = [
    "k8s-ci-robot",
    "k8s-triage-robot",
    "k8s-infra-cherrypick-robot",
    "fejta-bot",
    "googlebot",
    "openshift-ci-robot",
    "linux-foundation-easycla",
];

fn is_bot(actor: &Actor) -> bool {
    let login = actor.login.to_lowercase();
    actor.typename == "Bot" || login.ends_with("[bot]") || MACHINE_USERS.contains(&login.as_str())
}

/// The accounts of the Kubernetes Prow. Its approval comment is read from no one else, since
/// anyone can type the marker. The app posts it now; the robot user posted it until mid 2026.
fn is_prow(actor: &Actor) -> bool {
    matches!((actor.typename.as_str(), actor.login.as_str()), ("User", "k8s-ci-robot") | ("Bot", "kubernetes-prow"))
}

/// The line that mentions the user, skipping quoted replies and code blocks.
fn find_mention(mention: &Regex, text: &str) -> Option<String> {
    let mut in_code = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_code = !in_code;
        }
        if in_code || trimmed.starts_with('>') || !mention.is_match(trimmed) {
            continue;
        }
        let mut snippet: String = trimmed.chars().take(240).collect();
        if snippet.len() < trimmed.len() {
            snippet.push('…');
        }
        return Some(snippet);
    }
    None
}

/// Whether the comment holds Prow's `/approve` command, and not its `cancel` form.
fn approves(body: &str) -> bool {
    body.lines().map(str::trim).any(|l| l == "/approve" || (l.starts_with("/approve ") && !l.contains("cancel")))
}

/// A comment of only bot commands such as `/retest` is not a look at the change.
fn is_a_look(body: &str) -> bool {
    body.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .any(|l| !l.starts_with('/') || ["/lgtm", "/approve", "/hold"].iter().any(|c| l.starts_with(c)))
}

struct Notifier {
    pending: Vec<String>,
    approved_by: Vec<String>,
    suggested: Vec<String>,
}

fn parse_notifier(body: &str) -> Notifier {
    let approved_by = body
        .lines()
        .find(|l| l.contains("has been approved by:"))
        .map(|l| NOTIFIER_LINK.captures_iter(l).map(|c| c[1].to_lowercase()).collect())
        .unwrap_or_default();
    let pending = NOTIFIER_FILE.captures_iter(body).filter(|c| &c[1] == "**").map(|c| c[2].to_string()).collect();
    let suggested = NOTIFIER_META
        .captures(body)
        .and_then(|c| serde_json::from_str::<serde_json::Value>(&c[1]).ok())
        .and_then(|v| Some(v["approvers"].as_array()?.iter().filter_map(|a| a.as_str().map(str::to_lowercase)).collect()))
        .unwrap_or_default();
    Notifier { pending, approved_by, suggested }
}

fn top_dir(path: &str) -> String {
    let parts: Vec<&str> = path.split('/').collect();
    let depth = if path.starts_with("staging/src/") { 4 } else { 2 };
    if parts.len() < 2 {
        "(top level)".to_string()
    } else {
        parts[..depth.min(parts.len() - 1)].join("/")
    }
}

fn size_bucket(lines: u64) -> &'static str {
    match lines {
        0..=9 => "XS",
        10..=29 => "S",
        30..=99 => "M",
        100..=499 => "L",
        500..=999 => "XL",
        _ => "XXL",
    }
}

fn ci_of(pr: &Pr) -> Ci {
    let (mut failing, mut pending, mut passed, mut total) = (Vec::new(), 0, 0, 0);
    let rollup = pr.commits.nodes.last().and_then(|c| c.commit.status_check_rollup.as_ref());
    let checks = rollup.map(|r| r.contexts.nodes.as_slice()).unwrap_or(&[]);
    let partial = rollup.is_some_and(|r| r.contexts.total_count as usize > r.contexts.nodes.len());
    for check in checks {
        let name = check.context.as_deref().or(check.name.as_deref()).unwrap_or("");
        // Prow's tide status stays pending until the pull request merges; it is not a test.
        if name == "tide" {
            continue;
        }
        total += 1;
        let verdict = check.state.as_deref().or(check.conclusion.as_deref()).unwrap_or("");
        match verdict {
            "FAILURE" | "ERROR" | "TIMED_OUT" | "CANCELLED" | "ACTION_REQUIRED" | "STARTUP_FAILURE" => {
                failing.push(name.to_string())
            }
            "SUCCESS" | "NEUTRAL" | "SKIPPED" => passed += 1,
            _ => pending += 1,
        }
    }
    let state = match (failing.len(), pending, passed) {
        (0, 0, 0) => "none",
        // A check that was not read may have failed.
        (0, 0, _) if partial => "unknown",
        (0, 0, _) => "passing",
        (0, _, _) => "pending",
        _ => "failing",
    };
    Ci { state, failing, total, partial }
}

/// Builds the row for `pr` as seen by `who`. `mentioned_somewhere` is what GitHub's
/// `mentions:` search says, which covers the whole thread but names no one.
pub fn classify(pr: &Pr, who: &Who, owners: &Owners, mentioned_somewhere: bool) -> Row {
    let user = who.user;
    let is_user = |login: &str| login.eq_ignore_ascii_case(user);
    let author = pr.author.clone().unwrap_or_default();
    let labels: Vec<&str> = pr.labels.iter().flat_map(|l| l.nodes.iter()).map(|l| l.name.as_str()).collect();
    let has = |name: &str| labels.contains(&name);
    let mut evidence: Vec<Evidence> = Vec::new();
    let fact = |kind: &'static str, by: &str, at: &str, text: &str, url: &str| Evidence {
        kind,
        by: by.to_string(),
        at: at.to_string(),
        text: text.to_string(),
        url: url.to_string(),
    };

    // Requests and assignments: what stands now, and when it happened.
    let requests: Vec<_> =
        pr.review_requests.iter().flat_map(|r| r.nodes.iter()).filter_map(|r| r.requested_reviewer.as_ref()).collect();
    let requested = requests.iter().any(|p| p.login.as_deref().is_some_and(is_user));
    let my_team = |slug: &Option<String>| slug.as_ref().map(|s| s.to_lowercase()).filter(|s| who.teams.contains(s));
    let teams_asked: Vec<String> = requests.iter().filter_map(|p| my_team(&p.slug)).collect();
    let assigned = pr.assignees.nodes.iter().any(|a| is_user(&a.login));
    let (mut pings, mut pushes, mut ready_at): (Vec<&str>, Vec<&str>, Option<&str>) = (Vec::new(), Vec::new(), None);
    for event in &pr.timeline_items.nodes {
        match event {
            Event::ReviewRequestedEvent { created_at, requested_reviewer: Some(p) } => {
                if p.login.as_deref().is_some_and(is_user) {
                    pings.push(created_at);
                    evidence.push(fact("requested", "", created_at, "", ""));
                } else if let Some(slug) = my_team(&p.slug) {
                    pings.push(created_at);
                    evidence.push(fact("team", &slug, created_at, "", ""));
                }
            }
            Event::AssignedEvent { created_at, assignee: Some(p) } if p.login.as_deref().is_some_and(is_user) => {
                pings.push(created_at);
                evidence.push(fact("assigned", "", created_at, "", ""));
            }
            Event::HeadRefForcePushedEvent { created_at } => pushes.push(created_at),
            Event::ReadyForReviewEvent { created_at } => ready_at = Some(created_at.as_str()),
            _ => {}
        }
    }

    // A request that stands now but whose event is past the part of the history that was read.
    for (holds, kind) in [(requested, "requested"), (assigned, "assigned"), (!teams_asked.is_empty(), "team")] {
        if holds && !evidence.iter().any(|e| e.kind == kind) {
            evidence.push(fact(kind, if kind == "team" { &teams_asked[0] } else { "" }, "", "", ""));
        }
    }

    // Mentions by people, in the description and in the comments that were read.
    let mut human_mention = false;
    if !is_user(&author.login) && !is_bot(&author) {
        if let Some(text) = find_mention(&who.mention, &pr.body) {
            human_mention = true;
            pings.push(&pr.created_at);
            evidence.push(fact("mention", &author.login, &pr.created_at, &text, &pr.url));
        }
    }
    let (mut my_last, mut my_comment, mut author_spoke): (Option<&str>, bool, Vec<&str>) = (None, false, Vec::new());
    let mut my_approval: Option<&str> = None;
    let mut notifier: Option<Notifier> = None;
    for comment in &pr.comments.nodes {
        let by = comment.author.clone().unwrap_or_default();
        if is_user(&by.login) {
            my_comment = true;
            if is_a_look(&comment.body) {
                my_last = my_last.max(Some(comment.created_at.as_str()));
            }
            if approves(&comment.body) {
                my_approval = my_approval.max(Some(comment.created_at.as_str()));
            }
        } else if is_bot(&by) {
            // Prow's own matcher wants the marker at the start; a bot that quotes it is not the notifier.
            if is_prow(&by) && comment.body.trim_start().starts_with("[APPROVALNOTIFIER]") {
                notifier = Some(parse_notifier(&comment.body));
            }
        } else {
            if by.login.eq_ignore_ascii_case(&author.login) {
                author_spoke.push(&comment.created_at);
            }
            if let Some(text) = find_mention(&who.mention, &comment.body) {
                human_mention = true;
                pings.push(&comment.created_at);
                evidence.push(fact("mention", &by.login, &comment.created_at, &text, &comment.url));
            }
        }
    }
    let history_partial = pr.comments.total_count > pr.comments.nodes.len() as u64
        || pr.timeline_items.filtered_count > pr.timeline_items.nodes.len() as u64;
    if mentioned_somewhere && !human_mention {
        evidence.push(fact(
            "mention-unread",
            "",
            "",
            "mentioned somewhere in the thread, outside the part that was read or by a bot",
            "",
        ));
    }

    // Files: size, directories and the user's owner role.
    let files = pr.files.as_ref().map(|f| f.nodes.as_slice()).unwrap_or(&[]);
    let files_partial = pr.files.as_ref().is_some_and(|f| f.page_info.has_next_page);
    let total_lines = pr.additions + pr.deletions;
    let (mut seen_lines, mut real_lines) = (0, 0);
    let mut excluded: BTreeMap<&str, u64> = BTreeMap::new();
    let mut dirs: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_owners_file: BTreeMap<String, OwnerFile> = BTreeMap::new();
    let (mut leaf_files, mut best_role) = (0, 0);
    // Owners files that name the user as an approver for a changed file.
    let mut leaf_approvable: HashSet<String> = HashSet::new();
    // For every changed file: its path, its OWNERS file, and whether the user can approve it.
    let mut approvable: Vec<(&str, String, bool)> = Vec::new();
    const ROLES: [&str; 4] = ["none", "parent", "reviewer", "approver"];
    for file in files {
        let lines = file.additions + file.deletions;
        seen_lines += lines;
        match EXCLUDED.iter().find(|(_, re)| re.is_match(&file.path)) {
            Some((class, _)) => *excluded.entry(*class).or_default() += lines,
            None => real_lines += lines,
        }
        *dirs.entry(top_dir(&file.path)).or_default() += 1;
        let role = owners.role(&file.path, user, who.org, who.teams);
        let rank = match (role.approver, role.reviewer) {
            (Level::Leaf, _) => 3,
            (_, Level::Leaf) => 2,
            (Level::Parent, _) | (_, Level::Parent) => 1,
            _ => 0,
        };
        best_role = best_role.max(rank);
        leaf_files += u64::from(rank >= 2);
        if let Some(owners_file) = role.owners_file {
            if role.approver == Level::Leaf {
                leaf_approvable.insert(owners_file.clone());
            }
            approvable.push((&file.path, owners_file.clone(), role.approver != Level::None));
            let entry = by_owners_file.entry(owners_file.clone()).or_insert(OwnerFile {
                file: owners_file,
                role: ROLES[0],
                n: 0,
                approvers: role.leaf_approvers,
                can_approve: false,
            });
            entry.n += 1;
            entry.can_approve |= role.approver != Level::None;
            let had = ROLES.iter().position(|r| *r == entry.role).unwrap_or(0);
            entry.role = ROLES[had.max(rank)];
        }
    }
    // Lines in files that were not listed cannot be told apart, so they count as real.
    real_lines += total_lines.saturating_sub(seen_lines);
    let mut owner_files: Vec<OwnerFile> = by_owners_file.into_values().collect();
    owner_files.sort_by(|a, b| b.n.cmp(&a.n).then(a.file.cmp(&b.file)));
    let few_approvers = owner_files.iter().any(|f| f.role == "approver" && f.approvers <= 3);
    let mut dirs: Vec<(String, u64)> = dirs.into_iter().collect();
    dirs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    dirs.truncate(5);

    // Prow's approval state, when the repository uses it.
    let (lgtm, approved_label) = (has("lgtm"), has("approved"));
    let approval = notifier.map(|n| {
        // Prow clears an OWNERS file once every changed file under it has an approver among those who approved.
        let others: Vec<String> = n.approved_by.iter().map(|l| l.to_lowercase()).filter(|l| !is_user(l)).collect();
        let covered = |path: &str| others.iter().any(|l| owners.can_approve(path, l));
        let (mut mine, mut mine_whole) = (Vec::new(), Vec::new());
        for pending in &n.pending {
            let files: Vec<&(&str, String, bool)> = approvable.iter().filter(|(_, file, _)| file == pending).collect();
            let (helps, clears) = if files.is_empty() {
                // The changed file behind it may be past the part of the list that was read.
                let can = files_partial && owners.can_approve(pending, user);
                (can, can)
            } else {
                (
                    files.iter().any(|(path, _, can)| *can && !covered(path)),
                    files.iter().all(|(path, _, can)| *can || covered(path)),
                )
            };
            if helps {
                mine.push(pending.clone());
                // A file past the part of the list that was read may need another approver.
                if clears && !files_partial {
                    mine_whole.push(pending.clone());
                }
            }
        }
        let mine_leaf = mine.iter().filter(|p| leaf_approvable.contains(*p)).count();
        Approval { pending: n.pending, mine, mine_whole, mine_leaf, approved_by: n.approved_by, suggested: n.suggested }
    });

    // Whose move it looks like.
    let my_review = pr.my_reviews.as_ref().and_then(|r| r.nodes.last());
    my_last = my_last.max(my_review.and_then(|r| r.submitted_at.as_deref()));
    let approved_by_me = match &approval {
        Some(a) => a.approved_by.iter().any(|l| is_user(l)),
        None => my_review.is_some_and(|r| r.state == "APPROVED"),
    };
    let last_commit = pr.commits.nodes.last().map(|c| c.commit.committed_date.as_str());
    let last_code = pushes.iter().copied().max().max(last_commit);
    // A commit keeps the date it was made on, so a push of an older commit shows only as a head my review did not see.
    let review_at = my_review.and_then(|r| r.submitted_at.as_deref());
    let head_moved =
        my_review.and_then(|r| r.commit.as_ref()).is_some_and(|c| !pr.head_ref_oid.is_empty() && c.oid != pr.head_ref_oid);
    // Such a push has no time, so a later comment cannot be told to have seen it.
    let undated_move = head_moved && !last_code.is_some_and(|code| review_at.is_some_and(|r| code > r));
    let changed_after = |t: &str| last_code.is_some_and(|code| code > t) || undated_move;
    if my_review.is_some_and(|r| r.state == "APPROVED") {
        my_approval = my_approval.max(review_at);
    }
    let mut since: Vec<(&str, &str)> = Vec::new();
    if let Some(mine) = my_last {
        if changed_after(mine) {
            since.push((last_code.filter(|t| *t > mine).unwrap_or(mine), "new commits"));
        }
        since.extend(author_spoke.iter().filter(|t| **t > mine).map(|t| (*t, "the author commented")));
        since.extend(pings.iter().filter(|t| **t > mine).map(|t| (*t, "asked again")));
    }
    let day = |t: &str| t.get(..10).unwrap_or(t).to_string();
    let (turn, turn_why, waiting_since): (&str, String, Option<&str>) = if is_user(&author.login) {
        ("own", "own pull request".into(), None)
    } else if approved_by_me && !my_approval.or(my_last).is_some_and(changed_after) {
        ("done", "approved, and the code has not changed since".into(), None)
    } else if let Some(mine) = my_last {
        if since.is_empty() {
            ("author", format!("{user} was the last to act, on {}", day(mine)), None)
        } else {
            let mut what: Vec<&str> = since.iter().map(|(_, w)| *w).collect();
            what.dedup();
            (
                "changed",
                format!("last look on {}; since then: {}", day(mine), what.join(", ")),
                since.iter().map(|(t, _)| *t).min(),
            )
        }
    } else {
        // A draft was not waiting for a review before it was marked ready.
        let first_ping = pings.iter().copied().min().unwrap_or(&pr.created_at);
        ("new", format!("no review or comment by {user} was found"), Some(ready_at.map_or(first_ping, |r| r.max(first_ping))))
    };

    // What stands in the way. The first group makes a review pointless for now.
    let ci = ci_of(pr);
    let reviews: Vec<_> =
        pr.latest_reviews.iter().flat_map(|r| r.nodes.iter()).filter(|r| r.author.as_ref().is_some_and(|a| !is_bot(a))).collect();
    let stops: Vec<&str> = [
        (pr.is_draft, "draft"),
        (has("do-not-merge/work-in-progress") || WIP_TITLE.is_match(&pr.title), "wip"),
        (has("do-not-merge/hold"), "hold"),
        (has("needs-rebase") || pr.mergeable == "CONFLICTING", "needs-rebase"),
        (has("cncf-cla: no"), "cla"),
    ]
    .into_iter()
    .filter_map(|(holds, name)| holds.then_some(name))
    .collect();
    let hard = !stops.is_empty();
    let mut blockers: Vec<String> = stops.iter().map(|s| s.to_string()).collect();
    blockers.extend(
        labels
            .iter()
            .filter_map(|l| l.strip_prefix("do-not-merge/"))
            .filter(|l| !matches!(*l, "hold" | "work-in-progress"))
            .map(str::to_string),
    );
    if has("needs-ok-to-test") {
        // A member has to look and say /ok-to-test; that is review work, not a reason to wait.
        blockers.push("needs-ok-to-test".into());
    }
    if ci.state == "failing" {
        blockers.push("ci-failing".into());
    }
    if reviews.iter().any(|r| r.state == "CHANGES_REQUESTED") {
        blockers.push("changes-requested".into());
    }

    let can_approve = approval.as_ref().map_or(owner_files.iter().any(|f| f.can_approve), |a| !a.mine.is_empty());
    let state = if hard {
        "blocked"
    } else if approval.is_some() || lgtm || approved_label {
        match (lgtm, approved_label) {
            (true, true) => "approved",
            (true, false) if can_approve => "needs-approve",
            (true, false) => "needs-other-approver",
            (false, true) => "needs-lgtm",
            (false, false) => "needs-review",
        }
    } else {
        match pr.review_decision.as_deref() {
            Some("APPROVED") => "approved",
            Some("CHANGES_REQUESTED") => "changes-requested",
            _ => "needs-review",
        }
    };

    // The estimate of how the user got onto this pull request.
    let owner_role = ROLES[best_role];
    let asked = requested || assigned;
    let ping = if human_mention {
        "direct"
    } else if asked && owner_role != "none" {
        "owners"
    } else if asked {
        // Requested without owning any touched file: someone picked the user by hand.
        "direct"
    } else if !teams_asked.is_empty() {
        "team"
    } else if mentioned_somewhere {
        "mention"
    } else {
        "none"
    };
    let mut reasons = Vec::new();
    for (holds, reason) in [
        (requested, "requested"),
        (!teams_asked.is_empty(), "team"),
        (assigned, "assigned"),
        (human_mention || mentioned_somewhere, "mentioned"),
        (best_role >= 2, "owner"),
        (my_review.is_some(), "reviewed"),
        (my_comment, "commented"),
        (is_user(&author.login), "author"),
    ] {
        if holds {
            reasons.push(reason);
        }
    }

    // The score is a plain sum; every part is shown on the page.
    let size = size_bucket(real_lines);
    let mut parts: Vec<(String, i64)> = Vec::new();
    let mut add = |label: &str, points: i64| {
        if points != 0 {
            parts.push((label.to_string(), points));
        }
    };
    match (ping, owner_role) {
        ("direct", _) => add("pinged by a person", 30),
        ("owners", "approver") => add("requested, as an approver in the nearest OWNERS", 18),
        ("owners", "reviewer") => add("requested, as a reviewer in the nearest OWNERS", 12),
        ("owners", _) => add("requested, as an owner of a parent directory", 6),
        ("team", _) => add("requested through a team", 6),
        ("mention", _) => add("mentioned in the thread", 10),
        _ => {}
    }
    match turn {
        "changed" => add("changed since the last look", 20),
        "new" => add("not looked yet", 10),
        "author" => add("waiting on the author", -30),
        "done" => add("approved earlier", -40),
        _ => {}
    }
    match state {
        "needs-approve" => {
            match approval.as_ref().map(|a| a.mine_leaf > 0) {
                Some(false) => add("has lgtm and needs an approver; approval is possible from a parent OWNERS", 15),
                _ => add(&format!("has lgtm and needs an approver, and {user} is one"), 25),
            }
            if approval.as_ref().is_some_and(|a| a.mine_whole.len() == a.pending.len()) {
                add(&format!("an approval by {user} would complete it"), 5);
            }
        }
        "needs-lgtm" => add("approved, needs lgtm", 5),
        "approved" => add("already approved", -15),
        "blocked" => add(&format!("blocked: {}", blockers.join(", ")), -40),
        _ => {}
    }
    if ci.state == "failing" && state != "blocked" {
        add("tests are failing", -10);
    }
    add(
        &format!("size {size}"),
        [("XS", 10), ("S", 8), ("M", 5), ("L", 2), ("XL", 0), ("XXL", -3)]
            .iter()
            .find(|(s, _)| *s == size)
            .map_or(0, |(_, p)| *p),
    );
    if let Some(days) = waiting_since.and_then(epoch).map(|t| (who.now - t).max(0) / 86_400) {
        add(&format!("waiting for {days} days"), (days / 2).min(15));
    }
    if few_approvers && best_role == 3 {
        add("three or fewer people can approve these files", 8);
    }
    if has("priority/critical-urgent") {
        add("priority/critical-urgent", 10);
    } else if has("priority/important-soon") {
        add("priority/important-soon", 5);
    }
    if pr.milestone.is_some() {
        add("has a milestone", 3);
    }
    let score = parts.iter().map(|(_, p)| p).sum();

    let mut reviewers: Vec<(String, String)> = reviews
        .iter()
        .filter_map(|r| Some((r.author.as_ref()?.login.clone(), r.state.to_lowercase())))
        .filter(|(login, _)| !is_user(login))
        .collect();
    for login in requests.iter().filter_map(|p| p.login.as_ref()).filter(|l| !is_user(l)) {
        if !reviewers.iter().any(|(l, _)| l == login) {
            reviewers.push((login.clone(), "requested".to_string()));
        }
    }
    reviewers.truncate(12);
    evidence.sort_by(|a, b| b.at.cmp(&a.at));
    evidence.truncate(8);

    Row {
        number: pr.number,
        title: pr.title.clone(),
        url: pr.url.clone(),
        author_kind: if is_bot(&author) {
            "bot"
        } else {
            match pr.author_association.as_str() {
                "MEMBER" | "OWNER" => "member",
                "COLLABORATOR" => "collaborator",
                "CONTRIBUTOR" => "contributor",
                "FIRST_TIME_CONTRIBUTOR" | "FIRST_TIMER" => "first-time",
                _ => "outside",
            }
        },
        author: if author.login.is_empty() { "ghost".into() } else { author.login },
        created: pr.created_at.clone(),
        updated: pr.updated_at.clone(),
        base: pr.base_ref_name.clone(),
        milestone: pr.milestone.as_ref().map(|m| m.title.clone()),
        labels: pr
            .labels
            .iter()
            .flat_map(|l| l.nodes.iter())
            .map(|l| LabelOut { name: l.name.clone(), color: l.color.clone() })
            .collect(),
        additions: pr.additions,
        deletions: pr.deletions,
        files: pr.changed_files,
        real_lines,
        size,
        excluded: excluded.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        files_partial,
        dirs,
        reasons,
        ping,
        evidence,
        history_partial,
        owner: OwnerOut { role: owner_role, files: owner_files.into_iter().take(8).collect(), leaf_files },
        turn,
        turn_why,
        my_last: my_last.map(str::to_string),
        waiting_since: waiting_since.map(str::to_string),
        state,
        blockers,
        lgtm,
        approved: approved_label,
        approval,
        ci,
        reviewers,
        comments: pr.comments.total_count,
        threads_open: pr.review_threads.iter().flat_map(|t| t.nodes.iter()).filter(|t| !t.is_resolved).count() as u64,
        threads_partial: pr.review_threads.as_ref().is_some_and(|t| t.total_count as usize > t.nodes.len()),
        score,
        score_parts: parts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    const NOW: &str = "2026-12-30T00:00:00Z";

    /// A pull request by `alice` that touches pkg/kubelet/kubelet.go, with `extra` laid over it.
    fn pr(extra: Value) -> Pr {
        let mut base = json!({
            "id": "PR_1", "number": 1, "title": "kubelet: fix a thing", "url": "https://github.com/o/r/pull/1",
            "createdAt": "2026-12-01T00:00:00Z", "updatedAt": "2026-12-20T00:00:00Z",
            "author": {"__typename": "User", "login": "alice"}, "authorAssociation": "CONTRIBUTOR",
            "additions": 40, "deletions": 10, "changedFiles": 1, "baseRefName": "master", "mergeable": "MERGEABLE",
            "body": "What this PR does", "assignees": {"nodes": []},
            "comments": {"totalCount": 0, "nodes": []},
            "commits": {"totalCount": 1, "nodes": [{"commit": {"committedDate": "2026-12-01T00:00:00Z", "statusCheckRollup": null}}]},
            "files": {"pageInfo": {"hasNextPage": false}, "nodes": [{"path": "pkg/kubelet/kubelet.go", "additions": 40, "deletions": 10}]},
            "timelineItems": {"filteredCount": 0, "nodes": []}
        });
        for (k, v) in extra.as_object().unwrap() {
            base[k] = v.clone();
        }
        serde_json::from_value(base).unwrap()
    }

    fn owners() -> Owners {
        Owners::from_files(&[
            ("OWNERS".to_string(), "approvers: [root]\n".to_string()),
            ("pkg/kubelet/OWNERS".to_string(), "approvers: [dims, bob]\nreviewers: [carol]\n".to_string()),
        ])
    }

    fn row_for(user: &str, p: &Pr, mentioned: bool) -> Row {
        let teams: HashSet<String> = ["dep-approvers".to_string()].into();
        classify(p, &Who::new(user, "o", &teams, epoch(NOW).unwrap()), &owners(), mentioned)
    }

    fn row(p: &Pr) -> Row {
        row_for("dims", p, false)
    }

    fn comment(by: &str, at: &str, body: &str) -> Value {
        json!({"author": {"__typename": if by.ends_with("prow") { "Bot" } else { "User" }, "login": by}, "createdAt": at, "body": body, "url": "https://github.com/o/r/pull/1#c"})
    }

    fn comments(list: Vec<Value>) -> Value {
        json!({"comments": {"totalCount": list.len(), "nodes": list}})
    }

    fn requested(login: &str, at: &str) -> Value {
        json!({
            "reviewRequests": {"nodes": [{"requestedReviewer": {"login": login}}]},
            "timelineItems": {"filteredCount": 1, "nodes": [{"__typename": "ReviewRequestedEvent", "createdAt": at, "requestedReviewer": {"login": login}}]}
        })
    }

    fn merged(a: Value, b: Value) -> Value {
        let mut a = a;
        for (k, v) in b.as_object().unwrap() {
            a[k] = v.clone();
        }
        a
    }

    const NOTIFIER_PENDING: &str = "[APPROVALNOTIFIER] This PR is **NOT APPROVED**\n\nThis pull-request has been approved by: *<a href=\"https://github.com/o/r/pull/1#\" title=\"Author self-approved\">alice</a>*\n**Once this PR has been reviewed and has the lgtm label**, please assign [bob](https://github.com/bob) for approval.\n\n<details open>\nNeeds approval from an approver in each of these files:\n\n- **[pkg/kubelet/OWNERS](https://github.com/o/r/blob/master/pkg/kubelet/OWNERS)**\n- ~~[test/OWNERS](https://github.com/o/r/blob/master/test/OWNERS)~~ [carol]\n\nApprovers can indicate their approval by writing `/approve` in a comment\n</details>\n<!-- META={\"approvers\":[\"bob\"]} -->";

    #[test]
    fn timestamps_become_seconds() {
        assert_eq!(epoch("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(epoch("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(epoch("2026-12-30T12:34:56Z"), Some(1_798_634_096));
        assert_eq!(epoch("not a date"), None);
    }

    #[test]
    fn a_request_to_an_owner_with_no_mention_is_an_owners_ping() {
        let r = row(&pr(requested("dims", "2026-12-10T00:00:00Z")));
        assert_eq!((r.ping, r.owner.role, r.turn), ("owners", "approver", "new"));
        assert_eq!(r.reasons, vec!["requested", "owner"]);
        assert_eq!(r.waiting_since.as_deref(), Some("2026-12-10T00:00:00Z"));
        assert_eq!(r.owner.files[0].file, "pkg/kubelet/OWNERS");
        assert_eq!((r.owner.files[0].approvers, r.owner.files[0].can_approve), (2, true));
    }

    #[test]
    fn a_request_to_someone_who_owns_nothing_touched_was_made_by_hand() {
        let r = row_for("erin", &pr(requested("erin", "2026-12-10T00:00:00Z")), false);
        assert_eq!((r.ping, r.owner.role), ("direct", "none"));
        // A parent approver is still an owner, so the request may have come from OWNERS.
        assert_eq!(row_for("root", &pr(requested("root", "2026-12-10T00:00:00Z")), false).ping, "owners");
    }

    #[test]
    fn a_mention_by_a_person_is_a_direct_ping_and_names_who_and_when() {
        let p = pr(merged(
            requested("dims", "2026-12-02T00:00:00Z"),
            comments(vec![comment("bob", "2026-12-05T00:00:00Z", "LGTM overall.\n/cc @dims for the vendor part")]),
        ));
        let r = row(&p);
        assert_eq!(r.ping, "direct");
        let e = r.evidence.iter().find(|e| e.kind == "mention").unwrap();
        assert_eq!(
            (e.by.as_str(), e.at.as_str(), e.text.as_str()),
            ("bob", "2026-12-05T00:00:00Z", "/cc @dims for the vendor part")
        );
        // The description counts too, and so does Prow's form without the @.
        assert_eq!(row(&pr(json!({"body": "Fixes a bug\n\n/assign dims"}))).ping, "direct");
        assert_eq!(row(&pr(json!({"body": "/cc erin, dims"}))).ping, "direct");
    }

    #[test]
    fn quotes_code_bots_the_user_and_longer_names_are_not_mentions() {
        for body in [
            "> @dims said this before",
            "```\n@dims\n```",
            "mail x@dims.example",
            "thanks @dims-bot",
            "@dims/team look",
            "/assign dimsum",
            "we discussed dims earlier",
        ] {
            let r = row(&pr(comments(vec![comment("bob", "2026-12-05T00:00:00Z", body)])));
            assert_eq!(r.ping, "none", "{body}");
        }
        let by_bot =
            row(&pr(comments(vec![comment("kubernetes-prow", "2026-12-05T00:00:00Z", "@dims: you cannot LGTM your own PR")])));
        assert_eq!(by_bot.ping, "none");
        let by_me = row(&pr(comments(vec![comment("dims", "2026-12-05T00:00:00Z", "note to self @dims")])));
        assert_eq!((by_me.ping, by_me.turn), ("none", "author"));
    }

    #[test]
    fn a_mention_outside_what_was_read_is_reported_as_unread() {
        let r = row_for("dims", &pr(json!({})), true);
        assert_eq!(r.ping, "mention");
        assert!(r.reasons.contains(&"mentioned") && r.evidence.iter().any(|e| e.kind == "mention-unread"));
        // With a request it stays an owners ping; the search cannot say who wrote the mention.
        assert_eq!(row_for("dims", &pr(requested("dims", "2026-12-10T00:00:00Z")), true).ping, "owners");
        let long = pr(json!({"comments": {"totalCount": 45, "nodes": [comment("bob", "2026-12-05T00:00:00Z", "hi")]}}));
        assert!(row(&long).history_partial && !row(&pr(json!({}))).history_partial);
    }

    #[test]
    fn a_team_request_counts_only_for_teams_the_user_is_in() {
        let ask = |slug: &str| json!({"reviewRequests": {"nodes": [{"requestedReviewer": {"slug": slug}}]}});
        let r = row_for("erin", &pr(ask("Dep-Approvers")), false);
        assert_eq!((r.ping, r.reasons.clone()), ("team", vec!["team"]));
        assert_eq!(row_for("erin", &pr(ask("sig-node")), false).ping, "none");
    }

    #[test]
    fn whose_move_follows_the_last_look_of_the_user() {
        let look = comment("dims", "2026-12-10T00:00:00Z", "Please split this.");
        let acted = row(&pr(comments(vec![look.clone()])));
        assert_eq!((acted.turn, acted.waiting_since), ("author", None));

        let answered = row(&pr(comments(vec![look.clone(), comment("alice", "2026-12-12T00:00:00Z", "Done, PTAL")])));
        assert_eq!((answered.turn, answered.waiting_since.as_deref()), ("changed", Some("2026-12-12T00:00:00Z")));
        assert!(answered.turn_why.contains("the author commented"));

        let pushed = pr(merged(
            comments(vec![look.clone()]),
            json!({"commits": {"totalCount": 2, "nodes": [{"commit": {"committedDate": "2026-12-15T00:00:00Z"}}]}}),
        ));
        assert!(row(&pushed).turn_why.contains("new commits"));

        // /retest is not a look at the change, so the pull request is still new to the user.
        let retest = row(&pr(comments(vec![comment("dims", "2026-12-10T00:00:00Z", "/retest")])));
        assert_eq!((retest.turn, retest.reasons.contains(&"commented")), ("new", true));

        let own = row_for("alice", &pr(json!({})), false);
        assert_eq!((own.turn, own.reasons.clone()), ("own", vec!["author"]));
    }

    #[test]
    fn an_approval_is_done_until_the_code_changes() {
        let reviewed =
            json!({"myReviews": {"totalCount": 1, "nodes": [{"state": "APPROVED", "submittedAt": "2026-12-10T00:00:00Z"}]}});
        assert_eq!(row(&pr(reviewed.clone())).turn, "done");
        let pushed = merged(
            reviewed,
            json!({"commits": {"totalCount": 2, "nodes": [{"commit": {"committedDate": "2026-12-15T00:00:00Z"}}]}}),
        );
        assert_eq!(row(&pr(pushed)).turn, "changed");
        // With Prow, its comment says who approved; a GitHub review alone does not.
        let by_prow = NOTIFIER_PENDING.replace(">alice</a>*", ">alice</a>*, *<a href=\"x\" title=\"Approved\">dims</a>*");
        assert_eq!(row(&pr(comments(vec![comment("kubernetes-prow", "2026-12-02T00:00:00Z", &by_prow)]))).turn, "done");
    }

    #[test]
    fn a_later_comment_does_not_hide_a_push_after_the_approval() {
        let by_prow = NOTIFIER_PENDING.replace(">alice</a>*", ">alice</a>*, *<a href=\"x\" title=\"Approved\">dims</a>*");
        let thread = |later: Vec<Value>| {
            let mut list = vec![
                comment("dims", "2026-12-07T00:00:00Z", "/approve"),
                comment("kubernetes-prow", "2026-12-07T00:00:01Z", &by_prow),
            ];
            list.extend(later);
            pr(merged(
                comments(list),
                json!({"commits": {"totalCount": 2, "nodes": [{"commit": {"committedDate": "2026-12-08T00:00:00Z"}}]}}),
            ))
        };
        // Prow keeps the approval over a push, but the new code was not looked at.
        assert_eq!(row(&thread(vec![])).turn, "changed");
        // A comment after the push is a look. The author has the next move; the approval is not "done".
        assert_eq!(row(&thread(vec![comment("dims", "2026-12-09T00:00:00Z", "still needs a test")])).turn, "author");
    }

    #[test]
    fn a_push_of_an_older_commit_shows_as_a_head_the_review_did_not_see() {
        let reviewed = |state: &str, head: &str| {
            pr(json!({
                "headRefOid": head,
                "myReviews": {"totalCount": 1, "nodes": [{"state": state, "submittedAt": "2026-12-10T00:00:00Z", "commit": {"oid": "aaa"}}]}
            }))
        };
        assert_eq!(row(&reviewed("COMMENTED", "aaa")).turn, "author");
        assert_eq!(row(&reviewed("APPROVED", "aaa")).turn, "done");
        // The only commit date is from before the review, so dates alone would miss the push.
        let moved = row(&reviewed("COMMENTED", "bbb"));
        assert_eq!((moved.turn, moved.waiting_since.as_deref()), ("changed", Some("2026-12-10T00:00:00Z")));
        assert_eq!(row(&reviewed("APPROVED", "bbb")).turn, "changed");
        // A comment after the review does not show that the push was seen.
        let commented = pr(merged(
            json!({
                "headRefOid": "bbb",
                "myReviews": {"totalCount": 1, "nodes": [{"state": "COMMENTED", "submittedAt": "2026-12-10T00:00:00Z", "commit": {"oid": "aaa"}}]}
            }),
            comments(vec![comment("dims", "2026-12-11T00:00:00Z", "one more thing")]),
        ));
        assert_eq!(row(&commented).turn, "changed");
    }

    #[test]
    fn prow_approval_comment_gives_pending_files_and_what_the_user_can_approve() {
        let with = |labels: &[&str], notifier_by: &str| {
            let labels: Vec<Value> = labels.iter().map(|l| json!({"name": l, "color": "ededed"})).collect();
            pr(merged(
                json!({"labels": {"nodes": labels}}),
                comments(vec![comment(notifier_by, "2026-12-02T00:00:00Z", NOTIFIER_PENDING)]),
            ))
        };
        let r = row(&with(&["lgtm"], "kubernetes-prow"));
        let a = r.approval.as_ref().unwrap();
        assert_eq!(a.pending, vec!["pkg/kubelet/OWNERS"]);
        assert_eq!((a.mine.clone(), a.mine_leaf), (vec!["pkg/kubelet/OWNERS".to_string()], 1));
        // Suggested approvers are not approvals.
        assert_eq!((a.approved_by.clone(), a.suggested.clone()), (vec!["alice".to_string()], vec!["bob".to_string()]));
        assert_eq!(r.state, "needs-approve");
        assert!(r.score_parts.iter().any(|(label, _)| label.contains("complete")));

        // root approves from a parent OWNERS; carol only reviews here.
        let parent = row_for("root", &with(&["lgtm"], "kubernetes-prow"), false);
        assert_eq!((parent.state, parent.approval.as_ref().unwrap().mine_leaf), ("needs-approve", 0));
        assert_eq!(row_for("carol", &with(&["lgtm"], "kubernetes-prow"), false).state, "needs-other-approver");
        assert_eq!(row(&with(&[], "kubernetes-prow")).state, "needs-review");
        assert_eq!(row(&with(&["approved"], "kubernetes-prow")).state, "needs-lgtm");
        assert_eq!(row(&with(&["lgtm", "approved"], "kubernetes-prow")).state, "approved");
        // Anyone can type the marker; only the comment of the Kubernetes Prow is read.
        assert!(row(&with(&["lgtm"], "mallory")).approval.is_none());
        assert!(row(&with(&["lgtm"], "another-prow")).approval.is_none());
        assert!(row(&with(&["lgtm"], "k8s-ci-robot")).approval.is_some());
        // A bot that quotes the marker further down is not the notifier.
        let quoted = format!("In response to this:\n> {NOTIFIER_PENDING}");
        assert!(row(&pr(comments(vec![comment("kubernetes-prow", "2026-12-02T00:00:00Z", &quoted)]))).approval.is_none());
    }

    #[test]
    fn an_owners_file_with_filters_is_cleared_only_when_every_changed_file_has_an_approver() {
        let filtered = Owners::from_files(&[
            ("OWNERS".to_string(), "approvers: [root]\n".to_string()),
            (
                "pkg/OWNERS".to_string(),
                "filters:\n  \"a\\\\.go$\":\n    approvers: [dims]\n  \"b\\\\.go$\":\n    approvers: [bob]\n".to_string(),
            ),
        ]);
        let notifier = NOTIFIER_PENDING.replace("pkg/kubelet/OWNERS", "pkg/OWNERS");
        let with_files = |notifier: &str, more: bool| {
            pr(merged(
                json!({
                    "labels": {"nodes": [{"name": "lgtm", "color": "ededed"}]},
                    "files": {"pageInfo": {"hasNextPage": more}, "nodes": [
                        {"path": "pkg/a.go", "additions": 1, "deletions": 0}, {"path": "pkg/b.go", "additions": 1, "deletions": 0}]}
                }),
                comments(vec![comment("kubernetes-prow", "2026-12-02T00:00:00Z", notifier)]),
            ))
        };
        let with = |notifier: &str| with_files(notifier, false);
        let teams = HashSet::new();
        let see = |user: &str, p: &Pr| {
            let r = classify(p, &Who::new(user, "o", &teams, epoch(NOW).unwrap()), &filtered, false);
            let a = r.approval.clone().unwrap();
            (r.state, a.mine.len(), a.mine_whole.len(), r.score_parts.iter().any(|(label, _)| label.contains("complete")))
        };
        // dims approves a.go only, so the approval is needed but leaves pkg/OWNERS pending for b.go.
        assert_eq!(see("dims", &with(&notifier)), ("needs-approve", 1, 0, false));
        // root approves both from the parent directory; carol approves nothing here.
        assert_eq!(see("root", &with(&notifier)), ("needs-approve", 1, 1, true));
        assert_eq!(see("carol", &with(&notifier)), ("needs-other-approver", 0, 0, false));
        // Once bob approved b.go, the approval of dims is what is missing.
        let bob_approved = notifier.replace(">alice</a>*", ">alice</a>*, *<a href=\"x\" title=\"Approved\">Bob</a>*");
        assert_eq!(see("dims", &with(&bob_approved)), ("needs-approve", 1, 1, true));
        // With more files than were read, an approval helps but cannot be said to complete the file.
        assert_eq!(see("root", &with_files(&notifier, true)), ("needs-approve", 1, 0, false));
    }

    #[test]
    fn blockers_and_states() {
        let labelled = |labels: &[&str]| {
            pr(json!({"labels": {"nodes": labels.iter().map(|l| json!({"name": l, "color": ""})).collect::<Vec<_>>()}}))
        };
        assert_eq!(row(&labelled(&["do-not-merge/hold", "lgtm"])).state, "blocked");
        assert_eq!(row(&labelled(&["needs-rebase"])).blockers, vec!["needs-rebase"]);
        let soft = row(&labelled(&["needs-ok-to-test", "do-not-merge/release-note-label-needed"]));
        assert_eq!(
            (soft.state, soft.blockers.clone()),
            ("needs-review", vec!["release-note-label-needed".to_string(), "needs-ok-to-test".to_string()])
        );
        assert_eq!(row(&pr(json!({"isDraft": true}))).blockers, vec!["draft"]);
        assert_eq!(row(&pr(json!({"title": "[WIP] kubelet: try something"}))).blockers, vec!["wip"]);
        assert_eq!(row(&pr(json!({"title": "wipe the cache on restart"}))).state, "needs-review");
        assert_eq!(row(&pr(json!({"mergeable": "CONFLICTING"}))).state, "blocked");
        // Without Prow labels GitHub's own review decision is used.
        assert_eq!(row(&pr(json!({"reviewDecision": "APPROVED"}))).state, "approved");
        assert_eq!(row(&pr(json!({"reviewDecision": "CHANGES_REQUESTED"}))).state, "changes-requested");
    }

    #[test]
    fn real_size_leaves_out_vendored_and_generated_files_and_says_what_it_left_out() {
        let files = json!({"additions": 5000, "deletions": 200, "changedFiles": 5, "files": {"pageInfo": {"hasNextPage": false}, "nodes": [
            {"path": "pkg/kubelet/kubelet.go", "additions": 20, "deletions": 5},
            {"path": "vendor/github.com/x/y/z.go", "additions": 4000, "deletions": 100},
            {"path": "staging/src/k8s.io/api/core/v1/zz_generated.deepcopy.go", "additions": 900, "deletions": 90},
            {"path": "go.sum", "additions": 40, "deletions": 5},
            {"path": "pkg/kubelet/testdata/big.json", "additions": 40, "deletions": 0}
        ]}});
        let r = row(&pr(files));
        assert_eq!((r.real_lines, r.size, r.files_partial), (25, "S", false));
        assert_eq!(
            r.excluded,
            vec![
                ("generated".to_string(), 990),
                ("lock files".to_string(), 45),
                ("testdata".to_string(), 40),
                ("vendored".to_string(), 4100)
            ]
        );
        assert_eq!(r.dirs[0], ("pkg/kubelet".to_string(), 2));
        assert!(r.dirs.contains(&("staging/src/k8s.io/api".to_string(), 1)) && r.dirs.contains(&("(top level)".to_string(), 1)));

        // Lines of files past the end of the list cannot be classed, so they count in full.
        let cut = json!({"additions": 3000, "deletions": 0, "changedFiles": 700, "files": {"pageInfo": {"hasNextPage": true, "endCursor": "x"}, "nodes": [
            {"path": "vendor/a/b.go", "additions": 1000, "deletions": 0}
        ]}});
        let r = row(&pr(cut));
        assert_eq!((r.real_lines, r.size, r.files_partial), (2000, "XXL", true));
    }

    #[test]
    fn checks_and_threads_past_what_was_read_are_marked() {
        let cut = row(&pr(json!({
            "commits": {"totalCount": 1, "nodes": [{"commit": {"committedDate": "2026-12-01T00:00:00Z", "statusCheckRollup":
                {"contexts": {"totalCount": 101, "nodes": [{"context": "pull-unit", "state": "SUCCESS"}]}}}}]},
            "reviewThreads": {"totalCount": 61, "nodes": [{"isResolved": true}]}
        })));
        assert_eq!((cut.ci.state, cut.ci.partial, cut.threads_open, cut.threads_partial), ("unknown", true, 0, true));
        let whole = row(&pr(json!({"reviewThreads": {"totalCount": 1, "nodes": [{"isResolved": false}]}})));
        assert_eq!((whole.ci.partial, whole.threads_open, whole.threads_partial), (false, 1, false));
    }

    #[test]
    fn checks_ignore_tide_and_name_what_fails() {
        let checks = |list: Value| {
            pr(
                json!({"commits": {"totalCount": 1, "nodes": [{"commit": {"committedDate": "2026-12-01T00:00:00Z", "statusCheckRollup": {"contexts": {"nodes": list}}}}]}}),
            )
        };
        let tide = json!({"context": "tide", "state": "PENDING"});
        assert_eq!(row(&checks(json!([tide.clone()]))).ci.state, "none");
        assert_eq!(
            row(&checks(
                json!([tide.clone(), {"context": "pull-unit", "state": "SUCCESS"}, {"name": "lint", "conclusion": "SKIPPED"}])
            ))
            .ci
            .state,
            "passing"
        );
        assert_eq!(
            row(&checks(json!([{"context": "pull-unit", "state": "SUCCESS"}, {"name": "build", "conclusion": null}]))).ci.state,
            "pending"
        );
        let failing = row(&checks(
            json!([tide, {"context": "pull-unit", "state": "FAILURE"}, {"name": "lint", "conclusion": "TIMED_OUT"}, {"context": "ok", "state": "SUCCESS"}]),
        ));
        assert_eq!(
            (failing.ci.state, failing.ci.failing.clone(), failing.ci.total),
            ("failing", vec!["pull-unit".to_string(), "lint".to_string()], 3)
        );
        assert!(failing.blockers.contains(&"ci-failing".to_string()) && failing.state == "needs-review");
    }

    #[test]
    fn the_score_is_the_sum_of_its_parts_and_ranks_the_obvious_cases() {
        let direct_small = row(&pr(merged(requested("dims", "2026-12-20T00:00:00Z"), json!({"body": "/cc @dims"}))));
        let held = row(&pr(merged(
            requested("dims", "2026-12-20T00:00:00Z"),
            json!({"body": "/cc @dims", "labels": {"nodes": [{"name": "do-not-merge/hold", "color": ""}]}}),
        )));
        let acted = row(&pr(comments(vec![comment("dims", "2026-12-10T00:00:00Z", "Please split this.")])));
        for r in [&direct_small, &held, &acted] {
            assert_eq!(r.score, r.score_parts.iter().map(|(_, p)| p).sum::<i64>());
        }
        assert!(direct_small.score > held.score && direct_small.score > acted.score);
        // The /cc is in the description, so the wait counts from the day the pull request was opened.
        assert!(direct_small.score_parts.contains(&("waiting for 29 days".to_string(), 14)));
    }
}
