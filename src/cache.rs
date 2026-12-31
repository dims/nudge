// SPDX-License-Identifier: Apache-2.0

//! The cache of pull request details, with a budget per account and a total.

use crate::github::Pr;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Instant;

pub struct Cached {
    pub updated_at: String,
    pub fetched: Instant,
    pub pr: Arc<Pr>,
}

struct Entry {
    account: String,
    cached: Cached,
}

/// Details by key. The size of an entry is the size of GitHub's answer for it. When an
/// account or the whole cache is over its budget, the entries fetched longest ago go first.
pub struct Details {
    map: HashMap<String, Entry>,
    by_account: HashMap<String, usize>,
    total: usize,
    per_account: usize,
    budget: usize,
}

impl Details {
    pub fn new(per_account: usize, budget: usize) -> Details {
        Details { map: HashMap::new(), by_account: HashMap::new(), total: 0, per_account, budget }
    }

    pub fn get(&self, key: &str) -> Option<&Cached> {
        self.map.get(key).map(|e| &e.cached)
    }

    fn remove(&mut self, key: &str) {
        let Some(entry) = self.map.remove(key) else { return };
        let weight = entry.cached.pr.weight;
        self.total -= weight;
        if let Some(used) = self.by_account.get_mut(&entry.account) {
            *used -= weight;
            if *used == 0 {
                self.by_account.remove(&entry.account);
            }
        }
    }

    /// Drops the oldest entries, of `account` or of everyone, until `used` is at most `target`.
    fn shrink(&mut self, account: Option<&str>, target: usize) {
        let used = |d: &Details| account.map_or(d.total, |a| d.by_account.get(a).copied().unwrap_or(0));
        if used(self) <= target {
            return;
        }
        let mut oldest: Vec<(Instant, String)> = self
            .map
            .iter()
            .filter(|(_, e)| account.is_none_or(|a| e.account == a))
            .map(|(key, e)| (e.cached.fetched, key.clone()))
            .collect();
        oldest.sort();
        for (_, key) in oldest {
            if used(self) <= target {
                break;
            }
            self.remove(&key);
        }
    }

    pub fn insert(&mut self, account: &str, key: String, cached: Cached) {
        self.remove(&key);
        let weight = cached.pr.weight;
        // One entry larger than a budget is not kept at all.
        if weight > self.per_account || weight > self.budget {
            return;
        }
        // Room is made down to three quarters of a budget, so that not every insert has to sort.
        if self.by_account.get(account).copied().unwrap_or(0) + weight > self.per_account {
            self.shrink(Some(account), (self.per_account / 4 * 3).saturating_sub(weight));
        }
        if self.total + weight > self.budget {
            self.shrink(None, (self.budget / 4 * 3).saturating_sub(weight));
        }
        self.total += weight;
        *self.by_account.entry(account.to_string()).or_default() += weight;
        self.map.insert(key, Entry { account: account.to_string(), cached });
    }

    #[cfg(test)]
    fn used(&self, account: &str) -> usize {
        self.by_account.get(account).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pr(weight: usize) -> Arc<Pr> {
        let mut pr: Pr = serde_json::from_value(serde_json::json!({
            "id": "PR_1", "number": 1, "title": "t", "url": "u",
            "createdAt": "2026-01-01T00:00:00Z", "updatedAt": "2026-01-02T00:00:00Z",
        }))
        .unwrap();
        pr.weight = weight;
        Arc::new(pr)
    }

    fn put(d: &mut Details, account: &str, key: &str, weight: usize, age_secs: u64) {
        let fetched = Instant::now() - Duration::from_secs(age_secs);
        d.insert(account, key.to_string(), Cached { updated_at: String::new(), fetched, pr: pr(weight) });
    }

    #[test]
    fn an_account_over_its_budget_loses_its_oldest_entries_and_nobody_elses() {
        let mut d = Details::new(100, 1000);
        put(&mut d, "b", "b1", 90, 500);
        for (i, age) in [(1, 50), (2, 40), (3, 30), (4, 20)] {
            put(&mut d, "a", &format!("a{i}"), 25, age);
        }
        assert_eq!((d.used("a"), d.used("b"), d.total), (100, 90, 190));
        put(&mut d, "a", "a5", 25, 10);
        // Room was made down to three quarters of the budget less the new entry: a1 and a2 went.
        assert!(d.get("a1").is_none() && d.get("a2").is_none());
        assert!(d.get("a3").is_some() && d.get("a4").is_some() && d.get("a5").is_some());
        assert!(d.get("b1").is_some(), "the other account keeps its older entry");
        assert_eq!((d.used("a"), d.used("b"), d.total), (75, 90, 165));
    }

    #[test]
    fn the_total_holds_and_a_replaced_entry_is_counted_once() {
        let mut d = Details::new(100, 200);
        put(&mut d, "a", "a1", 80, 30);
        put(&mut d, "b", "b1", 80, 20);
        put(&mut d, "c", "c1", 80, 10);
        assert!(d.get("a1").is_none(), "the oldest entry of all went");
        assert_eq!(d.total, 80, "room was made down to three quarters of the total");
        put(&mut d, "c", "c1", 60, 0);
        assert_eq!((d.used("c"), d.total), (60, 60));
        put(&mut d, "c", "huge", 101, 0);
        assert!(d.get("huge").is_none() && d.total == 60, "an entry over the budget is not kept");
    }
}
