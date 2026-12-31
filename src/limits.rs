// SPDX-License-Identifier: Apache-2.0

//! Limits on work: GitHub requests in flight, token requests per hour, and searches at once.

use crate::sync::Locked;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Hands out the GitHub requests that may be in flight. A request of a search waits for
/// its turn, and the turn goes to the waiting account with the fewest requests in flight.
/// Logins, refreshes and logouts may use every slot; searches leave `auth_share` of them free.
pub struct Gate {
    state: Mutex<GateState>,
    cv: Condvar,
    total: usize,
    per_account: usize,
    auth_share: usize,
}

#[derive(Default)]
struct GateState {
    in_flight: usize,
    by_account: HashMap<String, usize>,
    waiting: VecDeque<(u64, String)>,
    next_ticket: u64,
}

pub struct Permit<'a> {
    gate: &'a Gate,
    account: Option<String>,
}

impl Gate {
    pub fn new(total: usize, per_account: usize, auth_share: usize) -> Gate {
        Gate { state: Mutex::default(), cv: Condvar::new(), total: total.max(1), per_account: per_account.max(1), auth_share }
    }

    pub fn total(&self) -> usize {
        self.total
    }

    /// Waits on the condition until it is signalled or the deadline passes. The flag is
    /// true when the deadline had passed before the wait.
    fn wait<'a>(&self, state: MutexGuard<'a, GateState>, deadline: Option<Instant>) -> (MutexGuard<'a, GateState>, bool) {
        let Some(deadline) = deadline else {
            return (self.cv.wait(state).unwrap_or_else(|p| p.into_inner()), false);
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return (state, true);
        }
        (self.cv.wait_timeout(state, left).unwrap_or_else(|p| p.into_inner()).0, false)
    }

    /// A slot for a login, a refresh or a logout. `None` when the deadline passed first.
    pub fn auth(&self, deadline: Option<Instant>) -> Option<Permit<'_>> {
        let mut state = self.state.locked();
        loop {
            if state.in_flight < self.total {
                state.in_flight += 1;
                return Some(Permit { gate: self, account: None });
            }
            let (next, late) = self.wait(state, deadline);
            state = next;
            if late {
                return None;
            }
        }
    }

    fn turn(&self, state: &GateState, ticket: u64, account: &str) -> bool {
        let count = |a: &str| state.by_account.get(a).copied().unwrap_or(0);
        // An empty account is the operator's token, which has no limit of its own.
        let may = |a: &str| a.is_empty() || count(a) < self.per_account;
        if state.in_flight >= self.total.saturating_sub(self.auth_share).max(1) || !may(account) {
            return false;
        }
        let mine = (count(account), ticket);
        !state.waiting.iter().any(|(t, a)| may(a) && (count(a), *t) < mine)
    }

    /// A slot for a request of a search by `account`. `None` when the deadline passed first.
    pub fn search(&self, account: &str, deadline: Option<Instant>) -> Option<Permit<'_>> {
        let mut state = self.state.locked();
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        state.waiting.push_back((ticket, account.to_string()));
        loop {
            if self.turn(&state, ticket, account) {
                state.waiting.retain(|(t, _)| *t != ticket);
                state.in_flight += 1;
                *state.by_account.entry(account.to_string()).or_default() += 1;
                // The next waiter may have a turn as well.
                self.cv.notify_all();
                return Some(Permit { gate: self, account: Some(account.to_string()) });
            }
            let (next, late) = self.wait(state, deadline);
            state = next;
            if late {
                state.waiting.retain(|(t, _)| *t != ticket);
                self.cv.notify_all();
                return None;
            }
        }
    }
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut state = self.gate.state.locked();
        state.in_flight -= 1;
        if let Some(account) = &self.account {
            if let Some(n) = state.by_account.get_mut(account) {
                *n -= 1;
                if *n == 0 {
                    state.by_account.remove(account);
                }
            }
        }
        self.gate.cv.notify_all();
    }
}

/// The token requests sent to GitHub in the last hour. GitHub allows 2,000 an hour for an
/// app, and anyone can make nudge send one, so nudge stops well below that. Logins may use
/// only a part, which keeps the rest for the refreshes of people who are logged in.
pub struct TokenBudget {
    sent: Mutex<VecDeque<Instant>>,
    total: usize,
    logins: usize,
    window: Duration,
}

impl TokenBudget {
    pub fn new(total: usize, logins: usize, window: Duration) -> TokenBudget {
        TokenBudget { sent: Mutex::default(), total, logins, window }
    }

    /// Whether one more token request may go out now, and counts it when it may.
    pub fn take(&self, refresh: bool) -> bool {
        let mut sent = self.sent.locked();
        while sent.front().is_some_and(|at| at.elapsed() > self.window) {
            sent.pop_front();
        }
        if sent.len() >= if refresh { self.total } else { self.logins } {
            return false;
        }
        sent.push_back(Instant::now());
        true
    }
}

/// Which accounts search right now and which wait. An account has one search running, and
/// only so many accounts search at once; the others wait in the order they came.
pub struct Searches {
    state: Mutex<SearchState>,
    cv: Condvar,
    max_active: usize,
    max_waiting: usize,
}

#[derive(Default)]
struct SearchState {
    active: HashSet<String>,
    waiting: VecDeque<(u64, String)>,
    next_ticket: u64,
}

#[derive(Debug, PartialEq)]
pub enum Refused {
    /// Too many accounts wait already.
    Busy,
    /// The account has searches waiting already.
    TooMany,
    /// The deadline passed while waiting.
    Late,
}

pub struct Turn<'a> {
    searches: &'a Searches,
    account: String,
}

/// Searches of one account that may wait behind the one that runs.
const WAITING_PER_ACCOUNT: usize = 2;

impl Searches {
    pub fn new(max_active: usize, max_waiting: usize) -> Searches {
        Searches { state: Mutex::default(), cv: Condvar::new(), max_active: max_active.max(1), max_waiting }
    }

    /// Waits for the turn of `account`. While it waits, `told` hears the place in the queue
    /// and the length of the queue.
    pub fn enter(&self, account: &str, deadline: Instant, told: &dyn Fn(usize, usize)) -> Result<Turn<'_>, Refused> {
        let mut state = self.state.locked();
        let free = !state.active.contains(account) && state.active.len() < self.max_active && state.waiting.is_empty();
        if !free {
            if state.waiting.iter().filter(|(_, a)| a == account).count() >= WAITING_PER_ACCOUNT {
                return Err(Refused::TooMany);
            }
            if state.waiting.len() >= self.max_waiting {
                return Err(Refused::Busy);
            }
        }
        let ticket = state.next_ticket;
        state.next_ticket += 1;
        state.waiting.push_back((ticket, account.to_string()));
        // The others in the queue hear its new length.
        self.cv.notify_all();
        loop {
            // The turn goes to the first in the queue whose account has no search running.
            let first = state.waiting.iter().find(|(_, a)| !state.active.contains(a)).map(|(t, _)| *t);
            if state.active.len() < self.max_active && first == Some(ticket) {
                state.waiting.retain(|(t, _)| *t != ticket);
                state.active.insert(account.to_string());
                self.cv.notify_all();
                return Ok(Turn { searches: self, account: account.to_string() });
            }
            told(state.waiting.iter().position(|(t, _)| *t == ticket).unwrap_or(0) + 1, state.waiting.len());
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                state.waiting.retain(|(t, _)| *t != ticket);
                self.cv.notify_all();
                return Err(Refused::Late);
            }
            state = self.cv.wait_timeout(state, left).unwrap_or_else(|p| p.into_inner()).0;
        }
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.searches.state.locked().active.remove(&self.account);
        self.searches.cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn soon() -> Option<Instant> {
        Some(Instant::now() + Duration::from_millis(40))
    }

    #[test]
    fn an_account_gets_only_its_share_and_the_total_holds() {
        let gate = Gate::new(4, 2, 0);
        let a1 = gate.search("a", soon()).unwrap();
        let _a2 = gate.search("a", soon()).unwrap();
        assert!(gate.search("a", soon()).is_none(), "a third request of one account waits");
        let _b1 = gate.search("b", soon()).unwrap();
        let _b2 = gate.search("b", soon()).unwrap();
        assert!(gate.search("c", soon()).is_none(), "the total is used up");
        drop(a1);
        assert!(gate.search("c", soon()).is_some());
    }

    #[test]
    fn logins_have_slots_that_searches_cannot_use() {
        let gate = Gate::new(4, 4, 1);
        let held: Vec<_> = (0..3).map(|_| gate.search("a", soon()).unwrap()).collect();
        assert!(gate.search("b", soon()).is_none(), "searches stop one slot below the total");
        let login = gate.auth(soon());
        assert!(login.is_some(), "a login still goes out");
        assert!(gate.auth(soon()).is_none(), "and the total holds for logins too");
        drop(held);
    }

    #[test]
    fn the_turn_goes_to_the_account_with_fewer_requests_in_flight() {
        let gate = Arc::new(Gate::new(2, 2, 0));
        let a1 = gate.search("a", None).unwrap();
        let a2 = gate.search("a", None).unwrap();
        let order = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();
        // The request of "a" asks first, the request of "b" second.
        for account in ["a", "b"] {
            let (gate, order) = (gate.clone(), order.clone());
            threads.push(std::thread::spawn(move || {
                let _permit = gate.search(account, None).unwrap();
                order.locked().push(account);
                std::thread::sleep(Duration::from_millis(30));
            }));
            std::thread::sleep(Duration::from_millis(30));
        }
        // One slot frees while "a" still has a request in flight, so "b" goes first.
        drop(a1);
        std::thread::sleep(Duration::from_millis(15));
        drop(a2);
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(*order.locked(), ["b", "a"]);
    }

    #[test]
    fn the_operators_token_has_no_limit_per_account() {
        let gate = Gate::new(3, 1, 0);
        let held: Vec<_> = (0..3).map(|_| gate.search("", soon())).collect();
        assert!(held.iter().all(Option::is_some));
    }

    #[test]
    fn token_requests_stop_at_the_cap_and_refreshes_keep_a_share() {
        let budget = TokenBudget::new(5, 3, Duration::from_millis(60));
        assert!((0..3).all(|_| budget.take(false)));
        assert!(!budget.take(false), "logins stop at their part");
        assert!(budget.take(true) && budget.take(true), "refreshes use the rest");
        assert!(!budget.take(true), "the total holds");
        std::thread::sleep(Duration::from_millis(80));
        assert!(budget.take(false), "the window moves on");
    }

    #[test]
    fn one_search_per_account_and_a_queue_with_a_limit() {
        let searches = Arc::new(Searches::new(2, 2));
        let later = || Instant::now() + Duration::from_millis(40);
        let quiet = |_: usize, _: usize| {};
        let a = searches.enter("a", later(), &quiet).unwrap();
        let _b = searches.enter("b", later(), &quiet).unwrap();
        // A second search of "a" waits, and so does a third account.
        let place = Arc::new(AtomicUsize::new(0));
        let (s2, p2) = (searches.clone(), place.clone());
        let waiter = std::thread::spawn(move || {
            s2.enter("c", Instant::now() + Duration::from_secs(5), &|n, _| p2.store(n, Ordering::SeqCst)).map(|_| ())
        });
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(place.load(Ordering::SeqCst), 1);
        assert_eq!(searches.enter("a", later(), &quiet).err(), Some(Refused::Late));
        // The queue takes two entries; with "c" and one more waiting, the next account is turned away.
        let s3 = searches.clone();
        let second =
            std::thread::spawn(move || s3.enter("d", Instant::now() + Duration::from_millis(200), &|_, _| {}).map(|_| ()));
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(searches.enter("e", later(), &quiet).err(), Some(Refused::Busy));
        drop(a);
        assert_eq!(waiter.join().unwrap(), Ok(()));
        let _ = second.join().unwrap();
    }

    #[test]
    fn an_account_may_have_two_searches_waiting_and_no_more() {
        let searches = Arc::new(Searches::new(1, 10));
        let _running = searches.enter("a", Instant::now() + Duration::from_millis(40), &|_, _| {}).unwrap();
        let waiters: Vec<_> = (0..2)
            .map(|_| {
                let s = searches.clone();
                std::thread::spawn(move || s.enter("a", Instant::now() + Duration::from_millis(150), &|_, _| {}).map(|_| ()))
            })
            .collect();
        std::thread::sleep(Duration::from_millis(40));
        assert_eq!(searches.enter("a", Instant::now() + Duration::from_millis(10), &|_, _| {}).err(), Some(Refused::TooMany));
        for w in waiters {
            assert_eq!(w.join().unwrap().err(), Some(Refused::Late));
        }
    }
}
