// SPDX-License-Identifier: Apache-2.0

//! Locks that outlive a panic.

use std::sync::{Mutex, MutexGuard};

pub trait Locked<T> {
    /// The lock, also after a thread panicked while it held it. One failed request must
    /// not make every later request fail on the same lock.
    fn locked(&self) -> MutexGuard<'_, T>;
}

impl<T> Locked<T> for Mutex<T> {
    fn locked(&self) -> MutexGuard<'_, T> {
        self.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
