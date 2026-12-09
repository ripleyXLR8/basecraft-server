//! Lock-out after repeated failed logins (NET-04, SEC-05,
//! docs/admin/security.md §2.7).
//!
//! An account that fails `attempts` logins in a row, each within `window`
//! of the one before, is refused (FileMaker error 214, "Too many login
//! attempts") until `window` has passed since its last failure. While it
//! is locked its password is not even checked, so guessing gets nowhere;
//! a successful login clears the count.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// FileMaker's "Too many login attempts".
pub const LOCKED: u16 = 214;

/// Default lock length: FileMaker Pro 26 answers 214 with "try again in
/// 5 minutes".
pub const MINUTES: u64 = 5;

pub struct Lockout {
    /// Failures that lock an account; 0 turns the lock-out off.
    pub attempts: u32,
    pub window: Duration,
    /// Key → (failures in a row, last failure).
    fails: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Default for Lockout {
    /// 5 failures (our choice: the public Claris documentation gives no
    /// figures), [`MINUTES`].
    fn default() -> Self {
        Lockout::new(5, Duration::from_secs(MINUTES * 60))
    }
}

impl Lockout {
    pub fn new(attempts: u32, window: Duration) -> Self {
        Lockout {
            attempts,
            window,
            fails: Mutex::default(),
        }
    }

    /// The key of `account` behind `door` (a file name, or the Admin
    /// API): names compare ignoring case, as FileMaker's accounts do.
    pub fn key(door: &str, account: &str) -> String {
        format!("{}\u{0}{}", door.to_lowercase(), account.to_lowercase())
    }

    pub fn locked(&self, key: &str) -> bool {
        let Ok(f) = self.fails.lock() else {
            return false;
        };
        self.attempts > 0
            && f.get(key)
                .is_some_and(|(n, t)| *n >= self.attempts && t.elapsed() < self.window)
    }

    /// Counts a failure; true when it locks the account.
    pub fn failed(&self, key: &str) -> bool {
        let Ok(mut f) = self.fails.lock() else {
            return false;
        };
        if self.attempts == 0 {
            return false;
        }
        // ponytail: expired entries go only past 10 000 names.
        if f.len() > 10_000 {
            let w = self.window;
            f.retain(|_, (_, t)| t.elapsed() < w);
        }
        let e = f.entry(key.to_string()).or_insert((0, Instant::now()));
        if e.1.elapsed() >= self.window {
            e.0 = 0;
        }
        e.0 += 1;
        e.1 = Instant::now();
        e.0 == self.attempts
    }

    pub fn succeeded(&self, key: &str) {
        if let Ok(mut f) = self.fails.lock() {
            f.remove(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_after_attempts_and_lapses() {
        let l = Lockout::new(3, Duration::from_millis(150));
        let k = Lockout::key("Test.fmp12", "Admin");
        assert_eq!(k, Lockout::key("test.FMP12", "admin"));
        assert!(!l.failed(&k) && !l.failed(&k));
        assert!(!l.locked(&k));
        assert!(l.failed(&k));
        assert!(l.locked(&k));
        // Other accounts and doors are not affected.
        assert!(!l.locked(&Lockout::key("Test.fmp12", "user")));
        assert!(!l.locked(&Lockout::key("Other.fmp12", "Admin")));
        std::thread::sleep(Duration::from_millis(200));
        assert!(!l.locked(&k));
        // The count started again.
        assert!(!l.failed(&k));
        l.succeeded(&k);
        assert!(!l.failed(&k) && !l.failed(&k) && l.failed(&k));
        // Off.
        let off = Lockout::new(0, Duration::from_secs(60));
        for _ in 0..10 {
            assert!(!off.failed(&k));
        }
        assert!(!off.locked(&k));
    }

    #[test]
    fn default_window_is_the_one_filemaker_pro_names() {
        assert_eq!(Lockout::default().window, Duration::from_secs(5 * 60));
        let st = crate::settings::Settings::default();
        assert_eq!(st.int("security", "lockoutMinutes"), MINUTES);
    }
}
