//! Detection windows: per-jail bounded sliding windows with weights, anti-eviction, and the
//! recidivist back-off that turns strikes into ban durations.

use std::collections::HashMap;

use crate::matcher::Key;
use crate::state::Ms;

#[derive(Default)]
pub struct Tracker {
    /// Per jail, per address: the (time, weight) of the hits still inside the window.
    windows: HashMap<String, HashMap<Key, Vec<(Ms, u32)>>>,
}

impl Tracker {
    /// Adds a hit and returns its score when it reaches `threshold`; that window is then
    /// cleared so the next offence starts from zero.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        jail: &str,
        window_ms: Ms,
        threshold: u32,
        capacity: usize,
        key: Key,
        weight: u32,
        now: Ms,
    ) -> Option<u32> {
        let since = now.checked_sub(window_ms);
        let windows = self.windows.entry(jail.to_string()).or_default();
        let events = windows.entry(key).or_default();
        events.drain(..stale_count(events, since));
        events.push((now, weight));
        let score = score(events);
        if score >= threshold {
            windows.remove(&key);
            return Some(score);
        }
        if events.len() == 1 && windows.len() > capacity {
            self.make_room(jail, since, capacity);
        }
        None
    }

    /// Frees slots: what already ran out of the window goes first, then the lowest score
    /// (the oldest on ties), so a flood of fresh addresses cannot push out an address that
    /// is close to its threshold. Evicting a batch keeps a unique-address flood from
    /// scanning the whole table for every single newcomer.
    fn make_room(&mut self, jail: &str, since: Option<Ms>, capacity: usize) {
        let Some(windows) = self.windows.get_mut(jail) else {
            return;
        };
        windows.retain(|_, events| {
            events.drain(..stale_count(events, since));
            !events.is_empty()
        });
        if windows.len() <= capacity {
            return;
        }
        let excess = windows.len() - capacity;
        let batch = excess.max(capacity / 10).max(1).min(windows.len());
        let mut victims: Vec<(u32, Ms, Key)> = windows
            .iter()
            .map(|(key, events)| (score(events), events.last().map_or(0, |(at, _)| *at), *key))
            .collect();
        victims.select_nth_unstable(batch - 1);
        for (_, _, key) in victims.into_iter().take(batch) {
            windows.remove(&key);
        }
    }

    /// Drops what a jail collected, when it leaves the configuration.
    pub fn forget(&mut self, jail: &str) {
        self.windows.remove(jail);
    }
}

/// How many of the oldest hits are outside the window (`since` is `None` while the clock
/// has not reached one window).
fn stale_count(events: &[(Ms, u32)], since: Option<Ms>) -> usize {
    since.map_or(0, |since| events.partition_point(|(at, _)| *at <= since))
}

fn score(events: &[(Ms, u32)]) -> u32 {
    events
        .iter()
        .fold(0, |score, (_, weight)| score.saturating_add(*weight))
}

/// Ban duration for the n-th ban of an address by one jail: `base * factor^(n-1)`, capped
/// at `max`; too many strikes saturate instead of overflowing.
pub fn backoff(base_ms: Ms, factor: f64, max_ms: Ms, strikes: u32) -> Ms {
    let grown =
        base_ms as f64 * factor.powi(i32::try_from(strikes.saturating_sub(1)).unwrap_or(i32::MAX));
    if grown.is_finite() && grown < max_ms as f64 {
        grown as Ms
    } else {
        max_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WEEK_MS: Ms = 604_800_000;

    fn key(last: u8) -> Key {
        Key::parse(&format!("10.0.0.{last}")).unwrap()
    }

    fn tracked(tracker: &Tracker, jail: &str) -> Vec<u8> {
        let mut last_octets: Vec<u8> = tracker.windows[jail]
            .keys()
            .map(|key| match key {
                Key::V4(addr) => addr.octets()[3],
                Key::V6 { .. } => 0,
            })
            .collect();
        last_octets.sort_unstable();
        last_octets
    }

    #[test]
    fn window_counts_only_hits_inside_it_and_clears_on_threshold() {
        let mut tracker = Tracker::default();
        let hit = |tracker: &mut Tracker, key: Key, at: Ms| {
            tracker.record("sshd", 10_000, 3, 100, key, 1, at)
        };
        assert_eq!(hit(&mut tracker, key(1), 0), None);
        assert_eq!(hit(&mut tracker, key(1), 5_000), None);
        // A hit exactly one window old no longer counts.
        assert_eq!(hit(&mut tracker, key(1), 10_000), None);
        assert_eq!(hit(&mut tracker, key(1), 10_001), Some(3));
        // The address starts over after a ban...
        assert_eq!(hit(&mut tracker, key(1), 11_500), None);
        // ...while another jail keeps its own window for the same address.
        assert_eq!(
            tracker.record("nginx", 10_000, 2, 100, key(1), 1, 11_500),
            None
        );
        assert_eq!(
            tracker.record("nginx", 10_000, 2, 100, key(1), 1, 11_600),
            Some(2)
        );
    }

    #[test]
    fn weights_add_up_inside_one_window() {
        let mut tracker = Tracker::default();
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(2), 2, 1_000),
            None
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(2), 18, 1_001),
            Some(20)
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(3), 20, 1_002),
            Some(20)
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(4), 5, 1_003),
            None
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(4), 5, 61_003),
            None
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(4), 5, 61_004),
            None
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(4), 5, 61_005),
            None
        );
        assert_eq!(
            tracker.record("web", 60_000, 20, 100, key(4), 5, 61_006),
            Some(20)
        );
    }

    #[test]
    fn a_unique_address_flood_is_evicted_in_batches() {
        let mut tracker = Tracker::default();
        let hit = |tracker: &mut Tracker, key: Key, at: Ms| {
            tracker.record("flood", 60_000, 50, 100, key, 1, at)
        };
        for i in 0..100 {
            hit(&mut tracker, key(i), 1_000);
        }
        for _ in 0..4 {
            hit(&mut tracker, key(200), 1_000);
        }
        hit(&mut tracker, key(201), 1_001);
        let tracked = tracked(&tracker, "flood");
        assert!(tracked.len() <= 100, "{tracked:?}");
        assert!(
            tracked.contains(&200),
            "the address close to its threshold must survive: {tracked:?}"
        );
    }

    #[test]
    fn a_full_jail_drops_expired_then_the_lowest_scores_never_the_almost_banned() {
        let mut tracker = Tracker::default();
        let hit = |tracker: &mut Tracker, key: Key, at: Ms| {
            tracker.record("flood", 60_000, 5, 2, key, 1, at)
        };
        for _ in 0..4 {
            hit(&mut tracker, key(1), 1_000);
        }
        hit(&mut tracker, key(2), 1_000);
        // Full: the newcomer replaces the lowest score, not the address at 4 of 5.
        hit(&mut tracker, key(3), 1_001);
        assert_eq!(tracked(&tracker, "flood"), [1, 3]);
        assert_eq!(hit(&mut tracker, key(1), 1_002), Some(5));
        // Two addresses with the same score: the older one gives way.
        hit(&mut tracker, key(5), 1_003);
        hit(&mut tracker, key(4), 1_004);
        assert_eq!(tracked(&tracker, "flood"), [4, 5]);
        // What ran out of the window makes room before anything alive is dropped.
        hit(&mut tracker, key(6), 61_004);
        assert_eq!(tracked(&tracker, "flood"), [6]);
        tracker.forget("flood");
        assert!(tracker.windows.is_empty());
    }

    #[test]
    fn backoff_doubles_per_strike_up_to_the_cap() {
        assert_eq!(backoff(20_000, 2.0, WEEK_MS, 1), 20_000);
        assert_eq!(backoff(20_000, 2.0, WEEK_MS, 2), 40_000);
        assert_eq!(backoff(20_000, 2.0, WEEK_MS, 3), 80_000);
        assert_eq!(backoff(20_000, 2.0, 60_000, 3), 60_000);
        assert_eq!(backoff(600_000, 1.0, WEEK_MS, 9), 600_000);
        assert_eq!(backoff(1_000, 1000.0, WEEK_MS, u32::MAX), WEEK_MS);
    }
}
