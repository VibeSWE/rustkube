//! Age-based image collection (`KubeletConfiguration.imageMaximumGCAge`).
//!
//! An image is collected once no pod has used it for longer than the maximum
//! age. Ages are observed, not read from disk, so they start over with the
//! kubelet: a restart never collects an image earlier than one maximum age
//! later, like upstream.

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use tokio::time::Instant;

/// How often unused images are collected (upstream `ImageGCPeriod`).
pub const IMAGE_GC_PERIOD: Duration = Duration::from_secs(5 * 60);
/// How often the images on the node are looked at between collections, so
/// the age of an image is known to about this precision.
pub const IMAGE_DETECT_PERIOD: Duration = Duration::from_secs(60);

/// When each present image was last needed.
#[derive(Debug, Default)]
pub struct ImageAges {
    last_needed: HashMap<String, Instant>,
}

impl ImageAges {
    /// Records one observation: the images `present` now, those of them that
    /// are `used`, at `now`. An image first seen here counts as needed now.
    pub fn observe(&mut self, present: &[String], used: &HashSet<String>, now: Instant) {
        self.last_needed
            .retain(|image, _| present.iter().any(|p| p == image));
        for image in present {
            let seen = self.last_needed.entry(image.clone()).or_insert(now);
            if used.contains(image) {
                *seen = now;
            }
        }
    }

    /// The images nothing needed for longer than `max_age`.
    #[must_use]
    pub fn older_than(&self, max_age: Duration, now: Instant) -> HashSet<String> {
        self.last_needed
            .iter()
            .filter(|(_, seen)| now.saturating_duration_since(**seen) > max_age)
            .map(|(image, _)| image.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(items: &[&str]) -> HashSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn age_counts_from_first_sight_and_last_use() {
        let min = |n: u64| Duration::from_secs(60 * n);
        let t0 = Instant::now();
        let present = ["idle".to_owned(), "busy".to_owned()];
        let mut ages = ImageAges::default();
        ages.observe(&present, &set(&["busy"]), t0);
        assert!(ages.older_than(min(1), t0 + min(1)).is_empty(), "not yet");
        assert_eq!(ages.older_than(min(1), t0 + min(2)).len(), 2);

        ages.observe(&present, &set(&["busy"]), t0 + min(2));
        assert_eq!(ages.older_than(min(1), t0 + min(2)), set(&["idle"]));

        // A removed image that comes back starts over.
        ages.observe(&present[1..], &set(&[]), t0 + min(3));
        ages.observe(&present, &set(&[]), t0 + min(4));
        assert_eq!(ages.older_than(min(1), t0 + min(4)), set(&["busy"]));

        // A restarted kubelet knows no earlier age.
        let mut fresh = ImageAges::default();
        fresh.observe(&present, &set(&[]), t0 + min(60));
        assert!(fresh.older_than(min(1), t0 + min(61)).is_empty());
    }
}
