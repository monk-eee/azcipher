//! Sampled command time and soft-delete retention.
//!
//! The store never reads a wall clock: every command receives one [`UnixMillis`] sampled by the
//! caller (the shared platform clock in the server, a controlled `tick` clock in tests).

use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

const MILLIS_PER_DAY: i64 = 86_400_000;

/// Signed Unix milliseconds. Persisted as-is; Key Vault dates are whole Unix seconds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct UnixMillis(i64);

impl UnixMillis {
    pub const fn new(millis: i64) -> Self {
        Self(millis)
    }

    pub const fn get(self) -> i64 {
        self.0
    }

    /// Whole Unix seconds, rounding toward negative infinity, for Key Vault date fields.
    pub const fn unix_seconds(self) -> i64 {
        self.0.div_euclid(1000)
    }

    /// `None` when the time is outside the representable millisecond range.
    pub fn from_system_time(time: SystemTime) -> Option<Self> {
        match time.duration_since(UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_millis()).ok().map(Self),
            Err(before) => i64::try_from(before.duration().as_millis())
                .ok()
                .and_then(i64::checked_neg)
                .map(Self),
        }
    }

    pub fn checked_add_millis(self, millis: i64) -> Option<Self> {
        self.0.checked_add(millis).map(Self)
    }

    pub(crate) fn checked_add_days(self, days: RetentionDays) -> Option<Self> {
        i64::from(days.get())
            .checked_mul(MILLIS_PER_DAY)
            .and_then(|span| self.checked_add_millis(span))
    }
}

/// Soft-delete retention: 7 to 90 days, as Key Vault allows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionDays(u32);

impl RetentionDays {
    pub const MIN: u32 = 7;
    pub const MAX: u32 = 90;
    pub const DEFAULT: Self = Self(Self::MAX);

    pub const fn new(days: u32) -> Option<Self> {
        if days >= Self::MIN && days <= Self::MAX {
            Some(Self(days))
        } else {
            None
        }
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for RetentionDays {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn seconds_round_toward_negative_infinity() {
        assert_eq!(UnixMillis::new(1_999).unix_seconds(), 1);
        assert_eq!(UnixMillis::new(-1).unix_seconds(), -1);
        assert_eq!(UnixMillis::new(-1_000).unix_seconds(), -1);
    }

    #[test]
    fn retention_arithmetic_is_checked() {
        let ninety = RetentionDays::new(90).unwrap();
        assert_eq!(
            UnixMillis::new(0).checked_add_days(ninety),
            Some(UnixMillis::new(90 * MILLIS_PER_DAY))
        );
        assert_eq!(UnixMillis::new(i64::MAX).checked_add_days(ninety), None);
        assert!(RetentionDays::new(6).is_none() && RetentionDays::new(91).is_none());
    }

    #[test]
    fn system_times_on_both_sides_of_the_epoch_convert() {
        let after = UNIX_EPOCH + Duration::from_millis(1_500);
        let before = UNIX_EPOCH - Duration::from_millis(1_500);
        assert_eq!(
            UnixMillis::from_system_time(after),
            Some(UnixMillis::new(1_500))
        );
        assert_eq!(
            UnixMillis::from_system_time(before),
            Some(UnixMillis::new(-1_500))
        );
    }
}
