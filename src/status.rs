use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub ready: bool,
    #[serde(rename = "startedAt")]
    pub started_at: DateTime<Utc>,
}

pub trait StatusSource: Send + Sync {
    fn ready(&self) -> bool;
    fn snapshot(&self) -> serde_json::Value;
}

impl<T: StatusSource + ?Sized> StatusSource for Arc<T> {
    fn ready(&self) -> bool {
        (**self).ready()
    }

    fn snapshot(&self) -> serde_json::Value {
        (**self).snapshot()
    }
}

pub trait Readiness: Send + Sync {
    fn set_ready(&self, ready: bool);
}

impl<T: Readiness + ?Sized> Readiness for Arc<T> {
    fn set_ready(&self, ready: bool) {
        (**self).set_ready(ready);
    }
}

#[derive(Debug)]
pub struct Status {
    ready: AtomicBool,
    started_at: DateTime<Utc>,
}

impl Status {
    pub fn new(started_at: DateTime<Utc>) -> Self {
        Self {
            ready: AtomicBool::new(false),
            started_at,
        }
    }

    pub fn now() -> Self {
        Self::new(Utc::now())
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            ready: self.ready(),
            started_at: self.started_at,
        }
    }
}

impl Default for Status {
    fn default() -> Self {
        Self::now()
    }
}

impl Readiness for Status {
    fn set_ready(&self, ready: bool) {
        Status::set_ready(self, ready);
    }
}

impl StatusSource for Status {
    fn ready(&self) -> bool {
        Status::ready(self)
    }

    fn snapshot(&self) -> serde_json::Value {
        serde_json::to_value(Status::snapshot(self)).unwrap_or_else(|_| serde_json::json!({}))
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn defaults_to_not_ready() {
        let started_at = Utc.with_ymd_and_hms(2026, 4, 7, 8, 0, 0).unwrap();
        let status = Status::new(started_at);

        assert!(!status.ready());

        let snapshot = status.snapshot();
        assert!(!snapshot.ready);
        assert_eq!(snapshot.started_at, started_at);

        let value = StatusSource::snapshot(&status);
        assert_eq!(value["ready"], serde_json::json!(false));
        assert_eq!(
            value["startedAt"],
            serde_json::json!("2026-04-07T08:00:00Z")
        );
    }

    #[test]
    fn set_ready_updates_snapshot() {
        let started_at = Utc.with_ymd_and_hms(2026, 4, 7, 8, 0, 0).unwrap();
        let status = Status::new(started_at);

        status.set_ready(true);

        assert!(status.ready());
        assert!(status.snapshot().ready);

        status.set_ready(false);

        assert!(!status.ready());
        assert!(!status.snapshot().ready);
    }
}
