use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::automation::contracts::CallerSubject;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ReadOutcome {
    WouldBlock,
    Record,
    Malformed,
    Oversized,
    Truncated,
    Eof,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum WriteOutcome {
    WouldBlock,
    Sent,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ConnectionAction {
    WaitReadable,
    Dispatch,
    WaitWritable,
    Close,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ConnectionPhase {
    Reading,
    Dispatched,
    Writing,
    Closed,
}

pub(super) struct OneRecordState {
    phase: ConnectionPhase,
    deadline: Instant,
}

impl OneRecordState {
    pub(super) fn accepted(now: Instant, read_timeout: Duration) -> Self {
        Self {
            phase: ConnectionPhase::Reading,
            deadline: now.checked_add(read_timeout).unwrap_or(now),
        }
    }

    pub(super) fn on_read(&mut self, now: Instant, outcome: ReadOutcome) -> ConnectionAction {
        if self.phase != ConnectionPhase::Reading || now >= self.deadline {
            self.phase = ConnectionPhase::Closed;
            return ConnectionAction::Close;
        }
        match outcome {
            ReadOutcome::WouldBlock => ConnectionAction::WaitReadable,
            ReadOutcome::Record => {
                self.phase = ConnectionPhase::Dispatched;
                ConnectionAction::Dispatch
            }
            ReadOutcome::Malformed
            | ReadOutcome::Oversized
            | ReadOutcome::Truncated
            | ReadOutcome::Eof => {
                self.phase = ConnectionPhase::Closed;
                ConnectionAction::Close
            }
        }
    }

    pub(super) fn queue_response(&mut self, now: Instant, write_timeout: Duration) {
        if self.phase == ConnectionPhase::Dispatched {
            self.phase = ConnectionPhase::Writing;
            self.deadline = now.checked_add(write_timeout).unwrap_or(now);
        } else {
            self.phase = ConnectionPhase::Closed;
        }
    }

    pub(super) fn on_write(&mut self, now: Instant, outcome: WriteOutcome) -> ConnectionAction {
        if self.phase != ConnectionPhase::Writing || now >= self.deadline {
            self.phase = ConnectionPhase::Closed;
            return ConnectionAction::Close;
        }
        match outcome {
            WriteOutcome::WouldBlock => ConnectionAction::WaitWritable,
            WriteOutcome::Sent | WriteOutcome::Failed => {
                self.phase = ConnectionPhase::Closed;
                ConnectionAction::Close
            }
        }
    }

    pub(super) const fn deadline(&self) -> Instant {
        self.deadline
    }
}

struct CapacityCounts {
    total: u16,
    per_controller: HashMap<CallerSubject, u16>,
}

struct CapacityInner {
    max_total: u16,
    max_per_controller: u16,
    counts: Mutex<CapacityCounts>,
}

#[derive(Clone)]
pub(super) struct ConnectionCapacity {
    inner: Arc<CapacityInner>,
}

impl ConnectionCapacity {
    pub(super) fn new(max_total: u16, max_per_controller: u16) -> Self {
        Self {
            inner: Arc::new(CapacityInner {
                max_total,
                max_per_controller,
                counts: Mutex::new(CapacityCounts {
                    total: 0,
                    per_controller: HashMap::new(),
                }),
            }),
        }
    }

    pub(super) fn try_accept(&self) -> Option<ConnectionPermit> {
        let mut counts = self.inner.counts.lock().ok()?;
        if counts.total >= self.inner.max_total {
            return None;
        }
        counts.total += 1;
        drop(counts);
        Some(ConnectionPermit {
            inner: Arc::clone(&self.inner),
            controller: None,
        })
    }

    #[cfg(test)]
    fn active_counts(&self) -> (u16, u16) {
        self.inner
            .counts
            .lock()
            .map_or((u16::MAX, u16::MAX), |counts| {
                (counts.total, counts.per_controller.values().copied().sum())
            })
    }
}

pub(super) struct ConnectionPermit {
    inner: Arc<CapacityInner>,
    controller: Option<CallerSubject>,
}

impl ConnectionPermit {
    pub(super) fn authenticate(&mut self, controller: CallerSubject) -> Result<(), ()> {
        if self.controller.is_some() {
            return Err(());
        }
        let mut counts = self.inner.counts.lock().map_err(|_| ())?;
        let active = counts.per_controller.get(&controller).copied().unwrap_or(0);
        if active >= self.inner.max_per_controller {
            return Err(());
        }
        counts.per_controller.insert(controller.clone(), active + 1);
        self.controller = Some(controller);
        Ok(())
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        let Ok(mut counts) = self.inner.counts.lock() else {
            return;
        };
        counts.total = counts.total.saturating_sub(1);
        if let Some(controller) = self.controller.take()
            && let Some(active) = counts.per_controller.get_mut(&controller)
        {
            *active = active.saturating_sub(1);
            if *active == 0 {
                counts.per_controller.remove(&controller);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn caller(value: &str) -> CallerSubject {
        CallerSubject::parse(format!("caller:{value}")).unwrap_or_else(|_| panic!("caller"))
    }

    #[test]
    fn delayed_record_after_accept_remains_pending_until_readable() {
        let start = Instant::now();
        let mut state = OneRecordState::accepted(start, Duration::from_millis(100));
        assert_eq!(
            state.on_read(start + Duration::from_millis(20), ReadOutcome::WouldBlock),
            ConnectionAction::WaitReadable
        );
        assert_eq!(
            state.on_read(start + Duration::from_millis(80), ReadOutcome::Record),
            ConnectionAction::Dispatch
        );
    }

    #[test]
    fn no_send_timeout_is_connection_local() {
        let start = Instant::now();
        let mut stalled = OneRecordState::accepted(start, Duration::from_millis(10));
        let mut ready = OneRecordState::accepted(start, Duration::from_millis(10));
        assert_eq!(
            stalled.on_read(start + Duration::from_millis(10), ReadOutcome::WouldBlock),
            ConnectionAction::Close
        );
        assert_eq!(
            ready.on_read(start + Duration::from_millis(5), ReadOutcome::Record),
            ConnectionAction::Dispatch
        );
    }

    #[test]
    fn malformed_oversized_truncated_and_eof_records_close_locally() {
        let start = Instant::now();
        for outcome in [
            ReadOutcome::Malformed,
            ReadOutcome::Oversized,
            ReadOutcome::Truncated,
            ReadOutcome::Eof,
        ] {
            let mut state = OneRecordState::accepted(start, Duration::from_secs(1));
            assert_eq!(state.on_read(start, outcome), ConnectionAction::Close);
        }
    }

    #[test]
    fn stalled_response_expires_at_write_deadline() {
        let start = Instant::now();
        let mut state = OneRecordState::accepted(start, Duration::from_secs(1));
        assert_eq!(
            state.on_read(start, ReadOutcome::Record),
            ConnectionAction::Dispatch
        );
        state.queue_response(start, Duration::from_millis(10));
        assert_eq!(
            state.on_write(start + Duration::from_millis(5), WriteOutcome::WouldBlock),
            ConnectionAction::WaitWritable
        );
        assert_eq!(
            state.on_write(start + Duration::from_millis(10), WriteOutcome::WouldBlock),
            ConnectionAction::Close
        );
    }

    #[test]
    fn one_valid_record_writes_one_response_then_closes() {
        let start = Instant::now();
        let mut state = OneRecordState::accepted(start, Duration::from_secs(1));
        assert_eq!(
            state.on_read(start, ReadOutcome::Record),
            ConnectionAction::Dispatch
        );
        state.queue_response(start, Duration::from_secs(1));
        assert_eq!(
            state.on_write(start, WriteOutcome::Sent),
            ConnectionAction::Close
        );
        assert_eq!(
            state.on_read(start, ReadOutcome::Record),
            ConnectionAction::Close,
            "a connection must never dispatch a second record"
        );
    }

    #[test]
    fn total_and_per_controller_capacity_release_on_every_exit() {
        let capacity = ConnectionCapacity::new(2, 1);
        let one = caller("one");
        let two = caller("two");

        let mut first = capacity.try_accept().unwrap_or_else(|| panic!("first"));
        first
            .authenticate(one.clone())
            .unwrap_or_else(|()| panic!("auth"));
        let mut rejected = capacity
            .try_accept()
            .unwrap_or_else(|| panic!("second total"));
        assert!(rejected.authenticate(one.clone()).is_err());
        assert!(capacity.try_accept().is_none());
        drop(rejected);

        let mut other = capacity
            .try_accept()
            .unwrap_or_else(|| panic!("released total"));
        other
            .authenticate(two)
            .unwrap_or_else(|()| panic!("other auth"));
        drop(first);

        let mut replacement = capacity
            .try_accept()
            .unwrap_or_else(|| panic!("released first"));
        replacement
            .authenticate(one)
            .unwrap_or_else(|()| panic!("replacement auth"));
        drop(other);
        drop(replacement);
        assert_eq!(capacity.active_counts(), (0, 0));
    }
}
