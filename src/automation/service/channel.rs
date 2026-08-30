use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use crate::automation::contracts::CallerSubject;

pub(super) const MAX_ACCEPTS_PER_CYCLE: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RequestDeadline {
    at: Instant,
}

impl RequestDeadline {
    pub(super) const fn at(at: Instant) -> Self {
        Self { at }
    }

    pub(super) fn run_if_current<T>(self, now: Instant, effect: impl FnOnce() -> T) -> Option<T> {
        (now < self.at).then(effect)
    }

    pub(super) const fn instant(self) -> Instant {
        self.at
    }
}

pub(super) fn send_if_current<T>(
    deadline: RequestDeadline,
    now: Instant,
    send: impl FnOnce() -> T,
) -> Option<T> {
    deadline.run_if_current(now, send)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LoopWork {
    Pending,
    Accept,
    None,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) enum DispatchDecision<T, E> {
    Respond(T),
    Close,
    Fatal(E),
}

pub(super) fn decide_dispatch<T>(
    deadline_outcome: crate::automation::store::RequestDeadlineOutcome,
    deadline: RequestDeadline,
    now: Instant,
    result: Result<T, super::ServiceError>,
) -> DispatchDecision<T, super::ServiceError> {
    match result {
        Err(super::ServiceError::Store(
            crate::automation::store::StoreError::RequestDeadlineExceeded,
        )) if deadline_outcome != crate::automation::store::RequestDeadlineOutcome::Current => {
            DispatchDecision::Close
        }
        Err(error) => DispatchDecision::Fatal(error),
        Ok(_)
            if deadline_outcome != crate::automation::store::RequestDeadlineOutcome::Current
                || now >= deadline.instant() =>
        {
            DispatchDecision::Close
        }
        Ok(response) => DispatchDecision::Respond(response),
    }
}

pub(super) struct ConnectionLoopBudget {
    once: bool,
    accepted: bool,
    terminal: bool,
}

impl ConnectionLoopBudget {
    pub(super) const fn new(once: bool) -> Self {
        Self {
            once,
            accepted: false,
            terminal: false,
        }
    }

    pub(super) const fn accept_limit(&self) -> usize {
        if self.once {
            if self.accepted { 0 } else { 1 }
        } else {
            MAX_ACCEPTS_PER_CYCLE
        }
    }

    pub(super) fn record_accepted(&mut self) {
        self.accepted = true;
    }

    pub(super) fn record_terminal(&mut self) {
        if self.accepted {
            self.terminal = true;
        }
    }

    pub(super) const fn should_exit(&self) -> bool {
        self.once && self.terminal
    }

    pub(super) const fn work_order(
        &self,
        pending_ready: bool,
        listener_ready: bool,
    ) -> [LoopWork; 2] {
        match (pending_ready, listener_ready && self.accept_limit() > 0) {
            (true, true) => [LoopWork::Pending, LoopWork::Accept],
            (true, false) => [LoopWork::Pending, LoopWork::None],
            (false, true) => [LoopWork::Accept, LoopWork::None],
            (false, false) => [LoopWork::None, LoopWork::None],
        }
    }
}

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

    pub(super) fn begin_read(&mut self, now: Instant) -> bool {
        if self.phase == ConnectionPhase::Reading && now < self.deadline {
            true
        } else {
            self.phase = ConnectionPhase::Closed;
            false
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

    pub(super) fn begin_write(&mut self, now: Instant) -> bool {
        if self.phase == ConnectionPhase::Writing && now < self.deadline {
            true
        } else {
            self.phase = ConnectionPhase::Closed;
            false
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

    #[test]
    fn request_deadline_prevents_a_late_mutation_and_send() {
        let start = Instant::now();
        let deadline = RequestDeadline::at(start + Duration::from_millis(5));
        let mut mutations = 0;
        let mut sends = 0;

        assert!(
            deadline
                .run_if_current(start + Duration::from_millis(4), || mutations += 1)
                .is_some()
        );
        assert!(
            deadline
                .run_if_current(start + Duration::from_millis(5), || mutations += 1)
                .is_none()
        );
        assert!(
            deadline
                .run_if_current(start + Duration::from_millis(6), || sends += 1)
                .is_none()
        );
        assert_eq!(mutations, 1);
        assert_eq!(sends, 0);
    }

    #[test]
    fn expiry_between_clock_sampling_and_handler_runs_no_handler_effect() {
        let start = Instant::now();
        let deadline = RequestDeadline::at(start + Duration::from_millis(5));
        let mut samples = 0;
        let mut handler_effects = 0;
        samples += 1;
        let result = deadline.run_if_current(start + Duration::from_millis(5), || {
            handler_effects += 1;
        });
        assert_eq!(samples, 1);
        assert!(result.is_none());
        assert_eq!(handler_effects, 0);
    }

    #[test]
    fn expiry_at_send_syscall_boundary_runs_no_send_effect() {
        let now = Instant::now();
        let deadline = RequestDeadline::at(now);
        let mut sends = 0;
        assert!(send_if_current(deadline, now, || sends += 1).is_none());
        assert_eq!(sends, 0);
    }

    #[test]
    fn coincident_fatal_dispatch_error_is_never_masked_by_clock_expiry() {
        let deadline = RequestDeadline::at(Instant::now());
        assert_eq!(
            decide_dispatch::<()>(
                crate::automation::store::RequestDeadlineOutcome::Current,
                deadline,
                Instant::now(),
                Err(super::super::ServiceError::Store(
                    crate::automation::store::StoreError::DatabaseUnavailable,
                )),
            ),
            DispatchDecision::Fatal(super::super::ServiceError::Store(
                crate::automation::store::StoreError::DatabaseUnavailable,
            ))
        );
        assert_eq!(
            decide_dispatch::<()>(
                crate::automation::store::RequestDeadlineOutcome::CommitRefused,
                deadline,
                Instant::now(),
                Err(super::super::ServiceError::Store(
                    crate::automation::store::StoreError::DatabaseUnavailable,
                )),
            ),
            DispatchDecision::Fatal(super::super::ServiceError::Store(
                crate::automation::store::StoreError::DatabaseUnavailable,
            ))
        );
        assert_eq!(
            decide_dispatch::<()>(
                crate::automation::store::RequestDeadlineOutcome::CommitRefused,
                deadline,
                Instant::now(),
                Err(super::super::ServiceError::Store(
                    crate::automation::store::StoreError::RequestDeadlineExceeded,
                )),
            ),
            DispatchDecision::Close
        );
        assert_eq!(
            decide_dispatch::<()>(
                crate::automation::store::RequestDeadlineOutcome::CommitRefused,
                deadline,
                Instant::now(),
                Err(super::super::ServiceError::Store(
                    crate::automation::store::StoreError::IntegrityCheckFailed,
                )),
            ),
            DispatchDecision::Fatal(super::super::ServiceError::Store(
                crate::automation::store::StoreError::IntegrityCheckFailed,
            ))
        );
        assert_eq!(
            decide_dispatch::<()>(
                crate::automation::store::RequestDeadlineOutcome::ExpiredBeforeEffect,
                deadline,
                Instant::now(),
                Err(super::super::ServiceError::Store(
                    crate::automation::store::StoreError::DatabaseUnavailable,
                )),
            ),
            DispatchDecision::Fatal(super::super::ServiceError::Store(
                crate::automation::store::StoreError::DatabaseUnavailable,
            ))
        );
    }

    #[test]
    fn unresolved_custody_from_deadline_veto_forces_fatal_dispatch() {
        let now = Instant::now();
        let error = super::super::unresolved_custody_error(
            crate::automation::store::StoreError::RequestDeadlineExceeded,
        );

        assert_eq!(
            decide_dispatch::<()>(
                crate::automation::store::RequestDeadlineOutcome::CommitRefused,
                RequestDeadline::at(now),
                now,
                Err(error.clone()),
            ),
            DispatchDecision::Fatal(error),
        );
    }

    #[test]
    fn only_successful_late_dispatches_are_silently_closed() {
        let now = Instant::now();
        let deadline = RequestDeadline::at(now);
        assert_eq!(
            decide_dispatch(
                crate::automation::store::RequestDeadlineOutcome::Current,
                deadline,
                now,
                Ok(vec![1_u8]),
            ),
            DispatchDecision::Close
        );
        let future = RequestDeadline::at(now + Duration::from_secs(1));
        assert_eq!(
            decide_dispatch(
                crate::automation::store::RequestDeadlineOutcome::Current,
                future,
                now,
                Ok(vec![1_u8]),
            ),
            DispatchDecision::Respond(vec![1_u8])
        );
    }

    #[test]
    fn expired_connection_is_rejected_before_read_or_write_effects() {
        let start = Instant::now();
        let mut reading = OneRecordState::accepted(start, Duration::from_millis(5));
        assert!(!reading.begin_read(start + Duration::from_millis(5)));

        let mut writing = OneRecordState::accepted(start, Duration::from_millis(10));
        assert!(writing.begin_read(start));
        assert_eq!(
            writing.on_read(start, ReadOutcome::Record),
            ConnectionAction::Dispatch
        );
        writing.queue_response(start, Duration::from_millis(5));
        assert!(!writing.begin_write(start + Duration::from_millis(5)));
    }

    #[test]
    fn once_budget_accepts_exactly_one_os_connection_and_waits_for_its_terminal_outcome() {
        let mut budget = ConnectionLoopBudget::new(true);
        assert_eq!(budget.accept_limit(), 1);
        budget.record_accepted();
        assert_eq!(budget.accept_limit(), 0);
        assert!(!budget.should_exit());
        budget.record_terminal();
        assert!(budget.should_exit());
    }

    #[test]
    fn ordinary_cycle_caps_accept_work_and_prioritizes_pending_connections() {
        let budget = ConnectionLoopBudget::new(false);
        assert_eq!(budget.accept_limit(), MAX_ACCEPTS_PER_CYCLE);
        assert_eq!(
            budget.work_order(true, true),
            [LoopWork::Pending, LoopWork::Accept]
        );
        assert_eq!(
            budget.work_order(false, true),
            [LoopWork::Accept, LoopWork::None]
        );
    }
}
