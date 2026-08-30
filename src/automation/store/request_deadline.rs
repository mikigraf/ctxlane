use std::{
    cell::RefCell,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
    time::Instant,
};

use super::StoreError;

const OUTCOME_CURRENT: u8 = 0;
const OUTCOME_EXPIRED_BEFORE_EFFECT: u8 = 1;
const OUTCOME_COMMIT_REFUSED: u8 = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RequestDeadlineOutcome {
    Current,
    ExpiredBeforeEffect,
    CommitRefused,
}

struct RequestDeadlineState {
    deadline: Instant,
    outcome: AtomicU8,
    compensation_depth: AtomicUsize,
}

impl RequestDeadlineState {
    fn outcome(&self) -> RequestDeadlineOutcome {
        match self.outcome.load(Ordering::Acquire) {
            OUTCOME_EXPIRED_BEFORE_EFFECT => RequestDeadlineOutcome::ExpiredBeforeEffect,
            OUTCOME_COMMIT_REFUSED => RequestDeadlineOutcome::CommitRefused,
            _ => RequestDeadlineOutcome::Current,
        }
    }

    fn compensation_active(&self) -> bool {
        self.compensation_depth.load(Ordering::Acquire) != 0
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<RequestDeadlineState>>> = const { RefCell::new(None) };
    #[cfg(test)]
    static TEST_PAUSE_AFTER_FENCE_RETAIN: RefCell<Option<std::time::Duration>> = const { RefCell::new(None) };
    #[cfg(test)]
    static TEST_PAUSE_BEFORE_PROCESS_SPAWN: RefCell<Option<std::time::Duration>> = const { RefCell::new(None) };
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct RequestDeadlineGuard {
    state: Arc<RequestDeadlineState>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn install(
    connection: &rusqlite::Connection,
    deadline: Instant,
) -> rusqlite::Result<RequestDeadlineGuard> {
    let state = Arc::new(RequestDeadlineState {
        deadline,
        outcome: AtomicU8::new(OUTCOME_CURRENT),
        compensation_depth: AtomicUsize::new(0),
    });
    let hook_state = Arc::clone(&state);
    connection.commit_hook(Some(move || {
        let expired = !hook_state.compensation_active() && Instant::now() >= hook_state.deadline;
        if expired {
            hook_state
                .outcome
                .store(OUTCOME_COMMIT_REFUSED, Ordering::Release);
        }
        expired
    }))?;
    CURRENT.with(|current| {
        debug_assert!(current.borrow().is_none());
        *current.borrow_mut() = Some(Arc::clone(&state));
    });
    Ok(RequestDeadlineGuard { state })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn clear(
    connection: &rusqlite::Connection,
    guard: &RequestDeadlineGuard,
) -> rusqlite::Result<RequestDeadlineOutcome> {
    let hook_result = connection.commit_hook(None::<fn() -> bool>);
    CURRENT.with(|current| {
        let matches = current
            .borrow()
            .as_ref()
            .is_some_and(|state| Arc::ptr_eq(state, &guard.state));
        if matches {
            *current.borrow_mut() = None;
        }
    });
    hook_result.map(|()| guard.state.outcome())
}

pub(crate) fn check_external_effect() -> Result<(), StoreError> {
    CURRENT.with(|current| {
        let current = current.borrow();
        let Some(state) = current.as_ref() else {
            return Ok(());
        };
        if state.compensation_active() || Instant::now() < state.deadline {
            return Ok(());
        }
        let _ = state.outcome.compare_exchange(
            OUTCOME_CURRENT,
            OUTCOME_EXPIRED_BEFORE_EFFECT,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        Err(StoreError::RequestDeadlineExceeded)
    })
}

struct CompensationGuard(Option<Arc<RequestDeadlineState>>);

impl Drop for CompensationGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.as_ref() {
            state.compensation_depth.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

pub(crate) fn compensate<T>(effect: impl FnOnce() -> T) -> T {
    let state = CURRENT.with(|current| current.borrow().clone());
    if let Some(state) = state.as_ref() {
        state.compensation_depth.fetch_add(1, Ordering::AcqRel);
    }
    let _guard = CompensationGuard(state);
    effect()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(clippy::needless_pass_by_value)]
pub(crate) fn map_commit_error(error: rusqlite::Error) -> StoreError {
    let exact_hook_refusal = matches!(
        error,
        rusqlite::Error::SqliteFailure(ref failure, _)
            if failure.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_COMMITHOOK
    );
    let vetoed = CURRENT.with(|current| {
        current
            .borrow()
            .as_ref()
            .is_some_and(|state| state.outcome() == RequestDeadlineOutcome::CommitRefused)
    });
    if exact_hook_refusal && vetoed {
        StoreError::RequestDeadlineExceeded
    } else {
        StoreError::DatabaseUnavailable
    }
}

#[cfg(test)]
pub(crate) fn test_pause_after_fence_retain_for(duration: std::time::Duration) {
    TEST_PAUSE_AFTER_FENCE_RETAIN.with(|pause| *pause.borrow_mut() = Some(duration));
}

#[cfg(test)]
pub(crate) fn test_pause_after_fence_retain() {
    TEST_PAUSE_AFTER_FENCE_RETAIN.with(|pause| {
        if let Some(duration) = pause.borrow_mut().take() {
            std::thread::sleep(duration);
        }
    });
}

#[cfg(test)]
pub(crate) fn test_pause_before_process_spawn_for(duration: std::time::Duration) {
    TEST_PAUSE_BEFORE_PROCESS_SPAWN.with(|pause| *pause.borrow_mut() = Some(duration));
}

#[cfg(test)]
pub(crate) fn test_pause_before_process_spawn() {
    TEST_PAUSE_BEFORE_PROCESS_SPAWN.with(|pause| {
        if let Some(duration) = pause.borrow_mut().take() {
            std::thread::sleep(duration);
        }
    });
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    #![allow(clippy::expect_used, clippy::unchecked_time_subtraction)]

    use std::time::{Duration, Instant};

    use super::super::StoreError;

    #[test]
    fn external_effects_share_the_installed_absolute_deadline() {
        let connection = rusqlite::Connection::open_in_memory().expect("open");
        let guard = super::install(&connection, Instant::now() - Duration::from_millis(1))
            .expect("install");
        assert_eq!(
            super::check_external_effect(),
            Err(StoreError::RequestDeadlineExceeded)
        );
        assert_eq!(
            super::clear(&connection, &guard).expect("clear"),
            super::RequestDeadlineOutcome::ExpiredBeforeEffect
        );
    }

    #[test]
    fn expired_deadline_vetoes_the_actual_sqlite_commit() {
        let mut connection = rusqlite::Connection::open_in_memory().expect("open");
        connection
            .execute_batch("CREATE TABLE guarded(value INTEGER NOT NULL);")
            .expect("schema");
        let guard = super::install(&connection, Instant::now() - Duration::from_millis(1))
            .expect("install");
        let transaction = connection.transaction().expect("transaction");
        transaction
            .execute("INSERT INTO guarded(value) VALUES (1)", [])
            .expect("write before commit");
        let error = transaction
            .commit()
            .expect_err("commit hook must refuse the commit");
        assert_eq!(
            super::map_commit_error(error),
            StoreError::RequestDeadlineExceeded
        );
        assert_eq!(
            super::clear(&connection, &guard).expect("clear"),
            super::RequestDeadlineOutcome::CommitRefused
        );
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM guarded", [], |row| row.get(0))
            .expect("count");
        assert_eq!(rows, 0, "veto must roll the transaction back");

        let transaction = connection.transaction().expect("later transaction");
        transaction
            .execute("INSERT INTO guarded(value) VALUES (2)", [])
            .expect("later write");
        transaction.commit().expect("cleared hook permits commit");
        let rows: i64 = connection
            .query_row("SELECT COUNT(*) FROM guarded", [], |row| row.get(0))
            .expect("later count");
        assert_eq!(rows, 1, "expired request hook must not poison later work");
    }

    #[test]
    fn genuine_database_error_is_not_misclassified_as_a_deadline_veto() {
        let connection = rusqlite::Connection::open_in_memory().expect("open");
        let guard = super::install(&connection, Instant::now() - Duration::from_millis(1))
            .expect("install");
        assert!(
            connection
                .execute("INSERT INTO table_that_does_not_exist VALUES (1)", [])
                .is_err()
        );
        assert_eq!(
            super::clear(&connection, &guard).expect("clear"),
            super::RequestDeadlineOutcome::Current,
            "a database error must not be reclassified as a commit refusal"
        );
    }

    #[test]
    fn compensation_is_not_revetoed_by_an_expired_request() {
        let mut connection = rusqlite::Connection::open_in_memory().expect("open");
        connection
            .execute_batch("CREATE TABLE guarded(value INTEGER NOT NULL);")
            .expect("schema");
        let guard = super::install(&connection, Instant::now() - Duration::from_millis(1))
            .expect("install");

        super::compensate(|| {
            let transaction = connection.transaction().expect("compensation transaction");
            transaction
                .execute("INSERT INTO guarded(value) VALUES (1)", [])
                .expect("compensation write");
            transaction.commit().expect("compensation commit");
        });
        assert_eq!(
            super::clear(&connection, &guard).expect("clear"),
            super::RequestDeadlineOutcome::Current
        );
    }

    #[test]
    fn only_exact_commit_hook_constraint_maps_to_deadline() {
        let connection = rusqlite::Connection::open_in_memory().expect("open");
        let guard = super::install(&connection, Instant::now() - Duration::from_millis(1))
            .expect("install");
        let error = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_IOERR),
            None,
        );
        assert_eq!(
            super::map_commit_error(error),
            StoreError::DatabaseUnavailable
        );
        super::clear(&connection, &guard).expect("clear");
    }
}
