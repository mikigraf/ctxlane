use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

pub(crate) struct RequestDeadlineGuard {
    vetoed: Arc<AtomicBool>,
}

pub(super) fn install(
    connection: &rusqlite::Connection,
    deadline: Instant,
) -> rusqlite::Result<RequestDeadlineGuard> {
    let vetoed = Arc::new(AtomicBool::new(false));
    let hook_vetoed = Arc::clone(&vetoed);
    connection.commit_hook(Some(move || {
        let expired = Instant::now() >= deadline;
        if expired {
            hook_vetoed.store(true, Ordering::Release);
        }
        expired
    }))?;
    Ok(RequestDeadlineGuard { vetoed })
}

pub(super) fn clear(
    connection: &rusqlite::Connection,
    guard: &RequestDeadlineGuard,
) -> rusqlite::Result<bool> {
    connection.commit_hook(None::<fn() -> bool>)?;
    Ok(guard.vetoed.load(Ordering::Acquire))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unchecked_time_subtraction)]

    use std::time::{Duration, Instant};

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
        assert!(transaction.commit().is_err(), "commit must be vetoed");
        assert!(super::clear(&connection, &guard).expect("clear"));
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
        assert!(
            !super::clear(&connection, &guard).expect("clear"),
            "only an actual commit-hook veto is a deadline refusal"
        );
    }
}
