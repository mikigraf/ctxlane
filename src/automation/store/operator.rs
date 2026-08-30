//! Sealed, read-only operator diagnostics for the durable lease store.
//!
//! This facade deliberately opens `SQLite` read-only, validates the immutable
//! store identity and every persisted lease, and returns only the existing
//! capability-free `LeaseInspection` projection. It has no row-version,
//! execution-handle, fencing, or mutation access.

use crate::{config::AppPaths, model::InstallationUid};

use super::{StoreError, lifecycle_types::LeaseInspection};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::{fs, io::ErrorKind};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use rusqlite::{Connection, MAIN_DB, OpenFlags, TransactionBehavior};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::{
    load, migrations,
    security::{
        configure_connection, validate_existing_sidecars, validate_store_file,
        verify_connection_settings, verify_integrity,
    },
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) struct OperatorLeaseDiagnostics {
    connection: Connection,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl OperatorLeaseDiagnostics {
    /// Open the existing store without creating paths, migrating schemas, or
    /// acquiring service authority. An absent store is an empty diagnostic
    /// result, not an initialization request.
    pub(crate) fn open(
        paths: &AppPaths,
        installation_uid: &InstallationUid,
    ) -> Result<Option<Self>, StoreError> {
        let database_path = paths.automation_lease_store();
        match fs::symlink_metadata(&database_path) {
            Ok(_) => {}
            Err(source) if source.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(StoreError::UnsafeStorage),
        }
        validate_existing_sidecars(&database_path)?;
        validate_store_file(&database_path)?;
        let connection = Connection::open_with_flags(
            &database_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )
        .map_err(|_| StoreError::DatabaseUnavailable)?;
        if !connection
            .is_readonly(MAIN_DB)
            .map_err(|_| StoreError::DatabaseUnavailable)?
        {
            return Err(StoreError::UnsafeStorage);
        }
        configure_connection(&connection)?;
        verify_connection_settings(&connection)?;
        verify_integrity(&connection)?;
        migrations::verify_existing_version(
            &connection,
            installation_uid,
            migrations::SCHEMA_VERSION,
        )?;
        let transaction = connection
            .unchecked_transaction()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        load::validate_all_leases(&transaction)?;
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(Some(Self { connection }))
    }

    pub(crate) fn list(&mut self, active_only: bool) -> Result<Vec<LeaseInspection>, StoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let mut statement = transaction
            .prepare("SELECT lease_id FROM leases ORDER BY lease_id")
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let ids = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|_| StoreError::IntegrityCheckFailed)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        drop(statement);
        let mut views = Vec::with_capacity(ids.len());
        for lease_id in ids {
            let Some(loaded) = load::lease_by_id(&transaction, &lease_id)? else {
                return Err(StoreError::IntegrityCheckFailed);
            };
            let response = loaded
                .lease
                .identity_response()
                .map_err(|_| StoreError::IntegrityCheckFailed)?;
            let view = LeaseInspection::from_response(&response)?;
            if !active_only
                || matches!(
                    view.status,
                    crate::automation::contracts::LeaseStatus::Active
                        | crate::automation::contracts::LeaseStatus::Renewing
                        | crate::automation::contracts::LeaseStatus::Error
                )
            {
                views.push(view);
            }
        }
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(views)
    }

    pub(crate) fn inspect(
        &mut self,
        lease_id: &crate::automation::contracts::LeaseId,
    ) -> Result<LeaseInspection, StoreError> {
        let transaction = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Deferred)
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        let Some(loaded) = load::lease_by_id(&transaction, lease_id.as_str())? else {
            return Err(StoreError::LeaseNotFound);
        };
        let response = loaded
            .lease
            .identity_response()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let view = LeaseInspection::from_response(&response)?;
        transaction
            .commit()
            .map_err(|_| StoreError::DatabaseUnavailable)?;
        Ok(view)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn absent_store_is_an_empty_read_only_diagnostic() {
        let temporary =
            tempfile::TempDir::new().unwrap_or_else(|error| panic!("temporary directory: {error}"));
        let paths = AppPaths::for_root(temporary.path().join("ctxlane"));
        let installation_uid =
            InstallationUid::generate().unwrap_or_else(|error| panic!("installation UID: {error}"));
        let diagnostics = OperatorLeaseDiagnostics::open(&paths, &installation_uid)
            .unwrap_or_else(|error| panic!("open diagnostics: {error:?}"));
        assert!(diagnostics.is_none());
        assert!(!paths.automation_state_dir().exists());
    }

    #[test]
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn dangling_store_link_is_rejected_instead_of_treated_as_absent() {
        let temporary =
            tempfile::TempDir::new().unwrap_or_else(|error| panic!("temporary directory: {error}"));
        let paths = AppPaths::for_root(temporary.path().join("ctxlane"));
        fs::create_dir_all(paths.automation_state_dir())
            .unwrap_or_else(|error| panic!("automation directory: {error}"));
        std::os::unix::fs::symlink(
            paths.automation_state_dir().join("missing-target"),
            paths.automation_lease_store(),
        )
        .unwrap_or_else(|error| panic!("dangling store link: {error}"));
        let installation_uid =
            InstallationUid::generate().unwrap_or_else(|error| panic!("installation UID: {error}"));

        assert!(matches!(
            OperatorLeaseDiagnostics::open(&paths, &installation_uid),
            Err(StoreError::UnsafeStorage)
        ));
        assert!(fs::symlink_metadata(paths.automation_lease_store()).is_ok());
    }

    #[test]
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn unsupported_diagnostics_refuse_without_touching_the_filesystem() {
        let temporary =
            tempfile::TempDir::new().unwrap_or_else(|error| panic!("temporary directory: {error}"));
        let root = temporary.path().join("ctxlane");
        let paths = AppPaths::for_root(root.clone());
        let installation_uid =
            InstallationUid::generate().unwrap_or_else(|error| panic!("installation UID: {error}"));
        assert!(matches!(
            OperatorLeaseDiagnostics::open(&paths, &installation_uid),
            Err(StoreError::UnsupportedPlatform)
        ));
        assert!(!root.exists());
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(crate) struct OperatorLeaseDiagnostics;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
impl OperatorLeaseDiagnostics {
    pub(crate) fn open(
        _paths: &AppPaths,
        _installation_uid: &InstallationUid,
    ) -> Result<Option<Self>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn list(&mut self, _active_only: bool) -> Result<Vec<LeaseInspection>, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }

    pub(crate) fn inspect(
        &mut self,
        _lease_id: &crate::automation::contracts::LeaseId,
    ) -> Result<LeaseInspection, StoreError> {
        Err(StoreError::UnsupportedPlatform)
    }
}
