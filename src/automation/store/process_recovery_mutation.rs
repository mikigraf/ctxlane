//! Crate-private writer for proof-bound v4 process recovery.
//!
//! Supports proof-bound `LIVE`, `ABSENT`, and `TERMINATED` recovery: a
//! resolver has inspected a `QUARANTINED`/`RECOVERY_REQUIRED` process and
//! either confirmed it is still live (`LIVE`), found no trace of it
//! (`ABSENT`), or confirmed it exited with a known code (`TERMINATED`). A
//! LIVE proof only moves the process/session into STOPPING/CLOSING and holds
//! capacity; a subsequent TERMINATED proof may clear REQUIRED after the
//! exact `STOPPING/VERIFIED_LIVE` predecessor is proven.

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, named_params, params};

use crate::automation::contracts::LeaseReasonCode;
use crate::automation::contracts::{LeaseId, Sha256Digest};

use super::{
    RecoveringStore, StoreError, capacity,
    lifecycle::persist::{AuditActor, AuditCandidates, persist_with_audit_candidates},
    load,
    process_journal_types::recovery::{CommittedProcessRecovery, RecoveryInspectionProof},
    records::StoredTimestamp,
};

mod persist;
use persist::{
    allocate_audit_id, insert_audit_event, insert_process_event_detail, insert_process_revision,
    insert_recovery_proof, insert_session_revision, update_process, update_process_live,
    update_session, update_session_live,
};

mod predecessor;
use predecessor::{validate_predecessor_process, validate_predecessor_session};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Outcome {
    Live,
    Absent,
    Terminated,
}

impl Outcome {
    fn classify(proof: &RecoveryInspectionProof) -> Result<Self, StoreError> {
        if proof.is_live() {
            Ok(Self::Live)
        } else if proof.is_absent() {
            Ok(Self::Absent)
        } else if proof.is_terminated() {
            Ok(Self::Terminated)
        } else {
            Err(StoreError::InvalidRequest)
        }
    }

    pub(super) const fn phase(self) -> &'static str {
        match self {
            Self::Live => "LIVE_STOPPING",
            Self::Absent => "ABSENT_EXITED",
            Self::Terminated => "TERMINATED_EXITED",
        }
    }

    pub(super) const fn kind(self) -> &'static str {
        match self {
            Self::Live => "LIVE",
            Self::Absent => "ABSENT",
            Self::Terminated => "TERMINATED",
        }
    }

    pub(super) const fn exit_class(self) -> &'static str {
        match self {
            Self::Live => "",
            Self::Absent => "LOST",
            Self::Terminated => "TERMINATED",
        }
    }

    pub(super) const fn recovery_disposition(self) -> &'static str {
        match self {
            Self::Live => "VERIFIED_LIVE",
            Self::Absent => "VERIFIED_ABSENT",
            Self::Terminated => "VERIFIED_TERMINATED",
        }
    }

    pub(super) const fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }

    pub(super) const fn audit_event_type(self) -> &'static str {
        match self {
            Self::Live => "lease.recovery-required",
            Self::Absent | Self::Terminated => "process.exited",
        }
    }
}

impl RecoveringStore {
    /// Applies one durable `ABSENT`/`TERMINATED` recovery proof to its exact
    /// predecessor process/session/lease snapshot, in a single `BEGIN
    /// IMMEDIATE` transaction: insert the immutable proof row (while the
    /// predecessor is still `QUARANTINED`/`RECOVERY_REQUIRED`, satisfying the
    /// schema's own insert-time predecessor check), then close the session,
    /// exit the process, snapshot both into their revision tables, record the
    /// audit trail, release capacity only once the whole lease is fully
    /// `EXITED`/`CLOSED`, and validate the entire graph before commit.
    ///
    /// Replay of the exact same proof (identical `ticket_binding_digest`) is
    /// idempotent and returns the originally committed row versions without
    /// writing again. A proof that contradicts an already-recorded proof for
    /// the same predecessor, or whose predecessor no longer matches the
    /// current row exactly, is rejected before any write is attempted.
    pub(in crate::automation::store) fn record_process_recovery_proof(
        &mut self,
        proof: &RecoveryInspectionProof,
    ) -> Result<CommittedProcessRecovery, StoreError> {
        let outcome = Outcome::classify(proof)?;
        match outcome {
            Outcome::Live | Outcome::Absent if proof.exit_code().is_some() => {
                return Err(StoreError::InvalidRequest);
            }
            // A sealed supervisor can confirm that its pidfd-bound process
            // terminated without obtaining a child wait status after a
            // restart.  The v4 schema deliberately permits a NULL exit code
            // for this terminal proof; preserve that lossless representation.
            Outcome::Live | Outcome::Absent | Outcome::Terminated => {}
        }
        if proof.resolver_service_generation() != self.core.service_generation
            || proof.resolver_boot_identity() != self.core.boot_identity.canonical()
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
        if self.core.has_cleanup_deferred() {
            return Err(StoreError::RecoveryRequired);
        }

        let audit_candidates = AuditCandidates::new()?;
        let observed_at = proof.stable_timestamp();
        let observed_ts = StoredTimestamp::from_utc(&observed_at)?;
        let digest = ticket_binding_digest(proof, outcome, &observed_ts);

        let transaction = self
            .core
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|_| StoreError::DatabaseUnavailable)?;

        if let Some(existing) = existing_proof(
            &transaction,
            proof.process_id(),
            proof.predecessor_process_version(),
        )? {
            if existing.ticket_binding_digest != digest.to_string() {
                return Err(StoreError::IntegrityCheckFailed);
            }
            let released = if outcome.is_live() {
                0
            } else {
                // The proof row is immutable, so replay reconstructs the
                // original release result from the now-terminal reservation
                // graph rather than returning a hard-coded value.
                let released: i64 = transaction
                    .query_row(
                        "SELECT COUNT(*) FROM capacity_reservations
                         WHERE lease_id = ?1 AND state = 'RELEASED'",
                        [proof.lease_id()],
                        |row| row.get(0),
                    )
                    .map_err(|_| StoreError::IntegrityCheckFailed)?;
                u64::try_from(released).map_err(|_| StoreError::IntegrityCheckFailed)?
            };
            transaction
                .commit()
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            return Ok(CommittedProcessRecovery::new_already_recorded(
                existing.committed_lease_row_version,
                existing.committed_session_row_version,
                existing.committed_process_row_version,
                released,
            ));
        }

        validate_predecessor_process(&transaction, proof, outcome)?;
        validate_predecessor_session(&transaction, proof, outcome)?;

        let lease_id: LeaseId = proof
            .lease_id()
            .parse()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let mut loaded = load::lease_by_id(&transaction, proof.lease_id())?
            .ok_or(StoreError::ConcurrentMutation)?;
        if loaded.row_version != proof.predecessor_lease_version() {
            return Err(StoreError::ConcurrentMutation);
        }

        let lease_fence = match loaded.snapshot.persisted_state() {
            crate::automation::lease::PersistedLeaseState::Active(authority)
            | crate::automation::lease::PersistedLeaseState::Renewing { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Error { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Closed { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Revoked { authority, .. }
            | crate::automation::lease::PersistedLeaseState::Expired { authority, .. } => {
                authority.fencing_generation()
            }
            crate::automation::lease::PersistedLeaseState::Requested
            | crate::automation::lease::PersistedLeaseState::Refused(_) => {
                return Err(StoreError::IntegrityCheckFailed);
            }
        };
        if lease_fence != proof.observed_fencing_generation() {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let committed_lease_row_version = proof
            .predecessor_lease_version()
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let committed_session_row_version = proof
            .predecessor_session_version()
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let committed_process_row_version = proof
            .predecessor_process_version()
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        // The proof row must exist before the process/session base rows
        // advance: the schema's own insert trigger requires the predecessor
        // to still be QUARANTINED/RECOVERY_REQUIRED, and the proof's
        // committed-row foreign keys are DEFERRABLE INITIALLY DEFERRED so
        // they resolve once the revisions below are written in this same
        // transaction.
        insert_recovery_proof(
            &transaction,
            proof,
            outcome,
            &digest,
            &observed_ts,
            committed_lease_row_version,
            committed_session_row_version,
            committed_process_row_version,
        )?;

        if outcome.is_live() {
            update_session_live(&transaction, proof, committed_session_row_version)?;
        } else {
            update_session(
                &transaction,
                proof,
                outcome,
                &observed_ts,
                committed_session_row_version,
            )?;
        }
        insert_session_revision(
            &transaction,
            proof,
            committed_session_row_version,
            if outcome.is_live() {
                "CLOSING"
            } else {
                "CLOSED"
            },
        )?;

        if outcome.is_live() {
            update_process_live(
                &transaction,
                proof,
                &observed_ts,
                committed_process_row_version,
            )?;
        } else {
            update_process(
                &transaction,
                proof,
                outcome,
                &observed_ts,
                committed_process_row_version,
            )?;
        }
        insert_process_revision(
            &transaction,
            proof,
            committed_session_row_version,
            committed_process_row_version,
            if outcome.is_live() {
                "STOPPING"
            } else {
                "EXITED"
            },
        )?;

        // A LIVE inspection is itself a durable recovery decision.  Terminal
        // proofs, by contrast, must end the lease authority as well as the
        // process/session graph; otherwise the next startup would remain
        // permanently blocked by an ACTIVE lease or a retained quarantine.
        let mut process_audit_sequence = loaded.next_audit_sequence;
        let mut lease_row_already_advanced = false;
        if outcome.is_live() {
            let changed = transaction
                .execute(
                    "UPDATE leases SET recovery_state = 'REQUIRED'
                     WHERE lease_id = :lease_id AND row_version = :row_version
                       AND recovery_state IN ('NONE', 'REQUIRED')",
                    named_params! {
                        ":lease_id": proof.lease_id(),
                        ":row_version": i64::try_from(loaded.row_version)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    },
                )
                .map_err(|_| StoreError::DatabaseUnavailable)?;
            if changed != 1 {
                return Err(StoreError::ConcurrentMutation);
            }
        } else {
            persist::clear_recovery_flags(&transaction, proof.lease_id(), loaded.row_version)?;

            if matches!(
                loaded.lease.status(),
                crate::automation::contracts::LeaseStatus::Active
                    | crate::automation::contracts::LeaseStatus::Renewing
                    | crate::automation::contracts::LeaseStatus::Error
            ) {
                loaded
                    .lease
                    .revoke(LeaseReasonCode::ServiceRecovery)
                    .map_err(|_| StoreError::InvalidTransition)?;
                let after_snapshot = loaded.lease.snapshot();
                persist_with_audit_candidates(
                    &transaction,
                    &loaded,
                    &after_snapshot,
                    &observed_at,
                    AuditActor::Service,
                    self.core.service_generation,
                    &audit_candidates,
                )?;
                process_audit_sequence = loaded
                    .next_audit_sequence
                    .checked_add(1)
                    .ok_or(StoreError::IntegrityCheckFailed)?;
            } else {
                let changed = transaction
                    .execute(
                        "UPDATE leases SET row_version = :new_row_version
                         WHERE lease_id = :lease_id AND row_version = :expected_row_version
                           AND recovery_state = 'NONE' AND quarantined = 0",
                        named_params! {
                            ":new_row_version": i64::try_from(committed_lease_row_version)
                                .map_err(|_| StoreError::IntegrityCheckFailed)?,
                            ":lease_id": proof.lease_id(),
                            ":expected_row_version": i64::try_from(loaded.row_version)
                                .map_err(|_| StoreError::IntegrityCheckFailed)?,
                        },
                    )
                    .map_err(|_| StoreError::DatabaseUnavailable)?;
                if changed != 1 {
                    return Err(StoreError::ConcurrentMutation);
                }
            }
            lease_row_already_advanced = true;
        }

        let audit_id = allocate_audit_id(&transaction, &audit_candidates)?;
        if !outcome.is_live() {
            insert_process_event_detail(
                &transaction,
                proof,
                outcome,
                &audit_id,
                committed_process_row_version,
                committed_session_row_version,
            )?;
        }
        insert_audit_event(
            &transaction,
            proof,
            &audit_id,
            outcome,
            self.core.service_generation,
            process_audit_sequence,
            &observed_ts,
        )?;

        let next_audit_sequence = process_audit_sequence
            .checked_add(1)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let lease_update = if lease_row_already_advanced {
            transaction
                .execute(
                    "UPDATE leases SET next_audit_sequence = :next_sequence
                     WHERE lease_id = :lease_id AND row_version = :expected_row_version
                       AND next_audit_sequence = :expected_sequence
                       AND recovery_state = 'NONE' AND quarantined = 0",
                    named_params! {
                        ":next_sequence": i64::try_from(next_audit_sequence)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                        ":lease_id": proof.lease_id(),
                        ":expected_row_version": i64::try_from(committed_lease_row_version)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                        ":expected_sequence": i64::try_from(process_audit_sequence)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    },
                )
                .map_err(|_| StoreError::DatabaseUnavailable)?
        } else {
            transaction
                .execute(
                    "UPDATE leases SET row_version = :new_row_version,
                            next_audit_sequence = :next_sequence,
                            recovery_state = 'REQUIRED'
                     WHERE lease_id = :lease_id AND row_version = :expected_row_version
                       AND next_audit_sequence = :expected_sequence",
                    named_params! {
                        ":new_row_version": i64::try_from(committed_lease_row_version)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                        ":next_sequence": i64::try_from(next_audit_sequence)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                        ":lease_id": proof.lease_id(),
                        ":expected_row_version": i64::try_from(loaded.row_version)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                        ":expected_sequence": i64::try_from(loaded.next_audit_sequence)
                            .map_err(|_| StoreError::IntegrityCheckFailed)?,
                    },
                )
                .map_err(|_| StoreError::DatabaseUnavailable)?
        };
        if lease_update != 1 {
            return Err(StoreError::ConcurrentMutation);
        }

        // A LIVE proof deliberately retains capacity: the process is only
        // entering STOPPING and the session is only entering CLOSING.
        let released = if outcome.is_live() {
            0
        } else {
            capacity::release_if_resolved(&transaction, &lease_id, &observed_at)?
        };

        load::validate_all_leases(&transaction)?;

        let profile_uid = loaded.snapshot.profile_uid().clone();
        if transaction.commit().is_err() {
            self.core.durability_uncertain = true;
            self.core.latch_profile_cleanup(profile_uid.clone());
            return Err(StoreError::DatabaseUnavailable);
        }

        let mut result = CommittedProcessRecovery::new_recorded(
            committed_lease_row_version,
            committed_session_row_version,
            committed_process_row_version,
            released,
        );
        if let Err(error) = self.core.post_terminal_cleanup(&lease_id, &profile_uid) {
            self.core.latch_cleanup_failure(profile_uid, error);
            result.mark_cleanup_deferred();
        }
        Ok(result)
    }
}

fn ticket_binding_digest(
    proof: &RecoveryInspectionProof,
    outcome: Outcome,
    observed_ts: &StoredTimestamp<'_>,
) -> Sha256Digest {
    let birth = proof.process_birth_evidence();
    let mut canonical = Vec::new();
    let push_str = |buf: &mut Vec<u8>, value: &str| {
        buf.extend_from_slice(value.as_bytes());
        buf.push(0);
    };
    push_str(&mut canonical, proof.lease_id());
    push_str(&mut canonical, proof.session_id());
    push_str(&mut canonical, proof.process_id());
    push_str(&mut canonical, proof.execution_request_id());
    push_str(&mut canonical, outcome.kind());
    canonical.extend_from_slice(&proof.origin_service_generation().get().to_be_bytes());
    canonical.extend_from_slice(&proof.resolver_service_generation().get().to_be_bytes());
    push_str(&mut canonical, proof.resolver_boot_identity());
    canonical.extend_from_slice(&proof.predecessor_lease_version().to_be_bytes());
    canonical.extend_from_slice(&proof.predecessor_session_version().to_be_bytes());
    canonical.extend_from_slice(&proof.predecessor_process_version().to_be_bytes());
    canonical.extend_from_slice(&proof.observed_fencing_generation().get().to_be_bytes());
    push_str(&mut canonical, observed_ts.wire);
    canonical.extend_from_slice(&proof.monotonic_nanos().to_be_bytes());
    canonical.extend_from_slice(&birth.pid().to_be_bytes());
    push_str(&mut canonical, birth.boot_identity());
    canonical.extend_from_slice(&birth.start_ticks().to_be_bytes());
    push_str(&mut canonical, &birth.executable_digest().to_string());
    canonical.extend_from_slice(&birth.executable_device().to_be_bytes());
    canonical.extend_from_slice(&birth.executable_inode().to_be_bytes());
    push_str(&mut canonical, &birth.cgroup_digest().to_string());
    match proof.session_binding_digest() {
        Some(digest) => {
            canonical.push(1);
            push_str(&mut canonical, &digest.to_string());
        }
        None => canonical.push(0),
    }
    match proof.exit_code() {
        Some(code) => {
            canonical.push(1);
            canonical.extend_from_slice(&code.to_be_bytes());
        }
        None => canonical.push(0),
    }
    Sha256Digest::hash(&canonical)
}

struct ExistingProof {
    ticket_binding_digest: String,
    committed_lease_row_version: u64,
    committed_session_row_version: u64,
    committed_process_row_version: u64,
}

fn existing_proof(
    transaction: &Transaction<'_>,
    process_id: &str,
    predecessor_process_row_version: u64,
) -> Result<Option<ExistingProof>, StoreError> {
    let predecessor_row = i64::try_from(predecessor_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    transaction
        .query_row(
            "SELECT ticket_binding_digest, committed_lease_row_version,
                    committed_session_row_version, committed_process_row_version
             FROM process_recovery_proofs
             WHERE process_id = ?1 AND predecessor_process_row_version = ?2",
            params![process_id, predecessor_row],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .map(|(digest, lease, session, process)| {
            Ok(ExistingProof {
                ticket_binding_digest: digest,
                committed_lease_row_version: positive_u64(lease)?,
                committed_session_row_version: positive_u64(session)?,
                committed_process_row_version: positive_u64(process)?,
            })
        })
        .transpose()
}

fn positive_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .ok()
        .filter(|candidate| *candidate > 0)
        .ok_or(StoreError::IntegrityCheckFailed)
}
