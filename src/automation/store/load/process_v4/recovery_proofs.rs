use super::super::super::{
    StoreError,
    ids::RECOVERY_PREFIX,
    load_parse::{RawTimestamp, parse_fencing, parse_generation, parse_u128, required_timestamp},
    service_start::ServiceStartEvidence,
};
use crate::automation::contracts::{FencingGeneration, LeaseId, Sha256Digest, UtcTimestamp};
use crate::automation::lease::ServiceClockGeneration;
use rusqlite::{OptionalExtension, Row, Transaction, params};

/// Validates every `process_recovery_proofs` row against the current v4 graph.
///
/// Each proof is a durable, immutable ticket binding a resolved Q/R recovery
/// outcome to an exact predecessor and committed process/session/lease
/// snapshot. This validation is purely diagnostic: it re-derives every
/// invariant the (not-yet-implemented) resolver writer must uphold, so that
/// any future writer defect is caught by store validation rather than
/// silently accepted. An empty table is legal and leaves all existing v4
/// history untouched.
pub(super) fn validate(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare("SELECT recovery_proof_id FROM process_recovery_proofs ORDER BY recovery_proof_id")
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let proof_ids = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);

    for proof_id in proof_ids {
        validate_proof(transaction, &proof_id)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    LiveStopping,
    AbsentExited,
    TerminatedExited,
}

fn parse_outcome(phase: &str, kind: &str) -> Result<Outcome, StoreError> {
    match (phase, kind) {
        ("LIVE_STOPPING", "LIVE") => Ok(Outcome::LiveStopping),
        ("ABSENT_EXITED", "ABSENT") => Ok(Outcome::AbsentExited),
        ("TERMINATED_EXITED", "TERMINATED") => Ok(Outcome::TerminatedExited),
        _ => Err(StoreError::IntegrityCheckFailed),
    }
}

struct BirthEvidence {
    pid: i64,
    boot_identity: String,
    start_ticks: u64,
    executable_digest: Sha256Digest,
    executable_device: u64,
    executable_inode: u64,
    cgroup_digest: Sha256Digest,
}

struct Proof {
    lease_id: LeaseId,
    session_id: String,
    process_id: String,
    execution_request_id: String,
    outcome: Outcome,
    origin_service_generation: ServiceClockGeneration,
    resolver_service_generation: ServiceClockGeneration,
    resolver_boot_identity: String,
    predecessor_lease_row_version: u64,
    committed_lease_row_version: u64,
    predecessor_session_row_version: u64,
    committed_session_row_version: u64,
    predecessor_process_row_version: u64,
    committed_process_row_version: u64,
    observed_fencing_generation: FencingGeneration,
    observed_at: UtcTimestamp,
    birth: BirthEvidence,
    session_binding_digest: Option<Sha256Digest>,
    exit_code: Option<i64>,
}

struct RawProof {
    recovery_proof_id: String,
    ticket_binding_digest: String,
    lease_id: String,
    session_id: String,
    process_id: String,
    execution_request_id: String,
    phase: String,
    kind: String,
    origin_service_generation: i64,
    resolver_service_generation: i64,
    resolver_boot_identity: String,
    predecessor_lease_row_version: i64,
    committed_lease_row_version: i64,
    predecessor_session_row_version: i64,
    committed_session_row_version: i64,
    predecessor_process_row_version: i64,
    committed_process_row_version: i64,
    observed_fencing_generation: i64,
    observed_at: RawTimestamp,
    observed_monotonic_nanos: Vec<u8>,
    process_id_number: i64,
    process_boot_identity: String,
    process_start_ticks: i64,
    executable_digest: String,
    executable_device: i64,
    executable_inode: i64,
    cgroup_digest: String,
    session_binding_digest: Option<String>,
    exit_code: Option<i64>,
}

impl RawProof {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            recovery_proof_id: row.get(0)?,
            ticket_binding_digest: row.get(1)?,
            lease_id: row.get(2)?,
            session_id: row.get(3)?,
            process_id: row.get(4)?,
            execution_request_id: row.get(5)?,
            phase: row.get(6)?,
            kind: row.get(7)?,
            origin_service_generation: row.get(8)?,
            resolver_service_generation: row.get(9)?,
            resolver_boot_identity: row.get(10)?,
            predecessor_lease_row_version: row.get(11)?,
            committed_lease_row_version: row.get(12)?,
            predecessor_session_row_version: row.get(13)?,
            committed_session_row_version: row.get(14)?,
            predecessor_process_row_version: row.get(15)?,
            committed_process_row_version: row.get(16)?,
            observed_fencing_generation: row.get(17)?,
            observed_at: required_timestamp(row, 18)?,
            observed_monotonic_nanos: row.get(21)?,
            process_id_number: row.get(22)?,
            process_boot_identity: row.get(23)?,
            process_start_ticks: row.get(24)?,
            executable_digest: row.get(25)?,
            executable_device: row.get(26)?,
            executable_inode: row.get(27)?,
            cgroup_digest: row.get(28)?,
            session_binding_digest: row.get(29)?,
            exit_code: row.get(30)?,
        })
    }

    fn validate(self) -> Result<Proof, StoreError> {
        let lease_id =
            LeaseId::parse(self.lease_id.clone()).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let _ = self
            .ticket_binding_digest
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if self.execution_request_id.is_empty() || self.execution_request_id.len() > 128 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let outcome = parse_outcome(&self.phase, &self.kind)?;
        let origin_service_generation = parse_generation(self.origin_service_generation)?;
        let resolver_service_generation = parse_generation(self.resolver_service_generation)?;
        if resolver_service_generation.get() <= origin_service_generation.get() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        validate_boot_identity(&self.resolver_boot_identity)?;

        let predecessor_lease_row_version = positive(self.predecessor_lease_row_version)?;
        let committed_lease_row_version = positive(self.committed_lease_row_version)?;
        if committed_lease_row_version != predecessor_lease_row_version + 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let predecessor_session_row_version = positive(self.predecessor_session_row_version)?;
        let committed_session_row_version = positive(self.committed_session_row_version)?;
        if committed_session_row_version != predecessor_session_row_version + 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let predecessor_process_row_version = positive(self.predecessor_process_row_version)?;
        let committed_process_row_version = positive(self.committed_process_row_version)?;
        if committed_process_row_version != predecessor_process_row_version + 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let observed_fencing_generation = parse_fencing(Some(self.observed_fencing_generation))?;
        let observed_at = self.observed_at.validate()?;
        // Canonicalized for format validation; the resolver's monotonic
        // ordering guarantee has no durable schema-level counterpart to
        // cross-check against, so the parsed value itself is not retained.
        let _observed_monotonic_nanos = parse_u128(&self.observed_monotonic_nanos)?;

        let birth = BirthEvidence {
            pid: positive_i64(self.process_id_number)?,
            boot_identity: {
                validate_boot_identity(&self.process_boot_identity)?;
                self.process_boot_identity
            },
            start_ticks: positive(self.process_start_ticks)?,
            executable_digest: self
                .executable_digest
                .parse::<Sha256Digest>()
                .map_err(|_| StoreError::IntegrityCheckFailed)?,
            executable_device: u64::try_from(self.executable_device)
                .map_err(|_| StoreError::IntegrityCheckFailed)?,
            executable_inode: u64::try_from(self.executable_inode)
                .map_err(|_| StoreError::IntegrityCheckFailed)?,
            cgroup_digest: self
                .cgroup_digest
                .parse::<Sha256Digest>()
                .map_err(|_| StoreError::IntegrityCheckFailed)?,
        };

        let session_binding_digest = self
            .session_binding_digest
            .map(|d| d.parse::<Sha256Digest>())
            .transpose()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        if outcome != Outcome::TerminatedExited && self.exit_code.is_some() {
            return Err(StoreError::IntegrityCheckFailed);
        }

        Ok(Proof {
            lease_id,
            session_id: self.session_id,
            process_id: self.process_id,
            execution_request_id: self.execution_request_id,
            outcome,
            origin_service_generation,
            resolver_service_generation,
            resolver_boot_identity: self.resolver_boot_identity,
            predecessor_lease_row_version,
            committed_lease_row_version,
            predecessor_session_row_version,
            committed_session_row_version,
            predecessor_process_row_version,
            committed_process_row_version,
            observed_fencing_generation,
            observed_at,
            birth,
            session_binding_digest,
            exit_code: self.exit_code,
        })
    }
}

fn positive(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .ok()
        .filter(|v| *v > 0)
        .ok_or(StoreError::IntegrityCheckFailed)
}

fn positive_i64(value: i64) -> Result<i64, StoreError> {
    if value > 0 {
        Ok(value)
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

fn validate_boot_identity(value: &str) -> Result<(), StoreError> {
    if value.len() != 41 || !value.starts_with("boot:") {
        return Err(StoreError::IntegrityCheckFailed);
    }
    ServiceStartEvidence::new(&value[5..]).map_err(|_| StoreError::IntegrityCheckFailed)?;
    Ok(())
}

fn validate_proof_id_format(recovery_proof_id: &str) -> Result<(), StoreError> {
    if recovery_proof_id.len() != 35 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if !recovery_proof_id.starts_with(RECOVERY_PREFIX) {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let body = &recovery_proof_id[RECOVERY_PREFIX.len()..];
    if body.len() != 26 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let first = body.as_bytes()[0];
    if !matches!(first, b'0'..=b'7') {
        return Err(StoreError::IntegrityCheckFailed);
    }
    for byte in body.bytes() {
        if !matches!(byte, b'0'..=b'9' | b'A'..=b'H' | b'J'..=b'K' | b'M'..=b'N' | b'P'..=b'T' | b'V'..=b'Z')
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    Ok(())
}

fn validate_proof(transaction: &Transaction<'_>, proof_id: &str) -> Result<(), StoreError> {
    validate_proof_id_format(proof_id)?;
    let raw = transaction
        .query_row(
            "SELECT
                recovery_proof_id, ticket_binding_digest, lease_id, session_id, process_id,
                execution_request_id, phase, kind, origin_service_generation,
                resolver_service_generation, resolver_boot_identity,
                predecessor_lease_row_version, committed_lease_row_version,
                predecessor_session_row_version, committed_session_row_version,
                predecessor_process_row_version, committed_process_row_version,
                observed_fencing_generation,
                observed_at_utc, observed_at_seconds, observed_at_nanos, observed_monotonic_nanos,
                process_id_number, process_boot_identity, process_start_ticks,
                executable_digest, executable_device, executable_inode, cgroup_digest,
                session_binding_digest, exit_code
             FROM process_recovery_proofs WHERE recovery_proof_id = ?1",
            [proof_id],
            RawProof::from_row,
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;
    if raw.recovery_proof_id != proof_id {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let proof = raw.validate()?;

    validate_graph_binding(transaction, &proof)?;
    validate_resolver_generation(transaction, &proof)?;
    validate_predecessor_snapshot(transaction, &proof)?;
    validate_committed_snapshot(transaction, &proof)?;
    validate_current_at_least_committed(transaction, &proof)?;
    Ok(())
}

fn validate_resolver_generation(
    transaction: &Transaction<'_>,
    proof: &Proof,
) -> Result<(), StoreError> {
    let resolver_generation = i64::try_from(proof.resolver_service_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let exists = transaction
        .query_row(
            "SELECT 1 FROM service_generations WHERE service_generation = ?1 AND boot_identity = ?2",
            params![resolver_generation, &proof.resolver_boot_identity],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();
    if exists {
        Ok(())
    } else {
        Err(StoreError::IntegrityCheckFailed)
    }
}

/// Rejects proofs whose lease/session/process triple is orphaned or mixed
/// (bound to a different lease/session than its siblings claim).
fn validate_graph_binding(transaction: &Transaction<'_>, proof: &Proof) -> Result<(), StoreError> {
    let lease_id_str = proof.lease_id.to_string();
    let lease_exists = transaction
        .query_row(
            "SELECT 1 FROM leases WHERE lease_id = ?1",
            [&lease_id_str],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();
    if !lease_exists {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let session_exists = transaction
        .query_row(
            "SELECT 1 FROM lease_sessions WHERE session_id = ?1 AND lease_id = ?2",
            params![&proof.session_id, &lease_id_str],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();
    if !session_exists {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let process_exists = transaction
        .query_row(
            "SELECT 1 FROM lease_processes
             WHERE process_id = ?1 AND lease_id = ?2 AND session_id = ?3
                AND execution_request_id = ?4 AND record_format_version = 2",
            params![
                &proof.process_id,
                &lease_id_str,
                &proof.session_id,
                &proof.execution_request_id
            ],
            |_| Ok(()),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .is_some();
    if !process_exists {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}

fn validate_predecessor_snapshot(
    transaction: &Transaction<'_>,
    proof: &Proof,
) -> Result<(), StoreError> {
    let lease_id_str = proof.lease_id.to_string();
    let origin_generation = i64::try_from(proof.origin_service_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let fencing = i64::try_from(proof.observed_fencing_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let predecessor_process_row_version = i64::try_from(proof.predecessor_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (process_state, process_disposition) = transaction
        .query_row(
            "SELECT state, recovery_disposition FROM lease_process_revisions
             WHERE process_id = ?1 AND row_version = ?2 AND lease_id = ?3 AND session_id = ?4
                AND execution_request_id = ?5 AND service_generation = ?6
                AND observed_fencing_generation = ?7
                AND process_id_number = ?8 AND process_boot_identity = ?9
                AND process_start_ticks = ?10 AND executable_digest = ?11
                AND executable_device = ?12 AND executable_inode = ?13 AND cgroup_digest = ?14",
            params![
                &proof.process_id,
                predecessor_process_row_version,
                &lease_id_str,
                &proof.session_id,
                &proof.execution_request_id,
                origin_generation,
                fencing,
                proof.birth.pid,
                &proof.birth.boot_identity,
                i64::try_from(proof.birth.start_ticks)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                proof.birth.executable_digest.to_string(),
                i64::try_from(proof.birth.executable_device)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                i64::try_from(proof.birth.executable_inode)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                proof.birth.cgroup_digest.to_string(),
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let predecessor_session_row_version = i64::try_from(proof.predecessor_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let session_binding_digest = proof
        .session_binding_digest
        .as_ref()
        .map(ToString::to_string);
    let session_state = transaction
        .query_row(
            "SELECT state FROM lease_session_revisions
             WHERE session_id = ?1 AND row_version = ?2 AND lease_id = ?3 AND service_generation = ?4
                AND session_binding_digest IS ?5",
            params![
                &proof.session_id,
                predecessor_session_row_version,
                &lease_id_str,
                origin_generation,
                session_binding_digest,
            ],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let matrix_ok = match proof.outcome {
        Outcome::LiveStopping | Outcome::AbsentExited => {
            matches!(process_state.as_str(), "QUARANTINED" | "RECOVERY_REQUIRED")
                && matches!(process_disposition.as_str(), "NONE" | "UNVERIFIABLE")
                && matches!(session_state.as_str(), "QUARANTINED" | "RECOVERY_REQUIRED")
        }
        Outcome::TerminatedExited => {
            process_state == "STOPPING"
                && process_disposition == "VERIFIED_LIVE"
                && session_state == "CLOSING"
        }
    };
    if !matrix_ok {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}

fn validate_committed_snapshot(
    transaction: &Transaction<'_>,
    proof: &Proof,
) -> Result<(), StoreError> {
    let lease_id_str = proof.lease_id.to_string();
    let origin_generation = i64::try_from(proof.origin_service_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let fencing = i64::try_from(proof.observed_fencing_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let committed_process_row_version = i64::try_from(proof.committed_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let process_row = transaction
        .query_row(
            "SELECT state, recovery_disposition, exit_class, exit_code,
                    ended_at_utc, ended_at_seconds, ended_at_nanos,
                    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos
             FROM lease_process_revisions
             WHERE process_id = ?1 AND row_version = ?2 AND lease_id = ?3 AND session_id = ?4
                AND execution_request_id = ?5 AND service_generation = ?6
                AND observed_fencing_generation = ?7
                AND process_id_number = ?8 AND process_boot_identity = ?9
                AND process_start_ticks = ?10 AND executable_digest = ?11
                AND executable_device = ?12 AND executable_inode = ?13 AND cgroup_digest = ?14",
            params![
                &proof.process_id,
                committed_process_row_version,
                &lease_id_str,
                &proof.session_id,
                &proof.execution_request_id,
                origin_generation,
                fencing,
                proof.birth.pid,
                &proof.birth.boot_identity,
                i64::try_from(proof.birth.start_ticks)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                proof.birth.executable_digest.to_string(),
                i64::try_from(proof.birth.executable_device)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                i64::try_from(proof.birth.executable_inode)
                    .map_err(|_| StoreError::IntegrityCheckFailed)?,
                proof.birth.cgroup_digest.to_string(),
            ],
            CommittedProcessRow::from_row,
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let committed_session_row_version = i64::try_from(proof.committed_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let session_binding_digest = proof
        .session_binding_digest
        .as_ref()
        .map(ToString::to_string);
    let session_row = transaction
        .query_row(
            "SELECT state, closed_disposition FROM lease_session_revisions
             WHERE session_id = ?1 AND row_version = ?2 AND lease_id = ?3 AND service_generation = ?4
                AND session_binding_digest IS ?5",
            params![
                &proof.session_id,
                committed_session_row_version,
                &lease_id_str,
                origin_generation,
                session_binding_digest,
            ],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;

    match proof.outcome {
        Outcome::LiveStopping => {
            let stop_at = process_row
                .stop_requested_at()?
                .ok_or(StoreError::IntegrityCheckFailed)?;
            if process_row.state != "STOPPING"
                || process_row.recovery_disposition != "VERIFIED_LIVE"
                || process_row.exit_code.is_some()
                || process_row.ended_at()?.is_some()
                || stop_at != proof.observed_at
                || session_row.0 != "CLOSING"
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        Outcome::AbsentExited => {
            let ended_at = process_row
                .ended_at()?
                .ok_or(StoreError::IntegrityCheckFailed)?;
            if process_row.state != "EXITED"
                || process_row.recovery_disposition != "VERIFIED_ABSENT"
                || process_row.exit_class.as_deref() != Some("LOST")
                || process_row.exit_code.is_some()
                || ended_at != proof.observed_at
                || session_row.0 != "CLOSED"
                || session_row.1.as_deref() != Some("RECOVERY")
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        Outcome::TerminatedExited => {
            let ended_at = process_row
                .ended_at()?
                .ok_or(StoreError::IntegrityCheckFailed)?;
            if process_row.state != "EXITED"
                || process_row.recovery_disposition != "VERIFIED_TERMINATED"
                || process_row.exit_class.as_deref() != Some("TERMINATED")
                || process_row.exit_code != proof.exit_code
                || ended_at != proof.observed_at
                || session_row.0 != "CLOSED"
                || session_row.1.as_deref() != Some("RECOVERY")
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
    }
    Ok(())
}

struct CommittedProcessRow {
    state: String,
    recovery_disposition: String,
    exit_class: Option<String>,
    exit_code: Option<i64>,
    ended_at: super::super::super::load_parse::OptionalRawTimestamp,
    stop_requested_at: super::super::super::load_parse::OptionalRawTimestamp,
}

impl CommittedProcessRow {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            state: row.get(0)?,
            recovery_disposition: row.get(1)?,
            exit_class: row.get(2)?,
            exit_code: row.get(3)?,
            ended_at: super::super::super::load_parse::optional_timestamp(row, 4)?,
            stop_requested_at: super::super::super::load_parse::optional_timestamp(row, 7)?,
        })
    }

    fn ended_at(&self) -> Result<Option<UtcTimestamp>, StoreError> {
        self.ended_at.clone().validate()
    }

    fn stop_requested_at(&self) -> Result<Option<UtcTimestamp>, StoreError> {
        self.stop_requested_at.clone().validate()
    }
}

fn validate_current_at_least_committed(
    transaction: &Transaction<'_>,
    proof: &Proof,
) -> Result<(), StoreError> {
    let lease_id_str = proof.lease_id.to_string();
    let lease_row_version: i64 = transaction
        .query_row(
            "SELECT row_version FROM leases WHERE lease_id = ?1",
            [&lease_id_str],
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let committed_lease_row_version = i64::try_from(proof.committed_lease_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if lease_row_version < committed_lease_row_version {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let session_row_version: i64 = transaction
        .query_row(
            "SELECT row_version FROM lease_sessions WHERE session_id = ?1",
            [&proof.session_id],
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let committed_session_row_version = i64::try_from(proof.committed_session_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if session_row_version < committed_session_row_version {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let process_row_version: i64 = transaction
        .query_row(
            "SELECT row_version FROM lease_processes WHERE process_id = ?1",
            [&proof.process_id],
            |row| row.get(0),
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let committed_process_row_version = i64::try_from(proof.committed_process_row_version)
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    if process_row_version < committed_process_row_version {
        return Err(StoreError::IntegrityCheckFailed);
    }

    Ok(())
}
