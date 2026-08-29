use super::super::super::{
    StoreError,
    load_parse::{
        OptionalRawTimestamp, RawTimestamp, optional_timestamp, parse_fencing, parse_generation,
        required_timestamp,
    },
    service_start::ServiceStartEvidence,
};
use crate::automation::contracts::{FencingGeneration, LeaseId, Sha256Digest, UtcTimestamp};
use crate::automation::lease::ServiceClockGeneration;
use rusqlite::{OptionalExtension, Row, Transaction};

pub(super) fn validate(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare("SELECT session_id FROM lease_sessions ORDER BY session_id")
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let session_ids = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);

    for session_id in session_ids {
        validate_session(transaction, &session_id)?;
    }
    Ok(())
}

fn validate_session(transaction: &Transaction<'_>, session_id: &str) -> Result<(), StoreError> {
    validate_session_id_format(session_id)?;

    let raw_session = transaction
        .query_row(
            "SELECT
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             FROM lease_sessions WHERE session_id = ?1",
            [session_id],
            RawSession::from_row,
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;

    let session = raw_session.validate()?;

    validate_session_to_lease_join(transaction, &session)?;
    validate_revisions_chain(transaction, &session)?;

    Ok(())
}

fn validate_session_id_format(session_id: &str) -> Result<(), StoreError> {
    if session_id.len() != 34 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if !session_id.starts_with("session_") {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let body = &session_id[8..];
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

struct RawSession {
    session_id: String,
    lease_id: String,
    service_generation: i64,
    state: String,
    reconnect_permitted: i64,
    session_binding_digest: Option<String>,
    observed_fencing_generation: i64,
    row_version: i64,
    created_at: RawTimestamp,
    closed_at: OptionalRawTimestamp,
    closed_disposition: Option<String>,
}

impl RawSession {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            session_id: row.get(0)?,
            lease_id: row.get(1)?,
            service_generation: row.get(2)?,
            state: row.get(3)?,
            reconnect_permitted: row.get(4)?,
            session_binding_digest: row.get(5)?,
            observed_fencing_generation: row.get(6)?,
            row_version: row.get(7)?,
            created_at: required_timestamp(row, 8)?,
            closed_at: optional_timestamp(row, 11)?,
            closed_disposition: row.get(14)?,
        })
    }

    fn validate(self) -> Result<Session, StoreError> {
        let lease_id =
            LeaseId::parse(self.lease_id.clone()).map_err(|_| StoreError::IntegrityCheckFailed)?;

        let service_generation = parse_generation(self.service_generation)?;
        let state = parse_state(&self.state)?;
        let reconnect_permitted = self.reconnect_permitted != 0;

        if !matches!(self.reconnect_permitted, 0 | 1) {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let digest = self
            .session_binding_digest
            .map(|d| d.parse::<Sha256Digest>())
            .transpose()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;

        let fencing = parse_fencing(Some(self.observed_fencing_generation))?;

        let row_version = u64::try_from(self.row_version)
            .ok()
            .filter(|v| *v > 0)
            .ok_or(StoreError::IntegrityCheckFailed)?;

        let created_at = self.created_at.validate()?;
        let closed_at = self.closed_at.validate()?;

        if reconnect_permitted && (state != SessionState::Open || digest.is_none()) {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let closed_disposition = if state == SessionState::Closed {
            if closed_at.is_none() || self.closed_disposition.is_none() {
                return Err(StoreError::IntegrityCheckFailed);
            }
            Some(parse_closed_disposition(
                self.closed_disposition
                    .as_ref()
                    .ok_or(StoreError::IntegrityCheckFailed)?,
            )?)
        } else {
            if closed_at.is_some() || self.closed_disposition.is_some() {
                return Err(StoreError::IntegrityCheckFailed);
            }
            None
        };

        if state == SessionState::Closing && reconnect_permitted {
            return Err(StoreError::IntegrityCheckFailed);
        }

        Ok(Session {
            id: self.session_id,
            lease_id,
            service_generation,
            state,
            reconnect_permitted,
            digest,
            fencing,
            row_version,
            created_at,
            closed_at,
            closed_disposition,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionState {
    Open,
    Closing,
    Closed,
    Quarantined,
    RecoveryRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClosedDisposition {
    Graceful,
    LeaseTerminal,
    Recovery,
}

fn parse_state(value: &str) -> Result<SessionState, StoreError> {
    Ok(match value {
        "OPEN" => SessionState::Open,
        "CLOSING" => SessionState::Closing,
        "CLOSED" => SessionState::Closed,
        "QUARANTINED" => SessionState::Quarantined,
        "RECOVERY_REQUIRED" => SessionState::RecoveryRequired,
        _ => return Err(StoreError::IntegrityCheckFailed),
    })
}

fn parse_closed_disposition(value: &str) -> Result<ClosedDisposition, StoreError> {
    match value {
        "GRACEFUL" => Ok(ClosedDisposition::Graceful),
        "LEASE_TERMINAL" => Ok(ClosedDisposition::LeaseTerminal),
        "RECOVERY" => Ok(ClosedDisposition::Recovery),
        _ => Err(StoreError::IntegrityCheckFailed),
    }
}

struct Session {
    id: String,
    lease_id: LeaseId,
    service_generation: ServiceClockGeneration,
    state: SessionState,
    reconnect_permitted: bool,
    digest: Option<Sha256Digest>,
    fencing: FencingGeneration,
    row_version: u64,
    created_at: UtcTimestamp,
    closed_at: Option<UtcTimestamp>,
    closed_disposition: Option<ClosedDisposition>,
}

fn validate_session_to_lease_join(
    transaction: &Transaction<'_>,
    session: &Session,
) -> Result<(), StoreError> {
    let lease_id_str = session.lease_id.to_string();
    let result = transaction
        .query_row(
            "SELECT l.service_generation, l.fencing_generation,
                    g.start_outcome, g.boot_identity
             FROM leases l
             JOIN service_generations g ON g.service_generation = l.service_generation
             WHERE l.lease_id = ?1",
            [&lease_id_str],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let (lease_gen, lease_fence_opt, start_outcome, boot_identity) =
        result.ok_or(StoreError::IntegrityCheckFailed)?;

    let lease_gen_parsed = parse_generation(lease_gen)?;
    if lease_gen_parsed != session.service_generation {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let lease_fence = parse_fencing(lease_fence_opt)?;
    if session.fencing != lease_fence {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if start_outcome != "READY" {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let boot_id = boot_identity.ok_or(StoreError::IntegrityCheckFailed)?;
    if boot_id.len() < 5 || !boot_id.starts_with("boot:") {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let boot_uuid = &boot_id[5..];
    ServiceStartEvidence::new(boot_uuid).map_err(|_| StoreError::IntegrityCheckFailed)?;

    Ok(())
}

fn validate_revisions_chain(
    transaction: &Transaction<'_>,
    session: &Session,
) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare(
            "SELECT
                session_id, lease_id, service_generation, state, reconnect_permitted,
                session_binding_digest, observed_fencing_generation, row_version,
                created_at_utc, created_at_seconds, created_at_nanos,
                closed_at_utc, closed_at_seconds, closed_at_nanos, closed_disposition
             FROM lease_session_revisions
             WHERE session_id = ?1
             ORDER BY row_version",
        )
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    let raw_revisions = statement
        .query_map([&session.id], RawSession::from_row)
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;

    if raw_revisions.is_empty() {
        return Err(StoreError::IntegrityCheckFailed);
    }

    if u64::try_from(raw_revisions.len()).ok() != Some(session.row_version) {
        return Err(StoreError::IntegrityCheckFailed);
    }

    let revisions = raw_revisions
        .into_iter()
        .enumerate()
        .map(|(i, raw_revision)| {
            let expected_version =
                u64::try_from(i + 1).map_err(|_| StoreError::IntegrityCheckFailed)?;
            if raw_revision.row_version
                != i64::try_from(expected_version).map_err(|_| StoreError::IntegrityCheckFailed)?
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
            raw_revision.validate()
        })
        .collect::<Result<Vec<_>, _>>()?;

    let first_revision = revisions.first().ok_or(StoreError::IntegrityCheckFailed)?;
    if first_revision.state != SessionState::Open
        || first_revision.reconnect_permitted
        || first_revision.digest.is_some()
        || first_revision.row_version != 1
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    for revision in &revisions {
        if revision.lease_id != session.lease_id
            || revision.service_generation != session.service_generation
            || revision.id != session.id
            || revision.created_at != session.created_at
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }

    validate_transition_rules(&revisions)?;

    let last_revision = revisions.last().ok_or(StoreError::IntegrityCheckFailed)?;
    if last_revision.id != session.id
        || last_revision.lease_id != session.lease_id
        || last_revision.service_generation != session.service_generation
        || last_revision.state != session.state
        || last_revision.digest != session.digest
        || last_revision.fencing != session.fencing
        || last_revision.row_version != session.row_version
        || last_revision.created_at != session.created_at
        || last_revision.closed_at != session.closed_at
        || last_revision.reconnect_permitted != session.reconnect_permitted
        || last_revision.closed_disposition != session.closed_disposition
    {
        return Err(StoreError::IntegrityCheckFailed);
    }

    Ok(())
}

fn validate_transition_rules(revisions: &[Session]) -> Result<(), StoreError> {
    if revisions.is_empty() {
        return Ok(());
    }

    for i in 1..revisions.len() {
        let prev = &revisions[i - 1];
        let curr = &revisions[i];

        if prev.id != curr.id
            || prev.lease_id != curr.lease_id
            || prev.service_generation != curr.service_generation
            || prev.created_at != curr.created_at
        {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if curr.row_version != prev.row_version + 1 {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if prev.state == SessionState::Closed {
            return Err(StoreError::IntegrityCheckFailed);
        }

        let valid_transition = prev.state == curr.state
            || (prev.state == SessionState::Open
                && matches!(
                    curr.state,
                    SessionState::Closing
                        | SessionState::Closed
                        | SessionState::Quarantined
                        | SessionState::RecoveryRequired
                ))
            || (prev.state == SessionState::Closing
                && matches!(
                    curr.state,
                    SessionState::Closing
                        | SessionState::Closed
                        | SessionState::Quarantined
                        | SessionState::RecoveryRequired
                ))
            || (prev.state == SessionState::Quarantined
                && matches!(
                    curr.state,
                    SessionState::Closing | SessionState::Closed | SessionState::RecoveryRequired
                ))
            || (prev.state == SessionState::RecoveryRequired
                && matches!(
                    curr.state,
                    SessionState::Closing | SessionState::Closed | SessionState::Quarantined
                ));

        if !valid_transition {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if prev.digest.is_some() && prev.digest != curr.digest {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if prev.digest.is_none() && curr.digest.is_some() && curr.state != SessionState::Open {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if curr.fencing.get() < prev.fencing.get() {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if curr.fencing != prev.fencing
            && (prev.state != SessionState::Open || curr.state != SessionState::Open)
        {
            return Err(StoreError::IntegrityCheckFailed);
        }

        if !prev.reconnect_permitted
            && curr.reconnect_permitted
            && (curr.state != SessionState::Open || curr.digest.is_none())
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }

    Ok(())
}
