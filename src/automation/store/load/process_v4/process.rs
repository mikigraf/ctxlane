use super::super::super::{
    StoreError,
    load_parse::{
        OptionalRawTimestamp, RawTimestamp, optional_timestamp, parse_fencing, parse_generation,
        parse_u128, required_timestamp,
    },
    service_start::ServiceStartEvidence,
};
use crate::automation::contracts::{
    ExecutionHandle, FencingGeneration, LeaseId, Sha256Digest, UtcTimestamp, WorkerIdentity,
};
use crate::automation::lease::ServiceClockGeneration;
use rusqlite::{OptionalExtension, Row, Transaction};

#[path = "process/revisions.rs"]
mod revisions;
pub(super) fn validate(transaction: &Transaction<'_>) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare("SELECT process_id FROM lease_processes ORDER BY process_id")
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let process_ids = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);
    for process_id in process_ids {
        validate_process(transaction, &process_id)?;
    }
    Ok(())
}
fn validate_process(transaction: &Transaction<'_>, process_id: &str) -> Result<(), StoreError> {
    validate_process_id_format(process_id)?;
    let raw_process = transaction
        .query_row(
            "SELECT
                process_id, lease_id, service_generation, state, process_id_number,
                process_identity, execution_handle, worker_identity, observed_fencing_generation,
                launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
                started_at_utc, started_at_seconds, started_at_nanos,
                stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
                ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
                record_format_version, execution_request_id, execution_request_digest,
                session_id, session_action, row_version, harness_digest, config_digest,
                protocol_digest, protocol_version, process_boot_identity, process_start_ticks,
                executable_digest, executable_device, executable_inode, cgroup_digest,
                heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos,
                heartbeat_monotonic_nanos, heartbeat_service_generation, exit_class,
                recovery_disposition
             FROM lease_processes WHERE process_id = ?1",
            [process_id],
            RawProcess::from_row,
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let format_version = raw_process.record_format_version;
    if format_version == 1 {
        validate_v1_process(transaction, &raw_process)?;
    } else if format_version == 2 {
        let process = raw_process.validate()?;
        validate_v2_process(transaction, &process)?;
    } else {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}
fn validate_process_id_format(process_id: &str) -> Result<(), StoreError> {
    if process_id.len() != 34 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if !process_id.starts_with("process_") {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let body = &process_id[8..];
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
fn validate_v1_process(transaction: &Transaction<'_>, raw: &RawProcess) -> Result<(), StoreError> {
    let mut statement = transaction
        .prepare("SELECT COUNT(*) FROM lease_process_revisions WHERE process_id = ?1")
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let revision_count: i64 = statement
        .query_row([&raw.process_id], |row| row.get(0))
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    drop(statement);
    if revision_count != 0 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}
fn validate_v2_process(transaction: &Transaction<'_>, process: &Process) -> Result<(), StoreError> {
    validate_process_to_lease_join(transaction, process)?;
    validate_process_to_session_join(transaction, process)?;
    validate_process_heartbeat(process)?;
    validate_process_state_semantics(process)?;
    validate_birth_evidence_for_state(process)?;
    validate_birth_evidence_against_generation(transaction, process)?;
    validate_session_action(transaction, process)?;
    revisions::validate(transaction, process)?;
    Ok(())
}
struct RawProcess {
    process_id: String,
    lease_id: String,
    service_generation: i64,
    state: String,
    process_id_number: Option<i64>,
    process_identity: Option<String>,
    execution_handle: String,
    worker_identity: Option<String>,
    observed_fencing_generation: i64,
    launch_intent_at: RawTimestamp,
    started_at: OptionalRawTimestamp,
    stop_requested_at: OptionalRawTimestamp,
    ended_at: OptionalRawTimestamp,
    exit_code: Option<i64>,
    record_format_version: i64,
    execution_request_id: Option<String>,
    execution_request_digest: Option<String>,
    session_id: Option<String>,
    session_action: Option<String>,
    row_version: Option<i64>,
    harness_digest: Option<String>,
    config_digest: Option<String>,
    protocol_digest: Option<String>,
    protocol_version: Option<String>,
    process_boot_identity: Option<String>,
    process_start_ticks: Option<i64>,
    executable_digest: Option<String>,
    executable_device: Option<i64>,
    executable_inode: Option<i64>,
    cgroup_digest: Option<String>,
    heartbeat_at: OptionalRawTimestamp,
    heartbeat_monotonic_nanos: Option<Vec<u8>>,
    heartbeat_service_generation: Option<i64>,
    exit_class: Option<String>,
    recovery_disposition: Option<String>,
}
impl RawProcess {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            process_id: row.get(0)?,
            lease_id: row.get(1)?,
            service_generation: row.get(2)?,
            state: row.get(3)?,
            process_id_number: row.get(4)?,
            process_identity: row.get(5)?,
            execution_handle: row.get(6)?,
            worker_identity: row.get(7)?,
            observed_fencing_generation: row.get(8)?,
            launch_intent_at: required_timestamp(row, 9)?,
            started_at: optional_timestamp(row, 12)?,
            stop_requested_at: optional_timestamp(row, 15)?,
            ended_at: optional_timestamp(row, 18)?,
            exit_code: row.get(21)?,
            record_format_version: row.get(22)?,
            execution_request_id: row.get(23)?,
            execution_request_digest: row.get(24)?,
            session_id: row.get(25)?,
            session_action: row.get(26)?,
            row_version: row.get(27)?,
            harness_digest: row.get(28)?,
            config_digest: row.get(29)?,
            protocol_digest: row.get(30)?,
            protocol_version: row.get(31)?,
            process_boot_identity: row.get(32)?,
            process_start_ticks: row.get(33)?,
            executable_digest: row.get(34)?,
            executable_device: row.get(35)?,
            executable_inode: row.get(36)?,
            cgroup_digest: row.get(37)?,
            heartbeat_at: optional_timestamp(row, 38)?,
            heartbeat_monotonic_nanos: row.get(41)?,
            heartbeat_service_generation: row.get(42)?,
            exit_class: row.get(43)?,
            recovery_disposition: row.get(44)?,
        })
    }
    fn validate(self) -> Result<Process, StoreError> {
        if self.process_identity.is_some() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let lease_id =
            LeaseId::parse(self.lease_id.clone()).map_err(|_| StoreError::IntegrityCheckFailed)?;
        let service_generation = parse_generation(self.service_generation)?;
        let state = parse_process_state(&self.state)?;
        let execution_handle = ExecutionHandle::parse(self.execution_handle.clone())
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let worker_identity = self
            .worker_identity
            .map(|w| w.parse::<WorkerIdentity>())
            .transpose()
            .map_err(|_| StoreError::IntegrityCheckFailed)?
            .map(|wi| wi.to_string());
        let fencing = parse_fencing(Some(self.observed_fencing_generation))?;
        let launch_intent_at = self.launch_intent_at.validate()?;
        let started_at = self.started_at.validate()?;
        let stop_requested_at = self.stop_requested_at.validate()?;
        let ended_at = self.ended_at.validate()?;
        let execution_request_id = self
            .execution_request_id
            .ok_or(StoreError::IntegrityCheckFailed)?;
        if execution_request_id.is_empty() || execution_request_id.len() > 128 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let execution_request_digest = self
            .execution_request_digest
            .ok_or(StoreError::IntegrityCheckFailed)?
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let session_id = self.session_id.ok_or(StoreError::IntegrityCheckFailed)?;
        let session_action = parse_session_action(
            self.session_action
                .as_ref()
                .ok_or(StoreError::IntegrityCheckFailed)?,
        )?;
        let row_version = u64::try_from(self.row_version.ok_or(StoreError::IntegrityCheckFailed)?)
            .ok()
            .filter(|v| *v > 0)
            .ok_or(StoreError::IntegrityCheckFailed)?;
        let harness_digest = self
            .harness_digest
            .ok_or(StoreError::IntegrityCheckFailed)?
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let config_digest = self
            .config_digest
            .ok_or(StoreError::IntegrityCheckFailed)?
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let protocol_digest = self
            .protocol_digest
            .ok_or(StoreError::IntegrityCheckFailed)?
            .parse::<Sha256Digest>()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        let protocol_version = self
            .protocol_version
            .ok_or(StoreError::IntegrityCheckFailed)?;
        if protocol_version.is_empty() || protocol_version.len() > 64 {
            return Err(StoreError::IntegrityCheckFailed);
        }
        for byte in protocol_version.bytes() {
            if !(0x20..=0x7E).contains(&byte) {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        let birth_evidence = validate_birth_evidence_bundle(
            self.process_id_number,
            self.process_boot_identity.as_ref(),
            self.process_start_ticks,
            self.executable_digest.as_ref(),
            self.executable_device,
            self.executable_inode,
            self.cgroup_digest.as_ref(),
        )?;
        let heartbeat = validate_heartbeat_bundle(
            self.heartbeat_at,
            self.heartbeat_monotonic_nanos.as_ref(),
            self.heartbeat_service_generation,
        )?;
        let exit_class = self
            .exit_class
            .as_ref()
            .map(|ec| parse_exit_class(ec))
            .transpose()?;
        let recovery_disposition = parse_recovery_disposition(
            self.recovery_disposition
                .as_ref()
                .ok_or(StoreError::IntegrityCheckFailed)?,
        )?;
        Ok(Process {
            id: self.process_id,
            lease_id,
            service_generation,
            state,
            execution_handle,
            worker_identity,
            fencing,
            launch_intent_at,
            started_at,
            stop_requested_at,
            ended_at,
            exit_code: self.exit_code,
            execution_request_id,
            execution_request_digest,
            session_id,
            session_action,
            row_version,
            harness_digest,
            config_digest,
            protocol_digest,
            protocol_version,
            birth_evidence,
            heartbeat,
            exit_class,
            recovery_disposition,
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessState {
    LaunchIntent,
    Starting,
    Running,
    Stopping,
    Exited,
    Quarantined,
    RecoveryRequired,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionAction {
    Create,
    Reconnect,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitClass {
    NeverStarted,
    LaunchFailed,
    Graceful,
    Terminated,
    Killed,
    Lost,
    WorkerFailed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryDisposition {
    None,
    VerifiedLive,
    VerifiedAbsent,
    VerifiedTerminated,
    Unverifiable,
}
#[derive(PartialEq, Eq)]
struct ProcessBirthEvidence {
    pid: i64,
    boot_identity: String,
    start_ticks: u64,
    executable_digest: Sha256Digest,
    executable_device: u64,
    executable_inode: u64,
    cgroup_digest: Sha256Digest,
}
#[derive(PartialEq, Eq)]
struct ProcessHeartbeat {
    at: UtcTimestamp,
    monotonic_nanos: u128,
    service_generation: ServiceClockGeneration,
}
#[derive(PartialEq, Eq)]
struct Process {
    id: String,
    lease_id: LeaseId,
    service_generation: ServiceClockGeneration,
    state: ProcessState,
    execution_handle: ExecutionHandle,
    worker_identity: Option<String>,
    fencing: FencingGeneration,
    launch_intent_at: UtcTimestamp,
    started_at: Option<UtcTimestamp>,
    stop_requested_at: Option<UtcTimestamp>,
    ended_at: Option<UtcTimestamp>,
    exit_code: Option<i64>,
    execution_request_id: String,
    execution_request_digest: Sha256Digest,
    session_id: String,
    session_action: SessionAction,
    row_version: u64,
    harness_digest: Sha256Digest,
    config_digest: Sha256Digest,
    protocol_digest: Sha256Digest,
    protocol_version: String,
    birth_evidence: Option<ProcessBirthEvidence>,
    heartbeat: Option<ProcessHeartbeat>,
    exit_class: Option<ExitClass>,
    recovery_disposition: RecoveryDisposition,
}
fn parse_process_state(value: &str) -> Result<ProcessState, StoreError> {
    Ok(match value {
        "LAUNCH_INTENT" => ProcessState::LaunchIntent,
        "STARTING" => ProcessState::Starting,
        "RUNNING" => ProcessState::Running,
        "STOPPING" => ProcessState::Stopping,
        "EXITED" => ProcessState::Exited,
        "QUARANTINED" => ProcessState::Quarantined,
        "RECOVERY_REQUIRED" => ProcessState::RecoveryRequired,
        _ => return Err(StoreError::IntegrityCheckFailed),
    })
}
fn parse_session_action(value: &str) -> Result<SessionAction, StoreError> {
    Ok(match value {
        "CREATE" => SessionAction::Create,
        "RECONNECT" => SessionAction::Reconnect,
        _ => Err(StoreError::IntegrityCheckFailed)?,
    })
}
fn parse_exit_class(value: &str) -> Result<ExitClass, StoreError> {
    Ok(match value {
        "NEVER_STARTED" => ExitClass::NeverStarted,
        "LAUNCH_FAILED" => ExitClass::LaunchFailed,
        "GRACEFUL" => ExitClass::Graceful,
        "TERMINATED" => ExitClass::Terminated,
        "KILLED" => ExitClass::Killed,
        "LOST" => ExitClass::Lost,
        "WORKER_FAILED" => ExitClass::WorkerFailed,
        _ => return Err(StoreError::IntegrityCheckFailed),
    })
}
fn parse_recovery_disposition(value: &str) -> Result<RecoveryDisposition, StoreError> {
    Ok(match value {
        "NONE" => RecoveryDisposition::None,
        "VERIFIED_LIVE" => RecoveryDisposition::VerifiedLive,
        "VERIFIED_ABSENT" => RecoveryDisposition::VerifiedAbsent,
        "VERIFIED_TERMINATED" => RecoveryDisposition::VerifiedTerminated,
        "UNVERIFIABLE" => RecoveryDisposition::Unverifiable,
        _ => return Err(StoreError::IntegrityCheckFailed),
    })
}
fn validate_process_to_lease_join(
    transaction: &Transaction<'_>,
    process: &Process,
) -> Result<(), StoreError> {
    let lease_id_str = process.lease_id.to_string();
    let exec_handle_str = process.execution_handle.to_string();
    let result = transaction
        .query_row(
            "SELECT l.execution_handle, l.service_generation, l.fencing_generation
             FROM leases l
             WHERE l.lease_id = ?1",
            [&lease_id_str],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let (lease_exec_handle, lease_gen, lease_fence_opt) =
        result.ok_or(StoreError::IntegrityCheckFailed)?;
    if lease_exec_handle != exec_handle_str {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let lease_gen_parsed = parse_generation(lease_gen)?;
    if lease_gen_parsed != process.service_generation {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let lease_fence = parse_fencing(lease_fence_opt)?;
    if process.state == ProcessState::Exited {
        if process.fencing.get() > lease_fence.get() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else if process.fencing.get() != lease_fence.get() {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}
fn validate_process_to_session_join(
    transaction: &Transaction<'_>,
    process: &Process,
) -> Result<(), StoreError> {
    let session_id_str = &process.session_id;
    let lease_id_str = process.lease_id.to_string();
    let result = transaction
        .query_row(
            "SELECT s.lease_id, s.service_generation, s.observed_fencing_generation, l.fencing_generation
             FROM lease_sessions s
             JOIN leases l ON l.lease_id = s.lease_id
             WHERE s.session_id = ?1",
            [session_id_str],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            },
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let (session_lease_id, session_gen, observed_fence, lease_fence_opt) =
        result.ok_or(StoreError::IntegrityCheckFailed)?;
    if session_lease_id != lease_id_str {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let session_gen_parsed = parse_generation(session_gen)?;
    if session_gen_parsed != process.service_generation {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let session_fence = parse_fencing(Some(observed_fence))?;
    let lease_fence = parse_fencing(lease_fence_opt)?;
    if process.state == ProcessState::Exited {
        if process.fencing.get() > lease_fence.get() || process.fencing.get() > session_fence.get()
        {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let exact_session_exists = transaction
            .query_row(
                "SELECT 1 FROM lease_session_revisions
                 WHERE session_id = ?1 AND observed_fencing_generation = ?2",
                rusqlite::params![
                    session_id_str,
                    i64::try_from(process.fencing.get())
                        .map_err(|_| StoreError::IntegrityCheckFailed)?
                ],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if exact_session_exists.is_none() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else if session_fence.get() != process.fencing.get()
        || lease_fence.get() != process.fencing.get()
    {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}
fn validate_birth_evidence_bundle(
    pid: Option<i64>,
    boot: Option<&String>,
    ticks: Option<i64>,
    exe_d: Option<&String>,
    exe_dev: Option<i64>,
    exe_ino: Option<i64>,
    cg: Option<&String>,
) -> Result<Option<ProcessBirthEvidence>, StoreError> {
    let all = [
        pid.is_some(),
        boot.is_some(),
        ticks.is_some(),
        exe_d.is_some(),
        exe_dev.is_some(),
        exe_ino.is_some(),
        cg.is_some(),
    ];
    if all.iter().filter(|&&x| x).count() == 0 {
        return Ok(None);
    }
    if all.iter().filter(|&&x| x).count() != 7 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    if pid.is_some_and(|p| p <= 0) {
        return Err(StoreError::IntegrityCheckFailed);
    }
    let boot_s = boot.as_ref().ok_or(StoreError::IntegrityCheckFailed)?;
    if !boot_s.starts_with("boot:") || boot_s.len() != 41 {
        return Err(StoreError::IntegrityCheckFailed);
    }
    ServiceStartEvidence::new(&boot_s[5..]).map_err(|_| StoreError::IntegrityCheckFailed)?;
    let ticks_u = u64::try_from(ticks.ok_or(StoreError::IntegrityCheckFailed)?)
        .ok()
        .filter(|&v| v > 0)
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let exe_digest = exe_d
        .as_ref()
        .ok_or(StoreError::IntegrityCheckFailed)?
        .parse::<Sha256Digest>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let exe_device = u64::try_from(exe_dev.ok_or(StoreError::IntegrityCheckFailed)?)
        .ok()
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let exe_inode = u64::try_from(exe_ino.ok_or(StoreError::IntegrityCheckFailed)?)
        .ok()
        .ok_or(StoreError::IntegrityCheckFailed)?;
    let cg_digest = cg
        .as_ref()
        .ok_or(StoreError::IntegrityCheckFailed)?
        .parse::<Sha256Digest>()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    Ok(Some(ProcessBirthEvidence {
        pid: pid.ok_or(StoreError::IntegrityCheckFailed)?,
        boot_identity: (*boot_s).clone(),
        start_ticks: ticks_u,
        executable_digest: exe_digest,
        executable_device: exe_device,
        executable_inode: exe_inode,
        cgroup_digest: cg_digest,
    }))
}
fn validate_birth_evidence_for_state(process: &Process) -> Result<(), StoreError> {
    let has_birth = process.birth_evidence.is_some();
    match process.state {
        ProcessState::LaunchIntent => {
            if has_birth {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        ProcessState::Starting | ProcessState::Running | ProcessState::Stopping => {
            if !has_birth {
                return Err(StoreError::IntegrityCheckFailed);
            }
        }
        ProcessState::Quarantined | ProcessState::RecoveryRequired => {}
        ProcessState::Exited => match process.exit_class {
            Some(ExitClass::NeverStarted | ExitClass::LaunchFailed) => {
                if has_birth {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            }
            _ => {
                if !has_birth {
                    return Err(StoreError::IntegrityCheckFailed);
                }
            }
        },
    }
    Ok(())
}
fn validate_birth_evidence_against_generation(
    transaction: &Transaction<'_>,
    process: &Process,
) -> Result<(), StoreError> {
    let gen_i64 = i64::try_from(process.service_generation.get())
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let result = transaction
        .query_row(
            "SELECT g.boot_identity FROM service_generations g
             WHERE g.service_generation = ?1 AND g.start_outcome = 'READY' AND g.boot_identity IS NOT NULL",
            [gen_i64],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|_| StoreError::IntegrityCheckFailed)?;
    let generation_boot = result.ok_or(StoreError::IntegrityCheckFailed)?;
    if let Some(birth) = &process.birth_evidence
        && birth.boot_identity != generation_boot
    {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}
fn validate_heartbeat_bundle(
    hb_at: OptionalRawTimestamp,
    hb_mono: Option<&Vec<u8>>,
    hb_gen: Option<i64>,
) -> Result<Option<ProcessHeartbeat>, StoreError> {
    let ts_present = hb_at.any_present();
    let mono_present = hb_mono.is_some();
    let gen_present = hb_gen.is_some();
    match (ts_present, mono_present, gen_present) {
        (false, false, false) => Ok(None),
        (true, true, true) => {
            let at = hb_at.validate()?.ok_or(StoreError::IntegrityCheckFailed)?;
            Ok(Some(ProcessHeartbeat {
                at,
                monotonic_nanos: parse_u128(
                    hb_mono.as_ref().ok_or(StoreError::IntegrityCheckFailed)?,
                )?,
                service_generation: parse_generation(
                    hb_gen.ok_or(StoreError::IntegrityCheckFailed)?,
                )?,
            }))
        }
        _ => Err(StoreError::IntegrityCheckFailed),
    }
}
fn validate_process_heartbeat(process: &Process) -> Result<(), StoreError> {
    if let Some(hb) = &process.heartbeat
        && hb.service_generation != process.service_generation
    {
        return Err(StoreError::IntegrityCheckFailed);
    }
    Ok(())
}
fn validate_process_state_semantics(process: &Process) -> Result<(), StoreError> {
    if process.state == ProcessState::Exited {
        if process.exit_class.is_none() || process.ended_at.is_none() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        let prestart = matches!(
            process.exit_class,
            Some(ExitClass::NeverStarted | ExitClass::LaunchFailed)
        );
        if prestart && process.started_at.is_some() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        if !matches!(
            process.recovery_disposition,
            RecoveryDisposition::None
                | RecoveryDisposition::VerifiedAbsent
                | RecoveryDisposition::VerifiedTerminated
        ) {
            return Err(StoreError::IntegrityCheckFailed);
        }
    } else {
        if process.exit_class.is_some() || process.ended_at.is_some() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        if process.exit_code.is_some() {
            return Err(StoreError::IntegrityCheckFailed);
        }
        if process.state == ProcessState::Stopping {
            if process.stop_requested_at.is_none() {
                return Err(StoreError::IntegrityCheckFailed);
            }
            if !matches!(
                process.recovery_disposition,
                RecoveryDisposition::None | RecoveryDisposition::VerifiedLive
            ) {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if process.state == ProcessState::Running {
            if process.started_at.is_none()
                || process.recovery_disposition != RecoveryDisposition::None
            {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if matches!(
            process.state,
            ProcessState::Starting | ProcessState::LaunchIntent
        ) {
            if process.recovery_disposition != RecoveryDisposition::None {
                return Err(StoreError::IntegrityCheckFailed);
            }
        } else if matches!(
            process.state,
            ProcessState::Quarantined | ProcessState::RecoveryRequired
        ) && !matches!(
            process.recovery_disposition,
            RecoveryDisposition::None | RecoveryDisposition::Unverifiable
        ) {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    Ok(())
}
fn validate_session_action(
    transaction: &Transaction<'_>,
    process: &Process,
) -> Result<(), StoreError> {
    if process.session_action == SessionAction::Reconnect {
        let session_id_str = &process.session_id;
        let has_create = transaction
            .query_row(
                "SELECT 1 FROM lease_processes p
                 WHERE p.session_id = ?1 AND p.session_action = 'CREATE' AND p.record_format_version = 2",
                [session_id_str],
                |_| Ok(()),
            )
            .optional()
            .map_err(|_| StoreError::IntegrityCheckFailed)?;
        if has_create.is_none() {
            return Err(StoreError::IntegrityCheckFailed);
        }
    }
    Ok(())
}
