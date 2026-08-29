INSERT INTO lease_processes (
    process_id, lease_id, service_generation, state, process_id_number, process_identity,
    execution_handle, worker_identity, observed_fencing_generation,
    launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
    started_at_utc, started_at_seconds, started_at_nanos,
    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
    ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
    record_format_version, execution_request_id, execution_request_digest, session_id, session_action,
    row_version, harness_digest, config_digest, protocol_digest, protocol_version,
    process_boot_identity, process_start_ticks, executable_digest, executable_device, executable_inode,
    cgroup_digest, heartbeat_at_utc, heartbeat_at_seconds, heartbeat_at_nanos, heartbeat_monotonic_nanos,
    heartbeat_service_generation, exit_class, recovery_disposition
)
SELECT
    process_id, lease_id, service_generation, state, process_id_number, process_identity,
    execution_handle, worker_identity, observed_fencing_generation,
    launch_intent_at_utc, launch_intent_at_seconds, launch_intent_at_nanos,
    started_at_utc, started_at_seconds, started_at_nanos,
    stop_requested_at_utc, stop_requested_at_seconds, stop_requested_at_nanos,
    ended_at_utc, ended_at_seconds, ended_at_nanos, exit_code,
    1, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL, NULL, NULL,
    NULL, NULL, NULL
FROM lease_processes_v3;

DROP TABLE lease_processes_v3;

CREATE INDEX lease_processes_recovery ON lease_processes(state, service_generation);
CREATE UNIQUE INDEX lease_processes_one_live ON lease_processes(lease_id) WHERE state <> 'EXITED';
CREATE INDEX lease_processes_lease_state ON lease_processes(lease_id, state);
CREATE UNIQUE INDEX lease_processes_execution_request
    ON lease_processes(execution_request_id) WHERE record_format_version = 2;
CREATE INDEX lease_processes_session_history ON lease_processes(session_id, row_version);
CREATE UNIQUE INDEX lease_processes_session_create
    ON lease_processes(session_id)
    WHERE record_format_version = 2 AND session_action = 'CREATE';

CREATE TRIGGER lease_processes_format1_legacy_transition
BEFORE UPDATE ON lease_processes
WHEN OLD.record_format_version = 1
    AND (
        NEW.record_format_version <> 1
        OR NEW.process_id <> OLD.process_id
        OR NEW.lease_id <> OLD.lease_id
        OR NEW.service_generation <> OLD.service_generation
        OR NEW.execution_handle <> OLD.execution_handle
        OR NEW.worker_identity IS NOT OLD.worker_identity
        OR NEW.process_id_number IS NOT OLD.process_id_number
        OR NEW.process_identity IS NOT OLD.process_identity
        OR NEW.observed_fencing_generation <> OLD.observed_fencing_generation
        OR NEW.launch_intent_at_utc <> OLD.launch_intent_at_utc
        OR NEW.launch_intent_at_seconds <> OLD.launch_intent_at_seconds
        OR NEW.launch_intent_at_nanos <> OLD.launch_intent_at_nanos
        OR NEW.started_at_utc IS NOT OLD.started_at_utc
        OR NEW.started_at_seconds IS NOT OLD.started_at_seconds
        OR NEW.started_at_nanos IS NOT OLD.started_at_nanos
        OR (OLD.stop_requested_at_utc IS NOT NULL AND NEW.stop_requested_at_utc IS NOT OLD.stop_requested_at_utc)
        OR (OLD.stop_requested_at_seconds IS NOT NULL AND NEW.stop_requested_at_seconds IS NOT OLD.stop_requested_at_seconds)
        OR (OLD.stop_requested_at_nanos IS NOT NULL AND NEW.stop_requested_at_nanos IS NOT OLD.stop_requested_at_nanos)
        OR (OLD.ended_at_utc IS NOT NULL AND NEW.ended_at_utc IS NOT OLD.ended_at_utc)
        OR (OLD.ended_at_seconds IS NOT NULL AND NEW.ended_at_seconds IS NOT OLD.ended_at_seconds)
        OR (OLD.ended_at_nanos IS NOT NULL AND NEW.ended_at_nanos IS NOT OLD.ended_at_nanos)
        OR (OLD.exit_code IS NOT NULL AND NEW.exit_code IS NOT OLD.exit_code)
        OR NEW.execution_request_id IS NOT NULL
        OR NEW.execution_request_digest IS NOT NULL
        OR NEW.session_id IS NOT NULL
        OR NEW.session_action IS NOT NULL
        OR NEW.row_version IS NOT NULL
        OR NEW.harness_digest IS NOT NULL
        OR NEW.config_digest IS NOT NULL
        OR NEW.protocol_digest IS NOT NULL
        OR NEW.protocol_version IS NOT NULL
        OR NEW.process_boot_identity IS NOT NULL
        OR NEW.process_start_ticks IS NOT NULL
        OR NEW.executable_digest IS NOT NULL
        OR NEW.executable_device IS NOT NULL
        OR NEW.executable_inode IS NOT NULL
        OR NEW.cgroup_digest IS NOT NULL
        OR NEW.heartbeat_at_utc IS NOT NULL
        OR NEW.heartbeat_at_seconds IS NOT NULL
        OR NEW.heartbeat_at_nanos IS NOT NULL
        OR NEW.heartbeat_monotonic_nanos IS NOT NULL
        OR NEW.heartbeat_service_generation IS NOT NULL
        OR NEW.exit_class IS NOT NULL
        OR NEW.recovery_disposition IS NOT NULL
        OR OLD.state = 'EXITED'
        OR NOT (
            NEW.state = OLD.state
            OR NEW.state IN ('STOPPING', 'EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED')
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'invalid legacy lease process transition');
END;

CREATE TRIGGER lease_processes_format2_transition_only
BEFORE UPDATE ON lease_processes
WHEN OLD.record_format_version = 2
    AND (
        NEW.record_format_version <> 2
        OR NEW.process_id <> OLD.process_id
        OR NEW.lease_id <> OLD.lease_id
        OR NEW.service_generation <> OLD.service_generation
        OR NEW.worker_identity IS NOT OLD.worker_identity
        OR NEW.execution_request_id IS NOT OLD.execution_request_id
        OR NEW.execution_request_digest IS NOT OLD.execution_request_digest
        OR NEW.session_id IS NOT OLD.session_id
        OR NEW.session_action IS NOT OLD.session_action
        OR NEW.harness_digest IS NOT OLD.harness_digest
        OR NEW.config_digest IS NOT OLD.config_digest
        OR NEW.protocol_digest IS NOT OLD.protocol_digest
        OR NEW.protocol_version IS NOT OLD.protocol_version
        OR NEW.launch_intent_at_utc <> OLD.launch_intent_at_utc
        OR NEW.launch_intent_at_seconds <> OLD.launch_intent_at_seconds
        OR NEW.launch_intent_at_nanos <> OLD.launch_intent_at_nanos
        OR NEW.row_version <> OLD.row_version + 1
        OR OLD.state = 'EXITED'
        OR NOT (
            NEW.state = OLD.state
            OR (OLD.state = 'LAUNCH_INTENT'
                AND NEW.state IN ('STARTING', 'EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
            OR (OLD.state = 'STARTING'
                AND NEW.state IN ('RUNNING', 'STOPPING', 'EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
            OR (OLD.state = 'RUNNING'
                AND NEW.state IN ('STOPPING', 'EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
            OR (OLD.state = 'STOPPING'
                AND NEW.state IN ('EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
            OR (OLD.state IN ('QUARANTINED', 'RECOVERY_REQUIRED')
                AND NEW.state IN ('STOPPING', 'EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
        )
        OR (NEW.observed_fencing_generation <> OLD.observed_fencing_generation
            AND (OLD.state <> 'RUNNING' OR NEW.state <> 'RUNNING'))
        OR (NEW.observed_fencing_generation < OLD.observed_fencing_generation)
        OR (OLD.process_id_number IS NOT NULL AND NEW.process_id_number IS NOT OLD.process_id_number)
        OR (OLD.process_boot_identity IS NOT NULL AND NEW.process_boot_identity IS NOT OLD.process_boot_identity)
        OR (OLD.process_start_ticks IS NOT NULL AND NEW.process_start_ticks IS NOT OLD.process_start_ticks)
        OR (OLD.executable_digest IS NOT NULL AND NEW.executable_digest IS NOT OLD.executable_digest)
        OR (OLD.executable_device IS NOT NULL AND NEW.executable_device IS NOT OLD.executable_device)
        OR (OLD.executable_inode IS NOT NULL AND NEW.executable_inode IS NOT OLD.executable_inode)
        OR (OLD.cgroup_digest IS NOT NULL AND NEW.cgroup_digest IS NOT OLD.cgroup_digest)
        OR (OLD.started_at_utc IS NOT NULL AND NEW.started_at_utc IS NOT OLD.started_at_utc)
        OR (OLD.started_at_seconds IS NOT NULL AND NEW.started_at_seconds IS NOT OLD.started_at_seconds)
        OR (OLD.started_at_nanos IS NOT NULL AND NEW.started_at_nanos IS NOT OLD.started_at_nanos)
        OR (OLD.stop_requested_at_utc IS NOT NULL AND NEW.stop_requested_at_utc IS NOT OLD.stop_requested_at_utc)
        OR (OLD.stop_requested_at_seconds IS NOT NULL
            AND NEW.stop_requested_at_seconds IS NOT OLD.stop_requested_at_seconds)
        OR (OLD.stop_requested_at_nanos IS NOT NULL
            AND NEW.stop_requested_at_nanos IS NOT OLD.stop_requested_at_nanos)
        OR (OLD.ended_at_utc IS NOT NULL AND NEW.ended_at_utc IS NOT OLD.ended_at_utc)
        OR (OLD.ended_at_seconds IS NOT NULL AND NEW.ended_at_seconds IS NOT OLD.ended_at_seconds)
        OR (OLD.ended_at_nanos IS NOT NULL AND NEW.ended_at_nanos IS NOT OLD.ended_at_nanos)
        OR (OLD.exit_code IS NOT NULL AND NEW.exit_code IS NOT OLD.exit_code)
        OR (OLD.exit_class IS NOT NULL AND NEW.exit_class IS NOT OLD.exit_class)
        OR (OLD.heartbeat_at_utc IS NOT NULL AND NEW.heartbeat_at_utc IS NULL)
        OR (OLD.heartbeat_at_seconds IS NOT NULL AND NEW.heartbeat_at_seconds IS NULL)
        OR (OLD.heartbeat_at_nanos IS NOT NULL AND NEW.heartbeat_at_nanos IS NULL)
        OR (OLD.heartbeat_monotonic_nanos IS NOT NULL AND NEW.heartbeat_monotonic_nanos IS NULL)
        OR (OLD.heartbeat_monotonic_nanos IS NOT NULL AND NEW.heartbeat_monotonic_nanos IS NOT NULL
            AND NEW.heartbeat_monotonic_nanos < OLD.heartbeat_monotonic_nanos)
        OR (OLD.heartbeat_service_generation IS NOT NULL AND NEW.heartbeat_service_generation IS NULL)
        OR (OLD.heartbeat_service_generation IS NOT NULL AND NEW.heartbeat_service_generation IS NOT NULL
            AND NEW.heartbeat_service_generation < OLD.heartbeat_service_generation)
        OR (OLD.recovery_disposition IS NOT NULL AND NEW.recovery_disposition IS NOT OLD.recovery_disposition
            AND NOT (
                (OLD.recovery_disposition = 'NONE'
                    AND NEW.recovery_disposition IN
                        ('VERIFIED_LIVE', 'VERIFIED_ABSENT', 'VERIFIED_TERMINATED', 'UNVERIFIABLE'))
                OR (OLD.recovery_disposition = 'UNVERIFIABLE'
                    AND NEW.recovery_disposition IN ('VERIFIED_LIVE', 'VERIFIED_ABSENT', 'VERIFIED_TERMINATED'))
                OR (OLD.recovery_disposition = 'VERIFIED_LIVE'
                    AND NEW.recovery_disposition = 'VERIFIED_TERMINATED')
                OR (OLD.recovery_disposition = 'VERIFIED_LIVE'
                    AND NEW.recovery_disposition = 'VERIFIED_ABSENT' AND NEW.state = 'EXITED')
                OR (OLD.recovery_disposition = 'VERIFIED_ABSENT'
                    AND NEW.recovery_disposition = 'VERIFIED_TERMINATED')
                OR (OLD.recovery_disposition = 'VERIFIED_TERMINATED'
                    AND NEW.recovery_disposition = 'VERIFIED_ABSENT')
            ))
    )
BEGIN
    SELECT RAISE(ABORT, 'invalid format2 lease process transition');
END;

CREATE TRIGGER lease_processes_format2_binding_insert
BEFORE INSERT ON lease_processes
WHEN NEW.record_format_version = 2
    AND (
        NOT EXISTS (
            SELECT 1 FROM lease_sessions s
            WHERE s.session_id = NEW.session_id
                AND s.lease_id = NEW.lease_id
                AND s.service_generation = NEW.service_generation
        )
        OR (NEW.session_action = 'CREATE' AND EXISTS (
            SELECT 1 FROM lease_processes p
            WHERE p.session_id = NEW.session_id AND p.record_format_version = 2
                AND p.session_action = 'CREATE' AND p.process_id <> NEW.process_id
        ))
        OR (NEW.session_action = 'RECONNECT' AND NOT EXISTS (
            SELECT 1 FROM lease_sessions s
            WHERE s.session_id = NEW.session_id AND s.state = 'OPEN' AND s.reconnect_permitted = 1
                AND s.session_binding_digest IS NOT NULL
        ))
        OR (NEW.session_action = 'RECONNECT' AND NOT EXISTS (
            SELECT 1 FROM lease_processes p
            WHERE p.session_id = NEW.session_id AND p.record_format_version = 2
                AND p.session_action = 'CREATE'
        ))
        OR (NEW.process_boot_identity IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM service_generations g
            WHERE g.service_generation = NEW.service_generation AND g.boot_identity = NEW.process_boot_identity
        ))
        OR (NEW.heartbeat_service_generation IS NOT NULL
            AND NEW.heartbeat_service_generation <> NEW.service_generation)
        OR NOT EXISTS (
            SELECT 1 FROM lease_sessions s
            WHERE s.session_id = NEW.session_id
                AND s.observed_fencing_generation = NEW.observed_fencing_generation
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'invalid format2 lease process session binding');
END;

CREATE TRIGGER lease_processes_format2_binding_update
BEFORE UPDATE ON lease_processes
WHEN NEW.record_format_version = 2
    AND (
        NOT EXISTS (
            SELECT 1 FROM lease_sessions s
            WHERE s.session_id = NEW.session_id
                AND s.lease_id = NEW.lease_id
                AND s.service_generation = NEW.service_generation
        )
        OR (NEW.process_boot_identity IS NOT NULL AND NOT EXISTS (
            SELECT 1 FROM service_generations g
            WHERE g.service_generation = NEW.service_generation AND g.boot_identity = NEW.process_boot_identity
        ))
        OR (NEW.heartbeat_service_generation IS NOT NULL
            AND NEW.heartbeat_service_generation <> NEW.service_generation)
        OR NOT EXISTS (
            SELECT 1 FROM lease_sessions s
            WHERE s.session_id = NEW.session_id
                AND s.observed_fencing_generation = NEW.observed_fencing_generation
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'invalid format2 lease process session binding');
END;

CREATE TRIGGER service_generations_boot_identity_insert_validation
BEFORE INSERT ON service_generations
WHEN NOT (
    NEW.boot_identity IS NOT NULL
    AND length(NEW.boot_identity) = 41
    AND substr(NEW.boot_identity, 1, 5) = 'boot:'
    AND substr(NEW.boot_identity, 6) GLOB
        '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
        || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
        || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
        || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
    AND replace(substr(NEW.boot_identity, 6), '-', '')
        <> '00000000000000000000000000000000'
)
BEGIN
    SELECT RAISE(ABORT, 'boot_identity must be canonical lowercase boot:<8-4-4-4-12 hex UUID> with nonzero UUID');
END;

CREATE TRIGGER service_generations_boot_identity_update_immutable
BEFORE UPDATE ON service_generations
WHEN NEW.boot_identity IS NOT OLD.boot_identity
BEGIN
    SELECT RAISE(ABORT, 'boot_identity cannot be changed');
END;

CREATE TRIGGER service_generations_boot_identity_ready_validation
BEFORE UPDATE ON service_generations
WHEN NEW.start_outcome = 'READY'
    AND NOT (
        NEW.boot_identity IS NOT NULL
        AND length(NEW.boot_identity) = 41
        AND substr(NEW.boot_identity, 1, 5) = 'boot:'
        AND substr(NEW.boot_identity, 6) GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
        AND replace(substr(NEW.boot_identity, 6), '-', '')
            <> '00000000000000000000000000000000'
    )
BEGIN
    SELECT RAISE(ABORT, 'boot_identity must be canonical lowercase boot:<8-4-4-4-12 hex UUID> with nonzero UUID when start_outcome is READY');
END;

CREATE TABLE process_event_details (
    audit_event_id TEXT PRIMARY KEY
        REFERENCES audit_events(audit_event_id) ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    lease_id TEXT NOT NULL REFERENCES leases(lease_id) ON DELETE RESTRICT,
    process_id TEXT NOT NULL REFERENCES lease_processes(process_id) ON DELETE RESTRICT,
    record_format_version INTEGER NOT NULL CHECK (record_format_version IN (1, 2)),
    session_id TEXT REFERENCES lease_sessions(session_id) ON DELETE RESTRICT,
    execution_request_id TEXT,
    process_row_version INTEGER CHECK (process_row_version IS NULL OR process_row_version > 0),
    session_row_version INTEGER CHECK (session_row_version IS NULL OR session_row_version > 0),
    exit_class TEXT CHECK (exit_class IS NULL OR exit_class IN (
        'NEVER_STARTED', 'LAUNCH_FAILED', 'GRACEFUL', 'TERMINATED', 'KILLED', 'LOST', 'WORKER_FAILED'
    )),
    CHECK (
        record_format_version = 1
        OR (
            session_id IS NOT NULL
            AND execution_request_id IS NOT NULL
            AND process_row_version IS NOT NULL
            AND session_row_version IS NOT NULL
        )
    ),
    CHECK (
        record_format_version = 2
        OR (
            session_id IS NULL
            AND execution_request_id IS NULL
            AND process_row_version IS NULL
            AND session_row_version IS NULL
        )
    ),
    FOREIGN KEY (process_id, process_row_version)
        REFERENCES lease_process_revisions(process_id, row_version)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (session_id, session_row_version)
        REFERENCES lease_session_revisions(session_id, row_version)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE INDEX process_event_details_process
    ON process_event_details(process_id, lease_id, record_format_version);
CREATE INDEX process_event_details_session
    ON process_event_details(session_id) WHERE record_format_version = 2;

CREATE TRIGGER process_event_details_format_insert
BEFORE INSERT ON process_event_details
WHEN (
    NOT EXISTS (
        SELECT 1 FROM lease_processes p
        WHERE p.process_id = NEW.process_id
            AND p.lease_id = NEW.lease_id
            AND p.record_format_version = NEW.record_format_version
    )
    OR (NEW.record_format_version = 2 AND (
        NOT EXISTS (
            SELECT 1 FROM lease_processes p
            WHERE p.process_id = NEW.process_id
                AND p.row_version = NEW.process_row_version
                AND p.lease_id = NEW.lease_id
                AND p.session_id = NEW.session_id
                AND p.execution_request_id = NEW.execution_request_id
        )
        OR NOT EXISTS (
            SELECT 1 FROM lease_sessions s
            WHERE s.session_id = NEW.session_id
                AND s.row_version = NEW.session_row_version
                AND s.lease_id = NEW.lease_id
        )
        OR NOT EXISTS (
            SELECT 1 FROM lease_processes p
            INNER JOIN lease_sessions s ON s.session_id = p.session_id
                AND s.row_version = NEW.session_row_version
                AND s.observed_fencing_generation = p.observed_fencing_generation
            WHERE p.process_id = NEW.process_id
                AND p.row_version = NEW.process_row_version
                AND p.lease_id = NEW.lease_id
                AND p.service_generation = s.service_generation
        )
        OR NOT EXISTS (
            SELECT 1 FROM lease_process_revisions pr
            WHERE pr.process_id = NEW.process_id
                AND pr.row_version = NEW.process_row_version
                AND pr.lease_id = NEW.lease_id
                AND pr.session_id = NEW.session_id
                AND pr.execution_request_id = NEW.execution_request_id
                AND ((pr.exit_class IS NULL AND NEW.exit_class IS NULL) OR (pr.exit_class = NEW.exit_class))
        )
        OR NOT EXISTS (
            SELECT 1 FROM lease_session_revisions sr
            WHERE sr.session_id = NEW.session_id
                AND sr.row_version = NEW.session_row_version
                AND sr.lease_id = NEW.lease_id
        )
        OR NOT EXISTS (
            SELECT 1 FROM lease_process_revisions pr
            INNER JOIN lease_session_revisions sr ON sr.session_id = pr.session_id
                AND sr.row_version = pr.session_row_version
            WHERE pr.process_id = NEW.process_id
                AND pr.row_version = NEW.process_row_version
                AND sr.session_id = NEW.session_id
                AND sr.row_version = NEW.session_row_version
                AND sr.observed_fencing_generation = pr.observed_fencing_generation
                AND sr.service_generation = pr.service_generation
        )
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'invalid process event detail');
END;

CREATE TRIGGER process_event_details_immutable
BEFORE UPDATE ON process_event_details
BEGIN
    SELECT RAISE(ABORT, 'process_event_details cannot be updated');
END;

CREATE TRIGGER audit_events_process_detail_required
BEFORE INSERT ON audit_events
WHEN NEW.event_type IN ('process.launch-intent', 'process.started', 'process.exited')
    AND (
        NOT EXISTS (
            SELECT 1 FROM process_event_details d
            WHERE d.audit_event_id = NEW.audit_event_id
        )
        OR NEW.lease_id IS NULL
        OR NOT EXISTS (
            SELECT 1 FROM process_event_details d
            WHERE d.audit_event_id = NEW.audit_event_id
                AND d.lease_id = NEW.lease_id
        )
    )
BEGIN
    SELECT RAISE(ABORT, 'process event detail not found or lease_id mismatch');
END;

CREATE TRIGGER audit_events_process_fencing_validation
BEFORE INSERT ON audit_events
WHEN NEW.event_type IN ('process.launch-intent', 'process.started', 'process.exited')
    AND NOT EXISTS (
        SELECT 1 FROM process_event_details d
        WHERE d.audit_event_id = NEW.audit_event_id
            AND (
                (d.record_format_version = 1 AND EXISTS (
                    SELECT 1 FROM lease_processes p
                    WHERE p.process_id = d.process_id
                        AND p.observed_fencing_generation = NEW.fencing_generation
                ))
                OR (d.record_format_version = 2 AND EXISTS (
                    SELECT 1 FROM lease_process_revisions pr
                    WHERE pr.process_id = d.process_id
                        AND pr.row_version = d.process_row_version
                        AND pr.observed_fencing_generation = NEW.fencing_generation
                ))
            )
    )
BEGIN
    SELECT RAISE(ABORT, 'process fencing_generation mismatch');
END;

CREATE TRIGGER audit_events_process_binding_validation
BEFORE INSERT ON audit_events
WHEN NEW.event_type IN ('process.launch-intent', 'process.started', 'process.exited')
    AND NOT EXISTS (
        SELECT 1 FROM process_event_details d
        WHERE d.audit_event_id = NEW.audit_event_id
            AND (
                (d.record_format_version = 1 AND EXISTS (
                    SELECT 1 FROM lease_processes p
                    WHERE p.process_id = d.process_id
                        AND p.lease_id = d.lease_id
                        AND p.record_format_version = 1
                ))
                OR (d.record_format_version = 2 AND EXISTS (
                    SELECT 1 FROM lease_process_revisions pr
                    INNER JOIN lease_session_revisions sr ON sr.session_id = pr.session_id
                        AND sr.row_version = pr.session_row_version
                    WHERE pr.process_id = d.process_id
                        AND pr.row_version = d.process_row_version
                        AND pr.lease_id = d.lease_id
                        AND pr.session_id = d.session_id
                        AND pr.execution_request_id = d.execution_request_id
                        AND sr.session_id = d.session_id
                        AND sr.row_version = d.session_row_version
                        AND sr.lease_id = d.lease_id
                        AND pr.service_generation = sr.service_generation
                        AND pr.observed_fencing_generation = sr.observed_fencing_generation
                        AND pr.lease_id = NEW.lease_id
                        AND pr.observed_fencing_generation = NEW.fencing_generation
                        AND ((pr.exit_class IS NULL AND d.exit_class IS NULL) OR (pr.exit_class = d.exit_class))
                        AND (
                            (NEW.event_type = 'process.launch-intent' AND pr.state = 'LAUNCH_INTENT')
                            OR (NEW.event_type = 'process.started' AND pr.state = 'RUNNING')
                            OR (NEW.event_type = 'process.exited' AND pr.state = 'EXITED')
                        )
                ))
            )
    )
BEGIN
    SELECT RAISE(ABORT, 'process event detail binding not current');
END;

CREATE TRIGGER audit_events_process_exited_closed_required
BEFORE INSERT ON audit_events
WHEN NEW.event_type = 'process.exited'
    AND NOT EXISTS (
        SELECT 1 FROM process_event_details d
        WHERE d.audit_event_id = NEW.audit_event_id
            AND d.exit_class IS NOT NULL
    )
BEGIN
    SELECT RAISE(ABORT, 'process.exited requires exit_class');
END;

CREATE TRIGGER audit_events_process_launch_start_closed_null
BEFORE INSERT ON audit_events
WHEN NEW.event_type IN ('process.launch-intent', 'process.started')
    AND EXISTS (
        SELECT 1 FROM process_event_details d
        WHERE d.audit_event_id = NEW.audit_event_id
            AND d.exit_class IS NOT NULL
    )
BEGIN
    SELECT RAISE(ABORT, 'process launch/start requires null exit_class');
END;

CREATE TRIGGER audit_events_non_process_detail_rejection
BEFORE INSERT ON audit_events
WHEN NEW.event_type NOT IN ('process.launch-intent', 'process.started', 'process.exited')
    AND EXISTS (
        SELECT 1 FROM process_event_details d
        WHERE d.audit_event_id = NEW.audit_event_id
    )
BEGIN
    SELECT RAISE(ABORT, 'process_event_detail not allowed for non-process event type');
END;
