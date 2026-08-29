CREATE TABLE lease_session_revisions (
    session_id TEXT NOT NULL CHECK (
        length(session_id) = 34 AND substr(session_id, 1, 8) = 'session_'
        AND substr(session_id, 9, 1) BETWEEN '0' AND '7'
        AND substr(session_id, 9) NOT GLOB '*[^0123456789ABCDEFGHJKMNPQRSTVWXYZ]*'
    ),
    lease_id TEXT NOT NULL,
    service_generation INTEGER NOT NULL
        REFERENCES service_generations(service_generation) ON DELETE RESTRICT,
    state TEXT NOT NULL CHECK (state IN ('OPEN', 'CLOSING', 'CLOSED', 'QUARANTINED', 'RECOVERY_REQUIRED')),
    reconnect_permitted INTEGER NOT NULL CHECK (reconnect_permitted IN (0, 1)),
    session_binding_digest TEXT CHECK (
        session_binding_digest IS NULL OR (length(session_binding_digest) = 71
            AND substr(session_binding_digest, 1, 7) = 'sha256:'
            AND substr(session_binding_digest, 8) NOT GLOB '*[^0123456789abcdef]*')
    ),
    observed_fencing_generation INTEGER NOT NULL
        CHECK (observed_fencing_generation BETWEEN 1 AND 9007199254740991),
    row_version INTEGER NOT NULL CHECK (row_version > 0),
    created_at_utc TEXT NOT NULL
        CHECK (length(created_at_utc) BETWEEN 20 AND 30 AND substr(created_at_utc, -1) = 'Z'),
    created_at_seconds INTEGER NOT NULL,
    created_at_nanos INTEGER NOT NULL CHECK (created_at_nanos BETWEEN 0 AND 999999999),
    closed_at_utc TEXT
        CHECK (closed_at_utc IS NULL OR (length(closed_at_utc) BETWEEN 20 AND 30
            AND substr(closed_at_utc, -1) = 'Z')),
    closed_at_seconds INTEGER,
    closed_at_nanos INTEGER CHECK (closed_at_nanos IS NULL OR closed_at_nanos BETWEEN 0 AND 999999999),
    closed_disposition TEXT CHECK (
        closed_disposition IS NULL OR closed_disposition IN ('GRACEFUL', 'LEASE_TERMINAL', 'RECOVERY')
    ),
    PRIMARY KEY (session_id, row_version),
    CHECK (reconnect_permitted = 0 OR (state = 'OPEN' AND session_binding_digest IS NOT NULL)),
    CHECK ((closed_at_utc IS NULL) = (closed_at_seconds IS NULL)
        AND (closed_at_utc IS NULL) = (closed_at_nanos IS NULL)),
    CHECK ((state = 'CLOSED') = (closed_at_utc IS NOT NULL)),
    CHECK ((state = 'CLOSED') = (closed_disposition IS NOT NULL)),
    FOREIGN KEY (session_id)
        REFERENCES lease_sessions(session_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TABLE lease_process_revisions (
    process_id TEXT NOT NULL CHECK (
        length(process_id) = 34 AND substr(process_id, 1, 8) = 'process_'
        AND substr(process_id, 9, 1) BETWEEN '0' AND '7'
        AND substr(process_id, 9) NOT GLOB '*[^0123456789ABCDEFGHJKMNPQRSTVWXYZ]*'
    ),
    lease_id TEXT NOT NULL,
    service_generation INTEGER NOT NULL
        REFERENCES service_generations(service_generation) ON DELETE RESTRICT,
    state TEXT NOT NULL CHECK (state IN (
        'LAUNCH_INTENT', 'STARTING', 'RUNNING', 'STOPPING', 'EXITED', 'QUARANTINED', 'RECOVERY_REQUIRED'
    )),
    process_id_number INTEGER CHECK (process_id_number IS NULL OR process_id_number > 0),
    execution_handle TEXT NOT NULL CHECK (length(execution_handle) = 31
        AND substr(execution_handle, 1, 5) = 'exec_'),
    worker_identity TEXT CHECK (worker_identity IS NULL OR substr(worker_identity, 1, 7) = 'worker:'),
    observed_fencing_generation INTEGER NOT NULL
        CHECK (observed_fencing_generation BETWEEN 1 AND 9007199254740991),
    launch_intent_at_utc TEXT NOT NULL CHECK (substr(launch_intent_at_utc, -1) = 'Z'),
    launch_intent_at_seconds INTEGER NOT NULL,
    launch_intent_at_nanos INTEGER NOT NULL CHECK (launch_intent_at_nanos BETWEEN 0 AND 999999999),
    started_at_utc TEXT,
    started_at_seconds INTEGER,
    started_at_nanos INTEGER CHECK (started_at_nanos IS NULL OR started_at_nanos BETWEEN 0 AND 999999999),
    stop_requested_at_utc TEXT,
    stop_requested_at_seconds INTEGER,
    stop_requested_at_nanos INTEGER CHECK (
        stop_requested_at_nanos IS NULL OR stop_requested_at_nanos BETWEEN 0 AND 999999999
    ),
    ended_at_utc TEXT,
    ended_at_seconds INTEGER,
    ended_at_nanos INTEGER CHECK (ended_at_nanos IS NULL OR ended_at_nanos BETWEEN 0 AND 999999999),
    exit_code INTEGER,
    record_format_version INTEGER NOT NULL CHECK (record_format_version = 2),
    execution_request_id TEXT NOT NULL CHECK (length(execution_request_id) BETWEEN 1 AND 128),
    execution_request_digest TEXT NOT NULL CHECK (
        length(execution_request_digest) = 71
        AND substr(execution_request_digest, 1, 7) = 'sha256:'
        AND substr(execution_request_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    session_id TEXT NOT NULL,
    session_row_version INTEGER NOT NULL CHECK (session_row_version > 0),
    session_action TEXT NOT NULL CHECK (session_action IN ('CREATE', 'RECONNECT')),
    row_version INTEGER NOT NULL CHECK (row_version > 0),
    harness_digest TEXT NOT NULL CHECK (
        length(harness_digest) = 71 AND substr(harness_digest, 1, 7) = 'sha256:'
        AND substr(harness_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    config_digest TEXT NOT NULL CHECK (
        length(config_digest) = 71 AND substr(config_digest, 1, 7) = 'sha256:'
        AND substr(config_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    protocol_digest TEXT NOT NULL CHECK (
        length(protocol_digest) = 71 AND substr(protocol_digest, 1, 7) = 'sha256:'
        AND substr(protocol_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    protocol_version TEXT NOT NULL CHECK (
        length(protocol_version) BETWEEN 1 AND 64 AND protocol_version NOT GLOB '*[^ -~]*'
    ),
    process_boot_identity TEXT CHECK (
        process_boot_identity IS NULL OR (
            length(process_boot_identity) = 41
            AND substr(process_boot_identity, 1, 5) = 'boot:'
            AND substr(process_boot_identity, 6) GLOB
                '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
                || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
                || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
                || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
            AND replace(substr(process_boot_identity, 6), '-', '')
                <> '00000000000000000000000000000000'
        )
    ),
    process_start_ticks INTEGER CHECK (process_start_ticks IS NULL OR process_start_ticks > 0),
    executable_digest TEXT CHECK (
        executable_digest IS NULL OR (
            length(executable_digest) = 71 AND substr(executable_digest, 1, 7) = 'sha256:'
            AND substr(executable_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
        )
    ),
    executable_device INTEGER CHECK (executable_device IS NULL OR executable_device >= 0),
    executable_inode INTEGER CHECK (executable_inode IS NULL OR executable_inode >= 0),
    cgroup_digest TEXT CHECK (
        cgroup_digest IS NULL OR (
            length(cgroup_digest) = 71 AND substr(cgroup_digest, 1, 7) = 'sha256:'
            AND substr(cgroup_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
        )
    ),
    heartbeat_at_utc TEXT CHECK (
        heartbeat_at_utc IS NULL OR (length(heartbeat_at_utc) BETWEEN 20 AND 30
            AND substr(heartbeat_at_utc, -1) = 'Z')
    ),
    heartbeat_at_seconds INTEGER,
    heartbeat_at_nanos INTEGER CHECK (heartbeat_at_nanos IS NULL OR heartbeat_at_nanos BETWEEN 0 AND 999999999),
    heartbeat_monotonic_nanos BLOB CHECK (
        heartbeat_monotonic_nanos IS NULL OR length(heartbeat_monotonic_nanos) = 16
    ),
    heartbeat_service_generation INTEGER
        REFERENCES service_generations(service_generation) ON DELETE RESTRICT,
    exit_class TEXT CHECK (exit_class IS NULL OR exit_class IN (
        'NEVER_STARTED', 'LAUNCH_FAILED', 'GRACEFUL', 'TERMINATED', 'KILLED', 'LOST', 'WORKER_FAILED'
    )),
    recovery_disposition TEXT NOT NULL CHECK (recovery_disposition IN (
        'NONE', 'VERIFIED_LIVE', 'VERIFIED_ABSENT', 'VERIFIED_TERMINATED', 'UNVERIFIABLE'
    )),
    PRIMARY KEY (process_id, row_version),
    CHECK ((started_at_utc IS NULL) = (started_at_seconds IS NULL)
        AND (started_at_utc IS NULL) = (started_at_nanos IS NULL)),
    CHECK ((stop_requested_at_utc IS NULL) = (stop_requested_at_seconds IS NULL)
        AND (stop_requested_at_utc IS NULL) = (stop_requested_at_nanos IS NULL)),
    CHECK ((ended_at_utc IS NULL) = (ended_at_seconds IS NULL)
        AND (ended_at_utc IS NULL) = (ended_at_nanos IS NULL)),
    CHECK ((heartbeat_at_utc IS NULL) = (heartbeat_at_seconds IS NULL)
        AND (heartbeat_at_utc IS NULL) = (heartbeat_at_nanos IS NULL)),
    CHECK (
        started_at_utc IS NOT NULL
        OR state IN ('LAUNCH_INTENT', 'STARTING', 'STOPPING', 'QUARANTINED', 'RECOVERY_REQUIRED')
        OR (state = 'EXITED')
    ),
    CHECK (
        exit_class NOT IN ('NEVER_STARTED', 'LAUNCH_FAILED')
        OR started_at_utc IS NULL
    ),
    CHECK ((state = 'EXITED') = (ended_at_utc IS NOT NULL)),
    CHECK (
        (process_id_number IS NULL AND process_boot_identity IS NULL
            AND process_start_ticks IS NULL AND executable_digest IS NULL
            AND executable_device IS NULL AND executable_inode IS NULL AND cgroup_digest IS NULL)
        OR (process_id_number IS NOT NULL AND process_boot_identity IS NOT NULL
            AND process_start_ticks IS NOT NULL AND executable_digest IS NOT NULL
            AND executable_device IS NOT NULL AND executable_inode IS NOT NULL AND cgroup_digest IS NOT NULL)
    ),
    CHECK (
        state <> 'LAUNCH_INTENT' OR (process_id_number IS NULL AND process_boot_identity IS NULL
            AND process_start_ticks IS NULL AND executable_digest IS NULL
            AND executable_device IS NULL AND executable_inode IS NULL AND cgroup_digest IS NULL)
    ),
    CHECK (
        state IN ('LAUNCH_INTENT', 'QUARANTINED', 'RECOVERY_REQUIRED')
        OR (state = 'EXITED' AND exit_class IN ('NEVER_STARTED', 'LAUNCH_FAILED'))
        OR (process_id_number IS NOT NULL AND process_boot_identity IS NOT NULL
            AND process_start_ticks IS NOT NULL AND executable_digest IS NOT NULL
            AND executable_device IS NOT NULL AND executable_inode IS NOT NULL AND cgroup_digest IS NOT NULL)
    ),
    CHECK (
        (heartbeat_at_utc IS NULL AND heartbeat_at_seconds IS NULL AND heartbeat_at_nanos IS NULL
            AND heartbeat_monotonic_nanos IS NULL AND heartbeat_service_generation IS NULL)
        OR (heartbeat_at_utc IS NOT NULL AND heartbeat_at_seconds IS NOT NULL AND heartbeat_at_nanos IS NOT NULL
            AND heartbeat_monotonic_nanos IS NOT NULL AND heartbeat_service_generation IS NOT NULL)
    ),
    CHECK (
        state <> 'STOPPING' OR (stop_requested_at_utc IS NOT NULL AND stop_requested_at_seconds IS NOT NULL
            AND stop_requested_at_nanos IS NOT NULL)
    ),
    CHECK (
        exit_code IS NULL OR state = 'EXITED'
    ),
    CHECK (
        (state IN ('LAUNCH_INTENT', 'STARTING', 'RUNNING') AND recovery_disposition = 'NONE')
        OR (state = 'STOPPING' AND recovery_disposition IN ('NONE', 'VERIFIED_LIVE'))
        OR (state IN ('QUARANTINED', 'RECOVERY_REQUIRED') AND recovery_disposition IN ('NONE', 'UNVERIFIABLE'))
        OR (state = 'EXITED' AND recovery_disposition IN ('NONE', 'VERIFIED_ABSENT', 'VERIFIED_TERMINATED'))
    ),
    FOREIGN KEY (process_id)
        REFERENCES lease_processes(process_id) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (session_id, session_row_version)
        REFERENCES lease_session_revisions(session_id, row_version) ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE INDEX lease_session_revisions_lease ON lease_session_revisions(lease_id, session_id, row_version);
CREATE INDEX lease_process_revisions_lease ON lease_process_revisions(lease_id, process_id, row_version);
CREATE INDEX lease_process_revisions_session ON lease_process_revisions(session_id, session_row_version);

CREATE TRIGGER lease_session_revisions_snapshot_insert
BEFORE INSERT ON lease_session_revisions
WHEN (
    NOT EXISTS (
        SELECT 1 FROM lease_sessions s
        WHERE s.session_id = NEW.session_id
            AND s.row_version = NEW.row_version
            AND s.lease_id IS NEW.lease_id
            AND s.service_generation = NEW.service_generation
            AND s.state IS NEW.state
            AND s.reconnect_permitted = NEW.reconnect_permitted
            AND s.session_binding_digest IS NEW.session_binding_digest
            AND s.observed_fencing_generation = NEW.observed_fencing_generation
            AND s.created_at_utc IS NEW.created_at_utc
            AND s.created_at_seconds = NEW.created_at_seconds
            AND s.created_at_nanos = NEW.created_at_nanos
            AND s.closed_at_utc IS NEW.closed_at_utc
            AND s.closed_at_seconds IS NEW.closed_at_seconds
            AND s.closed_at_nanos IS NEW.closed_at_nanos
            AND s.closed_disposition IS NEW.closed_disposition
    )
    OR (NEW.row_version > 1 AND NOT EXISTS (
        SELECT 1 FROM lease_session_revisions r
        WHERE r.session_id = NEW.session_id
            AND r.row_version = NEW.row_version - 1
    ))
    OR (NEW.row_version = 1 AND EXISTS (
        SELECT 1 FROM lease_session_revisions r
        WHERE r.session_id = NEW.session_id
            AND r.row_version < NEW.row_version
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'invalid lease_session_revisions insert');
END;

CREATE TRIGGER lease_session_revisions_immutable_update
BEFORE UPDATE ON lease_session_revisions
BEGIN
    SELECT RAISE(ABORT, 'lease_session_revisions cannot be updated');
END;

CREATE TRIGGER lease_session_revisions_delete_guard
BEFORE DELETE ON lease_session_revisions
WHEN EXISTS (
    SELECT 1 FROM lease_sessions s
    WHERE s.session_id = OLD.session_id
)
BEGIN
    SELECT RAISE(ABORT, 'cannot delete lease_session_revisions while current lease_sessions row exists');
END;

CREATE TRIGGER lease_process_revisions_snapshot_insert
BEFORE INSERT ON lease_process_revisions
WHEN (
    NOT EXISTS (
        SELECT 1 FROM lease_processes p
        WHERE p.process_id = NEW.process_id
            AND p.row_version = NEW.row_version
            AND p.record_format_version = 2
            AND p.lease_id IS NEW.lease_id
            AND p.service_generation = NEW.service_generation
            AND p.state IS NEW.state
            AND p.process_id_number IS NEW.process_id_number
            AND p.execution_handle IS NEW.execution_handle
            AND p.worker_identity IS NEW.worker_identity
            AND p.observed_fencing_generation = NEW.observed_fencing_generation
            AND p.launch_intent_at_utc IS NEW.launch_intent_at_utc
            AND p.launch_intent_at_seconds = NEW.launch_intent_at_seconds
            AND p.launch_intent_at_nanos = NEW.launch_intent_at_nanos
            AND p.started_at_utc IS NEW.started_at_utc
            AND p.started_at_seconds IS NEW.started_at_seconds
            AND p.started_at_nanos IS NEW.started_at_nanos
            AND p.stop_requested_at_utc IS NEW.stop_requested_at_utc
            AND p.stop_requested_at_seconds IS NEW.stop_requested_at_seconds
            AND p.stop_requested_at_nanos IS NEW.stop_requested_at_nanos
            AND p.ended_at_utc IS NEW.ended_at_utc
            AND p.ended_at_seconds IS NEW.ended_at_seconds
            AND p.ended_at_nanos IS NEW.ended_at_nanos
            AND p.exit_code IS NEW.exit_code
            AND p.execution_request_id IS NEW.execution_request_id
            AND p.execution_request_digest IS NEW.execution_request_digest
            AND p.session_id IS NEW.session_id
            AND p.session_action IS NEW.session_action
            AND p.harness_digest IS NEW.harness_digest
            AND p.config_digest IS NEW.config_digest
            AND p.protocol_digest IS NEW.protocol_digest
            AND p.protocol_version IS NEW.protocol_version
            AND p.process_boot_identity IS NEW.process_boot_identity
            AND p.process_start_ticks IS NEW.process_start_ticks
            AND p.executable_digest IS NEW.executable_digest
            AND p.executable_device IS NEW.executable_device
            AND p.executable_inode IS NEW.executable_inode
            AND p.cgroup_digest IS NEW.cgroup_digest
            AND p.heartbeat_at_utc IS NEW.heartbeat_at_utc
            AND p.heartbeat_at_seconds IS NEW.heartbeat_at_seconds
            AND p.heartbeat_at_nanos IS NEW.heartbeat_at_nanos
            AND p.heartbeat_monotonic_nanos IS NEW.heartbeat_monotonic_nanos
            AND p.heartbeat_service_generation IS NEW.heartbeat_service_generation
            AND p.exit_class IS NEW.exit_class
            AND p.recovery_disposition IS NEW.recovery_disposition
    )
    OR NOT EXISTS (
        SELECT 1 FROM lease_sessions s
        WHERE s.session_id = NEW.session_id
            AND s.row_version = NEW.session_row_version
            AND s.observed_fencing_generation = NEW.observed_fencing_generation
    )
    OR (NEW.row_version > 1 AND NOT EXISTS (
        SELECT 1 FROM lease_process_revisions r
        WHERE r.process_id = NEW.process_id
            AND r.row_version = NEW.row_version - 1
    ))
    OR (NEW.row_version = 1 AND EXISTS (
        SELECT 1 FROM lease_process_revisions r
        WHERE r.process_id = NEW.process_id
            AND r.row_version < NEW.row_version
    ))
)
BEGIN
    SELECT RAISE(ABORT, 'invalid lease_process_revisions insert');
END;

CREATE TRIGGER lease_process_revisions_immutable_update
BEFORE UPDATE ON lease_process_revisions
BEGIN
    SELECT RAISE(ABORT, 'lease_process_revisions cannot be updated');
END;

CREATE TRIGGER lease_process_revisions_delete_guard
BEFORE DELETE ON lease_process_revisions
WHEN EXISTS (
    SELECT 1 FROM lease_processes p
    WHERE p.process_id = OLD.process_id
)
BEGIN
    SELECT RAISE(ABORT, 'cannot delete lease_process_revisions while current lease_processes row exists');
END;
