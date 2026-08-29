CREATE TABLE lease_sessions (
    session_id TEXT PRIMARY KEY CHECK (
        length(session_id) = 34 AND substr(session_id, 1, 8) = 'session_'
        AND substr(session_id, 9, 1) BETWEEN '0' AND '7'
        AND substr(session_id, 9) NOT GLOB '*[^0123456789ABCDEFGHJKMNPQRSTVWXYZ]*'
    ),
    lease_id TEXT NOT NULL UNIQUE REFERENCES leases(lease_id) ON DELETE RESTRICT,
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
    row_version INTEGER NOT NULL DEFAULT 1 CHECK (row_version > 0),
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
    CHECK (reconnect_permitted = 0 OR (state = 'OPEN' AND session_binding_digest IS NOT NULL)),
    CHECK ((closed_at_utc IS NULL) = (closed_at_seconds IS NULL)
        AND (closed_at_utc IS NULL) = (closed_at_nanos IS NULL)),
    CHECK ((state = 'CLOSED') = (closed_at_utc IS NOT NULL)),
    CHECK ((state = 'CLOSED') = (closed_disposition IS NOT NULL)),
    UNIQUE (session_id, lease_id, service_generation),
    FOREIGN KEY (session_id, row_version)
        REFERENCES lease_session_revisions(session_id, row_version)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED
) STRICT;

CREATE TRIGGER lease_sessions_insert_validation
BEFORE INSERT ON lease_sessions
WHEN (
    NEW.state <> 'OPEN'
    OR NEW.reconnect_permitted <> 0
    OR NEW.session_binding_digest IS NOT NULL
    OR NEW.row_version <> 1
    OR NOT EXISTS (
        SELECT 1 FROM leases l
        WHERE l.lease_id = NEW.lease_id
            AND l.status = 'ACTIVE'
            AND l.service_generation = NEW.service_generation
            AND l.fencing_generation IS NOT NULL
            AND l.fencing_generation = NEW.observed_fencing_generation
    )
    OR NOT EXISTS (
        SELECT 1 FROM service_generations g
        WHERE g.service_generation = NEW.service_generation
            AND g.start_outcome = 'READY'
            AND g.boot_identity IS NOT NULL
    )
)
BEGIN
    SELECT RAISE(ABORT, 'invalid lease session insert');
END;

CREATE INDEX lease_sessions_recovery ON lease_sessions(state, service_generation);

CREATE TRIGGER lease_sessions_advance_only
BEFORE UPDATE ON lease_sessions
WHEN NEW.session_id <> OLD.session_id
    OR NEW.lease_id <> OLD.lease_id
    OR NEW.service_generation <> OLD.service_generation
    OR NEW.created_at_utc <> OLD.created_at_utc
    OR NEW.created_at_seconds <> OLD.created_at_seconds
    OR NEW.created_at_nanos <> OLD.created_at_nanos
    OR NEW.row_version <> OLD.row_version + 1
    OR OLD.state = 'CLOSED'
    OR NOT (
        NEW.state = OLD.state
        OR (OLD.state = 'OPEN' AND NEW.state IN ('CLOSING', 'CLOSED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
        OR (OLD.state = 'CLOSING' AND NEW.state IN ('CLOSING', 'CLOSED', 'QUARANTINED', 'RECOVERY_REQUIRED'))
        OR (OLD.state = 'QUARANTINED' AND NEW.state IN ('CLOSING', 'CLOSED', 'RECOVERY_REQUIRED'))
        OR (OLD.state = 'RECOVERY_REQUIRED' AND NEW.state IN ('CLOSING', 'CLOSED', 'QUARANTINED'))
    )
    OR (OLD.session_binding_digest IS NOT NULL
        AND NEW.session_binding_digest IS NOT OLD.session_binding_digest)
    OR (NEW.observed_fencing_generation <> OLD.observed_fencing_generation
        AND (OLD.state <> 'OPEN' OR NEW.state <> 'OPEN'))
    OR (NEW.observed_fencing_generation < OLD.observed_fencing_generation)
    OR (OLD.session_binding_digest IS NULL AND NEW.session_binding_digest IS NOT NULL
        AND NEW.state <> 'OPEN')
    OR (OLD.reconnect_permitted = 0 AND NEW.reconnect_permitted = 1
        AND (NEW.state <> 'OPEN' OR NEW.session_binding_digest IS NULL))
BEGIN
    SELECT RAISE(ABORT, 'invalid lease session transition');
END;

ALTER TABLE lease_processes RENAME TO lease_processes_v3;

DROP INDEX lease_processes_recovery;
DROP INDEX lease_processes_one_live;
DROP INDEX lease_processes_lease_state;

CREATE TABLE lease_processes (
    process_id TEXT PRIMARY KEY CHECK (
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
    process_identity TEXT CHECK (process_identity IS NULL OR length(process_identity) BETWEEN 1 AND 256),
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
    record_format_version INTEGER NOT NULL DEFAULT 1 CHECK (record_format_version IN (1, 2)),
    execution_request_id TEXT CHECK (
        execution_request_id IS NULL OR length(execution_request_id) BETWEEN 1 AND 128
    ),
    execution_request_digest TEXT CHECK (
        execution_request_digest IS NULL OR (
            length(execution_request_digest) = 71
            AND substr(execution_request_digest, 1, 7) = 'sha256:'
            AND substr(execution_request_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
        )
    ),
    session_id TEXT REFERENCES lease_sessions(session_id) ON DELETE RESTRICT,
    session_action TEXT CHECK (session_action IS NULL OR session_action IN ('CREATE', 'RECONNECT')),
    row_version INTEGER CHECK (row_version IS NULL OR row_version > 0),
    harness_digest TEXT CHECK (
        harness_digest IS NULL OR (
            length(harness_digest) = 71 AND substr(harness_digest, 1, 7) = 'sha256:'
            AND substr(harness_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
        )
    ),
    config_digest TEXT CHECK (
        config_digest IS NULL OR (
            length(config_digest) = 71 AND substr(config_digest, 1, 7) = 'sha256:'
            AND substr(config_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
        )
    ),
    protocol_digest TEXT CHECK (
        protocol_digest IS NULL OR (
            length(protocol_digest) = 71 AND substr(protocol_digest, 1, 7) = 'sha256:'
            AND substr(protocol_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
        )
    ),
    protocol_version TEXT CHECK (
        protocol_version IS NULL OR (
            length(protocol_version) BETWEEN 1 AND 64 AND protocol_version NOT GLOB '*[^ -~]*'
        )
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
    recovery_disposition TEXT CHECK (recovery_disposition IS NULL OR recovery_disposition IN (
        'NONE', 'VERIFIED_LIVE', 'VERIFIED_ABSENT', 'VERIFIED_TERMINATED', 'UNVERIFIABLE'
    )),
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
        OR (record_format_version = 1 AND state = 'EXITED')
        OR (record_format_version = 2 AND state = 'EXITED')
    ),
    CHECK (
        record_format_version = 1
        OR exit_class NOT IN ('NEVER_STARTED', 'LAUNCH_FAILED')
        OR started_at_utc IS NULL
    ),
    CHECK ((state = 'EXITED') = (ended_at_utc IS NOT NULL)),
    CHECK (record_format_version = 1 OR (state = 'EXITED') = (exit_class IS NOT NULL)),
    CHECK (record_format_version = 1 OR recovery_disposition IS NOT NULL),
    CHECK (record_format_version = 1 OR exit_code IS NULL OR state = 'EXITED'),
    CHECK (recovery_disposition IS NULL OR recovery_disposition <> 'UNVERIFIABLE'
        OR state IN ('QUARANTINED', 'RECOVERY_REQUIRED')),
    CHECK (
        record_format_version = 1
        OR (state IN ('LAUNCH_INTENT', 'STARTING', 'RUNNING') AND recovery_disposition = 'NONE')
        OR (state = 'STOPPING' AND recovery_disposition IN ('NONE', 'VERIFIED_LIVE'))
        OR (state IN ('QUARANTINED', 'RECOVERY_REQUIRED') AND recovery_disposition IN ('NONE', 'UNVERIFIABLE'))
        OR (state = 'EXITED' AND recovery_disposition IN ('NONE', 'VERIFIED_ABSENT', 'VERIFIED_TERMINATED'))
    ),
    CHECK (record_format_version = 1 OR process_identity IS NULL),
    CHECK (
        record_format_version = 2
        OR (
            execution_request_id IS NULL AND execution_request_digest IS NULL AND session_id IS NULL
            AND session_action IS NULL AND row_version IS NULL AND harness_digest IS NULL
            AND config_digest IS NULL AND protocol_digest IS NULL AND protocol_version IS NULL
            AND process_boot_identity IS NULL AND process_start_ticks IS NULL AND executable_digest IS NULL
            AND executable_device IS NULL AND executable_inode IS NULL AND cgroup_digest IS NULL
            AND heartbeat_at_utc IS NULL AND heartbeat_at_seconds IS NULL AND heartbeat_at_nanos IS NULL
            AND heartbeat_monotonic_nanos IS NULL AND heartbeat_service_generation IS NULL
            AND exit_class IS NULL AND recovery_disposition IS NULL
        )
    ),
    CHECK (
        record_format_version = 1
        OR (
            execution_request_id IS NOT NULL AND execution_request_digest IS NOT NULL
            AND session_id IS NOT NULL AND session_action IS NOT NULL AND row_version IS NOT NULL
            AND harness_digest IS NOT NULL AND config_digest IS NOT NULL AND protocol_digest IS NOT NULL
            AND protocol_version IS NOT NULL
        )
    ),
    CHECK (
        record_format_version = 1
        OR (
            process_id_number IS NULL AND process_boot_identity IS NULL AND process_start_ticks IS NULL
            AND executable_digest IS NULL AND executable_device IS NULL AND executable_inode IS NULL
            AND cgroup_digest IS NULL
        )
        OR (
            process_id_number IS NOT NULL AND process_boot_identity IS NOT NULL
            AND process_start_ticks IS NOT NULL AND executable_digest IS NOT NULL
            AND executable_device IS NOT NULL AND executable_inode IS NOT NULL
            AND cgroup_digest IS NOT NULL
        )
    ),
    CHECK (
        record_format_version = 1
        OR state <> 'LAUNCH_INTENT'
        OR (
            process_id_number IS NULL AND process_boot_identity IS NULL AND process_start_ticks IS NULL
            AND executable_digest IS NULL AND executable_device IS NULL AND executable_inode IS NULL
            AND cgroup_digest IS NULL
        )
    ),
    CHECK (
        record_format_version = 1
        OR state IN ('LAUNCH_INTENT', 'QUARANTINED', 'RECOVERY_REQUIRED')
        OR (state = 'EXITED' AND exit_class IN ('NEVER_STARTED', 'LAUNCH_FAILED'))
        OR (
            process_id_number IS NOT NULL AND process_boot_identity IS NOT NULL
            AND process_start_ticks IS NOT NULL AND executable_digest IS NOT NULL
            AND executable_device IS NOT NULL AND executable_inode IS NOT NULL
            AND cgroup_digest IS NOT NULL
        )
    ),
    CHECK (
        record_format_version = 1
        OR (
            heartbeat_at_utc IS NULL AND heartbeat_at_seconds IS NULL AND heartbeat_at_nanos IS NULL
            AND heartbeat_monotonic_nanos IS NULL AND heartbeat_service_generation IS NULL
        )
        OR (
            heartbeat_at_utc IS NOT NULL AND heartbeat_at_seconds IS NOT NULL
            AND heartbeat_at_nanos IS NOT NULL AND heartbeat_monotonic_nanos IS NOT NULL
            AND heartbeat_service_generation IS NOT NULL
        )
    ),
    CHECK (
        state <> 'STOPPING'
        OR (stop_requested_at_utc IS NOT NULL AND stop_requested_at_seconds IS NOT NULL
            AND stop_requested_at_nanos IS NOT NULL)
    ),
    UNIQUE (process_id, session_id, execution_request_id),
    FOREIGN KEY (lease_id, execution_handle)
        REFERENCES leases(lease_id, execution_handle) ON DELETE RESTRICT,
    FOREIGN KEY (session_id, lease_id, service_generation)
        REFERENCES lease_sessions(session_id, lease_id, service_generation) ON DELETE RESTRICT,
    FOREIGN KEY (process_id, row_version)
        REFERENCES lease_process_revisions(process_id, row_version)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED
) STRICT;
