CREATE UNIQUE INDEX service_generations_generation_boot
    ON service_generations(service_generation, boot_identity);

CREATE TABLE process_recovery_proofs (
    recovery_proof_id TEXT PRIMARY KEY CHECK (
        length(recovery_proof_id) = 35 AND substr(recovery_proof_id, 1, 9) = 'recovery_'
        AND substr(recovery_proof_id, 10, 1) BETWEEN '0' AND '7'
        AND substr(recovery_proof_id, 10) NOT GLOB '*[^0123456789ABCDEFGHJKMNPQRSTVWXYZ]*'
    ),
    ticket_binding_digest TEXT NOT NULL UNIQUE CHECK (
        length(ticket_binding_digest) = 71 AND substr(ticket_binding_digest, 1, 7) = 'sha256:'
        AND substr(ticket_binding_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    lease_id TEXT NOT NULL REFERENCES leases(lease_id) ON DELETE RESTRICT,
    session_id TEXT NOT NULL REFERENCES lease_sessions(session_id) ON DELETE RESTRICT,
    process_id TEXT NOT NULL REFERENCES lease_processes(process_id) ON DELETE CASCADE,
    execution_request_id TEXT NOT NULL CHECK (length(execution_request_id) BETWEEN 1 AND 128),
    phase TEXT NOT NULL CHECK (phase IN ('LIVE_STOPPING', 'ABSENT_EXITED', 'TERMINATED_EXITED')),
    kind TEXT NOT NULL CHECK (kind IN ('LIVE', 'ABSENT', 'TERMINATED')),
    origin_service_generation INTEGER NOT NULL,
    resolver_service_generation INTEGER NOT NULL,
    resolver_boot_identity TEXT NOT NULL CHECK (
        length(resolver_boot_identity) = 41
        AND substr(resolver_boot_identity, 1, 5) = 'boot:'
        AND substr(resolver_boot_identity, 6) GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
        AND replace(substr(resolver_boot_identity, 6), '-', '')
            <> '00000000000000000000000000000000'
    ),
    predecessor_lease_row_version INTEGER NOT NULL CHECK (predecessor_lease_row_version > 0),
    committed_lease_row_version INTEGER NOT NULL
        CHECK (committed_lease_row_version = predecessor_lease_row_version + 1),
    predecessor_session_row_version INTEGER NOT NULL CHECK (predecessor_session_row_version > 0),
    committed_session_row_version INTEGER NOT NULL
        CHECK (committed_session_row_version = predecessor_session_row_version + 1),
    predecessor_process_row_version INTEGER NOT NULL CHECK (predecessor_process_row_version > 0),
    committed_process_row_version INTEGER NOT NULL
        CHECK (committed_process_row_version = predecessor_process_row_version + 1),
    observed_fencing_generation INTEGER NOT NULL
        CHECK (observed_fencing_generation BETWEEN 1 AND 9007199254740991),
    observed_at_utc TEXT NOT NULL
        CHECK (length(observed_at_utc) BETWEEN 20 AND 30 AND substr(observed_at_utc, -1) = 'Z'),
    observed_at_seconds INTEGER NOT NULL,
    observed_at_nanos INTEGER NOT NULL CHECK (observed_at_nanos BETWEEN 0 AND 999999999),
    observed_monotonic_nanos BLOB NOT NULL CHECK (length(observed_monotonic_nanos) = 16),
    process_id_number INTEGER NOT NULL CHECK (process_id_number > 0),
    process_boot_identity TEXT NOT NULL CHECK (
        length(process_boot_identity) = 41
        AND substr(process_boot_identity, 1, 5) = 'boot:'
        AND substr(process_boot_identity, 6) GLOB
            '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
            || '[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'
        AND replace(substr(process_boot_identity, 6), '-', '')
            <> '00000000000000000000000000000000'
    ),
    process_start_ticks INTEGER NOT NULL CHECK (process_start_ticks > 0),
    executable_digest TEXT NOT NULL CHECK (
        length(executable_digest) = 71 AND substr(executable_digest, 1, 7) = 'sha256:'
        AND substr(executable_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    executable_device INTEGER NOT NULL CHECK (executable_device >= 0),
    executable_inode INTEGER NOT NULL CHECK (executable_inode >= 0),
    cgroup_digest TEXT NOT NULL CHECK (
        length(cgroup_digest) = 71 AND substr(cgroup_digest, 1, 7) = 'sha256:'
        AND substr(cgroup_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    session_binding_digest TEXT CHECK (
        session_binding_digest IS NULL OR (length(session_binding_digest) = 71
            AND substr(session_binding_digest, 1, 7) = 'sha256:'
            AND substr(session_binding_digest, 8) NOT GLOB '*[^0123456789abcdef]*')
    ),
    exit_code INTEGER,
    CHECK (
        (phase = 'LIVE_STOPPING' AND kind = 'LIVE')
        OR (phase = 'ABSENT_EXITED' AND kind = 'ABSENT')
        OR (phase = 'TERMINATED_EXITED' AND kind = 'TERMINATED')
    ),
    CHECK (resolver_service_generation > origin_service_generation),
    CHECK (kind = 'TERMINATED' OR exit_code IS NULL),
    UNIQUE (process_id, predecessor_process_row_version),
    FOREIGN KEY (process_id, predecessor_process_row_version)
        REFERENCES lease_process_revisions(process_id, row_version) ON DELETE NO ACTION,
    FOREIGN KEY (process_id, committed_process_row_version)
        REFERENCES lease_process_revisions(process_id, row_version)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (session_id, predecessor_session_row_version)
        REFERENCES lease_session_revisions(session_id, row_version) ON DELETE NO ACTION,
    FOREIGN KEY (session_id, committed_session_row_version)
        REFERENCES lease_session_revisions(session_id, row_version)
        ON DELETE NO ACTION DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY (origin_service_generation, process_boot_identity)
        REFERENCES service_generations(service_generation, boot_identity) ON DELETE RESTRICT,
    FOREIGN KEY (resolver_service_generation, resolver_boot_identity)
        REFERENCES service_generations(service_generation, boot_identity) ON DELETE RESTRICT
) STRICT;

CREATE INDEX process_recovery_proofs_process_committed
    ON process_recovery_proofs(process_id, committed_process_row_version);
CREATE INDEX process_recovery_proofs_lease_observed
    ON process_recovery_proofs(lease_id, observed_at_seconds, observed_at_nanos);
CREATE INDEX process_recovery_proofs_resolver_phase
    ON process_recovery_proofs(resolver_service_generation, phase);

CREATE TRIGGER process_recovery_proofs_insert_validation
BEFORE INSERT ON process_recovery_proofs
WHEN (
    NOT EXISTS (
        SELECT 1 FROM lease_processes p
        WHERE p.process_id = NEW.process_id
            AND p.record_format_version = 2
            AND p.lease_id = NEW.lease_id
            AND p.session_id = NEW.session_id
            AND p.execution_request_id = NEW.execution_request_id
            AND p.service_generation = NEW.origin_service_generation
            AND p.observed_fencing_generation = NEW.observed_fencing_generation
            AND p.row_version = NEW.predecessor_process_row_version
            AND p.process_id_number IS NEW.process_id_number
            AND p.process_boot_identity IS NEW.process_boot_identity
            AND p.process_start_ticks IS NEW.process_start_ticks
            AND p.executable_digest IS NEW.executable_digest
            AND p.executable_device IS NEW.executable_device
            AND p.executable_inode IS NEW.executable_inode
            AND p.cgroup_digest IS NEW.cgroup_digest
    )
    OR NOT EXISTS (
        SELECT 1 FROM lease_sessions s
        WHERE s.session_id = NEW.session_id
            AND s.lease_id = NEW.lease_id
            AND s.service_generation = NEW.origin_service_generation
            AND s.row_version = NEW.predecessor_session_row_version
            AND s.session_binding_digest IS NEW.session_binding_digest
    )
    OR NOT EXISTS (
        SELECT 1 FROM leases l
        WHERE l.lease_id = NEW.lease_id
            AND l.row_version = NEW.predecessor_lease_row_version
    )
    OR NOT (
        (NEW.phase IN ('LIVE_STOPPING', 'ABSENT_EXITED')
            AND EXISTS (
                SELECT 1 FROM lease_processes p
                WHERE p.process_id = NEW.process_id
                    AND p.state IN ('QUARANTINED', 'RECOVERY_REQUIRED')
                    AND p.recovery_disposition IN ('NONE', 'UNVERIFIABLE')
            )
            AND EXISTS (
                SELECT 1 FROM lease_sessions s
                WHERE s.session_id = NEW.session_id
                    AND s.state IN ('QUARANTINED', 'RECOVERY_REQUIRED')
            ))
        OR (NEW.phase = 'TERMINATED_EXITED'
            AND EXISTS (
                SELECT 1 FROM lease_processes p
                WHERE p.process_id = NEW.process_id
                    AND p.state = 'STOPPING'
                    AND p.recovery_disposition = 'VERIFIED_LIVE'
            )
            AND EXISTS (
                SELECT 1 FROM lease_sessions s
                WHERE s.session_id = NEW.session_id
                    AND s.state = 'CLOSING'
            ))
    )
)
BEGIN
    SELECT RAISE(ABORT, 'invalid recovery proof insert');
END;

CREATE TRIGGER process_recovery_proofs_immutable_update
BEFORE UPDATE ON process_recovery_proofs
BEGIN
    SELECT RAISE(ABORT, 'process_recovery_proofs cannot be updated');
END;
