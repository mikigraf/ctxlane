CREATE TABLE lifecycle_operation_journal (
    client_request_id TEXT NOT NULL CHECK (
        length(client_request_id) BETWEEN 1 AND 128
        AND client_request_id NOT GLOB '*[^ -~]*'
    ),
    operation TEXT NOT NULL CHECK (
        operation IN ('lease-renew', 'lease-revoke', 'lease-close')
    ),
    lease_id TEXT NOT NULL CHECK (
        length(lease_id) = 32 AND substr(lease_id, 1, 6) = 'lease_'
        AND substr(lease_id, 7, 1) BETWEEN '0' AND '7'
        AND substr(lease_id, 7) NOT GLOB '*[^0123456789ABCDEFGHJKMNPQRSTVWXYZ]*'
    ) REFERENCES leases(lease_id) ON DELETE RESTRICT,
    caller_subject TEXT NOT NULL CHECK (
        length(caller_subject) BETWEEN 8 AND 135
        AND substr(caller_subject, 1, 7) = 'caller:'
        AND substr(caller_subject, 8) NOT GLOB '*[^ -~]*'
    ),
    host_identity TEXT NOT NULL CHECK (
        length(host_identity) BETWEEN 6 AND 133
        AND substr(host_identity, 1, 5) = 'host:'
        AND substr(host_identity, 6) NOT GLOB '*[^ -~]*'
    ),
    reason TEXT CHECK (
        reason IS NULL OR reason IN ('completed', 'worker-failed')
    ),
    state TEXT NOT NULL CHECK (state IN ('PENDING', 'COMMITTED')),
    expected_row_version INTEGER NOT NULL CHECK (expected_row_version > 0),
    committed_row_version INTEGER CHECK (
        committed_row_version IS NULL OR committed_row_version > 0
    ),
    outcome_json BLOB CHECK (
        outcome_json IS NULL OR length(outcome_json) BETWEEN 2 AND 65536
    ),
    error_json BLOB CHECK (
        error_json IS NULL OR length(error_json) BETWEEN 2 AND 4096
    ),
    reserved_at_utc TEXT NOT NULL CHECK (
        length(reserved_at_utc) BETWEEN 20 AND 30 AND substr(reserved_at_utc, -1) = 'Z'
    ),
    reserved_at_seconds INTEGER NOT NULL,
    reserved_at_nanos INTEGER NOT NULL CHECK (reserved_at_nanos BETWEEN 0 AND 999999999),
    retention_until_utc TEXT NOT NULL CHECK (
        length(retention_until_utc) BETWEEN 20 AND 30 AND substr(retention_until_utc, -1) = 'Z'
    ),
    retention_until_seconds INTEGER NOT NULL,
    retention_until_nanos INTEGER NOT NULL CHECK (retention_until_nanos BETWEEN 0 AND 999999999),
    PRIMARY KEY (client_request_id, operation),
    CHECK (
        (operation = 'lease-close' AND reason IN ('completed', 'worker-failed'))
        OR (operation IN ('lease-renew', 'lease-revoke') AND reason IS NULL)
    ),
    CHECK (
        (state = 'PENDING' AND committed_row_version IS NULL AND outcome_json IS NULL AND error_json IS NULL)
        OR (state = 'COMMITTED' AND committed_row_version IS NOT NULL AND outcome_json IS NOT NULL)
    )
) STRICT;

CREATE INDEX lifecycle_operation_journal_lease
    ON lifecycle_operation_journal(lease_id, operation, state);
