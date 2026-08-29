CREATE TABLE lifecycle_operation_binding (
    client_request_id TEXT NOT NULL,
    operation TEXT NOT NULL CHECK (
        operation IN ('lease-renew', 'lease-revoke', 'lease-close')
    ),
    execution_handle TEXT NOT NULL CHECK (
        length(execution_handle) = 31
        AND substr(execution_handle, 1, 5) = 'exec_'
        AND substr(execution_handle, 6, 1) BETWEEN '0' AND '7'
        AND substr(execution_handle, 6) NOT GLOB '*[^0123456789ABCDEFGHJKMNPQRSTVWXYZ]*'
    ),
    fencing_generation INTEGER NOT NULL CHECK (
        fencing_generation BETWEEN 1 AND 9007199254740991
    ),
    effective_policy_digest TEXT NOT NULL CHECK (
        length(effective_policy_digest) = 71
        AND substr(effective_policy_digest, 1, 7) = 'sha256:'
        AND substr(effective_policy_digest, 8) NOT GLOB '*[^0123456789abcdef]*'
    ),
    PRIMARY KEY (client_request_id, operation),
    FOREIGN KEY (client_request_id, operation)
        REFERENCES lifecycle_operation_journal(client_request_id, operation)
        ON DELETE CASCADE
) STRICT;

CREATE INDEX lifecycle_operation_binding_digest
    ON lifecycle_operation_binding(effective_policy_digest);

CREATE TRIGGER lifecycle_operation_binding_immutable_update
BEFORE UPDATE ON lifecycle_operation_binding
BEGIN
    SELECT RAISE(ABORT, 'lifecycle operation binding is immutable');
END;
