BEGIN;

CREATE TABLE observed_endpoints (
    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    endpoint_type TEXT NOT NULL
        CHECK (endpoint_type IN ('ip', 'mac')),

    address TEXT NOT NULL,

    first_seen NUMERIC(20, 9) NOT NULL,
    last_seen NUMERIC(20, 9) NOT NULL,

    sent_packets BIGINT NOT NULL CHECK (sent_packets >= 0),
    received_packets BIGINT NOT NULL CHECK (received_packets >= 0),

    sent_wire_bytes BIGINT NOT NULL CHECK (sent_wire_bytes >= 0),
    received_wire_bytes BIGINT NOT NULL
        CHECK (received_wire_bytes >= 0),

    sent_captured_bytes BIGINT NOT NULL
        CHECK (sent_captured_bytes >= 0),
    received_captured_bytes BIGINT NOT NULL
        CHECK (received_captured_bytes >= 0),

    protocols TEXT[] NOT NULL DEFAULT '{}',

    computed_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (
        analysis_id,
        endpoint_type,
        address
    )
);

COMMIT;
