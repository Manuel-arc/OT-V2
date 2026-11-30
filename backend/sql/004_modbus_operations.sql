BEGIN;

CREATE TABLE modbus_operations (
    operation_id UUID PRIMARY KEY,

    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    -- Esta versão suporta um pedido Modbus por frame.
    request_packet_number BIGINT NOT NULL,
    response_packet_number BIGINT,

    tcp_stream_id BIGINT NOT NULL,
    transaction_id INTEGER NOT NULL
        CHECK (transaction_id BETWEEN 0 AND 65535),
    unit_id INTEGER NOT NULL
        CHECK (unit_id BETWEEN 0 AND 255),

    client_ip INET NOT NULL,
    server_ip INET NOT NULL,

    client_port INTEGER NOT NULL
        CHECK (client_port BETWEEN 0 AND 65535),
    server_port INTEGER NOT NULL
        CHECK (server_port BETWEEN 0 AND 65535),

    function_code INTEGER NOT NULL
        CHECK (function_code IN (3, 4)),

    start_address INTEGER NOT NULL
        CHECK (start_address BETWEEN 0 AND 65535),

    quantity INTEGER NOT NULL
        CHECK (quantity BETWEEN 1 AND 125),

    request_timestamp NUMERIC(20, 9) NOT NULL,
    response_timestamp NUMERIC(20, 9),
    response_time_seconds NUMERIC(20, 9)
        CHECK (response_time_seconds >= 0),

    outcome TEXT NOT NULL DEFAULT 'no_response_observed'
        CHECK (
            outcome IN (
                'no_response_observed',
                'normal_response',
                'exception_response',
                'ambiguous'
            )
        ),

    exception_code INTEGER
        CHECK (exception_code BETWEEN 0 AND 255),

    register_values JSONB,

    correlation_method TEXT,
    warnings JSONB NOT NULL DEFAULT '[]'::jsonb,

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (analysis_id, request_packet_number),

    FOREIGN KEY (analysis_id, request_packet_number)
        REFERENCES packet_summaries (
            analysis_id,
            packet_number
        )
        ON DELETE CASCADE,

    FOREIGN KEY (analysis_id, response_packet_number)
        REFERENCES packet_summaries (
            analysis_id,
            packet_number
        )
        ON DELETE CASCADE
);

CREATE INDEX modbus_operations_time_idx
    ON modbus_operations (analysis_id, request_timestamp);

COMMIT;
