BEGIN;

CREATE TABLE modbus_unmatched_messages (
    analysis_id UUID NOT NULL,
    packet_number BIGINT NOT NULL,

    message_type TEXT NOT NULL,
    reason TEXT NOT NULL,
    diagnostic JSONB NOT NULL DEFAULT '{}'::jsonb,

    PRIMARY KEY (analysis_id, packet_number),

    FOREIGN KEY (analysis_id, packet_number)
        REFERENCES packet_summaries (
            analysis_id,
            packet_number
        )
        ON DELETE CASCADE
);

COMMIT;
