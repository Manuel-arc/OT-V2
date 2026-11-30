BEGIN;

CREATE TABLE analysis_statistics (
    analysis_id UUID PRIMARY KEY
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    packet_count BIGINT NOT NULL,
    wire_bytes BIGINT NOT NULL,
    captured_bytes BIGINT NOT NULL,

    start_timestamp NUMERIC(20, 9),
    end_timestamp NUMERIC(20, 9),
    duration_seconds NUMERIC(20, 9),

    min_packet_length INTEGER,
    max_packet_length INTEGER,
    avg_packet_length NUMERIC,

    length_distribution JSONB NOT NULL,

    computed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE protocol_statistics (
    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    protocol TEXT NOT NULL,

    packet_count BIGINT NOT NULL,
    wire_bytes BIGINT NOT NULL,
    captured_bytes BIGINT NOT NULL,

    PRIMARY KEY (analysis_id, protocol)
);

CREATE TABLE traffic_buckets (
    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    bucket_seconds INTEGER NOT NULL
        CHECK (bucket_seconds > 0),

    bucket_start NUMERIC(20, 9) NOT NULL,

    packet_count BIGINT NOT NULL,
    wire_bytes BIGINT NOT NULL,
    captured_bytes BIGINT NOT NULL,

    PRIMARY KEY (
        analysis_id,
        bucket_seconds,
        bucket_start
    )
);

COMMIT;
