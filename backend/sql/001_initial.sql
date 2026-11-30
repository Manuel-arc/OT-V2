BEGIN;

CREATE TABLE captures (
    capture_id UUID PRIMARY KEY,

    original_filename TEXT NOT NULL,
    file_size BIGINT CHECK (file_size >= 0),
    sha256 TEXT CHECK (
        sha256 IS NULL
        OR sha256 ~ '^[0-9a-f]{64}$'
    ),
    storage_path TEXT,

    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE analyses (
    analysis_id UUID PRIMARY KEY,

    capture_id UUID NOT NULL
        REFERENCES captures(capture_id) ON DELETE CASCADE,

    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (
            status IN (
                'queued',
                'processing',
                'completed',
                'failed'
            )
        ),

    tshark_version TEXT,
    schema_version INTEGER NOT NULL DEFAULT 1,
    analysis_config JSONB NOT NULL DEFAULT '{}'::jsonb,

    detail_coverage TEXT NOT NULL DEFAULT 'selected_fields'
        CHECK (
            detail_coverage IN (
                'selected_fields',
                'ot_details',
                'full_details'
            )
        ),

    packet_count BIGINT NOT NULL DEFAULT 0
        CHECK (packet_count >= 0),

    start_timestamp NUMERIC(20, 9),
    end_timestamp NUMERIC(20, 9),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    error_summary TEXT
);

CREATE INDEX analyses_capture_idx
    ON analyses (capture_id);

CREATE TABLE packet_summaries (
    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    packet_number BIGINT NOT NULL
        CHECK (packet_number >= 1),

    -- Segundos desde Unix epoch, preservando até nanossegundos.
    timestamp NUMERIC(20, 9) NOT NULL,

    src_mac MACADDR,
    dst_mac MACADDR,
    src_ip INET,
    dst_ip INET,

    src_port INTEGER CHECK (src_port BETWEEN 0 AND 65535),
    dst_port INTEGER CHECK (dst_port BETWEEN 0 AND 65535),

    transport TEXT,
    protocols TEXT[] NOT NULL DEFAULT '{}',
    primary_protocol TEXT,

    wire_length INTEGER NOT NULL CHECK (wire_length >= 0),
    captured_length INTEGER NOT NULL CHECK (captured_length >= 0),

    tcp_stream_id BIGINT,
    summary TEXT,

    PRIMARY KEY (analysis_id, packet_number)
);

CREATE TABLE packet_details (
    analysis_id UUID NOT NULL,
    packet_number BIGINT NOT NULL,

    detail_type TEXT NOT NULL DEFAULT 'selected_fields',
    extracted_fields JSONB NOT NULL DEFAULT '{}'::jsonb,

    PRIMARY KEY (analysis_id, packet_number),

    FOREIGN KEY (analysis_id, packet_number)
        REFERENCES packet_summaries(
            analysis_id,
            packet_number
        )
        ON DELETE CASCADE
);

COMMIT;
