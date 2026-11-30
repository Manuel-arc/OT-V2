BEGIN;

CREATE TABLE communications (
    analysis_id UUID NOT NULL
        REFERENCES analyses(analysis_id) ON DELETE CASCADE,

    src_ip INET NOT NULL,
    dst_ip INET NOT NULL,

    transport TEXT NOT NULL,
    protocol TEXT NOT NULL,

    packet_count BIGINT NOT NULL,
    wire_bytes BIGINT NOT NULL,
    captured_bytes BIGINT NOT NULL,

    first_seen NUMERIC(20, 9) NOT NULL,
    last_seen NUMERIC(20, 9) NOT NULL,

    PRIMARY KEY (
        analysis_id,
        src_ip,
        dst_ip,
        transport,
        protocol
    )
);

-- A chave primária já permite pesquisar por análise e origem.
-- Este índice facilita pesquisas por destino.
CREATE INDEX communications_destination_idx
    ON communications (analysis_id, dst_ip);

COMMIT;
