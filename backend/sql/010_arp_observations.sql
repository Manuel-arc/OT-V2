BEGIN;

CREATE TABLE arp_observations (
    analysis_id UUID NOT NULL,
    packet_number BIGINT NOT NULL,

    timestamp NUMERIC(20, 9) NOT NULL,

    opcode INTEGER NOT NULL
        CHECK (opcode IN (1, 2)),

    sender_ip INET NOT NULL,
    sender_mac MACADDR NOT NULL,

    ethernet_src_mac MACADDR,

    -- Apenas consistência entre dois campos do frame.
    -- Não é confirmação de identidade.
    ethernet_source_matches BOOLEAN,

    observation_type TEXT NOT NULL
        CHECK (
            observation_type IN (
                'sender_claim',
                'probe'
            )
        ),

    PRIMARY KEY (analysis_id, packet_number),

    FOREIGN KEY (analysis_id, packet_number)
        REFERENCES packet_summaries (
            analysis_id,
            packet_number
        )
        ON DELETE CASCADE
);

CREATE INDEX arp_observations_ip_idx
    ON arp_observations (analysis_id, sender_ip);

CREATE INDEX arp_observations_mac_idx
    ON arp_observations (analysis_id, sender_mac);

COMMIT;
