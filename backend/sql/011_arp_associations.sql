BEGIN;

CREATE VIEW arp_associations AS
WITH associations AS (
    SELECT
        analysis_id,
        sender_ip,
        sender_mac,

        MIN(timestamp) AS first_seen,
        MAX(timestamp) AS last_seen,

        MIN(packet_number) AS first_evidence_packet,
        MAX(packet_number) AS last_evidence_packet,

        COUNT(*) AS evidence_count,

        COUNT(*) FILTER (
            WHERE opcode = 1
        ) AS request_count,

        COUNT(*) FILTER (
            WHERE opcode = 2
        ) AS reply_count,

        COUNT(*) FILTER (
            WHERE ethernet_source_matches IS TRUE
        ) AS ethernet_match_count,

        COUNT(*) FILTER (
            WHERE ethernet_source_matches IS FALSE
        ) AS ethernet_mismatch_count,

        COUNT(*) FILTER (
            WHERE ethernet_source_matches IS NULL
        ) AS ethernet_comparison_unavailable_count

    FROM arp_observations

    -- Sondagens com origem 0.0.0.0 não representam
    -- uma associação de identidade MAC/IP.
    WHERE observation_type = 'sender_claim'

    GROUP BY
        analysis_id,
        sender_ip,
        sender_mac
)
SELECT
    associations.*,

    -- Cada linha deste CTE corresponde a um MAC distinto
    -- para o IP dentro da mesma análise.
    COUNT(*) OVER (
        PARTITION BY analysis_id, sender_ip
    ) AS mac_count_for_ip

FROM associations;

COMMIT;
