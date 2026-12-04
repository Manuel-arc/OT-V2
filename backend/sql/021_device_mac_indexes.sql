BEGIN;

-- Página Dispositivos: agrupar e filtrar pacotes por MAC
-- dentro das análises selecionadas.
--
-- Em instalações com muitos pacotes, a criação destes índices
-- bloqueia escritas em packet_summaries enquanto decorre.
-- Aplicar com a API e os workers parados.

CREATE INDEX packet_summaries_src_mac_idx
    ON packet_summaries (analysis_id, src_mac);

CREATE INDEX packet_summaries_dst_mac_idx
    ON packet_summaries (analysis_id, dst_mac);

-- Procura do fabricante pelo prefixo, independentemente da fonte.
-- A chave primária (source_name, prefix) não serve esta consulta.
CREATE INDEX mac_vendor_prefixes_prefix_idx
    ON mac_vendor_prefixes (prefix);

COMMIT;
