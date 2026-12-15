BEGIN;

-- Filtros da tabela de pacotes.
--
-- Origem/destino por IP ou rede CIDR: o planeador converte o
-- operador <<= sobre INET num intervalo utilizável em btree.
-- Origem/destino por MAC usam os índices criados em 021.
-- Protocolo: a mesma expressão usada no filtro e na ordenação.
--
-- Em instalações com muitos pacotes, a criação destes índices
-- bloqueia escritas em packet_summaries enquanto decorre.
-- Aplicar com a API e os workers parados.

CREATE INDEX packet_summaries_src_ip_idx
    ON packet_summaries (analysis_id, src_ip);

CREATE INDEX packet_summaries_dst_ip_idx
    ON packet_summaries (analysis_id, dst_ip);

CREATE INDEX packet_summaries_protocol_idx
    ON packet_summaries (
        analysis_id,
        (COALESCE(primary_protocol, 'unknown'))
    );

COMMIT;
