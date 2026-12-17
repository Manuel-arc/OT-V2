import { Fragment, Suspense, lazy, useState } from "react";
import {
  Alert,
  Box,
  Chip,
  Container,
  IconButton,
  LinearProgress,
  Paper,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TableSortLabel,
  Tabs,
  Tooltip,
  Typography,
} from "@mui/material";

import {
  CommunicationFilterBar,
  ConversationFlows,
  DirectionLinks,
  ErrorMessage,
  Pagination,
} from "./CommunicationParts";
import {
  SORTS,
  apiUrl,
  filtersKey,
  formatBytes,
  formatNumber,
  formatTimestamp,
  isPage,
  readStateFromUrl,
  useApi,
  writeStateToUrl,
} from "./communicationsUtil";


// O Cytoscape só é carregado quando o grafo é aberto.
const CommunicationGraph = lazy(() => import("./CommunicationGraph"));


// Página Comunicações.
//
// Uma conversa é um par não ordenado de IPs com os dois sentidos:
// "A" é o menor dos dois endereços (IPv4 antes de IPv6) e "B" o maior.
// Pacotes sem IP de origem ou de destino ficam de fora e são contados
// à parte. Tabela e grafo partilham os filtros.

const PAGE_SIZE = 50;
const PROTOCOL_CHIPS = 3;


// ============================================================
// TABELA DE CONVERSAS
// ============================================================

function SortableHeader({ sortKey, sort, loading, onSort, align }) {
  const active = sort === sortKey;
  const { label, direction } = SORTS[sortKey];

  return (
    <TableCell align={align} sortDirection={active ? direction : false}>
      <TableSortLabel
        active={active}
        direction={direction}
        disabled={loading}
        onClick={() => onSort(sortKey)}
        title={
          direction === "asc"
            ? `Ordenar por ${label.toLowerCase()} (crescente)`
            : `Ordenar por ${label.toLowerCase()} (decrescente)`
        }
      >
        {label}
      </TableSortLabel>
    </TableCell>
  );
}


function ProtocolsCell({ protocols }) {
  const shown = protocols.slice(0, PROTOCOL_CHIPS);
  const hidden = protocols.slice(PROTOCOL_CHIPS);

  return (
    <Stack direction="row" spacing={0.5} alignItems="center">
      {shown.map((item) => (
        <Chip
          key={item.protocol}
          size="small"
          variant="outlined"
          label={`${item.protocol} · ${formatNumber(item.packet_count)}`}
        />
      ))}

      {hidden.length > 0 && (
        <Tooltip
          title={hidden
            .map(
              (item) =>
                `${item.protocol}: ${formatNumber(item.packet_count)}`,
            )
            .join(", ")}
        >
          <Typography variant="caption" color="text.secondary">
            +{hidden.length}
          </Typography>
        </Tooltip>
      )}
    </Stack>
  );
}


function SelectionNotices({ data, multiple }) {
  if (!data) {
    return null;
  }

  return (
    <Stack spacing={2} sx={{ mb: 2 }}>
      {data.packets_without_ip > 0 && (
        <Alert severity="info">
          {formatNumber(data.packets_without_ip)}{" "}
          {data.packets_without_ip === 1
            ? "pacote sem endereço IP"
            : "pacotes sem endereço IP"}{" "}
          (ex.: ARP, Profinet DCP) de {formatNumber(data.total_packets)}{" "}
          {data.filters?.protocols?.length
            ? "dos protocolos filtrados "
            : ""}
          não {data.packets_without_ip === 1 ? "entra" : "entram"} nas
          comunicações. Ver a página Dispositivos para tráfego entre MACs.
        </Alert>
      )}

      {multiple && (
        <Alert severity="info">
          Vista combinada: o mesmo par de IPs em capturas diferentes
          aparece numa só linha, com contagens somadas e sem remoção de
          duplicados.
        </Alert>
      )}
    </Stack>
  );
}


function ConversationTable({ analysisIds, filters, filterQuery, sort, onSort }) {
  const [offset, setOffset] = useState(0);
  const [expandedPair, setExpandedPair] = useState(null);

  const url = apiUrl("/communications", analysisIds, filterQuery, {
    sort,
    limit: PAGE_SIZE,
    offset,
  });

  const { data, loading, error, retry } = useApi(url, isPage);

  const multiple = analysisIds.length > 1;
  const columnCount = multiple ? 9 : 8;

  function changeSort(nextSort) {
    if (nextSort !== sort && !loading) {
      onSort(nextSort);
    }
  }

  function changePage(nextOffset) {
    setOffset(nextOffset);
    setExpandedPair(null);
  }

  return (
    <>
      <SelectionNotices data={data} multiple={multiple} />

      {error && <ErrorMessage error={error} onRetry={retry} />}

      <Paper variant="outlined" sx={{ overflow: "hidden" }}>
        <Box sx={{ height: 4 }}>
          {loading && (
            <LinearProgress aria-label="A carregar comunicações" />
          )}
        </Box>

        <TableContainer sx={{ maxHeight: "70vh" }}>
          <Table
            stickyHeader
            size="small"
            aria-label="Comunicações entre IPs"
            aria-busy={loading}
            sx={{
              minWidth: 1100,
              "& td, & th": { whiteSpace: "nowrap", verticalAlign: "top" },
              opacity: loading && data ? 0.5 : 1,
            }}
          >
            <TableHead>
              <TableRow>
                <TableCell />
                <SortableHeader sortKey="address" sort={sort} loading={loading} onSort={changeSort} />
                <SortableHeader sortKey="packets" sort={sort} loading={loading} onSort={changeSort} align="right" />
                <SortableHeader sortKey="bytes" sort={sort} loading={loading} onSort={changeSort} align="right" />
                <TableCell>Protocolos</TableCell>
                <SortableHeader sortKey="first_seen" sort={sort} loading={loading} onSort={changeSort} />
                <SortableHeader sortKey="last_seen" sort={sort} loading={loading} onSort={changeSort} />
                <TableCell>Ver pacotes</TableCell>
                {multiple && <TableCell align="right">Capturas</TableCell>}
              </TableRow>
            </TableHead>

            <TableBody>
              {data?.items?.map((item) => {
                const pairKey = `${item.ip_a}|${item.ip_b}`;
                const expanded = expandedPair === pairKey;

                return (
                  <Fragment key={pairKey}>
                    <TableRow hover>
                      <TableCell>
                        <IconButton
                          size="small"
                          aria-expanded={expanded}
                          aria-label={
                            `${expanded ? "Recolher" : "Expandir"} ` +
                            `fluxos entre ${item.ip_a} e ${item.ip_b}`
                          }
                          onClick={() =>
                            setExpandedPair(expanded ? null : pairKey)
                          }
                        >
                          <Box component="span" sx={{ fontSize: 14 }}>
                            {expanded ? "▼" : "▶"}
                          </Box>
                        </IconButton>
                      </TableCell>

                      <TableCell sx={{ fontFamily: "monospace" }}>
                        <Box>A {item.ip_a}</Box>
                        <Box>B {item.ip_b}</Box>
                      </TableCell>

                      <TableCell align="right">
                        <Typography variant="body2" fontWeight={600}>
                          {formatNumber(item.packet_count)}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          A→B {formatNumber(item.packets_a_to_b)} · B→A{" "}
                          {formatNumber(item.packets_b_to_a)}
                        </Typography>
                      </TableCell>

                      <TableCell align="right">
                        <Typography variant="body2" fontWeight={600}>
                          {formatBytes(item.byte_count)}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          A→B {formatBytes(item.bytes_a_to_b)} · B→A{" "}
                          {formatBytes(item.bytes_b_to_a)}
                        </Typography>
                      </TableCell>

                      <TableCell>
                        <ProtocolsCell protocols={item.protocols} />
                      </TableCell>

                      <TableCell sx={{ fontFamily: "monospace" }}>
                        {formatTimestamp(item.first_seen)}
                      </TableCell>

                      <TableCell sx={{ fontFamily: "monospace" }}>
                        {formatTimestamp(item.last_seen)}
                      </TableCell>

                      <TableCell>
                        <Stack spacing={0.25}>
                          <DirectionLinks
                            analysisIds={analysisIds}
                            ipA={item.ip_a}
                            ipB={item.ip_b}
                            protocols={filters.protocols}
                          />
                        </Stack>
                      </TableCell>

                      {multiple && (
                        <TableCell align="right">
                          {item.analysis_count}
                        </TableCell>
                      )}
                    </TableRow>

                    {expanded && (
                      <TableRow>
                        <TableCell colSpan={columnCount} sx={{ p: 0 }}>
                          <ConversationFlows
                            analysisIds={analysisIds}
                            ipA={item.ip_a}
                            ipB={item.ip_b}
                            protocols={filters.protocols}
                          />
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                );
              })}

              {!error && (!data || data.items.length === 0) && (
                <TableRow>
                  <TableCell
                    colSpan={columnCount}
                    align="center"
                    sx={{ py: 6, color: "text.secondary" }}
                  >
                    {loading
                      ? "A carregar comunicações…"
                      : data?.filters_active
                        ? "Nenhuma conversa corresponde aos filtros."
                        : "Não foram observadas comunicações entre IPs nesta seleção."}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>

        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: "block", px: 2, pt: 1 }}
        >
          Ordenação: {SORTS[sort].label}
          {SORTS[sort].direction === "asc" ? " (crescente)" : " (decrescente)"}.
          {" "}Os links abrem a tabela de pacotes filtrada por origem e
          destino{filters.protocols.length ? " e pelos protocolos filtrados" : ""}.
        </Typography>

        <Pagination
          offset={offset}
          pageSize={PAGE_SIZE}
          data={data}
          loading={loading}
          error={error}
          onChange={changePage}
          noun="conversas"
        />
      </Paper>
    </>
  );
}


// ============================================================
// PÁGINA
// ============================================================

export default function CommunicationsPage({ analysisIds }) {
  const [state, setState] = useState(readStateFromUrl);
  const { sort, display, filters } = state;

  const filterQuery = filtersKey(filters);

  function update(changes) {
    const next = { ...state, ...changes };
    setState(next);
    writeStateToUrl(next);
  }

  return (
    <Container maxWidth="xl" sx={{ py: 3 }}>
      <Box sx={{ mb: 3 }}>
        <Typography
          variant="overline"
          color="primary"
          sx={{ letterSpacing: 2 }}
        >
          OT-V2
        </Typography>

        <Typography variant="h4" fontWeight={700}>
          Comunicações
        </Typography>

        <Typography color="text.secondary" sx={{ mt: 1 }}>
          Conversas entre pares de IPs nas capturas selecionadas, com
          os dois sentidos. A é o menor dos dois endereços (IPv4 antes
          de IPv6); tempos em UTC; bytes pelo tamanho original dos
          frames.
        </Typography>
      </Box>

      <CommunicationFilterBar
        key={filterQuery}
        analysisIds={analysisIds}
        applied={filters}
        onApply={(nextFilters) => update({ filters: nextFilters })}
      />

      <Tabs
        value={display}
        onChange={(_, value) => update({ display: value })}
        sx={{ mb: 2, borderBottom: 1, borderColor: "divider" }}
      >
        <Tab value="table" label="Tabela" />
        <Tab value="graph" label="Grafo" />
      </Tabs>

      {display === "table" ? (
        // A key repõe página e linha expandida quando os filtros
        // ou a ordenação mudam.
        <ConversationTable
          key={`${filterQuery}#${sort}`}
          analysisIds={analysisIds}
          filters={filters}
          filterQuery={filterQuery}
          sort={sort}
          onSort={(nextSort) => update({ sort: nextSort })}
        />
      ) : (
        <Suspense
          fallback={<LinearProgress aria-label="A carregar o grafo" />}
        >
          <CommunicationGraph
            key={filterQuery}
            analysisIds={analysisIds}
            filterQuery={filterQuery}
            protocols={filters.protocols}
            focusedAddress={filters.address}
            onFocusAddress={(ip) =>
              update({ filters: { ...filters, address: ip } })
            }
          />
        </Suspense>
      )}
    </Container>
  );
}
