import { useEffect, useState } from "react";
import {
  Alert,
  Autocomplete,
  Box,
  Button,
  LinearProgress,
  Link,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from "@mui/material";

import {
  EMPTY_FILTERS,
  apiUrl,
  filtersKey,
  formatBytes,
  formatNumber,
  formatTimestamp,
  isPage,
  packetsHref,
  useApi,
} from "./communicationsUtil";


// Componentes partilhados pela tabela e pelo grafo de comunicações.

const FLOW_PAGE_SIZE = 20;


export function ErrorMessage({ error, onRetry }) {
  return (
    <Alert
      severity="error"
      sx={{ m: 2 }}
      action={
        <Button color="inherit" size="small" onClick={onRetry}>
          Tentar novamente
        </Button>
      }
    >
      {error}
    </Alert>
  );
}


export function Pagination({
  offset,
  pageSize,
  data,
  loading,
  error,
  onChange,
  noun,
}) {
  const total = data?.total;

  return (
    <Stack
      direction={{ xs: "column", sm: "row" }}
      justifyContent="space-between"
      alignItems={{ xs: "stretch", sm: "center" }}
      spacing={2}
      sx={{ p: 2, borderTop: 1, borderColor: "divider" }}
    >
      <Typography variant="body2" color="text.secondary" aria-live="polite">
        Página {Math.floor(offset / pageSize) + 1}
        {Number.isInteger(total) && (
          <>
            {" · "}
            {formatNumber(total)} {noun} no total
          </>
        )}
      </Typography>

      <Stack direction="row" spacing={1}>
        <Button
          variant="outlined"
          size="small"
          disabled={loading || offset === 0}
          onClick={() => onChange(Math.max(0, offset - pageSize))}
        >
          Anterior
        </Button>

        <Button
          variant="contained"
          size="small"
          disabled={
            loading ||
            Boolean(error) ||
            !data?.has_more ||
            data?.next_offset == null
          }
          onClick={() => onChange(data.next_offset)}
        >
          Seguinte
        </Button>
      </Stack>
    </Stack>
  );
}


// ============================================================
// BARRA DE FILTROS
// ============================================================

function minPacketsError(value) {
  const text = value.trim();

  if (text === "") {
    return "";
  }

  return /^\d+$/.test(text) && Number(text) >= 1 ? "" : "Inteiro ≥ 1";
}


// O rascunho parte dos filtros aplicados: quem usa o componente
// deve dar-lhe uma key ligada aos filtros aplicados para o repor
// quando estes mudam fora da barra (ex.: a partir do grafo).
export function CommunicationFilterBar({
  analysisIds,
  applied,
  onApply,
  disabled,
}) {
  const [draft, setDraft] = useState(applied);
  const [protocolOptions, setProtocolOptions] = useState([]);
  const [optionsError, setOptionsError] = useState("");

  // Protocolos presentes na seleção, com o número de pacotes.
  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams();

    for (const id of analysisIds) {
      params.append("analysis_ids", id);
    }

    async function load() {
      try {
        const response = await fetch(`/api/protocol-distribution?${params}`, {
          signal: controller.signal,
          cache: "no-store",
        });

        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }

        const body = await response.json();

        if (!controller.signal.aborted) {
          setProtocolOptions(Array.isArray(body.items) ? body.items : []);
        }
      } catch {
        if (!controller.signal.aborted) {
          setOptionsError("Lista de protocolos indisponível.");
        }
      }
    }

    load();

    return () => controller.abort();
  }, [analysisIds]);

  const counts = new Map(
    protocolOptions.map((item) => [item.protocol, item.packet_count]),
  );

  // Manter protocolos vindos do endereço mesmo que não existam.
  const options = [
    ...new Set([
      ...protocolOptions.map((item) => item.protocol),
      ...draft.protocols,
    ]),
  ];

  const minError = minPacketsError(draft.minPackets);
  const changed = filtersKey(draft) !== filtersKey(applied);
  const appliedActive = filtersKey(applied) !== "";
  const draftActive = filtersKey(draft) !== "";

  function update(field, value) {
    setDraft((previous) => ({ ...previous, [field]: value }));
  }

  function submit(event) {
    event.preventDefault();

    if (!minError && changed) {
      onApply({
        ...draft,
        address: draft.address.trim(),
        minPackets: draft.minPackets.trim(),
      });
    }
  }

  function clear() {
    setDraft(EMPTY_FILTERS);

    if (appliedActive) {
      onApply(EMPTY_FILTERS);
    }
  }

  return (
    <Paper
      variant="outlined"
      component="form"
      onSubmit={submit}
      aria-label="Filtros de comunicações"
      sx={{ p: 2, mb: 2 }}
    >
      <Typography variant="subtitle2" sx={{ mb: 1.5 }}>
        Filtros
      </Typography>

      <Box
        sx={{
          display: "grid",
          gap: 2,
          gridTemplateColumns: {
            xs: "1fr",
            sm: "1fr 1fr",
            lg: "2fr 1.5fr 1fr",
          },
          alignItems: "start",
        }}
      >
        <Autocomplete
          multiple
          size="small"
          options={options}
          value={draft.protocols}
          onChange={(_, value) => update("protocols", [...value].sort())}
          getOptionLabel={(option) =>
            counts.has(option)
              ? `${option} (${counts.get(option).toLocaleString("pt-PT")})`
              : option
          }
          renderInput={(params) => (
            <TextField
              {...params}
              label="Protocolo"
              placeholder={draft.protocols.length ? "" : "Todos"}
              helperText={
                optionsError || "Conta só os pacotes destes protocolos"
              }
            />
          )}
        />

        <TextField
          size="small"
          label="Endereço"
          value={draft.address}
          onChange={(event) => update("address", event.target.value)}
          helperText="IP ou rede CIDR, em qualquer dos lados"
          slotProps={{ htmlInput: { maxLength: 64, spellCheck: false } }}
        />

        <TextField
          size="small"
          label="Mínimo de pacotes"
          value={draft.minPackets}
          onChange={(event) => update("minPackets", event.target.value)}
          error={Boolean(minError)}
          helperText={minError || "por conversa"}
          slotProps={{ htmlInput: { inputMode: "numeric" } }}
        />
      </Box>

      <Stack direction="row" spacing={1} sx={{ mt: 1.5 }}>
        <Button
          type="submit"
          variant="contained"
          disabled={disabled || Boolean(minError) || !changed}
        >
          Aplicar filtros
        </Button>

        <Button
          variant="outlined"
          onClick={clear}
          disabled={disabled || (!appliedActive && !draftActive)}
        >
          Limpar
        </Button>

        {changed && !minError && (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ alignSelf: "center" }}
          >
            Alterações por aplicar
          </Typography>
        )}
      </Stack>
    </Paper>
  );
}


// ============================================================
// FLUXOS DE UMA CONVERSA
// ============================================================

function formatPort(port) {
  return port == null ? "—" : String(port);
}


export function DirectionLinks({ analysisIds, ipA, ipB, protocols, prefix = "" }) {
  return (
    <>
      <Link
        href={packetsHref(analysisIds, {
          source: ipA,
          destination: ipB,
          protocols,
        })}
        variant="body2"
        underline="hover"
      >
        {prefix}A → B
      </Link>

      <Link
        href={packetsHref(analysisIds, {
          source: ipB,
          destination: ipA,
          protocols,
        })}
        variant="body2"
        underline="hover"
      >
        {prefix}B → A
      </Link>
    </>
  );
}


export function ConversationFlows({
  analysisIds,
  ipA,
  ipB,
  protocols,
  compact = false,
}) {
  const [offset, setOffset] = useState(0);

  const protocolQuery = protocols
    .map((protocol) => `protocol=${encodeURIComponent(protocol)}`)
    .join("&");

  const url = apiUrl("/communications/flows", analysisIds, protocolQuery, {
    a: ipA,
    b: ipB,
    limit: FLOW_PAGE_SIZE,
    offset,
  });

  const { data, loading, error, retry } = useApi(url, isPage);

  return (
    <Box sx={{ px: compact ? 0 : 2, py: compact ? 0 : 2, bgcolor: compact ? undefined : "action.hover" }}>
      {!compact && (
        <Stack
          direction={{ xs: "column", md: "row" }}
          justifyContent="space-between"
          alignItems={{ xs: "flex-start", md: "center" }}
          spacing={1}
          sx={{ mb: 1 }}
        >
          <Box>
            <Typography variant="subtitle2">
              Fluxos entre {ipA} e {ipB}
            </Typography>

            <Typography variant="caption" color="text.secondary">
              Uma linha por transporte, porta de cada lado e protocolo.
              Portas efémeras de clientes geram uma linha por ligação.
            </Typography>
          </Box>

          <Stack direction="row" spacing={2}>
            <DirectionLinks
              analysisIds={analysisIds}
              ipA={ipA}
              ipB={ipB}
              protocols={protocols}
              prefix="Pacotes "
            />
          </Stack>
        </Stack>
      )}

      <Box sx={{ height: 4 }}>
        {loading && <LinearProgress aria-label="A carregar fluxos" />}
      </Box>

      {error && <ErrorMessage error={error} onRetry={retry} />}

      {!error && (
        <Paper variant="outlined">
          <TableContainer>
            <Table
              size="small"
              aria-label={`Fluxos entre ${ipA} e ${ipB}`}
              aria-busy={loading}
              sx={{
                "& td, & th": { whiteSpace: "nowrap" },
                opacity: loading && data ? 0.5 : 1,
              }}
            >
              <TableHead>
                <TableRow>
                  <TableCell>Transporte</TableCell>
                  <TableCell align="right">Porta A</TableCell>
                  <TableCell align="right">Porta B</TableCell>
                  <TableCell>Protocolo</TableCell>
                  <TableCell align="right">A → B</TableCell>
                  <TableCell align="right">B → A</TableCell>
                  <TableCell align="right">Bytes</TableCell>
                  {!compact && (
                    <>
                      <TableCell>Primeiro registo (UTC)</TableCell>
                      <TableCell>Último registo (UTC)</TableCell>
                    </>
                  )}
                </TableRow>
              </TableHead>

              <TableBody>
                {data?.items?.map((flow) => (
                  <TableRow
                    key={[
                      flow.transport,
                      flow.port_a,
                      flow.port_b,
                      flow.protocol,
                    ].join("|")}
                    hover
                  >
                    <TableCell>{flow.transport}</TableCell>
                    <TableCell align="right" sx={{ fontFamily: "monospace" }}>
                      {formatPort(flow.port_a)}
                    </TableCell>
                    <TableCell align="right" sx={{ fontFamily: "monospace" }}>
                      {formatPort(flow.port_b)}
                    </TableCell>
                    <TableCell>{flow.protocol}</TableCell>
                    <TableCell align="right">
                      {formatNumber(flow.packets_a_to_b)}
                    </TableCell>
                    <TableCell align="right">
                      {formatNumber(flow.packets_b_to_a)}
                    </TableCell>
                    <TableCell align="right">
                      {formatBytes(flow.byte_count)}
                    </TableCell>
                    {!compact && (
                      <>
                        <TableCell sx={{ fontFamily: "monospace" }}>
                          {formatTimestamp(flow.first_seen)}
                        </TableCell>
                        <TableCell sx={{ fontFamily: "monospace" }}>
                          {formatTimestamp(flow.last_seen)}
                        </TableCell>
                      </>
                    )}
                  </TableRow>
                ))}

                {data && data.items.length === 0 && (
                  <TableRow>
                    <TableCell
                      colSpan={compact ? 7 : 9}
                      align="center"
                      sx={{ py: 3, color: "text.secondary" }}
                    >
                      Sem fluxos para os filtros aplicados.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </TableContainer>

          {(offset > 0 || data?.has_more) && (
            <Pagination
              offset={offset}
              pageSize={FLOW_PAGE_SIZE}
              data={data}
              loading={loading}
              error={error}
              onChange={setOffset}
              noun="fluxos"
            />
          )}
        </Paper>
      )}
    </Box>
  );
}
