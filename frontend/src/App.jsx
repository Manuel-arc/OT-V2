import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Container,
  CssBaseline,
  LinearProgress,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TableSortLabel,
  ThemeProvider,
  Typography,
  createTheme,
} from "@mui/material";

import CaptureSelector from "./CaptureSelector";
import EndpointTables from "./EndpointTables";
import ProtocolDistribution from "./ProtocolDistribution";
import UploadPage from "./UploadPage";
import ModbusPage from "./ModbusPage";
import DevicesPage from "./DevicesPage";
import CommunicationsPage from "./CommunicationsPage";
import PacketFilterBar from "./PacketFilters";
import PacketStatistics from "./PacketStatistics";
import {
  filtersKey,
  readFiltersFromUrl,
  writeFiltersToUrl,
} from "./packetFilterUrl";


// ============================================================
// SELEÇÃO A PARTIR DO ENDEREÇO DA PÁGINA
// ============================================================

const pageParams = new URLSearchParams(window.location.search);

const selectedFromUrl = pageParams.getAll("analysis_ids");
const legacyAnalysisId = pageParams.get("analysis_id");

// Mantém compatibilidade com os links antigos de uma análise.
// Remove valores vazios e identificadores repetidos.
const ANALYSIS_IDS = [
  ...new Set(
    (
      selectedFromUrl.length > 0
        ? selectedFromUrl
        : legacyAnalysisId
          ? [legacyAnalysisId]
          : []
    ).filter(Boolean),
  ),
].sort();

const PAGE_SIZE = 50;


// ============================================================
// TEMA
// ============================================================

const theme = createTheme({
  palette: {
    mode: "dark",
    primary: {
      main: "#38bdf8",
    },
    background: {
      default: "#0b1220",
      paper: "#131e30",
    },
  },
  typography: {
    fontFamily: "system-ui, sans-serif",
  },
  shape: {
    borderRadius: 10,
  },
});


// ============================================================
// FORMATAÇÃO
// ============================================================

function formatTimestamp(timestamp) {
  if (timestamp == null) {
    return "—";
  }

  const value = String(timestamp);
  const match = /^(\d+)(?:\.(\d+))?$/.exec(value);

  if (!match) {
    return value;
  }

  const seconds = Number(match[1]);
  const fraction = match[2] || "";

  const date = new Date(seconds * 1000);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  const dateTime = date
    .toISOString()
    .slice(0, 19)
    .replace("T", " ");

  return fraction ? `${dateTime}.${fraction}` : dateTime;
}


function getSortDescription(sort) {
  if (sort === "protocol_asc") {
    return "Protocolo A–Z";
  }

  if (sort === "protocol_desc") {
    return "Protocolo Z–A";
  }

  return "Tempo do pacote";
}


// ============================================================
// PÁGINA DE PACOTES
// ============================================================

function PacketPage() {
  const [packets, setPackets] = useState([]);
  const [totalPackets, setTotalPackets] = useState(null);
  const [matchedPackets, setMatchedPackets] = useState(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const [navigation, setNavigation] = useState(() => ({
    sort: "time",
    cursors: [null],
    filters: readFiltersFromUrl(),
  }));

  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState(null);
  const [retry, setRetry] = useState(0);

  const { sort, cursors, filters } = navigation;

  // Chave estável dos filtros para as dependências do efeito.
  const appliedFiltersKey = filtersKey(filters);
  const filtersActive = appliedFiltersKey !== "";

  const pageNumber = cursors.length;
  const currentCursor = cursors[cursors.length - 1];

  const multipleCaptures = ANALYSIS_IDS.length > 1;
  const columnCount = multipleCaptures ? 6 : 5;

  const protocolSortActive = sort !== "time";

  const protocolSortDirection =
    sort === "protocol_desc" ? "desc" : "asc";


  // ----------------------------------------------------------
  // CARREGAMENTO DOS PACOTES
  // ----------------------------------------------------------

  useEffect(() => {
    const controller = new AbortController();

    async function loadPackets() {
      setLoading(true);
      setError("");
      setPackets([]);
      setHasMore(false);
      setNextCursor(null);

      const params = new URLSearchParams({
        sort,
        limit: String(PAGE_SIZE),
      });

      for (const id of ANALYSIS_IDS) {
        params.append("analysis_ids", id);
      }

      for (const [name, value] of new URLSearchParams(
        appliedFiltersKey,
      )) {
        params.append(name, value);
      }

      if (currentCursor !== null) {
        params.set("cursor", currentCursor);
      }

      try {
        const response = await fetch(
          `/api/packets?${params}`,
          {
            signal: controller.signal,
            cache: "no-store",
          },
        );

        if (!response.ok) {
          const body = await response.json().catch(() => null);

          throw new Error(
            typeof body?.detail === "string"
              ? body.detail
              : `Erro ao carregar os pacotes: HTTP ${response.status}.`,
          );
        }

        const data = await response.json();

        if (
          !Array.isArray(data.items) ||
          typeof data.has_more !== "boolean" ||
          !Number.isInteger(data.total_packets) ||
          data.total_packets < 0 ||
          !Number.isInteger(data.matched_packets) ||
          data.matched_packets < 0 ||
          (
            data.has_more &&
            (
              typeof data.next_cursor !== "string" ||
              !data.next_cursor
            )
          )
        ) {
          throw new Error("A API devolveu uma resposta inesperada.");
        }

        if (!controller.signal.aborted) {
          setPackets(data.items);
          setTotalPackets(data.total_packets);
          setMatchedPackets(data.matched_packets);
          setHasMore(data.has_more);
          setNextCursor(data.next_cursor);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(
            err.message || "Não foi possível carregar os pacotes.",
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadPackets();

    return () => controller.abort();
  }, [sort, currentCursor, appliedFiltersKey, retry]);


  // ----------------------------------------------------------
  // FILTROS
  // ----------------------------------------------------------

  function applyFilters(nextFilters) {
    writeFiltersToUrl(nextFilters);

    setLoading(true);
    setPackets([]);
    setMatchedPackets(null);

    // Os cursores pertencem aos filtros anteriores.
    setNavigation((previous) => ({
      ...previous,
      cursors: [null],
      filters: nextFilters,
    }));
  }


  // ----------------------------------------------------------
  // ORDENAÇÃO
  // ----------------------------------------------------------

  function changeProtocolSort() {
    if (loading) {
      return;
    }

    const nextSort = {
      time: "protocol_asc",
      protocol_asc: "protocol_desc",
      protocol_desc: "time",
    }[sort];

    setLoading(true);
    setPackets([]);

    setNavigation((previous) => ({
      ...previous,
      sort: nextSort,
      cursors: [null],
    }));
  }


  // ----------------------------------------------------------
  // PAGINAÇÃO
  // ----------------------------------------------------------

  function previousPage() {
    if (loading || pageNumber === 1) {
      return;
    }

    setLoading(true);
    setPackets([]);

    setNavigation((previous) => ({
      ...previous,
      cursors: previous.cursors.slice(0, -1),
    }));
  }


  function nextPage() {
    if (
      loading ||
      !hasMore ||
      nextCursor == null ||
      Boolean(error)
    ) {
      return;
    }

    setLoading(true);
    setPackets([]);

    setNavigation((previous) => ({
      ...previous,
      cursors: [...previous.cursors, nextCursor],
    }));
  }


  // ----------------------------------------------------------
  // APRESENTAÇÃO
  // ----------------------------------------------------------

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
          Pacotes
        </Typography>

        <Typography color="text.secondary" sx={{ mt: 1 }}>
          Tempo de observação em UTC · Tamanho original do frame em bytes
        </Typography>

        <Typography
          variant="body2"
          color="text.secondary"
          sx={{ mt: 1 }}
          aria-live="polite"
        >
          {ANALYSIS_IDS.length} captura(s) selecionada(s)
          {" · "}
          Ordenação: {getSortDescription(sort)}
        </Typography>

        {multipleCaptures && (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: "block", mt: 1 }}
          >
            Vista combinada sem remoção de duplicados e sem correção
            dos relógios das capturas.
          </Typography>
        )}
      </Box>

      <PacketFilterBar
        analysisIds={ANALYSIS_IDS}
        applied={filters}
        onApply={applyFilters}
        disabled={loading}
      />

      {error && (
        <Alert
          severity="error"
          sx={{ mb: 2 }}
          action={
            <Button
              color="inherit"
              size="small"
              disabled={loading}
              onClick={() => setRetry((value) => value + 1)}
            >
              Tentar novamente
            </Button>
          }
        >
          {error}
        </Alert>
      )}

      <Paper variant="outlined" sx={{ overflow: "hidden" }}>
        <Box sx={{ height: 4 }}>
          {loading && (
            <LinearProgress aria-label="A carregar pacotes" />
          )}
        </Box>

        <TableContainer sx={{ maxHeight: "65vh" }}>
          <Table
            stickyHeader
            size="small"
            aria-label="Pacotes das capturas selecionadas"
            aria-busy={loading}
            sx={{
              minWidth: multipleCaptures ? 1000 : 800,
              "& td, & th": {
                whiteSpace: "nowrap",
              },
            }}
          >
            <TableHead>
              <TableRow>
                {multipleCaptures && (
                  <TableCell>Captura</TableCell>
                )}

                <TableCell>Tempo do pacote (UTC)</TableCell>

                <TableCell>Source</TableCell>

                <TableCell>Destination</TableCell>

                <TableCell align="right">
                  Tamanho (bytes)
                </TableCell>

                <TableCell
                  sortDirection={
                    protocolSortActive
                      ? protocolSortDirection
                      : false
                  }
                >
                  <TableSortLabel
                    active={protocolSortActive}
                    direction={protocolSortDirection}
                    onClick={changeProtocolSort}
                    disabled={loading}
                    aria-label={
                      "Alterar ordenação por protocolo. " +
                      `Atual: ${getSortDescription(sort)}.`
                    }
                    title="Alternar: tempo do pacote, A–Z e Z–A"
                  >
                    Protocolo
                  </TableSortLabel>
                </TableCell>
              </TableRow>
            </TableHead>

            <TableBody>
              {packets.map((packet) => (
                <TableRow
                  key={`${packet.analysis_id}:${packet.packet_number}`}
                  hover
                >
                  {multipleCaptures && (
                    <TableCell>
                      <Typography variant="body2">
                        {packet.capture_name}
                      </Typography>

                      <Typography
                        variant="caption"
                        color="text.secondary"
                      >
                        {packet.capture_id.slice(0, 8)}
                      </Typography>
                    </TableCell>
                  )}

                  <TableCell sx={{ fontFamily: "monospace" }}>
                    {formatTimestamp(packet.timestamp)}
                  </TableCell>

                  <TableCell sx={{ fontFamily: "monospace" }}>
                    {packet.source || "—"}
                  </TableCell>

                  <TableCell sx={{ fontFamily: "monospace" }}>
                    {packet.destination || "—"}
                  </TableCell>

                  <TableCell align="right">
                    {packet.size_bytes}
                  </TableCell>

                  <TableCell>
                    <Chip
                      label={packet.protocol || "unknown"}
                      size="small"
                      variant="outlined"
                      color="primary"
                    />
                  </TableCell>
                </TableRow>
              ))}

              {packets.length === 0 && (
                <TableRow>
                  <TableCell
                    colSpan={columnCount}
                    align="center"
                    sx={{ py: 6, color: "text.secondary" }}
                  >
                    {loading
                      ? "A carregar pacotes…"
                      : error
                        ? "Os dados não puderam ser carregados."
                        : filtersActive
                          ? "Nenhum pacote corresponde aos filtros."
                          : "Não existem pacotes nesta seleção."}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>

        <Stack
          direction={{ xs: "column", sm: "row" }}
          justifyContent="space-between"
          alignItems={{ xs: "stretch", sm: "center" }}
          spacing={2}
          sx={{
            p: 2,
            borderTop: 1,
            borderColor: "divider",
          }}
        >
          <Typography
            variant="body2"
            color="text.secondary"
            aria-live="polite"
          >
            Página {pageNumber}
            {" · "}

            {loading
              ? "A carregar…"
              : error
                ? "Erro ao carregar"
                : `${packets.length} ${
                    packets.length === 1
                      ? "pacote apresentado"
                      : "pacotes apresentados"
                  }`}

            {totalPackets !== null && !filtersActive && (
              <>
                {" · "}
                {totalPackets.toLocaleString("pt-PT")}{" "}
                {totalPackets === 1
                  ? "pacote no total"
                  : "pacotes no total"}
              </>
            )}

            {totalPackets !== null &&
              matchedPackets !== null &&
              filtersActive && (
                <>
                  {" · "}
                  {matchedPackets.toLocaleString("pt-PT")} de{" "}
                  {totalPackets.toLocaleString("pt-PT")}{" "}
                  {matchedPackets === 1
                    ? "pacote corresponde aos filtros"
                    : "pacotes correspondem aos filtros"}
                </>
              )}
          </Typography>

          <Stack direction="row" spacing={1}>
            <Button
              variant="outlined"
              disabled={loading || pageNumber === 1}
              onClick={previousPage}
            >
              Anterior
            </Button>

            <Button
              variant="contained"
              disabled={
                loading ||
                !hasMore ||
                nextCursor == null ||
                Boolean(error)
              }
              onClick={nextPage}
            >
              Seguinte
            </Button>
          </Stack>
        </Stack>
      </Paper>

      <Box sx={{ mt: 2 }}>
        <PacketStatistics
          analysisIds={ANALYSIS_IDS}
          filterQuery={appliedFiltersKey}
          filtersActive={filtersActive}
          formatTimestamp={formatTimestamp}
        />
      </Box>

      <EndpointTables analysisIds={ANALYSIS_IDS} />

      <ProtocolDistribution analysisIds={ANALYSIS_IDS} />
    </Container>
  );
}


// ============================================================
// NAVEGAÇÃO PRINCIPAL
// ============================================================

export default function App() {
  const requestedView = pageParams.get("view");

  const view = ["upload", "modbus", "devices", "communications"].includes(requestedView)
    ? requestedView
    : "packets";

  function pageHref(targetView) {
    const params = new URLSearchParams();

    for (const id of ANALYSIS_IDS) {
      params.append("analysis_ids", id);
    }

    if (targetView !== "packets") {
      params.set("view", targetView);
    }

    const query = params.toString();

    return query ? `/?${query}` : "/";
  }

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />

      <Container maxWidth="xl" sx={{ pt: 2 }}>
        <Stack direction="row" spacing={1}>
          <Button
            component="a"
            href={pageHref("upload")}
            variant={view === "upload" ? "outlined" : "text"}
          >
            Upload
          </Button>

          <Button
            component="a"
            href={pageHref("packets")}
            variant={view === "packets" ? "outlined" : "text"}
          >
            Pacotes
          </Button>

          <Button
            component="a"
            href={pageHref("modbus")}
            variant={view === "modbus" ? "outlined" : "text"}
          >
            Modbus
          </Button>

          <Button
            component="a"
            href={pageHref("devices")}
            variant={view === "devices" ? "outlined" : "text"}
          >
            Dispositivos
          </Button>

          <Button
            component="a"
            href={pageHref("communications")}
            variant={view === "communications" ? "outlined" : "text"}
          >
            Comunicações
          </Button>
        </Stack>

        {view !== "upload" && (
          <CaptureSelector selectedAnalysisIds={ANALYSIS_IDS} />
        )}
      </Container>

      {view === "upload" ? (
        <UploadPage />
      ) : ANALYSIS_IDS.length === 0 ? (
        <Container maxWidth="xl" sx={{ py: 2 }}>
          <Alert severity="info">
            Seleciona uma ou várias capturas e clica em Aplicar seleção.
          </Alert>
        </Container>
      ) : view === "devices" ? (
        <DevicesPage
          key={ANALYSIS_IDS.join(",")}
          analysisIds={ANALYSIS_IDS}
        />
      ) : view === "communications" ? (
        <CommunicationsPage
          key={ANALYSIS_IDS.join(",")}
          analysisIds={ANALYSIS_IDS}
        />
      ) : view === "modbus" ? (
        <ModbusPage
          key={ANALYSIS_IDS.join(",")}
          analysisIds={ANALYSIS_IDS}
        />
      ) : (
        <PacketPage key={ANALYSIS_IDS.join(",")} />
      )}
    </ThemeProvider>
  );
}
