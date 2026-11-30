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
  ThemeProvider,
  Typography,
  createTheme,
} from "@mui/material";

const ANALYSIS_ID = "abc326dc-063c-4728-afe7-0e7a4ead3641";
const PAGE_SIZE = 50;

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

// Converte apenas os segundos inteiros para Date.
// A fração original é preservada como texto.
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

export default function App() {
  const [packets, setPackets] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  // Cada posição guarda o cursor de início de uma página.
  const [cursors, setCursors] = useState([0]);

  const [hasMore, setHasMore] = useState(false);
  const [nextAfter, setNextAfter] = useState(null);
  const [retry, setRetry] = useState(0);

  const pageNumber = cursors.length;
  const currentAfter = cursors[cursors.length - 1];

  useEffect(() => {
    const controller = new AbortController();

    async function loadPackets() {
      setLoading(true);
      setError("");
      setPackets([]);
      setHasMore(false);
      setNextAfter(null);

      const params = new URLSearchParams({
        after: String(currentAfter),
        limit: String(PAGE_SIZE),
      });

      try {
        const response = await fetch(
          `/api/analyses/${ANALYSIS_ID}/packets?${params}`,
          { signal: controller.signal },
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

        if (!Array.isArray(data.items)) {
          throw new Error("A API devolveu uma resposta inesperada.");
        }

        if (!controller.signal.aborted) {
          setPackets(data.items);
          setHasMore(data.has_more === true);
          setNextAfter(data.next_after);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message || "Não foi possível carregar os pacotes.");
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadPackets();

    return () => controller.abort();
  }, [currentAfter, retry]);

  function previousPage() {
    if (loading || cursors.length <= 1) {
      return;
    }

    setLoading(true);
    setCursors((previous) => previous.slice(0, -1));
  }

  function nextPage() {
    if (loading || !hasMore || nextAfter == null) {
      return;
    }

    setLoading(true);
    setCursors((previous) => [...previous, nextAfter]);
  }

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />

      <Container maxWidth="xl" sx={{ py: 4 }}>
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
        </Box>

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
              aria-label="Pacotes da análise"
              aria-busy={loading}
              sx={{
                minWidth: 800,
                "& td, & th": {
                  whiteSpace: "nowrap",
                },
              }}
            >
              <TableHead>
                <TableRow>
                  <TableCell>Tempo do pacote (UTC)</TableCell>
                  <TableCell>Source</TableCell>
                  <TableCell>Destination</TableCell>
                  <TableCell align="right">Tamanho (bytes)</TableCell>
                  <TableCell>Protocolo</TableCell>
                </TableRow>
              </TableHead>

              <TableBody>
                {packets.map((packet) => (
                  <TableRow
                    key={packet.packet_number}
                    hover
                  >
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
                      colSpan={5}
                      align="center"
                      sx={{ py: 6, color: "text.secondary" }}
                    >
                      {loading
                        ? "A carregar pacotes…"
                        : error
                          ? "Os dados não puderam ser carregados."
                          : "Não existem pacotes nesta página."}
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </TableContainer>

          <Stack
            direction="row"
            justifyContent="space-between"
            alignItems="center"
            spacing={2}
            sx={{ p: 2, borderTop: 1, borderColor: "divider" }}
          >
            <Typography
              variant="body2"
              color="text.secondary"
              aria-live="polite"
            >
              Página {pageNumber} ·{" "}
              {loading ? "A carregar" : `${packets.length} pacotes`}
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
                  loading || !hasMore || nextAfter == null || Boolean(error)
                }
                onClick={nextPage}
              >
                Seguinte
              </Button>
            </Stack>
          </Stack>
        </Paper>
      </Container>
    </ThemeProvider>
  );
}
