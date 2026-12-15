import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  LinearProgress,
  Paper,
  Stack,
  Typography,
} from "@mui/material";


const PROTOCOL_LIMIT = 10;


function formatNumber(value) {
  return Number(value).toLocaleString("pt-PT");
}


function formatDecimal(value, digits = 2) {
  return Number(value).toLocaleString("pt-PT", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  });
}


function formatDuration(text) {
  const seconds = Number(text);

  if (!Number.isFinite(seconds)) {
    return text;
  }

  if (seconds < 60) {
    return `${formatDecimal(seconds, 3)} s`;
  }

  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const rest = seconds % 60;

  return [
    days ? `${formatNumber(days)} d` : null,
    hours || days ? `${hours} h` : null,
    minutes || hours || days ? `${minutes} min` : null,
    `${formatDecimal(rest, 3)} s`,
  ]
    .filter(Boolean)
    .join(" ");
}


function Block({ title, children }) {
  return (
    <Box sx={{ minWidth: 0 }}>
      <Typography
        variant="overline"
        color="text.secondary"
        sx={{ display: "block", lineHeight: 1.6 }}
      >
        {title}
      </Typography>
      {children}
    </Box>
  );
}


function Line({ label, value }) {
  return (
    <Stack direction="row" justifyContent="space-between" spacing={2}>
      <Typography variant="body2" color="text.secondary">
        {label}
      </Typography>
      <Typography
        variant="body2"
        sx={{ fontFamily: "monospace", textAlign: "right" }}
      >
        {value}
      </Typography>
    </Stack>
  );
}


export default function PacketStatistics({
  analysisIds,
  filterQuery,
  filtersActive,
  formatTimestamp,
}) {
  const [state, setState] = useState({
    loading: true,
    error: "",
    data: null,
  });
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const params = new URLSearchParams(filterQuery);

    for (const id of analysisIds) {
      params.append("analysis_ids", id);
    }

    async function load() {
      // Manter os valores anteriores visíveis (atenuados) durante o pedido.
      setState((previous) => ({ ...previous, loading: true, error: "" }));

      try {
        const response = await fetch(
          `/api/packets/statistics?${params}`,
          { signal: controller.signal, cache: "no-store" },
        );

        const body = await response.json().catch(() => null);

        if (!response.ok) {
          throw new Error(
            typeof body?.detail === "string"
              ? body.detail
              : `Erro ao carregar as estatísticas: HTTP ${response.status}.`,
          );
        }

        if (
          !body ||
          !Number.isInteger(body.matched_packets) ||
          !Array.isArray(body.protocols)
        ) {
          throw new Error("A API devolveu uma resposta inesperada.");
        }

        if (!controller.signal.aborted) {
          setState({ loading: false, error: "", data: body });
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setState({
            loading: false,
            error: err.message || "Estatísticas indisponíveis.",
            data: null,
          });
        }
      }
    }

    load();

    return () => controller.abort();
  }, [analysisIds, filterQuery, retry]);

  const { loading, error, data } = state;
  const shownProtocols = data ? data.protocols.slice(0, PROTOCOL_LIMIT) : [];
  const hiddenProtocols = data
    ? data.protocols.length - shownProtocols.length
    : 0;

  return (
    <Paper
      variant="outlined"
      sx={{ mb: 2, overflow: "hidden" }}
      aria-label="Estatísticas da seleção"
      aria-busy={loading}
    >
      <Box sx={{ height: 4 }}>
        {loading && <LinearProgress aria-label="A carregar estatísticas" />}
      </Box>

      <Box sx={{ p: 2 }}>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          {filtersActive
            ? "Estatísticas da seleção filtrada"
            : "Estatísticas da seleção"}
        </Typography>

        {error && (
          <Alert
            severity="warning"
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

        {data && data.matched_packets === 0 && (
          <Typography variant="body2" color="text.secondary">
            Nenhum pacote corresponde aos filtros.
          </Typography>
        )}

        {data && data.matched_packets > 0 && (
          <Box
            sx={{
              display: "grid",
              gap: 3,
              gridTemplateColumns: {
                xs: "1fr",
                md: "1fr 1fr",
                lg: "1fr 1fr 1.4fr",
              },
              opacity: loading ? 0.5 : 1,
            }}
          >
            <Block title="Intervalo temporal (UTC)">
              <Line
                label="Primeiro"
                value={formatTimestamp(data.time.first_seen)}
              />
              <Line
                label="Último"
                value={formatTimestamp(data.time.last_seen)}
              />
              <Line
                label="Duração"
                value={formatDuration(data.time.duration_seconds)}
              />
              <Line
                label="Pacotes"
                value={
                  filtersActive
                    ? `${formatNumber(data.matched_packets)} de ${formatNumber(
                        data.total_packets,
                      )}`
                    : formatNumber(data.matched_packets)
                }
              />
              {data.capture_count > 1 && (
                <Typography variant="caption" color="text.secondary">
                  Várias capturas: relógios não corrigidos.
                </Typography>
              )}
            </Block>

            <Block title="Tamanho do frame (bytes)">
              <Line label="Mínimo" value={formatNumber(data.sizes.min)} />
              <Line label="Mediana" value={formatNumber(data.sizes.median)} />
              <Line label="Média" value={formatDecimal(data.sizes.mean)} />
              <Line label="Máximo" value={formatNumber(data.sizes.max)} />
              <Line
                label="Total"
                value={formatNumber(data.sizes.total_bytes)}
              />
            </Block>

            <Block title="Protocolo principal">
              <Stack spacing={0.75}>
                {shownProtocols.map((item) => (
                  <Box key={item.protocol}>
                    <Stack
                      direction="row"
                      justifyContent="space-between"
                      spacing={2}
                    >
                      <Typography variant="body2">{item.protocol}</Typography>
                      <Typography
                        variant="body2"
                        color="text.secondary"
                        sx={{ fontFamily: "monospace" }}
                        title={
                          `${formatNumber(item.byte_count)} bytes ` +
                          `(${formatDecimal(item.byte_percentage)} %)`
                        }
                      >
                        {formatNumber(item.packet_count)} ·{" "}
                        {formatDecimal(item.packet_percentage)} %
                      </Typography>
                    </Stack>
                    <LinearProgress
                      variant="determinate"
                      value={Number(item.packet_percentage)}
                      aria-label={`${item.protocol}: ${item.packet_percentage} % dos pacotes`}
                      sx={{ height: 6, borderRadius: 3 }}
                    />
                  </Box>
                ))}

                {hiddenProtocols > 0 && (
                  <Typography variant="caption" color="text.secondary">
                    + {hiddenProtocols} protocolo(s) com menos pacotes
                  </Typography>
                )}
              </Stack>
            </Block>
          </Box>
        )}
      </Box>
    </Paper>
  );
}
