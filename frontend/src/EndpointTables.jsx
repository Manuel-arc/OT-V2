import { Fragment, useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  IconButton,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";

const PAGE_SIZE = 10;

function formatNumber(value) {
  return Number(value ?? 0).toLocaleString("pt-PT");
}

// Carregamento partilhado pelas tabelas e pelos detalhes.
function useApiPage(url) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    async function load() {
      setLoading(true);
      setError("");
      setData(null);

      try {
        const response = await fetch(url, {
          signal: controller.signal,
        });

        if (!response.ok) {
          const body = await response.json().catch(() => null);

          throw new Error(
            typeof body?.detail === "string"
              ? body.detail
              : `Erro ao carregar os dados: HTTP ${response.status}.`,
          );
        }

        const result = await response.json();

        if (
          !Array.isArray(result.items) ||
          typeof result.has_more !== "boolean"
        ) {
          throw new Error("Resposta inesperada da API.");
        }

        if (!controller.signal.aborted) {
          setData(result);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message || "Não foi possível carregar os dados.");
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    load();

    return () => controller.abort();
  }, [url, attempt]);

  return {
    data,
    loading,
    error,
    retry: () => setAttempt((value) => value + 1),
  };
}

function ErrorMessage({ message, onRetry }) {
  return (
    <Alert
      severity="error"
      action={
        <Button color="inherit" size="small" onClick={onRetry}>
          Tentar novamente
        </Button>
      }
    >
      {message}
    </Alert>
  );
}

function Pagination({ offset, data, loading, error, onChange }) {
  return (
    <Stack
      direction="row"
      justifyContent="space-between"
      alignItems="center"
      spacing={2}
      sx={{ p: 2 }}
    >
      <Typography variant="body2" color="text.secondary">
        Página {Math.floor(offset / PAGE_SIZE) + 1}
      </Typography>

      <Stack direction="row" spacing={1}>
        <Button
          size="small"
          disabled={loading || offset === 0}
          onClick={() => onChange(Math.max(0, offset - PAGE_SIZE))}
        >
          Anterior
        </Button>

        <Button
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

function PortDetails({ analysisIds, direction, ip }) {
  const [offset, setOffset] = useState(0);

  const params = new URLSearchParams({
    ip,
    limit: String(PAGE_SIZE),
    offset: String(offset),
  });

  for (const id of analysisIds) {
    params.append("analysis_ids", id);
  }

  const url = `/api/endpoints/${direction}/ports?${params}`;

  const { data, loading, error, retry } = useApiPage(url);

  const portLabel =
    direction === "source" ? "Porta de origem" : "Porta de destino";

  return (
    <Box sx={{ p: 2, bgcolor: "background.default" }}>
      <Typography variant="subtitle2" sx={{ mb: 2 }}>
        Portas observadas — {ip}
      </Typography>

      {loading && (
        <Stack direction="row" spacing={1} alignItems="center">
          <CircularProgress size={18} />
          <Typography variant="body2">A carregar portas…</Typography>
        </Stack>
      )}

      {error && <ErrorMessage message={error} onRetry={retry} />}

      {!loading && !error && (
        <TableContainer>
          <Table size="small" aria-label={`Portas de ${ip}`}>
            <TableHead>
              <TableRow>
                <TableCell>Transporte</TableCell>
                <TableCell>{portLabel}</TableCell>
                <TableCell align="right">Pacotes</TableCell>
              </TableRow>
            </TableHead>

            <TableBody>
              {data?.items.map((item) => (
                <TableRow
                  key={`${item.transport ?? "none"}:${item.port ?? "none"}`}
                >
                  <TableCell>
                    {item.transport?.toUpperCase() || "—"}
                  </TableCell>

                  <TableCell>
                    {item.port == null ? "Sem porta" : item.port}
                  </TableCell>

                  <TableCell align="right">
                    {formatNumber(item.packet_count)}
                  </TableCell>
                </TableRow>
              ))}

              {data?.items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={3} align="center">
                    Não existem dados de portas para este IP.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      )}

      <Pagination
        offset={offset}
        data={data}
        loading={loading}
        error={error}
        onChange={setOffset}
      />
    </Box>
  );
}

function EndpointTable({ analysisIds, direction }) {
  const [offset, setOffset] = useState(0);
  const [expandedIp, setExpandedIp] = useState(null);

  const isSource = direction === "source";
  const title = isSource ? "Origens" : "Destinos";
  const ipLabel = isSource ? "IP de origem" : "IP de destino";
  const packetLabel = isSource ? "Pacotes enviados" : "Pacotes recebidos";

  const params = new URLSearchParams({
    limit: String(PAGE_SIZE),
    offset: String(offset),
  });

  for (const id of analysisIds) {
    params.append("analysis_ids", id);
  }

  const url = `/api/endpoints/${direction}?${params}`;

  const { data, loading, error, retry } = useApiPage(url);

  function changePage(nextOffset) {
    setExpandedIp(null);
    setOffset(nextOffset);
  }

  return (
    <Paper variant="outlined" sx={{ overflow: "hidden", minWidth: 0 }}>
      <Box sx={{ p: 2 }}>
        <Typography variant="h6" fontWeight={700}>
          {title}
        </Typography>

        <Typography variant="body2" color="text.secondary">
          Toda a análise · Expande um IP para consultar as portas.
        </Typography>
      </Box>

      {loading && (
        <Box sx={{ px: 2, pb: 2 }}>
          <CircularProgress
            size={22}
            aria-label={`A carregar ${title.toLowerCase()}`}
          />
        </Box>
      )}

      {error && (
        <Box sx={{ px: 2, pb: 2 }}>
          <ErrorMessage message={error} onRetry={retry} />
        </Box>
      )}

      {!loading && !error && (
        <TableContainer>
          <Table size="small" aria-label={`Resumo de ${title.toLowerCase()}`}>
            <TableHead>
              <TableRow>
                <TableCell sx={{ width: 44 }} />
                <TableCell>{ipLabel}</TableCell>
                <TableCell align="right">Portas observadas</TableCell>
                <TableCell align="right">{packetLabel}</TableCell>
              </TableRow>
            </TableHead>

            <TableBody>
              {data?.items.map((item) => {
                const expanded = expandedIp === item.ip;

                return (
                  <Fragment key={item.ip}>
                    <TableRow hover>
                      <TableCell>
                        <IconButton
                          size="small"
                          aria-expanded={expanded}
                          aria-label={
                            `${expanded ? "Recolher" : "Expandir"} portas de ${item.ip}`
                          }
                          onClick={() =>
                            setExpandedIp(expanded ? null : item.ip)
                          }
                        >
                          <Box component="span" sx={{ fontSize: 14 }}>
                            {expanded ? "▼" : "▶"}
                          </Box>
                        </IconButton>
                      </TableCell>

                      <TableCell
                        sx={{
                          fontFamily: "monospace",
                          whiteSpace: "nowrap",
                        }}
                      >
                        {item.ip}
                      </TableCell>

                      <TableCell align="right">
                        {formatNumber(item.port_count)}

                        {item.packets_without_port > 0 && (
                          <Typography
                            component="span"
                            variant="caption"
                            color="text.secondary"
                            sx={{ display: "block" }}
                          >
                            {formatNumber(item.packets_without_port)} pacotes
                            sem porta
                          </Typography>
                        )}
                      </TableCell>

                      <TableCell align="right">
                        {formatNumber(item.packet_count)}
                      </TableCell>
                    </TableRow>

                    {expanded && (
                      <TableRow>
                        <TableCell colSpan={4} sx={{ p: 0 }}>
                          <PortDetails
                            key={item.ip}
                            analysisIds={analysisIds}
                            direction={direction}
                            ip={item.ip}
                          />
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                );
              })}

              {data?.items.length === 0 && (
                <TableRow>
                  <TableCell colSpan={4} align="center" sx={{ py: 4 }}>
                    Não existem endpoints IP nesta seleção.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>
      )}

      <Pagination
        offset={offset}
        data={data}
        loading={loading}
        error={error}
        onChange={changePage}
      />
    </Paper>
  );
}

export default function EndpointTables({ analysisIds }) {
  const selectionKey = analysisIds.join(",");

  return (
    <Box sx={{ mt: 4 }}>
      <Typography variant="h5" fontWeight={700} sx={{ mb: 1 }}>
        IPs e portas
      </Typography>

      <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
        Contagens das capturas selecionadas, independentes da página
        de pacotes. TCP e UDP são contados separadamente.
      </Typography>

      <Box
        sx={{
          display: "grid",
          gridTemplateColumns: {
            xs: "1fr",
            xl: "repeat(2, minmax(0, 1fr))",
          },
          gap: 3,
        }}
      >
        <EndpointTable
          key={`${selectionKey}:source`}
          analysisIds={analysisIds}
          direction="source"
        />

        <EndpointTable
          key={`${selectionKey}:destination`}
          analysisIds={analysisIds}
          direction="destination"
        />
      </Box>
    </Box>
  );
}
