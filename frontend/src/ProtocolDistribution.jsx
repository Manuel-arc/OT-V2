import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  LinearProgress,
  Paper,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Typography,
} from "@mui/material";

const percentageFormatter = new Intl.NumberFormat("pt-PT", {
  style: "percent",
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});

function formatPercentage(value) {
  const percentage = Number(value);

  if (!Number.isFinite(percentage)) {
    return "—";
  }

  // A API devolve valores entre 0 e 100.
  // Intl.NumberFormat espera uma proporção entre 0 e 1.
  return percentageFormatter.format(percentage / 100);
}

export default function ProtocolDistribution({ analysisIds }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const selectionKey = analysisIds.join(",");
  
  useEffect(() => {
    const controller = new AbortController();

    async function loadDistribution() {
      setLoading(true);
      setError("");
      setData(null);

      try {
        const params = new URLSearchParams();

        for (const id of selectionKey.split(",")) {
          params.append("analysis_ids", id);
        }

        const response = await fetch(
          `/api/protocol-distribution?${params}`,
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
              : `Erro ao carregar a distribuição: HTTP ${response.status}.`,
          );
        }

        const result = await response.json();

        if (!Array.isArray(result.items)) {
          throw new Error("A API devolveu uma resposta inesperada.");
        }

        if (!controller.signal.aborted) {
          setData(result);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(
            err.message || "Não foi possível carregar a distribuição.",
          );
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadDistribution();

    return () => controller.abort();
  }, [selectionKey, attempt]);

  return (
    <Paper
      variant="outlined"
      sx={{ mt: 4, overflow: "hidden" }}
    >
      <Box sx={{ height: 4 }}>
        {loading && (
          <LinearProgress
            aria-label="A carregar distribuição de protocolos"
          />
        )}
      </Box>

      <Box sx={{ p: 2 }}>
        <Typography variant="h6" fontWeight={700}>
          Distribuição de protocolos
        </Typography>

        <Typography
          variant="body2"
          color="text.secondary"
          sx={{ mt: 0.5 }}
        >
          Percentagem de pacotes por protocolo principal em toda a análise.
        </Typography>

        {!loading && !error && data && (
          <Typography
            variant="body2"
            color="text.secondary"
            sx={{ mt: 1 }}
          >
            Total: {Number(data.total_packets).toLocaleString("pt-PT")} pacotes
          </Typography>
        )}
      </Box>

      {error && (
        <Box sx={{ px: 2, pb: 2 }}>
          <Alert
            severity="error"
            action={
              <Button
                color="inherit"
                size="small"
                onClick={() => setAttempt((value) => value + 1)}
              >
                Tentar novamente
              </Button>
            }
          >
            {error}
          </Alert>
        </Box>
      )}

      <TableContainer sx={{ maxHeight: 400 }}>
        <Table
          stickyHeader
          size="small"
          aria-label="Distribuição de protocolos"
          aria-busy={loading}
        >
          <TableHead>
            <TableRow>
              <TableCell>Protocolo</TableCell>
              <TableCell align="right">Percentagem</TableCell>
            </TableRow>
          </TableHead>

          <TableBody>
            {data?.items.map((item) => (
              <TableRow key={item.protocol} hover>
                <TableCell>{item.protocol}</TableCell>

                <TableCell align="right">
                  {formatPercentage(item.percentage)}
                </TableCell>
              </TableRow>
            ))}

            {!error && (!data || data.items.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={2}
                  align="center"
                  sx={{ py: 4, color: "text.secondary" }}
                >
                  {loading
                    ? "A carregar distribuição…"
                    : "Não existem pacotes para apresentar."}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </TableContainer>

      <Typography
        variant="caption"
        color="text.secondary"
        sx={{ display: "block", p: 2 }}
      >
        Cada pacote pertence a um único protocolo principal. O
        arredondamento pode fazer a soma apresentada diferir ligeiramente
        de 100%.
      </Typography>
    </Paper>
  );
}
