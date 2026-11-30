import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Dialog,
  DialogActions,
  DialogContent,
  DialogContentText,
  DialogTitle,
  LinearProgress,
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

const STATUS_LABELS = {
  queued: "Na fila",
  processing: "Em processamento",
  completed: "Concluída",
  failed: "Falhada",
};

export default function CaptureManagement() {
  const [captures, setCaptures] = useState([]);
  const [loading, setLoading] = useState(true);
  const [hasMore, setHasMore] = useState(false);

  const [error, setError] = useState("");
  const [notice, setNotice] = useState(null);

  const [selectedCapture, setSelectedCapture] = useState(null);
  const [deleting, setDeleting] = useState(false);
  const [refresh, setRefresh] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    async function loadCaptures() {
      setLoading(true);
      setError("");

      try {
        const response = await fetch("/api/captures?limit=100", {
          signal: controller.signal,
          cache: "no-store",
        });

        const result = await response.json().catch(() => null);

        if (!response.ok) {
          throw new Error(
            typeof result?.detail === "string"
              ? result.detail
              : `Erro ao listar capturas: HTTP ${response.status}.`,
          );
        }

        if (!Array.isArray(result?.items)) {
          throw new Error("Resposta inesperada da API.");
        }

        if (!controller.signal.aborted) {
          setCaptures(result.items);
          setHasMore(result.has_more === true);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message || "Não foi possível listar as capturas.");
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    loadCaptures();

    return () => controller.abort();
  }, [refresh]);

  async function deleteSelectedCapture() {
    if (!selectedCapture || deleting) {
      return;
    }

    setDeleting(true);
    setError("");
    setNotice(null);

    try {
      const response = await fetch(
        `/api/captures/${selectedCapture.capture_id}`,
        { method: "DELETE" },
      );

      const result = await response.json().catch(() => null);

      if (!response.ok) {
        throw new Error(
          typeof result?.detail === "string"
            ? result.detail
            : `Erro ao eliminar: HTTP ${response.status}.`,
        );
      }

      if (result?.database_deleted !== true) {
        throw new Error("A API não confirmou a eliminação dos dados.");
      }

      if (result.file_cleanup_status === "completed") {
        setNotice({
          severity: "success",
          text: "A captura e os resultados foram eliminados. A limpeza do ficheiro está concluída.",
        });
      } else {
        setNotice({
          severity: "warning",
          text:
            "Os dados foram eliminados, mas a limpeza do ficheiro " +
            `está pendente. Identificador da tarefa: ${result.deletion_id}`,
        });
      }

      setSelectedCapture(null);
      setRefresh((value) => value + 1);
    } catch (err) {
      setError(
        (err.message || "Não foi possível confirmar a eliminação.") +
          " Se ocorreu uma falha de comunicação, atualiza a lista antes de repetir.",
      );
    } finally {
      setDeleting(false);
    }
  }

  return (
    <Paper variant="outlined" sx={{ mt: 4, overflow: "hidden" }}>
      <Box sx={{ height: 4 }}>
        {loading && <LinearProgress />}
      </Box>

      <Stack
        direction="row"
        justifyContent="space-between"
        alignItems="center"
        spacing={2}
        sx={{ p: 2 }}
      >
        <Typography variant="h6" fontWeight={700}>
          Capturas guardadas
        </Typography>

        <Button
          disabled={loading || deleting}
          onClick={() => setRefresh((value) => value + 1)}
        >
          Atualizar lista
        </Button>
      </Stack>

      <Box sx={{ px: 2 }}>
        {notice && (
          <Alert severity={notice.severity} sx={{ mb: 2 }}>
            {notice.text}
          </Alert>
        )}

        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {error}
          </Alert>
        )}

        {hasMore && (
          <Alert severity="info" sx={{ mb: 2 }}>
            São apresentados apenas os 100 conteúdos mais recentes
            devolvidos pela listagem.
          </Alert>
        )}
      </Box>

      <TableContainer>
        <Table size="small" aria-label="Gestão de capturas">
          <TableHead>
            <TableRow>
              <TableCell>Captura</TableCell>
              <TableCell>Estado da análise</TableCell>
              <TableCell align="right">Pacotes</TableCell>
              <TableCell align="right">Ações</TableCell>
            </TableRow>
          </TableHead>

          <TableBody>
            {captures.map((capture) => {
              const active = ["queued", "processing"].includes(
                capture.analysis_status,
              );

              return (
                <TableRow key={capture.capture_id} hover>
                  <TableCell>
                    <Typography variant="body2">
                      {capture.original_filename}
                    </Typography>

                    <Typography
                      variant="caption"
                      color="text.secondary"
                      sx={{ display: "block", overflowWrap: "anywhere" }}
                    >
                      {capture.capture_id}
                    </Typography>

                    {capture.upload_count > 1 && (
                      <Typography
                        variant="caption"
                        color="warning.main"
                        sx={{ display: "block" }}
                      >
                        {capture.upload_count} registos antigos deste
                        conteúdo. A ação elimina apenas este registo.
                      </Typography>
                    )}
                  </TableCell>

                  <TableCell>
                    {STATUS_LABELS[capture.analysis_status] || "Sem análise"}
                  </TableCell>

                  <TableCell align="right">
                    {capture.packet_count == null
                      ? "—"
                      : Number(capture.packet_count).toLocaleString("pt-PT")}
                  </TableCell>

                  <TableCell align="right">
                    <Button
                      color="error"
                      disabled={active || deleting || loading}
                      onClick={() => {
                        setError("");
                        setSelectedCapture(capture);
                      }}
                    >
                      Eliminar
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}

            {!loading && !error && captures.length === 0 && (
              <TableRow>
                <TableCell colSpan={4} align="center" sx={{ py: 4 }}>
                  Não existem capturas disponíveis.
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </TableContainer>

      <Dialog
        open={Boolean(selectedCapture)}
        onClose={() => {
          if (!deleting) {
            setSelectedCapture(null);
          }
        }}
        aria-labelledby="delete-capture-title"
      >
        <DialogTitle id="delete-capture-title">
          Eliminar captura definitivamente?
        </DialogTitle>

        <DialogContent>
          <DialogContentText>
            Serão eliminados o ficheiro original e todas as análises
            e resultados associados a esta captura. Esta ação não
            pode ser desfeita na aplicação.
          </DialogContentText>

          <Typography sx={{ mt: 2, overflowWrap: "anywhere" }}>
            {selectedCapture?.original_filename}
          </Typography>

          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ overflowWrap: "anywhere" }}
          >
            {selectedCapture?.capture_id}
          </Typography>

          {selectedCapture?.upload_count > 1 && (
            <Alert severity="warning" sx={{ mt: 2 }}>
              Existem outras cópias antigas deste conteúdo.
              Não serão eliminadas por esta ação e uma delas poderá
              passar a aparecer na lista.
            </Alert>
          )}

          {error && (
            <Alert severity="error" sx={{ mt: 2 }}>
              {error}
            </Alert>
          )}

          {deleting && <LinearProgress sx={{ mt: 2 }} />}
        </DialogContent>

        <DialogActions>
          <Button
            disabled={deleting}
            onClick={() => setSelectedCapture(null)}
          >
            Cancelar
          </Button>

          <Button
            color="error"
            variant="contained"
            disabled={deleting}
            onClick={deleteSelectedCapture}
          >
            {deleting ? "A eliminar…" : "Eliminar definitivamente"}
          </Button>
        </DialogActions>
      </Dialog>
    </Paper>
  );
}
