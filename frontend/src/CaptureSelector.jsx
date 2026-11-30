import { useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Checkbox,
  FormControl,
  InputLabel,
  ListItemText,
  MenuItem,
  Select,
  Stack,
  Typography,
} from "@mui/material";

export default function CaptureSelector({ selectedAnalysisIds }) {
  const [captures, setCaptures] = useState([]);
  const [draftIds, setDraftIds] = useState(selectedAnalysisIds);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [hasMore, setHasMore] = useState(false);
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

        const data = await response.json();

        if (!response.ok) {
          throw new Error(
            typeof data?.detail === "string"
              ? data.detail
              : `Erro HTTP ${response.status}`,
          );
        }

        if (!Array.isArray(data.items)) {
          throw new Error("Resposta inesperada da API.");
        }

        if (!controller.signal.aborted) {
          setCaptures(data.items);
          setHasMore(data.has_more === true);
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

  const available = captures.filter(
    (capture) =>
      capture.analysis_status === "completed" &&
      capture.analysis_id,
  );

  const availableIds = new Set(
    available.map((capture) => capture.analysis_id),
  );

  const selectionUnavailable = draftIds.some(
    (id) => !availableIds.has(id),
  );

  const totalPackets = available
    .filter((capture) => draftIds.includes(capture.analysis_id))
    .reduce(
      (total, capture) => total + Number(capture.packet_count ?? 0),
      0,
    );

  function changeSelection(event) {
    const value = event.target.value;

    setDraftIds(
      typeof value === "string" ? value.split(",") : value,
    );
  }

  function applySelection() {
    const currentParams = new URLSearchParams(window.location.search);
    const params = new URLSearchParams();

    if (currentParams.get("view") === "modbus") {
      params.set("view", "modbus");
    }

    for (const id of [...new Set(draftIds)].sort()) {
      params.append("analysis_ids", id);
    }

    const query = params.toString();

    window.location.assign(query ? `/?${query}` : "/");
  }

  return (
    <Box sx={{ my: 3 }}>
      <Typography variant="subtitle1" fontWeight={700} sx={{ mb: 1 }}>
        Capturas a apresentar
      </Typography>

      <Stack spacing={2}>
        <FormControl fullWidth size="small" disabled={loading || Boolean(error)}>
          <InputLabel id="capture-multiple-label">
            Selecionar capturas
          </InputLabel>

          <Select
            labelId="capture-multiple-label"
            label="Selecionar capturas"
            multiple
            value={draftIds}
            onChange={changeSelection}
            renderValue={(selected) =>
              `${selected.length} captura(s) selecionada(s)`
            }
            MenuProps={{
              PaperProps: {
                sx: { maxHeight: 400 },
              },
            }}
          >
            {available.map((capture) => (
              <MenuItem
                key={capture.capture_id}
                value={capture.analysis_id}
              >
                <Checkbox
                  checked={draftIds.includes(capture.analysis_id)}
                />

                <ListItemText
                  primary={capture.original_filename}
                  secondary={
                    `${Number(capture.packet_count).toLocaleString("pt-PT")} pacotes` +
                    ` · ${capture.capture_id.slice(0, 8)}`
                  }
                />
              </MenuItem>
            ))}
          </Select>
        </FormControl>

        <Stack direction="row" spacing={1} useFlexGap flexWrap="wrap">
          <Button
            variant="outlined"
            disabled={loading || Boolean(error) || available.length === 0}
            onClick={() =>
              setDraftIds(available.map((capture) => capture.analysis_id))
            }
          >
            Selecionar todas
          </Button>

          <Button
            disabled={loading}
            onClick={() => setDraftIds([])}
          >
            Limpar seleção
          </Button>

          <Button
            variant="contained"
            disabled={
              loading ||
              Boolean(error) ||
              selectionUnavailable
            }
            onClick={applySelection}
          >
            Aplicar seleção
          </Button>

          <Button
            disabled={loading}
            onClick={() => setRefresh((value) => value + 1)}
          >
            Atualizar lista
          </Button>
        </Stack>

        {!loading && !error && (
          <Typography variant="body2" color="text.secondary">
            Seleção preparada: {draftIds.length} captura(s)
            {!selectionUnavailable && (
              <>
                {" · "}
                {totalPackets.toLocaleString("pt-PT")} pacotes
              </>
            )}
            {" · "}Clica em Aplicar seleção para atualizar as tabelas.
          </Typography>
        )}

        {error && <Alert severity="error">{error}</Alert>}

        {!loading && !error && available.length === 0 && (
          <Alert severity="info">
            Não existem capturas com a análise mais recente concluída
            nesta lista.
          </Alert>
        )}

        {!loading && !error && selectionUnavailable && (
          <Alert severity="warning">
            A seleção contém uma análise que não está disponível nesta
            lista. Limpa a seleção e escolhe novamente as capturas.
          </Alert>
        )}

        {hasMore && (
          <Alert severity="warning">
            Estão listadas apenas as 100 capturas mais recentes.
            Selecionar todas aplica-se apenas às capturas disponíveis
            nesta lista.
          </Alert>
        )}
      </Stack>
    </Box>
  );
}
