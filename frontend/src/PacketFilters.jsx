import { useEffect, useState } from "react";
import {
  Autocomplete,
  Box,
  Button,
  Paper,
  Stack,
  TextField,
  Typography,
} from "@mui/material";

import { EMPTY_FILTERS, filtersKey } from "./packetFilterUrl";


function sizeError(value) {
  if (value.trim() === "") {
    return "";
  }

  return /^\d+$/.test(value.trim()) ? "" : "Número inteiro ≥ 0";
}


// ============================================================
// BARRA DE FILTROS
// ============================================================

export default function PacketFilterBar({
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

    fetch(`/api/protocol-distribution?${params}`, {
      signal: controller.signal,
      cache: "no-store",
    })
      .then((response) => {
        if (!response.ok) {
          throw new Error(`HTTP ${response.status}`);
        }
        return response.json();
      })
      .then((data) => {
        setProtocolOptions(
          Array.isArray(data.items) ? data.items : [],
        );
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setOptionsError(
            "Lista de protocolos indisponível.",
          );
        }
      });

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

  const minError = sizeError(draft.minSize);
  const maxError = sizeError(draft.maxSize);

  const rangeError =
    !minError &&
    !maxError &&
    draft.minSize.trim() !== "" &&
    draft.maxSize.trim() !== "" &&
    Number(draft.minSize) > Number(draft.maxSize)
      ? "Mínimo maior do que o máximo"
      : "";

  const invalid = Boolean(minError || maxError || rangeError);
  const changed = filtersKey(draft) !== filtersKey(applied);
  const appliedActive = filtersKey(applied) !== "";
  const draftActive = filtersKey(draft) !== "";

  function update(field, value) {
    setDraft((previous) => ({ ...previous, [field]: value }));
  }

  function submit(event) {
    event.preventDefault();

    if (!invalid && changed) {
      onApply({
        ...draft,
        minSize: draft.minSize.trim(),
        maxSize: draft.maxSize.trim(),
        source: draft.source.trim(),
        destination: draft.destination.trim(),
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
      aria-label="Filtros de pacotes"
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
            lg: "2fr 1.5fr 1.5fr 1fr 1fr",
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
              helperText={optionsError || "Um ou vários"}
            />
          )}
        />

        <TextField
          size="small"
          label="Origem"
          value={draft.source}
          onChange={(event) => update("source", event.target.value)}
          helperText="IP, rede CIDR ou MAC"
          slotProps={{ htmlInput: { maxLength: 64, spellCheck: false } }}
        />

        <TextField
          size="small"
          label="Destino"
          value={draft.destination}
          onChange={(event) => update("destination", event.target.value)}
          helperText="IP, rede CIDR ou MAC"
          slotProps={{ htmlInput: { maxLength: 64, spellCheck: false } }}
        />

        <TextField
          size="small"
          label="Tamanho mín."
          value={draft.minSize}
          onChange={(event) => update("minSize", event.target.value)}
          error={Boolean(minError || rangeError)}
          helperText={minError || rangeError || "bytes"}
          slotProps={{ htmlInput: { inputMode: "numeric" } }}
        />

        <TextField
          size="small"
          label="Tamanho máx."
          value={draft.maxSize}
          onChange={(event) => update("maxSize", event.target.value)}
          error={Boolean(maxError)}
          helperText={maxError || "bytes"}
          slotProps={{ htmlInput: { inputMode: "numeric" } }}
        />
      </Box>

      <Stack direction="row" spacing={1} sx={{ mt: 1.5 }}>
        <Button
          type="submit"
          variant="contained"
          disabled={disabled || invalid || !changed}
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

        {changed && !invalid && (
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
