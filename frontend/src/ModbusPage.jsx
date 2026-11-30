import { Fragment, useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Container,
  IconButton,
  LinearProgress,
  MenuItem,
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


const PAGE_SIZE = 20;

const OUTCOME_LABELS = {
  normal_response: "Resposta normal",
  exception_response: "Resposta de exceção",
  no_response_observed: "Sem resposta correlacionada",
  ambiguous: "Associação ambígua",
};

const OUTCOME_COLORS = {
  normal_response: "success",
  exception_response: "warning",
  no_response_observed: "default",
  ambiguous: "warning",
};


function formatNumber(value) {
  return Number(value ?? 0).toLocaleString("pt-PT");
}


function formatTimestamp(value) {
  if (value == null) {
    return "—";
  }

  const match = /^(\d+)(?:\.(\d+))?$/.exec(String(value));

  if (!match) {
    return String(value);
  }

  const date = new Date(Number(match[1]) * 1000);

  if (Number.isNaN(date.getTime())) {
    return String(value);
  }

  const text = date
    .toISOString()
    .slice(0, 19)
    .replace("T", " ");

  return match[2] ? `${text}.${match[2]}` : text;
}


function formatResponseTime(value) {
  if (value == null) {
    return "—";
  }

  const seconds = Number(value);

  if (!Number.isFinite(seconds)) {
    return "—";
  }

  return `${(seconds * 1000).toLocaleString("pt-PT", {
    minimumFractionDigits: 3,
    maximumFractionDigits: 6,
  })} ms`;
}


function buildUrl(path, analysisIds, extra = {}) {
  const params = new URLSearchParams();

  for (const id of analysisIds) {
    params.append("analysis_ids", id);
  }

  for (const [name, value] of Object.entries(extra)) {
    params.set(name, String(value));
  }

  return `/api${path}?${params}`;
}


// Suporta também os erros estruturados HTTP 409
// devolvidos pelos endpoints Modbus.
function getErrorMessage(body, status) {
  const detail = body?.detail;

  if (typeof detail === "string") {
    return detail;
  }

  if (detail && typeof detail.message === "string") {
    const analyses = Array.isArray(detail.analyses)
      ? detail.analyses
      : [];

    const unavailable = analyses.filter(
      (item) =>
        item.module_status !== "completed" ||
        (
          detail.required_module_version &&
          item.module_version !== detail.required_module_version
        ),
    );

    const description = unavailable
      .map(
        (item) =>
          `${item.capture_name} — ${item.module_status}` +
          ` (${item.analysis_id.slice(0, 8)})`,
      )
      .join("; ");

    return description
      ? `${detail.message} ${description}`
      : detail.message;
  }

  return `Não foi possível carregar os dados: HTTP ${status}.`;
}


function useApi(url) {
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
          cache: "no-store",
        });

        const body = await response.json().catch(() => null);

        if (!response.ok) {
          throw new Error(getErrorMessage(body, response.status));
        }

        if (!body || typeof body !== "object") {
          throw new Error("A API devolveu uma resposta inesperada.");
        }

        if (!controller.signal.aborted) {
          setData(body);
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setError(err.message || "Erro de comunicação com a API.");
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


function ErrorMessage({ error, onRetry }) {
  return (
    <Alert
      severity="error"
      sx={{ m: 2 }}
      action={
        <Button color="inherit" size="small" onClick={onRetry}>
          Atualizar
        </Button>
      }
    >
      {error}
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
          disabled={loading || offset === 0}
          onClick={() => onChange(Math.max(0, offset - PAGE_SIZE))}
        >
          Anterior
        </Button>

        <Button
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


function SummaryCards({ totals }) {
  const metrics = [
    ["Frames Modbus", totals.modbus_packet_count],
    ["Pedidos suportados", totals.supported_requests],
    ["Pedidos apenas de leitura", totals.supported_read_requests],
    ["Pedidos apenas de escrita", totals.supported_write_requests],

    ["Leituras de bits — FC 1/2", totals.bit_read_requests],
    ["Leituras de registos — FC 3/4", totals.register_read_requests],

    ["Escritas simples — FC 5/6", totals.single_write_requests],
    ["Escritas múltiplas — FC 15/16", totals.multiple_write_requests],
    
    ["Escritas com máscaras - FC22", totals.mask_write_requests],
    
    ["Leitura e escrita — FC23", totals.read_write_requests],

    ["Escritas múltiplas de coils", totals.multiple_coil_write_requests],
    [
      "Escritas múltiplas de registos",
      totals.multiple_register_write_requests,
    ],

    ["Respostas normais", totals.normal_responses],
    ["Respostas de exceção", totals.exception_responses],
    [
      "Pedidos sem resposta correlacionada",
      totals.requests_without_correlated_response,
    ],
    ["Operações ambíguas", totals.ambiguous_operations],
    [
      "Frames não associados/não suportados",
      totals.unmatched_or_unsupported_frames,
    ],
  ];

  return (
    <Box
      sx={{
        display: "grid",
        gridTemplateColumns: {
          xs: "1fr",
          sm: "repeat(2, minmax(0, 1fr))",
          lg: "repeat(4, minmax(0, 1fr))",
        },
        gap: 2,
        mb: 3,
      }}
    >
      {metrics.map(([label, value]) => (
        <Paper key={label} variant="outlined" sx={{ p: 2 }}>
          <Typography color="text.secondary" variant="body2">
            {label}
          </Typography>

          <Typography variant="h4" fontWeight={700} sx={{ mt: 1 }}>
            {formatNumber(value)}
          </Typography>
        </Paper>
      ))}
    </Box>
  );
}

function formatWriteValue(rawValue, functionCode) {
  if (rawValue == null) {
    return "Não disponível";
  }

  const value = Number(rawValue);

  if (
    !Number.isInteger(value) ||
    value < 0 ||
    value > 65535
  ) {
    return "Valor inesperado";
  }

  const hexadecimal = value
    .toString(16)
    .toUpperCase()
    .padStart(4, "0");

  if (functionCode === 5) {
    if (value === 0) {
      return `OFF — 0x${hexadecimal}`;
    }

    if (value === 65280) {
      return `ON — 0x${hexadecimal}`;
    }

    return `Valor inválido para coil — 0x${hexadecimal}`;
  }

  return `${value.toLocaleString("pt-PT")} — 0x${hexadecimal}`;
}

function MultipleWriteDetails({ operation }) {
  const isCoilWrite = operation.function_code === 15;

  const requestedValues = isCoilWrite
    ? operation.requested_bit_values
    : operation.requested_register_values;

  function formatRequestedValues() {
    if (requestedValues == null) {
      return "Não disponíveis";
    }

    if (!Array.isArray(requestedValues)) {
      return "Formato inesperado";
    }

    return requestedValues
      .map((value, index) => {
        const address = operation.start_address + index;

        const displayedValue = isCoilWrite
          ? value === true
            ? "ON — 1 (true)"
            : value === false
              ? "OFF — 0 (false)"
              : "Valor inesperado"
          : String(value);

        return `Endereço ${address}: ${displayedValue}`;
      })
      .join("\n");
  }

  const hasValidatedEcho =
    operation.outcome === "normal_response" &&
    operation.echoed_start_address != null &&
    operation.echoed_quantity != null;

  return (
    <Stack spacing={1.5}>
      <Typography variant="subtitle2">
        {isCoilWrite
          ? "Estados solicitados dos coils"
          : "Valores solicitados dos registos"}
      </Typography>

      <Typography variant="body2">
        Endereço inicial: {operation.start_address}
        {" · "}
        Quantidade: {operation.quantity}{" "}
        {isCoilWrite ? "bits" : "registos"}
      </Typography>

      <Box
        component="pre"
        sx={{
          m: 0,
          p: 1.5,
          overflow: "auto",
          maxHeight: 300,
          bgcolor: "background.paper",
          borderRadius: 1,
        }}
      >
        {formatRequestedValues()}
      </Box>

      <Paper variant="outlined" sx={{ p: 2 }}>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          Eco da resposta validada
        </Typography>

        {hasValidatedEcho ? (
          <Stack spacing={0.5}>
            <Typography variant="body2">
              Endereço inicial: {operation.echoed_start_address}
            </Typography>

            <Typography variant="body2">
              Quantidade: {operation.echoed_quantity}{" "}
              {isCoilWrite ? "bits" : "registos"}
            </Typography>
          </Stack>
        ) : (
          <Typography variant="body2" color="text.secondary">
            Não existe eco normal validado para esta operação.
          </Typography>
        )}
      </Paper>

      <Alert severity="info">
        Os valores apresentados são os solicitados no pedido.
        A resposta normal ecoa apenas o endereço inicial e a
        quantidade. Não devolve os valores escritos nem comprova
        alteração física do processo.
      </Alert>
    </Stack>
  );
}

function formatMask(value) {
  if (value == null) {
    return "Não disponível";
  }

  const number = Number(value);

  if (
    !Number.isInteger(number) ||
    number < 0 ||
    number > 65535
  ) {
    return "Valor inesperado";
  }

  const hexadecimal = number
    .toString(16)
    .toUpperCase()
    .padStart(4, "0");

  return `0x${hexadecimal} — ${number.toLocaleString("pt-PT")}`;
}


function MaskWriteDetails({ operation }) {
  const hasValidatedEcho =
    operation.outcome === "normal_response" &&
    operation.echoed_mask_address != null &&
    operation.echoed_and_mask != null &&
    operation.echoed_or_mask != null;

  return (
    <Stack spacing={2}>
      <Paper variant="outlined" sx={{ p: 2 }}>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          Pedido — máscaras solicitadas
        </Typography>

        <Stack spacing={0.5}>
          <Typography variant="body2">
            Endereço: {operation.start_address}
          </Typography>

          <Typography
            variant="body2"
            sx={{ fontFamily: "monospace" }}
          >
            AND: {formatMask(operation.requested_and_mask)}
          </Typography>

          <Typography
            variant="body2"
            sx={{ fontFamily: "monospace" }}
          >
            OR: {formatMask(operation.requested_or_mask)}
          </Typography>
        </Stack>
      </Paper>

      <Paper variant="outlined" sx={{ p: 2 }}>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          Eco da resposta validada
        </Typography>

        {hasValidatedEcho ? (
          <Stack spacing={0.5}>
            <Typography variant="body2">
              Endereço: {operation.echoed_mask_address}
            </Typography>

            <Typography
              variant="body2"
              sx={{ fontFamily: "monospace" }}
            >
              AND: {formatMask(operation.echoed_and_mask)}
            </Typography>

            <Typography
              variant="body2"
              sx={{ fontFamily: "monospace" }}
            >
              OR: {formatMask(operation.echoed_or_mask)}
            </Typography>
          </Stack>
        ) : (
          <Typography variant="body2" color="text.secondary">
            Não existe eco normal validado para esta operação.
          </Typography>
        )}
      </Paper>

      <Alert severity="info">
        A resposta normal ecoa o endereço e as máscaras.
        Não devolve o valor final do registo nem comprova
        alteração física do processo. Sem conhecer o valor
        anterior, não calculamos o resultado completo da operação.
      </Alert>
    </Stack>
  );
}

function ReadWriteDetails({ operation }) {
  function formatRegisters(values, startAddress) {
    if (values == null) {
      return "Não disponíveis";
    }

    if (!Array.isArray(values) || startAddress == null) {
      return "Formato de valores inesperado";
    }

    return values
      .map(
        (value, index) =>
          `Endereço ${startAddress + index}: ${value}`,
      )
      .join("\n");
  }

  const hasValidatedRead =
    operation.outcome === "normal_response" &&
    Array.isArray(operation.returned_read_register_values);

  return (
    <Stack spacing={2}>
      <Paper variant="outlined" sx={{ p: 2 }}>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          Escrita solicitada no pedido
        </Typography>

        <Typography variant="body2" sx={{ mb: 1 }}>
          Endereço inicial: {operation.write_start_address}
          {" · "}
          Quantidade: {operation.write_quantity} registos
        </Typography>

        <Box
          component="pre"
          sx={{
            m: 0,
            p: 1.5,
            overflow: "auto",
            maxHeight: 300,
            bgcolor: "background.default",
            borderRadius: 1,
          }}
        >
          {formatRegisters(
            operation.requested_write_register_values,
            operation.write_start_address,
          )}
        </Box>
      </Paper>

      <Paper variant="outlined" sx={{ p: 2 }}>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          Leitura solicitada e valores devolvidos
        </Typography>

        <Typography variant="body2" sx={{ mb: 1 }}>
          Endereço inicial: {operation.read_start_address}
          {" · "}
          Quantidade: {operation.read_quantity} registos
        </Typography>

        {hasValidatedRead ? (
          <Box
            component="pre"
            sx={{
              m: 0,
              p: 1.5,
              overflow: "auto",
              maxHeight: 300,
              bgcolor: "background.default",
              borderRadius: 1,
            }}
          >
            {formatRegisters(
              operation.returned_read_register_values,
              operation.read_start_address,
            )}
          </Box>
        ) : (
          <Typography variant="body2" color="text.secondary">
            Não existem valores de leitura de uma resposta normal
            validada para esta operação.
          </Typography>
        )}
      </Paper>

      <Alert severity="info">
        A FC23 combina escrita e leitura. Os valores solicitados
        para escrita e os valores devolvidos pela leitura pertencem
        aos respetivos intervalos. A resposta não é um eco da lista
        escrita nem comprova alteração física do processo.
      </Alert>
    </Stack>
  );
}

function OperationDetails({ operation }) {
  const isReadWrite = operation.function_code === 23; 

  const isMaskWrite = operation.function_code === 22;

  const isMultipleWrite = [15, 16].includes(
    operation.function_code,
  );

  const isWrite = [5, 6, 15, 16, 22].includes(
    operation.function_code,
  );
  const isBitRead = [1, 2].includes(operation.function_code);

  const readValues = isBitRead
    ? operation.bit_values
    : operation.register_values;

  function renderReadValues() {
    if (readValues == null) {
      return "Não disponíveis";
    }

    if (!Array.isArray(readValues)) {
      return "Formato de valores inesperado";
    }

    return readValues
      .map((value, index) => {
        const address = operation.start_address + index;

        const displayedValue = isBitRead
          ? value === true
            ? "1 (true)"
            : value === false
              ? "0 (false)"
              : "Valor inesperado"
          : String(value);

        return `Endereço ${address}: ${displayedValue}`;
      })
      .join("\n");
  }

  return (
    <Box sx={{ p: 3, bgcolor: "background.default" }}>
      <Stack spacing={1.5}>
        <Typography variant="subtitle2">
          Evidências e detalhe da operação
        </Typography>

        <Typography
          variant="body2"
          sx={{ overflowWrap: "anywhere" }}
        >
          Análise: {operation.analysis_id}
        </Typography>

        <Typography variant="body2">
          Tipo:{" "}
          {isReadWrite
            ? "Leitura e escrita"
            : isMaskWrite
              ? "Escrita com máscaras"
              : isMultipleWrite
                ? "Escrita múltipla"
                : isWrite
                  ? "Escrita simples"
                  : "Leitura"}

          {!isReadWrite && (
            <>
              {" · "}
              Endereço: {operation.start_address}
            </>
          )}
        </Typography>

        <Typography variant="body2">
          Pedido: frame {operation.request_packet_number}
          {" · "}
          Resposta:{" "}
          {operation.response_packet_number == null
            ? "Não correlacionada"
            : `frame ${operation.response_packet_number}`}
          {" · "}
          Fluxo TCP: {operation.tcp_stream_id}
        </Typography>

        <Typography variant="body2">
          Tempo do pedido:{" "}
          {formatTimestamp(operation.request_timestamp)} UTC
        </Typography>

        <Typography variant="body2">
          Tempo da resposta:{" "}
          {operation.response_timestamp == null
            ? "—"
            : `${formatTimestamp(operation.response_timestamp)} UTC`}
        </Typography>

        <Typography variant="body2">
          Código de exceção: {operation.exception_code ?? "—"}
        </Typography>

        <Typography
          variant="body2"
          sx={{ overflowWrap: "anywhere" }}
        >
          Método de correlação:{" "}
          {operation.correlation_method ?? "—"}
        </Typography>

        {isReadWrite ? (
          <ReadWriteDetails operation={operation} />
        ) : isMaskWrite ? (
          <MaskWriteDetails operation={operation} />
        ) : isMultipleWrite ? (
          <MultipleWriteDetails operation={operation} />
        ) : isWrite ? (
          <>
            <Paper variant="outlined" sx={{ p: 2 }}>
              <Stack spacing={1}>
                <Typography variant="body2">
                  <strong>Valor solicitado:</strong>{" "}
                  {formatWriteValue(
                    operation.requested_value_raw,
                    operation.function_code,
                  )}
                </Typography>

                <Typography variant="body2">
                  <strong>Valor ecoado na resposta validada:</strong>{" "}
                  {formatWriteValue(
                    operation.echoed_value_raw,
                    operation.function_code,
                  )}
                </Typography>
              </Stack>
            </Paper>

            <Alert severity="info">
              O eco indica uma resposta normal observada no protocolo.
              Não comprova autorização da escrita nem alteração física
              do processo.
            </Alert>
          </>
        ) : (
          <>
            <Typography variant="body2">
              {operation.function_code === 1
                ? "Estados dos coils:"
                : operation.function_code === 2
                  ? "Estados das entradas discretas:"
                  : "Valores dos registos:"}
            </Typography>

            <Box
              component="pre"
              sx={{
                m: 0,
                p: 1.5,
                overflowX: "auto",
                maxHeight: 300,
                bgcolor: "background.paper",
                borderRadius: 1,
              }}
            >
              {renderReadValues()}
            </Box>
          </>
        )}

        {(operation.warnings ?? []).map((warning, index) => (
          <Alert key={index} severity="warning">
            {warning}
          </Alert>
        ))}
      </Stack>
    </Box>
  );
}


function OperationsTable({ analysisIds }) {
  const [offset, setOffset] = useState(0);
  const [expandedId, setExpandedId] = useState(null);
  
  const [draftFilters, setDraftFilters] = useState({
    function_code: "",
    unit_id: "",
    outcome: "",
  });

  const [appliedFilters, setAppliedFilters] = useState({
    function_code: "",
    unit_id: "",
    outcome: "",
  });

  const [filterError, setFilterError] = useState("");

  const multiple = analysisIds.length > 1;
  const columnCount = multiple ? 12 : 11;

  const queryFilters = Object.fromEntries(
    Object.entries(appliedFilters).filter(
      ([, value]) => value !== "",
    ),
  );

  const url = buildUrl("/modbus/operations", analysisIds, {
    limit: PAGE_SIZE,
    offset,
    ...queryFilters,
  });

  const { data, loading, error, retry } = useApi(url);

  function changePage(value) {
    setExpandedId(null);
    setOffset(value);
  }

  function updateDraftFilter(name, value) {
    setDraftFilters((previous) => ({
      ...previous,
      [name]: value,
    }));

    setFilterError("");
  }

  function applyFilters(event) {
    event.preventDefault();

    const unitIdText = draftFilters.unit_id.trim();

    if (unitIdText !== "") {
      const unitId = Number(unitIdText);

      if (
        !Number.isInteger(unitId) ||
        unitId < 0 ||
        unitId > 255
      ) {
        setFilterError(
          "O Unit ID deve ser um número inteiro entre 0 e 255.",
        );
        return;
      }
    }

    setExpandedId(null);
    setOffset(0);

    setAppliedFilters({
      function_code: draftFilters.function_code,
      unit_id:
        unitIdText === ""
          ? ""
          : String(Number(unitIdText)),
      outcome: draftFilters.outcome,
    });

    setFilterError("");
  }

  function clearFilters() {
    const emptyFilters = {
      function_code: "",
      unit_id: "",
      outcome: "",
    };

    setDraftFilters({ ...emptyFilters });
    setAppliedFilters({ ...emptyFilters });

    setExpandedId(null);
    setOffset(0);
    setFilterError("");
  }

  const hasAppliedFilters = Object.values(appliedFilters).some(
    (value) => value !== "",
  );

  return (
    <Paper variant="outlined" sx={{ overflow: "hidden", mb: 3 }}>
      {loading && <LinearProgress />}

      <Box sx={{ p: 2 }}>
        <Typography variant="h6" fontWeight={700}>
          Operações Modbus
        </Typography>

        <Typography variant="body2" color="text.secondary">
          Leituras, escritas simples, escritas múltiplas, escrita com
	  máscaras e operações combinadas de leitura/escrita.
	  Expande uma operação para consultar os detalhes e as evidências.
        </Typography>
      </Box>

      {error && <ErrorMessage error={error} onRetry={retry} />}
      
      <Box
        component="form"
        onSubmit={applyFilters}
        sx={{ px: 2, pb: 2 }}
      >
        <Stack
          direction={{ xs: "column", md: "row" }}
          spacing={2}
          alignItems={{ xs: "stretch", md: "flex-start" }}
        >
          <TextField
            select
            label="Função"
            size="small"
            value={draftFilters.function_code}
            disabled={loading}
            onChange={(event) =>
              updateDraftFilter(
                "function_code",
                event.target.value,
              )
            }
            sx={{ minWidth: 250 }}
          >
            <MenuItem value="">Todas as funções suportadas</MenuItem>

	    <MenuItem value="1">
              1 — Read Coils
            </MenuItem>

            <MenuItem value="2">
              2 — Read Discrete Inputs
            </MenuItem>

            <MenuItem value="3">
              3 — Read Holding Registers
            </MenuItem>

            <MenuItem value="4">
              4 — Read Input Registers
            </MenuItem>
            
            <MenuItem value="5">
              5 — Write Single Coil
            </MenuItem>

            <MenuItem value="6">
              6 — Write Single Register
            </MenuItem>
            
            <MenuItem value="15">
              15 — Write Multiple Coils
            </MenuItem>

            <MenuItem value="16">
              16 — Write Multiple Registers
            </MenuItem>
            
            <MenuItem value="22">
              22 — Mask Write Register
            </MenuItem>
            
            <MenuItem value="23">
              23 — Read/Write Multiple Registers
            </MenuItem>
          </TextField>

          <TextField
            label="Unit ID"
            size="small"
            type="number"
            placeholder="Todos"
            value={draftFilters.unit_id}
            disabled={loading}
            onChange={(event) =>
              updateDraftFilter(
                "unit_id",
                event.target.value,
              )
            }
            slotProps={{
              htmlInput: {
                min: 0,
                max: 255,
                step: 1,
              },
            }}
            error={Boolean(filterError)}
            helperText={filterError || "Vazio = todos"}
            sx={{ minWidth: 150 }}
          />

          <TextField
            select
            label="Resultado"
            size="small"
            value={draftFilters.outcome}
            disabled={loading}
            onChange={(event) =>
              updateDraftFilter(
                "outcome",
                event.target.value,
              )
            }
            sx={{ minWidth: 250 }}
          >
            <MenuItem value="">Todos os resultados</MenuItem>

            {Object.entries(OUTCOME_LABELS).map(
              ([value, label]) => (
                <MenuItem key={value} value={value}>
                  {label}
                </MenuItem>
              ),
            )}
          </TextField>

          <Button
            type="submit"
            variant="contained"
            disabled={loading}
            sx={{ whiteSpace: "nowrap" }}
          >
            Aplicar filtros
          </Button>

          <Button
            type="button"
            variant="outlined"
            disabled={loading}
            onClick={clearFilters}
            sx={{ whiteSpace: "nowrap" }}
          >
            Limpar
          </Button>
        </Stack>

        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: "block", mt: 1 }}
          aria-live="polite"
        >
          {hasAppliedFilters
            ? "Existem filtros aplicados à tabela de operações."
            : "Sem filtros aplicados à tabela de operações."}
          {" "}
          O resumo e a tabela de investigação mantêm os resultados
          de toda a seleção de capturas.
        </Typography>
      </Box>
      
      <TableContainer sx={{ maxHeight: 600 }}>
        <Table
          stickyHeader
          size="small"
          aria-label="Operações Modbus"
          aria-busy={loading}
          sx={{ "& td, & th": { whiteSpace: "nowrap" } }}
        >
          <TableHead>
            <TableRow>
              <TableCell />
              <TableCell>Tempo do pedido — UTC</TableCell>
              {multiple && <TableCell>Captura</TableCell>}
              <TableCell>Cliente</TableCell>
              <TableCell>Servidor</TableCell>
              <TableCell>Unit ID</TableCell>
              <TableCell>Transaction ID</TableCell>
              <TableCell>Função</TableCell>
              <TableCell>Endereço</TableCell>
              <TableCell>Quantidade</TableCell>
              <TableCell>Resultado</TableCell>
              <TableCell align="right">Tempo de resposta</TableCell>
            </TableRow>
          </TableHead>

          <TableBody>
            {data?.items?.map((operation) => {
              const key =
                `${operation.analysis_id}:${operation.request_packet_number}`;

              const expanded = expandedId === key;

              return (
                <Fragment key={key}>
                  <TableRow hover>
                    <TableCell>
                      <IconButton
                        size="small"
                        aria-expanded={expanded}
                        aria-label={
                          `${expanded ? "Recolher" : "Expandir"} ` +
                          `pedido do frame ${operation.request_packet_number}`
                        }
                        onClick={() =>
                          setExpandedId(expanded ? null : key)
                        }
                      >
                        <Box component="span" sx={{ fontSize: 14 }}>
                          {expanded ? "▼" : "▶"}
                        </Box>
                      </IconButton>
                    </TableCell>

                    <TableCell sx={{ fontFamily: "monospace" }}>
                      {formatTimestamp(operation.request_timestamp)}
                    </TableCell>

                    {multiple && (
                      <TableCell>
                        {operation.capture_name}

                        <Typography
                          variant="caption"
                          color="text.secondary"
                          sx={{ display: "block" }}
                        >
                          {operation.capture_id.slice(0, 8)}
                        </Typography>
                      </TableCell>
                    )}

                    <TableCell>
                      {operation.client_ip}

                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block" }}
                      >
                        {`TCP/${operation.client_port}`}
                      </Typography>
                    </TableCell>

                    <TableCell>
                      {operation.server_ip}

                      <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block" }}
                      >
                        {`TCP/${operation.server_port}`}
                      </Typography>
                    </TableCell>

                    <TableCell>{operation.unit_id}</TableCell>

                    <TableCell>
                      {operation.transaction_id}
                    </TableCell>

                    <TableCell>
                      {operation.function_code}
                      {" — "}
                      {operation.function_name}
                    </TableCell>

                    <TableCell>
                      {operation.function_code === 23 ? (
                        <>
                          <Typography variant="body2">
                            Leitura: {operation.read_start_address}
                          </Typography>

                          <Typography variant="body2">
                            Escrita: {operation.write_start_address}
                          </Typography>
                        </>
                      ) : (
                        operation.start_address
                      )}
                    </TableCell>

                    <TableCell>
                      {operation.function_code === 23 ? (
                        <>
                          <Typography variant="body2">
                            Leitura: {operation.read_quantity} registos
                          </Typography>

                          <Typography variant="body2">
                            Escrita: {operation.write_quantity} registos
                          </Typography>
                        </>
                      ) : (
                        <>
                          {operation.quantity}

                          <Typography
                            variant="caption"
                            color="text.secondary"
                            sx={{ display: "block" }}
                          >
                            {operation.quantity_unit === "bits"
                              ? "bits"
                              : "registos"}
                          </Typography>
                        </>
                      )}
                    </TableCell>

                    <TableCell>
                      <Chip
                        size="small"
                        variant="outlined"
                        color={
                          OUTCOME_COLORS[operation.outcome] || "default"
                        }
                        label={
                          OUTCOME_LABELS[operation.outcome] ||
                          operation.outcome
                        }
                      />
                    </TableCell>

                    <TableCell align="right">
                      {formatResponseTime(
                        operation.response_time_seconds,
                      )}
                    </TableCell>
                  </TableRow>

                  {expanded && (
                    <TableRow>
                      <TableCell colSpan={columnCount} sx={{ p: 0 }}>
                        <OperationDetails operation={operation} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              );
            })}

            {!error && (!data || data.items?.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={columnCount}
                  align="center"
                  sx={{ py: 4 }}
                >
                  {loading
                    ? "A carregar operações…"
                    : hasAppliedFilters
		      ? "Não existem operações correspondentes aos filtros aplicados."
		      : "Não existem operações suportadas nesta seleção."}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </TableContainer>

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


function UnmatchedTable({ analysisIds }) {
  const [offset, setOffset] = useState(0);

  const url = buildUrl("/modbus/unmatched", analysisIds, {
    limit: PAGE_SIZE,
    offset,
  });

  const { data, loading, error, retry } = useApi(url);

  return (
    <Paper variant="outlined" sx={{ overflow: "hidden" }}>
      {loading && <LinearProgress />}

      <Box sx={{ p: 2 }}>
        <Typography variant="h6" fontWeight={700}>
          Mensagens para investigação
        </Typography>

        <Typography variant="body2" color="text.secondary">
          Frames não associados ou não suportados. A presença nesta
          tabela não confirma um ataque.
        </Typography>
      </Box>

      {error && <ErrorMessage error={error} onRetry={retry} />}

      <TableContainer>
        <Table
          size="small"
          aria-label="Frames Modbus para investigação"
        >
          <TableHead>
            <TableRow>
              <TableCell>Captura</TableCell>
              <TableCell>Frame</TableCell>
              <TableCell>Origem</TableCell>
              <TableCell>Destino</TableCell>
              <TableCell>Transaction ID</TableCell>
              <TableCell>Tipo</TableCell>
              <TableCell>Motivo</TableCell>
            </TableRow>
          </TableHead>

          <TableBody>
            {data?.items?.map((item) => (
              <TableRow
                key={`${item.analysis_id}:${item.packet_number}`}
                hover
              >
                <TableCell>
                  {item.capture_name}

                  <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block" }}
                  >
                    {item.capture_id.slice(0, 8)}
                  </Typography>
                </TableCell>

                <TableCell>{item.packet_number}</TableCell>

                <TableCell>{item.source || "—"}</TableCell>

                <TableCell>{item.destination || "—"}</TableCell>

                <TableCell>
                  {item.transaction_ids?.join(", ") || "—"}
                </TableCell>

                <TableCell>
                  {item.message_type === "response"
                    ? "Resposta"
                    : item.message_type === "unsupported"
                      ? "Não suportado"
                      : item.message_type}
                </TableCell>

                <TableCell>{item.reason}</TableCell>
              </TableRow>
            ))}

            {!error && (!data || data.items?.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={7}
                  align="center"
                  sx={{ py: 4 }}
                >
                  {loading
                    ? "A carregar mensagens…"
                    : "Não existem frames registados nesta categoria."}
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </TableContainer>

      <Pagination
        offset={offset}
        data={data}
        loading={loading}
        error={error}
        onChange={setOffset}
      />
    </Paper>
  );
}


export default function ModbusPage({ analysisIds }) {
  const summaryUrl = buildUrl("/modbus/summary", analysisIds);

  const { data, loading, error, retry } = useApi(summaryUrl);

  const selectionKey = analysisIds.join(",");

  return (
    <Container maxWidth="xl" sx={{ py: 3 }}>
      <Typography variant="h4" fontWeight={700} sx={{ mb: 1 }}>
        Modbus TCP
      </Typography>

      <Typography color="text.secondary" sx={{ mb: 3 }}>
        Operações, resultados observados e evidências das capturas
        selecionadas.
      </Typography>

      <Alert severity="info" sx={{ mb: 3 }}>
        Cobertura: funções 1 a 6, 15, 16, 22 e 23, uma mensagem
        suportada por frame. Os detalhes distinguem valores
        solicitados, devolvidos e ecoados. A identificação da
        direção de certas operações mantém as limitações da
        porta TCP 502 definidas pelo módulo.
      </Alert>

      {analysisIds.length > 1 && (
        <Alert severity="info" sx={{ mb: 3 }}>
          Resultados agregados sem deduplicação. Pedidos e respostas
          não são correlacionados entre capturas diferentes.
        </Alert>
      )}

      {loading && <LinearProgress sx={{ mb: 3 }} />}

      {error && <ErrorMessage error={error} onRetry={retry} />}

      {!loading && !error && data?.totals && (
        <>
          <SummaryCards totals={data.totals} />

          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ display: "block", mb: 3 }}
          >
            Os indicadores não são todos somáveis: distinguem frames,
            pedidos e resultados das operações.
          </Typography>

          {data.totals.modbus_packet_count === 0 ? (
            <Alert severity="info">
              Não foi identificado tráfego Modbus nas capturas
              selecionadas.
            </Alert>
          ) : (
            <>
              <OperationsTable
                key={`${selectionKey}:operations`}
                analysisIds={analysisIds}
              />

              <UnmatchedTable
                key={`${selectionKey}:unmatched`}
                analysisIds={analysisIds}
              />
            </>
          )}
        </>
      )}
    </Container>
  );
}
