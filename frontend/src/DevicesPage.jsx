import { Fragment, useEffect, useState } from "react";
import {
  Alert,
  Box,
  Button,
  Chip,
  Container,
  IconButton,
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
  Tooltip,
  Typography,
} from "@mui/material";


// Página Dispositivos.
//
// Um dispositivo é um MAC unicast observado em cabeçalhos Ethernet.
// As associações MAC/IP são evidência observada e não identidade:
// a redação mantém-se neutra (contagens, sem conclusões).

const PAGE_SIZE = 50;
const IP_PAGE_SIZE = 20;

// Cada ordenação da API tem uma direção fixa.
const SORTS = {
  mac: { label: "MAC", direction: "asc" },
  vendor: { label: "Fabricante", direction: "asc" },
  packets: { label: "Pacotes", direction: "desc" },
  first_seen: { label: "Primeiro registo", direction: "asc" },
  last_seen: { label: "Último registo", direction: "desc" },
};

const SOURCE_LABELS = {
  arp: "ARP",
  ip_source: "Origem IP",
};

const SOURCE_DESCRIPTIONS = {
  arp: "O MAC afirmou usar este IP numa mensagem ARP.",
  ip_source:
    "O MAC enviou pacotes IP com este IP de origem " +
    "(um equipamento que encaminha tráfego também aparece assim).",
};


// ============================================================
// FORMATAÇÃO
// ============================================================

function formatNumber(value) {
  return Number(value ?? 0).toLocaleString("pt-PT");
}


function formatBytes(value) {
  const bytes = Number(value ?? 0);

  if (bytes < 1024) {
    return `${formatNumber(bytes)} B`;
  }

  const units = ["KiB", "MiB", "GiB", "TiB"];
  let size = bytes / 1024;
  let unit = 0;

  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }

  return `${size.toLocaleString("pt-PT", {
    maximumFractionDigits: 1,
  })} ${units[unit]}`;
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

  return match[2] ? `${text}.${match[2].slice(0, 6)}` : text;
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


// ============================================================
// PEDIDOS
// ============================================================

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
          throw new Error(
            typeof body?.detail === "string"
              ? body.detail
              : `Não foi possível carregar os dados: HTTP ${response.status}.`,
          );
        }

        if (
          !body ||
          !Array.isArray(body.items) ||
          typeof body.has_more !== "boolean"
        ) {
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
          Tentar novamente
        </Button>
      }
    >
      {error}
    </Alert>
  );
}


function Pagination({ offset, pageSize, data, loading, error, onChange, noun }) {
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
// AVISOS DA SELEÇÃO
// ============================================================

function SelectionNotices({ data, multiple }) {
  if (!data) {
    return null;
  }

  const withoutArp = data.arp?.analyses_without_arp ?? [];
  const vendorSources = data.vendor_sources ?? [];

  return (
    <Stack spacing={2} sx={{ mb: 3 }}>
      {withoutArp.length > 0 && (
        <Alert severity="warning">
          {withoutArp.length === 1
            ? "Uma análise da seleção foi processada"
            : `${withoutArp.length} análises da seleção foram processadas`}
          {" "}
          antes da extração ARP. Os dispositivos dessas capturas
          aparecem a partir dos cabeçalhos Ethernet, mas sem evidência
          ARP:{" "}
          {withoutArp
            .map(
              (item) =>
                `${item.capture_name} (${String(item.analysis_id).slice(0, 8)})`,
            )
            .join(", ")}
          .
        </Alert>
      )}

      {vendorSources.length === 0 && (
        <Alert severity="info">
          A lista de fabricantes não foi importada; todos os
          fabricantes aparecem como desconhecidos. Importar com
          {" "}
          <Box component="code">python -m tools.import_mac_vendors</Box>.
        </Alert>
      )}

      {multiple && (
        <Alert severity="info">
          Vista combinada: o mesmo MAC em capturas diferentes aparece
          numa só linha, com contagens somadas e sem remoção de
          duplicados.
        </Alert>
      )}
    </Stack>
  );
}


// ============================================================
// IPs DE UM DISPOSITIVO
// ============================================================

function DeviceIps({ analysisIds, mac }) {
  const [offset, setOffset] = useState(0);

  const url = buildUrl("/devices/ips", analysisIds, {
    mac,
    limit: IP_PAGE_SIZE,
    offset,
  });

  const { data, loading, error, retry } = useApi(url);

  return (
    <Box sx={{ px: 2, py: 2, bgcolor: "action.hover" }}>
      <Typography variant="subtitle2" sx={{ mb: 1 }}>
        IPs associados a {mac}
      </Typography>

      <Typography
        variant="caption"
        color="text.secondary"
        sx={{ display: "block", mb: 1 }}
      >
        Associações observadas no tráfego; não confirmam a identidade
        do equipamento.
      </Typography>

      <Box sx={{ height: 4 }}>
        {loading && <LinearProgress aria-label="A carregar IPs" />}
      </Box>

      {error && <ErrorMessage error={error} onRetry={retry} />}

      {!error && (
        <Paper variant="outlined">
          <TableContainer>
            <Table
              size="small"
              aria-label={`IPs associados a ${mac}`}
              aria-busy={loading}
              sx={{ "& td, & th": { whiteSpace: "nowrap" } }}
            >
              <TableHead>
                <TableRow>
                  <TableCell>IP</TableCell>
                  <TableCell>Origem da associação</TableCell>
                  <TableCell align="right">Pacotes IP enviados</TableCell>
                  <TableCell align="right">Afirmações ARP</TableCell>
                  <TableCell>MACs que afirmaram o IP</TableCell>
                  <TableCell>Primeiro registo (UTC)</TableCell>
                  <TableCell>Último registo (UTC)</TableCell>
                </TableRow>
              </TableHead>

              <TableBody>
                {data?.items?.map((item) => (
                  <TableRow key={item.ip} hover>
                    <TableCell sx={{ fontFamily: "monospace" }}>
                      {item.ip}
                    </TableCell>

                    <TableCell>
                      <Stack direction="row" spacing={0.5}>
                        {item.sources.map((source) => (
                          <Tooltip
                            key={source}
                            title={SOURCE_DESCRIPTIONS[source] || ""}
                          >
                            <Chip
                              size="small"
                              variant="outlined"
                              color={source === "arp" ? "primary" : "default"}
                              label={SOURCE_LABELS[source] || source}
                            />
                          </Tooltip>
                        ))}
                      </Stack>
                    </TableCell>

                    <TableCell align="right">
                      {formatNumber(item.packet_count)}
                    </TableCell>

                    <TableCell align="right">
                      {formatNumber(item.arp_claim_count)}

                      {item.arp_ethernet_mismatch_count > 0 && (
                        <Typography
                          variant="caption"
                          color="warning.main"
                          sx={{ display: "block" }}
                        >
                          {formatNumber(item.arp_ethernet_mismatch_count)}
                          {" com origem Ethernet diferente"}
                        </Typography>
                      )}
                    </TableCell>

                    <TableCell>
                      {item.macs_claiming_ip > 1 ? (
                        <Chip
                          size="small"
                          variant="outlined"
                          color="warning"
                          label={`IP reivindicado por ${item.macs_claiming_ip} MACs`}
                        />
                      ) : item.macs_claiming_ip === 1 ? (
                        "Apenas este MAC"
                      ) : (
                        <Typography variant="body2" color="text.secondary">
                          Sem afirmações ARP
                        </Typography>
                      )}
                    </TableCell>

                    <TableCell sx={{ fontFamily: "monospace" }}>
                      {formatTimestamp(item.first_seen)}
                    </TableCell>

                    <TableCell sx={{ fontFamily: "monospace" }}>
                      {formatTimestamp(item.last_seen)}
                    </TableCell>
                  </TableRow>
                ))}

                {data && data.items.length === 0 && (
                  <TableRow>
                    <TableCell
                      colSpan={7}
                      align="center"
                      sx={{ py: 3, color: "text.secondary" }}
                    >
                      Sem IPs associados: o MAC não enviou pacotes IP nem
                      afirmou um IP em ARP nesta seleção.
                    </TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </TableContainer>

          {(offset > 0 || data?.has_more) && (
            <Pagination
              offset={offset}
              pageSize={IP_PAGE_SIZE}
              data={data}
              loading={loading}
              error={error}
              onChange={setOffset}
              noun="IPs"
            />
          )}
        </Paper>
      )}
    </Box>
  );
}


// ============================================================
// TABELA DE DISPOSITIVOS
// ============================================================

function MacCell({ device }) {
  return (
    <>
      <Typography variant="body2" sx={{ fontFamily: "monospace" }}>
        {device.mac}
      </Typography>

      <Stack direction="row" spacing={0.5} sx={{ mt: 0.5 }}>
        {device.destination_only && (
          <Tooltip title="Visto apenas como destino: não enviou frames nesta seleção.">
            <Chip size="small" variant="outlined" label="Só destino" />
          </Tooltip>
        )}

        {device.locally_administered && (
          <Tooltip title="Endereço administrado localmente (frequente em MACs aleatórios ou virtuais); o prefixo não identifica um fabricante.">
            <Chip size="small" variant="outlined" label="Admin. local" />
          </Tooltip>
        )}
      </Stack>
    </>
  );
}


function VendorCell({ vendor, locallyAdministered }) {
  if (!vendor) {
    return (
      <Typography variant="body2" color="text.secondary">
        {locallyAdministered ? "Não aplicável" : "Desconhecido"}
      </Typography>
    );
  }

  return (
    <>
      <Typography variant="body2" sx={{ whiteSpace: "normal", maxWidth: 260 }}>
        {vendor.organization}
      </Typography>

      <Typography variant="caption" color="text.secondary">
        {vendor.prefix} · {vendor.source_name}
      </Typography>
    </>
  );
}


function IpsCell({ device }) {
  if (device.ip_count === 0) {
    return (
      <Typography variant="body2" color="text.secondary">
        —
      </Typography>
    );
  }

  const remaining = device.ip_count - device.ips.length;

  return (
    <>
      {device.ips.map((ip) => (
        <Typography
          key={ip}
          variant="body2"
          sx={{ fontFamily: "monospace" }}
        >
          {ip}
        </Typography>
      ))}

      {remaining > 0 && (
        <Typography variant="caption" color="text.secondary">
          +{formatNumber(remaining)} (expandir para ver todos)
        </Typography>
      )}
    </>
  );
}


function ArpCell({ device, arpExtracted }) {
  if (!arpExtracted) {
    return (
      <Typography variant="body2" color="text.secondary">
        Sem dados ARP
      </Typography>
    );
  }

  const notes = [];

  if (device.arp_shared_ip_count > 0) {
    notes.push({
      key: "shared",
      label:
        device.arp_shared_ip_count === 1
          ? "1 IP também afirmado por outro MAC"
          : `${device.arp_shared_ip_count} IPs também afirmados por outros MACs`,
    });
  }

  if (device.arp_ethernet_mismatch_count > 0) {
    notes.push({
      key: "mismatch",
      label:
        `${device.arp_ethernet_mismatch_count} ` +
        "com origem Ethernet ≠ remetente ARP",
    });
  }

  return (
    <>
      <Typography variant="body2">
        {formatNumber(device.arp_claim_count)}{" "}
        {device.arp_claim_count === 1 ? "afirmação" : "afirmações"}
      </Typography>

      {device.arp_probe_count > 0 && (
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: "block" }}
        >
          {formatNumber(device.arp_probe_count)}{" "}
          {device.arp_probe_count === 1 ? "sonda" : "sondas"} (0.0.0.0)
        </Typography>
      )}

      {notes.map((note) => (
        <Chip
          key={note.key}
          size="small"
          variant="outlined"
          color="warning"
          label={note.label}
          sx={{ mt: 0.5, display: "flex", width: "fit-content" }}
        />
      ))}
    </>
  );
}


function SortableHeader({ sortKey, sort, loading, onSort, align }) {
  const active = sort === sortKey;
  const { label, direction } = SORTS[sortKey];

  return (
    <TableCell
      align={align}
      sortDirection={active ? direction : false}
    >
      <TableSortLabel
        active={active}
        direction={direction}
        disabled={loading}
        onClick={() => onSort(sortKey)}
        title={
          direction === "asc"
            ? `Ordenar por ${label.toLowerCase()} (crescente)`
            : `Ordenar por ${label.toLowerCase()} (decrescente)`
        }
      >
        {label}
      </TableSortLabel>
    </TableCell>
  );
}


export default function DevicesPage({ analysisIds }) {
  const [sort, setSort] = useState("packets");
  const [offset, setOffset] = useState(0);
  const [expandedMac, setExpandedMac] = useState(null);

  const url = buildUrl("/devices", analysisIds, {
    sort,
    limit: PAGE_SIZE,
    offset,
  });

  const { data, loading, error, retry } = useApi(url);

  const multiple = analysisIds.length > 1;
  const columnCount = multiple ? 10 : 9;

  // Falso apenas quando nenhuma análise da seleção tem extração ARP:
  // nesse caso "0 afirmações" significaria "não extraído".
  const arpExtracted =
    (data?.arp?.analyses_without_arp?.length ?? 0) < analysisIds.length;

  function changeSort(nextSort) {
    if (nextSort === sort || loading) {
      return;
    }

    setSort(nextSort);
    setOffset(0);
    setExpandedMac(null);
  }

  function changePage(nextOffset) {
    setOffset(nextOffset);
    setExpandedMac(null);
  }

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
          Dispositivos
        </Typography>

        <Typography color="text.secondary" sx={{ mt: 1 }}>
          Endereços MAC unicast observados nos cabeçalhos Ethernet das
          capturas selecionadas. Fabricante pela lista IEEE local;
          tempos em UTC; bytes pelo tamanho original dos frames.
        </Typography>
      </Box>

      <Alert severity="info" sx={{ mb: 2 }}>
        As associações MAC/IP são evidência observada e não confirmam
        a identidade de um equipamento. Um MAC com muitos IPs de origem
        pode encaminhar tráfego; um IP afirmado por vários MACs merece
        verificação. Multicast e broadcast não são listados.
      </Alert>

      <SelectionNotices data={data} multiple={multiple} />

      {error && <ErrorMessage error={error} onRetry={retry} />}

      <Paper variant="outlined" sx={{ overflow: "hidden" }}>
        <Box sx={{ height: 4 }}>
          {loading && (
            <LinearProgress aria-label="A carregar dispositivos" />
          )}
        </Box>

        <TableContainer sx={{ maxHeight: "70vh" }}>
          <Table
            stickyHeader
            size="small"
            aria-label="Dispositivos das capturas selecionadas"
            aria-busy={loading}
            sx={{
              minWidth: 1200,
              "& td, & th": { whiteSpace: "nowrap", verticalAlign: "top" },
            }}
          >
            <TableHead>
              <TableRow>
                <TableCell />
                <SortableHeader sortKey="mac" sort={sort} loading={loading} onSort={changeSort} />
                <SortableHeader sortKey="vendor" sort={sort} loading={loading} onSort={changeSort} />
                <TableCell>IPs</TableCell>
                <SortableHeader sortKey="packets" sort={sort} loading={loading} onSort={changeSort} align="right" />
                <TableCell align="right">Bytes</TableCell>
                <TableCell>ARP</TableCell>
                <SortableHeader sortKey="first_seen" sort={sort} loading={loading} onSort={changeSort} />
                <SortableHeader sortKey="last_seen" sort={sort} loading={loading} onSort={changeSort} />
                {multiple && <TableCell align="right">Capturas</TableCell>}
              </TableRow>
            </TableHead>

            <TableBody>
              {data?.items?.map((device) => {
                const expanded = expandedMac === device.mac;

                return (
                  <Fragment key={device.mac}>
                    <TableRow hover>
                      <TableCell>
                        <IconButton
                          size="small"
                          aria-expanded={expanded}
                          aria-label={
                            `${expanded ? "Recolher" : "Expandir"} ` +
                            `IPs de ${device.mac}`
                          }
                          onClick={() =>
                            setExpandedMac(expanded ? null : device.mac)
                          }
                        >
                          <Box component="span" sx={{ fontSize: 14 }}>
                            {expanded ? "▼" : "▶"}
                          </Box>
                        </IconButton>
                      </TableCell>

                      <TableCell>
                        <MacCell device={device} />
                      </TableCell>

                      <TableCell>
                        <VendorCell
                          vendor={device.vendor}
                          locallyAdministered={device.locally_administered}
                        />
                      </TableCell>

                      <TableCell>
                        <IpsCell device={device} />
                      </TableCell>

                      <TableCell align="right">
                        <Typography variant="body2">
                          ↑ {formatNumber(device.packets_sent)}
                        </Typography>
                        <Typography variant="body2">
                          ↓ {formatNumber(device.packets_received)}
                        </Typography>
                      </TableCell>

                      <TableCell align="right">
                        <Typography variant="body2">
                          ↑ {formatBytes(device.bytes_sent)}
                        </Typography>
                        <Typography variant="body2">
                          ↓ {formatBytes(device.bytes_received)}
                        </Typography>
                      </TableCell>

                      <TableCell>
                        <ArpCell
                          device={device}
                          arpExtracted={arpExtracted}
                        />
                      </TableCell>

                      <TableCell sx={{ fontFamily: "monospace" }}>
                        {formatTimestamp(device.first_seen)}
                      </TableCell>

                      <TableCell sx={{ fontFamily: "monospace" }}>
                        {formatTimestamp(device.last_seen)}
                      </TableCell>

                      {multiple && (
                        <TableCell align="right">
                          {device.analysis_count}
                        </TableCell>
                      )}
                    </TableRow>

                    {expanded && (
                      <TableRow>
                        <TableCell colSpan={columnCount} sx={{ p: 0 }}>
                          <DeviceIps
                            analysisIds={analysisIds}
                            mac={device.mac}
                          />
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                );
              })}

              {!error && (!data || data.items.length === 0) && (
                <TableRow>
                  <TableCell
                    colSpan={columnCount}
                    align="center"
                    sx={{ py: 6, color: "text.secondary" }}
                  >
                    {loading
                      ? "A carregar dispositivos…"
                      : "Não foram observados endereços MAC unicast nesta seleção."}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </TableContainer>

        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: "block", px: 2, pt: 1 }}
        >
          ↑ enviados · ↓ recebidos. Ordenação: {SORTS[sort].label}
          {SORTS[sort].direction === "asc" ? " (crescente)" : " (decrescente)"}.
        </Typography>

        <Pagination
          offset={offset}
          pageSize={PAGE_SIZE}
          data={data}
          loading={loading}
          error={error}
          onChange={changePage}
          noun="dispositivos"
        />
      </Paper>
    </Container>
  );
}
