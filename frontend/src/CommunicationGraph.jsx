import { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import {
  Alert,
  Box,
  Button,
  Divider,
  LinearProgress,
  Link,
  MenuItem,
  Paper,
  Stack,
  TextField,
  Typography,
} from "@mui/material";

import {
  ConversationFlows,
  DirectionLinks,
  ErrorMessage,
} from "./CommunicationParts";
import {
  apiUrl,
  formatBytes,
  formatNumber,
  formatTimestamp,
  isGraph,
  packetsHref,
  useApi,
} from "./communicationsUtil";


// Grafo de comunicações (Cytoscape.js).
//
// Nós: IPs, tamanho pelo total de pacotes (escala logarítmica).
// Ligações: conversas, espessura pelo total de pacotes; seta quando
// só há tráfego num sentido. Sem seta: tráfego nos dois sentidos.

const NODE_LIMITS = [50, 150, 300, 500];

const COLORS = {
  node: "#38bdf8",
  edge: "#64748b",
  label: "#cbd5e1",
  labelBackground: "#0b1220",
  selected: "#fbbf24",
};


function logScale(value, base, factor, max) {
  return Math.min(max, base + factor * Math.log10(1 + Number(value)));
}


function buildElements(graph) {
  const nodes = graph.nodes.map((node) => ({
    data: {
      id: node.ip,
      label: node.ip,
      size: logScale(node.packets_sent + node.packets_received, 14, 9, 60),
    },
  }));

  const edges = graph.edges.map((edge) => {
    const onlyBtoA = edge.packets_a_to_b === 0 && edge.packets_b_to_a > 0;
    const oneWay =
      edge.ip_a !== edge.ip_b &&
      (edge.packets_a_to_b === 0 || edge.packets_b_to_a === 0);

    return {
      data: {
        id: `${edge.ip_a}|${edge.ip_b}`,
        // A seta aponta da origem para o destino do único sentido.
        source: onlyBtoA ? edge.ip_b : edge.ip_a,
        target: onlyBtoA ? edge.ip_a : edge.ip_b,
        width: logScale(edge.packet_count, 1, 1.8, 10),
        oneWay,
      },
    };
  });

  return [...nodes, ...edges];
}


const STYLE = [
  {
    selector: "node",
    style: {
      "background-color": COLORS.node,
      width: "data(size)",
      height: "data(size)",
      label: "data(label)",
      color: COLORS.label,
      "font-size": 10,
      "font-family": "monospace",
      "text-valign": "bottom",
      "text-margin-y": 4,
      "text-background-color": COLORS.labelBackground,
      "text-background-opacity": 0.7,
      "text-background-padding": 1,
      "min-zoomed-font-size": 7,
    },
  },
  {
    selector: "edge",
    style: {
      "line-color": COLORS.edge,
      width: "data(width)",
      "curve-style": "bezier",
      "target-arrow-color": COLORS.edge,
      "arrow-scale": 0.9,
    },
  },
  {
    selector: "edge[?oneWay]",
    style: { "target-arrow-shape": "triangle" },
  },
  {
    selector: "node:selected",
    style: {
      "border-width": 3,
      "border-color": COLORS.selected,
    },
  },
  {
    selector: "edge:selected",
    style: {
      "line-color": COLORS.selected,
      "target-arrow-color": COLORS.selected,
    },
  },
  {
    selector: ".faded",
    style: { opacity: 0.15 },
  },
];


const LAYOUT = {
  name: "cose",
  animate: false,
  randomize: true,
  fit: true,
  padding: 40,
  nodeDimensionsIncludeLabels: true,
  nodeRepulsion: () => 400000,
  idealEdgeLength: () => 100,
  nodeOverlap: 20,
  componentSpacing: 80,
  gravity: 1,
  numIter: 1000,
};

// Em grafos pequenos o ajuste à janela aproxima demasiado.
const MAX_FIT_ZOOM = 1.3;


function fitView(cy) {
  cy.fit(undefined, LAYOUT.padding);

  if (cy.zoom() > MAX_FIT_ZOOM) {
    cy.zoom(MAX_FIT_ZOOM);
    cy.center();
  }
}


// ============================================================
// PAINEL DE DETALHE
// ============================================================

function Line({ label, value }) {
  return (
    <Stack direction="row" justifyContent="space-between" spacing={2}>
      <Typography variant="body2" color="text.secondary">
        {label}
      </Typography>
      <Typography variant="body2" sx={{ textAlign: "right" }}>
        {value}
      </Typography>
    </Stack>
  );
}


function Legend() {
  return (
    <Stack spacing={1}>
      <Typography variant="body2" color="text.secondary">
        Clica num IP ou numa ligação para ver o detalhe; clica no fundo
        para limpar. Roda do rato para aproximar; arrastar para mover.
      </Typography>

      <Divider />

      <Typography variant="body2">
        Tamanho do nó e espessura da ligação: número de pacotes (escala
        logarítmica).
      </Typography>
      <Typography variant="body2">
        Seta: tráfego observado só nesse sentido. Sem seta: tráfego nos
        dois sentidos.
      </Typography>
      <Typography variant="body2" color="text.secondary">
        A posição dos nós não tem significado; muda em cada organização.
      </Typography>
    </Stack>
  );
}


function NodeDetail({ node, visibleNeighbours, analysisIds, protocols, onFocus, focused }) {
  return (
    <Stack spacing={1}>
      <Typography variant="subtitle2" sx={{ fontFamily: "monospace" }}>
        {node.ip}
      </Typography>

      <Line
        label="Pacotes enviados / recebidos"
        value={`${formatNumber(node.packets_sent)} / ${formatNumber(node.packets_received)}`}
      />
      <Line
        label="Bytes enviados / recebidos"
        value={`${formatBytes(node.bytes_sent)} / ${formatBytes(node.bytes_received)}`}
      />
      <Line
        label="Conversas"
        value={formatNumber(node.conversation_count)}
      />
      {visibleNeighbours !== node.conversation_count && (
        <Typography variant="caption" color="text.secondary">
          {formatNumber(visibleNeighbours)} visíveis no grafo; as
          restantes ligam a IPs omitidos pelo limite.
        </Typography>
      )}

      <Stack direction="row" spacing={2} sx={{ pt: 0.5 }}>
        <Link
          href={packetsHref(analysisIds, { source: node.ip, protocols })}
          variant="body2"
          underline="hover"
        >
          Pacotes enviados
        </Link>
        <Link
          href={packetsHref(analysisIds, { destination: node.ip, protocols })}
          variant="body2"
          underline="hover"
        >
          Pacotes recebidos
        </Link>
      </Stack>

      {!focused && (
        <Button
          size="small"
          variant="outlined"
          onClick={() => onFocus(node.ip)}
          sx={{ alignSelf: "flex-start" }}
        >
          Mostrar só as conversas deste IP
        </Button>
      )}
    </Stack>
  );
}


function EdgeDetail({ edge, analysisIds, protocols }) {
  return (
    <Stack spacing={1}>
      <Typography variant="subtitle2" sx={{ fontFamily: "monospace" }}>
        A {edge.ip_a}
        <br />
        B {edge.ip_b}
      </Typography>

      <Line
        label="Pacotes A→B / B→A"
        value={`${formatNumber(edge.packets_a_to_b)} / ${formatNumber(edge.packets_b_to_a)}`}
      />
      <Line
        label="Bytes A→B / B→A"
        value={`${formatBytes(edge.bytes_a_to_b)} / ${formatBytes(edge.bytes_b_to_a)}`}
      />
      <Line label="Primeiro (UTC)" value={formatTimestamp(edge.first_seen)} />
      <Line label="Último (UTC)" value={formatTimestamp(edge.last_seen)} />

      <Stack direction="row" spacing={2}>
        <DirectionLinks
          analysisIds={analysisIds}
          ipA={edge.ip_a}
          ipB={edge.ip_b}
          protocols={protocols}
          prefix="Pacotes "
        />
      </Stack>

      <Typography variant="overline" color="text.secondary" sx={{ pt: 1 }}>
        Fluxos
      </Typography>

      <ConversationFlows
        key={`${edge.ip_a}|${edge.ip_b}`}
        analysisIds={analysisIds}
        ipA={edge.ip_a}
        ipB={edge.ip_b}
        protocols={protocols}
        compact
      />
    </Stack>
  );
}


// ============================================================
// GRAFO
// ============================================================

function TruncationNotice({ data }) {
  const notes = [];

  if (data.nodes_truncated) {
    notes.push(
      `A mostrar os ${formatNumber(data.nodes.length)} IPs com mais ` +
        `pacotes de ${formatNumber(data.total_nodes)}; conversas com ` +
        "IPs omitidos não aparecem.",
    );
  }

  if (data.edges_dropped_by_edge_limit > 0) {
    notes.push(
      `${formatNumber(data.edges_dropped_by_edge_limit)} ligações ` +
        `omitidas pelo limite de ${formatNumber(data.max_edges)} ` +
        "(ficam as de mais pacotes).",
    );
  }

  if (notes.length === 0) {
    return null;
  }

  return (
    <Alert severity="warning" sx={{ mb: 2 }}>
      {notes.join(" ")} Usar os filtros para reduzir a seleção.
    </Alert>
  );
}


export default function CommunicationGraph({
  analysisIds,
  filterQuery,
  protocols,
  focusedAddress,
  onFocusAddress,
}) {
  const [maxNodes, setMaxNodes] = useState(150);
  const [selection, setSelection] = useState(null);
  const containerRef = useRef(null);
  const cyRef = useRef(null);

  const url = apiUrl("/communications/graph", analysisIds, filterQuery, {
    max_nodes: maxNodes,
  });

  const { data, loading, error, retry } = useApi(url, isGraph);

  useEffect(() => {
    if (!data || !containerRef.current) {
      return undefined;
    }

    const cy = cytoscape({
      container: containerRef.current,
      elements: buildElements(data),
      style: STYLE,
      minZoom: 0.1,
      maxZoom: 4,
      wheelSensitivity: 0.3,
      selectionType: "single",
      boxSelectionEnabled: false,
    });

    function fade(keep) {
      cy.elements().addClass("faded");
      keep.removeClass("faded");
    }

    cy.on("tap", "node", (event) => {
      const node = event.target;
      fade(node.closedNeighborhood());
      setSelection({ type: "node", id: node.id() });
    });

    cy.on("tap", "edge", (event) => {
      const edge = event.target;
      fade(edge.union(edge.connectedNodes()));
      setSelection({ type: "edge", id: edge.id() });
    });

    cy.on("tap", (event) => {
      if (event.target === cy) {
        cy.elements().removeClass("faded");
        setSelection(null);
      }
    });

    cy.one("layoutstop", () => fitView(cy));
    cy.layout(LAYOUT).run();

    cyRef.current = cy;

    return () => {
      cyRef.current = null;
      cy.destroy();
    };
  }, [data]);

  // A seleção é procurada nos dados atuais: se deixou de existir
  // (ex.: novo limite de nós), o painel volta à legenda.
  const selectedNode =
    selection?.type === "node"
      ? data?.nodes.find((node) => node.ip === selection.id)
      : null;

  const selectedEdge =
    selection?.type === "edge"
      ? data?.edges.find(
          (edge) => `${edge.ip_a}|${edge.ip_b}` === selection.id,
        )
      : null;

  const visibleNeighbours = selectedNode
    ? data.edges.filter(
        (edge) =>
          edge.ip_a === selectedNode.ip || edge.ip_b === selectedNode.ip,
      ).length
    : 0;

  function relayout() {
    const cy = cyRef.current;

    if (cy) {
      cy.one("layoutstop", () => fitView(cy));
      cy.layout(LAYOUT).run();
    }
  }

  function fit() {
    if (cyRef.current) {
      fitView(cyRef.current);
    }
  }

  const empty = data && data.nodes.length === 0;

  return (
    <>
      {data && <TruncationNotice data={data} />}

      {error && <ErrorMessage error={error} onRetry={retry} />}

      <Box
        sx={{
          display: "grid",
          gap: 2,
          gridTemplateColumns: { xs: "1fr", lg: "minmax(0, 1fr) 380px" },
          alignItems: "start",
        }}
      >
        <Paper variant="outlined" sx={{ overflow: "hidden" }}>
          <Box sx={{ height: 4 }}>
            {loading && <LinearProgress aria-label="A carregar o grafo" />}
          </Box>

          <Stack
            direction={{ xs: "column", sm: "row" }}
            spacing={1}
            alignItems={{ xs: "stretch", sm: "center" }}
            sx={{ px: 2, py: 1, borderBottom: 1, borderColor: "divider" }}
          >
            <TextField
              select
              size="small"
              label="Máximo de IPs"
              value={maxNodes}
              onChange={(event) => setMaxNodes(Number(event.target.value))}
              disabled={loading}
              sx={{ minWidth: 140 }}
            >
              {NODE_LIMITS.map((limit) => (
                <MenuItem key={limit} value={limit}>
                  {limit}
                </MenuItem>
              ))}
            </TextField>

            <Button size="small" onClick={fit} disabled={!data || empty}>
              Ajustar à janela
            </Button>

            <Button size="small" onClick={relayout} disabled={!data || empty}>
              Reorganizar
            </Button>

            <Box sx={{ flexGrow: 1 }} />

            {data && (
              <Typography variant="caption" color="text.secondary">
                {formatNumber(data.nodes.length)} IPs ·{" "}
                {formatNumber(data.edges.length)} conversas
              </Typography>
            )}
          </Stack>

          <Box sx={{ position: "relative" }}>
            <Box
              ref={containerRef}
              role="img"
              aria-label="Grafo de comunicações entre IPs"
              sx={{
                height: "65vh",
                minHeight: 420,
                bgcolor: "background.default",
                opacity: loading && data ? 0.5 : 1,
              }}
            />

            {(empty || (!data && !error)) && (
              <Typography
                color="text.secondary"
                sx={{
                  position: "absolute",
                  inset: 0,
                  display: "grid",
                  placeItems: "center",
                  pointerEvents: "none",
                }}
              >
                {empty
                  ? data.filters_active
                    ? "Nenhuma conversa corresponde aos filtros."
                    : "Não foram observadas comunicações entre IPs nesta seleção."
                  : "A carregar o grafo…"}
              </Typography>
            )}
          </Box>
        </Paper>

        <Paper
          variant="outlined"
          sx={{ p: 2, maxHeight: { lg: "calc(65vh + 60px)" }, overflow: "auto" }}
          aria-live="polite"
        >
          {selectedNode ? (
            <NodeDetail
              node={selectedNode}
              visibleNeighbours={visibleNeighbours}
              analysisIds={analysisIds}
              protocols={protocols}
              onFocus={onFocusAddress}
              focused={focusedAddress === selectedNode.ip}
            />
          ) : selectedEdge ? (
            <EdgeDetail
              edge={selectedEdge}
              analysisIds={analysisIds}
              protocols={protocols}
            />
          ) : (
            <Legend />
          )}
        </Paper>
      </Box>
    </>
  );
}
