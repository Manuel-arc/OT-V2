import { useEffect, useState } from "react";


// ============================================================
// COMUNICAÇÕES: FORMATAÇÃO, ENDEREÇOS E PEDIDOS
// ============================================================

// Cada ordenação da API tem uma direção fixa.
export const SORTS = {
  address: { label: "Endereços", direction: "asc" },
  packets: { label: "Pacotes", direction: "desc" },
  bytes: { label: "Bytes", direction: "desc" },
  first_seen: { label: "Primeiro registo", direction: "asc" },
  last_seen: { label: "Último registo", direction: "desc" },
};

export const DISPLAYS = ["table", "graph"];

export const EMPTY_FILTERS = {
  address: "",
  protocols: [],
  minPackets: "",
};

// Parâmetros desta página no endereço (os filtros iguais aos da API).
const URL_PARAMS = ["address", "protocol", "min_packets", "sort", "display"];


export function formatNumber(value) {
  return Number(value ?? 0).toLocaleString("pt-PT");
}


export function formatBytes(value) {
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


export function formatTimestamp(value) {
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


export function readStateFromUrl() {
  const params = new URLSearchParams(window.location.search);
  const sort = params.get("sort");
  const display = params.get("display");

  return {
    sort: sort in SORTS ? sort : "packets",
    display: DISPLAYS.includes(display) ? display : "table",
    filters: {
      address: params.get("address") ?? "",
      protocols: [
        ...new Set(params.getAll("protocol").filter(Boolean)),
      ].sort(),
      minPackets: params.get("min_packets") ?? "",
    },
  };
}


function appendFilterParams(params, filters) {
  for (const protocol of filters.protocols) {
    params.append("protocol", protocol);
  }

  if (filters.address.trim() !== "") {
    params.set("address", filters.address.trim());
  }

  if (filters.minPackets.trim() !== "") {
    params.set("min_packets", filters.minPackets.trim());
  }
}


export function filtersKey(filters) {
  const params = new URLSearchParams();
  appendFilterParams(params, filters);
  return params.toString();
}


export function writeStateToUrl({ sort, display, filters }) {
  const params = new URLSearchParams(window.location.search);

  for (const name of URL_PARAMS) {
    params.delete(name);
  }

  appendFilterParams(params, filters);

  if (sort !== "packets") {
    params.set("sort", sort);
  }

  if (display !== "table") {
    params.set("display", display);
  }

  window.history.replaceState(null, "", `?${params}`);
}


export function apiUrl(path, analysisIds, filterQuery, extra = {}) {
  const params = new URLSearchParams(filterQuery);

  for (const id of analysisIds) {
    params.append("analysis_ids", id);
  }

  for (const [name, value] of Object.entries(extra)) {
    params.set(name, String(value));
  }

  return `/api${path}?${params}`;
}


// Tabela de pacotes filtrada por origem e/ou destino.
export function packetsHref(analysisIds, { source, destination, protocols }) {
  const params = new URLSearchParams();

  for (const id of analysisIds) {
    params.append("analysis_ids", id);
  }

  for (const protocol of protocols) {
    params.append("protocol", protocol);
  }

  if (source) {
    params.set("source", source);
  }

  if (destination) {
    params.set("destination", destination);
  }

  return `/?${params}`;
}


// Pedido GET com cancelamento; mantém os dados anteriores
// (atenuados na interface) durante um novo pedido.
export function useApi(url, isValid) {
  const [state, setState] = useState({
    data: null,
    loading: true,
    error: "",
  });
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    const controller = new AbortController();

    async function load() {
      setState((previous) => ({ ...previous, loading: true, error: "" }));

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

        if (!body || !isValid(body)) {
          throw new Error("A API devolveu uma resposta inesperada.");
        }

        if (!controller.signal.aborted) {
          setState({ data: body, loading: false, error: "" });
        }
      } catch (err) {
        if (!controller.signal.aborted) {
          setState({
            data: null,
            loading: false,
            error: err.message || "Erro de comunicação com a API.",
          });
        }
      }
    }

    load();

    return () => controller.abort();
    // isValid é uma função estável definida ao nível do módulo.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, attempt]);

  return {
    ...state,
    retry: () => setAttempt((value) => value + 1),
  };
}


export function isPage(body) {
  return Array.isArray(body.items) && typeof body.has_more === "boolean";
}


export function isGraph(body) {
  return Array.isArray(body.nodes) && Array.isArray(body.edges);
}
