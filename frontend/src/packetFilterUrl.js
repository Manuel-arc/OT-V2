// ============================================================
// FILTROS NO ENDEREÇO DA PÁGINA
// ============================================================

export const EMPTY_FILTERS = {
  protocols: [],
  minSize: "",
  maxSize: "",
  source: "",
  destination: "",
};


export function readFiltersFromUrl() {
  const params = new URLSearchParams(window.location.search);

  return {
    protocols: [
      ...new Set(params.getAll("protocol").filter(Boolean)),
    ].sort(),
    minSize: params.get("min_size") ?? "",
    maxSize: params.get("max_size") ?? "",
    source: params.get("source") ?? "",
    destination: params.get("destination") ?? "",
  };
}


// Mesmos nomes de parâmetros na API e no endereço da página.
export function appendFilterParams(params, filters) {
  for (const protocol of filters.protocols) {
    params.append("protocol", protocol);
  }

  const values = {
    min_size: filters.minSize,
    max_size: filters.maxSize,
    source: filters.source,
    destination: filters.destination,
  };

  for (const [name, value] of Object.entries(values)) {
    if (String(value).trim() !== "") {
      params.set(name, String(value).trim());
    }
  }
}


export function writeFiltersToUrl(filters) {
  const params = new URLSearchParams(window.location.search);

  for (const name of [
    "protocol", "min_size", "max_size", "source", "destination",
  ]) {
    params.delete(name);
  }

  appendFilterParams(params, filters);

  const query = params.toString();

  window.history.replaceState(
    null,
    "",
    query ? `?${query}` : window.location.pathname,
  );
}


export function filtersKey(filters) {
  const params = new URLSearchParams();
  appendFilterParams(params, filters);
  return params.toString();
}
