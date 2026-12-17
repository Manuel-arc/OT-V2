#!/usr/bin/env bash
#
# Arranque do OT-V2 num só terminal: PostgreSQL (Docker), API,
# worker e frontend.
#
#   ./start.sh
#
# Ctrl+C para a API, o worker e o frontend. O PostgreSQL continua a
# correr (parar com: docker compose stop postgres).
#
# Registos em logs/api.log, logs/worker.log e logs/frontend.log;
# o terminal mostra os três, com prefixo.
#
# Não aplica migrações: num volume novo, aplicar as de backend/sql/
# à mão (ver docs/CONTEXTO_RETOMA.md).

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

API_PORT=8001        # fixa: o proxy do Vite aponta para esta porta
FRONTEND_PORT=5174
LOG_DIR="$ROOT/logs"

PIDS=()


# Cores só num terminal.
if [[ -t 1 ]]; then
    CYAN=$'\033[1;36m'; RED=$'\033[1;31m'; RESET=$'\033[0m'
else
    CYAN=""; RED=""; RESET=""
fi

info()  { printf '%s[start]%s %s\n' "$CYAN" "$RESET" "$*"; }
fail()  { printf '%s[start]%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }


port_in_use() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}


# ------------------------------------------------------------
# Verificações
# ------------------------------------------------------------

[[ -f .env ]] || fail "Falta o ficheiro .env (copiar de .env.example e definir POSTGRES_PASSWORD)."
[[ -x .venv/bin/python ]] || fail "Falta o ambiente .venv (python3 -m venv .venv && .venv/bin/pip install -r requirements.txt)."
command -v docker >/dev/null || fail "Docker não está instalado."
command -v npm >/dev/null || fail "npm não está instalado."
command -v curl >/dev/null || fail "curl não está instalado."

port_in_use "$API_PORT" && fail "A porta $API_PORT já está ocupada (API já a correr?)."
port_in_use "$FRONTEND_PORT" && fail "A porta $FRONTEND_PORT já está ocupada (frontend já a correr?)."

if pgrep -f "backend\.worker" >/dev/null; then
    fail "Já existe um worker ativo (pgrep -af backend.worker). Pará-lo antes de arrancar."
fi


# ------------------------------------------------------------
# PostgreSQL
# ------------------------------------------------------------

if ! systemctl is-active --quiet docker 2>/dev/null; then
    info "A iniciar o serviço Docker (pode pedir a palavra-passe sudo)…"
    sudo systemctl start docker || fail "Não foi possível iniciar o Docker."
fi

# Sem sudo quando o utilizador pertence ao grupo docker.
if docker info >/dev/null 2>&1; then
    DOCKER=(docker)
else
    DOCKER=(sudo docker)
fi

info "A iniciar o PostgreSQL…"
"${DOCKER[@]}" compose up -d postgres || fail "docker compose up falhou."

for _ in $(seq 1 60); do
    if "${DOCKER[@]}" compose exec -T postgres \
        sh -c 'pg_isready -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' 2>/dev/null; then
        break
    fi
    sleep 1
done

"${DOCKER[@]}" compose exec -T postgres \
    sh -c 'pg_isready -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' 2>/dev/null \
    || fail "O PostgreSQL não ficou pronto em 60 s."

info "PostgreSQL pronto."


# ------------------------------------------------------------
# Dependências do frontend
# ------------------------------------------------------------

if [[ ! -d frontend/node_modules ]] \
    || [[ frontend/package-lock.json -nt frontend/node_modules/.package-lock.json ]]; then
    info "A instalar as dependências do frontend (npm ci)…"
    (cd frontend && npm ci) || fail "npm ci falhou."
fi


# ------------------------------------------------------------
# Processos
# ------------------------------------------------------------

mkdir -p "$LOG_DIR"

# Cada processo no seu grupo, para parar também os filhos
# (o --reload do uvicorn e o esbuild do Vite).
set -m

start_process() {
    local name="$1"
    shift
    : > "$LOG_DIR/$name.log"
    "$@" >> "$LOG_DIR/$name.log" 2>&1 &
    PIDS+=("$!")
    info "$name iniciado (PID $!, registo em logs/$name.log)."
}

stop_all() {
    trap - INT TERM EXIT
    set +m
    echo
    info "A parar a API, o worker e o frontend…"

    # SIGINT, como o Ctrl+C manual em cada terminal.
    for pid in "${PIDS[@]}"; do
        kill -INT -- "-$pid" 2>/dev/null
    done

    for _ in $(seq 1 20); do
        local alive=0
        for pid in "${PIDS[@]}"; do
            kill -0 "$pid" 2>/dev/null && alive=1
        done
        (( alive )) || break
        sleep 0.5
    done

    for pid in "${PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            info "PID $pid não parou em 10 s; a enviar SIGTERM."
            kill -TERM -- "-$pid" 2>/dev/null
        fi
    done

    [[ -n "${TAIL_PID:-}" ]] && kill "$TAIL_PID" 2>/dev/null
    info "Parado. O PostgreSQL continua ativo."
}

trap 'stop_all; exit 130' INT TERM
trap stop_all EXIT

start_process api \
    .venv/bin/python -m uvicorn backend.main:app \
    --reload --host 127.0.0.1 --port "$API_PORT"

start_process worker \
    .venv/bin/python -m backend.worker --continuous

start_process frontend \
    bash -c "cd frontend && exec npm run dev -- --port $FRONTEND_PORT --strictPort"

set +m


# Mostrar os três registos no terminal, com prefixo.
(
    tail -n +1 -F "$LOG_DIR/api.log" "$LOG_DIR/worker.log" "$LOG_DIR/frontend.log" 2>/dev/null \
        | awk '
            /^==> .*api\.log <==$/      { prefix = "\033[35m[api]\033[0m "; next }
            /^==> .*worker\.log <==$/   { prefix = "\033[33m[worker]\033[0m "; next }
            /^==> .*frontend\.log <==$/ { prefix = "\033[32m[frontend]\033[0m "; next }
            /^$/ { next }
            { print prefix $0; fflush() }
        '
) &
TAIL_PID=$!


# Esperar pela API antes de anunciar o endereço.
for _ in $(seq 1 30); do
    curl -fsS -o /dev/null "http://127.0.0.1:$API_PORT/docs" && break
    sleep 1
done

if curl -fsS -o /dev/null "http://127.0.0.1:$API_PORT/docs"; then
    info "Pronto: http://127.0.0.1:$FRONTEND_PORT  (API: http://127.0.0.1:$API_PORT/docs). Ctrl+C para parar."
else
    info "A API ainda não responde; ver logs/api.log."
fi


# Se um dos processos terminar sozinho, parar os restantes.
while true; do
    for i in "${!PIDS[@]}"; do
        if ! kill -0 "${PIDS[$i]}" 2>/dev/null; then
            name=$(printf '%s\n' api worker frontend | sed -n "$((i + 1))p")
            info "$name terminou inesperadamente; ver logs/$name.log."
            exit 1
        fi
    done
    sleep 2
done
