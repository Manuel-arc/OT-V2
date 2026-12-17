import base64
import binascii
import json
import os
from pathlib import Path
from typing import Literal
from uuid import UUID
import hashlib
import tempfile

import hashlib
from decimal import Decimal, InvalidOperation
from uuid import uuid4

from fastapi import File, UploadFile, Response

from ipaddress import ip_address
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
import psycopg
from psycopg.rows import dict_row

from .devices import InvalidMac, mac_flags, normalize_mac
from .packet_filters import InvalidPacketFilter, build_packet_filters
from .communications import (
    COMMUNICATION_ORDER_SQL,
    PAIR_SQL,
    InvalidCommunicationFilter,
    build_communication_filters,
    normalize_pair,
)
from .capture_cleanup import (
    COMPLETED as CLEANUP_COMPLETED,
    FAILED as CLEANUP_FAILED,
    CleanupPolicy,
    UnsafeCapturePath,
    attempt_cleanup,
    get_capture_directory,
    managed_capture_path as _managed_capture_path,
)


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

app = FastAPI(
    title="OT-V2",
    version="0.2.0",
)

MODBUS_API_MODULE_VERSION = "read-write-functions-1-6-15-16-22-23-v1"

SortOrder = Literal[
    "frame",
    "protocol_asc",
    "protocol_desc",
]

PROTOCOL_SQL = "COALESCE(primary_protocol, 'unknown')"

CAPTURE_CLEANUP_POLICY = CleanupPolicy.from_env()


def connect():
    return psycopg.connect(
        host=os.getenv("PGHOST", "127.0.0.1"),
        port=int(os.getenv("PGPORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "ot_pcap"),
        user=os.getenv("POSTGRES_USER", "ot_app"),
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5,
        row_factory=dict_row,
    )


def encode_cursor(analysis_id, sort, packet):
    """Guardar os valores necessários para continuar a ordenação."""

    payload = {
        "version": 1,
        "analysis_id": str(analysis_id),
        "sort": sort,
        "packet_number": packet["packet_number"],
        "protocol": packet["protocol"],
    }

    content = json.dumps(
        payload,
        separators=(",", ":"),
    ).encode("utf-8")

    return base64.urlsafe_b64encode(content).decode("ascii")


def decode_cursor(token, analysis_id, sort):
    """Validar o cursor e a análise/ordenação a que pertence."""

    try:
        content = base64.b64decode(
            token,
            altchars=b"-_",
            validate=True,
        )

        payload = json.loads(content)

        if not isinstance(payload, dict):
            raise ValueError("Estrutura inválida")

        if (
            payload.get("version") != 1
            or payload.get("analysis_id") != str(analysis_id)
            or payload.get("sort") != sort
        ):
            raise ValueError("Cursor de outra seleção")

        number = payload.get("packet_number")
        protocol = payload.get("protocol")

        if type(number) is not int or number < 1:
            raise ValueError("Número de frame inválido")

        if not isinstance(protocol, str):
            raise ValueError("Protocolo inválido")

        return payload

    except (
        ValueError,
        TypeError,
        UnicodeError,
        binascii.Error,
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Cursor inválido ou incompatível com a análise "
                "e a ordenação. Reinicia na primeira página."
            ),
        )


@app.get("/analyses/{analysis_id}/packets")
def list_packets(
    analysis_id: UUID,
    after: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=100),
    sort: SortOrder = "frame",
    cursor: str | None = Query(
        default=None,
        min_length=1,
        max_length=2048,
    ),
):
    # Mantemos after apenas para compatibilidade com o
    # frontend atual, que pagina pela ordem original.
    if cursor is not None and after != 0:
        raise HTTPException(
            status_code=422,
            detail="Utiliza cursor ou after, não ambos.",
        )

    if sort != "frame" and after != 0:
        raise HTTPException(
            status_code=422,
            detail=(
                "Na ordenação por protocolo, utiliza "
                "next_cursor para obter a página seguinte."
            ),
        )

    cursor_data = (
        decode_cursor(cursor, analysis_id, sort)
        if cursor is not None
        else None
    )

    conditions = ["analysis_id = %s"]
    parameters = [analysis_id]

    if sort == "frame":
        last_frame = (
            cursor_data["packet_number"]
            if cursor_data is not None
            else after
        )

        conditions.append("packet_number > %s")
        parameters.append(last_frame)

        order_by = "packet_number ASC"

    else:
        ascending = sort == "protocol_asc"

        # São fragmentos internos e não valores vindos do utilizador.
        direction = "ASC" if ascending else "DESC"
        comparison = ">" if ascending else "<"

        if cursor_data is not None:
            conditions.append(
                f"""
                (
                    {PROTOCOL_SQL} {comparison} %s
                    OR (
                        {PROTOCOL_SQL} = %s
                        AND packet_number > %s
                    )
                )
                """
            )

            parameters.extend([
                cursor_data["protocol"],
                cursor_data["protocol"],
                cursor_data["packet_number"],
            ])

        order_by = (
            f"{PROTOCOL_SQL} {direction}, packet_number ASC"
        )

    with connect() as connection:
        analysis = connection.execute(
            """
            SELECT status, packet_count
            FROM analyses
            WHERE analysis_id = %s
            """,
            (analysis_id,),
        ).fetchone()

        if analysis is None:
            raise HTTPException(
                status_code=404,
                detail="Análise não encontrada",
            )

        if analysis["status"] != "completed":
            raise HTTPException(
                status_code=409,
                detail="A importação da análise não está concluída",
            )

        query = f"""
            SELECT
                packet_number,
                timestamp::text AS timestamp,
                host(src_ip) AS source,
                host(dst_ip) AS destination,
                wire_length AS size_bytes,
                {PROTOCOL_SQL} AS protocol

            FROM packet_summaries

            WHERE {" AND ".join(conditions)}

            ORDER BY {order_by}

            LIMIT %s
        """

        parameters.append(limit + 1)

        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    has_more = len(rows) > limit
    items = rows[:limit]

    next_cursor = (
        encode_cursor(analysis_id, sort, items[-1])
        if has_more and items
        else None
    )

    return {
        "analysis_id": analysis_id,
        "sort": sort,
        "total_packets": analysis["packet_count"],
        "items": items,
        "has_more": has_more,
        "next_cursor": next_cursor,

        # Compatibilidade com o frontend anterior.
        "next_after": (
            items[-1]["packet_number"]
            if sort == "frame" and has_more and items
            else None
        ),
    }

# ============================================================
# RESUMOS DE ORIGENS E DESTINOS
# ============================================================

Direction = Literal["source", "destination"]

# Apenas nomes de colunas definidos pela aplicação.
ENDPOINT_COLUMNS = {
    "source": ("src_ip", "src_port"),
    "destination": ("dst_ip", "dst_port"),
}


def require_completed_analysis(connection, analysis_id):
    analysis = connection.execute(
        """
        SELECT status
        FROM analyses
        WHERE analysis_id = %s
        """,
        (analysis_id,),
    ).fetchone()

    if analysis is None:
        raise HTTPException(
            status_code=404,
            detail="Análise não encontrada",
        )

    if analysis["status"] != "completed":
        raise HTTPException(
            status_code=409,
            detail="A importação da análise não está concluída",
        )


@app.get("/analyses/{analysis_id}/endpoints/{direction}")
def list_endpoint_summary(
    analysis_id: UUID,
    direction: Direction,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    ip_column, port_column = ENDPOINT_COLUMNS[direction]

    with connect() as connection:
        require_completed_analysis(connection, analysis_id)

        rows = connection.execute(
            f"""
            SELECT
                host({ip_column}) AS ip,
                COUNT(*) AS packet_count,

                COUNT(
                    DISTINCT (transport, {port_column})
                ) FILTER (
                    WHERE {port_column} IS NOT NULL
                ) AS port_count,

                COUNT(*) FILTER (
                    WHERE {port_column} IS NULL
                ) AS packets_without_port

            FROM packet_summaries

            WHERE analysis_id = %s
              AND {ip_column} IS NOT NULL

            GROUP BY {ip_column}

            ORDER BY
                packet_count DESC,
                {ip_column}

            LIMIT %s
            OFFSET %s
            """,
            (analysis_id, limit + 1, offset),
        ).fetchall()

    has_more = len(rows) > limit

    return {
        "analysis_id": analysis_id,
        "direction": direction,
        "scope": "entire_analysis",
        "items": rows[:limit],
        "has_more": has_more,
        "next_offset": (
            offset + limit if has_more else None
        ),
    }

@app.get("/analyses/{analysis_id}/endpoints/{direction}/ports")
def list_endpoint_ports(
    analysis_id: UUID,
    direction: Direction,
    ip: str = Query(min_length=1, max_length=45),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    try:
        normalized_ip = str(ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Endereço IP inválido",
        )

    ip_column, port_column = ENDPOINT_COLUMNS[direction]

    with connect() as connection:
        require_completed_analysis(connection, analysis_id)

        rows = connection.execute(
            f"""
            SELECT
                transport,
                {port_column} AS port,
                COUNT(*) AS packet_count

            FROM packet_summaries

            WHERE analysis_id = %s
              AND {ip_column} = %s::inet

            GROUP BY transport, {port_column}

            ORDER BY
                packet_count DESC,
                transport ASC NULLS LAST,
                {port_column} ASC NULLS LAST

            LIMIT %s
            OFFSET %s
            """,
            (
                analysis_id,
                normalized_ip,
                limit + 1,
                offset,
            ),
        ).fetchall()

    has_more = len(rows) > limit

    return {
        "analysis_id": analysis_id,
        "direction": direction,
        "ip": normalized_ip,
        "scope": "entire_analysis",
        "items": rows[:limit],
        "has_more": has_more,
        "next_offset": (
            offset + limit if has_more else None
        ),
    }

@app.get("/analyses/{analysis_id}/protocol-distribution")
def get_protocol_distribution(analysis_id: UUID):
    with connect() as connection:
        require_completed_analysis(
            connection,
            analysis_id,
        )

        rows = connection.execute(
            """
            WITH protocol_counts AS (
                SELECT
                    COALESCE(
                        primary_protocol,
                        'unknown'
                    ) AS protocol,

                    COUNT(*) AS packet_count

                FROM packet_summaries

                WHERE analysis_id = %s

                GROUP BY COALESCE(
                    primary_protocol,
                    'unknown'
                )
            ),
            distribution AS (
                SELECT
                    protocol,
                    packet_count,

                    SUM(packet_count) OVER () AS total_packets

                FROM protocol_counts
            )
            SELECT
                protocol,
                packet_count,
                total_packets::bigint AS total_packets,

                (
                    100.0 * packet_count
                    / NULLIF(total_packets, 0)
                )::text AS percentage

            FROM distribution

            ORDER BY
                packet_count DESC,
                protocol ASC
            """,
            (analysis_id,),
        ).fetchall()

    total_packets = rows[0]["total_packets"] if rows else 0

    items = [
        {
            "protocol": row["protocol"],
            "packet_count": row["packet_count"],
            "percentage": row["percentage"],
        }
        for row in rows
    ]

    return {
        "analysis_id": analysis_id,
        "scope": "entire_analysis",
        "classification": "exclusive_primary_protocol",
        "total_packets": total_packets,
        "items": items,
    }

# ============================================================
# UPLOAD DE CAPTURAS
# ============================================================

CAPTURE_SIGNATURES = {
    # PCAP: diferentes ordens de bytes e precisões temporais.
    b"\xd4\xc3\xb2\xa1": "pcap",
    b"\xa1\xb2\xc3\xd4": "pcap",
    b"\x4d\x3c\xb2\xa1": "pcap",
    b"\xa1\xb2\x3c\x4d": "pcap",

    # PCAPNG: Section Header Block.
    b"\x0a\x0d\x0d\x0a": "pcapng",
}


@app.post("/captures", status_code=201)
def upload_capture(
    response: Response,
    file: UploadFile = File(...),
):
    """
    Guardar uma captura nova ou reutilizar conteúdo existente.

    A identificação de conteúdo repetido é feita por SHA256.
    Este endpoint não inicia a análise.
    """

    capture_id = uuid4()
    directory = get_capture_directory()

    max_size = int(
        os.getenv("MAX_UPLOAD_MB", "512")
    ) * 1024 * 1024

    if max_size <= 0:
        raise RuntimeError(
            "MAX_UPLOAD_MB deve ser superior a zero"
        )

    original_filename = (
        (file.filename or "capture")
        .replace("\\", "/")
        .rsplit("/", 1)[-1]
    ) or "capture"

    fd, temporary_name = tempfile.mkstemp(
        dir=directory,
        prefix=".upload-",
        suffix=".tmp",
    )

    temporary_path = Path(temporary_name)
    final_path = None
    completed = False

    digest = hashlib.sha256()
    size = 0

    try:
        with os.fdopen(fd, "wb") as destination:
            header = file.file.read(4)
            capture_format = CAPTURE_SIGNATURES.get(header)

            if capture_format is None:
                raise HTTPException(
                    status_code=415,
                    detail=(
                        "Formato não suportado. "
                        "Envia uma captura PCAP ou PCAPNG."
                    ),
                )

            destination.write(header)
            digest.update(header)
            size += len(header)

            while True:
                chunk = file.file.read(1024 * 1024)

                if not chunk:
                    break

                size += len(chunk)

                if size > max_size:
                    raise HTTPException(
                        status_code=413,
                        detail=(
                            "O ficheiro excede o limite de "
                            f"{max_size // (1024 * 1024)} MiB."
                        ),
                    )

                destination.write(chunk)
                digest.update(chunk)

        content_hash = digest.hexdigest()
        existing = None

        with connect() as connection:
            # Bloqueio por conteúdo durante esta transação.
            # Dois uploads iguais esperam um pelo outro,
            # mesmo que ainda não exista uma captura registada.
            connection.execute(
                """
                SELECT pg_advisory_xact_lock(
                    hashtextextended(%s, 0)
                )
                """,
                (f"capture-upload:{content_hash}",),
            )

            # Existem duplicados antigos. Preferimos um registo
            # com análise concluída e, entre esses, a mais recente.
            existing = connection.execute(
                """
                SELECT
                    c.capture_id,
                    c.original_filename,
                    c.file_size,

                    a.analysis_id,
                    a.status AS analysis_status

                FROM captures c

                LEFT JOIN LATERAL (
                    SELECT
                        analysis_id,
                        status,
                        created_at

                    FROM analyses

                    WHERE capture_id = c.capture_id

                    ORDER BY
                        (status = 'completed') DESC,
                        created_at DESC,
                        analysis_id DESC

                    LIMIT 1
                ) a ON true

                WHERE c.sha256 = %s

                ORDER BY
                    (a.status = 'completed') DESC NULLS LAST,
                    a.created_at DESC NULLS LAST,
                    c.uploaded_at DESC,
                    c.capture_id DESC

                LIMIT 1
                """,
                (content_hash,),
            ).fetchone()

            if existing is None:
                final_path = (
                    directory / f"{capture_id}.{capture_format}"
                )

                os.replace(temporary_path, final_path)

                connection.execute(
                    """
                    INSERT INTO captures (
                        capture_id,
                        original_filename,
                        file_size,
                        sha256,
                        storage_path
                    )
                    VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        capture_id,
                        original_filename,
                        size,
                        content_hash,
                        str(final_path),
                    ),
                )

        # Ao sair do contexto sem erro, a transação foi confirmada.
        completed = True

        if existing is not None:
            response.status_code = 200

            return {
                "capture_id": existing["capture_id"],
                "original_filename": existing["original_filename"],
                "uploaded_filename": original_filename,
                "file_size": existing["file_size"],
                "sha256": content_hash,
                "format": capture_format,
                "upload_status": "already_exists",
                "reused_existing_capture": True,
                "analysis_id": existing["analysis_id"],
                "analysis_status": (
                    existing["analysis_status"] or "not_started"
                ),
            }

        return {
            "capture_id": capture_id,
            "original_filename": original_filename,
            "uploaded_filename": original_filename,
            "file_size": size,
            "sha256": content_hash,
            "format": capture_format,
            "upload_status": "stored",
            "reused_existing_capture": False,
            "analysis_id": None,
            "analysis_status": "not_started",
        }

    finally:
        file.file.close()
        temporary_path.unlink(missing_ok=True)

        if not completed and final_path is not None:
            final_path.unlink(missing_ok=True)
            
@app.post("/captures/{capture_id}/analyses", status_code=202)
def request_analysis(capture_id: UUID):
    with connect() as connection:
        # Serializa pedidos de análise para esta captura.
        capture = connection.execute(
            """
            SELECT capture_id
            FROM captures
            WHERE capture_id = %s
            FOR UPDATE
            """,
            (capture_id,),
        ).fetchone()

        if capture is None:
            raise HTTPException(
                status_code=404,
                detail="Captura não encontrada",
            )

        # Evita criar vários trabalhos ativos para o mesmo
        # ficheiro através deste endpoint.
        existing = connection.execute(
            """
            SELECT analysis_id, status
            FROM analyses
            WHERE capture_id = %s
              AND status IN ('queued', 'processing')
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (capture_id,),
        ).fetchone()

        if existing is not None:
            return {
                "capture_id": capture_id,
                "analysis_id": existing["analysis_id"],
                "status": existing["status"],
                "reused_active_job": True,
            }

        analysis_id = uuid4()

        connection.execute(
            """
            INSERT INTO analyses (
                analysis_id,
                capture_id,
                status,
                schema_version,
                detail_coverage
            )
            VALUES (
                %s,
                %s,
                'queued',
                1,
                'selected_fields'
            )
            """,
            (analysis_id, capture_id),
        )

    return {
        "capture_id": capture_id,
        "analysis_id": analysis_id,
        "status": "queued",
        "reused_active_job": False,
    }

@app.get("/analyses/{analysis_id}")
def get_analysis_status(analysis_id: UUID):
    with connect() as connection:
        analysis = connection.execute(
            """
            SELECT
                a.analysis_id,
                a.capture_id,
                c.original_filename,
                a.status,
                a.packet_count,
                a.detail_coverage,
                a.created_at,
                a.completed_at,
                (a.error_summary IS NOT NULL) AS has_error

            FROM analyses a

            JOIN captures c
              ON c.capture_id = a.capture_id

            WHERE a.analysis_id = %s
            """,
            (analysis_id,),
        ).fetchone()

    if analysis is None:
        raise HTTPException(
            status_code=404,
            detail="Análise não encontrada",
        )

    return {
        **analysis,
        "error_message": (
            "A análise falhou. Consulta os logs do processamento."
            if analysis["status"] == "failed"
            else None
        ),
    }

# ============================================================
# VISTA COMBINADA DE PACOTES
# ============================================================

CombinedSort = Literal[
    "time",
    "protocol_asc",
    "protocol_desc",
]


def selection_signature(analysis_ids):
    normalized = sorted(str(value) for value in analysis_ids)

    return hashlib.sha256(
        json.dumps(normalized).encode("utf-8")
    ).hexdigest()


def encode_combined_cursor(packet, selection, sort, filters=None):
    payload = {
        "version": 1,
        "selection": selection,
        "sort": sort,
        "filters": filters,
        "timestamp": packet["timestamp"],
        "analysis_id": str(packet["analysis_id"]),
        "packet_number": packet["packet_number"],
        "protocol": packet["protocol"],
    }

    return base64.urlsafe_b64encode(
        json.dumps(
            payload,
            separators=(",", ":"),
        ).encode("utf-8")
    ).decode("ascii")


def decode_combined_cursor(
    token,
    selection,
    sort,
    analysis_ids,
    filters=None,
):
    try:
        payload = json.loads(
            base64.b64decode(
                token,
                altchars=b"-_",
                validate=True,
            )
        )

        if not isinstance(payload, dict):
            raise ValueError("Estrutura inválida")

        if (
            payload.get("version") != 1
            or payload.get("selection") != selection
            or payload.get("sort") != sort
            or payload.get("filters") != filters
        ):
            raise ValueError("Seleção, ordenação ou filtros diferentes")

        timestamp = Decimal(payload["timestamp"])
        analysis_id = UUID(payload["analysis_id"])
        packet_number = payload["packet_number"]
        protocol = payload["protocol"]

        if not timestamp.is_finite():
            raise ValueError("Timestamp inválido")

        if analysis_id not in analysis_ids:
            raise ValueError("Análise fora da seleção")

        if type(packet_number) is not int or packet_number < 1:
            raise ValueError("Número de frame inválido")

        if not isinstance(protocol, str):
            raise ValueError("Protocolo inválido")

        return {
            "timestamp": timestamp,
            "analysis_id": analysis_id,
            "packet_number": packet_number,
            "protocol": protocol,
        }

    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError,
        InvalidOperation,
        binascii.Error,
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Cursor inválido ou incompatível com a seleção "
                "ou com os filtros. Reinicia na primeira página."
            ),
        )


# ============================================================
# FILTROS E SELEÇÃO DA TABELA DE PACOTES
# ============================================================

def parse_packet_filters(protocol, min_size, max_size, source, destination):
    try:
        return build_packet_filters(
            protocols=protocol,
            min_size=min_size,
            max_size=max_size,
            source=source,
            destination=destination,
        )
    except InvalidPacketFilter as error:
        raise HTTPException(status_code=422, detail=str(error))


def load_packet_selection(connection, selected_ids):
    """Validar a seleção e devolver o total de pacotes sem filtros."""

    analyses = connection.execute(
        """
        SELECT analysis_id, capture_id, status, packet_count
        FROM analyses
        WHERE analysis_id = ANY(%s::uuid[])
        """,
        (selected_ids,),
    ).fetchall()

    if len(analyses) != len(selected_ids):
        raise HTTPException(
            status_code=404,
            detail="Uma ou mais análises não existem",
        )

    if any(row["status"] != "completed" for row in analyses):
        raise HTTPException(
            status_code=409,
            detail="Todas as análises devem estar concluídas",
        )

    # Evitar juntar duas execuções de análise do mesmo ficheiro.
    capture_ids = [row["capture_id"] for row in analyses]

    if len(set(capture_ids)) != len(capture_ids):
        raise HTTPException(
            status_code=422,
            detail="Seleciona apenas uma análise por captura.",
        )

    return sum(row["packet_count"] for row in analyses)



@app.get("/packets")
def list_combined_packets(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    sort: CombinedSort = "time",
    limit: int = Query(default=50, ge=1, le=100),
    cursor: str | None = Query(
        default=None,
        min_length=1,
        max_length=4096,
    ),
    protocol: list[str] = Query(default=[], max_length=20),
    min_size: int | None = Query(default=None, ge=0),
    max_size: int | None = Query(default=None, ge=0),
    source: str | None = Query(default=None, max_length=64),
    destination: str | None = Query(default=None, max_length=64),
):
    # Não contar duas vezes uma análise repetida no pedido.
    selected_ids = sorted(set(analysis_ids), key=str)
    signature = selection_signature(selected_ids)

    filters = parse_packet_filters(
        protocol, min_size, max_size, source, destination,
    )
    filter_signature = filters.signature()

    cursor_data = (
        decode_combined_cursor(
            cursor,
            signature,
            sort,
            selected_ids,
            filter_signature,
        )
        if cursor is not None
        else None
    )

    # C proporciona uma ordem textual explícita e consistente
    # para o protocolo na ordenação e no cursor.
    protocol_expression = (
        "(COALESCE(p.primary_protocol, 'unknown') COLLATE \"C\")"
    )

    time_tuple = (
        "(p.timestamp, p.analysis_id, p.packet_number)"
    )

    filter_conditions, filter_parameters = filters.conditions("p")

    conditions = [
        "p.analysis_id = ANY(%s::uuid[])",
        *filter_conditions,
    ]
    parameters = [selected_ids, *filter_parameters]

    # O total filtrado ignora o cursor (posição na paginação).
    count_conditions = list(conditions)
    count_parameters = list(parameters)

    if cursor_data is not None:
        time_values = (
            cursor_data["timestamp"],
            cursor_data["analysis_id"],
            cursor_data["packet_number"],
        )

        if sort == "time":
            conditions.append(
                f"{time_tuple} > (%s, %s, %s)"
            )
            parameters.extend(time_values)

        else:
            comparison = ">" if sort == "protocol_asc" else "<"

            conditions.append(
                f"""
                (
                    {protocol_expression} {comparison} %s
                    OR (
                        {protocol_expression} = %s
                        AND {time_tuple} > (%s, %s, %s)
                    )
                )
                """
            )

            parameters.extend([
                cursor_data["protocol"],
                cursor_data["protocol"],
                *time_values,
            ])

    if sort == "time":
        order_by = """
            p.timestamp ASC,
            p.analysis_id ASC,
            p.packet_number ASC
        """
    else:
        direction = "ASC" if sort == "protocol_asc" else "DESC"

        order_by = f"""
            {protocol_expression} {direction},
            p.timestamp ASC,
            p.analysis_id ASC,
            p.packet_number ASC
        """

    with connect() as connection:
        total_packets = load_packet_selection(connection, selected_ids)

        matched_packets = (
            connection.execute(
                f"""
                SELECT COUNT(*)::bigint AS matched
                FROM packet_summaries p
                WHERE {" AND ".join(count_conditions)}
                """,
                count_parameters,
            ).fetchone()["matched"]
            if filters.active
            else total_packets
        )

        query = f"""
            SELECT
                p.analysis_id,
                a.capture_id,
                c.original_filename AS capture_name,
                p.packet_number,
                p.timestamp::text AS timestamp,
                host(p.src_ip) AS source,
                host(p.dst_ip) AS destination,
                p.wire_length AS size_bytes,
                COALESCE(p.primary_protocol, 'unknown') AS protocol

            FROM packet_summaries p

            JOIN analyses a
              ON a.analysis_id = p.analysis_id

            JOIN captures c
              ON c.capture_id = a.capture_id

            WHERE {" AND ".join(conditions)}

            ORDER BY {order_by}

            LIMIT %s
        """

        parameters.append(limit + 1)

        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    has_more = len(rows) > limit
    items = rows[:limit]

    return {
        "analysis_ids": selected_ids,
        "capture_count": len(selected_ids),
        "total_packets": total_packets,
        "matched_packets": matched_packets,
        "filters_active": filters.active,
        "filters": filters.as_dict(),
        "sort": sort,
        "deduplication": "none",
        "items": items,
        "has_more": has_more,
        "next_cursor": (
            encode_combined_cursor(
                items[-1],
                signature,
                sort,
                filter_signature,
            )
            if has_more and items
            else None
        ),
    }


@app.get("/packets/statistics")
def get_packet_statistics(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    protocol: list[str] = Query(default=[], max_length=20),
    min_size: int | None = Query(default=None, ge=0),
    max_size: int | None = Query(default=None, ge=0),
    source: str | None = Query(default=None, max_length=64),
    destination: str | None = Query(default=None, max_length=64),
):
    """Estatísticas dos pacotes que correspondem aos filtros."""

    selected_ids = sorted(set(analysis_ids), key=str)
    filters = parse_packet_filters(
        protocol, min_size, max_size, source, destination,
    )

    filter_conditions, filter_parameters = filters.conditions("p")
    where = " AND ".join([
        "p.analysis_id = ANY(%s::uuid[])",
        *filter_conditions,
    ])
    parameters = [selected_ids, *filter_parameters]

    with connect() as connection:
        total_packets = load_packet_selection(connection, selected_ids)

        summary = connection.execute(
            f"""
            SELECT
                COUNT(*)::bigint AS packet_count,
                MIN(p.timestamp)::text AS first_seen,
                MAX(p.timestamp)::text AS last_seen,
                (MAX(p.timestamp) - MIN(p.timestamp))::text
                    AS duration_seconds,
                MIN(p.wire_length) AS min_size,
                MAX(p.wire_length) AS max_size,
                ROUND(AVG(p.wire_length), 2)::text AS mean_size,
                PERCENTILE_DISC(0.5) WITHIN GROUP (
                    ORDER BY p.wire_length
                ) AS median_size,
                COALESCE(SUM(p.wire_length), 0)::bigint AS total_bytes
            FROM packet_summaries p
            WHERE {where}
            """,
            parameters,
        ).fetchone()

        protocols = connection.execute(
            f"""
            SELECT
                COALESCE(p.primary_protocol, 'unknown') AS protocol,
                COUNT(*)::bigint AS packet_count,
                SUM(p.wire_length)::bigint AS byte_count
            FROM packet_summaries p
            WHERE {where}
            GROUP BY 1
            ORDER BY
                packet_count DESC,
                COALESCE(p.primary_protocol, 'unknown') COLLATE "C"
            """,
            parameters,
        ).fetchall()

    matched = summary["packet_count"]
    total_bytes = summary["total_bytes"]

    def percentage(part, whole):
        if not whole:
            return "0.00"
        return str(
            (Decimal(part) * 100 / Decimal(whole)).quantize(Decimal("0.01"))
        )

    return {
        "analysis_ids": selected_ids,
        "capture_count": len(selected_ids),
        "total_packets": total_packets,
        "matched_packets": matched,
        "filters_active": filters.active,
        "filters": filters.as_dict(),
        "time": (
            {
                "first_seen": summary["first_seen"],
                "last_seen": summary["last_seen"],
                "duration_seconds": summary["duration_seconds"],
            }
            if matched
            else None
        ),
        "sizes": (
            {
                "min": summary["min_size"],
                "max": summary["max_size"],
                "mean": summary["mean_size"],
                "median": summary["median_size"],
                "total_bytes": total_bytes,
            }
            if matched
            else None
        ),
        "protocols": [
            {
                **row,
                "packet_percentage": percentage(
                    row["packet_count"], matched,
                ),
                "byte_percentage": percentage(
                    row["byte_count"], total_bytes,
                ),
            }
            for row in protocols
        ],
    }


def validate_analysis_selection(connection, analysis_ids):
    """
    Validar uma seleção de análises concluídas,
    com apenas uma análise por captura.
    """

    selected_ids = sorted(set(analysis_ids), key=str)

    analyses = connection.execute(
        """
        SELECT analysis_id, capture_id, status
        FROM analyses
        WHERE analysis_id = ANY(%s::uuid[])
        """,
        (selected_ids,),
    ).fetchall()

    if len(analyses) != len(selected_ids):
        raise HTTPException(
            status_code=404,
            detail="Uma ou mais análises não existem",
        )

    if any(row["status"] != "completed" for row in analyses):
        raise HTTPException(
            status_code=409,
            detail="Todas as análises devem estar concluídas",
        )

    capture_ids = [row["capture_id"] for row in analyses]

    if len(set(capture_ids)) != len(capture_ids):
        raise HTTPException(
            status_code=422,
            detail="Seleciona apenas uma análise por captura",
        )

    return selected_ids

@app.get("/endpoints/{direction}")
def list_combined_endpoints(
    direction: Direction,
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    ip_column, port_column = ENDPOINT_COLUMNS[direction]

    with connect() as connection:
        selected_ids = validate_analysis_selection(
            connection,
            analysis_ids,
        )

        rows = connection.execute(
            f"""
            SELECT
                host({ip_column}) AS ip,

                COUNT(*) AS packet_count,

                COUNT(
                    DISTINCT (transport, {port_column})
                ) FILTER (
                    WHERE {port_column} IS NOT NULL
                ) AS port_count,

                COUNT(*) FILTER (
                    WHERE {port_column} IS NULL
                ) AS packets_without_port

            FROM packet_summaries

            WHERE analysis_id = ANY(%s::uuid[])
              AND {ip_column} IS NOT NULL

            GROUP BY {ip_column}

            ORDER BY
                packet_count DESC,
                {ip_column}

            LIMIT %s
            OFFSET %s
            """,
            (selected_ids, limit + 1, offset),
        ).fetchall()

    has_more = len(rows) > limit

    return {
        "analysis_ids": selected_ids,
        "direction": direction,
        "scope": "selected_analyses",
        "items": rows[:limit],
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }

@app.get("/endpoints/{direction}/ports")
def list_combined_endpoint_ports(
    direction: Direction,
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    ip: str = Query(min_length=1, max_length=45),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    try:
        normalized_ip = str(ip_address(ip.strip()))

    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Endereço IP inválido",
        )

    ip_column, port_column = ENDPOINT_COLUMNS[direction]

    with connect() as connection:
        selected_ids = validate_analysis_selection(
            connection,
            analysis_ids,
        )

        rows = connection.execute(
            f"""
            SELECT
                transport,
                {port_column} AS port,
                COUNT(*) AS packet_count

            FROM packet_summaries

            WHERE analysis_id = ANY(%s::uuid[])
              AND {ip_column} = %s::inet

            GROUP BY transport, {port_column}

            ORDER BY
                packet_count DESC,
                transport ASC NULLS LAST,
                {port_column} ASC NULLS LAST

            LIMIT %s
            OFFSET %s
            """,
            (
                selected_ids,
                normalized_ip,
                limit + 1,
                offset,
            ),
        ).fetchall()

    has_more = len(rows) > limit

    return {
        "analysis_ids": selected_ids,
        "direction": direction,
        "ip": normalized_ip,
        "scope": "selected_analyses",
        "items": rows[:limit],
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }

@app.get("/protocol-distribution")
def get_combined_protocol_distribution(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
):
    with connect() as connection:
        selected_ids = validate_analysis_selection(
            connection,
            analysis_ids,
        )

        rows = connection.execute(
            """
            WITH protocol_counts AS (
                SELECT
                    COALESCE(
                        primary_protocol,
                        'unknown'
                    ) AS protocol,

                    COUNT(*) AS packet_count

                FROM packet_summaries

                WHERE analysis_id = ANY(%s::uuid[])

                GROUP BY COALESCE(
                    primary_protocol,
                    'unknown'
                )
            ),
            distribution AS (
                SELECT
                    protocol,
                    packet_count,
                    SUM(packet_count) OVER () AS total_packets

                FROM protocol_counts
            )
            SELECT
                protocol,
                packet_count,
                total_packets::bigint AS total_packets,

                (
                    100.0 * packet_count
                    / NULLIF(total_packets, 0)
                )::text AS percentage

            FROM distribution

            ORDER BY packet_count DESC, protocol
            """,
            (selected_ids,),
        ).fetchall()

    return {
        "analysis_ids": selected_ids,
        "scope": "selected_analyses",
        "classification": "exclusive_primary_protocol",
        "total_packets": rows[0]["total_packets"] if rows else 0,
        "items": [
            {
                "protocol": row["protocol"],
                "packet_count": row["packet_count"],
                "percentage": row["percentage"],
            }
            for row in rows
        ],
    }

@app.get("/captures")
def list_captures(
    limit: int = Query(default=100, ge=1, le=500),
):
    with connect() as connection:
        rows = connection.execute(
            """
            WITH candidates AS (
                SELECT
                    c.capture_id,
                    c.original_filename,
                    c.file_size,
                    c.uploaded_at,

                    COALESCE(
                        c.sha256,
                        c.capture_id::text
                    ) AS content_key,

                    a.analysis_id,
                    a.status AS analysis_status,
                    a.packet_count,
                    a.created_at AS analysis_created_at

                FROM captures c

                LEFT JOIN LATERAL (
                    SELECT
                        analysis_id,
                        status,
                        packet_count,
                        created_at

                    FROM analyses

                    WHERE capture_id = c.capture_id

                    -- Preferir uma análise concluída.
                    -- Se não existir, mostrar a mais recente.
                    ORDER BY
                        (status = 'completed') DESC,
                        created_at DESC,
                        analysis_id DESC

                    LIMIT 1
                ) a ON true
            ),
            ranked AS (
                SELECT
                    candidates.*,

                    COUNT(*) OVER (
                        PARTITION BY content_key
                    ) AS upload_count,

                    ROW_NUMBER() OVER (
                        PARTITION BY content_key

                        ORDER BY
                            (analysis_status = 'completed')
                                DESC NULLS LAST,
                            analysis_created_at DESC NULLS LAST,
                            uploaded_at DESC,
                            capture_id DESC
                    ) AS position

                FROM candidates
            )
            SELECT
                capture_id,
                original_filename,
                file_size,
                uploaded_at,
                analysis_id,
                analysis_status,
                packet_count,
                analysis_created_at,
                upload_count

            FROM ranked

            WHERE position = 1

            ORDER BY uploaded_at DESC, capture_id DESC

            LIMIT %s
            """,
            (limit + 1,),
        ).fetchall()

    return {
        "items": rows[:limit],
        "has_more": len(rows) > limit,
    }

def managed_capture_path(storage_path):
    """
    Validação partilhada (backend/capture_cleanup.py), convertida em
    HTTP 409 com a mesma mensagem segura apresentada anteriormente.
    """

    try:
        return _managed_capture_path(storage_path)
    except UnsafeCapturePath as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def cleanup_capture_file(deletion_id):
    """
    Primeira tentativa de limpeza, logo após a eliminação.

    Se falhar temporariamente, a tarefa fica pendente e o worker
    repete-a automaticamente com atraso crescente.

    Devolve o estado apresentado ao cliente:
    completed, pending ou failed (revisão manual).
    """

    with connect() as connection:
        outcome = attempt_cleanup(
            connection,
            deletion_id,
            CAPTURE_CLEANUP_POLICY,
        )

    if outcome == CLEANUP_COMPLETED:
        return "completed"

    if outcome == CLEANUP_FAILED:
        return "failed"

    return "pending"

@app.delete("/captures/{capture_id}")
def delete_capture(capture_id: UUID, response: Response):
    deletion_id = uuid4()

    with connect() as connection:
        # O endpoint de pedido de análise também bloqueia esta linha.
        # Assim, não pode criar um trabalho em simultâneo com a remoção.
        capture = connection.execute(
            """
            SELECT
                capture_id,
                original_filename,
                storage_path
            FROM captures
            WHERE capture_id = %s
            FOR UPDATE
            """,
            (capture_id,),
        ).fetchone()

        if capture is None:
            raise HTTPException(
                status_code=404,
                detail="Captura não encontrada",
            )

        active_job = connection.execute(
            """
            SELECT 1
            FROM analyses
            WHERE capture_id = %s
              AND status IN ('queued', 'processing')
            LIMIT 1
            """,
            (capture_id,),
        ).fetchone()

        if active_job is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Não é possível eliminar uma captura com "
                    "análises na fila ou em processamento."
                ),
            )

        # Módulos em execução: o runner detém um advisory lock de sessão
        # com a chave analysis_id:module_name durante toda a execução
        # (a mesma chave usada pela recuperação). Os locks transacionais
        # obtidos aqui ficam detidos até ao commit, impedindo que um
        # módulo comece entre esta verificação e a remoção.
        # Módulos queued não bloqueiam: são removidos em cascata.
        modules = connection.execute(
            """
            SELECT
                m.analysis_id,
                m.module_name,
                pg_try_advisory_xact_lock(
                    hashtextextended(
                        m.analysis_id::text || ':' || m.module_name,
                        0
                    )
                ) AS free
            FROM analysis_modules AS m
            JOIN analyses AS a
              ON a.analysis_id = m.analysis_id
            WHERE a.capture_id = %s
            ORDER BY m.analysis_id, m.module_name
            """,
            (capture_id,),
        ).fetchall()

        if any(not module["free"] for module in modules):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Não é possível eliminar uma captura com módulos "
                    "em execução. Tenta novamente dentro de instantes."
                ),
            )

        path = managed_capture_path(capture["storage_path"])

        shared_file = connection.execute(
            """
            SELECT 1
            FROM captures
            WHERE capture_id <> %s
              AND storage_path = %s
            LIMIT 1
            """,
            (capture_id, str(path)),
        ).fetchone()

        if shared_file is not None:
            raise HTTPException(
                status_code=409,
                detail=(
                    "O ficheiro está associado a outra captura. "
                    "É necessária revisão antes da eliminação."
                ),
            )

        # A tarefa e a remoção SQL são confirmadas em conjunto.
        connection.execute(
            """
            INSERT INTO capture_file_deletions (
                deletion_id,
                capture_id,
                storage_path
            )
            VALUES (%s, %s, %s)
            """,
            (deletion_id, capture_id, str(path)),
        )

        connection.execute(
            """
            DELETE FROM captures
            WHERE capture_id = %s
            """,
            (capture_id,),
        )

    # A transação SQL já foi confirmada.
    # ON DELETE CASCADE remove análises e resultados associados.
    try:
        cleanup_status = cleanup_capture_file(deletion_id)
    except psycopg.Error:
        # A tarefa permanece registada; o worker repete-a.
        cleanup_status = "pending"

    response.status_code = 200 if cleanup_status == "completed" else 202

    return {
        "capture_id": capture_id,
        "original_filename": capture["original_filename"],
        "database_deleted": True,
        "file_cleanup_status": cleanup_status,
        "deletion_id": deletion_id,
    }

@app.get("/modbus/summary")
def get_modbus_summary(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
):
    with connect() as connection:
        selected_ids = require_modbus_selection(
            connection,
            analysis_ids,
        )

        coverage = connection.execute(
            """
            SELECT
                a.analysis_id,
                a.capture_id,
                c.original_filename AS capture_name,
                m.module_version,
                m.status AS module_status

            FROM analyses a

            JOIN captures c
              ON c.capture_id = a.capture_id

            JOIN analysis_modules m
              ON m.analysis_id = a.analysis_id
             AND m.module_name = 'modbus'

            WHERE a.analysis_id = ANY(%s::uuid[])

            ORDER BY c.original_filename, a.analysis_id
            """,
            (selected_ids,),
        ).fetchall()

        operations = connection.execute(
            """
            SELECT
                COUNT(*) AS supported_requests,

                COUNT(*) FILTER (
                    WHERE function_code IN (1, 2, 3, 4)
                ) AS supported_read_requests,

                COUNT(*) FILTER (
                    WHERE function_code IN (1, 2)
                ) AS bit_read_requests,

                COUNT(*) FILTER (
                    WHERE function_code IN (3, 4)
                ) AS register_read_requests,

                COUNT(*) FILTER (
                    WHERE function_code IN (5, 6)
                ) AS single_write_requests,

                COUNT(*) FILTER (
                    WHERE function_code = 5
                ) AS single_coil_write_requests,

                COUNT(*) FILTER (
                    WHERE function_code = 6
                ) AS single_register_write_requests,

                COUNT(*) FILTER (
                    WHERE outcome = 'normal_response'
                ) AS normal_responses,

                COUNT(*) FILTER (
                    WHERE outcome = 'exception_response'
                ) AS exception_responses,

                COUNT(*) FILTER (
                    WHERE outcome = 'no_response_observed'
                ) AS requests_without_correlated_response,
                
                COUNT(*) FILTER (
                    WHERE function_code IN (5, 6, 15, 16, 22)
                ) AS supported_write_requests,

                COUNT(*) FILTER (
                    WHERE function_code IN (15, 16)
                ) AS multiple_write_requests,

                COUNT(*) FILTER (
                    WHERE function_code = 15
                ) AS multiple_coil_write_requests,

                COUNT(*) FILTER (
                    WHERE function_code = 16
                ) AS multiple_register_write_requests,
                
                COUNT(*) FILTER (
                    WHERE function_code = 22
                ) AS mask_write_requests,
                
                COUNT(*) FILTER (
                    WHERE function_code = 23
                ) AS read_write_requests,

                COUNT(*) FILTER (
                    WHERE outcome = 'ambiguous'
                ) AS ambiguous_operations
                

            FROM modbus_operations

            WHERE analysis_id = ANY(%s::uuid[])
            """,
            (selected_ids,),
        ).fetchone()

        unmatched = connection.execute(
            """
            SELECT COUNT(*) AS unmatched_or_unsupported_frames
            FROM modbus_unmatched_messages
            WHERE analysis_id = ANY(%s::uuid[])
            """,
            (selected_ids,),
        ).fetchone()

        packets = connection.execute(
            """
            SELECT COUNT(*) AS modbus_packet_count
            FROM packet_summaries
            WHERE analysis_id = ANY(%s::uuid[])
              AND 'modbus' = ANY(protocols)
            """,
            (selected_ids,),
        ).fetchone()

    return {
        "analysis_ids": selected_ids,
        "scope": "selected_analyses",
        "deduplication": "none",
        "coverage": {
            "protocol": "modbus_tcp",
            "supported_function_codes": [1, 2, 3, 4, 5, 6, 15, 16, 22, 23],
            "operation_model": "single_supported_message_per_frame",
            "write_direction_detection": (
                "explicit_request_reference_or_standard_tcp_port_502"
            ),
            "analyses": coverage,
        },
        "totals": {
            **packets,
            **operations,
            **unmatched,
        },
    }

def require_modbus_selection(connection, analysis_ids):
    selected_ids = validate_analysis_selection(
        connection,
        analysis_ids,
    )

    modules = connection.execute(
        """
        SELECT
            a.analysis_id,
            c.original_filename AS capture_name,
            m.status AS module_status,
            m.module_version

        FROM analyses a

        JOIN captures c
          ON c.capture_id = a.capture_id

        LEFT JOIN analysis_modules m
          ON m.analysis_id = a.analysis_id
         AND m.module_name = 'modbus'

        WHERE a.analysis_id = ANY(%s::uuid[])
        """,
        (selected_ids,),
    ).fetchall()

    unavailable = [
        row
        for row in modules
        if (
            row["module_status"] != "completed"
            or row["module_version"] != MODBUS_API_MODULE_VERSION
        )
    ]

    if unavailable:
        raise HTTPException(
            status_code=409,
            detail={
                "message": (
                    "Uma ou mais análises não têm resultados "
                    "Modbus concluídos na versão exigida para "
                    "as funções 1 a 6, 15, 16, 22 e 23. "
                    "É necessário atualizar a extração ou "
                    "executar o módulo atualizado."
                ),
                "required_module_version": MODBUS_API_MODULE_VERSION,
                "analyses": [
                    {
                        "analysis_id": str(row["analysis_id"]),
                        "capture_name": row["capture_name"],
                        "module_status": (
                            row["module_status"] or "not_run"
                        ),
                        "module_version": row["module_version"],
                    }
                    for row in unavailable
                ],
            },
        )

    return selected_ids

@app.get("/modbus/operations")
def list_combined_modbus_operations(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    function_code: int | None = Query(
        default=None,
        ge=1,
        le=23,
    ),
    unit_id: int | None = Query(
        default=None,
        ge=0,
        le=255,
    ),
    outcome: Literal[
        "normal_response",
        "exception_response",
        "no_response_observed",
        "ambiguous",
    ] | None = None,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    supported_functions = {1, 2, 3, 4, 5, 6, 15, 16, 22, 23}

    if (
        function_code is not None
        and function_code not in supported_functions
    ):
        raise HTTPException(
            status_code=422,
            detail="Função não suportada. Valores permitidos: 1–6, 15, 16, 22 e 23.",
        )
        
    with connect() as connection:
        selected_ids = require_modbus_selection(
            connection,
            analysis_ids,
        )

        conditions = ["o.analysis_id = ANY(%s::uuid[])"]
        parameters = [selected_ids]

        if function_code is not None:
            conditions.append("o.function_code = %s")
            parameters.append(function_code)

        if unit_id is not None:
            conditions.append("o.unit_id = %s")
            parameters.append(unit_id)

        if outcome is not None:
            conditions.append("o.outcome = %s")
            parameters.append(outcome)

        query = f"""
            SELECT
                o.operation_id,
                o.analysis_id,
                a.capture_id,
                c.original_filename AS capture_name,

                o.request_packet_number,
                o.response_packet_number,
                o.tcp_stream_id,
                o.transaction_id,
                o.unit_id,

                host(o.client_ip) AS client_ip,
                host(o.server_ip) AS server_ip,
                o.client_port,
                o.server_port,

                o.function_code,

                CASE o.function_code
                    WHEN 1 THEN 'Read Coils'
                    WHEN 2 THEN 'Read Discrete Inputs'
                    WHEN 3 THEN 'Read Holding Registers'
                    WHEN 4 THEN 'Read Input Registers'
                    WHEN 5 THEN 'Write Single Coil'
                    WHEN 6 THEN 'Write Single Register'
                    WHEN 15 THEN 'Write Multiple Coils'
                    WHEN 16 THEN 'Write Multiple Registers'
                    WHEN 22 THEN 'Mask Write Register'
                    WHEN 23 THEN 'Read/Write Multiple Registers'
                END AS function_name,

                CASE
                    WHEN o.function_code = 23
                        THEN 'read_write'
                    WHEN o.function_code IN (5, 6, 15, 16, 22)
                        THEN 'write'
                    ELSE 'read'
                END AS operation_category,

                o.start_address,
                o.quantity,

                CASE
                    WHEN o.function_code = 23 THEN NULL
                    WHEN o.function_code IN (1, 2, 5, 15)
                        THEN 'bits'
                    ELSE 'registers'
                END AS quantity_unit,

                o.request_timestamp::text AS request_timestamp,
                o.response_timestamp::text AS response_timestamp,
                o.response_time_seconds::text
                    AS response_time_seconds,

                o.outcome,
                o.exception_code,

                o.register_values,
                o.bit_values,

                o.requested_value_raw,
                o.echoed_value_raw,
                
                o.requested_bit_values,
                o.requested_register_values,
                o.echoed_start_address,
                o.echoed_quantity,
                o.requested_and_mask,
                o.requested_or_mask,
                o.echoed_mask_address,
                o.echoed_and_mask,
                o.echoed_or_mask,
                o.read_start_address,
                o.read_quantity,
                o.write_start_address,
                o.write_quantity,
                o.requested_write_register_values,
                o.returned_read_register_values,

                CASE
                    WHEN o.function_code = 5 THEN
                        CASE o.requested_value_raw
                            WHEN 0 THEN false
                            WHEN 65280 THEN true
                            ELSE NULL
                        END
                    ELSE NULL
                END AS requested_coil_state,

                CASE
                    WHEN o.function_code = 5 THEN
                        CASE o.echoed_value_raw
                            WHEN 0 THEN false
                            WHEN 65280 THEN true
                            ELSE NULL
                        END
                    ELSE NULL
                END AS echoed_coil_state,

                o.correlation_method,
                o.warnings

            FROM modbus_operations o

            JOIN analyses a
              ON a.analysis_id = o.analysis_id

            JOIN captures c
              ON c.capture_id = a.capture_id

            WHERE {" AND ".join(conditions)}

            ORDER BY
                o.request_timestamp,
                o.analysis_id,
                o.request_packet_number

            LIMIT %s
            OFFSET %s
        """

        parameters.extend([limit + 1, offset])

        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    has_more = len(rows) > limit

    return {
        "analysis_ids": selected_ids,
        "supported_function_codes": [1, 2, 3, 4, 5, 6, 15, 16, 22, 23],
        "scope": "selected_analyses",
        "items": rows[:limit],
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }

@app.get("/modbus/unmatched")
def list_combined_modbus_unmatched(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    with connect() as connection:
        selected_ids = require_modbus_selection(
            connection,
            analysis_ids,
        )

        rows = connection.execute(
            """
            SELECT
                u.analysis_id,
                a.capture_id,
                c.original_filename AS capture_name,

                u.packet_number,
                p.timestamp::text AS timestamp,

                host(p.src_ip) AS source,
                host(p.dst_ip) AS destination,
                p.src_port,
                p.dst_port,

                d.extracted_fields -> 'mbtcp.trans_id'
                    AS transaction_ids,

                d.extracted_fields -> 'mbtcp.unit_id'
                    AS unit_ids,

                d.extracted_fields -> 'modbus.func_code'
                    AS function_codes,

                u.message_type,
                u.reason,
                u.diagnostic

            FROM modbus_unmatched_messages u

            JOIN analyses a
              ON a.analysis_id = u.analysis_id

            JOIN captures c
              ON c.capture_id = a.capture_id

            JOIN packet_summaries p
              ON p.analysis_id = u.analysis_id
             AND p.packet_number = u.packet_number

            JOIN packet_details d
              ON d.analysis_id = u.analysis_id
             AND d.packet_number = u.packet_number

            WHERE u.analysis_id = ANY(%s::uuid[])

            ORDER BY
                p.timestamp,
                u.analysis_id,
                u.packet_number

            LIMIT %s
            OFFSET %s
            """,
            (selected_ids, limit + 1, offset),
        ).fetchall()

    has_more = len(rows) > limit

    return {
        "analysis_ids": selected_ids,
        "scope": "unmatched_or_unsupported_frames",
        "items": rows[:limit],
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }


# ============================================================
# DISPOSITIVOS
# ============================================================
#
# Um dispositivo é um MAC unicast observado como origem ou destino
# de frames Ethernet nas análises selecionadas. Endereços de grupo
# (multicast e broadcast) não são dispositivos.
#
# As associações MAC/IP são evidência observada, não identidade:
# - arp: o MAC afirmou usar o IP numa mensagem ARP;
# - ip_source: o MAC enviou pacotes IP com esse IP de origem
#   (um router, por exemplo, encaminha tráfego de vários IPs).
#
# A API devolve contagens e não conclusões (sem "router" ou
# "ARP spoofing").

DeviceSort = Literal[
    "packets",
    "mac",
    "vendor",
    "first_seen",
    "last_seen",
]

DEVICE_ORDER_SQL = {
    "packets": "packets_sent + packets_received DESC, mac",
    "mac": "mac",
    "vendor": "vendor_organization NULLS LAST, mac",
    "first_seen": "first_seen, mac",
    "last_seen": "last_seen DESC, mac",
}

DEVICE_IP_PREVIEW = 5

# Endereço individual: bit menos significativo do primeiro octeto a 0.
UNICAST_MAC_SQL = (
    "({column} & '01:00:00:00:00:00'::macaddr)"
    " = '00:00:00:00:00:00'::macaddr"
)


def device_selection_context(connection, selected_ids):
    """Cobertura ARP das análises e versão da lista de fabricantes."""

    analyses = connection.execute(
        """
        SELECT
            a.analysis_id,
            c.original_filename AS capture_name,
            COALESCE(
                (a.analysis_config ->> 'arp_observations')::boolean,
                false
            ) AS arp_available

        FROM analyses a
        JOIN captures c ON c.capture_id = a.capture_id
        WHERE a.analysis_id = ANY(%s::uuid[])
        ORDER BY c.original_filename, a.analysis_id
        """,
        (selected_ids,),
    ).fetchall()

    without_arp = [
        {
            "analysis_id": row["analysis_id"],
            "capture_name": row["capture_name"],
        }
        for row in analyses
        if not row["arp_available"]
    ]

    sources = connection.execute(
        """
        SELECT source_name, entry_count, imported_at
        FROM mac_vendor_sources
        ORDER BY source_name
        """
    ).fetchall()

    return {
        "arp": {
            "available": not without_arp,
            "analyses_without_arp": without_arp,
        },
        "vendor_sources": sources,
    }


@app.get("/devices")
def list_devices(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    sort: DeviceSort = "packets",
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    with connect() as connection:
        selected_ids = validate_analysis_selection(
            connection,
            analysis_ids,
        )

        context = device_selection_context(connection, selected_ids)

        # Uma leitura dos pacotes: cada frame contribui com a origem
        # e com o destino.
        rows = connection.execute(
            f"""
            WITH observed AS (
                SELECT
                    side.mac,
                    p.analysis_id,

                    COUNT(*) FILTER (WHERE side.role = 'source')
                        AS packets_sent,
                    COUNT(*) FILTER (WHERE side.role = 'destination')
                        AS packets_received,

                    COALESCE(
                        SUM(p.wire_length)
                            FILTER (WHERE side.role = 'source'),
                        0
                    ) AS bytes_sent,
                    COALESCE(
                        SUM(p.wire_length)
                            FILTER (WHERE side.role = 'destination'),
                        0
                    ) AS bytes_received,

                    MIN(p.timestamp) AS first_seen,
                    MAX(p.timestamp) AS last_seen

                FROM packet_summaries p

                CROSS JOIN LATERAL (
                    VALUES
                        (p.src_mac, 'source'),
                        (p.dst_mac, 'destination')
                ) AS side (mac, role)

                WHERE p.analysis_id = ANY(%s::uuid[])
                  AND side.mac IS NOT NULL
                  AND {UNICAST_MAC_SQL.format(column="side.mac")}

                GROUP BY side.mac, p.analysis_id
            ),

            devices AS (
                SELECT
                    mac,
                    SUM(packets_sent)::bigint AS packets_sent,
                    SUM(packets_received)::bigint AS packets_received,
                    SUM(bytes_sent)::bigint AS bytes_sent,
                    SUM(bytes_received)::bigint AS bytes_received,
                    MIN(first_seen) AS first_seen,
                    MAX(last_seen) AS last_seen,
                    COUNT(*) AS analysis_count
                FROM observed
                GROUP BY mac
            )

            SELECT
                d.*,
                vendor.organization AS vendor_organization,
                vendor.prefix AS vendor_prefix,
                vendor.source_name AS vendor_source,
                COUNT(*) OVER () AS total_devices

            FROM devices d

            LEFT JOIN LATERAL (
                SELECT v.organization, v.prefix, v.source_name
                FROM mac_vendor_prefixes v
                WHERE v.prefix IN (
                    left(upper(replace(d.mac::text, ':', '')), 9),
                    left(upper(replace(d.mac::text, ':', '')), 7),
                    left(upper(replace(d.mac::text, ':', '')), 6)
                )
                ORDER BY length(v.prefix) DESC, v.source_name
                LIMIT 1
            ) AS vendor ON true

            ORDER BY {DEVICE_ORDER_SQL[sort]}

            LIMIT %s
            OFFSET %s
            """,
            (selected_ids, limit + 1, offset),
        ).fetchall()

        page = rows[:limit]
        page_macs = [str(row["mac"]) for row in page]

        ip_rows = connection.execute(
            """
            WITH pairs AS (
                SELECT src_mac AS mac, src_ip AS ip
                FROM packet_summaries
                WHERE analysis_id = ANY(%s::uuid[])
                  AND src_mac = ANY(%s::macaddr[])
                  AND src_ip IS NOT NULL

                UNION

                SELECT sender_mac, sender_ip
                FROM arp_observations
                WHERE analysis_id = ANY(%s::uuid[])
                  AND sender_mac = ANY(%s::macaddr[])
                  AND observation_type = 'sender_claim'
            )
            SELECT
                mac,
                COUNT(*) AS ip_count,
                (array_agg(host(ip) ORDER BY ip))[1:%s] AS ips
            FROM pairs
            GROUP BY mac
            """,
            (
                selected_ids, page_macs,
                selected_ids, page_macs,
                DEVICE_IP_PREVIEW,
            ),
        ).fetchall()

        # Cada observação conta para o MAC do remetente ARP.
        # Quando a origem Ethernet difere do remetente, o frame conta
        # também para o MAC de origem Ethernet, que é o dispositivo
        # listado (o remetente ARP pode nem aparecer em cabeçalhos
        # Ethernet).
        arp_rows = connection.execute(
            """
            WITH attributed AS (
                SELECT o.sender_mac AS mac, 'sender' AS role, o.*
                FROM arp_observations o
                WHERE o.analysis_id = ANY(%s::uuid[])
                  AND o.sender_mac = ANY(%s::macaddr[])

                UNION ALL

                SELECT o.ethernet_src_mac AS mac, 'ethernet' AS role, o.*
                FROM arp_observations o
                WHERE o.analysis_id = ANY(%s::uuid[])
                  AND o.ethernet_src_mac = ANY(%s::macaddr[])
                  AND o.ethernet_source_matches IS FALSE
            )
            SELECT
                a.mac,

                COUNT(*) FILTER (
                    WHERE a.role = 'sender'
                      AND a.observation_type = 'sender_claim'
                ) AS arp_claim_count,

                COUNT(*) FILTER (
                    WHERE a.role = 'sender'
                      AND a.observation_type = 'probe'
                ) AS arp_probe_count,

                COUNT(*) FILTER (
                    WHERE a.ethernet_source_matches IS FALSE
                ) AS arp_ethernet_mismatch_count,

                -- IPs afirmados por este MAC que também foram
                -- afirmados por outro MAC na mesma seleção.
                COUNT(DISTINCT a.sender_ip) FILTER (
                    WHERE a.role = 'sender'
                      AND a.observation_type = 'sender_claim'
                      AND EXISTS (
                          SELECT 1
                          FROM arp_observations other
                          WHERE other.analysis_id = ANY(%s::uuid[])
                            AND other.observation_type = 'sender_claim'
                            AND other.sender_ip = a.sender_ip
                            AND other.sender_mac <> a.sender_mac
                      )
                ) AS arp_shared_ip_count

            FROM attributed a
            GROUP BY a.mac
            """,
            (
                selected_ids, page_macs,
                selected_ids, page_macs,
                selected_ids,
            ),
        ).fetchall()

    ips_by_mac = {str(row["mac"]): row for row in ip_rows}
    arp_by_mac = {str(row["mac"]): row for row in arp_rows}

    items = []

    for row in page:
        mac = str(row["mac"])
        ips = ips_by_mac.get(mac)
        arp = arp_by_mac.get(mac)

        items.append({
            "mac": mac,
            "locally_administered": (
                mac_flags(mac)["locally_administered"]
            ),
            "destination_only": row["packets_sent"] == 0,

            "vendor": (
                {
                    "organization": row["vendor_organization"],
                    "prefix": row["vendor_prefix"],
                    "source_name": row["vendor_source"],
                }
                if row["vendor_prefix"] is not None
                else None
            ),

            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "packets_sent": row["packets_sent"],
            "packets_received": row["packets_received"],
            "bytes_sent": row["bytes_sent"],
            "bytes_received": row["bytes_received"],
            "analysis_count": row["analysis_count"],

            "ip_count": ips["ip_count"] if ips else 0,
            "ips": ips["ips"] if ips else [],

            "arp_claim_count": arp["arp_claim_count"] if arp else 0,
            "arp_probe_count": arp["arp_probe_count"] if arp else 0,
            "arp_ethernet_mismatch_count": (
                arp["arp_ethernet_mismatch_count"] if arp else 0
            ),
            "arp_shared_ip_count": (
                arp["arp_shared_ip_count"] if arp else 0
            ),
        })

    has_more = len(rows) > limit

    return {
        "analysis_ids": selected_ids,
        "scope": "selected_analyses",
        "sort": sort,
        "total": page[0]["total_devices"] if page else 0,
        **context,
        "items": items,
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }


@app.get("/devices/ips")
def list_device_ips(
    mac: str,
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    try:
        mac = normalize_mac(mac)
    except InvalidMac:
        raise HTTPException(
            status_code=422,
            detail="MAC inválido",
        )

    with connect() as connection:
        selected_ids = validate_analysis_selection(
            connection,
            analysis_ids,
        )

        context = device_selection_context(connection, selected_ids)

        observed = connection.execute(
            """
            SELECT
                EXISTS (
                    SELECT 1
                    FROM packet_summaries
                    WHERE analysis_id = ANY(%s::uuid[])
                      AND src_mac = %s::macaddr
                )
                OR EXISTS (
                    SELECT 1
                    FROM packet_summaries
                    WHERE analysis_id = ANY(%s::uuid[])
                      AND dst_mac = %s::macaddr
                )
                OR EXISTS (
                    SELECT 1
                    FROM arp_observations
                    WHERE analysis_id = ANY(%s::uuid[])
                      AND sender_mac = %s::macaddr
                ) AS found
            """,
            (selected_ids, mac, selected_ids, mac, selected_ids, mac),
        ).fetchone()["found"]

        if not observed:
            raise HTTPException(
                status_code=404,
                detail="MAC não observado nas análises selecionadas",
            )

        rows = connection.execute(
            """
            WITH ip_packets AS (
                SELECT
                    src_ip AS ip,
                    COUNT(*) AS packet_count,
                    MIN(timestamp) AS first_seen,
                    MAX(timestamp) AS last_seen
                FROM packet_summaries
                WHERE analysis_id = ANY(%s::uuid[])
                  AND src_mac = %s::macaddr
                  AND src_ip IS NOT NULL
                GROUP BY src_ip
            ),

            arp_claims AS (
                SELECT
                    sender_ip AS ip,
                    COUNT(*) AS arp_claim_count,
                    COUNT(*) FILTER (
                        WHERE ethernet_source_matches IS FALSE
                    ) AS arp_ethernet_mismatch_count,
                    MIN(timestamp) AS first_seen,
                    MAX(timestamp) AS last_seen
                FROM arp_observations
                WHERE analysis_id = ANY(%s::uuid[])
                  AND sender_mac = %s::macaddr
                  AND observation_type = 'sender_claim'
                GROUP BY sender_ip
            ),

            pairs AS (
                SELECT
                    COALESCE(p.ip, a.ip) AS ip,
                    COALESCE(p.packet_count, 0) AS packet_count,
                    COALESCE(a.arp_claim_count, 0) AS arp_claim_count,
                    COALESCE(a.arp_ethernet_mismatch_count, 0)
                        AS arp_ethernet_mismatch_count,
                    LEAST(p.first_seen, a.first_seen) AS first_seen,
                    GREATEST(p.last_seen, a.last_seen) AS last_seen
                FROM ip_packets p
                FULL JOIN arp_claims a ON a.ip = p.ip
            )

            SELECT
                pairs.*,
                host(pairs.ip) AS ip_text,

                -- MACs distintos que afirmaram este IP em ARP
                -- na seleção, incluindo este.
                (
                    SELECT COUNT(DISTINCT o.sender_mac)
                    FROM arp_observations o
                    WHERE o.analysis_id = ANY(%s::uuid[])
                      AND o.observation_type = 'sender_claim'
                      AND o.sender_ip = pairs.ip
                ) AS macs_claiming_ip,

                COUNT(*) OVER () AS total_ips

            FROM pairs
            ORDER BY pairs.ip
            LIMIT %s
            OFFSET %s
            """,
            (
                selected_ids, mac,
                selected_ids, mac,
                selected_ids,
                limit + 1, offset,
            ),
        ).fetchall()

    page = rows[:limit]
    has_more = len(rows) > limit

    items = [
        {
            "ip": row["ip_text"],
            "sources": [
                source
                for source, present in (
                    ("arp", row["arp_claim_count"] > 0),
                    ("ip_source", row["packet_count"] > 0),
                )
                if present
            ],
            "packet_count": row["packet_count"],
            "arp_claim_count": row["arp_claim_count"],
            "arp_ethernet_mismatch_count": (
                row["arp_ethernet_mismatch_count"]
            ),
            "macs_claiming_ip": row["macs_claiming_ip"],
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
        }
        for row in page
    ]

    return {
        "analysis_ids": selected_ids,
        "mac": mac,
        "scope": "selected_analyses",
        "total": page[0]["total_ips"] if page else 0,
        **context,
        "items": items,
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }


# ============================================================
# COMUNICAÇÕES ENTRE IPS
# ============================================================

CommunicationSort = Literal[
    "packets",
    "bytes",
    "first_seen",
    "last_seen",
    "address",
]


def parse_communication_filters(address, protocol, min_packets):
    try:
        return build_communication_filters(
            address=address,
            protocols=protocol,
            min_packets=min_packets,
        )
    except InvalidCommunicationFilter as error:
        raise HTTPException(status_code=422, detail=str(error))


def conversations_cte(
    selected_ids,
    filters,
    extra_conditions=(),
    extra_parameters=(),
):
    """CTE "conversations": uma linha por par de IPs (a < b)."""

    conditions, parameters = filters.packet_conditions("p")
    conditions = [*conditions, *extra_conditions]
    parameters = [*parameters, *extra_parameters]

    sql = f"""
        conversations AS (
            SELECT
                ip_a,
                ip_b,
                COUNT(*)::bigint AS packet_count,
                SUM(wire_length)::bigint AS byte_count,
                COUNT(*) FILTER (WHERE src_ip = ip_a)::bigint
                    AS packets_a_to_b,
                COUNT(*) FILTER (WHERE src_ip <> ip_a)::bigint
                    AS packets_b_to_a,
                COALESCE(SUM(wire_length) FILTER (
                    WHERE src_ip = ip_a), 0)::bigint AS bytes_a_to_b,
                COALESCE(SUM(wire_length) FILTER (
                    WHERE src_ip <> ip_a), 0)::bigint AS bytes_b_to_a,
                MIN(timestamp) AS first_seen,
                MAX(timestamp) AS last_seen,
                COUNT(DISTINCT analysis_id)::int AS analysis_count
            FROM (
                SELECT
                    p.analysis_id,
                    p.src_ip,
                    p.wire_length,
                    p.timestamp,
                    {PAIR_SQL.format(alias="p")}
                FROM packet_summaries p
                WHERE p.analysis_id = ANY(%s::uuid[])
                  AND {" AND ".join(conditions)}
            ) pairs
            GROUP BY ip_a, ip_b
            HAVING COUNT(*) >= %s
        )
    """

    return sql, [selected_ids, *parameters, filters.min_packets]


CONVERSATION_COLUMNS = """
    host(ip_a) AS ip_a,
    host(ip_b) AS ip_b,
    packet_count,
    byte_count,
    packets_a_to_b,
    packets_b_to_a,
    bytes_a_to_b,
    bytes_b_to_a,
    first_seen::text AS first_seen,
    last_seen::text AS last_seen,
    analysis_count
"""


def communication_context(connection, selected_ids, filters):
    """Totais da seleção e pacotes sem par de IPs."""

    total_packets = load_packet_selection(connection, selected_ids)

    conditions = [
        "p.analysis_id = ANY(%s::uuid[])",
        "(p.src_ip IS NULL OR p.dst_ip IS NULL)",
    ]
    parameters = [selected_ids]

    if filters.protocols:
        conditions.append(
            "COALESCE(p.primary_protocol, 'unknown') = ANY(%s::text[])"
        )
        parameters.append(list(filters.protocols))

    without_ip = connection.execute(
        f"""
        SELECT COUNT(*)::bigint AS total
        FROM packet_summaries p
        WHERE {" AND ".join(conditions)}
        """,
        parameters,
    ).fetchone()["total"]

    return {
        "analysis_ids": selected_ids,
        "capture_count": len(selected_ids),
        "total_packets": total_packets,
        # Com filtro de protocolo, apenas os pacotes desse protocolo.
        "packets_without_ip": without_ip,
        "filters_active": filters.active,
        "filters": filters.as_dict(),
    }


@app.get("/communications")
def list_communications(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    sort: CommunicationSort = "packets",
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    address: str | None = Query(default=None, max_length=64),
    protocol: list[str] = Query(default=[], max_length=20),
    min_packets: int = Query(default=1, ge=1),
):
    """Conversas entre pares de IPs, com os dois sentidos."""

    selected_ids = sorted(set(analysis_ids), key=str)
    filters = parse_communication_filters(address, protocol, min_packets)
    cte, parameters = conversations_cte(selected_ids, filters)

    with connect() as connection:
        context = communication_context(connection, selected_ids, filters)

        rows = connection.execute(
            f"""
            WITH {cte}
            SELECT
                {CONVERSATION_COLUMNS},
                COUNT(*) OVER () AS total_conversations
            FROM conversations
            ORDER BY {COMMUNICATION_ORDER_SQL[sort]}
            LIMIT %s OFFSET %s
            """,
            [*parameters, limit + 1, offset],
        ).fetchall()

        has_more = len(rows) > limit
        page = rows[:limit]

        protocols = {}

        if page:
            conditions, filter_parameters = filters.packet_conditions("p")

            for row in connection.execute(
                f"""
                SELECT
                    host(pairs.ip_a) AS ip_a,
                    host(pairs.ip_b) AS ip_b,
                    pairs.protocol,
                    COUNT(*)::bigint AS packet_count
                FROM (
                    SELECT
                        {PAIR_SQL.format(alias="p")},
                        COALESCE(p.primary_protocol, 'unknown')
                            AS protocol
                    FROM packet_summaries p
                    WHERE p.analysis_id = ANY(%s::uuid[])
                      AND {" AND ".join(conditions)}
                ) pairs
                JOIN unnest(%s::inet[], %s::inet[])
                    AS page(ip_a, ip_b)
                  ON page.ip_a = pairs.ip_a
                 AND page.ip_b = pairs.ip_b
                GROUP BY pairs.ip_a, pairs.ip_b, pairs.protocol
                ORDER BY packet_count DESC, pairs.protocol COLLATE "C"
                """,
                [
                    selected_ids,
                    *filter_parameters,
                    [row["ip_a"] for row in page],
                    [row["ip_b"] for row in page],
                ],
            ).fetchall():
                protocols.setdefault(
                    (row["ip_a"], row["ip_b"]), [],
                ).append({
                    "protocol": row["protocol"],
                    "packet_count": row["packet_count"],
                })

    items = []

    for row in page:
        item = dict(row)
        item.pop("total_conversations")
        item["protocols"] = protocols.get((row["ip_a"], row["ip_b"]), [])
        items.append(item)

    return {
        **context,
        "sort": sort,
        "total": page[0]["total_conversations"] if page else 0,
        "items": items,
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }


@app.get("/communications/flows")
def list_communication_flows(
    a: str = Query(max_length=64),
    b: str = Query(max_length=64),
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    protocol: list[str] = Query(default=[], max_length=20),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """
    Detalhe de uma conversa: uma linha por transporte, porta do lado
    a, porta do lado b e protocolo, com os dois sentidos.
    """

    selected_ids = sorted(set(analysis_ids), key=str)

    try:
        ip_a, ip_b = normalize_pair(a, b)
    except InvalidCommunicationFilter as error:
        raise HTTPException(status_code=422, detail=str(error))

    filters = parse_communication_filters(None, protocol, 1)
    conditions, filter_parameters = filters.packet_conditions("p")

    pair_condition = (
        "LEAST(p.src_ip, p.dst_ip) = %s::inet "
        "AND GREATEST(p.src_ip, p.dst_ip) = %s::inet"
    )
    cte, parameters = conversations_cte(
        selected_ids, filters, [pair_condition], [ip_a, ip_b],
    )

    with connect() as connection:
        load_packet_selection(connection, selected_ids)

        conversation = connection.execute(
            f"""
            WITH {cte}
            SELECT {CONVERSATION_COLUMNS}
            FROM conversations
            """,
            parameters,
        ).fetchone()

        if conversation is None:
            raise HTTPException(
                status_code=404,
                detail="Conversa não observada na seleção.",
            )

        rows = connection.execute(
            f"""
            SELECT
                COALESCE(transport, 'unknown') AS transport,
                port_a,
                port_b,
                protocol,
                COUNT(*)::bigint AS packet_count,
                COUNT(*) FILTER (WHERE from_a)::bigint AS packets_a_to_b,
                COUNT(*) FILTER (WHERE NOT from_a)::bigint
                    AS packets_b_to_a,
                SUM(wire_length)::bigint AS byte_count,
                MIN(timestamp)::text AS first_seen,
                MAX(timestamp)::text AS last_seen,
                COUNT(*) OVER () AS total_flows
            FROM (
                SELECT
                    p.transport,
                    p.src_ip = %s::inet AS from_a,
                    CASE WHEN p.src_ip = %s::inet
                         THEN p.src_port ELSE p.dst_port END AS port_a,
                    CASE WHEN p.src_ip = %s::inet
                         THEN p.dst_port ELSE p.src_port END AS port_b,
                    COALESCE(p.primary_protocol, 'unknown') AS protocol,
                    p.wire_length,
                    p.timestamp
                FROM packet_summaries p
                WHERE p.analysis_id = ANY(%s::uuid[])
                  AND {" AND ".join(conditions)}
                  AND {pair_condition}
            ) flows
            GROUP BY transport, port_a, port_b, protocol
            ORDER BY
                packet_count DESC,
                transport,
                port_a NULLS LAST,
                port_b NULLS LAST,
                protocol COLLATE "C"
            LIMIT %s OFFSET %s
            """,
            [
                ip_a, ip_a, ip_a,
                selected_ids, *filter_parameters, ip_a, ip_b,
                limit + 1, offset,
            ],
        ).fetchall()

    has_more = len(rows) > limit
    page = rows[:limit]
    total = page[0]["total_flows"] if page else 0

    for row in page:
        row.pop("total_flows")

    return {
        "analysis_ids": selected_ids,
        "filters": filters.as_dict(),
        "conversation": conversation,
        "total": total,
        "items": page,
        "has_more": has_more,
        "next_offset": offset + limit if has_more else None,
    }


@app.get("/communications/graph")
def get_communication_graph(
    analysis_ids: list[UUID] = Query(
        min_length=1,
        max_length=100,
    ),
    address: str | None = Query(default=None, max_length=64),
    protocol: list[str] = Query(default=[], max_length=20),
    min_packets: int = Query(default=1, ge=1),
    max_nodes: int = Query(default=150, ge=2, le=500),
    max_edges: int = Query(default=1000, ge=1, le=5000),
):
    """
    Nós (IPs) e ligações (conversas) para o grafo. Quando há mais
    nós do que max_nodes, mantém os IPs com mais pacotes; as ligações
    são as conversas entre nós mantidos, até max_edges.
    """

    selected_ids = sorted(set(analysis_ids), key=str)
    filters = parse_communication_filters(address, protocol, min_packets)
    cte, parameters = conversations_cte(selected_ids, filters)

    graph_cte = f"""
        {cte},
        endpoints AS (
            SELECT ip_a AS ip, packets_a_to_b AS sent,
                   packets_b_to_a AS received,
                   bytes_a_to_b AS bytes_sent,
                   bytes_b_to_a AS bytes_received
            FROM conversations
            UNION ALL
            SELECT ip_b, packets_b_to_a, packets_a_to_b,
                   bytes_b_to_a, bytes_a_to_b
            FROM conversations
            WHERE ip_b <> ip_a
        ),
        nodes AS (
            SELECT
                ip,
                SUM(sent)::bigint AS packets_sent,
                SUM(received)::bigint AS packets_received,
                SUM(bytes_sent)::bigint AS bytes_sent,
                SUM(bytes_received)::bigint AS bytes_received,
                -- Inclui a conversa de um IP consigo próprio.
                COUNT(*)::int AS conversation_count
            FROM endpoints
            GROUP BY ip
        ),
        ranked AS (
            SELECT
                *,
                ROW_NUMBER() OVER (
                    ORDER BY packets_sent + packets_received DESC, ip
                ) AS position,
                COUNT(*) OVER () AS total_nodes
            FROM nodes
        ),
        kept AS (
            SELECT * FROM ranked WHERE position <= %s
        )
    """
    graph_parameters = [*parameters, max_nodes]

    with connect() as connection:
        context = communication_context(connection, selected_ids, filters)

        node_rows = connection.execute(
            f"""
            WITH {graph_cte}
            SELECT
                host(ip) AS ip,
                packets_sent,
                packets_received,
                bytes_sent,
                bytes_received,
                conversation_count,
                total_nodes
            FROM kept
            ORDER BY position
            """,
            graph_parameters,
        ).fetchall()

        edge_rows = connection.execute(
            f"""
            WITH {graph_cte}
            SELECT
                {CONVERSATION_COLUMNS},
                COUNT(*) OVER () AS total_edges_kept
            FROM conversations c
            WHERE c.ip_a IN (SELECT ip FROM kept)
              AND c.ip_b IN (SELECT ip FROM kept)
            ORDER BY packet_count DESC, c.ip_a, c.ip_b
            LIMIT %s
            """,
            [*graph_parameters, max_edges],
        ).fetchall()

        total_edges = connection.execute(
            f"""
            WITH {cte}
            SELECT COUNT(*)::bigint AS total FROM conversations
            """,
            parameters,
        ).fetchone()["total"]

    total_nodes = node_rows[0]["total_nodes"] if node_rows else 0
    edges_between_kept = (
        edge_rows[0]["total_edges_kept"] if edge_rows else 0
    )

    for row in node_rows:
        row.pop("total_nodes")

    for row in edge_rows:
        row.pop("total_edges_kept")

    return {
        **context,
        "max_nodes": max_nodes,
        "max_edges": max_edges,
        "total_nodes": total_nodes,
        "total_edges": total_edges,
        "nodes_truncated": total_nodes > len(node_rows),
        "edges_truncated": (
            total_edges > len(edge_rows)
        ),
        "edges_dropped_by_edge_limit": edges_between_kept - len(edge_rows),
        "nodes": node_rows,
        "edges": edge_rows,
    }
