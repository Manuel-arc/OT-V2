import argparse
import csv
from decimal import Decimal
import logging
import os
from pathlib import Path
import subprocess
import tempfile
import time

import socket
from uuid import uuid4

from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .compute_modbus import (
    MODULE_VERSION as MODBUS_MODULE_VERSION,
    compute as compute_modbus,
)
from .module_runner import run_module
from .analysis_heartbeat import AnalysisHeartbeat
from .capture_cleanup import CleanupPolicy, sweep_pending
from .devices import ARP_FIELDS, arp_observation_row
from .ingestion_recovery import recover_expired_analyses
from .worker_module_queue import ModuleQueueConsumer
from .worker_scheduler import WorkerScheduler


# ============================================================
# CONFIGURAÇÃO
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)

logger = logging.getLogger("ot-v2-worker")

# Identificador distinto para cada processo iniciado.
WORKER_ID = (
    f"{socket.gethostname()}:{os.getpid()}:{uuid4()}"
)

LEASE_SECONDS = int(
    os.getenv("ANALYSIS_LEASE_SECONDS", "60")
)

HEARTBEAT_SECONDS = float(
    os.getenv("ANALYSIS_HEARTBEAT_SECONDS", "10")
)

MAX_ATTEMPTS = int(
    os.getenv("ANALYSIS_MAX_ATTEMPTS", "3")
)

RETRY_DELAY_SECONDS = int(
    os.getenv("ANALYSIS_RETRY_DELAY_SECONDS", "5")
)

MODULE_MAX_ATTEMPTS = int(
    os.getenv("MODULE_MAX_ATTEMPTS", "3")
)

if MODULE_MAX_ATTEMPTS < 1:
    raise ValueError(
        "MODULE_MAX_ATTEMPTS deve ser pelo menos 1"
    )

if MAX_ATTEMPTS < 1:
    raise ValueError(
        "ANALYSIS_MAX_ATTEMPTS deve ser pelo menos 1"
    )

if RETRY_DELAY_SECONDS < 0:
    raise ValueError(
        "ANALYSIS_RETRY_DELAY_SECONDS não pode ser negativo"
    )

if (
    LEASE_SECONDS <= 0
    or HEARTBEAT_SECONDS <= 0
    or HEARTBEAT_SECONDS >= LEASE_SECONDS / 2
):
    raise ValueError(
        "O heartbeat deve ser positivo e inferior "
        "a metade da duração da lease."
    )

MODULE_RETRY_DELAY_SECONDS = int(
    os.getenv("MODULE_RETRY_DELAY_SECONDS", "5")
)

if MODULE_RETRY_DELAY_SECONDS < 0:
    raise ValueError(
        "MODULE_RETRY_DELAY_SECONDS não pode ser negativo"
    )

MODULE_QUEUE_CONSUMER = ModuleQueueConsumer(
    module_version=MODBUS_MODULE_VERSION,
    max_cycle_attempts=MODULE_MAX_ATTEMPTS,
    retry_delay_seconds=MODULE_RETRY_DELAY_SECONDS,
)

CAPTURE_CLEANUP_POLICY = CleanupPolicy.from_env()

CAPTURE_CLEANUP_BATCH_SIZE = int(
    os.getenv("CAPTURE_CLEANUP_BATCH_SIZE", "10")
)

if not 1 <= CAPTURE_CLEANUP_BATCH_SIZE <= 1000:
    raise ValueError(
        "CAPTURE_CLEANUP_BATCH_SIZE deve estar entre 1 e 1000"
    )

WORKER_SCHEDULER = WorkerScheduler()

class AnalysisLeaseLost(RuntimeError):
    pass

EXTRACTOR_VERSION = "ot-v2-summary-modbus-arp-7"


FIELDS = [
    # Identificação e tempo
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.cap_len",

    # Endereços
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",

    # Transporte
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "frame.protocols",
    "tcp.stream",

    # Modbus TCP
    "mbtcp.trans_id",
    "mbtcp.unit_id",
    "modbus.func_code",
    "modbus.exception",
    "modbus.exception_code",
    "modbus.reference_num",
    "modbus.word_cnt",
    "modbus.byte_cnt",
    "modbus.request_frame",
    "modbus.response_time",
    "modbus.regval_uint16",

    # Leituras e escritas de bits
    "modbus.bit_cnt",
    "modbus.bitnum",
    "modbus.bitval",

    # Valores brutos
    "modbus.data",

    # Mask Write Register — função 22
    "modbus.and_mask",
    "modbus.or_mask",
    
    # Read/Write Multiple Registers — função 23
    "modbus.read_reference_num",
    "modbus.read_word_cnt",
    "modbus.write_reference_num",
    "modbus.write_word_cnt",

    # ARP — origem das observações da página Dispositivos
    *ARP_FIELDS,
]


# ============================================================
# POSTGRESQL
# ============================================================

def connect():
    return psycopg.connect(
        host=os.getenv("PGHOST", "127.0.0.1"),
        port=int(os.getenv("PGPORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "ot_pcap"),
        user=os.getenv("POSTGRES_USER", "ot_app"),
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5,
        row_factory=dict_row,
        autocommit=True,
    )


def claim_job(connection):
    """
    Reservar uma análise pendente com um token por tentativa.

    Nesta etapa ainda não atribuímos uma lease:
    o heartbeat e a recuperação serão implementados depois.
    """

    with connection.transaction():
        job = connection.execute(
            """
            SELECT
                a.analysis_id,
                a.capture_id,
                c.storage_path

            FROM analyses a

            JOIN captures c
              ON c.capture_id = a.capture_id

            WHERE a.status = 'queued'
              AND (
                  a.next_attempt_at IS NULL
                  OR a.next_attempt_at <= now()
              )

            ORDER BY a.created_at, a.analysis_id

            LIMIT 1

            FOR UPDATE OF a SKIP LOCKED
            """
        ).fetchone()

        if job is None:
            return None

        run_token = uuid4()

        execution = connection.execute(
            """
            UPDATE analyses
            SET status = 'processing',
                run_token = %s,
                worker_id = %s,
                attempt_count = attempt_count + 1,
                heartbeat_at = clock_timestamp(),
                lease_expires_at =
                    clock_timestamp()
                    + make_interval(secs => %s),
                next_attempt_at = NULL,
                completed_at = NULL,
                error_summary = NULL

            WHERE analysis_id = %s

            RETURNING attempt_count
            """,
            (
                run_token,
                WORKER_ID,
                LEASE_SECONDS,
                job["analysis_id"],
            ),
        ).fetchone()

        job["run_token"] = run_token
        job["worker_id"] = WORKER_ID
        job["attempt_count"] = execution["attempt_count"]

    return job

# ============================================================
# EXTRAÇÃO TSHARK
# ============================================================

def extract(capture_path, output_path):
    timeout = int(
        os.getenv("TSHARK_TIMEOUT_SECONDS", "300")
    )

    if timeout <= 0:
        raise ValueError("O limite de tempo deve ser positivo")

    version_result = subprocess.run(
        ["tshark", "--version"],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )

    version_lines = version_result.stdout.splitlines()

    if not version_lines:
        raise RuntimeError(
            "Não foi possível identificar a versão do TShark"
        )

    version = version_lines[0]

    command = [
        "tshark",
        "-2",
        "-n",
        "-r", str(capture_path),
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=/t",
        "-E", "quote=d",
        "-E", "occurrence=a",
        "-E", "aggregator=|",
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    # Saída diretamente para disco.
    # Não carregar toda a extração na memória do Python.
    with (
        output_path.open(
            "w",
            encoding="utf-8",
        ) as output,
        tempfile.TemporaryFile(
            mode="w+b",
        ) as diagnostics,
    ):
        result = subprocess.run(
            command,
            stdout=output,
            stderr=diagnostics,
            timeout=timeout,
            check=False,
        )

        diagnostics.seek(0, os.SEEK_END)
        has_diagnostics = diagnostics.tell() > 0

        if has_diagnostics:
            logger.warning(
                "O TShark produziu mensagens de diagnóstico. "
                "Verifica também os avisos conhecidos do ambiente."
            )

        if result.returncode != 0:
            raise RuntimeError(
                "TShark terminou com código "
                f"{result.returncode}"
            )

    return version


# ============================================================
# LEITURA E NORMALIZAÇÃO
# ============================================================

def records(path):
    with path.open(
        encoding="utf-8",
        newline="",
    ) as stream:
        reader = csv.DictReader(
            stream,
            delimiter="\t",
            quotechar='"',
        )

        if reader.fieldnames != FIELDS:
            raise ValueError(
                "Cabeçalho de extração inesperado"
            )

        for row in reader:
            if (
                None in row
                or any(
                    row.get(field) is None
                    for field in FIELDS
                )
            ):
                raise ValueError(
                    "Linha de extração inválida"
                )

            yield {
                field: (
                    row[field].split("|")
                    if row[field]
                    else []
                )
                for field in FIELDS
            }


def first(fields, name):
    occurrences = fields[name]
    return occurrences[0] if occurrences else None


def integer(fields, name):
    value = first(fields, name)

    return int(value) if value is not None else None


def summary_row(analysis_id, fields):
    protocols = (
        first(fields, "frame.protocols") or ""
    ).split(":")

    protocols = [
        protocol
        for protocol in protocols
        if protocol
    ]

    if "tcp" in protocols:
        transport = "tcp"
        source_port = integer(fields, "tcp.srcport")
        destination_port = integer(fields, "tcp.dstport")

    elif "udp" in protocols:
        transport = "udp"
        source_port = integer(fields, "udp.srcport")
        destination_port = integer(fields, "udp.dstport")

    else:
        transport = None
        source_port = None
        destination_port = None

    # Política inicial de classificação.
    # Ainda não representa uma classificação OT completa.
    if "modbus" in protocols:
        primary_protocol = "modbus"

    elif "arp" in protocols:
        primary_protocol = "arp"

    else:
        primary_protocol = (
            protocols[-1]
            if protocols
            else "unknown"
        )

    return (
        analysis_id,
        integer(fields, "frame.number"),
        Decimal(first(fields, "frame.time_epoch")),
        first(fields, "eth.src"),
        first(fields, "eth.dst"),
        first(fields, "ip.src") or first(fields, "ipv6.src"),
        first(fields, "ip.dst") or first(fields, "ipv6.dst"),
        source_port,
        destination_port,
        transport,
        protocols,
        primary_protocol,
        integer(fields, "frame.len"),
        integer(fields, "frame.cap_len"),
        integer(fields, "tcp.stream"),
    )


# ============================================================
# INGESTÃO
# ============================================================

def ingest(connection, job, extracted_path, tshark_version):
    analysis_id = job["analysis_id"]
    count = 0

    # Resumos, detalhes e conclusão da ingestão são
    # confirmados na mesma transação.
    with connection.transaction():
        with connection.cursor() as cursor:
            with cursor.copy(
                """
                COPY packet_summaries (
                    analysis_id,
                    packet_number,
                    timestamp,
                    src_mac,
                    dst_mac,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    transport,
                    protocols,
                    primary_protocol,
                    wire_length,
                    captured_length,
                    tcp_stream_id
                )
                FROM STDIN
                """
            ) as copy:
                for fields in records(extracted_path):
                    copy.write_row(
                        summary_row(analysis_id, fields)
                    )
                    count += 1

            # Segunda leitura sequencial.
            # Evita manter todos os detalhes em memória.
            with cursor.copy(
                """
                COPY packet_details (
                    analysis_id,
                    packet_number,
                    detail_type,
                    extracted_fields
                )
                FROM STDIN
                """
            ) as copy:
                for fields in records(extracted_path):
                    copy.write_row((
                        analysis_id,
                        integer(fields, "frame.number"),
                        "selected_fields",
                        Jsonb(fields),
                    ))

            # Terceira leitura: observações ARP.
            # Ficam na mesma transação: ou tudo, ou nada.
            arp_count = 0

            with cursor.copy(
                """
                COPY arp_observations (
                    analysis_id,
                    packet_number,
                    timestamp,
                    opcode,
                    sender_ip,
                    sender_mac,
                    ethernet_src_mac,
                    ethernet_source_matches,
                    observation_type
                )
                FROM STDIN
                """
            ) as copy:
                for fields in records(extracted_path):
                    row = arp_observation_row(analysis_id, fields)

                    if row is not None:
                        copy.write_row(row)
                        arp_count += 1

            configuration = {
                "extractor_version": EXTRACTOR_VERSION,
                "two_pass": True,
                "name_resolution": False,
                "fields": FIELDS,
                "classification_version": (
                    "modbus-arp-last-layer-1"
                ),
                "modbus_selected_fields": True,
                "modbus_bit_fields": True,
                "modbus_single_write_fields": True,
                "modbus_mask_write_fields": True,
                "modbus_read_write_fields": True,
                "arp_observations": True,
                "arp_observation_count": arp_count,
            }

            cursor.execute(
                """
                UPDATE analyses
                SET status = 'completed',
                    packet_count = %s,
                    tshark_version = %s,
                    analysis_config = %s,

                    start_timestamp = (
                        SELECT MIN(timestamp)
                        FROM packet_summaries
                        WHERE analysis_id = %s
                    ),

                    end_timestamp = (
                        SELECT MAX(timestamp)
                        FROM packet_summaries
                        WHERE analysis_id = %s
                    ),

                    completed_at = now(),
                    lease_expires_at = NULL,
                    error_summary = NULL

                WHERE analysis_id = %s
                  AND run_token = %s
                  AND status = 'processing'
                  AND lease_expires_at > clock_timestamp()
                """,
                (
                    count,
                    tshark_version,
                    Jsonb(configuration),
                    analysis_id,
                    analysis_id,
                    analysis_id,
                    job["run_token"],
                ),
            )
            
            if cursor.rowcount != 1:
                raise AnalysisLeaseLost(
                    "A tentativa perdeu a reserva antes "
                    "de publicar os resultados."
                )
            
            # Publicar os pacotes e agendar o módulo
            # num novo ciclo, na mesma transação.
            cursor.execute(
                """
                INSERT INTO analysis_modules (
                    analysis_id,
                    module_name,
                    module_version,
                    status,
                    attempt_count,
                    execution_cycle_id,
                    cycle_attempt_count,
                    next_attempt_at
                )
                VALUES (
                    %s,
                    'modbus',
                    %s,
                    'queued',
                    0,
                    %s,
                    0,
                    clock_timestamp()
                )
                ON CONFLICT (analysis_id, module_name)
                DO NOTHING
                """,
                (
                    analysis_id,
                    MODBUS_MODULE_VERSION,
                    uuid4(),
                ),
            )

    return count


# ============================================================
# MÓDULO MODBUS
# ============================================================

def run_modbus_analysis(analysis_id):
    """
    Consumir o ciclo Modbus já agendado, sem repetir a ingestão.

    False: não obteve uma reserva elegível.
    True: cálculo e publicação concluídos.
    Exceções: registadas e propagadas ao chamador.
    """

    try:
        return run_module(
            analysis_id=analysis_id,
            module_name="modbus",
            module_version=MODBUS_MODULE_VERSION,
            task=lambda connection: compute_modbus(
                analysis_id,
                connection=connection,
            ),
            from_queue=True,
            max_cycle_attempts=MODULE_MAX_ATTEMPTS,
        )

    except Exception:
        logger.exception(
            "O módulo Modbus falhou na análise %s. "
            "Os pacotes importados permanecem disponíveis.",
            analysis_id,
        )
        raise

def process_module_queue(connection, *, analysis_ids=None):
    """
    Recuperar módulos conhecidos e consumir até uma execução.

    analysis_ids=None: seleção global.
    analysis_ids=[]: não faz trabalho.
    Lista de UUIDs: restringe recuperação e consumo à seleção.

    True significa que recuperou registos ou concluiu uma execução.
    Não significa necessariamente que um módulo ficou completed.
    """

    return MODULE_QUEUE_CONSUMER.run_once(
        connection,
        execute_modbus=run_modbus_analysis,
        analysis_ids=analysis_ids,
    )

# ============================================================
# PROCESSAR UM TRABALHO
# ============================================================

def process_ingestion_job():
    with connect() as connection:
        recovered = recover_expired_analyses(
            connection,
            max_attempts=MAX_ATTEMPTS,
            retry_delay_seconds=RETRY_DELAY_SECONDS,
            batch_size=20,
        )

        for recovered_job in recovered:
            if recovered_job["status"] == "queued":
                logger.warning(
                    "Reserva expirada da análise %s. "
                    "Novamente na fila após %s tentativa(s).",
                    recovered_job["analysis_id"],
                    recovered_job["attempt_count"],
                )
            else:
                logger.error(
                    "Reserva expirada da análise %s. "
                    "Limite de tentativas atingido: %s.",
                    recovered_job["analysis_id"],
                    recovered_job["attempt_count"],
                )

        job = claim_job(connection)

        if job is None:
            return False

        analysis_id = job["analysis_id"]

        logger.info(
            "A processar análise %s. "
            "Tentativa: %s. Token: %s. Worker: %s",
            analysis_id,
            job["attempt_count"],
            job["run_token"],
            WORKER_ID,
        )
        
        heartbeat = AnalysisHeartbeat(
            analysis_id=analysis_id,
            run_token=job["run_token"],
            lease_seconds=LEASE_SECONDS,
            interval_seconds=HEARTBEAT_SECONDS,
        )

        try:
            heartbeat.start()
            
            if not job["storage_path"]:
                raise ValueError(
                    "Captura sem localização de armazenamento"
                )

            capture_path = Path(job["storage_path"])

            if not capture_path.is_file():
                raise FileNotFoundError(
                    "Captura original não encontrada"
                )

            with tempfile.TemporaryDirectory(
                prefix="ot-v2-analysis-"
            ) as temporary_directory:
                extracted_path = (
                    Path(temporary_directory) / "packets.tsv"
                )

                tshark_version = extract(
                    capture_path,
                    extracted_path,
                )

                count = ingest(
                    connection,
                    job,
                    extracted_path,
                    tshark_version,
                )

        except Exception as exc:
            connection.execute(
                """
                UPDATE analyses
                SET status = 'failed',
                    completed_at = NULL,
                    lease_expires_at = NULL,
                    error_summary = %s

                WHERE analysis_id = %s
                  AND run_token = %s
                  AND status = 'processing'
                  AND lease_expires_at > clock_timestamp()
                """,
                (
                    "Falha de processamento: "
                    f"{type(exc).__name__}",
                    analysis_id,
                    job["run_token"],
                ),
            )
            raise
            
        finally:
            heartbeat.stop()

        # A ingestão já está confirmada.
        # Falhas do módulo são tratadas separadamente.
        logger.info(
            "Ingestão da análise %s concluída: %s pacotes",
            analysis_id,
            count,
        )

        logger.info(
            "Processamento do trabalho %s terminado.",
            analysis_id,
        )

        return True

def process_modules_once():
    """
    Usar uma ligação própria durante a passagem dos módulos.
    """

    with connect() as connection:
        return process_module_queue(connection)


def process_cleanup_once():
    """
    Repetir limpezas de ficheiros pendentes cujo prazo já chegou.

    Ligação própria; cada tarefa é confirmada na sua transação.
    """

    with connect() as connection:
        return sweep_pending(
            connection,
            CAPTURE_CLEANUP_POLICY,
            batch_size=CAPTURE_CLEANUP_BATCH_SIZE,
        )


def main():
    """
    Tentar ingestão e módulos com prioridade alternada e, por último,
    as limpezas de ficheiros pendentes.
    """

    return WORKER_SCHEDULER.run_once(
        ingest_one=process_ingestion_job,
        consume_modules=process_modules_once,
        cleanup_files=process_cleanup_once,
    )

# ============================================================
# LINHA DE COMANDOS
# ============================================================

if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Worker de processamento de capturas OT."
        )
    )

    parser.add_argument(
        "--continuous",
        action="store_true",
        help="Continuar à espera de novos trabalhos.",
    )

    parser.add_argument(
        "--poll-seconds",
        type=float,
        default=2.0,
        help=(
            "Intervalo de consulta quando a fila está vazia."
        ),
    )

    args = parser.parse_args()

    if args.poll_seconds <= 0:
        parser.error(
            "--poll-seconds deve ser superior a zero"
        )

    if not args.continuous:
        processed = main()

        if not processed:
            logger.info(
                "Sem trabalho executado ou recuperado nesta passagem."
            )

    else:
        logger.info(
            "Worker contínuo iniciado. "
            "Intervalo de espera: %.1f segundos. "
            "Versão Modbus: %s.",
            args.poll_seconds,
            MODBUS_MODULE_VERSION,
        )

        try:
            while True:
                try:
                    processed = main()

                except Exception:
                    logger.exception(
                        "A execução falhou. "
                        "Nova consulta à fila dentro de "
                        "5 segundos."
                    )

                    time.sleep(5)
                    continue

                if not processed:
                    time.sleep(args.poll_seconds)

        except KeyboardInterrupt:
            logger.info(
                "Worker interrompido pelo utilizador."
            )
