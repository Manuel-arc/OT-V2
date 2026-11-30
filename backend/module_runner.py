import os
from pathlib import Path
import socket
from uuid import uuid4

from dotenv import load_dotenv
import psycopg
from psycopg.rows import dict_row

from .module_heartbeat import ModuleHeartbeat


PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")


MODULE_WORKER_ID = (
    f"{socket.gethostname()}:{os.getpid()}:{uuid4()}"
)

MODULE_LEASE_SECONDS = int(
    os.getenv("MODULE_LEASE_SECONDS", "60")
)

MODULE_HEARTBEAT_SECONDS = float(
    os.getenv("MODULE_HEARTBEAT_SECONDS", "10")
)

if (
    MODULE_LEASE_SECONDS <= 0
    or MODULE_HEARTBEAT_SECONDS <= 0
    or MODULE_HEARTBEAT_SECONDS >= MODULE_LEASE_SECONDS / 2
):
    raise ValueError(
        "O heartbeat dos módulos deve ser positivo e inferior "
        "a metade da duração da lease."
    )


class ModuleOwnershipLost(RuntimeError):
    """A tentativa perdeu o token ou a validade da reserva."""

def reserve_queued_module(
    connection,
    analysis_id,
    module_name,
    module_version,
    run_token,
    max_cycle_attempts,
):
    """
    Reservar apenas um módulo elegível da fila.

    O chamador já deve possuir o advisory lock do módulo.
    Não cria um ciclo nem substitui uma reserva ativa.
    """

    return connection.execute(
        """
        UPDATE analysis_modules
        SET status = 'processing',
            started_at = clock_timestamp(),
            completed_at = NULL,
            error_summary = NULL,

            run_token = %s,
            worker_id = %s,

            attempt_count = attempt_count + 1,
            cycle_attempt_count = cycle_attempt_count + 1,

            heartbeat_at = clock_timestamp(),
            lease_expires_at =
                clock_timestamp()
                + make_interval(secs => %s),

            next_attempt_at = NULL

        WHERE analysis_id = %s
          AND module_name = %s
          AND module_version = %s
          AND status = 'queued'

          AND execution_cycle_id IS NOT NULL
          AND cycle_attempt_count < %s

          AND (
              next_attempt_at IS NULL
              OR next_attempt_at <= clock_timestamp()
          )

        RETURNING
            attempt_count,
            cycle_attempt_count,
            execution_cycle_id
        """,
        (
            run_token,
            MODULE_WORKER_ID,
            MODULE_LEASE_SECONDS,
            analysis_id,
            module_name,
            module_version,
            max_cycle_attempts,
        ),
    ).fetchone()

def run_module(
    analysis_id,
    module_name,
    module_version,
    task,
    *,
    from_queue=False,
    max_cycle_attempts=3,
):
    """
    Executar um módulo com publicação atómica, token e lease.

    Contrato:
        task(connection)

    A tarefa não deve confirmar, reverter ou fechar a ligação.

    A recuperação automática ainda não é implementada aqui.
    """
    
    if max_cycle_attempts < 1:
        raise ValueError(
            "max_cycle_attempts deve ser pelo menos 1"
        )

    run_token = uuid4()
    execution_cycle_id = uuid4()

    with psycopg.connect(
        host=os.getenv("PGHOST", "127.0.0.1"),
        port=int(os.getenv("PGPORT", "5432")),
        dbname=os.getenv("POSTGRES_DB", "ot_pcap"),
        user=os.getenv("POSTGRES_USER", "ot_app"),
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=5,
        autocommit=True,
        row_factory=dict_row,
    ) as connection:

        # Mantém a exclusão entre executores que usam este gestor.
        # A perda desta ligação também interrompe a transação
        # dos resultados.
        lock_name = f"{analysis_id}:{module_name}"

        acquired = connection.execute(
            """
            SELECT pg_try_advisory_lock(
                hashtextextended(%s, 0)
            ) AS acquired
            """,
            (lock_name,),
        ).fetchone()["acquired"]

        if not acquired:
            if from_queue:
                return False

            raise RuntimeError(
                f"O módulo {module_name} já está em execução "
                "para esta análise"
            )

        analysis = connection.execute(
            """
            SELECT status
            FROM analyses
            WHERE analysis_id = %s
            """,
            (analysis_id,),
        ).fetchone()

        if analysis is None and from_queue:
            # A captura foi eliminada depois de o consumidor selecionar
            # o candidato. Não é uma falha: não há nada para executar.
            # Sair do bloco fecha a ligação e liberta o advisory lock.
            return False

        if analysis is None or analysis["status"] != "completed":
            raise ValueError(
                "A análise não existe ou a ingestão "
                "não está concluída"
            )
        
        if from_queue:
            reservation = reserve_queued_module(
                connection=connection,
                analysis_id=analysis_id,
                module_name=module_name,
                module_version=module_version,
                run_token=run_token,
                max_cycle_attempts=max_cycle_attempts,
            )

            if reservation is None:
                return False

        else:
            reservation = connection.execute(
            """
            INSERT INTO analysis_modules (
                analysis_id,
                module_name,
                module_version,
                status,
                started_at,
                completed_at,
                error_summary,
                run_token,
                worker_id,
                attempt_count,
                heartbeat_at,
                lease_expires_at,
                next_attempt_at,
                execution_cycle_id,
                cycle_attempt_count
            )
            VALUES (
                %s,
                %s,
                %s,
                'processing',
                clock_timestamp(),
                NULL,
                NULL,
                %s,
                %s,
                1,
                clock_timestamp(),
                clock_timestamp()
                    + make_interval(secs => %s),
                NULL,
                %s,
                1
            )

            ON CONFLICT (analysis_id, module_name)
            DO UPDATE SET
                module_version = EXCLUDED.module_version,
                status = 'processing',
                started_at = clock_timestamp(),
                completed_at = NULL,
                error_summary = NULL,
                run_token = EXCLUDED.run_token,
                worker_id = EXCLUDED.worker_id,
                attempt_count =
                    analysis_modules.attempt_count + 1,
                heartbeat_at = clock_timestamp(),
                lease_expires_at = EXCLUDED.lease_expires_at,
                next_attempt_at = NULL,
                execution_cycle_id = EXCLUDED.execution_cycle_id,
                cycle_attempt_count = 1

            RETURNING attempt_count
            """,
            (
                analysis_id,
                module_name,
                module_version,
                run_token,
                MODULE_WORKER_ID,
                MODULE_LEASE_SECONDS,
                execution_cycle_id,
            ),
        ).fetchone()

        

        print(
            f"Módulo {module_name}: processing; "
            f"tentativa {reservation['attempt_count']}; "
            f"token {run_token}",
            flush=True,
        )

        heartbeat = ModuleHeartbeat(
            analysis_id=analysis_id,
            module_name=module_name,
            run_token=run_token,
            lease_seconds=MODULE_LEASE_SECONDS,
            interval_seconds=MODULE_HEARTBEAT_SECONDS,
        )

        try:
            heartbeat.start()

            with connection.transaction():
                task(connection)

                # Esta verificação e os resultados são
                # confirmados na mesma transação.
                result = connection.execute(
                    """
                    UPDATE analysis_modules
                    SET status = 'completed',
                        completed_at = clock_timestamp(),
                        error_summary = NULL,
                        lease_expires_at = NULL

                    WHERE analysis_id = %s
                      AND module_name = %s
                      AND run_token = %s
                      AND status = 'processing'
                      AND lease_expires_at > clock_timestamp()
                    """,
                    (
                        analysis_id,
                        module_name,
                        run_token,
                    ),
                )

                if result.rowcount != 1:
                    raise ModuleOwnershipLost(
                        "A tentativa perdeu a posse ou "
                        "a lease do módulo antes de publicar"
                    )

        except Exception as exc:
            # Os resultados novos já foram revertidos.
            #
            # Só a tentativa ainda válida pode marcar failed.
            # Uma reserva expirada fica disponível para a futura
            # recuperação, sem a execução antiga a modificar.
            connection.execute(
                """
                UPDATE analysis_modules
                SET status = 'failed',
                    completed_at = NULL,
                    lease_expires_at = NULL,
                    error_summary = %s

                WHERE analysis_id = %s
                  AND module_name = %s
                  AND run_token = %s
                  AND status = 'processing'
                  AND lease_expires_at > clock_timestamp()
                """,
                (
                    f"Falha no cálculo: {type(exc).__name__}",
                    analysis_id,
                    module_name,
                    run_token,
                ),
            )
            raise

        finally:
            heartbeat.stop()

        print(f"Módulo {module_name}: completed")
        
        return True
