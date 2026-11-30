import argparse
from uuid import UUID, uuid4

from backend.module_runner import run_module
from backend.worker import connect


MODULE_NAME = "queue_validation"
MODULE_VERSION = "test-1"


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def validate(source_analysis_id):
    test_id = uuid4()
    cycle_id = uuid4()
    created = False
    executions = []

    with connect() as connection:
        source = connection.execute(
            """
            SELECT capture_id
            FROM analyses
            WHERE analysis_id = %s
              AND status = 'completed'
            """,
            (source_analysis_id,),
        ).fetchone()

        if source is None:
            raise ValueError("Análise de referência inválida")

        try:
            connection.execute(
                """
                INSERT INTO analyses (
                    analysis_id,
                    capture_id,
                    status,
                    completed_at
                )
                VALUES (%s, %s, 'completed', now())
                """,
                (test_id, source["capture_id"]),
            )
            created = True

            # Total histórico elevado, mas ciclo novo sem tentativas.
            connection.execute(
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
                    %s, %s, %s, 'queued',
                    8, %s, 0,
                    clock_timestamp() + interval '1 hour'
                )
                """,
                (
                    test_id,
                    MODULE_NAME,
                    MODULE_VERSION,
                    cycle_id,
                ),
            )

            def task(task_connection):
                executions.append("executed")
                task_connection.execute("SELECT 1")

            def execute(version=MODULE_VERSION):
                return run_module(
                    analysis_id=test_id,
                    module_name=MODULE_NAME,
                    module_version=version,
                    task=task,
                    from_queue=True,
                    max_cycle_attempts=3,
                )

            check(
                execute() is False and not executions,
                "O atraso de repetição foi ignorado",
            )
            print("Agendamento futuro: OK — não executado")

            connection.execute(
                """
                UPDATE analysis_modules
                SET next_attempt_at = NULL
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_id, MODULE_NAME),
            )

            check(
                execute("wrong-version") is False
                and not executions,
                "Foi executada uma versão incompatível",
            )
            print("Versão incompatível: OK — não executada")

            check(
                execute() is True,
                "O módulo elegível não foi executado",
            )

            state = connection.execute(
                """
                SELECT
                    status,
                    attempt_count,
                    execution_cycle_id,
                    cycle_attempt_count,
                    lease_expires_at
                FROM analysis_modules
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_id, MODULE_NAME),
            ).fetchone()

            check(
                state["status"] == "completed"
                and state["attempt_count"] == 9
                and state["execution_cycle_id"] == cycle_id
                and state["cycle_attempt_count"] == 1
                and state["lease_expires_at"] is None,
                "Ciclo, contadores ou conclusão incorretos",
            )
            print("Execução da fila: OK — ciclo preservado")

            check(
                execute() is False
                and len(executions) == 1,
                "Um módulo concluído foi repetido",
            )
            print("Módulo concluído: OK — não repetido")

            # Verificar o limite do ciclo sem executar a tarefa.
            connection.execute(
                """
                UPDATE analysis_modules
                SET status = 'queued',
                    cycle_attempt_count = 3
                WHERE analysis_id = %s
                  AND module_name = %s
                """,
                (test_id, MODULE_NAME),
            )

            check(
                execute() is False
                and len(executions) == 1,
                "O limite de tentativas do ciclo foi ignorado",
            )
            print("Limite do ciclo: OK — não executado")

        finally:
            if created:
                connection.execute(
                    """
                    DELETE FROM analyses
                    WHERE analysis_id = %s
                      AND capture_id = %s
                    """,
                    (test_id, source["capture_id"]),
                )
                print("Análise temporária removida.")

    print("Validação da execução pela fila concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()

    validate(args.source_analysis_id)
