"""
Validar a eliminação de capturas perante módulos em execução.

Usa a base real e capturas temporárias próprias, cada uma com uma cópia
da análise de referência (pacotes e detalhes) e um módulo Modbus.
O ficheiro original da referência nunca é aberto nem copiado.

Cenários:
1. Advisory lock do módulo detido por outra ligação (como o runner):
   DELETE → 409; captura, análise, módulo, pacotes e ficheiro intactos.
   Depois de libertar o lock: DELETE → 200.
2. Módulo queued com lock livre: eliminado em cascata.
3. Módulo processing com lease válida mas lock livre (worker morto):
   eliminação permitida.
4. Enquanto uma transação detém o lock transacional (como o DELETE),
   run_module(from_queue=True) real devolve False sem executar a tarefa.
5. Análise eliminada depois da seleção: run_module(from_queue=True)
   devolve False sem exceção; o modo manual continua a falhar.

Uso:
    python -m tools.validate_capture_delete_modules <referência> --confirm-exclusive

Parar a API e os workers antes: um worker global poderia consumir os
módulos queued temporários.
"""

import argparse
from pathlib import Path
import shutil
import sys
import tempfile
from uuid import UUID, uuid4

from fastapi import HTTPException, Response

from backend import main as api
from backend import worker
from backend.capture_cleanup import get_capture_directory
from backend.module_runner import run_module
from tools.validate_worker_modbus_real import SUMMARY_FIELDS


class ValidationError(AssertionError):
    pass


def check(condition, message):
    if not condition:
        raise ValidationError(message)


def lock_key(analysis_id):
    return f"{analysis_id}:modbus"


def counts(connection, capture_id, analysis_id, path):
    row = connection.execute(
        """
        SELECT
            (SELECT count(*) FROM captures WHERE capture_id = %s) AS captures,
            (SELECT count(*) FROM analyses WHERE analysis_id = %s) AS analyses,
            (SELECT count(*) FROM analysis_modules
              WHERE analysis_id = %s) AS modules,
            (SELECT count(*) FROM packet_summaries
              WHERE analysis_id = %s) AS summaries,
            (SELECT count(*) FROM packet_details
              WHERE analysis_id = %s) AS details,
            (SELECT count(*) FROM capture_file_deletions
              WHERE capture_id = %s) AS deletions
        """,
        (capture_id, analysis_id, analysis_id, analysis_id, analysis_id,
         capture_id),
    ).fetchone()
    return {**row, "file": path.exists()}


class Fixture:
    def __init__(self, connection, source_analysis_id):
        self.connection = connection
        self.source = source_analysis_id
        self.directory = Path(
            tempfile.mkdtemp(prefix="validacao-modulos-",
                             dir=get_capture_directory())
        )
        self.capture_ids = []
        self.analysis_ids = []

    def create(self, module_status):
        capture_id, analysis_id = uuid4(), uuid4()
        path = self.directory / f"{capture_id}.pcap"
        path.write_bytes(b"pcap temporario")
        names = ", ".join(SUMMARY_FIELDS)

        with self.connection.transaction():
            self.connection.execute(
                """
                INSERT INTO captures (capture_id, original_filename,
                                      file_size, storage_path)
                VALUES (%s, 'validacao-modulos.pcap', %s, %s)
                """,
                (capture_id, path.stat().st_size, str(path)),
            )
            self.connection.execute(
                """
                INSERT INTO analyses (
                    analysis_id, capture_id, status, schema_version,
                    detail_coverage, packet_count, tshark_version,
                    analysis_config, start_timestamp, end_timestamp,
                    completed_at, attempt_count
                )
                SELECT %s, %s, 'completed', schema_version,
                       detail_coverage, packet_count, tshark_version,
                       analysis_config, start_timestamp, end_timestamp,
                       clock_timestamp(), 1
                FROM analyses WHERE analysis_id = %s
                """,
                (analysis_id, capture_id, self.source),
            )
            self.connection.execute(
                f"""INSERT INTO packet_summaries (analysis_id, {names})
                    SELECT %s, {names} FROM packet_summaries
                    WHERE analysis_id = %s""",
                (analysis_id, self.source),
            )
            self.connection.execute(
                """INSERT INTO packet_details (
                        analysis_id, packet_number, detail_type,
                        extracted_fields
                    )
                    SELECT %s, packet_number, detail_type, extracted_fields
                    FROM packet_details WHERE analysis_id = %s""",
                (analysis_id, self.source),
            )
            if module_status == "queued":
                self.connection.execute(
                    """INSERT INTO analysis_modules (
                            analysis_id, module_name, module_version, status,
                            execution_cycle_id, next_attempt_at
                        ) VALUES (%s, 'modbus', %s, 'queued', %s,
                                  clock_timestamp())""",
                    (analysis_id, worker.MODBUS_MODULE_VERSION, uuid4()),
                )
            else:
                self.connection.execute(
                    """INSERT INTO analysis_modules (
                            analysis_id, module_name, module_version, status,
                            started_at, run_token, worker_id, attempt_count,
                            heartbeat_at, lease_expires_at,
                            execution_cycle_id, cycle_attempt_count
                        ) VALUES (%s, 'modbus', %s, 'processing',
                                  clock_timestamp(), %s, 'validacao', 1,
                                  clock_timestamp(),
                                  clock_timestamp() + interval '10 minutes',
                                  %s, 1)""",
                    (analysis_id, worker.MODBUS_MODULE_VERSION, uuid4(),
                     uuid4()),
                )

        self.capture_ids.append(capture_id)
        self.analysis_ids.append(analysis_id)
        return capture_id, analysis_id, path

    def cleanup(self):
        self.connection.execute(
            "DELETE FROM captures WHERE capture_id = ANY(%s)",
            (self.capture_ids,),
        )
        self.connection.execute(
            "DELETE FROM capture_file_deletions WHERE capture_id = ANY(%s)",
            (self.capture_ids,),
        )
        shutil.rmtree(self.directory, ignore_errors=True)


def delete(capture_id):
    response = Response()
    try:
        result = api.delete_capture(capture_id, response)
    except HTTPException as exc:
        return exc.status_code, exc.detail
    return response.status_code, result


def check_deleted(connection, capture_id, analysis_id, path, label):
    after = counts(connection, capture_id, analysis_id, path)
    check(after["captures"] == after["analyses"] == after["modules"]
          == after["summaries"] == after["details"] == 0
          and not after["file"],
          f"{label}: dados ou ficheiro não removidos: {after}")


def forbidden_task(connection):
    raise AssertionError("A tarefa do módulo não devia ter sido executada")


def validate(connection, fixture):
    # 1. Módulo em execução
    capture_id, analysis_id, path = fixture.create("processing")
    before = counts(connection, capture_id, analysis_id, path)
    check(before["summaries"] == before["details"] == 15
          and before["modules"] == 1 and before["file"],
          f"Cópia temporária incompleta: {before}")

    with worker.connect() as runner_like:
        runner_like.execute(
            "SELECT pg_advisory_lock(hashtextextended(%s, 0))",
            (lock_key(analysis_id),),
        )
        status, detail = delete(capture_id)
        check(status == 409 and "módulos em execução" in detail,
              f"DELETE com módulo em execução não recusado: {status} {detail}")
        check(counts(connection, capture_id, analysis_id, path) == before,
              "Dados alterados apesar da recusa")
        runner_like.execute(
            "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
            (lock_key(analysis_id),),
        )

    status, result = delete(capture_id)
    check(status == 200 and result["file_cleanup_status"] == "completed",
          f"DELETE após libertar o lock falhou: {status} {result}")
    check_deleted(connection, capture_id, analysis_id, path, "Cenário 1")
    print("1. Módulo em execução: OK — 409 sem alterações; "
          "200 depois de libertar o lock")

    # 2. Módulo queued
    capture_id, analysis_id, path = fixture.create("queued")
    status, result = delete(capture_id)
    check(status == 200, f"DELETE com módulo queued falhou: {status} {result}")
    check_deleted(connection, capture_id, analysis_id, path, "Cenário 2")
    print("2. Módulo queued: OK — eliminado em cascata")

    # 3. processing com lease válida, sem lock (worker morto)
    capture_id, analysis_id, path = fixture.create("processing")
    status, result = delete(capture_id)
    check(status == 200,
          f"DELETE com worker morto falhou: {status} {result}")
    check_deleted(connection, capture_id, analysis_id, path, "Cenário 3")
    print("3. processing sem lock (worker morto): OK — eliminação permitida")

    # 4. Runner real perante o lock transacional do DELETE
    capture_id, analysis_id, path = fixture.create("queued")
    with worker.connect() as deleting, deleting.transaction():
        acquired = deleting.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) "
            "AS acquired",
            (lock_key(analysis_id),),
        ).fetchone()["acquired"]
        check(acquired, "Lock transacional não obtido")
        outcome = run_module(
            analysis_id=analysis_id,
            module_name="modbus",
            module_version=worker.MODBUS_MODULE_VERSION,
            task=forbidden_task,
            from_queue=True,
        )
    check(outcome is False, f"Runner não desistiu perante o lock: {outcome}")
    module = connection.execute(
        "SELECT status, attempt_count FROM analysis_modules "
        "WHERE analysis_id = %s",
        (analysis_id,),
    ).fetchone()
    check(module["status"] == "queued" and module["attempt_count"] == 0,
          f"Módulo reservado apesar do lock: {module}")
    status, _ = delete(capture_id)
    check(status == 200, "Limpeza do cenário 4 falhou")
    print("4. Lock do DELETE: OK — run_module(from_queue=True) devolve False, "
          "módulo não reservado")

    # 5. Análise eliminada depois da seleção
    capture_id, analysis_id, path = fixture.create("queued")
    status, _ = delete(capture_id)
    check(status == 200, "Eliminação do cenário 5 falhou")
    outcome = run_module(
        analysis_id=analysis_id,
        module_name="modbus",
        module_version=worker.MODBUS_MODULE_VERSION,
        task=forbidden_task,
        from_queue=True,
    )
    check(outcome is False, f"Fila: retorno inesperado {outcome}")
    try:
        run_module(
            analysis_id=analysis_id,
            module_name="modbus",
            module_version=worker.MODBUS_MODULE_VERSION,
            task=forbidden_task,
        )
    except ValueError:
        pass
    else:
        raise ValidationError("O modo manual deixou de falhar sem análise")
    print("5. Análise eliminada: OK — fila devolve False sem exceção; "
          "modo manual continua a lançar ValueError")


def run(source_analysis_id):
    with worker.connect() as connection:
        reference = connection.execute(
            """SELECT a.packet_count FROM analyses a
               JOIN analysis_modules m USING (analysis_id)
               WHERE a.analysis_id = %s AND a.status = 'completed'
                 AND m.status = 'completed'""",
            (source_analysis_id,),
        ).fetchone()
        check(reference is not None and reference["packet_count"] == 15,
              "A referência FC23 de 15 pacotes com Modbus concluído é exigida")
        active = connection.execute(
            "SELECT count(*) AS n FROM analysis_modules "
            "WHERE status IN ('queued', 'processing')"
        ).fetchone()["n"]
        check(active == 0, f"Existem {active} módulos ativos; validar sem eles")
        print("Pré-condições: OK — referência FC23 e filas de módulos vazias")

        fixture = Fixture(connection, source_analysis_id)
        try:
            validate(connection, fixture)
        finally:
            fixture.cleanup()
        reference_after = connection.execute(
            "SELECT count(*) AS n FROM packet_summaries WHERE analysis_id = %s",
            (source_analysis_id,),
        ).fetchone()["n"]
        check(reference_after == 15, "A referência foi alterada")
        print(f"Capturas temporárias removidas: {len(fixture.capture_ids)}; "
              "referência intacta.")
    print("Validação da eliminação perante módulos concluída.")
    print("Cenário 1 usa um lock detido por outra ligação em vez de um "
          "cálculo real; cenário 4 simula o lock transacional do DELETE.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validar a eliminação de capturas perante módulos."
    )
    parser.add_argument("source_analysis_id", type=UUID)
    parser.add_argument("--confirm-exclusive", action="store_true")
    args = parser.parse_args()
    if not args.confirm_exclusive:
        parser.error("Parar API/workers e indicar --confirm-exclusive")
    try:
        run(args.source_analysis_id)
    except ValidationError as exc:
        print(f"FALHOU: {exc}", file=sys.stderr)
        sys.exit(1)
