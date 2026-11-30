"""
Validar a limpeza automática dos ficheiros de capturas eliminadas.

Usa a base real, uma pasta temporária própria e tarefas/capturas
temporárias identificadas por UUID. Remove tudo o que criou no fim.

Cenários:
1. Ficheiro existente removido: completed.
2. Ficheiro já ausente: completed.
3. Pasta só de leitura: pending, tentativa 1, prazo futuro; depois de
   repor permissões e passado o atraso: completed.
4. Limite de tentativas: failed, ficheiro preservado.
5. Caminho fora da pasta e ligação simbólica: failed sem tocar no alvo.
6. Ficheiro referenciado por outra captura: failed, ficheiro preservado.
7. Tarefa bloqueada por outra ligação é ignorada (SKIP LOCKED).
8. Atraso zero não repete a mesma tarefa na mesma passagem.
9. DELETE /captures/{id} real com ficheiro bloqueado: 202 pending;
   o worker conclui a limpeza depois do atraso.

Uso:
    python -m tools.validate_capture_cleanup --confirm-exclusive

Parar a API e os workers antes: o cenário 9 usa a passagem global do
worker e não deve competir com outros processos.
"""

import argparse
import os
from pathlib import Path
import stat
import sys
import tempfile
import time
from uuid import uuid4

# Atraso curto para a API e o worker importados neste processo.
os.environ["CAPTURE_CLEANUP_RETRY_DELAY_SECONDS"] = "1"
os.environ["CAPTURE_CLEANUP_MAX_ATTEMPTS"] = "5"

from fastapi import Response  # noqa: E402
import psycopg  # noqa: E402
from psycopg.rows import dict_row  # noqa: E402

from backend import main as api  # noqa: E402
from backend import worker  # noqa: E402
from backend.capture_cleanup import (  # noqa: E402
    COMPLETED,
    FAILED,
    RETRY,
    CleanupPolicy,
    attempt_cleanup,
    get_capture_directory,
    sweep_pending,
)


class ValidationError(AssertionError):
    pass


def check(condition, message):
    if not condition:
        raise ValidationError(message)


def connect():
    return worker.connect()


def task_row(connection, deletion_id):
    with connection.cursor(row_factory=dict_row) as cursor:
        cursor.execute(
            """
            SELECT status, attempt_count, error_summary,
                   next_attempt_at, completed_at, last_attempt_at,
                   next_attempt_at > clock_timestamp() AS in_future
            FROM capture_file_deletions
            WHERE deletion_id = %s
            """,
            (deletion_id,),
        )
        return cursor.fetchone()


class Fixture:
    def __init__(self, connection):
        self.connection = connection
        self.deletion_ids = []
        self.capture_ids = []

    def task(self, storage_path):
        deletion_id = uuid4()
        self.connection.execute(
            """
            INSERT INTO capture_file_deletions (
                deletion_id, capture_id, storage_path
            )
            VALUES (%s, %s, %s)
            """,
            (deletion_id, uuid4(), str(storage_path)),
        )
        self.connection.commit()
        self.deletion_ids.append(deletion_id)
        return deletion_id

    def capture(self, storage_path):
        capture_id = uuid4()
        self.connection.execute(
            """
            INSERT INTO captures (
                capture_id, original_filename, storage_path
            )
            VALUES (%s, 'validacao-limpeza.pcap', %s)
            """,
            (capture_id, str(storage_path)),
        )
        self.connection.commit()
        self.capture_ids.append(capture_id)
        return capture_id

    def cleanup(self):
        self.connection.rollback()
        self.connection.execute(
            "DELETE FROM capture_file_deletions WHERE deletion_id = ANY(%s)",
            (self.deletion_ids,),
        )
        self.connection.execute(
            "DELETE FROM captures WHERE capture_id = ANY(%s)",
            (self.capture_ids,),
        )
        self.connection.commit()


def preconditions(connection):
    check(os.geteuid() != 0,
          "Executar sem root: o cenário de permissões depende disso")
    pending = connection.execute(
        "SELECT count(*) AS n FROM capture_file_deletions "
        "WHERE status = 'pending'"
    ).fetchone()["n"]
    check(pending == 0,
          f"Existem {pending} limpezas pendentes reais; validar sem elas")
    print("Pré-condições: OK — sem limpezas pendentes, utilizador sem root")


def validate(connection, fixture, base):
    root = base / "captures"
    root.mkdir()
    policy = CleanupPolicy(max_attempts=3, retry_delay_seconds=1)

    def sweep(ids, **kwargs):
        return sweep_pending(
            connection, policy, root=root, deletion_ids=ids, **kwargs
        )

    # 1. Ficheiro existente
    path = root / "existente.pcap"
    path.write_bytes(b"pcap")
    task = fixture.task(path)
    check(attempt_cleanup(connection, task, policy, root=root) == COMPLETED,
          "Ficheiro existente não concluído")
    row = task_row(connection, task)
    check(not path.exists() and row["status"] == "completed"
          and row["attempt_count"] == 1 and row["next_attempt_at"] is None,
          "Estado após remoção inesperado")
    print("1. Ficheiro existente: OK — removido, completed, tentativa 1")

    # 2. Ficheiro ausente
    task = fixture.task(root / "ausente.pcap")
    check(sweep([task]) is True, "Passagem não tratou o ficheiro ausente")
    check(task_row(connection, task)["status"] == "completed",
          "Ficheiro ausente não concluído")
    print("2. Ficheiro já ausente: OK — completed")

    # 3. Erro temporário e recuperação
    locked = root / "bloqueada"
    locked.mkdir()
    path = locked / "temporario.pcap"
    path.write_bytes(b"pcap")
    task = fixture.task(path)
    locked.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        check(sweep([task]) is True, "Passagem não tentou a tarefa")
        row = task_row(connection, task)
        check(row["status"] == "pending" and row["attempt_count"] == 1
              and row["in_future"]
              and row["error_summary"] == "Limpeza pendente: PermissionError",
              f"Erro temporário mal registado: {row}")
        check(sweep([task]) is False,
              "Tarefa repetida antes do prazo")
    finally:
        locked.chmod(stat.S_IRWXU)
    check(path.exists(), "Ficheiro removido apesar do erro")
    time.sleep(1.2)
    check(sweep([task]) is True, "Tarefa não repetida depois do prazo")
    row = task_row(connection, task)
    check(row["status"] == "completed" and row["attempt_count"] == 2
          and row["error_summary"] is None and not path.exists(),
          f"Recuperação após erro inesperada: {row}")
    print("3. Erro temporário: OK — pending com prazo futuro, "
          "sem repetição antecipada; completed na tentativa 2")

    # 4. Limite de tentativas
    path = locked / "limite.pcap"
    path.write_bytes(b"pcap")
    task = fixture.task(path)
    locked.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        for expected in (1, 2):
            sweep([task])
            row = task_row(connection, task)
            check(row["status"] == "pending"
                  and row["attempt_count"] == expected,
                  f"Tentativa {expected} inesperada: {row}")
            connection.execute(
                # Injeção do prazo para não esperar o atraso exponencial.
                "UPDATE capture_file_deletions SET next_attempt_at = "
                "clock_timestamp() WHERE deletion_id = %s",
                (task,),
            )
            connection.commit()
        sweep([task])
        row = task_row(connection, task)
    finally:
        locked.chmod(stat.S_IRWXU)
    check(row["status"] == "failed" and row["attempt_count"] == 3
          and row["next_attempt_at"] is None
          and row["error_summary"].startswith("Limite de tentativas")
          and path.exists(),
          f"Limite de tentativas inesperado: {row}")
    check(sweep([task]) is False, "Tarefa failed voltou a ser tentada")
    print("4. Limite de tentativas: OK — failed na tentativa 3, "
          "ficheiro preservado, não repetida")

    # 5. Caminhos inseguros
    outside = base / "fora.pcap"
    outside.write_bytes(b"pcap")
    link = root / "ligacao.pcap"
    link.symlink_to(outside)
    for name, target in (("fora da pasta", outside), ("ligação simbólica", link)):
        task = fixture.task(target)
        check(sweep([task]) is True, f"Tarefa {name} não tratada")
        row = task_row(connection, task)
        check(row["status"] == "failed" and row["attempt_count"] == 1
              and row["error_summary"].startswith("Caminho não gerido"),
              f"Caminho {name} inesperado: {row}")
    check(outside.exists() and link.is_symlink(),
          "Alvo ou ligação simbólica alterados")
    print("5. Caminhos inseguros: OK — failed de imediato, "
          "alvo e ligação intactos")

    # 6. Ficheiro referenciado
    path = root / "partilhado.pcap"
    path.write_bytes(b"pcap")
    fixture.capture(path)
    task = fixture.task(path)
    check(sweep([task]) is True, "Tarefa referenciada não tratada")
    row = task_row(connection, task)
    check(row["status"] == "failed" and path.exists()
          and row["error_summary"] == "Ficheiro ainda referenciado por outra captura",
          f"Ficheiro referenciado inesperado: {row}")
    print("6. Ficheiro referenciado: OK — failed, ficheiro preservado")

    # 7. SKIP LOCKED
    first, second = root / "a.pcap", root / "b.pcap"
    first.write_bytes(b"a")
    second.write_bytes(b"b")
    task_a, task_b = fixture.task(first), fixture.task(second)
    # A ligação do worker usa autocommit: a transação explícita mantém
    # o bloqueio até ao fim do bloco.
    with connect() as other, other.transaction():
        other.execute(
            "SELECT 1 FROM capture_file_deletions "
            "WHERE deletion_id = %s FOR UPDATE",
            (task_a,),
        )
        check(sweep([task_a, task_b]) is True, "Passagem sem trabalho")
        row_a = task_row(connection, task_a)
        check(row_a["status"] == "pending" and row_a["attempt_count"] == 0
              and first.exists(), "Tarefa bloqueada foi processada")
        check(task_row(connection, task_b)["status"] == "completed",
              "Tarefa livre não concluída")
    check(sweep([task_a]) is True
          and task_row(connection, task_a)["status"] == "completed",
          "Tarefa libertada não concluída")
    print("7. Bloqueio concorrente: OK — tarefa bloqueada ignorada, "
          "concluída após libertação")

    # 8. Atraso zero: uma tentativa por passagem
    zero = CleanupPolicy(max_attempts=5, retry_delay_seconds=0)
    path = locked / "zero.pcap"
    path.write_bytes(b"pcap")
    task = fixture.task(path)
    locked.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        sweep_pending(connection, zero, root=root, deletion_ids=[task],
                      batch_size=10)
        row = task_row(connection, task)
    finally:
        locked.chmod(stat.S_IRWXU)
    check(row["status"] == "pending" and row["attempt_count"] == 1,
          f"Tarefa repetida na mesma passagem: {row}")
    sweep_pending(connection, zero, root=root, deletion_ids=[task])
    check(task_row(connection, task)["status"] == "completed",
          "Tarefa não concluída na passagem seguinte")
    print("8. Atraso zero: OK — uma única tentativa por passagem")


def validate_endpoint(connection, fixture):
    capture_root = get_capture_directory()
    locked = Path(tempfile.mkdtemp(prefix="validacao-limpeza-",
                                   dir=capture_root))
    path = locked / "endpoint.pcap"
    path.write_bytes(b"pcap")
    capture_id = fixture.capture(path)

    try:
        locked.chmod(stat.S_IRUSR | stat.S_IXUSR)
        response = Response()
        result = api.delete_capture(capture_id, response)
        deletion_id = result["deletion_id"]
        fixture.deletion_ids.append(deletion_id)
        row = task_row(connection, deletion_id)
        check(response.status_code == 202
              and result["file_cleanup_status"] == "pending"
              and result["database_deleted"] is True,
              f"Resposta do DELETE inesperada: {response.status_code} {result}")
        check(row["status"] == "pending" and row["attempt_count"] == 1
              and path.exists(),
              f"Tarefa após DELETE inesperada: {row}")
        check(worker.process_cleanup_once() is False,
              "Worker repetiu antes do prazo")
    finally:
        locked.chmod(stat.S_IRWXU)

    time.sleep(1.2)
    try:
        check(worker.process_cleanup_once() is True,
              "Worker não repetiu a limpeza")
        row = task_row(connection, deletion_id)
        check(row["status"] == "completed" and row["attempt_count"] == 2
              and not path.exists(),
              f"Worker não concluiu a limpeza: {row}")
    finally:
        path.unlink(missing_ok=True)
        locked.rmdir()
    print("9. DELETE real: OK — 202 pending com ficheiro bloqueado; "
          "worker concluiu na tentativa 2 após o atraso")


def run():
    with connect() as connection:
        preconditions(connection)
        fixture = Fixture(connection)
        try:
            with tempfile.TemporaryDirectory(
                prefix="ot-v2-limpeza-"
            ) as directory:
                validate(connection, fixture, Path(directory).resolve())
            validate_endpoint(connection, fixture)
        finally:
            fixture.cleanup()
        print(f"Registos temporários removidos: {len(fixture.deletion_ids)} "
              f"tarefas, {len(fixture.capture_ids)} capturas.")
    print("Validação da limpeza automática de ficheiros concluída.")
    print("Prazos do cenário 4 injetados por SQL; restantes atrasos reais (1 s).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validar a limpeza automática de ficheiros."
    )
    parser.add_argument("--confirm-exclusive", action="store_true")
    args = parser.parse_args()
    if not args.confirm_exclusive:
        parser.error("Parar API/workers e indicar --confirm-exclusive")
    try:
        run()
    except ValidationError as exc:
        print(f"FALHOU: {exc}", file=sys.stderr)
        sys.exit(1)
