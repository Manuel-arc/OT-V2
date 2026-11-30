import argparse
import ast
import inspect
import textwrap
from unittest.mock import patch

from backend import worker
from backend.worker_scheduler import WorkerPassFailed, WorkerScheduler


class ExpectedFailure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def forbidden(*args, **kwargs):
    raise AssertionError("O teste de coordenação tentou aceder à pipeline real")


class FakeConnection:
    """Não tem servidor nem permite qualquer operação SQL."""

    def __init__(self, events):
        self.events = events
        self.closed = True

    def __enter__(self):
        check(self.closed, "Contexto da ligação fictícia reutilizado")
        self.closed = False
        self.events.append("open")
        return self

    def __exit__(self, exc_type, exc, traceback):
        self.events.append("close")
        self.closed = True
        return False

    execute = forbidden
    cursor = forbidden
    transaction = forbidden


def validate():
    # Verificação limitada à estrutura Python: não prova todos os caminhos
    # da ingestão, mas deteta a chamada imediata que estamos a remover.
    source = textwrap.dedent(inspect.getsource(worker.process_ingestion_job))
    tree = ast.parse(source)
    direct_calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    check("run_modbus_analysis" not in direct_calls,
          "A ingestão ainda chama imediatamente run_modbus_analysis()")
    check("process_module_queue" not in direct_calls,
          "A ingestão ainda contém um consumidor de módulos embutido")
    print("Estrutura da ingestão: OK — chamada imediata Modbus removida")

    def run_case(name, scheduler, *, ingestion_result=False,
                 module_result=False, cleanup_result=False, expected_order,
                 expected_return=None, expected_errors=(), did_work=False):
        events = []
        connections = []

        def fake_connect():
            connection = FakeConnection(events)
            connections.append(connection)
            return connection

        def ingest_one():
            check(all(connection.closed for connection in connections),
                  "A ingestão começou com a ligação de módulos ainda aberta")
            events.append("ingestion")
            if isinstance(ingestion_result, BaseException):
                raise ingestion_result
            return ingestion_result

        def consume_modules(connection, *, analysis_ids=None):
            check(analysis_ids is None,
                  "A chamada global recebeu uma restrição inesperada")
            check(connection in connections and not connection.closed,
                  "O consumidor não recebeu a sua ligação independente")
            events.append("modules")
            if isinstance(module_result, BaseException):
                raise module_result
            return module_result

        def sweep(connection, policy, *, batch_size, **kwargs):
            check(not kwargs,
                  "A limpeza global recebeu uma restrição inesperada")
            check(connection in connections and not connection.closed,
                  "A limpeza não recebeu a sua ligação independente")
            check(policy is worker.CAPTURE_CLEANUP_POLICY
                  and batch_size == worker.CAPTURE_CLEANUP_BATCH_SIZE,
                  "A limpeza não recebeu a configuração do worker")
            events.append("cleanup")
            if isinstance(cleanup_result, BaseException):
                raise cleanup_result
            return cleanup_result

        # O main(), process_modules_once() e process_cleanup_once() reais
        # são exercitados.
        # Apenas os executores/IO são substituídos; não há SQL nem fixtures.
        with patch.object(worker, "WORKER_SCHEDULER", scheduler), \
             patch.object(worker, "connect", fake_connect), \
             patch.object(worker, "process_ingestion_job", ingest_one), \
             patch.object(worker, "process_module_queue", consume_modules), \
             patch.object(worker, "sweep_pending", sweep), \
             patch.object(worker, "run_modbus_analysis", forbidden), \
             patch.object(worker, "claim_job", forbidden), \
             patch.object(worker, "extract", forbidden), \
             patch.object(worker, "ingest", forbidden), \
             patch("backend.worker_scheduler.logger.exception"):
            try:
                result = worker.main()
            except WorkerPassFailed as exc:
                check(bool(expected_errors), f"{name}: falha inesperada")
                actual = tuple((queue, type(error)) for queue, error in exc.failures)
                check(actual == expected_errors,
                      f"{name}: falhas agregadas incorretas: {actual}")
                check(exc.did_work is did_work,
                      f"{name}: progresso da passagem incorreto")
                check(exc.__cause__ is exc.failures[0][1],
                      f"{name}: causa original não preservada")
            else:
                check(not expected_errors, f"{name}: a falha foi ocultada")
                check(result is expected_return,
                      f"{name}: retorno incorreto: {result!r}")

        observed_order = [event for event in events if event in ("modules", "ingestion")]
        check(observed_order == list(expected_order),
              f"{name}: ordem incorreta: {events}")
        # Uma ligação para os módulos e outra, independente, para a limpeza.
        check(len(connections) == 2
              and all(connection.closed for connection in connections),
              f"{name}: ligações fictícias não foram fechadas")
        module_index = events.index("modules")
        check(events[module_index - 1] == "open"
              and events[module_index + 1] == "close",
              f"{name}: contexto de módulos incorreto: {events}")
        check(events[-3:] == ["open", "cleanup", "close"],
              f"{name}: limpeza não foi a última fila: {events}")
        print(f"{name}: OK")

    scheduler = WorkerScheduler()
    run_case("Filas vazias, módulos primeiro", scheduler,
             expected_order=("modules", "ingestion"), expected_return=False)
    run_case("Filas vazias, prioridade alternada", scheduler,
             expected_order=("ingestion", "modules"), expected_return=False)

    run_case("Só módulos, sem nova ingestão", WorkerScheduler(),
             module_result=True, expected_order=("modules", "ingestion"),
             expected_return=True)
    run_case("Só ingestão", WorkerScheduler(module_first=False),
             ingestion_result=True, expected_order=("ingestion", "modules"),
             expected_return=True)

    scheduler = WorkerScheduler()
    for index in range(4):
        order = ("modules", "ingestion") if index % 2 == 0 else ("ingestion", "modules")
        run_case(f"Duas filas ocupadas, passagem {index + 1}", scheduler,
                 ingestion_result=True, module_result=True,
                 expected_order=order, expected_return=True)

    scheduler = WorkerScheduler()
    run_case("Módulo falha, ingestão ainda é tentada", scheduler,
             ingestion_result=True, module_result=ExpectedFailure("module"),
             expected_order=("modules", "ingestion"),
             expected_errors=(("modules", ExpectedFailure),), did_work=True)
    run_case("Prioridade alterna também depois de falha", scheduler,
             ingestion_result=True, module_result=True,
             expected_order=("ingestion", "modules"), expected_return=True)

    run_case("Ingestão falha, módulos ainda são tentados",
             WorkerScheduler(module_first=False),
             ingestion_result=ExpectedFailure("ingestion"), module_result=True,
             expected_order=("ingestion", "modules"),
             expected_errors=(("ingestion", ExpectedFailure),), did_work=True)

    run_case("Duas falhas agregadas, sem ocultar nenhuma", WorkerScheduler(),
             ingestion_result=ExpectedFailure("ingestion"),
             module_result=ExpectedFailure("module"),
             expected_order=("modules", "ingestion"),
             expected_errors=(("modules", ExpectedFailure),
                              ("ingestion", ExpectedFailure)))

    run_case("Retorno inválido rejeitado, outra fila preservada", WorkerScheduler(),
             ingestion_result=True, module_result=None,
             expected_order=("modules", "ingestion"),
             expected_errors=(("modules", TypeError),), did_work=True)

    run_case("Só limpeza de ficheiros", WorkerScheduler(),
             cleanup_result=True, expected_order=("modules", "ingestion"),
             expected_return=True)

    run_case("Limpeza falha depois das filas principais", WorkerScheduler(),
             ingestion_result=True, cleanup_result=ExpectedFailure("cleanup"),
             expected_order=("modules", "ingestion"),
             expected_errors=(("cleanup", ExpectedFailure),), did_work=True)

    run_case("Módulo falha, limpeza ainda é tentada", WorkerScheduler(),
             module_result=ExpectedFailure("module"), cleanup_result=True,
             expected_order=("modules", "ingestion"),
             expected_errors=(("modules", ExpectedFailure),), did_work=True)

    # Uma interrupção do operador não deve iniciar trabalho adicional.
    calls = []
    def interrupt():
        calls.append("modules")
        raise KeyboardInterrupt()
    try:
        WorkerScheduler().run_once(
            consume_modules=interrupt,
            ingest_one=lambda: calls.append("ingestion") or True,
        )
    except KeyboardInterrupt:
        check(calls == ["modules"], "Foi iniciado trabalho depois da interrupção")
    else:
        raise RuntimeError("KeyboardInterrupt foi ocultado")
    print("Interrupção do operador: OK — sem iniciar mais trabalho")

    print("Validação da coordenação global do worker concluída.")
    print("Sem acesso PostgreSQL, TShark ou alterações de dados.")
    print("Cálculo real, concorrência e interrupção de processos continuam por validar.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Validar a coordenação do worker sem aceder à base de dados."
    )
    parser.parse_args()
    validate()
