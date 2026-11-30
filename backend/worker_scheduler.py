import logging


logger = logging.getLogger("ot-v2-worker")


class WorkerPassFailed(RuntimeError):
    """Uma ou mais filas falharam, depois de tentar todas nesta passagem."""

    def __init__(self, failures, *, did_work):
        self.failures = tuple(failures)
        self.did_work = did_work
        description = "; ".join(
            f"{queue_name}: {type(exc).__name__}"
            for queue_name, exc in self.failures
        )
        super().__init__(f"Falha na passagem do worker: {description}")


class WorkerScheduler:
    """Coordenar as filas sequencialmente, sem reservar trabalhos aqui.

    Cada passagem chama cada processador no máximo uma vez. A prioridade
    inicial é dos módulos e alterna em cada passagem, mesmo após falhas.
    Cada processador deve devolver estritamente True ou False.

    cleanup_files (opcional): limpeza de ficheiros de capturas eliminadas.
    Prioridade mais baixa: corre sempre depois das duas filas principais.

    Exception: registar, tentar as restantes filas e só depois propagar
    uma WorkerPassFailed. O ciclo contínuo existente aplica o atraso de erro.
    KeyboardInterrupt/SystemExit: não intercetar nem iniciar mais trabalho.

    A instância destina-se a um único ciclo de execução, não a chamadas
    concorrentes em várias threads. Não fornece limites de duração nem
    substitui a reserva atómica, leases ou advisory locks dos executores.
    """

    def __init__(self, *, module_first=True):
        if type(module_first) is not bool:
            raise ValueError("module_first deve ser booleano")
        self._module_first = module_first

    def run_once(self, *, ingest_one, consume_modules, cleanup_files=None):
        processors = (
            (("modules", consume_modules), ("ingestion", ingest_one))
            if self._module_first
            else (("ingestion", ingest_one), ("modules", consume_modules))
        )
        self._module_first = not self._module_first

        if cleanup_files is not None:
            processors = processors + (("cleanup", cleanup_files),)

        did_work = False
        failures = []

        for queue_name, processor in processors:
            try:
                result = processor()
                if result is not True and result is not False:
                    raise TypeError(
                        f"O processador {queue_name} deve devolver True ou False"
                    )
                did_work = did_work or result
            except Exception as exc:
                failures.append((queue_name, exc))
                logger.exception(
                    "Falha na fila %s. As restantes filas desta passagem "
                    "continuam independentes, se ainda não foram tentadas.",
                    queue_name,
                )

        if failures:
            # Só propagar depois de tentar todas as filas. A ingestão ou
            # os módulos já confirmados não são revertidos pelo coordenador.
            raise WorkerPassFailed(failures, did_work=did_work) from failures[0][1]

        return did_work
