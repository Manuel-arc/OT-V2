import logging
import time

from .module_recovery import ModuleRecoveryCursor, recover_expired_modules


logger = logging.getLogger("ot-v2-worker")


class ModuleQueueConsumer:
    """Recuperar Modbus e consumir, no máximo, uma execução por passagem.

    A seleção não reserva nem bloqueia linhas. O runner continua responsável
    pelo advisory lock, reserva atómica, token, heartbeat e publicação.
    Este consumidor não executa TShark nem chama a ingestão.
    """

    def __init__(
        self,
        *,
        module_version,
        max_cycle_attempts=3,
        retry_delay_seconds=5,
        candidate_batch_size=20,
        recovery_batch_size=20,
    ):
        if not module_version:
            raise ValueError("module_version não pode ser vazia")
        if max_cycle_attempts < 1:
            raise ValueError("max_cycle_attempts deve ser pelo menos 1")
        if retry_delay_seconds < 0:
            raise ValueError("retry_delay_seconds não pode ser negativo")
        for value in (candidate_batch_size, recovery_batch_size):
            if not 1 <= value <= 1000:
                raise ValueError("O tamanho do lote deve estar entre 1 e 1000")

        self.module_version = module_version
        self.max_cycle_attempts = max_cycle_attempts
        self.retry_delay_seconds = retry_delay_seconds
        self.candidate_batch_size = candidate_batch_size
        self.recovery_batch_size = recovery_batch_size
        self._after_analysis_id = None
        self._recovery_cursor = ModuleRecoveryCursor()
        self._diagnostic_scope = None
        self._next_diagnostic_at = 0.0

    def _candidates(self, connection, analysis_ids):
        # Rotação por UUID, não FIFO: evita voltar sempre aos primeiros
        # candidatos quando o runner não consegue obter os seus locks.
        after = self._after_analysis_id
        selected = []
        segments = (">", "<=") if after is not None else (None,)

        for comparison in segments:
            remaining = self.candidate_batch_size - len(selected)
            if remaining == 0:
                break

            conditions = [
                "a.status = 'completed'",
                "m.module_name = 'modbus'",
                "m.module_version = %s",
                "m.status = 'queued'",
                "m.execution_cycle_id IS NOT NULL",
                "m.cycle_attempt_count < %s",
                "(m.next_attempt_at IS NULL "
                "OR m.next_attempt_at <= clock_timestamp())",
            ]
            parameters = [self.module_version, self.max_cycle_attempts]

            if analysis_ids is not None:
                conditions.append("m.analysis_id = ANY(%s::uuid[])")
                parameters.append(list(analysis_ids))

            if comparison is not None:
                # comparison é uma constante interna, nunca input SQL.
                conditions.append(f"m.analysis_id {comparison} %s")
                parameters.append(after)

            parameters.append(remaining)
            selected.extend(connection.execute(
                f"""
                SELECT m.analysis_id
                FROM analysis_modules m
                JOIN analyses a ON a.analysis_id = m.analysis_id
                WHERE {" AND ".join(conditions)}
                ORDER BY m.analysis_id
                LIMIT %s
                """,
                parameters,
            ).fetchall())

        return selected

    def _report_unhandled(self, connection, analysis_ids):
        scope = (
            None if analysis_ids is None
            else tuple(sorted(str(value) for value in analysis_ids))
        )
        now = time.monotonic()
        if scope == self._diagnostic_scope and now < self._next_diagnostic_at:
            return

        parameters = [self.module_version, self.max_cycle_attempts]
        selection = ""
        if analysis_ids is not None:
            selection = "AND m.analysis_id = ANY(%s::uuid[])"
            parameters.append(list(analysis_ids))

        rows = connection.execute(
            f"""
            WITH classified AS (
                SELECT CASE
                    WHEN m.module_name <> 'modbus'
                        THEN 'tipo_desconhecido'
                    WHEN m.module_version IS DISTINCT FROM %s
                        THEN 'versao_incompativel'
                    WHEN m.execution_cycle_id IS NULL
                        THEN 'sem_ciclo'
                    WHEN m.status = 'queued'
                         AND m.cycle_attempt_count >= %s
                        THEN 'limite_do_ciclo_na_fila'
                    ELSE NULL
                END AS reason
                FROM analysis_modules m
                JOIN analyses a ON a.analysis_id = m.analysis_id
                WHERE a.status = 'completed'
                  AND m.status IN ('queued', 'processing')
                  {selection}
            )
            SELECT reason, COUNT(*) AS module_count
            FROM classified
            WHERE reason IS NOT NULL
            GROUP BY reason
            ORDER BY reason
            """,
            parameters,
        ).fetchall()

        for row in rows:
            logger.warning(
                "Fila de módulos: %s registo(s) não executável(eis): %s. "
                "Sem alteração automática de tipo, versão ou ciclo.",
                row["module_count"], row["reason"],
            )

        self._diagnostic_scope = scope
        self._next_diagnostic_at = now + 60.0

    def run_once(self, connection, *, execute_modbus, analysis_ids=None):
        """Devolver True se recuperou registos ou concluiu uma execução.

        Exceções da tarefa ou da base de dados são propagadas. O
        coordenador global isola-as das ingestões e aplica o seu backoff.
        analysis_ids=None é global; [] não faz qualquer trabalho.
        Usar uma ligação dedicada com autocommit=True e sem transação aberta.
        """
        if not connection.autocommit:
            raise ValueError("O consumidor exige uma ligação autocommit")
        if connection.info.transaction_status != 0:
            raise ValueError("O consumidor exige uma ligação sem transação aberta")
        if analysis_ids is not None:
            analysis_ids = list(analysis_ids)
            if not analysis_ids:
                return False

        recovered = recover_expired_modules(
            connection,
            max_attempts=self.max_cycle_attempts,
            retry_delay_seconds=self.retry_delay_seconds,
            batch_size=self.recovery_batch_size,
            analysis_ids=analysis_ids,
            module_names=["modbus"],
            scan_cursor=self._recovery_cursor,
        )

        for row in recovered:
            logger.warning(
                "Módulo recuperado: análise %s; estado %s; ciclo %s; "
                "tentativa de ciclo %s; histórico %s.",
                row["analysis_id"], row["status"],
                row["execution_cycle_id"], row["cycle_attempt_count"],
                row["attempt_count"],
            )

        self._report_unhandled(connection, analysis_ids)

        for candidate in self._candidates(connection, analysis_ids):
            self._after_analysis_id = candidate["analysis_id"]
            result = execute_modbus(candidate["analysis_id"])
            if result is True:
                return True
            if result is not False:
                raise TypeError("O executor de módulos deve devolver True ou False")

        return bool(recovered)
