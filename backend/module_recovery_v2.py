class ModuleRecoveryCursor:
    """Posição de varrimento de um consumidor, em memória e sem reserva.

    Não partilhar entre threads. O âmbito é reiniciado quando muda a seleção.
    Reiniciar o processo também reinicia a posição. Não contém tokens/leases.
    """

    def __init__(self):
        self.after_key = None
        self._scope = None

    def prepare(self, analysis_ids, module_names):
        scope = (
            None if analysis_ids is None
            else tuple(sorted({str(value) for value in analysis_ids})),
            None if module_names is None
            else tuple(sorted(set(module_names))),
        )
        if scope != self._scope:
            self.after_key = None
            self._scope = scope
        return self.after_key

    def advance(self, analysis_id, module_name):
        self.after_key = (analysis_id, module_name)


def recover_expired_modules(
    connection,
    *,
    max_attempts=3,
    retry_delay_seconds=5,
    batch_size=20,
    analysis_ids=None,
    module_names=None,
    scan_cursor=None,
):
    """Recuperar módulos expirados respeitando o advisory lock do runner.

    Sem scan_cursor: mantém a seleção anterior pelos mais antigos.
    Com ModuleRecoveryCursor persistente: roda por (analysis_id, module_name),
    examinando no máximo batch_size candidatos por chamada, incluindo os que
    têm locks ocupados. Não é FIFO nem garante progresso após reinícios
    repetidos, indisponibilidade da base ou tarefas com duração ilimitada.

    A seleção não bloqueia linhas. Ordem mantida: advisory lock transacional,
    revalidação com FOR UPDATE SKIP LOCKED e só depois UPDATE.
    Usar autocommit=True no consumidor, sem transação externa aberta.
    """
    if max_attempts < 1:
        raise ValueError("max_attempts deve ser pelo menos 1")
    if retry_delay_seconds < 0:
        raise ValueError("O atraso não pode ser negativo")
    if not 1 <= batch_size <= 1000:
        raise ValueError("batch_size deve estar entre 1 e 1000")
    if scan_cursor is not None and not isinstance(scan_cursor, ModuleRecoveryCursor):
        raise TypeError("scan_cursor deve ser ModuleRecoveryCursor ou None")

    if analysis_ids is not None:
        analysis_ids = list(analysis_ids)
        if not analysis_ids:
            return []
    if module_names is not None:
        module_names = list(module_names)
        if not module_names:
            return []

    conditions = [
        "m.status = 'processing'",
        "m.lease_expires_at IS NOT NULL",
        "m.lease_expires_at <= clock_timestamp()",
        "m.execution_cycle_id IS NOT NULL",
        "a.status = 'completed'",
    ]
    parameters = []
    if analysis_ids is not None:
        conditions.append("m.analysis_id = ANY(%s::uuid[])")
        parameters.append(analysis_ids)
    if module_names is not None:
        conditions.append("m.module_name = ANY(%s::text[])")
        parameters.append(module_names)

    after = None if scan_cursor is None else scan_cursor.prepare(analysis_ids, module_names)
    segments = (">", "<=") if after is not None else (None,)
    candidates = []
    for comparison in segments:
        remaining = batch_size - len(candidates)
        if remaining == 0:
            break
        segment_conditions = list(conditions)
        segment_parameters = list(parameters)
        if comparison is not None:
            # comparison é uma constante interna, nunca input do utilizador.
            segment_conditions.append(
                f"(m.analysis_id, m.module_name) {comparison} (%s::uuid, %s::text)"
            )
            segment_parameters.extend(after)
        segment_parameters.append(remaining)
        order = (
            "m.lease_expires_at, m.analysis_id, m.module_name"
            if scan_cursor is None else "m.analysis_id, m.module_name"
        )
        candidates.extend(connection.execute(
            f"""
            SELECT m.analysis_id, m.module_name
            FROM analysis_modules m
            JOIN analyses a ON a.analysis_id = m.analysis_id
            WHERE {" AND ".join(segment_conditions)}
            ORDER BY {order}
            LIMIT %s
            """,
            segment_parameters,
        ).fetchall())

    recovered = []
    for candidate in candidates:
        analysis_id = candidate["analysis_id"]
        module_name = candidate["module_name"]
        if scan_cursor is not None:
            # Avançar também se o lock ou a linha já não estiverem disponíveis.
            scan_cursor.advance(analysis_id, module_name)

        with connection.transaction():
            acquired = connection.execute(
                """SELECT pg_try_advisory_xact_lock(
                       hashtextextended(%s, 0)
                   ) AS acquired""",
                (f"{analysis_id}:{module_name}",),
            ).fetchone()["acquired"]
            if not acquired:
                continue

            module = connection.execute(
                """
                SELECT m.attempt_count, m.cycle_attempt_count, m.execution_cycle_id
                FROM analysis_modules m
                WHERE m.analysis_id = %s
                  AND m.module_name = %s
                  AND m.status = 'processing'
                  AND m.lease_expires_at IS NOT NULL
                  AND m.lease_expires_at <= clock_timestamp()
                  AND m.execution_cycle_id IS NOT NULL
                  AND EXISTS (
                      SELECT 1 FROM analyses a
                      WHERE a.analysis_id = m.analysis_id AND a.status = 'completed'
                  )
                FOR UPDATE OF m SKIP LOCKED
                """,
                (analysis_id, module_name),
            ).fetchone()
            if module is None:
                continue

            exhausted = module["cycle_attempt_count"] >= max_attempts
            result = connection.execute(
                """
                UPDATE analysis_modules
                SET status = %s,
                    next_attempt_at = CASE WHEN %s THEN NULL
                        ELSE clock_timestamp() + make_interval(secs => %s) END,
                    error_summary = %s,
                    completed_at = NULL,
                    run_token = NULL,
                    worker_id = NULL,
                    heartbeat_at = NULL,
                    lease_expires_at = NULL
                WHERE analysis_id = %s AND module_name = %s
                RETURNING analysis_id, module_name, status, module_version,
                          attempt_count, execution_cycle_id, cycle_attempt_count,
                          next_attempt_at
                """,
                (
                    "failed" if exhausted else "queued",
                    exhausted,
                    retry_delay_seconds,
                    ("Reserva do módulo expirada; limite de tentativas atingido"
                     if exhausted else
                     "Reserva do módulo expirada; nova execução agendada"),
                    analysis_id,
                    module_name,
                ),
            ).fetchone()
            recovered.append(result)

    return recovered
