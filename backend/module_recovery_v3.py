def recover_expired_modules(
    connection,
    *,
    max_attempts=3,
    retry_delay_seconds=5,
    batch_size=20,
    analysis_ids=None,
    module_names=None,
):
    """
    Recuperar módulos com reserva expirada.

    Respeita o mesmo advisory lock utilizado por run_module().

    Ainda não executa os módulos recuperados.
    """

    if max_attempts < 1:
        raise ValueError("max_attempts deve ser pelo menos 1")

    if retry_delay_seconds < 0:
        raise ValueError("O atraso não pode ser negativo")

    if not 1 <= batch_size <= 1000:
        raise ValueError("batch_size deve estar entre 1 e 1000")

    if analysis_ids is not None and not analysis_ids:
        return []

    if module_names is not None and not module_names:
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
        conditions.append(
            "m.analysis_id = ANY(%s::uuid[])"
        )
        parameters.append(list(analysis_ids))

    if module_names is not None:
        conditions.append(
            "m.module_name = ANY(%s::text[])"
        )
        parameters.append(list(module_names))

    parameters.append(batch_size)

    # Primeiro identificar candidatos, sem bloquear as linhas.
    # Cada candidato será novamente validado na sua transação.
    candidates = connection.execute(
        f"""
        SELECT m.analysis_id, m.module_name

        FROM analysis_modules m

        JOIN analyses a
          ON a.analysis_id = m.analysis_id

        WHERE {" AND ".join(conditions)}

        ORDER BY
            m.lease_expires_at,
            m.analysis_id,
            m.module_name

        LIMIT %s
        """,
        parameters,
    ).fetchall()

    recovered = []

    for candidate in candidates:
        analysis_id = candidate["analysis_id"]
        module_name = candidate["module_name"]

        with connection.transaction():
            # Mesma chave utilizada pelo gestor dos módulos.
            # Bloqueio transacional: libertado ao terminar
            # esta transação, mesmo nos caminhos com continue.
            acquired = connection.execute(
                """
                SELECT pg_try_advisory_xact_lock(
                    hashtextextended(%s, 0)
                ) AS acquired
                """,
                (f"{analysis_id}:{module_name}",),
            ).fetchone()["acquired"]

            if not acquired:
                continue

            # Revalidar depois de obter o advisory lock.
            module = connection.execute(
                """
                SELECT
                    m.attempt_count,
                    m.cycle_attempt_count,
                    m.execution_cycle_id

                FROM analysis_modules m

                WHERE m.analysis_id = %s
                  AND m.module_name = %s
                  AND m.status = 'processing'
                  AND m.lease_expires_at IS NOT NULL
                  AND m.lease_expires_at <= clock_timestamp()
                  AND m.execution_cycle_id IS NOT NULL

                  AND EXISTS (
                      SELECT 1
                      FROM analyses a
                      WHERE a.analysis_id = m.analysis_id
                        AND a.status = 'completed'
                  )

                FOR UPDATE OF m SKIP LOCKED
                """,
                (analysis_id, module_name),
            ).fetchone()

            if module is None:
                continue

            exhausted = (
                module["cycle_attempt_count"] >= max_attempts
            )

            result = connection.execute(
                """
                UPDATE analysis_modules
                SET status = %s,

                    next_attempt_at = CASE
                        WHEN %s THEN NULL
                        ELSE
                            clock_timestamp()
                            + make_interval(secs => %s)
                    END,

                    error_summary = %s,
                    completed_at = NULL,

                    run_token = NULL,
                    worker_id = NULL,
                    heartbeat_at = NULL,
                    lease_expires_at = NULL

                WHERE analysis_id = %s
                  AND module_name = %s

                RETURNING
                    analysis_id,
                    module_name,
                    status,
                    module_version,
                    attempt_count,
                    execution_cycle_id,
                    cycle_attempt_count,
                    next_attempt_at
                """,
                (
                    "failed" if exhausted else "queued",
                    exhausted,
                    retry_delay_seconds,
                    (
                        "Reserva do módulo expirada; "
                        "limite de tentativas atingido"
                        if exhausted
                        else
                        "Reserva do módulo expirada; "
                        "nova execução agendada"
                    ),
                    analysis_id,
                    module_name,
                ),
            ).fetchone()

            recovered.append(result)

    return recovered
