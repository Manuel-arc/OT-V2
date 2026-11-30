def recover_expired_analyses(
    connection,
    *,
    max_attempts=3,
    retry_delay_seconds=5,
    batch_size=20,
    analysis_ids=None,
):
    """
    Recuperar reservas expiradas da extração/ingestão.

    analysis_ids:
        None -> procurar globalmente.
        Lista de UUIDs -> restringir a recuperação à seleção.

    Não recupera módulos nem registos antigos sem lease.
    """

    if max_attempts < 1:
        raise ValueError("max_attempts deve ser pelo menos 1")

    if retry_delay_seconds < 0:
        raise ValueError("O atraso não pode ser negativo")

    if not 1 <= batch_size <= 1000:
        raise ValueError("batch_size deve estar entre 1 e 1000")

    if analysis_ids is not None and not analysis_ids:
        return []

    selection_sql = ""
    parameters = []

    if analysis_ids is not None:
        selection_sql = (
            "AND analysis_id = ANY(%s::uuid[])"
        )
        parameters.append(list(analysis_ids))

    parameters.extend([
        batch_size,
        max_attempts,
        max_attempts,
        retry_delay_seconds,
        max_attempts,
    ])

    with connection.transaction():
        rows = connection.execute(
            f"""
            WITH expired AS (
                SELECT analysis_id
                FROM analyses

                WHERE status = 'processing'
                  AND lease_expires_at IS NOT NULL
                  AND lease_expires_at <= clock_timestamp()

                  {selection_sql}

                ORDER BY lease_expires_at, analysis_id

                LIMIT %s

                FOR UPDATE SKIP LOCKED
            )
            UPDATE analyses AS a

            SET status = CASE
                    WHEN a.attempt_count >= %s THEN 'failed'
                    ELSE 'queued'
                END,

                next_attempt_at = CASE
                    WHEN a.attempt_count >= %s THEN NULL
                    ELSE
                        clock_timestamp()
                        + make_interval(secs => %s)
                END,

                error_summary = CASE
                    WHEN a.attempt_count >= %s THEN
                        'Reserva expirada; limite de tentativas atingido'
                    ELSE
                        'Reserva expirada; ingestão novamente na fila'
                END,

                -- Invalidar imediatamente a execução anterior.
                run_token = NULL,
                worker_id = NULL,
                heartbeat_at = NULL,
                lease_expires_at = NULL,
                completed_at = NULL

            FROM expired

            WHERE a.analysis_id = expired.analysis_id

            RETURNING
                a.analysis_id,
                a.status,
                a.attempt_count,
                a.next_attempt_at
            """,
            parameters,
        ).fetchall()

    return rows
