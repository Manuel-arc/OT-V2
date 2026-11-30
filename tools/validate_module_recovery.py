import argparse
from uuid import UUID, uuid4

from backend.module_recovery import recover_expired_modules
from backend.worker import connect


MAX_ATTEMPTS = 3
RETRY_DELAY_SECONDS = 30


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def module_states(connection, analysis_id):
    """Ler os campos persistidos, sem valores calculados pelo relógio."""
    rows = connection.execute(
        """
        SELECT *
        FROM analysis_modules
        WHERE analysis_id = %s
        ORDER BY module_name
        """,
        (analysis_id,),
    ).fetchall()

    return {row["module_name"]: dict(row) for row in rows}


def analysis_state(connection, analysis_id):
    """Comparar a ingestão e as contagens dos dados temporários."""
    row = connection.execute(
        """
        SELECT
            a.*,
            (
                SELECT COUNT(*)
                FROM packet_summaries p
                WHERE p.analysis_id = a.analysis_id
            ) AS validation_summary_count,
            (
                SELECT COUNT(*)
                FROM packet_details d
                WHERE d.analysis_id = a.analysis_id
            ) AS validation_detail_count
        FROM analyses a
        WHERE a.analysis_id = %s
        """,
        (analysis_id,),
    ).fetchone()

    check(row is not None, "A análise temporária desapareceu")
    return dict(row)


def check_unchanged(before, after, label):
    changed = sorted(
        key
        for key in set(before) | set(after)
        if key not in before
        or key not in after
        or before[key] != after[key]
    )
    check(
        not changed,
        f"{label}: campos alterados indevidamente: {', '.join(changed)}",
    )


def check_recovered(connection, before, after, *, exhausted):
    label = f"Módulo {before['module_name']}"

    changed_fields = {
        "status",
        "next_attempt_at",
        "error_summary",
        "completed_at",
        "run_token",
        "worker_id",
        "heartbeat_at",
        "lease_expires_at",
    }

    # Tudo o que a recuperação não deve modificar é comparado
    # com o estado original, incluindo o UUID exato do ciclo.
    check_unchanged(
        {key: value for key, value in before.items()
         if key not in changed_fields},
        {key: value for key, value in after.items()
         if key not in changed_fields},
        label,
    )

    check(
        after["status"] == ("failed" if exhausted else "queued"),
        f"{label}: estado de recuperação incorreto",
    )

    for field in (
        "completed_at",
        "run_token",
        "worker_id",
        "heartbeat_at",
        "lease_expires_at",
    ):
        check(after[field] is None, f"{label}: {field} não foi limpo")

    check(
        isinstance(after["error_summary"], str)
        and bool(after["error_summary"].strip()),
        f"{label}: diagnóstico de recuperação ausente",
    )

    if exhausted:
        check(
            after["next_attempt_at"] is None,
            f"{label}: limite atingido com nova tentativa agendada",
        )
    else:
        check(
            after["next_attempt_at"] is not None,
            f"{label}: nova tentativa sem agendamento",
        )
        timing = connection.execute(
            """
            SELECT next_attempt_at > clock_timestamp() AS in_future
            FROM analysis_modules
            WHERE analysis_id = %s
              AND module_name = %s
            """,
            (after["analysis_id"], after["module_name"]),
        ).fetchone()
        check(
            timing is not None and timing["in_future"] is True,
            f"{label}: atraso de repetição não aplicado",
        )


def validate(source_analysis_id):
    test_analysis_id = uuid4()
    created = False
    held_lock = False

    cases = {
        "expired_retry": (1, -60),
        "expired_limit": (3, -60),
        "active": (1, 300),
        "without_lease": (0, None),
        "expired_locked": (1, -60),
        "expired_without_cycle": (1, -60),
    }

    with connect() as connection, connect() as lock_connection:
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
            raise ValueError(
                "Análise de referência inexistente ou não concluída"
            )

        lock_name = f"{test_analysis_id}:expired_locked"

        def recover():
            # Nunca recuperar globalmente através deste validador.
            return recover_expired_modules(
                connection,
                max_attempts=MAX_ATTEMPTS,
                retry_delay_seconds=RETRY_DELAY_SECONDS,
                analysis_ids=[test_analysis_id],
            )

        try:
            connection.execute(
                """
                INSERT INTO analyses (
                    analysis_id, capture_id, status, completed_at
                )
                VALUES (%s, %s, 'completed', now())
                """,
                (test_analysis_id, source["capture_id"]),
            )
            created = True
            print(f"Análise temporária: {test_analysis_id}")

            for module_name, (attempts, seconds) in cases.items():
                connection.execute(
                    """
                    INSERT INTO analysis_modules (
                        analysis_id,
                        module_name,
                        module_version,
                        status,
                        started_at,
                        run_token,
                        worker_id,
                        attempt_count,
                        heartbeat_at,
                        lease_expires_at,
                        execution_cycle_id,
                        cycle_attempt_count
                    )
                    VALUES (
                        %s, %s, 'test-1', 'processing',
                        clock_timestamp(), %s,
                        'module-recovery-validation', %s,
                        clock_timestamp(),
                        CASE
                            WHEN %s::integer IS NULL THEN NULL
                            ELSE clock_timestamp()
                                + make_interval(secs => %s)
                        END,
                        %s, %s
                    )
                    """,
                    (
                        test_analysis_id,
                        module_name,
                        uuid4(),
                        20 if module_name == "expired_retry" else attempts,
                        seconds,
                        seconds,
                        None if module_name == "expired_without_cycle"
                        else uuid4(),
                        attempts,
                    ),
                )

            initial = module_states(connection, test_analysis_id)
            initial_analysis = analysis_state(connection, test_analysis_id)
            check(set(initial) == set(cases), "Fixtures incompletas")

            lock_connection.execute(
                """
                SELECT pg_advisory_lock(hashtextextended(%s, 0))
                """,
                (lock_name,),
            )
            held_lock = True

            recovered = recover()
            check(
                len(recovered) == 2
                and {row["module_name"] for row in recovered}
                == {"expired_retry", "expired_limit"}
                and all(row["analysis_id"] == test_analysis_id
                        for row in recovered),
                "Foram devolvidas recuperações inesperadas",
            )

            first = module_states(connection, test_analysis_id)
            check(set(first) == set(initial), "Módulos criados ou removidos")

            check_recovered(
                connection, initial["expired_retry"],
                first["expired_retry"], exhausted=False,
            )
            print("Lease expirada: OK — módulo novamente na fila")
            print("Histórico 20 e tentativa de ciclo 1: OK — preservados")

            check_recovered(
                connection, initial["expired_limit"],
                first["expired_limit"], exhausted=True,
            )
            print("Limite de tentativas: OK — failed sem novo agendamento")

            for name, label in (
                ("active", "Lease válida"),
                ("without_lease", "Registo sem lease"),
                ("expired_locked", "Advisory lock ocupado"),
                ("expired_without_cycle", "Registo sem ciclo"),
            ):
                check_unchanged(initial[name], first[name], label)
                print(f"{label}: OK — todos os campos preservados")

            print("UUIDs originais dos ciclos recuperados: OK — preservados")

            lock_connection.execute(
                """
                SELECT pg_advisory_unlock(hashtextextended(%s, 0))
                """,
                (lock_name,),
            )
            held_lock = False

            recovered_after_unlock = recover()
            check(
                len(recovered_after_unlock) == 1
                and recovered_after_unlock[0]["analysis_id"]
                == test_analysis_id
                and recovered_after_unlock[0]["module_name"]
                == "expired_locked",
                "Recuperação inesperada após libertar o bloqueio",
            )

            second = module_states(connection, test_analysis_id)
            check(set(second) == set(first), "Módulos criados ou removidos")
            check_recovered(
                connection, initial["expired_locked"],
                second["expired_locked"], exhausted=False,
            )

            for name in cases:
                if name != "expired_locked":
                    check_unchanged(
                        first[name], second[name],
                        f"Segunda passagem, módulo {name}",
                    )

            print("Bloqueio libertado: OK — recuperação com o mesmo ciclo")
            print("Restantes módulos: OK — preservados na segunda passagem")

            check(recover() == [], "A recuperação repetiu alterações")
            final = module_states(connection, test_analysis_id)
            check(set(final) == set(second), "Módulos criados ou removidos")
            for name in cases:
                check_unchanged(
                    second[name], final[name],
                    f"Repetição, módulo {name}",
                )
            print("Repetição da recuperação: OK — sem alterações")

            check_unchanged(
                initial_analysis,
                analysis_state(connection, test_analysis_id),
                "Ingestão da análise temporária",
            )
            print("Ingestão e contagens de resumos/detalhes: OK — preservadas")

        finally:
            try:
                if held_lock:
                    lock_connection.execute(
                        """
                        SELECT pg_advisory_unlock(hashtextextended(%s, 0))
                        """,
                        (lock_name,),
                    )
            finally:
                if created:
                    result = connection.execute(
                        """
                        DELETE FROM analyses
                        WHERE analysis_id = %s
                          AND capture_id = %s
                        """,
                        (test_analysis_id, source["capture_id"]),
                    )
                    check(
                        result.rowcount == 1,
                        "Não foi confirmada a remoção da análise temporária",
                    )
                    print("Análise temporária removida.")

    print("Validação da recuperação dos módulos concluída.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description=(
            "Validar recuperação isolada dos módulos. "
            "Executar com os workers parados."
        )
    )
    parser.add_argument("source_analysis_id", type=UUID)
    args = parser.parse_args()
    validate(args.source_analysis_id)
