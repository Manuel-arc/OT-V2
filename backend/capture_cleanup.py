"""
Limpeza dos ficheiros originais de capturas eliminadas.

Partilhado pela API (tentativa imediata após DELETE /captures/{id}) e
pelo worker (repetição automática das tarefas pendentes).

Cada tentativa decorre numa única transação: bloquear a tarefa,
validar o caminho, remover o ficheiro e registar o resultado. A remoção
é idempotente: se o commit falhar depois de apagar o ficheiro, a
tentativa seguinte encontra-o ausente e conclui a tarefa.

Classificação de erros:
- Caminho inseguro ou ficheiro ainda referenciado: falha permanente,
  estado failed de imediato, ficheiro intacto (revisão manual).
- OSError na remoção: falha temporária, nova tentativa com atraso
  exponencial; failed quando o limite de tentativas é atingido.
"""

from dataclasses import dataclass
import logging
import os
from pathlib import Path

from psycopg.rows import dict_row


logger = logging.getLogger("ot-v2-worker")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MAX_RETRY_DELAY_SECONDS = 3600

COMPLETED = "completed"
RETRY = "retry"
FAILED = "failed"
SKIPPED = "skipped"


class UnsafeCapturePath(Exception):
    """O caminho registado não pode ser apagado automaticamente.

    A mensagem é segura para apresentar ao utilizador: não inclui o
    caminho nem detalhes técnicos.
    """


@dataclass(frozen=True)
class CleanupPolicy:
    max_attempts: int = 5
    retry_delay_seconds: int = 60

    def __post_init__(self):
        if type(self.max_attempts) is not int or self.max_attempts < 1:
            raise ValueError(
                "CAPTURE_CLEANUP_MAX_ATTEMPTS deve ser pelo menos 1"
            )
        if (
            type(self.retry_delay_seconds) is not int
            or self.retry_delay_seconds < 0
        ):
            raise ValueError(
                "CAPTURE_CLEANUP_RETRY_DELAY_SECONDS não pode ser negativo"
            )

    @classmethod
    def from_env(cls):
        return cls(
            max_attempts=int(
                os.getenv("CAPTURE_CLEANUP_MAX_ATTEMPTS", "5")
            ),
            retry_delay_seconds=int(
                os.getenv("CAPTURE_CLEANUP_RETRY_DELAY_SECONDS", "60")
            ),
        )


def retry_delay_seconds(policy, attempt):
    """Atraso antes da tentativa seguinte, após a tentativa `attempt`.

    delay × 2^(attempt − 1), limitado a MAX_RETRY_DELAY_SECONDS.
    """

    if attempt < 1:
        raise ValueError("attempt deve ser pelo menos 1")

    if policy.retry_delay_seconds == 0:
        return 0

    # Limitar o expoente evita inteiros enormes com limites altos.
    exponent = min(attempt - 1, 32)
    return min(
        policy.retry_delay_seconds * (2 ** exponent),
        MAX_RETRY_DELAY_SECONDS,
    )


def get_capture_directory():
    directory = Path(
        os.getenv("CAPTURES_DIR", "./data/captures")
    ).expanduser()

    if not directory.is_absolute():
        directory = PROJECT_ROOT / directory

    directory.mkdir(parents=True, exist_ok=True)

    return directory.resolve()


def managed_capture_path(storage_path, root=None):
    """
    Aceitar apenas ficheiros geridos pela pasta de uploads OT-V2.
    Não apagar automaticamente capturas antigas noutras pastas.
    """

    if not storage_path:
        raise UnsafeCapturePath(
            "A captura não tem um ficheiro original registado."
        )

    root = get_capture_directory() if root is None else Path(root).resolve()
    path = Path(storage_path).expanduser()

    if not path.is_absolute():
        raise UnsafeCapturePath(
            "A localização do ficheiro precisa de revisão."
        )

    if path.is_symlink():
        raise UnsafeCapturePath(
            "Não é permitida a eliminação de ligações simbólicas."
        )

    resolved = path.resolve()

    if resolved == root or not resolved.is_relative_to(root):
        raise UnsafeCapturePath(
            "O ficheiro está fora da pasta de uploads OT-V2. "
            "A eliminação requer revisão manual."
        )

    if resolved.exists() and not resolved.is_file():
        raise UnsafeCapturePath(
            "A localização não corresponde a um ficheiro."
        )

    return resolved


def _mark_completed(cursor, deletion_id, attempt):
    cursor.execute(
        """
        UPDATE capture_file_deletions
        SET status = 'completed',
            completed_at = clock_timestamp(),
            last_attempt_at = clock_timestamp(),
            attempt_count = %s,
            next_attempt_at = NULL,
            error_summary = NULL
        WHERE deletion_id = %s
        """,
        (attempt, deletion_id),
    )


def _mark_failed(cursor, deletion_id, attempt, summary):
    cursor.execute(
        """
        UPDATE capture_file_deletions
        SET status = 'failed',
            last_attempt_at = clock_timestamp(),
            attempt_count = %s,
            next_attempt_at = NULL,
            error_summary = %s
        WHERE deletion_id = %s
        """,
        (attempt, summary, deletion_id),
    )


def _mark_retry(cursor, deletion_id, attempt, delay, summary):
    cursor.execute(
        """
        UPDATE capture_file_deletions
        SET last_attempt_at = clock_timestamp(),
            attempt_count = %s,
            next_attempt_at =
                clock_timestamp() + make_interval(secs => %s),
            error_summary = %s
        WHERE deletion_id = %s
        """,
        (attempt, delay, summary, deletion_id),
    )


def _process_locked(cursor, task, policy, root):
    """Executar uma tentativa sobre uma tarefa já bloqueada (FOR UPDATE)."""

    deletion_id = task["deletion_id"]

    if task["status"] == "completed":
        return COMPLETED

    if task["status"] != "pending":
        return SKIPPED

    attempt = task["attempt_count"] + 1

    try:
        path = managed_capture_path(task["storage_path"], root)
    except UnsafeCapturePath:
        _mark_failed(
            cursor,
            deletion_id,
            attempt,
            "Caminho não gerido; revisão manual necessária",
        )
        return FAILED

    # Verificação adicional antes de apagar do disco.
    cursor.execute(
        """
        SELECT 1
        FROM captures
        WHERE storage_path = %s
        LIMIT 1
        """,
        (str(path),),
    )

    if cursor.fetchone() is not None:
        _mark_failed(
            cursor,
            deletion_id,
            attempt,
            "Ficheiro ainda referenciado por outra captura",
        )
        return FAILED

    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        # Não expor caminhos ou detalhes técnicos ao frontend.
        summary = f"Limpeza pendente: {type(exc).__name__}"

        if attempt >= policy.max_attempts:
            _mark_failed(
                cursor,
                deletion_id,
                attempt,
                f"Limite de tentativas atingido: {type(exc).__name__}",
            )
            return FAILED

        _mark_retry(
            cursor,
            deletion_id,
            attempt,
            retry_delay_seconds(policy, attempt),
            summary,
        )
        return RETRY

    _mark_completed(cursor, deletion_id, attempt)
    return COMPLETED


_TASK_COLUMNS = """
    deletion_id,
    storage_path,
    status,
    attempt_count
"""


def attempt_cleanup(connection, deletion_id, policy, *, root=None):
    """
    Uma tentativa para a tarefa indicada, aguardando o seu bloqueio.

    Usada pela API logo após a eliminação. Confirma a sua própria
    transação; a ligação não deve ter trabalho pendente.

    Devolve completed, retry, failed ou skipped.
    """

    with connection.transaction():
        with connection.cursor(row_factory=dict_row) as cursor:
            cursor.execute(
                f"""
                SELECT {_TASK_COLUMNS}
                FROM capture_file_deletions
                WHERE deletion_id = %s
                FOR UPDATE
                """,
                (deletion_id,),
            )
            task = cursor.fetchone()

            if task is None:
                raise ValueError("Tarefa de eliminação não encontrada")

            return _process_locked(cursor, task, policy, root)


def sweep_pending(
    connection,
    policy,
    *,
    batch_size=10,
    root=None,
    deletion_ids=None,
):
    """
    Repetir até batch_size tarefas pendentes cujo prazo já chegou.

    Cada tarefa é reservada com FOR UPDATE SKIP LOCKED e tratada na sua
    própria transação: tarefas bloqueadas por outro worker ou pela API
    são ignoradas, e uma falha não reverte as anteriores.

    deletion_ids=None: seleção global (worker).
    Lista de UUIDs: restringe a passagem a essas tarefas (validadores).

    True: pelo menos uma tarefa foi tratada.
    """

    if not 1 <= batch_size <= 1000:
        raise ValueError("batch_size deve estar entre 1 e 1000")

    # Cada tarefa é tentada no máximo uma vez por passagem, mesmo com
    # atraso zero; caso contrário uma passagem esgotaria as tentativas.
    seen = []

    if deletion_ids is not None:
        deletion_ids = list(deletion_ids)
        if not deletion_ids:
            return False

    for _ in range(batch_size):
        with connection.transaction():
            with connection.cursor(row_factory=dict_row) as cursor:
                cursor.execute(
                    f"""
                    SELECT {_TASK_COLUMNS}
                    FROM capture_file_deletions
                    WHERE status = 'pending'
                      AND (next_attempt_at IS NULL
                           OR next_attempt_at <= clock_timestamp())
                      AND deletion_id <> ALL(%s::uuid[])
                      AND (%s::uuid[] IS NULL
                           OR deletion_id = ANY(%s::uuid[]))
                    ORDER BY next_attempt_at NULLS FIRST, created_at
                    LIMIT 1
                    FOR UPDATE SKIP LOCKED
                    """,
                    (seen, deletion_ids, deletion_ids),
                )
                task = cursor.fetchone()

                if task is None:
                    break

                outcome = _process_locked(cursor, task, policy, root)

        seen.append(task["deletion_id"])

        log = logger.warning if outcome != COMPLETED else logger.info
        log(
            "Limpeza do ficheiro da tarefa %s: %s (tentativa %s).",
            task["deletion_id"],
            outcome,
            task["attempt_count"] + 1,
        )

    return len(seen) > 0
