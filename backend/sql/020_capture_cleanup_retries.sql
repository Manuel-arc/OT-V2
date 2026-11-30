BEGIN;

-- Repetição automática das limpezas de ficheiros de capturas eliminadas.
--
-- attempt_count:   tentativas de remoção do ficheiro já executadas.
-- next_attempt_at: momento a partir do qual a tarefa pode ser repetida.
-- last_attempt_at: momento da última tentativa.
--
-- failed: estado final; exige revisão manual (caminho inseguro, ficheiro
-- ainda referenciado ou limite de tentativas atingido).

ALTER TABLE capture_file_deletions
    ADD COLUMN attempt_count INTEGER NOT NULL DEFAULT 0
        CHECK (attempt_count >= 0),
    ADD COLUMN next_attempt_at TIMESTAMPTZ DEFAULT now(),
    ADD COLUMN last_attempt_at TIMESTAMPTZ;

ALTER TABLE capture_file_deletions
    DROP CONSTRAINT capture_file_deletions_status_check;

ALTER TABLE capture_file_deletions
    ADD CONSTRAINT capture_file_deletions_status_check
        CHECK (status IN ('pending', 'completed', 'failed'));

-- Tarefas pendentes existentes ficam elegíveis de imediato.
UPDATE capture_file_deletions
SET next_attempt_at = now()
WHERE status = 'pending'
  AND next_attempt_at IS NULL;

CREATE INDEX capture_file_deletions_pending_idx
    ON capture_file_deletions (next_attempt_at)
    WHERE status = 'pending';

COMMIT;
