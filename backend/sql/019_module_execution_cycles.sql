BEGIN;

ALTER TABLE analysis_modules
    ADD COLUMN execution_cycle_id UUID,
    ADD COLUMN cycle_attempt_count INTEGER NOT NULL DEFAULT 0;

ALTER TABLE analysis_modules
    ADD CONSTRAINT analysis_modules_cycle_attempt_count_check
    CHECK (cycle_attempt_count >= 0);

COMMENT ON COLUMN analysis_modules.execution_cycle_id IS
    'Identificador do ciclo de execução. Uma execução manual '
    'inicia um ciclo; recuperações automáticas mantêm-no.';

COMMENT ON COLUMN analysis_modules.cycle_attempt_count IS
    'Tentativas do ciclo atual, independentes do total histórico.';

COMMIT;
