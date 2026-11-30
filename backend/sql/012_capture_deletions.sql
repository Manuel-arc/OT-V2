BEGIN;

CREATE TABLE capture_file_deletions (
    deletion_id UUID PRIMARY KEY,

    -- Sem chave estrangeira: a captura será eliminada.
    capture_id UUID NOT NULL,
    storage_path TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'completed')),

    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ,
    error_summary TEXT
);

COMMIT;
