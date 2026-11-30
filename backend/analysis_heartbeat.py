import logging
import os
import threading

import psycopg


logger = logging.getLogger("ot-v2-worker")


class AnalysisHeartbeat:
    """
    Renovar a reserva numa ligação independente.

    Não recupera trabalhos e não publica resultados.
    A verificação definitiva de posse acontece na ingestão.
    """

    def __init__(
        self,
        analysis_id,
        run_token,
        lease_seconds,
        interval_seconds,
    ):
        self.analysis_id = analysis_id
        self.run_token = run_token
        self.lease_seconds = lease_seconds
        self.interval_seconds = interval_seconds

        self._stop = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(
            target=self._run,
            name=f"heartbeat-{self.analysis_id}",
            daemon=True,
        )
        self._thread.start()

    def stop(self):
        self._stop.set()

        if self._thread is not None:
            self._thread.join()

    def _run(self):
        try:
            with psycopg.connect(
                host=os.getenv("PGHOST", "127.0.0.1"),
                port=int(os.getenv("PGPORT", "5432")),
                dbname=os.getenv("POSTGRES_DB", "ot_pcap"),
                user=os.getenv("POSTGRES_USER", "ot_app"),
                password=os.environ["POSTGRES_PASSWORD"],
                connect_timeout=5,
                autocommit=True,
                options=(
                    "-c statement_timeout=5000 "
                    "-c lock_timeout=3000"
                ),
            ) as connection:

                while not self._stop.wait(
                    self.interval_seconds
                ):
                    result = connection.execute(
                        """
                        UPDATE analyses
                        SET heartbeat_at = clock_timestamp(),
                            lease_expires_at =
                                clock_timestamp()
                                + make_interval(secs => %s)

                        WHERE analysis_id = %s
                          AND run_token = %s
                          AND status = 'processing'
                          AND lease_expires_at > clock_timestamp()
                        """,
                        (
                            self.lease_seconds,
                            self.analysis_id,
                            self.run_token,
                        ),
                    )

                    if result.rowcount != 1:
                        # Pode também acontecer se a ingestão
                        # acabou de passar para completed.
                        logger.info(
                            "Heartbeat terminado para análise %s: "
                            "a reserva já não é renovável.",
                            self.analysis_id,
                        )
                        return

        except Exception:
            # Não permitir uma renovação silenciosa depois
            # de perder a ligação.
            # A publicação verificará a validade da lease.
            logger.exception(
                "Heartbeat interrompido na análise %s. "
                "A publicação continua dependente de "
                "uma reserva válida.",
                self.analysis_id,
            )
