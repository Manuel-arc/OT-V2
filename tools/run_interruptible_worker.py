import os
import time

from backend import worker


original_extract = worker.extract


def delayed_extract(capture_path, output_path):
    print(
        "\nTESTE: trabalho reservado. "
        "Espera de 120 segundos antes de iniciar o TShark.",
        flush=True,
    )
    print(
        f"PID a interromper: {os.getpid()}",
        flush=True,
    )

    # O heartbeat do worker continua ativo durante esta espera.
    # Ainda não existe um subprocesso TShark.
    time.sleep(120)

    return original_extract(capture_path, output_path)


if __name__ == "__main__":
    # Alteração apenas neste processo de teste.
    worker.extract = delayed_extract

    print(f"Worker de teste — PID: {os.getpid()}", flush=True)

    processed = worker.process_ingestion_job()

    if not processed:
        print("Não existem trabalhos na fila.", flush=True)
