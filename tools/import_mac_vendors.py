"""
Importar a lista de fabricantes (registo IEEE) para a base de dados.

Funciona offline. Por omissão lê os ficheiros do pacote ieee-data:
    /usr/share/ieee-data/oui.csv     MA-L (prefixo de 6 dígitos hex)
    /usr/share/ieee-data/mam.csv     MA-M (7 dígitos)
    /usr/share/ieee-data/oui36.csv   MA-S (9 dígitos)
    /usr/share/ieee-data/iab.csv     IAB  (9 dígitos)

Noutro computador sem o pacote, descarregar os quatro ficheiros do
site do IEEE (standards-oui.ieee.org) para uma pasta e usar --dir.

Cada registo é uma fonte em mac_vendor_sources, com o SHA256 do
ficheiro. Um ficheiro igual ao já importado não altera nada; um
ficheiro diferente substitui as entradas dessa fonte. Toda a
importação ocorre numa única transação.

Uso:
    python -m tools.import_mac_vendors
    python -m tools.import_mac_vendors --dir /caminho/para/csv
"""

import argparse
from pathlib import Path
import sys

from backend import worker
from backend.devices import (
    IEEE_REGISTRIES,
    InvalidVendorFile,
    parse_vendor_csv,
)


DEFAULT_DIRECTORY = Path("/usr/share/ieee-data")


def load_files(directory):
    """Ler e validar todos os ficheiros antes de tocar na base."""

    parsed = []

    for registry in IEEE_REGISTRIES:
        path = directory / registry.file_name

        if not path.is_file():
            print(
                f"AVISO: {path} não existe; "
                f"a fonte {registry.source_name} fica inalterada."
            )
            continue

        result = parse_vendor_csv(path.read_bytes(), registry)
        parsed.append((registry, path, result))

    return parsed


def import_registries(connection, parsed):
    """Devolve (fonte, estado, entradas) por registo."""

    summary = []

    with connection.transaction():
        for registry, _path, result in parsed:
            current = connection.execute(
                """
                SELECT file_sha256
                FROM mac_vendor_sources
                WHERE source_name = %s
                FOR UPDATE
                """,
                (registry.source_name,),
            ).fetchone()

            if current is not None and current["file_sha256"] == result.sha256:
                summary.append(
                    (registry.source_name, "inalterada", len(result.entries))
                )
                continue

            # ON DELETE CASCADE remove os prefixos antigos desta fonte.
            connection.execute(
                "DELETE FROM mac_vendor_sources WHERE source_name = %s",
                (registry.source_name,),
            )

            connection.execute(
                """
                INSERT INTO mac_vendor_sources (
                    source_name, file_sha256, entry_count
                )
                VALUES (%s, %s, %s)
                """,
                (
                    registry.source_name,
                    result.sha256,
                    len(result.entries),
                ),
            )

            with connection.cursor() as cursor:
                with cursor.copy(
                    """
                    COPY mac_vendor_prefixes (
                        source_name, prefix, organization
                    )
                    FROM STDIN
                    """
                ) as copy:
                    for prefix, organization in result.entries:
                        copy.write_row(
                            (registry.source_name, prefix, organization)
                        )

            summary.append(
                (
                    registry.source_name,
                    "substituída" if current is not None else "importada",
                    len(result.entries),
                )
            )

    return summary


def main():
    parser = argparse.ArgumentParser(
        description="Importar a lista de fabricantes IEEE (offline)."
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=DEFAULT_DIRECTORY,
        help=f"Pasta com os ficheiros CSV (omissão: {DEFAULT_DIRECTORY})",
    )
    args = parser.parse_args()

    if not args.dir.is_dir():
        print(
            f"ERRO: a pasta {args.dir} não existe.\n"
            "Em Debian/Ubuntu/Kali: sudo apt install ieee-data\n"
            "Noutros sistemas: descarregar oui.csv, mam.csv, oui36.csv e "
            "iab.csv de standards-oui.ieee.org e indicar a pasta com --dir.",
            file=sys.stderr,
        )
        return 2

    try:
        parsed = load_files(args.dir)
    except InvalidVendorFile as exc:
        print(f"ERRO: {exc}. Nada foi importado.", file=sys.stderr)
        return 1

    if not parsed:
        print("ERRO: nenhum ficheiro encontrado. Nada foi importado.", file=sys.stderr)
        return 1

    for registry, path, result in parsed:
        if result.duplicates:
            print(
                f"AVISO: {path.name}: {len(result.duplicates)} atribuições "
                "repetidas; mantida a primeira ocorrência "
                f"({', '.join(sorted(set(result.duplicates)))})."
            )

    with worker.connect() as connection:
        summary = import_registries(connection, parsed)

    for source_name, state, count in summary:
        print(f"{source_name}: {state} ({count} prefixos)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
