"""
main.py
-------
Punkt wejścia aplikacji Security Log Analyzer.
Orkiestruje przepływ danych: parsowanie → analiza → raport.

Użycie:
    python main.py                        # domyślny plik logs.txt
    python main.py --file /ścieżka/do/logu.txt
"""

import argparse
import sys
from pathlib import Path

from src.analyzer import LogAnalyzer
from src.parser import LogParser
from src.reporter import TerminalReporter


def parse_args() -> argparse.Namespace:
    """
    Parsuje argumenty wiersza poleceń.

    Returns:
        Namespace z atrybutem `file` zawierającym ścieżkę do pliku logów.
    """
    parser = argparse.ArgumentParser(
        description="Analizator logów bezpieczeństwa serwera",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Przykłady:\n"
            "  python main.py\n"
            "  python main.py --file /var/log/auth.log\n"
        ),
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=Path("logs.txt"),
        metavar="ŚCIEŻKA",
        help="Ścieżka do pliku z logami (domyślnie: logs.txt)",
    )
    return parser.parse_args()


def run(log_filepath: Path) -> int:
    """
    Główna funkcja uruchamiająca pełny pipeline analizy logów.

    Args:
        log_filepath: Ścieżka do pliku z logami serwera.

    Returns:
        Kod wyjścia: 0 — sukces, 1 — błąd.
    """
    try:
        # 1. Parsowanie pliku logów
        parser = LogParser(log_filepath)
        parse_result = parser.parse()

        if not parse_result.entries:
            print(
                f"[UWAGA] Nie znaleziono pasujących wpisów w pliku: '{log_filepath}'.\n"
                "Upewnij się, że plik zawiera logi w obsługiwanym formacie."
            )
            return 1

        if parse_result.skipped_lines > 0:
            print(
                f"[INFO] Pominięto {parse_result.skipped_lines} linii "
                "— nie pasowały do wzorca logów.\n"
            )

        # 2. Analiza wpisów
        analyzer = LogAnalyzer(parse_result.entries)
        report = analyzer.analyze()

        # 3. Wyświetlenie raportu
        reporter = TerminalReporter(report)
        reporter.print_report()

        return 0

    except FileNotFoundError as exc:
        print(f"[BŁĄD] {exc}", file=sys.stderr)
        print(
            "Wskazówka: Upewnij się, że plik 'logs.txt' istnieje w bieżącym katalogu,\n"
            "lub podaj ścieżkę jawnie: python main.py --file /ścieżka/do/logu.txt",
            file=sys.stderr,
        )
        return 1

    except PermissionError:
        print(
            f"[BŁĄD] Brak uprawnień do odczytu pliku: '{log_filepath}'",
            file=sys.stderr,
        )
        return 1

    except Exception as exc:  # pylint: disable=broad-except
        print(f"[BŁĄD] Nieoczekiwany błąd: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    args = parse_args()
    sys.exit(run(args.file))
