"""
reporter.py
-----------
Moduł odpowiedzialny za formatowanie i wyświetlanie raportu w terminalu.
Używa kodów ANSI do kolorowania wyjścia dla lepszej czytelności.
"""

from src.analyzer import AnalysisReport, IpStats


# Kody kolorów ANSI
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    DIM     = "\033[2m"


def _colorize(text: str, color: str) -> str:
    """Opakowuje tekst w sekwencje kolorów ANSI."""
    return f"{color}{text}{Color.RESET}"


def _section_header(title: str) -> str:
    """Formatuje nagłówek sekcji raportu."""
    line = "─" * 52
    return (
        f"\n{_colorize(line, Color.DIM)}\n"
        f"  {_colorize(title.upper(), Color.BOLD + Color.CYAN)}\n"
        f"{_colorize(line, Color.DIM)}"
    )


def _format_ip_row(stats: IpStats) -> str:
    """Formatuje pojedynczy wiersz tabeli statystyk IP."""
    flag = _colorize(" PODEJRZANE", Color.RED) if stats.is_suspicious else ""
    failed_str = _colorize(str(stats.failed_attempts), Color.RED)
    success_str = _colorize(str(stats.successful_logins), Color.GREEN)

    unique_users = len(set(stats.usernames_tried))
    users_str = _colorize(str(unique_users), Color.YELLOW)

    return (
        f"  {_colorize(stats.ip_address, Color.WHITE):<22}"
        f"Nieudane: {failed_str:<12}"
        f"Udane: {success_str:<10}"
        f"Konta: {users_str}{flag}"
    )


class TerminalReporter:
    """
    Formatuje obiekt AnalysisReport i drukuje go do standardowego wyjścia.

    Przykład użycia:
        reporter = TerminalReporter(report)
        reporter.print_report()
    """

    def __init__(self, report: AnalysisReport) -> None:
        """
        Inicjalizuje reporter z gotowym raportem analizy.

        Args:
            report: Obiekt AnalysisReport zwrócony przez LogAnalyzer.
        """
        self._report = report

    def _print_summary(self) -> None:
        """Drukuje podsumowanie statystyk ogólnych."""
        print(_section_header("Podsumowanie"))
        r = self._report

        print(f"  Wszystkich wpisów w logu : {_colorize(str(r.total_entries), Color.WHITE)}")
        print(f"  Unikalnych adresów IP    : {_colorize(str(r.total_ips), Color.WHITE)}")
        print(f"  Nieudanych prób logowania: {_colorize(str(r.failed_total), Color.RED)}")
        print(f"  Udanych logowań          : {_colorize(str(r.success_total), Color.GREEN)}")
        print(f"  Podejrzanych adresów IP  : {_colorize(str(len(r.suspicious_ips)), Color.YELLOW)}")

    def _print_ip_table(self) -> None:
        """Drukuje szczegółową tabelę aktywności per adres IP."""
        print(_section_header("Aktywność per adres IP"))
        for stats in self._report.ip_stats:
            print(_format_ip_row(stats))

    def _print_suspicious(self) -> None:
        """Drukuje sekcję z podejrzanymi adresami IP i szczegółami ataków."""
        if not self._report.suspicious_ips:
            print(_section_header("Brak podejrzanej aktywności"))
            return

        print(_section_header("Podejrzane adresy IP (potencjalny brute-force)"))
        for stats in self._report.suspicious_ips:
            ip_str = _colorize(stats.ip_address, Color.RED + Color.BOLD)
            print(f"\n  Adres IP : {ip_str}")
            print(f"  Nieudane próby  : {_colorize(str(stats.failed_attempts), Color.RED)}")
            print(f"  Udane logowania : {_colorize(str(stats.successful_logins), Color.GREEN)}")

            unique_users = sorted(set(stats.usernames_tried))
            users_joined = ", ".join(unique_users)
            print(f"  Próbowane konta : {_colorize(users_joined, Color.YELLOW)}")

    def print_report(self) -> None:
        """Drukuje pełny, sformatowany raport analizy logów."""
        header = _colorize(
            "\n  SECURITY LOG ANALYZER — RAPORT",
            Color.BOLD + Color.WHITE,
        )
        print(header)

        self._print_summary()
        self._print_ip_table()
        self._print_suspicious()

        print(f"\n{_colorize('─' * 52, Color.DIM)}\n")
