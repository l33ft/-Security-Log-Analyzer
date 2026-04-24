"""
analyzer.py
-----------
Moduł odpowiedzialny za analizę sparsowanych wpisów logów.
Zlicza próby logowania per IP, wykrywa podejrzaną aktywność
i przygotowuje dane do raportu.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field

from src.parser import LogEntry


# Próg nieudanych prób, po przekroczeniu którego IP uznawane jest za podejrzane
SUSPICIOUS_THRESHOLD = 3


@dataclass
class IpStats:
    """Statystyki aktywności logowania dla pojedynczego adresu IP."""

    ip_address: str
    failed_attempts: int = 0
    successful_logins: int = 0
    usernames_tried: list[str] = field(default_factory=list)

    @property
    def total_attempts(self) -> int:
        """Łączna liczba wszystkich prób (udanych i nieudanych)."""
        return self.failed_attempts + self.successful_logins

    @property
    def is_suspicious(self) -> bool:
        """Zwraca True, jeśli liczba nieudanych prób przekracza próg."""
        return self.failed_attempts >= SUSPICIOUS_THRESHOLD


@dataclass
class AnalysisReport:
    """Pełny raport analizy logów gotowy do wyświetlenia."""

    total_entries: int
    total_ips: int
    failed_total: int
    success_total: int
    ip_stats: list[IpStats]
    suspicious_ips: list[IpStats]


class LogAnalyzer:
    """
    Analizuje listę wpisów logów i produkuje statystyki oraz raport.

    Przykład użycia:
        analyzer = LogAnalyzer(entries)
        report = analyzer.analyze()
    """

    def __init__(self, entries: list[LogEntry]) -> None:
        """
        Inicjalizuje analizator z listą sparsowanych wpisów.

        Args:
            entries: Lista obiektów LogEntry zwróconych przez LogParser.
        """
        self._entries = entries

    def _build_ip_stats(self) -> dict[str, IpStats]:
        """
        Buduje słownik statystyk per adres IP.

        Returns:
            Słownik mapujący adres IP na obiekt IpStats.
        """
        stats: dict[str, IpStats] = defaultdict(lambda: IpStats(""))

        for entry in self._entries:
            ip = entry.ip_address

            if ip not in stats:
                stats[ip] = IpStats(ip_address=ip)

            if entry.is_failed:
                stats[ip].failed_attempts += 1
                stats[ip].usernames_tried.append(entry.username)
            else:
                stats[ip].successful_logins += 1

        return stats

    def analyze(self) -> AnalysisReport:
        """
        Przeprowadza pełną analizę wpisów logów.

        Returns:
            Obiekt AnalysisReport ze wszystkimi zebranymi statystykami.
        """
        ip_stats_map = self._build_ip_stats()
        all_stats = sorted(
            ip_stats_map.values(),
            key=lambda s: s.failed_attempts,
            reverse=True,
        )

        suspicious = [s for s in all_stats if s.is_suspicious]
        failed_total = sum(s.failed_attempts for s in all_stats)
        success_total = sum(s.successful_logins for s in all_stats)

        return AnalysisReport(
            total_entries=len(self._entries),
            total_ips=len(all_stats),
            failed_total=failed_total,
            success_total=success_total,
            ip_stats=all_stats,
            suspicious_ips=suspicious,
        )
