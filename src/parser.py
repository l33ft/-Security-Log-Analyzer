"""
parser.py
---------
Moduł odpowiedzialny za wczytywanie i parsowanie pliku z logami serwera.
Używa wyrażeń regularnych do ekstrakcji adresów IP oraz statusów logowania.
"""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator


# Wzorzec dopasowujący wpisy logów w formacie:
# YYYY-MM-DD HH:MM:SS STATUS ... IP ... user=USERNAME
LOG_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+"
    r"(?P<status>SUCCESS|FAILED)\s+LOGIN.*?"
    r"from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"user=(?P<user>\S+)"
)


@dataclass
class LogEntry:
    """Reprezentuje pojedynczy, sparsowany wpis z logu serwera."""

    timestamp: str
    status: str      # "SUCCESS" lub "FAILED"
    ip_address: str
    username: str

    @property
    def is_failed(self) -> bool:
        """Zwraca True, jeśli wpis dotyczy nieudanej próby logowania."""
        return self.status == "FAILED"


@dataclass
class ParseResult:
    """Wynik parsowania całego pliku logów."""

    entries: list[LogEntry] = field(default_factory=list)
    skipped_lines: int = 0

    @property
    def total_lines(self) -> int:
        """Łączna liczba przetworzonych linii (pasujących + pominiętych)."""
        return len(self.entries) + self.skipped_lines


class LogParser:
    """
    Parsuje plik logów serwera i zwraca listę ustrukturyzowanych wpisów.

    Przykład użycia:
        parser = LogParser("logs.txt")
        result = parser.parse()
        for entry in result.entries:
            print(entry.ip_address, entry.status)
    """

    def __init__(self, filepath: str | Path) -> None:
        """
        Inicjalizuje parser ze ścieżką do pliku logów.

        Args:
            filepath: Ścieżka do pliku tekstowego z logami.

        Raises:
            FileNotFoundError: Gdy podany plik nie istnieje.
            ValueError: Gdy podana ścieżka prowadzi do katalogu, nie pliku.
        """
        self.filepath = Path(filepath)

        if not self.filepath.exists():
            raise FileNotFoundError(
                f"Plik logów nie został znaleziony: '{self.filepath}'"
            )
        if not self.filepath.is_file():
            raise ValueError(
                f"Podana ścieżka nie jest plikiem: '{self.filepath}'"
            )

    def _iter_lines(self) -> Iterator[str]:
        """Wczytuje plik linia po linii, pomijając puste wiersze."""
        with self.filepath.open(encoding="utf-8") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    yield stripped

    def _parse_line(self, line: str) -> LogEntry | None:
        """
        Parsuje pojedynczą linię logu przy użyciu wyrażenia regularnego.

        Args:
            line: Pojedyncza linia tekstu z pliku logów.

        Returns:
            Obiekt LogEntry jeśli linia pasuje do wzorca, w przeciwnym razie None.
        """
        match = LOG_PATTERN.search(line)
        if not match:
            return None

        return LogEntry(
            timestamp=match.group("timestamp"),
            status=match.group("status"),
            ip_address=match.group("ip"),
            username=match.group("user"),
        )

    def parse(self) -> ParseResult:
        """
        Przetwarza cały plik logów i zwraca zebrany wynik.

        Returns:
            Obiekt ParseResult zawierający listę wpisów oraz
            liczbę pominiętych linii, które nie pasowały do wzorca.
        """
        result = ParseResult()

        for line in self._iter_lines():
            entry = self._parse_line(line)
            if entry:
                result.entries.append(entry)
            else:
                result.skipped_lines += 1

        return result
