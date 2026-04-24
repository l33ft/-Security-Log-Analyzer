#  Security Log Analyzer

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python&logoColor=white)](https://www.python.org/)

Aplikacja backendowa w Pythonie do **analizy logów bezpieczeństwa serwera**.  
Wykrywa podejrzane adresy IP, zlicza próby logowania metodą brute-force i generuje raport w terminalu.

---

##  Jaki problem rozwiązuje?

Pliki logów systemowych (`/var/log/auth.log`, `syslog` itp.) mogą zawierać tysiące wierszy.  
Ręczne przeglądanie ich w celu wykrycia ataków brute-force jest żmudne i podatne na błędy.

**Security Log Analyzer automatycznie:**
- wyodrębnia adresy IP i statusy logowania za pomocą wyrażeń regularnych,
- zlicza nieudane próby per adres IP,
- oznacza adresy przekraczające próg podejrzeń (domyślnie ≥ 3 nieudane próby),
- wypisuje zestawienie atakowanych kont użytkownika,
- prezentuje raport z kolorowym formatowaniem prosto w terminalu.

---

##  Struktura projektu

```
security-log-analyzer/
├── src/
│   ├── __init__.py       # Pakiet modułów
│   ├── parser.py         # Wczytywanie i parsowanie logów (regex)
│   ├── analyzer.py       # Analiza i agregacja danych per IP
│   └── reporter.py       # Formatowanie i wyświetlanie raportu
├── main.py               # Punkt wejścia aplikacji (CLI)
├── .gitignore
├── logs.txt              # Przykładowy plik z logami
├── requirements.txt      # Zależności (tylko narzędzia dev)
└── README.md
```

---

##  Wymagania

- **Python 3.10+**
- Brak zewnętrznych zależności — aplikacja korzysta wyłącznie ze standardowej biblioteki.

---

##  Instalacja i uruchomienie

### 1. Sklonuj repozytorium

```bash
git clone https://github.com/TWOJA_NAZWA/security-log-analyzer.git
cd security-log-analyzer
```

### 2. (Opcjonalnie) Utwórz wirtualne środowisko

```bash
python -m venv .venv
source .venv/bin/activate        # Linux / macOS
.venv\Scripts\activate           # Windows
```

### 3. (Opcjonalnie) Zainstaluj narzędzia deweloperskie

```bash
pip install -r requirements.txt
```

### 4. Uruchom analizator

```bash
# Użyj domyślnego pliku logs.txt
python main.py

# Lub wskaż własny plik
python main.py --file /var/log/auth.log
```

---

##  Przykładowe wyjście

```
  SECURITY LOG ANALYZER — RAPORT

──────────────────────────────────────────────────────
   PODSUMOWANIE
──────────────────────────────────────────────────────
  Wszystkich wpisów w logu : 29
  Unikalnych adresów IP    : 6
  Nieudanych prób logowania: 24
  Udanych logowań          : 5
  Podejrzanych adresów IP  : 3

──────────────────────────────────────────────────────
   AKTYWNOŚĆ PER ADRES IP
──────────────────────────────────────────────────────
  203.0.113.77          Nieudane: 10    Udane: 0      Konta: 9  ⚠ PODEJRZANE
  192.168.1.105         Nieudane: 6     Udane: 0      Konta: 3  ⚠ PODEJRZANE
  198.51.100.23         Nieudane: 4     Udane: 0      Konta: 3  ⚠ PODEJRZANE
  45.33.32.156          Nieudane: 4     Udane: 0      Konta: 3  ⚠ PODEJRZANE
  ...

──────────────────────────────────────────────────────
   PODEJRZANE ADRESY IP (POTENCJALNY BRUTE-FORCE)
──────────────────────────────────────────────────────

  Adres IP : 203.0.113.77
  Nieudane próby  : 10
  Udane logowania : 0
  Próbowane konta : admin, guest, mysql, oracle, pi, postgres, root, test, ubuntu
```

---

##  Architektura

Aplikacja zbudowana jest warstwowo, zgodnie z zasadą **Single Responsibility**:

| Warstwa | Plik | Odpowiedzialność |
|---|---|---|
| **Parser** | `src/parser.py` | I/O pliku, regex, produkcja `LogEntry` |
| **Analyzer** | `src/analyzer.py` | Agregacja, statystyki, wykrywanie anomalii |
| **Reporter** | `src/reporter.py` | Formatowanie ANSI, wyświetlanie raportu |
| **CLI** | `main.py` | Argumenty, obsługa błędów, kod wyjścia |

### Format obsługiwanych logów

```
YYYY-MM-DD HH:MM:SS  (FAILED|SUCCESS) LOGIN ... from <IP>  user=<username>
```

---

##  Konfiguracja

Próg uznania adresu IP za podejrzany można zmienić w pliku `src/analyzer.py`:

```python
# src/analyzer.py
SUSPICIOUS_THRESHOLD = 3   # domyślna wartość — dostosuj wedle potrzeb
```
