# WebSec Scanner

Pasywny skaner podstawowych zabezpieczeń stron internetowych dla małych firm.
Wpisujesz adres strony, a po kilkunastu sekundach dostajesz ocenę **A–F** oraz listę
poprawek posortowaną od najważniejszej, z wyjaśnieniem prostym językiem i instrukcją naprawy.

![Raport skanera dla celowo źle skonfigurowanej strony testowej](docs/screenshot.png)

> Skaner wykonuje wyłącznie **pasywne, nieinwazyjne** testy: zachowuje się jak zwykły
> odwiedzający, który otwiera stronę główną i kilka znanych adresów.

## Co sprawdzamy

| Moduł | Zakres |
|---|---|
| HTTPS i certyfikat | dostępność HTTPS, zaufany certyfikat, dni do wygaśnięcia, wersja TLS ≥ 1.2, przekierowanie HTTP → HTTPS |
| Nagłówki bezpieczeństwa | HSTS, CSP, ochrona przed clickjackingiem, nosniff, Referrer-Policy, Permissions-Policy |
| Ciasteczka | flagi Secure, HttpOnly i SameSite w każdym Set-Cookie (raport pokazuje tylko nazwy, nigdy wartości) |
| Ujawnianie wersji | nagłówki Server, X-Powered-By i podobne oraz znacznik `<meta name="generator">` |
| Odsłonięte pliki | `/.env`, `/.git/HEAD`, `/backup.zip`, `/phpinfo.php`, `/.DS_Store`; plik liczy się tylko, gdy treść pasuje do wzorca (brak fałszywych alarmów przy „soft 404”) |
| Poczta e-mail | obecność i siła rekordów SPF i DMARC (DMARC subdomeny szukany też w domenie nadrzędnej) |

**Czego świadomie NIE robimy:** skanowania portów, testów aktywnych (SQL injection, XSS),
brute-force, crawlingu całej witryny, testów za logowaniem.

> ⚠️ Skanuj tylko własne strony lub te, na które masz zgodę właściciela.
> Do ćwiczeń używaj OWASP Juice Shop (patrz niżej).

## Bezpieczeństwo samego skanera

- **Ochrona przed SSRF:** adresy prywatne i zarezerwowane (localhost, 10.0.0.0/8, 192.168.0.0/16,
  169.254.169.254, IPv6, IPv4 zapisany jako IPv6) są blokowane, także po przekierowaniu.
- **Limity:** 10 s na żądanie, 60 s na cały skan, maks. 5 przekierowań, maks. 2 MB HTML.
- **Brak XSS:** dane ze skanowanej strony są wstawiane na stronie wyłącznie jako tekst.
- **Strona skanera ma własne nagłówki:** CSP, X-Frame-Options, nosniff, Referrer-Policy;
  serwer nie ujawnia swojej nazwy, a czcionki są serwowane lokalnie.
- Kontener działa jako zwykły użytkownik, nie root.

## Uruchomienie

### Docker (najprościej)

```bash
docker compose up --build
```

Otwórz <http://localhost:8000>.

### Lokalnie (Python 3.11+)

```bash
cd backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

Strona: <http://localhost:8000>, dokumentacja API: <http://localhost:8000/docs>.

### Testy i linter

```bash
cd backend
pytest        # testy działają bez internetu
ruff check .
```

### Laboratorium testowe (OWASP Juice Shop)

```bash
cp .env.example .env              # i ustaw w nim ALLOW_PRIVATE_TARGETS=true
docker compose --profile lab up --build
```

Na <http://localhost:8000> wpisz adres `http://juice-shop:3000`.
`ALLOW_PRIVATE_TARGETS=true` wyłącza ochronę przed SSRF, więc używaj go tylko lokalnie.

## Architektura

```
websec-scanner/
├── backend/
│   ├── app/
│   │   ├── main.py            # FastAPI: API, strona, nagłówki bezpieczeństwa
│   │   ├── scanner.py         # orkiestrator: pobiera stronę raz, uruchamia moduły równolegle
│   │   ├── grading.py         # punktacja 0–100 i ocena A–F
│   │   ├── models.py          # modele danych (Pydantic)
│   │   ├── config.py          # konfiguracja ze zmiennych środowiskowych
│   │   ├── checks/            # moduły testów – jeden plik = jeden obszar
│   │   │   ├── tls.py
│   │   │   ├── headers.py
│   │   │   ├── cookies.py
│   │   │   ├── info_leak.py
│   │   │   ├── sensitive_files.py
│   │   │   └── email_security.py
│   │   ├── utils/
│   │   │   ├── url.py         # walidacja adresów + ochrona przed SSRF
│   │   │   └── http.py        # wspólny klient HTTP
│   │   └── static/            # strona: HTML, CSS, JavaScript, czcionki
│   └── tests/
├── docs/
└── docker-compose.yml
```

Przepływ skanu: walidacja adresu → sprawdzenie, czy adres jest publiczny → jednorazowe
pobranie strony → równoległe uruchomienie modułów → wynik punktowy i ocena.
Błąd jednego modułu nie przerywa skanu: moduł dostaje status `error` i nie wpływa na ocenę.

## API

| Metoda | Ścieżka | Opis |
|---|---|---|
| GET | `/api/health` | status aplikacji |
| GET | `/api/checks` | lista modułów |
| POST | `/api/scan` | skan, body: `{"url": "..."}`; błędy: 400 zły adres, 502 strona nieosiągalna, 504 przekroczony czas |

## Punktacja

Start: 100 punktów. Każdy problem (`fail`) odejmuje punkty zależnie od wagi:
krytyczny −40, wysoki −20, średni −10, niski −5. Ostrzeżenie (`warn`) odejmuje połowę.
Problem krytyczny ogranicza wynik do maks. 40 punktów (ocena F).

| Ocena | Punkty |
|---|---|
| A | 90–100 |
| B | 75–89 |
| C | 60–74 |
| D | 45–59 |
| F | 0–44 |

## Dodawanie nowego modułu

1. Utwórz plik w `backend/app/checks/` z klasą dziedziczącą po `BaseCheck`.
2. Ustaw `id`, `name` i zaimplementuj `async def run(self, ctx) -> list[Finding]`.
3. Dodaj instancję do `ALL_CHECKS` w `backend/app/checks/__init__.py`.
4. Dopisz testy w `backend/tests/`.

## Pomysły na rozwój

- wykrywanie przestarzałych bibliotek JavaScript (baza retire.js),
- eksport raportu do PDF,
- historia skanów (SQLite) i porównanie wyników w czasie,
- limit zapytań przed publicznym wdrożeniem,
- CI w GitHub Actions (pytest + ruff przy każdym pushu).

## Licencje

Czcionki Barlow i Barlow Condensed: SIL Open Font License 1.1
(`backend/app/static/fonts/OFL.txt`).
