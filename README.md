# WebSec Scanner

Pasywny skaner podstawowych zabezpieczeń stron internetowych dla małych firm.
Wpisujesz adres strony, a w kilkanaście sekund dostajesz ocenę **A–F** oraz listę
problemów z wyjaśnieniem prostym językiem i instrukcją naprawy.

> Projekt edukacyjny / portfolio. Skaner wykonuje wyłącznie **pasywne, nieinwazyjne**
> testy – zachowuje się jak zwykła przeglądarka odwiedzająca stronę główną.

## Zakres projektu

**Dla kogo:** właściciele małych stron (sklep, kawiarnia, portfolio, strona firmowa),
którzy nie są specjalistami od bezpieczeństwa.

**Co sprawdzamy (MVP):**

| Moduł | Zakres | Status |
|---|---|---|
| HTTPS i certyfikat | dostępność HTTPS, zaufany certyfikat, data wygaśnięcia, wersja TLS, przekierowanie HTTP → HTTPS | ✅ gotowe |
| Nagłówki bezpieczeństwa | HSTS, CSP, ochrona przed clickjackingiem, nosniff, Referrer-Policy, Permissions-Policy | ✅ gotowe |
| Ciasteczka | flagi Secure, HttpOnly, SameSite | ⏳ planowane |
| Wyciek informacji | nagłówki Server / X-Powered-By ujawniające wersje | ⏳ planowane |
| Odsłonięte pliki | `/.git/`, `/.env`, kopie zapasowe, `phpinfo.php` | ⏳ planowane |
| Biblioteki JS | przestarzałe wersje ze znanymi podatnościami (baza retire.js) | ⏳ planowane |
| Poczta e-mail | rekordy SPF i DMARC (ochrona przed podszywaniem się) | ⏳ planowane |

**Czego świadomie NIE robimy:**

- skanowania portów, testów aktywnych (SQL injection, XSS), brute-force,
- przeszukiwania (crawlingu) całej witryny – sprawdzamy stronę główną i kilka znanych ścieżek,
- testów za logowaniem,
- skanowania adresów prywatnych (localhost, sieci wewnętrzne) – blokada SSRF.

> ⚠️ Skanuj tylko własne strony lub te, na które masz zgodę właściciela.
> Do ćwiczeń używaj OWASP Juice Shop lub DVWA (patrz niżej).

## Architektura

```
websec-scanner/
├── backend/                 # Python + FastAPI
│   ├── app/
│   │   ├── main.py          # endpointy API
│   │   ├── scanner.py       # orkiestrator: pobiera stronę, uruchamia moduły, liczy ocenę
│   │   ├── grading.py       # punktacja 0–100 i ocena A–F
│   │   ├── models.py        # modele danych (Pydantic)
│   │   ├── config.py        # konfiguracja ze zmiennych środowiskowych
│   │   ├── checks/          # moduły testów – jeden plik = jeden obszar
│   │   │   ├── base.py
│   │   │   ├── headers.py
│   │   │   └── tls.py
│   │   └── utils/
│   │       ├── url.py       # walidacja adresów + ochrona przed SSRF
│   │       └── http.py      # wspólny klient HTTP
│   └── tests/
├── frontend/                # (następny etap) React + Vite
└── docker-compose.yml
```

Przepływ skanu: walidacja URL → sprawdzenie, czy adres jest publiczny → jednorazowe
pobranie strony → równoległe uruchomienie modułów → wynik punktowy i ocena.

## Uruchomienie

### Lokalnie

```bash
cd backend
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload
```

Dokumentacja API: <http://localhost:8000/docs>

Przykładowe zapytanie:

```bash
curl -X POST http://localhost:8000/api/scan \
  -H "Content-Type: application/json" \
  -d '{"url": "example.com"}'
```

### Testy

```bash
cd backend
pytest
```

### Docker

```bash
cp .env.example .env
docker compose up --build
```

### Laboratorium testowe (OWASP Juice Shop)

```bash
# w .env ustaw ALLOW_PRIVATE_TARGETS=true
docker compose --profile lab up --build
# następnie skanuj: http://juice-shop:3000
```

## API

| Metoda | Ścieżka | Opis |
|---|---|---|
| GET | `/api/health` | status aplikacji |
| GET | `/api/checks` | lista dostępnych modułów |
| POST | `/api/scan` | uruchamia skan, body: `{"url": "..."}` |

## Punktacja

Start: 100 punktów. Każdy problem (`fail`) odejmuje punkty zależnie od wagi:
krytyczny −40, wysoki −20, średni −10, niski −5. Ostrzeżenie (`warn`) odejmuje połowę.
Problem krytyczny ogranicza wynik do maks. 40 (ocena F).

| Ocena | Punkty |
|---|---|
| A | 90–100 |
| B | 75–89 |
| C | 60–74 |
| D | 45–59 |
| F | 0–44 |

## Dodawanie nowego modułu

1. Utwórz plik w `backend/app/checks/`, np. `cookies.py`, z klasą dziedziczącą po `BaseCheck`.
2. Ustaw `id`, `name` i zaimplementuj `async def run(self, ctx) -> list[Finding]`.
3. Dodaj instancję do `ALL_CHECKS` w `backend/app/checks/__init__.py`.
4. Dopisz testy w `backend/tests/`.

## Plan

- [x] Tydzień 1: szkielet backendu, moduły HTTPS/TLS i nagłówków, testy
- [ ] Tydzień 2: ciasteczka, wyciek informacji, odsłonięte pliki, SPF/DMARC, biblioteki JS
- [ ] Tydzień 3: frontend (React + Vite) – formularz, dashboard z oceną, opisy problemów
- [ ] Tydzień 4: eksport PDF, historia skanów, limit zapytań (rate limiting), wdrożenie
