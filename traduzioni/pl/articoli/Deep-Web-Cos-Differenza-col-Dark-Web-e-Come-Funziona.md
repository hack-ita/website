---
title: "Deep web: co to jest, jak wejść i czym różni się od dark web"
description: Deep web co to jest, jak wejść, jakich wyszukiwarek użyć i czym różni się od dark web. Pokazujemy, jak znaleźć ukryte strony i je skutecznie zabezpieczyć.
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: deep web
ai_label: translated
---
**Deep web** to wszystko, co jest w sieci, a Google nie pokazuje: twoja poczta, bankowość internetowa, dokumentacja medyczna, archiwa z wewnętrzną wyszukiwarką. Korzystasz z niego każdego dnia zwykłą przeglądarką, zwykle po zalogowaniu. **Dark web** to coś innego: niewielka część, celowo ukryta, którą otwiera się tylko programami typu Tor. Znajdziesz tu opis różnic, sposób wejścia w deep web, wyszukiwarki, których warto użyć, oraz to, jak etyczny haker odkrywa strony, które firma uważała za niewidoczne.

## Co to jest deep web i co zawiera

Wyszukiwarka działa w trzech krokach: znajduje stronę, czyta ją i wpisuje do swojego indeksu, czyli spisu, z którego wybiera wyniki. Jeśli któryś z tych kroków nie zajdzie, strona istnieje, ale nie pojawia się w wynikach. Właśnie wtedy trafia do deep webu.

Dzieje się tak z bardzo zwyczajnych powodów:

| Dlaczego zostaje poza wynikami | Przykład |
| --- | --- |
| Potrzebny jest login | Poczta, bankowość, strefa klienta, prywatne czaty |
| Strona powstaje dopiero po wyszukiwaniu | Rozkład jazdy pociągów, katalog biblioteki |
| Potrzebna jest subskrypcja | Artykuły płatne, czasopisma naukowe |
| Strona prosi, by jej nie pokazywać | Strony z regułą `noindex` |
| Nikt jej nigdy nie podlinkował | Plik wgrany i zapomniany na serwerze |

Pierwsze cztery wiersze to świadome wybory. Ostatni to często błąd i to właśnie on interesuje osoby, które robią [OSINT](/pl/artykuly/maltego/) (wyszukiwanie informacji z otwartych źródeł) oraz testy penetracyjne.

> „Strony nie ma w Google” nie znaczy „strona jest chroniona”. Jeśli strona otwiera się bez logowania, każdy, kto zna jej adres, może ją przeczytać.

## Surface web, deep web vs dark web: różnice

| Aspekt | Surface web | Deep web | Dark web |
| --- | --- | --- | --- |
| Co to jest | Strony, które znajdziesz przez Google | Strony spoza indeksu | Niewielka, celowo ukryta część |
| Jak się otwiera | Zwykła przeglądarka | Zwykła przeglądarka, zwykle z logowaniem | Tor Browser lub podobne programy |
| Adresy | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Przykład | Gazeta internetowa | Twoja skrzynka pocztowa | Forum dostępne tylko przez Tor |
| Czy legalne? | Tak | Tak | Wejście tak, kupno narkotyków lub skradzionych danych nie |

Cały dark web jest poza Google, więc należy do deep webu. W drugą stronę to nie działa: twoja poczta to deep web, ale z dark webem nie ma nic wspólnego. O tej ukrytej części jest osobny przewodnik po [dark webie](/pl/artykuly/dark-web/).

### Czy to prawda, że deep web to 90% Internetu?

Nie wie tego nikt. Ta liczba krąży razem ze zdjęciem góry lodowej, a prawie wszystkie szacunki sięgają badania Michaela Bergmana z 2001 roku, kiedy sieć wyglądała zupełnie inaczej. Że część niezaindeksowana jest dużo większa, to rozsądne przypuszczenie. Dokładnej i aktualnej liczby jednak nie ma.

## Jak wejść w deep web?

Nie ma jednej bramy wejściowej: do deep webu wchodzi się zwykłą przeglądarką. Wszystko zależy od tego, czego szukasz:

1. Chodzi o twoje dane? Otwórz stronę i zaloguj się: poczta, bank, Internetowe Konto Pacjenta.
2. Dokumentów i badań szukaj w wyszukiwarkach specjalistycznych z następnej sekcji.
3. Kopii skasowanej strony poszukaj w Wayback Machine.
4. W publicznym archiwum skorzystaj z wewnętrznej wyszukiwarki strony: Google widzi pole wyszukiwania, nie wszystkie wyniki.

Żaden z tych kroków nie wymaga specjalnego programu.

### Czy potrzebny jest Tor?

Nie. Tor Browser służy do stron `.onion`, czyli do dark webu. To wersja Firefoksa, która puszcza ruch przez wiele komputerów wolontariuszy. Czytając przez niego pocztę, nie trafisz w żadne nowe miejsce.

### Jak wejść w deep web z telefonu?

Tak samo: przeglądarka lub aplikacja i logowanie. W sklepach są aplikacje z „Deep Web” w nazwie, które obiecują tajny dostęp. To przeglądarki z chwytliwą etykietą: zanim zainstalujesz, sprawdź, kto je wydał i o jakie uprawnienia prosi. Do stron `.onion` na Androidzie istnieje oficjalny Tor Browser.

### Czy są gotowe deep web linki?

Nie ma jednej strony, przez którą wchodzi się do deep webu, a tym, którzy takie wejście sprzedają, nie ufaj. Listy „linków do deep webu” zawierają prawie zawsze adresy `.onion`, czyli dark web, a wiele z nich jest martwych albo to podrobione kopie innych stron.

## Deep web search engine: wyszukiwarki, które sięgają dalej niż Google

Tak zwane deep web search engine, czyli wyszukiwarki deep web, to narzędzia, które szukają tam, gdzie Google sobie nie radzi. Są legalne, darmowe w użyciu i działają w przeglądarce, którą już masz.

| Narzędzie | Co tam znajdziesz |
| --- | --- |
| Wayback Machine | Dawne wersje stron, także tych, które zniknęły |
| Google Scholar i BASE | Artykuły naukowe i prace dyplomowe |
| PubMed | Badania medyczne |
| WorldCat i katalog Biblioteki Narodowej | Katalogi bibliotek na świecie i w Polsce |
| crt.sh | Certyfikaty stron, a więc ich subdomeny |
| [Shodan](/pl/artykuly/shodan/) | Urządzenia i usługi podłączone do Internetu |
| Ahmia | Strony `.onion`, czyli dark web |

## Jak hakerzy znajdują ukryte strony

Dla atakującego najciekawszy jest deep web powstały przez przypadek: kopie zapasowe, stare panele, wewnętrzne dokumenty. W testach penetracyjnych ten etap nazywa się rekonesansem (zbieraniem informacji przed atakiem). W przykładach `example.com` to miejsce na domenę: wpisz tylko własną albo taką, którą masz pisemne upoważnienie testować.

![Od zapomnianej strony do danych](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFrdWrEhWN5IHwgxblyw7NkxYJhIHB1YmxpY3puZSB8IFN0cm9uYSBmaXJteSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTenVrYWogc3RhcnljaCBhZHJlc8OzdyBpIHN1YmRvbWVuJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IMWaY2llxbxrYSwga3TDs3JlaiBHb29nbGUgbmllIHBva2F6dWplJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IE90d2llcmEgc3Ryb27EmSBiZXogbG9nb3dhbmlhJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgU2Vyd2VyIG9kcG93aWFkYSBkYW55bWkmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDY0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQ4LjY2MTciIHk9IjExNCIgd2lkdGg9IjI4NC4wMSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFN6dWthaiBzdGFyeWNoIGFkcmVzw7N3IGk8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zdWJkb21lbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDYuNzM1NyIgeT0iMjEwIiB3aWR0aD0iMjg3Ljg2MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIMWaY2llxbxrYSwga3TDs3JlaiBHb29nbGUgbmllPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+cG9rYXp1amU8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjEwNS4zMzMiIHkyPSIyODIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjExOC41NDIiIHk9IjMwNiIgd2lkdGg9IjMyMi45MTUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIE90d2llcmEgc3Ryb27EmSBiZXogbG9nb3dhbmlhPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzU1IiB4Mj0iNDU0LjY2NyIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTMyLjYwMiIgeT0iMzc5IiB3aWR0aD0iMjk0Ljc5NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gU2Vyd2VyIG9kcG93aWFkYSBkYW55bWk8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI0MjgiIHgyPSIxMDUuMzMzIiB5Mj0iNDI4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QXRha3VqxIVjeTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+xblyw7NkxYJhPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+cHVibGljem5lPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlN0cm9uYSBmaXJteTwvdGV4dD4KPC9zdmc+Cg==)

### Google dork: to, co indeks już zebrał

Dork to wyszukiwanie z operatorami, które zawężają wyniki. Znajduje pliki, które trafiły do indeksu przez pomyłkę.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

Ostatni wiersz pokazuje subdomeny inne niż główna. Gotowych zapytań są tysiące w [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), prowadzonej przez OffSec. Znalezione dokumenty mówią też więcej: z FOCA odczytasz nazwy użytkowników i programy zostawione w metadanych (ukryte informacje wewnątrz pliku).

### robots.txt i sitemap: lista, którą strona publikuje sama

Plik `robots.txt` mówi wyszukiwarkom, których katalogów nie odwiedzać. Jest publiczny, więc czasem wskazuje dokładnie to, co ktoś chciał ukryć.

```bash
# Foldery, których strona prosi, by nie odwiedzać
curl -s https://example.com/robots.txt | grep -i disallow
# Adresy zadeklarowane w sitemapie
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine: dawne adresy

Panel usunięty z menu może wciąż działać. Archiwum zachowuje adresy widziane przez lata:

```bash
# Wszystkie zarchiwizowane adresy domeny, bez duplikatów
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Tylko pliki, które zwykle nie powinny być publiczne
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Certyfikaty: subdomeny, o których nikt nie napisał

Prawie każdy certyfikat HTTPS trafia do publicznego rejestru. Znajdziesz tam nazwy takie jak `dev`, `vpn` lub `staging`.

```bash
# Nazwy obecne w certyfikatach domeny
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

Poszukiwania można poszerzyć o inne źródła za pomocą narzędzi Subfinder i Amass.

### Pliki JavaScript: adresy zapisane w kodzie

Kod uruchamiany w przeglądarce często zawiera ścieżki do API (interfejsów, przez które aplikacje wymieniają dane).

```bash
# Ścieżki zapisane w cudzysłowach w pliku JavaScript
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf: sprawdzanie nazw po kolei

Gdy żadne źródło nie pomaga, bierze się listę częstych nazw i patrzy, jak reaguje serwer.

```bash
# Sprawdza nazwy z listy i pokazuje tylko użyteczne odpowiedzi
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# To samo dla plików kopii zapasowych
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` wybiera kody, które mają być pokazane, `-rate` ogranicza zapytania na sekundę, by nie przeciążyć serwera. Filtry, subdomeny i parametry opisuje przewodnik po ffuf; alternatywą jest Gobuster.

### Od znalezionej strony do dostępu do danych

Znalezienie adresu to połowa pracy. Dobry test polega na tym, żeby sprawdzić, czy strona jest naprawdę zabezpieczona:

| Co znajdziesz | Co sprawdzasz | Jeśli zadziała |
| --- | --- | --- |
| Wewnętrzną stronę | Otwarcie jej bez logowania | Brak kontroli dostępu |
| `/api/invoices?id=10` | Zmiana 10 na 11 na własnym koncie testowym | To IDOR: widzisz dane innych |
| Folder `/.git/` | Odczyt `/.git/HEAD` | Kod źródłowy da się odtworzyć |
| Archiwum w chmurze | Wylistowanie plików bez danych logowania | Bucket (folder w chmurze) jest publiczny |
| Stary panel | Szukanie wersji i haseł fabrycznych | Punkt wejścia do sieci |

```bash
# Kod odpowiedzi każdego znalezionego adresu: 200 bez logowania zasługuje na uwagę
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Odsłonięte repozytorium Git: jeśli odpowiada „ref:”, to jest problem
curl -s https://example.com/.git/HEAD
# Bucket S3 czytelny dla każdego
aws s3 ls s3://example-bucket --no-sign-request
```

W teście z upoważnieniem poprzestajesz na minimalnym dowodzie: jeden dokument, żadnych masowych kopii. Do archiwów w chmurze służy S3Scanner.

## Laboratorium: ukryj stronę i znajdź ją

Wystarczy pięć minut i twój komputer. Ta strona testowa ma „tajny” folder, o którym wspomina tylko `robots.txt`.

```bash
# Utwórz stronę testową
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Uruchom ją: będzie dostępna tylko z twojego komputera
python3 -m http.server 8080 --bind 127.0.0.1
```

Z drugiego terminala wciel się w atakującego:

```bash
# Sama strona wskazuje folder
curl -s http://127.0.0.1:8080/robots.txt
# Odpowiedź to 200: plik otwiera się bez logowania
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# Lista czterech nazw wystarczy, by znaleźć ten folder, nawet bez robots.txt
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

Pierwsze polecenie pokazuje `Disallow: /old-backup/`, drugie `200`, ostatnie `old-backup` i `js`. Żadnej z tych stron nie ma w Google, a wszystkie są otwarte.

## Jak chronić strony, których nikt nie powinien znaleźć

Zasada jest jedna: **ukrywanie to nie ochrona**. Każda strona z ograniczonym dostępem ma pytać, kim jesteś, nawet jeśli nikt nie zna jej adresu.

| Środek | Co robi | Wystarczy sam? |
| --- | --- | --- |
| Login i uprawnienia sprawdzane przez serwer | Blokuje tych, którzy nie powinni wejść | Tak, to podstawa |
| `noindex` | Usuwa stronę z wyników Google | Nie, strona dalej jest otwarta |
| `robots.txt` | Prosi wyszukiwarki, żeby jej nie odwiedzały | Nie, a plik jest publiczny |
| Długi, losowy adres | Utrudnia odgadnięcie | Nie, może trafić na czat albo do logów |

Błąd, który popełnia wielu: jeśli zablokujesz stronę w `robots.txt`, Google nie odczyta jej `noindex` i adres może mimo to się pojawić. Wyjaśnia to [dokumentacja Google](https://developers.google.com/search/docs/crawling-indexing/block-indexing): by usunąć stronę z indeksu, potrzebny jest `noindex` bez blokady albo hasło.

Na Nginx folder zamyka się tak:

```nginx
# Obowiązkowe hasło i zakaz indeksowania
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# Serwer nigdy nie udostępnia ukrytych plików, takich jak .git i .env
location ~ /\.(?!well-known) {
    deny all;
}
```

Kto szuka ukrytych stron, zostawia ślady: setki błędów 404 z jednego adresu w kilka minut. Żeby je zobaczyć:

```bash
# Adresy IP z wieloma żądaniami nieistniejących stron
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Potem co miesiąc powtarzaj na własnej stronie wyszukiwania z tego przewodnika: dorki, certyfikaty i archiwum. To, co znajdziesz ty, znajdzie też ktoś inny.

## Czy deep web jest legalny? Czy jest niebezpieczny?

Tak, jest legalny: korzystasz z niego, gdy czytasz pocztę. Przestępstwem staje się dopiero wejście do chronionego obszaru bez pozwolenia: w Polsce obowiązuje art. 267 kodeksu karnego. Adres, który udało ci się odgadnąć, nie jest zaproszeniem. Jeśli znajdziesz cudze dane wystawione na widok, przerwij i powiadom administratora strony.

Wirusy z tym, czy strona jest w Google, nie mają nic wspólnego. Prawdziwe zagrożenia są dwa: phishing, czyli fałszywe strony logowania, które kradną hasło, oraz wyciek twoich danych ze zhakowanego serwisu. W drugim przypadku przeczytaj, co zrobić po wycieku danych.

## Poziomy deep webu i legenda o Mariana's Web

W sieci krąży grafika z pięcioma, siedmioma lub ośmioma poziomami, aż do **Mariana's Web**, sekretnego dna dostępnego tylko dla komputerów kwantowych. Nie ma żadnej udokumentowanej sieci o tej nazwie ani technicznej klasyfikacji w poziomach. Realne rozróżnienia są trzy: zaindeksowane, niezaindeksowane i dostępne tylko przez sieci takie jak Tor.

### Niepokojące filmy i red room

„Filmy z deep webu”, które znajdziesz na YouTube, są właśnie na YouTube. Zwykle to fikcja albo zagadkowe gry z mocnym tytułem. **Red room**, czyli transmisje przemocy na żywo za opłatą, uchodzą za bujdę: nigdy nie udowodniono żadnej. Strony, które sprzedają bilety, chcą twoich pieniędzy.

Tak samo z „eksperymentami na ludziach” i „ludzkimi lalkami”: to opowieści grozy napisane tak, jakby były prawdziwe, kopiowane z witryny na witrynę bez sprawdzalnego źródła.

### Fałszywe pieniądze i inne ogłoszenia

Ogłoszenia o fałszywych banknotach krążą w dark webie, na Telegramie i w zwykłych mediach społecznościowych. Często to oszustwo wymierzone w kupującego, a kupno fałszywych pieniędzy, by ich użyć, i tak jest przestępstwem.

## Deep web a Telegram

Telegram to nie deep web. Prywatne czaty jednak nie pojawiają się w Google, więc definicja techniczna je obejmuje. Kanały i grupy „deep web” oferują często archiwa skradzionych haseł i linki: w środku są malware, oszustwa i dane prawdziwych ludzi. Ci, którzy pracują po stronie obrony, zaglądają tam, by sprawdzić, czy ich firma nie została wymieniona, niczego przy tym nie kupując ani nie pobierając.

## Deep Web: film dokumentalny i album

„Deep Web” to też tytuł dokumentu Alexa Wintera z 2015 roku. Opowiada o Silk Road, ukrytym rynku, i o procesie Rossa Ulbrichta. Mimo tytułu mówi więc o dark webie. „No Love Deep Web” to z kolei album grupy Death Grips z 2012 roku.

## Najczęstsze pytania o deep web

### Czym różni się deep web od dark webu?

Deep web to wszystko, czego nie pokazują wyszukiwarki, na przykład twoja poczta. Dark web to niewielka część, która otwiera się tylko przez sieci takie jak Tor.

### Jak uzyskać dostęp do deep webu?

Zwykłą przeglądarką: otwierasz stronę i logujesz się albo korzystasz z jej wewnętrznej wyszukiwarki. Tor jest potrzebny tylko do adresów `.onion`.

### Czy da się znaleźć deep web w Google?

Z definicji nie, ale Google może zaprowadzić cię na właściwą stronę. Dalej logujesz się albo używasz wewnętrznej wyszukiwarki. Dorki znajdują natomiast strony, które są w indeksie, a nie powinny tam być.

### Która wyszukiwarka deep web jest najlepsza?

Zależy od tego, czego szukasz: Google Scholar lub BASE do badań, WorldCat do książek, Wayback Machine do stron, które zniknęły, Ahmia do stron `.onion`.

### Czy policja widzi, co robię w deep webie?

Czytanie poczty czy sprawdzanie konta w banku to zwykła czynność, nic w tym podejrzanego. Dopiero w śledztwie operatorzy usług mogą być zobowiązani do wydania danych, które przechowują, tak jak w przypadku każdej innej strony.

## Źródła

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG: rekonesans, metafile; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Lokalne laboratorium sprawdzone 1/1/2027: python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
