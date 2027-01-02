---
title: "Wappalyzer: co to jest, jak go używać i co dalej robić"
description: Wappalyzer pokazuje, z jakich technologii zbudowana jest strona. Poznasz instalację w Chrome i Firefoksie, użycie z terminala oraz krok od wyniku do testu.
image: /wappalyzer.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - tech-fingerprinting
  - web-stack-enumeration
slug: wappalyzer
keyword: wappalyzer
ai_label: translated
---
**Wappalyzer** to darmowe rozszerzenie, które pokazuje technologie strony: CMS, serwer i biblioteki. Tutaj nauczysz się go używać w przeglądarce i z terminala, rozpoznawać błędne wyniki oraz wybrać właściwy test dla każdej znalezionej technologii.

## Co to jest Wappalyzer?

**Wappalyzer** to darmowe rozszerzenie do przeglądarki, które pokazuje, **z czego zbudowana jest strona**. Wejdź na stronę, kliknij ikonę, a zobaczysz CMS (program do zarządzania treścią, np. WordPress), serwer WWW, biblioteki JavaScript i narzędzia statystyk.

Korzystają z niego programiści, agencje i osoby zajmujące się bezpieczeństwem. Podczas testu penetracyjnego to jeden z pierwszych kroków: jeśli wiesz, co jest pod spodem, wiesz, jakich podatności szukać. Ten etap nazywa się **fingerprinting**, czyli pobranie odcisku palca strony.

## Jak zainstalować Wappalyzer w Chrome i Firefoksie oraz na telefonie

Rozszerzenie Wappalyzer instalujesz z oficjalnego sklepu swojej przeglądarki.

| Gdzie go używasz | Jak zainstalować |
| --- | --- |
| Chrome, Brave i Opera | Z Chrome Web Store |
| Firefox | Z dodatków Mozilli |
| Edge | Ze sklepu Edge |
| Android | Przez Firefox, z jego dodatków: Chrome na Androidzie nie obsługuje rozszerzeń |
| Safari, iPhone i iPad | Z App Store, aplikacją Wappalyzer |

Zacznij od [oficjalnej strony z aplikacjami](https://www.wappalyzer.com/apps/): przeniesie cię do właściwego sklepu i unikniesz podróbek. Rejestracja nie jest potrzebna.

### Jak używać Wappalyzera

1. Otwórz stronę, którą chcesz sprawdzić, i poczekaj, aż w pełni się załaduje.
2. Kliknij ikonę Wappalyzera. Jeśli jej nie widzisz, poszukaj jej w menu z ikoną puzzla i przypnij ją do paska.
3. Przeczytaj technologie podzielone na kategorie. Przy niektórych podana jest wersja.
4. Otwórz inne podstrony: logowanie, koszyk i panel klienta mogą korzystać z innych programów niż strona główna.

Ostatni krok pomijają prawie wszyscy. Blog na WordPressie i sklep na innym systemie mogą działać pod tą samą nazwą.

## Czy Wappalyzer jest darmowy? Plany i ceny

Tak, rozszerzenie jest darmowe i nie wygasa. Płacisz dopiero wtedy, gdy chcesz dane o firmach albo o dużej liczbie stron.

| Plan | Cena | Co dodaje |
| --- | --- | --- |
| Gratis | 0 $ | Rozszerzenie i pojedyncze wyszukiwania. Z darmowym kontem zobaczysz też historię z 12 miesięcy |
| Plus | 15 $ miesięcznie, płatność roczna | Kontakty i dane firmy |
| Pro | 200 $ miesięcznie | Listy stron dla sprzedawców |
| Business | 375 $ miesięcznie | Większe wolumeny i więcej osób |
| API | Od 49 $ za 500 kredytów | Wyszukiwania wykonywane przez program |

Do testu penetracyjnego wystarczy wersja darmowa razem z narzędziami z terminala, które znajdziesz niżej.

## Czy Wappalyzer jest bezpieczny? Jakie dane wysyła

Analiza odbywa się **w twojej przeglądarce**. Jeśli jednak udostępnianie jest włączone, rozszerzenie co jakiś czas wysyła do Wappalyzera **nazwę strony** i **znalezione technologie**. Nie wysyła treści stron ani pełnego adresu. Mówi o tym [jego polityka prywatności](https://www.wappalyzer.com/privacy/), która przewiduje też sprzedaż tych danych.

> Pracujesz na niepublicznej stronie klienta? Najpierw wyłącz udostępnianie w ustawieniach rozszerzenia. Inaczej nazwa wewnętrznego serwera może wyciec na zewnątrz.

## Jak Wappalyzer rozpoznaje technologie

Każdy program zostawia ślady. Wappalyzer porównuje je z katalogiem odcisków: nagłówki serwera, cookie, nazwy plików i fragmenty kodu strony.

![Od śladów na stronie do kolejnego testu](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUeSB8IFdhcHBhbHl6ZXIgfCBTdHJvbmEmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgT3R3w7NyeiBzdHJvbsSZJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IE5hZ8WCw7N3a2ksIGNvb2tpZSwgcGxpa2kmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgV29yZFByZXNzLCBuZ2lueCwgUEhQJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IFVraWVydW5rb3dhbmUgdGVzdHkmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzkzIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjE4OS44MDQiIHk9Ijg5IiB3aWR0aD0iMTgwLjM5MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gT3R3w7NyeiBzdHJvbsSZPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iNDU0LjY2NyIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQwLjIzMyIgeT0iMTYyIiB3aWR0aD0iMjU4LjIwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIE5hZ8WCw7N3a2ksIGNvb2tpZSwgcGxpa2k8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIyMTEiIHgyPSIyODQiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU3LjcxMzkiIHk9IjIzNSIgd2lkdGg9IjI2NS45MDYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBXb3JkUHJlc3MsIG5naW54LCBQSFA8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4NCIgeDI9IjEwNS4zMzMiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE1OS45NTEiIHk9IjMwOCIgd2lkdGg9IjI0MC4wOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFVraWVydW5rb3dhbmUgdGVzdHk8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTciIHgyPSI0NTQuNjY3IiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5UeTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2FwcGFseXplcjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlN0cm9uYTwvdGV4dD4KPC9zdmc+Cg==)

Wiele z nich rozpoznasz też sam:

| Ślad | Co oznacza |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express, czyli Node.js |
| Ścieżka `/wp-json/` | WordPress |
| Ścieżka `/_next/static/` | Next.js |
| Ścieżka `/administrator/` | Joomla |

### Sprawdzanie ręcznie przez curl

Dwa polecenia wystarczą, by zobaczyć te same ślady, które czyta rozszerzenie:

```bash
# Nagłówki i cookie
curl -sI http://192.168.56.20
```

```bash
# Ślady WordPressa w kodzie strony
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

Na naszej stronie testowej odpowiadają tak:

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## Jak wiarygodny jest wynik: test czterema narzędziami

Przygotowaliśmy stronę deklarującą WordPress 6.2.1, nginx 1.18.0, PHP 7.4.33 i jQuery 3.6.4, **bez żadnej bazy danych**. Potem sprawdziliśmy ją czterema narzędziami.

| Narzędzie | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| wappalyzer z terminala | Bez wersji | Bez wersji | Wskazany, mimo że go nie było |
| httpx | 7.4.33 | Bez wersji | Wskazany, mimo że go nie było |
| WhatWeb | 7.4.33 | 3.6.4 | Brak |
| curl ręcznie | 7.4.33 | 3.6.4 | Brak |

Program podał **MySQL z pewnością 100**, choć nikt go nie widział: wywnioskował go stąd, że WordPress zwykle z niego korzysta. W raporcie pisz tylko to, co sam sprawdziłeś.

Wersji też nie należy ufać bezkrytycznie. Serwer może podać fałszywą, a niektóre dystrybucje systemu Linux łatają podatności bez zmiany numeru.

## Wappalyzer z terminala

Wiele poradników każe instalować pakiet `wappalyzer` z npm: **nie jest już wspierany**. Dziś jest [wappalyzer-next](https://github.com/s0md3v/wappalyzer-next), projekt open source, który korzysta z odcisków rozszerzenia:

```bash
# Instalacja na Kali
sudo apt install pipx
pipx install wappalyzer
```

```bash
# Szybka analiza bez otwierania przeglądarki
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

Bez `--scan-type` startuje tryb `full`: otwiera ukrytą przeglądarkę, więc jest wolniejszy, ale widzi też strony budowane w JavaScript. Dla wielu stron wygodniej użyć pliku:

```bash
# Wiele stron: jeden adres w wierszu, wynik w CSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

Wiele aplikacji pokazuje najwięcej dopiero po zalogowaniu. Dzięki cookie z twojej sesji sprawdzisz także te strony:

```bash
# Strona za logowaniem: użyj cookie swojej sesji
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzer w teście penetracyjnym

Rozszerzenie wystarczy dla jednej strony. Przy stu subdomenach potrzebny jest httpx, który korzysta z tego samego katalogu co Wappalyzer, z opcją `-td`:

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Razem z Subfinder przechodzisz od nazwy domeny do mapy wszystkich aktywnych stron:

```bash
# Od domeny do aktywnych stron, z technologiami każdej
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

Teraz przeszukaj plik. Pierwsze polecenie wyizoluje strony WordPress, drugie zliczy technologie:

```bash
# Tylko strony zrobione w WordPressie
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# Lista technologii, od najczęściej używanej
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

Zwróć uwagę przede wszystkim na **unikalne przypadki**. Jeśli dziewięćdziesiąt stron używa tego samego programu, a jedna nie, ta jedna to często zapomniany serwer, a więc najmniej aktualny.

### Od technologii do podatności: co sprawdzić

Sama nazwa technologii niewiele daje, jeśli nie prowadzi do testu. Ta tabela podpowiada pierwszy ruch:

| Znalazłeś | Sprawdź od razu | Co możesz uzyskać |
| --- | --- | --- |
| WordPress | WPScan na wtyczkach i użytkownikach | Wtyczki ze znanymi lukami, loginy |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | Użytkownik i hasło do bazy danych |
| Drupal przed 7.58 lub 8.5.1 | CVE-2018-7600 | Wykonanie poleceń |
| Spring Boot | `/actuator/env` i `/actuator/heapdump` | Konfiguracja i zrzut pamięci |
| Laravel | `/.env` | Hasła i klucz aplikacji |
| Next.js | CVE-2025-29927 | Dostęp do chronionych stron bez logowania |
| GraphQL | Introspekcja | Lista typów i pól |
| Twig, Jinja2 i podobne | SSTI | Wykonanie kodu z szablonu strony |
| JavaScript z plikami `.map` | Otwórz pliki `.map` | Oryginalny kod, ukryte adresy |

W Nuclei możesz pozwolić, by narzędzie samo dobrało testy do wykrytej technologii, albo ograniczyć je ręcznie:

```bash
# Nuclei dobiera testy do znalezionych technologii
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# Tylko testy dla WordPressa, na liście z poprzedniego kroku
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10` utrzymuje małą liczbę żądań na sekundę: mniejsze ryzyko spowolnienia strony.

### Gotowe polecenia dla każdej technologii

**WordPress.** Szukaj wtyczek z podatnościami (`vp`) i nazw użytkowników (`u`):

```bash
# WordPress: podatne wtyczki i nazwy użytkowników
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla.** Jeśli odpowiedź zawiera `password`, luka istnieje:

```bash
# Joomla: konfiguracja czytelna bez hasła (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot.** Pierwsza odpowiedź wylicza otwarte strony, druga konfigurację:

```bash
# Spring Boot: zmienne i strony kontrolne
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel.** Już `200` z hasłem do bazy danych to poważny wynik:

```bash
# Laravel: pliki z hasłami i kluczami
curl -s http://192.168.56.20/.env
```

**Next.js.** Jeśli pierwsza odpowiedź przekierowuje cię do logowania, a druga zwraca `200`, kontrolę dostępu można ominąć. Starsze wersje używają innej wartości, więc wynik negatywny nie zamyka sprawy:

```bash
# Next.js: porównaj dwie odpowiedzi (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL.** Jeśli dostaniesz listę typów, masz mapę API:

```bash
# GraphQL: pyta o listę typów
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> Używaj tych poleceń tylko na własnych systemach albo z pisemną zgodą. Jeśli natrafisz na prawdziwe hasła, zatrzymaj się, zachowaj minimalny dowód i powiadom klienta.

## Alternatywy dla Wappalyzera: BuiltWith, WhatRuns i WhatWeb

| Narzędzie | Jak działa | Kiedy je wybrać |
| --- | --- | --- |
| **BuiltWith** | Strona WWW z wyszukiwaniem i historią | Gdy chcesz sprawdzić, czego strona używała kiedyś |
| **WhatRuns** | Rozszerzenie do przeglądarki | Druga opinia podczas przeglądania |
| WhatWeb | Terminal, z mniej lub bardziej natarczywymi testami | Dokładne odczytanie wersji |
| **httpx** | Terminal, korzysta z katalogu Wappalyzera | Sprawdzanie setek stron |

Najlepsza para to **Wappalyzer podczas przeglądania i WhatWeb do potwierdzenia**: czytają różne ślady i wzajemnie się korygują.

## Wappalyzer nic nie znajduje: dlaczego

| Co widzisz | Prawdopodobna przyczyna | Co zrobić |
| --- | --- | --- |
| Tylko Cloudflare albo inna CDN | Przed serwerem stoi usługa | Sprawdź subdomeny: często jedna odpowiada bezpośrednio |
| Brak wersji | Strona ją ukrywa | Szukaj `ver=` w kodzie strony albo porównaj publiczne pliki |
| Mniej wyników niż w przeglądarce | Stronę generuje JavaScript | Przełącz się na tryb `full` |
| Ikona pozostaje pusta | Strona była już otwarta | Odśwież ją |

## Jak ukryć technologie swojej strony

Najpierw usuń numery wersji, bo to najwygodniejsza informacja dla atakującego:

```bash
# nginx, w bloku http
server_tokens off;
```

```bash
# PHP, w pliku php.ini
expose_php = Off
```

```bash
# WordPress, w pliku functions.php motywu potomnego
remove_action('wp_head', 'wp_generator');
```

Potem sprawdź efekt poleceniami `curl` z początku tekstu. Pamiętaj jednak, że **ukrywanie to nie naprawianie**: stara wtyczka pozostaje podatna nawet bez numeru.

- **Aktualizuj** program, wtyczki i biblioteki, a usuń te, których nie używasz.
- **Zamknij** `/actuator`, `/.env` i pliki `.map` na serwerze WWW.
- **Zablokuj robota** Wappalyzera regułą dla `WappalyzerBot` w robots.txt. Osoba odwiedzająca stronę z rozszerzeniem i tak zobaczy technologie.
- **Prowadź listę** tego, czego używasz: gdy pojawi się podatność, od razu wiesz, czy cię dotyczy.

### Jak zauważyć, kto bada stronę

Kto korzysta tylko z rozszerzenia, wygląda jak zwykły odwiedzający: **w logach tego nie odróżnisz**. Widać to dopiero w kolejnym kroku, gdy ruszają testy na wielu adresach. To polecenie zlicza nieistniejące strony żądane przez każdy adres IP:

```bash
# Adresy, które żądają wielu nieistniejących stron
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

Adres IP z setkami błędów 404 w ciągu kilku minut czegoś szuka. Jeśli wśród żądań widzisz `/.env`, `/actuator/env` albo `/wp-json/` na stronie, która tego nie używa, to skan automatyczny.

## Często zadawane pytania

**Czy używanie Wappalyzera jest legalne?** Tak: czyta to, co strona wysyła każdemu odwiedzającemu. Kolejne testy, jak WPScan czy Nuclei, wymagają już zgody.

**Czy strona zauważy, że używam Wappalyzera?** Z poziomu rozszerzenia nie, bo działa w twojej przeglądarce. Narzędzia z terminala wysyłają natomiast żądania, które zostają w logach.

**Czy Wappalyzer znajduje podatności?** Nie. Pokazuje, jakie programy są na stronie. To ty musisz sprawdzić, czy ta wersja ma znane luki.

**Czy mogę zobaczyć, jakiego motywu WordPress używa strona?** Często tak. W kodzie strony nazwa pojawia się po `wp-content/themes/`.

## Źródła

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [Nuclei i WPScan: od technologii do testów](https://github.com/projectdiscovery/nuclei)
- [NVD: podatności związane z wykrytą technologią](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
