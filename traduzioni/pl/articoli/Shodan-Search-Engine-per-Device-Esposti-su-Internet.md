---
title: "Shodan: co to jest, jak działa i jak go używać (z dorkami)"
description: "Shodan znajduje kamery, serwery i bazy danych w Internecie. Poradnik: darmowe konto, filtry, dorki, wyszukiwanie po IP, API i jak usunąć swoje dane z sieci."
image: /shodan-search-engine-guide.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
slug: shodan
keyword: shodan
ai_label: translated
---
**Shodan to wyszukiwarka urządzeń podłączonych do Internetu: pokazuje, które porty są otwarte i co na nich odpowiada.** Tutaj nauczysz się go używać od zera: darmowe konto, filtry, gotowe dorki i wiersz poleceń. Potem zobaczysz, jak to wygląda w teście penetracyjnym i jak ukryć własne maszyny przed wzrokiem innych.

## Co to jest Shodan i do czego służy?

Google szuka stron internetowych. Shodan szuka **urządzeń i usług**: serwerów, routerów, kamer, drukarek, baz danych, systemów sterowania przemysłowego. Łączy się z każdym adresem w Internecie, sprawdza najczęstsze porty i zapisuje odpowiedź. Ta odpowiedź nazywa się **banner**: zwykle zawiera nazwę programu, jego wersję i kilka ustawień.

Atakujący używa go, żeby znaleźć słaby cel bez wysłania mu choćby jednego pakietu. Obrońca – żeby dowiedzieć się, co wystawił na zewnątrz, zanim zrobi to ktoś inny.

## Jak działa Shodan?

![Shodan najpierw zbiera odpowiedzi, ty szukasz w archiwum](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtVcnrEhWR6ZW5pZSB8IFNob2RhbiB8IFR5JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFNwcmF3ZHphIG5hamN6xJlzdHN6ZSBwb3J0eSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBPZHBvd2lhZGEgYmFubmVyZW0mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgU3p1a2FzeiB6IGZpbHRyZW0mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgRG9zdGFqZXN6IGRhbmUsIGt0w7NyZSBqdcW8IHplYnJhbm8mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDE2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjM1LjM3MjMiIHk9Ijg5IiB3aWR0aD0iMzEwLjU4OSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNwcmF3ZHphIG5hamN6xJlzdHN6ZSBwb3J0eTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTM4IiB4Mj0iMTA1LjMzMyIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNjguMTE0MyIgeT0iMTYyIiB3aWR0aD0iMjQ1LjEwNSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIE9kcG93aWFkYSBiYW5uZXJlbTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjIxMSIgeDI9IjI3NiIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjY1LjA3OCIgeT0iMjM1IiB3aWR0aD0iMjA4LjUxMSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFN6dWthc3ogeiBmaWx0cmVtPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMjg0IiB4Mj0iMjg0IiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjkuODMyIiB5PSIzMDgiIHdpZHRoPSIyNzkuMDAyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gRG9zdGFqZXN6IGRhbmUsIGt0w7NyZSBqdcW8PC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+emVicmFubzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgwIiB4Mj0iNDU0LjY2NyIgeTI9IjM4MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VXJ6xIVkemVuaWU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNob2RhbjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR5PC90ZXh0Pgo8L3N2Zz4K)

Shodan działa jak archiwum: sam skanuje Internet wcześniej, a ty przeszukujesz gotowe wyniki. Dzięki temu urządzenie nie widzi twojego adresu, bo to nie ty do niego pukasz. Archiwum ma jednak datę. Shodan skanuje Internet na nowo co najmniej raz w tygodniu, a wyniki obejmują ostatnie **30 dni**: port mógł już zostać zamknięty.

## Czy Shodan jest za darmo? Ile kosztuje i jak działają kredyty

Tak, na start wystarczy darmowe konto. Limity pojawiają się z **kredytami wyszukiwania**: jeden zużywasz, gdy użyjesz filtra albo otworzysz drugą stronę. Jeden kredyt to 100 wyników, a pula odnawia się na początku miesiąca.

| Czego używasz | Czego potrzebujesz |
| --- | --- |
| Wyszukiwanie jednego słowa, pierwsza strona | Darmowe konto, bez kredytów |
| InternetDB (porty i CVE adresu IP) | Nic, nawet konta |
| Filtry, kolejne strony, pobieranie | Kredyty wyszukiwania |
| Nowe skanowanie adresu IP | Kredyty skanowania, jeden na IP |
| Filtr `vuln` | Plan, który go obejmuje, albo konto uniwersyteckie |

**Membership** płaci się raz, 49 dolarów, i daje 100 kredytów miesięcznie: do nauki to najrozsądniejszy wybór. W przeszłości ten pakiet kilka razy sprzedawano za kilka dolarów, także w czasie Black Friday. Z uniwersyteckim adresem e-mail można bezpłatnie poprosić o akademickie rozszerzenie konta. Ceny się zmieniają, więc przed zapłatą sprawdź oficjalną stronę.

## Jak używać Shodan: pierwsze wyszukiwanie

Żeby zacząć używać Shodana, wykonaj te kroki:

1. Zarejestruj się na **shodan.io** i zaloguj.
2. Wpisz nazwę produktu, na przykład `nginx`, i obejrzyj wyniki.
3. Dodaj filtr: `nginx country:PL` pokazuje tylko Polskę.
4. Otwórz adres IP: znajdziesz porty, bannery, certyfikat i datę ostatniego odczytu.
5. Użyj kolumny po lewej, żeby zobaczyć najczęstsze kraje, porty i organizacje.

Do prawie wszystkiego wystarczą cztery zasady:

- Filtr zapisuje się `filtr:wartość`, **bez spacji** po dwukropku.
- Jeśli wartość zawiera spacje, potrzebne są cudzysłowy: `org:"Acme Corporation"`.
- Przy kilku filtrach wszystkie muszą pasować jednocześnie.
- Minus przed filtrem wyklucza: `-country:US`.

Filtr `country:PL` szuka w Polsce, `city:` w jednym mieście. Lokalizację ustala się na podstawie adresu IP, więc może być błędna.

### Mapy, obrazy i rozszerzenie do przeglądarki

Poza wyszukiwaniem na shodan.io są jeszcze trzy sposoby:

- **Shodan Maps** (`maps.shodan.io`) nanosi wyniki na mapę: przydatne, żeby zobaczyć, gdzie skupia się problem.
- **Shodan Images** (`images.shodan.io`) pokazuje tylko zebrane zrzuty ekranu.
- **Oficjalne rozszerzenie** dla Chrome i Firefoksa pokazuje IP, kraj i otwarte porty strony, którą właśnie odwiedzasz.

Na start nie trzeba pobierać żadnego programu: wystarczy strona albo klient wiersza poleceń. Z dystansem podchodź do aplikacji, które żądają od ciebie klucza API.

## Filtry Shodan: tabela, którą warto mieć pod ręką

| Filtr | Przykład | Co znajduje |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Wszystko, co odpowiada w twojej sieci |
| `org` i `asn` | `org:"Acme Corporation"` | Adresy firmy lub operatora |
| `hostname` | `hostname:example.com` | Maszyny o tej nazwie DNS |
| `port` | `port:3389` | Konkretny port |
| `product` i `version` | `product:nginx version:1.18.0` | Program i wersja |
| `http.title` | `http.title:"Index of /"` | Tytuł strony |
| `http.html` | `http.html:"admin login"` | Tekst na stronie |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Strony z tą samą ikoną |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Certyfikaty wystawione dla tej nazwy |
| `has_screenshot` | `has_screenshot:true` | Usługi, dla których istnieje obraz |
| `after` i `before` | `after:01/12/2026` | Data odczytu: dzień/miesiąc/rok |
| `hash` | `port:23 -hash:0` | Z minusem usuwa puste odpowiedzi |

## Dorki Shodan: wyszukiwania, które znajdują otwarte usługi

Dork to gotowe wyszukiwanie do konkretnego przypadku. Te szukają usług, które odpowiadają bez hasła albo pokazują za dużo. Podczas rekonesansu w teście penetracyjnym zawsze dodaj `net:` albo `org:` z zakresem zapisanym w autoryzacji.

| Co jest wystawione | Dork | Dlaczego to poważne |
| --- | --- | --- |
| Zdalny pulpit VNC bez hasła | `"authentication disabled" "RFB 003.008"` | Każdy może zobaczyć i obsługiwać ekran |
| MongoDB bez hasła | `"MongoDB Server Information" port:27017 -authentication` | Dane do odczytu i usunięcia |
| API Dockera | `"Docker Containers:" port:2375` | Możliwe przejęcie kontroli nad serwerem |
| Udostępnione foldery Windows | `"Authentication: disabled" port:445` | Pliki otwarte dla wszystkich |
| Anonimowy FTP | `"220" "230 Login successful." port:21` | Pliki do pobrania, czasem do zmiany |
| Debugowanie Androida | `"Android Debug Bridge" "Device" port:5555` | Polecenia na telefonie lub telewizorze |
| Jenkins bez logowania | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Kod i dane logowania projektów |
| Sterowniki przemysłowe Siemens | `"Siemens, SIMATIC" port:161` | Sterownik przemysłowy w Internecie |

Wynik nie dowodzi jeszcze podatności. Niektóre wyniki to **honeypoty**, czyli pułapki ustawione, by obserwować atakujących, a inne zostały już poprawione. Szczegóły poszczególnych usług znajdziesz w poradnikach o [RDP](/pl/artykuly/rdp/), MongoDB i Elasticsearch.

## Shodan kamery: jak znaleźć wystawione kamery

Kamery trafiają do Shodana, bo router udostępnia je z zewnątrz, często z fabrycznym hasłem. Te wyszukiwania rozpoznają modele po bannerze:

| Czego szuka | Wyszukiwanie |
| --- | --- |
| Strumienie wideo RTSP z zapisanym obrazem | `port:554 has_screenshot:true` |
| Telefony używane jako kamery | `"Server: IP Webcam Server" "200 OK"` |
| Program Yawcam na PC | `"Server: yawcam" "Mime-Type: text/html"` |

**Znalezienie kamery nie daje prawa do jej otwarcia.** Próba wpisania hasła do cudzego urządzenia może być przestępstwem, nawet jeśli hasło to „admin”. Żeby sprawdzić własny dom, wyszukaj swój publiczny adres IP i zobacz, czy widać port 554 albo stronę logowania. Jak działa ten protokół, wyjaśnia artykuł o porcie 554 (RTSP).

## Jak za darmo sprawdzić adres IP w InternetDB

InternetDB to usługa Shodan dla tych, którzy chcą szybkiej odpowiedzi. Nie potrzeba konta ani klucza:

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` to porty widziane jako otwarte, `vulns` to CVE powiązane z wykrytą wersją. Przydaje się do uporządkowania długiej listy IP przed właściwymi testami.

## Shodan z wiersza poleceń

**Klucz API** (osobisty klucz do korzystania z Shodana we własnych programach) znajdziesz na stronie swojego konta. Wpisz go do zmiennej `SHODAN_API_KEY` i nigdy nie zapisuj go w publicznym repozytorium.

```bash
# Oddzielne środowisko i oficjalny klient
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Zapisz klucz na komputerze
shodan init "$SHODAN_API_KEY"
# Pozostałe kredyty
shodan info
```

> Jeśli pojawi się `No module named 'pkg_resources'`, brakuje setuptools: klient 1.31.0 go potrzebuje, ale nowsze wersje Pythona nie instalują go już automatycznie. Dlatego znalazł się w poleceniu powyżej.

Polecenia na początek:

```bash
# Ile jest wyników, bez ich pobierania
shodan count port:3389 country:PL
# Wszystko, co Shodan wie o IP
shodan host 203.0.113.10
# Także odczyty z przeszłości
shodan host --history 203.0.113.10
```

`count` nie zużywa kredytów: zacznij od niego i zawężaj wyszukiwanie, aż liczba będzie do ogarnięcia. `--history` sięga do 90 dni wstecz.

### Pobieranie wyników bez marnowania kredytów

Pobierz raz, a potem pracuj na pliku. `parse` i `convert` czytają z twojego dysku i nic nie kosztują.

```bash
# Pobierz tylko raz (100 wyników = 1 kredyt)
shodan download --limit 500 acme net:203.0.113.0/24
# Potem filtruj plik, ile chcesz, za darmo
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Arkusz kalkulacyjny do raportu
shodan convert acme.json.gz xlsx
```

## Shodan w teście penetracyjnym: od nazwy firmy do celów

Załóżmy, że masz tylko domenę i podpisaną autoryzację. Schemat wygląda tak:

1. **Znajdź maszyny.** Zacznij od domeny, certyfikatów i sieci firmy.
2. **Spójrz na całość.** Dziwne porty i produkty wychodzą na jaw w statystykach.
3. **Szukaj tego, o czym nikt nie pamięta**: serwery testowe, panele, stare VPN-y.
4. **Potwierdź** własnym skanowaniem: Shodan może być opóźniony o dni.
5. **Sprawdzaj podatność** tylko na potwierdzonych celach objętych zleceniem.

```bash
# Subdomeny i rekordy DNS, ze szczegółami adresów IP
shodan domain --details example.com
# Najczęstsze porty, produkty i CVE w sieci
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

Jeśli `stats` pokaże mało maszyn, rozszerz wyszukiwanie za pomocą Amass, który szuka subdomen w wielu innych źródłach.

### Znajdowanie serwera za CDN

CDN, na przykład Cloudflare, ukrywa prawdziwy adres strony. Często jednak serwer nadal odpowiada wszystkim z tym samym certyfikatem albo tą samą ikoną. W pierwszym przypadku wystarczy `ssl.cert.subject.cn:example.com`. W drugim potrzebna jest liczba, którą Shodan oblicza z ikony:

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Zapisz skrypt jako `favicon_hash.py` i użyj liczby w filtrze `http.favicon.hash`. Adres IP, który nie należy do CDN, jest kandydatem. Jeśli rzeczywiście odpowiada, atakujący może ominąć zaporę webową: obrona to przyjmowanie ruchu tylko z adresów CDN.

### Potwierdzanie za pomocą Nmap i Nuclei

```bash
# Potwierdź adresy znalezione przez Shodan za pomocą Nmap
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

Od tego momentu pakiety wychodzą od ciebie i widać je w logach. [Nmap](/pl/artykuly/nmap/) pokaże, czy port jest nadal otwarty, a Nuclei sprawdzi znane podatności. Nmap może też przepytać wyłącznie archiwum Shodana, nie dotykając celu:

```bash
# Przeglądaj dane Shodana bez wysyłania pakietów do celu
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Uważaj na **CVE** (numery identyfikujące podatności). Shodan prawie zawsze ustala je na podstawie wersji i oznacza jako niezweryfikowane. Dystrybucja Linuksa mogła załatać błąd bez zmiany numeru wersji: w raporcie pisz tylko to, co sam potwierdziłeś.

## Używanie API Shodana w Pythonie

Ten skrypt wypisuje usługi w twojej sieci i zatrzymuje się na pierwszych 200:

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` sam przechodzi do następnej strony i zużywa kredyt co 100 wyników: limit w kodzie chroni przed ich przypadkowym wyczerpaniem. Przy wielu pojedynczych adresach lepiej użyć InternetDB.

## Alternatywy dla Shodana

| Usługa | Kiedy ją wybrać |
| --- | --- |
| Censys | Certyfikaty i hosty opisane szczegółowo |
| ZoomEye | Druga opinia, z dobrym pokryciem w Azji |
| FOFA | Wyszukiwanie paneli i aplikacji webowych |
| InternetDB | Szybka kontrola wielu IP, za darmo |

Każda z nich patrzy na Internet w innym momencie. Przy ważnym zleceniu użyj co najmniej dwóch: to, czego brakuje w jednej, często jest w drugiej.

### Censys czy Shodan: którego wybrać?

Zacznij od **Shodan**, jeśli szukasz urządzeń, kamer, instalacji przemysłowych albo chcesz gotowych dorków: ma więcej publicznych przykładów i prosty klient. Zacznij od **Censys**, jeśli pracujesz na certyfikatach albo chcesz odtworzyć wszystkie maszyny powiązane z domeną.

## Jak usunąć swoje urządzenia z Shodana

Blokowanie adresów Shodana nie wystarczy: inni dalej cię zobaczą. Liczy się zamknięcie tego, czego nie potrzebujesz.

| Co znajdziesz | Co robisz |
| --- | --- |
| Zdalny pulpit, SSH, panele administracyjne | Dostęp tylko przez VPN, z drugim składnikiem uwierzytelnienia |
| Bazy danych i API Dockera | Nasłuch tylko lokalnie lub w sieci wewnętrznej, dostęp z hasłem |
| Kamery, NAS, drukarki | Usuń przekierowanie portu na routerze i wyłącz UPnP (automatyczne otwieranie portów) |
| Strona za CDN | Zapora przyjmuje ruch tylko z adresów CDN |
| Stara wersja | Zaktualizuj: ukrycie jej w bannerze nie zamyka podatności |

Po poprawce poproś o nowy odczyt, który kosztuje jeden kredyt skanowania na IP:

```bash
# Poproś o nowy odczyt po zamknięciu portu
shodan scan submit 203.0.113.10
```

Jeśli nie masz kredytów, poczekaj na kolejny odczyt. Zamknięta usługa znika z wyszukiwania najpóźniej po 30 dniach.

### Shodan Monitor: powiadomienie, gdy otworzy się port

Shodan Monitor obserwuje twoje sieci i pisze do ciebie, gdy coś się zmieni. Z Membership obejmiesz 16 adresów IP.

```bash
# Utwórz alert dla swojej sieci i pokaż jego ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Przydatne alerty: nowa usługa, otwarta baza, podatność, wygasły certyfikat
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# To samo, zaczynając od domeny
shodan alert domain example.com
```

Zamiast `ALERT_ID` wpisz kod pokazany przez `alert list`. Najważniejszy alert to `new_service`: zgłasza każdy port, którego wcześniej nie było. Dodaj też domenę, bo maszyna włączona w chmurze może być poza twoją siecią.

## Czy Shodan jest legalny?

**Tak: wyszukiwanie w Shodanie jest legalne**, bo czytasz dane, które już zostały zebrane. Wszystko zmienia się, gdy łączysz się z urządzeniem.

| Co robisz | Czy wolno? |
| --- | --- |
| Szukanie i czytanie wyników | Tak |
| Sprawdzanie własnych adresów IP albo klienta, za jego zgodą | Tak |
| Wejście do cudzej usługi bez hasła | Nie: w Polsce może to być dostęp bez uprawnień (art. 267 kodeksu karnego) |
| Próba hasła fabrycznego | Nie, obowiązuje ta sama zasada |

Jeśli przypadkiem trafisz na wystawioną, niebezpieczną usługę, nie otwieraj jej: powiadom właściciela albo CERT Polska, podając IP, port i datę.

## Najczęstsze pytania o Shodana

### Czy Shodan może znaleźć moją lokalizację albo domowy komputer?

Dokładnej lokalizacji nie. Dla adresu IP pokazuje kraj i miasto, czyli szacunek. Zamiast domowego komputera widzi router, czyli publiczny adres. Komputer za routerem pojawia się tylko wtedy, gdy ktoś otworzył do niego port.

### Jak często Shodan się aktualizuje?

Co najmniej raz w tygodniu. Sieci obserwowane przez Shodan Monitor są odczytywane kilka razy dziennie.

### Dlaczego filtr nie daje wyników?

Zwykle po dwukropku jest spacja, brakuje cudzysłowów albo filtr nie jest objęty twoim planem, jak `vuln`.

### Co oznacza nazwa Shodan?

Pochodzi od SHODAN, sztucznej inteligencji, głównego wroga z gry System Shock. W japońskich sztukach walki shodan to pierwszy dan czarnego pasa, ale z wyszukiwarką nie ma nic wspólnego.

### Czy Shodan i Google to to samo?

Nie. Google czyta treść stron, a Shodan odpowiedzi usług, także tych bez strony internetowej.

## Źródła

- [Shodan Help Center: search syntax, credits, crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center: network monitoring, timeframes, vulnerabilities](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center: property hashes and favicon](https://help.shodan.io/mastery/property-hashes)
