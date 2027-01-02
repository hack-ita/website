---
title: "SpiderFoot: czym jest, instalacja i jak go użyć do OSINT"
description: SpiderFoot zbiera publiczne informacje o domenach, e-mailach i IP. Poznaj instalację, oficjalne źródła, polecenia, skanowanie pasywne i odczyt wyników OSINT.
image: /spiderfoot-osint-reconnaissance.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - SpiderFoot
  - OSINT Automation
  - Attack Surface Mapping
  - Digital Reconnaissance
  - Threat Intelligence
featured: false
slug: spiderfoot
keyword: spiderfoot
ai_label: translated
---
SpiderFoot to darmowy, otwartoźródłowy program, który automatyzuje OSINT (zbieranie informacji publicznie dostępnych): podajesz mu domenę, e-mail albo IP, a on odpytuje dziesiątki źródeł i łączy to, co znajdzie. Działa na twoim komputerze, z lokalnym interfejsem WWW albo z terminala. Polecenia poniżej dotyczą wersji 4.0, na Kali albo ze źródeł z Pythonem 3. Używaj ich w laboratorium albo na celach, na których testowanie masz pisemną zgodę.

## Czym jest SpiderFoot w OSINT i co znajduje?

SpiderFoot to narzędzie do automatycznego OSINT: startuje od jednej informacji i wyciąga z niej kolejne, bo **każdy wynik modułu staje się punktem wyjścia dla następnych**. Moduł to komponent, który odpytuje jakieś źródło albo wykonuje jedną operację. Dane, które zwraca, nazywa się zdarzeniem (event).

![Od domeny do portów](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUeSB8IFNwaWRlckZvb3QgfCBQdWJsaWN6bmUgxbpyw7NkxYJhJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IERvbWVuYSBleGFtcGxlLmNvbSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBDZXJ0eWZpa2F0eSBpIEROUyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBTdWJkb21lbmEgZGV2LmV4YW1wbGUuY29tJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IEFkcmVzIElQIHN1YmRvbWVueSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBQb3J0eSB6bmFuZSB6IFNob2RhbmEmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgV3luaWtpIGkga29yZWxhY2plJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU2NCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2Ny43MjkxIiB5PSIxMTQiIHdpZHRoPSIyNDUuODc1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gRG9tZW5hIGV4YW1wbGUuY29tPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjUuODQ4IiB5PSIxODciIHdpZHRoPSIyMDYuOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBDZXJ0eWZpa2F0eSBpIEROUzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjM2IiB4Mj0iNDU0LjY2NyIgeTI9IjIzNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjExLjE1IiB5PSIyNjAiIHdpZHRoPSIzMTYuMzY3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU3ViZG9tZW5hIGRldi5leGFtcGxlLmNvbTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMwOSIgeDI9IjI4NCIgeTI9IjMwOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjUwLjYzMyIgeT0iMzMzIiB3aWR0aD0iMjM3LjQwMSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEFkcmVzIElQIHN1YmRvbWVueTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgyIiB4Mj0iNDU0LjY2NyIgeTI9IjM4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM5Ljg0NyIgeT0iNDA2IiB3aWR0aD0iMjU4Ljk3MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0MjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFBvcnR5IHpuYW5lIHogU2hvZGFuYTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQ1NSIgeDI9IjI4NCIgeTI9IjQ1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODUuMDYzMSIgeT0iNDc5IiB3aWR0aD0iMjExLjIwNyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI1MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjYuIFd5bmlraSBpIGtvcmVsYWNqZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTI4IiB4Mj0iMTA1LjMzMyIgeTI9IjUyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR5PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U3BpZGVyRm9vdDwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlB1YmxpY3puZTwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7FunLDs2TFgmE8L3RleHQ+Cjwvc3ZnPgo=)

- **Czego możesz szukać:** domena lub subdomena, nazwa hosta, adres IP, sieć w notacji CIDR (blok adresów), ASN (numer identyfikujący sieć operatora), e-mail, telefon, nazwa użytkownika, imię i nazwisko, adres Bitcoin.
- **Co może znaleźć:** subdomeny, e-maile, profile w mediach społecznościowych, buckety w chmurze (przestrzenie na dane online), wycieki danych, porty, metadane dokumentów i wyniki z [dark webu](/pl/artykuly/dark-web/) przez TOR.
- **Komu się przyda:** osobie robiącej penetration test (autoryzowany atak symulowany), która musi zebrać informacje o celu, oraz komuś, kto broni firmy i chce wiedzieć, co wisi w sieci.

W naszym teście laboratoryjnym wersja 4.0.0 wyświetla 232 moduły. Z nich 85 wymaga klucza API (osobistego kodu do korzystania z zewnętrznej usługi). Możesz zacząć bez niego: większość modułów działa mimo to, a wiele usług żądających klucza ma darmowy plan.

SpiderFoot nie wykorzystuje podatności. Tworzy listę poszlak do zweryfikowania.

## Jak zainstalować SpiderFoot?

Na Kali instalujesz pakiet, bo to najkrótsza droga, a na innym systemie z Pythonem 3 używasz źródeł. Zmienia się nazwa polecenia: `spiderfoot` na Kali i `python3 ./sf.py` ze źródeł, ale opcje są te same.

### Kali Linux

```bash
# Instalacja na Kali
sudo apt install spiderfoot

# Interfejs WWW, dostępny tylko z twojego komputera
spiderfoot -l 127.0.0.1:5001
```

Zostaw otwarty terminal i wejdź przeglądarką na `http://127.0.0.1:5001`. Pakiet instaluje też `spiderfoot-cli`, który łączy się z już uruchomionym SpiderFootem: żeby uruchamiać skany z terminala, wystarczy `spiderfoot`.

### Ze źródeł

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

Polecenie `pip3` instaluje wymagane biblioteki. Jeśli przy starcie któryś moduł się nie ładuje, sprawdź najpierw, czy ten krok zakończył się bez błędów.

### Docker

Na Docker Hub nie ma oficjalnego obrazu projektu: poradniki, które podają `docker pull spiderfoot/spiderfoot`, odsyłają do nazwy, która dziś nie istnieje. Obraz (paczkę, z której startuje kontener) buduje się ze źródeł, z gotowym plikiem w katalogu:

```bash
# W katalogu spiderfoot-4.0
docker build -t spiderfoot .

# Port otwarty tylko na twoim komputerze, wyniki zapisane w wolumenie
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

Nie usuwaj `127.0.0.1` z `-p`: przy samym `5001:5001` Docker otwiera port na wszystkich interfejsach i każdy w twojej sieci może otworzyć stronę, która startuje bez hasła.

### Windows i Android

W systemie Windows najprościej uruchomić Kali w maszynie wirtualnej albo skorzystać z kontenera Docker. Na telefon projekt nie udostępnia ani aplikacji, ani pliku APK: jeśli gdzieś trafisz na plik o tej nazwie, to nie pochodzi z projektu. Z przeglądarki w telefonie możesz za to otworzyć SpiderFoota działającego na twoim komputerze, po ustawieniu mu hasła.

## SpiderFoot na GitHubie, SpiderFoot online i SpiderFoot HX

Oficjalny projekt jest na [GitHub, na stronie smicallef](https://github.com/smicallef/spiderfoot), a najwygodniejszy bezpieczny pakiet to ten z Kali. W Google pierwszy wynik bywa innym serwisem, więc sprawdzaj, gdzie jesteś:

| Adres | Czym jest |
| --- | --- |
| github.com/smicallef/spiderfoot | Oryginalny kod do pobrania |
| spiderfoot.net | Stara strona: dziś prowadzi do Intel 471, firmy, która przejęła SpiderFoot |
| spiderfoot.tools | Serwis online, który deklaruje brak powiązania z projektem |
| spiderfoot.xyz | Niezależny poradnik |

**SpiderFoot HX** był wersją online prowadzoną przez firmę: jej strony już nie istnieją. Dziś oryginalną, darmową wersję się instaluje, a nie używa przez stronę internetową. Zanim wpiszesz domenę klienta albo e-mail w serwisie online o takiej nazwie, pamiętaj, że wyszukiwanie zostaje w jego systemach.

## Jak działa SpiderFoot? Pierwsze skanowanie z GUI i wybór trybu

Na pierwsze skanowanie wybierz **Passive**: zbiera dane bez kontaktowania się z celem ani z jego podmiotami powiązanymi.

1. Otwórz `New Scan` i nadaj skanowi nazwę.
2. Wpisz cel, na przykład `example.com`.
3. Wybierz tryb albo zaznacz pojedyncze moduły.
4. Kliknij `Run Scan Now`.
5. Otwórz `Browse`, żeby czytać wyniki podzielone na typy danych.

| Tryb | Co robi | Kontaktuje się z celem? | Kiedy go użyć |
| --- | --- | --- | --- |
| Passive | Włącza tylko moduły, które się z nim nie kontaktują | Nie | Pierwsza runda albo reguły zakazujące bezpośredniego kontaktu |
| Footprint | Szuka tego, co cel pokazuje w Internecie | Tak, intensywnie odwiedza jego strony | Rozpoznanie firmy, z którą wolno ci się kontaktować |
| Investigate | Zbiera trochę danych i odpytuje listy blokad oraz źródła o złośliwych stronach | Możliwe: sprawdź moduły | Podejrzana domena lub IP |
| All | Włącza wszystkie moduły | Tak | Pełne zbieranie, gdy możesz poczekać |

Footprint brzmi niewinnie, ale generuje wizyty, które cel może zobaczyć w swoich logach. Nawet w trybie Passive zostaje ślad gdzie indziej: zewnętrzne usługi dostają twoje zapytania i mogą je powiązać z twoim kluczem API. W zleceniu używaj osobnych kluczy dla tego klienta i unieważnij je na końcu.

Czas trwania zależy od włączonych modułów, wielkości celu i limitów API.

## Logowanie do SpiderFoot: jak ustawić hasło

SpiderFoot nie ma domyślnych danych logowania: **podstawowy interfejs WWW otwiera się bez hasła**. Żeby włączyć logowanie, utwórz plik o nazwie `passwd` w katalogu danych SpiderFoot, z jednym wierszem w tym formacie:

`user:password`

Gdy plik istnieje, SpiderFoot pyta o użytkownika i hasło. Hasło jest zapisane w pliku jawnym tekstem, więc wybierz takie, którego nie używasz nigdzie indziej. Jeśli pracujesz sam, zostaw program nasłuchujący na `127.0.0.1`: każdy, kto wejdzie na stronę bez hasła, może czytać wyniki.

## Jak używać SpiderFoot z terminala i zapisywać wyniki

Żeby zapisać skan, użyj `>` i nazwy pliku. **Opcja `-f` nie wskazuje pliku**: pokazuje tylko typy danych, o które prosisz opcją `-t`.

```bash
# Skanowanie pasywne z terminala, wynik w CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Tylko wybrane moduły: certyfikaty, WHOIS i e-maile
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# Lista modułów i typów danych
spiderfoot -M
spiderfoot -T
```

| Opcja | Działanie |
| --- | --- |
| `-s` | Cel |
| `-u` | Wybiera moduły według zastosowania: `all`, `footprint`, `investigate`, `passive` |
| `-m` | Używa tylko wymienionych modułów |
| `-t` | Żąda określonych typów danych, a moduły wybiera sam |
| `-f` | Pokazuje tylko typy wskazane w `-t` |
| `-x` | Używa tylko modułów, które przyjmują cel bezpośrednio |
| `-o` | Format: `tab`, `csv` lub `json` |
| `-q` | Ukrywa komunikaty, **w tym błędy** |
| `-max-threads` | Ile modułów działa równocześnie |

Pusty plik nie dowodzi, że cel jest czysty. Powtórz polecenie bez `-q`: jeśli był błąd, teraz go zobaczysz.

## Szukanie subdomen: od pasywnego przeglądu po próby na DNS

Subdomeny pokazują atakującemu, jakie systemy istnieją. Nazwy takie jak `dev`, `staging`, `admin` czy `vpn` warto sprawdzić w pierwszej kolejności, bo mogą wskazywać środowiska testowe albo punkty dostępu.

Z trzech poniższych poleceń **tylko pierwsze jest pasywne**. Drugie może też włączyć moduły kontaktujące się z celem, a trzecie na pewno się z nim kontaktuje.

```bash
# Pierwsza runda: tylko moduły, które nie kontaktują się z celem
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Tylko subdomeny z modułów startujących bezpośrednio od domeny: może dojść do kontaktu z celem
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Sprawdzanie typowych nazw: ten moduł kontaktuje się z celem
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

Pierwsze polecenie zapisuje wszystkie typy danych. W drugim `-f` pokazuje tylko nazwy, a `-t` wybiera moduły według typu danych, bez sprawdzania, czy kontaktują się z celem. Opcja `-x` ogranicza szum, ale też przerywa łańcuch: nie używa modułów, które pracują tylko na danych odkrytych po drodze. Jeśli kontakt jest zakazany, zatrzymaj się na pierwszym.

Każdy wiersz CSV ma cztery części: moduł, typ danych, dane źródłowe i znalezione dane. Tym poleceniem zachowujesz tylko subdomeny, bez duplikatów:

```bash
# Z CSV do czystej listy subdomen
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Moduł | Co dostajesz | Kontaktuje się z celem? |
| --- | --- | --- |
| `sfp_crt` | Nazwy z dawnych certyfikatów z crt.sh | Nie |
| `sfp_certspotter` | Nazwy z certyfikatów CertSpotter | Nie |
| `sfp_dnsbrute` | Subdomeny o typowych nazwach | Tak |
| `sfp_dnszonexfer` | Pełna lista DNS, jeśli serwer dopuszcza transfer strefy | Tak |
| `sfp_spider` | Dane zawarte na stronach web | Tak |
| `sfp_subdomain_takeover` | Subdomeny, które ktoś inny mógłby przejąć | Tak |
| `sfp_s3bucket` | Buckety Amazon S3 z nazwą celu i próba wylistowania ich zawartości | Nie, kontaktuje się z Amazonem |
| `sfp_archiveorg` | Stare wersje plików i ciekawe strony z Wayback Machine | Nie |

Nazwa znaleziona w starym certyfikacie może już nie istnieć. Żeby poszerzyć wyszukiwanie, porównaj listę z wynikami Amass, narzędzia do enumeracji subdomen.

## Szukanie e-maili, nazw użytkownika i wycieków danych

Żeby wyszukać e-mail w SpiderFoot, wpisz go jako cel w interfejsie WWW albo po `-s`. Jeśli startujesz od domeny, szukasz adresów firmy.

- `sfp_email` zbiera adresy e-mail.
- `sfp_hunter` pyta hunter.io o e-maile domeny.
- `sfp_accounts` szuka tej samej nazwy użytkownika na prawie 200 stronach.
- `sfp_github` szuka powiązanych publicznych repozytoriów.
- Integracja z [Have I Been Pwned](/pl/artykuly/have-i-been-pwned/) pokazuje, czy e-mail występuje w znanych wyciekach danych.

Atakujący używa tych danych, żeby odtworzyć format adresów firmowych i wybrać osoby, które zaatakuje. MITRE ATT&CK, publiczny katalog technik ataku, oznacza takie zbieranie danych o tożsamości jako T1589.

Wyciek, w którym pojawił się e-mail, **nie oznacza, że hasło nadal działa**. Sprawdź datę i to, czy dane są jawne, czy są hashem (cyfrowym odciskiem hasła). Hasha nie da się odszyfrować: hasło trzeba odzyskać przez łamanie, czyli sprawdzanie możliwych haseł, aż jedno da ten sam odcisk. Sprawdzanie ponownego użycia hasła robisz tylko wtedy, gdy zlecenie to przewiduje. Nawet ta sama nazwa użytkownika na dwóch stronach może należeć do różnych osób.

## Czytanie wyników: korelacja to nie dowód

Zacznij od korelacji, potem wróć do danych, które ją wywołały. Od wersji 4.0 wyniki analizuje 37 gotowych reguł, które zgłaszają to, co zasługuje na uwagę. Każde zgłoszenie to poszlaka do potwierdzenia ręcznie.

| Reguła | Co sugeruje | Co sprawdzić |
| --- | --- | --- |
| `database_exposed` | Baza danych otwarta w Internecie | Czy nadal odpowiada i czyja jest |
| `remote_desktop_exposed` | Zdalny pulpit dostępny | Czy port jest dziś otwarty |
| `cloud_bucket_open` | Otwarty bucket w chmurze | Czy naprawdę należy do celu |
| `dns_zone_transfer_possible` | DNS wydaje listę nazw | Czy serwer przyjmuje takie żądanie |
| `dev_or_test_system` | System testowy | Czy jest aktywny i zawiera prawdziwe dane |
| `outlier_webserver` | Serwer inny niż pozostałe | Czy to zapomniany system |
| `open_port_version` | Port ujawnia wersję | Czy zadeklarowana wersja jest prawdziwa |
| `email_in_multiple_breaches` | E-mail w kilku wyciekach | Daty i rodzaj wyciekniętych danych |

Poziom ryzyka jest zapisany w regule, nie zmierzony na celu. INFO nie oznacza luki.

Dwa typy danych często mylą:

- `WEBSERVER_BANNER` to tekst, którym serwer się przedstawia. Odczytanie „Apache 2.4” wskazuje, co sprawdzić, a nie to, że serwer jest podatny.
- `CO_HOSTED_SITE` wskazuje inną stronę na tym samym IP. Może to być klient z tego samego hostingu: bez potwierdzenia zostaje poza testem.

## SpiderFoot w penteście: sprawdzanie hostów i portów

Po skanie w SpiderFoot sprawdź, które subdomeny odpowiadają, a potem które porty i usługi są otwarte. Od tego momentu kontaktujesz się z celem: to skanowanie aktywne (T1595) i może pojawić się w jego logach.

Zacznij od `subdomains.txt`, utworzonego wyżej, i usuń nazwy spoza zakresu autoryzacji.

```bash
# Które subdomeny odpowiadają, z tytułem i technologiami
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Porty i wersje na autoryzowanym hoście
nmap -sV -Pn 192.168.56.20 -oA host
```

W `live.txt` znajdziesz hosty odpowiadające przez HTTP, z kodem statusu, tytułem i technologiami. Brak nazwy nie wyklucza innych aktywnych usług. Do filtrowania długich list jest poradnik o sondowaniu HTTP narzędziem httpx.

W wyniku Nmapa sprawdź porty `open` i kolumnę wersji. Z `-Pn` skan rusza nawet wtedy, gdy host wygląda na wyłączony, więc może trwać dłużej. Pozostałe opcje są na stronie [o poleceniach Nmapa do skanowania portów](/pl/artykuly/nmap/).

## Powtarzanie skanowania co dzień

Zaplanowane skanowanie ujawnia nowe subdomeny i wystawione usługi. Ten skrypt tworzy katalog dla każdego dnia i zapisuje w nim CSV:

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Zapisz go jako `/opt/scripts/daily_osint_scan.sh`, nadaj mu prawo do wykonywania i dodaj przez `crontab -e` poniższy wiersz, żeby startował co noc o 2:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

Użytkownik, który go uruchamia, musi mieć prawo zapisu w `/var/scans`. Porównuj pliki z dwóch dni: nowa nazwa wymaga sprawdzenia, a zniknięcie którejś może wynikać z tego, że jakieś źródło nie odpowiedziało.

## Tworzenie własnych modułów i reguł

Napisz moduł, który odpytuje źródło nieznane SpiderFootowi. Napisz regułę, żeby zgłaszać kombinację danych, które już zebrano.

### Własny moduł w Pythonie

Zapisz ten kod w katalogu `modules` SpiderFoot, w pliku Pythona o tej samej nazwie co klasa: `sfp_custom_example`.

```python
from spiderfoot import SpiderFootPlugin, SpiderFootEvent

class sfp_custom_example(SpiderFootPlugin):
    meta = {
        'name': 'Custom Example Module',
        'summary': 'Queries an internal source',
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive DNS'],
    }

    opts = {'api_key': ''}
    optdescs = {'api_key': 'API key for the service'}
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        for opt in userOpts:
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['INTERNET_NAME']

    def handleEvent(self, event):
        eventData = event.data
        if eventData in self.results:
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(f"https://api.example.com/lookup?domain={eventData}")
        if res['content']:
            evt = SpiderFootEvent('INTERNET_NAME', f"subdomain.{eventData}", self.__class__.__name__, event)
            self.notifyListeners(evt)
```

- `watchedEvents` mówi, jakie dane uruchamiają moduł.
- `producedEvents` mówi, jakie dane może zwrócić.
- `handleEvent` wykonuje pracę i pomija wartości już widziane.
- `notifyListeners` przekazuje wynik pozostałym modułom.

Kod jest szkieletem: jeśli źródło odpowie, zawsze tworzy nazwę złożoną z `subdomain` i domeny. Zamień tę część na odczyt prawdziwej odpowiedzi, bo inaczej wygenerujesz fałszywe dane, z których skorzystają inne moduły. Potem uruchom SpiderFoot ponownie i szukaj `sfp_custom_example` na liście `-M`. Jeśli go nie ma, sprawdź jeszcze raz katalog i nazwę pliku.

### Reguły korelacji w YAML

Reguła to zapytanie do bazy wyników, zapisane w YAML (formacie tekstowym z polami). Ma cztery główne sekcje:

| Sekcja | Do czego służy | Przykład słowami |
| --- | --- | --- |
| `collections` | Wybiera dane | Weź otwarte porty |
| `aggregation` | Grupuje je | Połącz je według hosta |
| `analysis` | Ocenia je | Zostaw tylko interesujące grupy |
| `headline` | Tworzy wyświetlane zdanie | Usługa do sprawdzenia na tym hoście |

Najbezpieczniej zacząć od skopiowania podobnej gotowej reguły i zmieniania po jednej części naraz. Niektóre przykłady krążące po sieci używają kluczy `trigger` i `action`: nie trzymają się tej struktury i nie działają, więc nie zaczynaj od nich.

Opcją `-C` stosujesz reguły do już wykonanego skanu, bez ponownego zbierania danych. Jeśli reguła coś znajdzie, przeczytaj zdanie z `headline` i wróć do danych, które ją uruchomiły. Ograniczeniem jest zbieranie: jeśli żaden moduł nie szukał portów, reguła o portach nic nie zgłosi, nawet gdy są otwarte.

## Jakie są alternatywy dla SpiderFoot i które wybrać?

Najważniejsze alternatywy to Maltego, Recon-ng i theHarvester. SpiderFoot wybierz, gdy chcesz objąć wiele źródeł przy małej konfiguracji; inne narzędzia lepiej sprawdzą się, gdy potrzebujesz większej kontroli albo węższego wyszukiwania.

| Narzędzie | Jak działa | Kiedy je wybrać |
| --- | --- | --- |
| SpiderFoot | Automatyczne zbieranie i korelacja | Szeroka mapa i powtarzane kontrole |
| Maltego | Graf obsługiwany ręcznie | Śledzenie powiązań między osobami, domenami i firmami |
| Recon-ng | Moduły z terminala, dobre do skryptów | Kontrola każdego kroku |
| theHarvester | Szybkie i ukierunkowane zbieranie | Pierwsza runda po e-mailach i subdomenach |

Można je też łączyć: zbierz dane SpiderFootem, potem prześledź konkretne połączenie w [grafie Maltego](/pl/artykuly/maltego/). Jeśli chcesz powtarzalny przepływ z terminala, zajrzyj do Recon-ng, a po szybką listę adresów wystarczy theHarvester.

## Częste problemy

- **Skanowanie stoi na 0%:** wybrane moduły mogą nie przyjmować tego typu celu. Moduł dla domen nie ruszy od IP.
- **Brak wyników:** sprawdź, czy dobrze wpisałeś domenę, usuń `-q` i przeczytaj błędy.
- **Przekroczony limit żądań:** źródło zablokowało zapytania. Dodaj klucz API w ustawieniach albo sprawdź swój plan.
- **Moduł się nie ładuje:** może brakować biblioteki Pythona. Powtórz instalację `requirements.txt`.
- **Wyniki się nie zapisują:** sprawdź miejsce na dysku i uprawnienia katalogu danych.

## Jak wykryć SpiderFoot i ograniczyć to, co znajduje

Pasywne skanowanie trudno wykryć, bo odbywa się poza twoją siecią. Najbardziej przydatna obrona to ograniczenie publicznych danych: uruchom SpiderFoot na swojej domenie i popraw to, co wyjdzie, w tej kolejności.

1. **Zamknij wystawione usługi.** Usuń z Internetu bazy danych i zdalny pulpit, a dostęp zdalny postaw za VPN. Ustaw buckety w chmurze jako prywatne.
2. **Wyłącz zapomniane systemy.** Zlikwiduj środowiska testowe i usuń ich rekordy DNS. Rekord wskazujący na porzucony serwis może umożliwić subdomain takeover (przejęcie subdomeny przez kogoś innego).
3. **Zablokuj transfer strefy.** Zezwól na niego tylko swoim pomocniczym serwerom DNS.
4. **Unieważnij hasła, które wyciekły.** Włącz uwierzytelnianie wieloskładnikowe, zmień hasła, które pojawiły się w wycieku, i uniemożliw ich ponowne użycie.
5. **Kontroluj nowe certyfikaty.** Rejestry są publiczne: wewnętrzna nazwa zapisana w certyfikacie staje się widoczna dla wszystkich.
6. **Oczyść dokumenty.** Usuń metadane przed publikacją i ogranicz szczegóły techniczne w ogłoszeniach o pracę.

Aktywne moduły z kolei zostawiają ślady. W logach DNS szukaj wielu zapytań o nieistniejące nazwy w krótkim czasie i prób transferu strefy. W logach serwera WWW szukaj jednego adresu, który odwiedza wiele stron po kolei. Ogranicz częstotliwość zapytań i ustaw alert na te sygnały: wskazują, że ktoś skanuje, ale nie mówią, jakim programem.

Niektórych danych nie da się wycofać: historyczny WHOIS, stare certyfikaty i już opublikowane wycieki. Traktuj je jako znane atakującemu.

Chroń też swojego SpiderFoota. Jego baza zbiera e-maile, słabe punkty i dane klientów: trzymaj interfejs WWW tylko lokalnie, ustaw hasło i usuwaj skany, które już nie są potrzebne.

## Najczęstsze pytania o SpiderFoot

### Czy SpiderFoot jest darmowy?

Tak, SpiderFoot 4.0 to darmowe oprogramowanie na licencji MIT. Niektóre zewnętrzne usługi, które odpytuje, mogą być płatne, ale wiele z nich ma darmowy plan z limitem zapytań.

### Czy korzystanie ze SpiderFoota jest legalne?

Zależy od tego, czego szukasz, u kogo i jakimi modułami. Przeglądanie publicznych źródeł to coś innego niż kontaktowanie się z systemami innych osób, a publiczne dane osobowe też mają swoje zasady. Do testu potrzebna jest pisemna autoryzacja z celami i dozwolonymi działaniami. W Polsce nieuprawniony dostęp jest karany na podstawie art. 267 Kodeksu karnego.

### Czy SpiderFoot jest bezpieczny do zainstalowania?

Tak, pod warunkiem że weźmiesz go z Kali albo z oficjalnego projektu, bo kod jest otwarty, a Kali dystrybuuje go jako pakiet. Realne ryzyko tkwi w konfiguracji: strona startuje bez hasła, więc zostaw ją dostępną tylko z twojego komputera.

### Czy da się używać SpiderFoot online?

Nie w oryginalnej wersji: obsługujesz go z przeglądarki, ale program działa na twojej maszynie. Serwisy oferujące SpiderFoot online nie należą do projektu. Jeśli chcesz mieć do niego dostęp spoza domu, postaw go na własnym serwerze z hasłem i ogranicz, kto może wejść.

## Źródła

- [SpiderFoot w Kali Linux: pakiet i opcje](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK: zbieranie informacji o celu](https://attack.mitre.org/tactics/TA0043/)
