---
title: "Maltego: czym jest, pobieranie i jak używać do OSINT"
description: "Maltego: czym jest, czy jest za darmo, pobieranie i instalacja, pierwsze wyszukiwanie OSINT. Transform, Machine i jak sprawdzić wyniki przed raportem."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
slug: maltego
keyword: maltego
ai_label: translated
---
**Maltego to program, który szuka publicznych informacji o domenach, adresach e-mail, osobach i sieciach i pokazuje je jako mapę powiązań.** Jest też wersja darmowa. Tutaj zobaczysz, jak je zainstalować, jak przeprowadzić pierwsze wyszukiwanie i jak użyć go w teście bezpieczeństwa, nie myląc poszlaki z dowodem.

## Do czego służy Maltego?

Maltego służy do OSINT, czyli wyszukiwania w źródłach publicznych. Zaczynasz od jednej informacji, na przykład domeny, adresu e-mail albo IP. Maltego odpytuje różne źródła i rysuje **mapę** tego, co jest z nim powiązane.

Przydaje się, gdy danych jest dużo i liczą się powiązania: dwie strony na tym samym serwerze, ta sama osoba za dwiema firmami, zapomniana stara subdomena. Atakujący używa go, żeby przygotować autoryzowany test. Obrońca używa go, żeby zobaczyć, co o jego firmie da się znaleźć w sieci.

Pięć pojęć wystarczy, żeby zrozumieć program:

| Pojęcie | Co znaczy | Przykład |
| --- | --- | --- |
| **Entity** | Punkt na mapie | `example.com`, adres IP, e-mail |
| **Transform** | Wyszukiwanie, które startuje od punktu i znajduje kolejne | Od domeny do jej adresów IP |
| **Link** | Linia między dwoma punktami | Ta domena używa tego IP |
| **Pivot** | Ruszenie dalej od właśnie znalezionego punktu | Od IP do innych stron na tym serwerze |
| **Machine** | Kilka Transform uruchomionych jedna po drugiej | Footprint L1 na domenie |

![Maltego pyta źródła i rysuje powiązania](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUeSB8IE1hbHRlZ28gfCDFuXLDs2TFgmEgcHVibGljem5lJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFdwaXN6IGRvbWVuxJkmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgVHJhbnNmb3JtOiBjbyB3aWVzej8mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgSVAsIGVtYWlsLCBzdWJkb21lbnkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgTWFwYSBwb3dpxIV6YcWEJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFBpdm90IG5hIG5vd3kgcHVua3QmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDkxIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ3OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ3OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjEwMi4wMTIiIHk9IjExNCIgd2lkdGg9IjE3Ny4zMSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFdwaXN6IGRvbWVuxJk8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0My41MDciIHk9IjE4NyIgd2lkdGg9IjI1MS42NTMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUcmFuc2Zvcm06IGNvIHdpZXN6PzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjM2IiB4Mj0iNDU0LjY2NyIgeTI9IjIzNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQ4LjUxNCIgeT0iMjYwIiB3aWR0aD0iMjQxLjYzOCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyODIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIElQLCBlbWFpbCwgc3ViZG9tZW55PC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzA5IiB4Mj0iMjg0IiB5Mj0iMzA5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5Ni42MTkxIiB5PSIzMzMiIHdpZHRoPSIxODguMDk1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gTWFwYSBwb3dpxIV6YcWEPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODIiIHgyPSIxMDUuMzMzIiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3NS42MjU3IiB5PSI0MDYiIHdpZHRoPSIyMzAuMDgyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gUGl2b3QgbmEgbm93eSBwdW5rdDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQ1NSIgeDI9IjI3NiIgeTI9IjQ1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR5PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+TWFsdGVnbzwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPsW5csOzZMWCYTwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5wdWJsaWN6bmU8L3RleHQ+Cjwvc3ZnPgo=)

## Czy Maltego jest za darmo? Cena i plany

Tak, istnieje plan darmowy bez terminu ważności. Nazywa się **Basic** i obejmuje Community Edition, często skracaną do Maltego CE. Oto ceny odczytane z oficjalnej strony 1 stycznia 2027:

| Plan | Cena | Kredyty miesięcznie |
| --- | --- | --- |
| Basic | 0 euro | 200 |
| Basic+ | 0 euro, z rządowym lub organizacyjnym adresem e-mail | 1000 |
| Entry | 3000 euro rocznie | 10 000 |
| Professional | 7500 euro rocznie | 20 000 lub 40 000 |
| Enterprise | Na zapytanie | Do uzgodnienia |

Wersja darmowa ma dwa ograniczenia, które szybko zauważysz: **24 wyniki na każdą Transform** i **10 000 entity na graf**. Kredyty służą do danych sprzedawanych przez Maltego, a niewykorzystane przepadają na koniec miesiąca.

W starszych poradnikach nadal znajdziesz nazwy Classic i XL, ale dziś nie ma ich już na stronie z cenami. Jeśli masz używać planu darmowego do pracy, najpierw sprawdź umowę na stronie.

### Klucz licencyjny Maltego, keygen i crack

Do planu darmowego nie potrzebujesz klucza licencyjnego: logujesz się na konto, **Maltego ID**. „Keygeny” i „cracki” to programy nieznanych autorów, które uruchamiasz na swoim komputerze, czyli najbardziej klasyczny sposób, żeby złapać malware. Dodatkowo wyszukiwania idą przez serwery Maltego i innych dostawców, więc zmodyfikowany program nie da ci danych płatnych za darmo.

## Maltego download i instalacja

Pobieraj je tylko z **maltego.com**. Potrzebujesz 64-bitowej Javy w wersji 8, 11 lub 17 i co najmniej 8 GB RAM.

| System | Co wybrać |
| --- | --- |
| Windows | Plik EXE z dołączoną Javą, jeśli Javy jeszcze nie masz |
| Mac | Plik DMG, przeciągnij do Aplikacji |
| Linux | Pakiet DEB, RPM albo ZIP |
| Kali Linux | Pakiet `maltego`, z `apt` |

Na Kali:

```bash
sudo apt update
sudo apt install maltego
```

Na Ubuntu i Debianie pobierz DEB i z tego samego katalogu użyj jego nazwy zamiast tej z przykładu:

```bash
sudo apt install ./Maltego.deb
```

Przy pierwszym uruchomieniu wybierz **Maltego ID**, potem **Online Activation** i **Browser Login**. Zaloguj się w przeglądarce i wróć do programu.

## Jak używać Maltego: pierwsze wyszukiwanie

1. Otwórz nowy graf.
2. Przeciągnij na arkusz entity **Domain** i wpisz domenę: swoją albo taką, na której sprawdzanie masz zgodę.
3. Kliknij prawym przyciskiem myszy: pojawi się lista Transform pasujących do domeny.
4. Najpierw uruchom te działające na DNS: znajdą nazwy, serwery pocztowe i adresy IP.
5. Wybierz ciekawy wynik i ruszaj dalej od niego. To jest pivot.

Uruchamiaj jedną Transform naraz. Gdy odpalisz „wszystkie razem”, zużyjesz kredyty i zapchasz graf danymi, o które nie prosiłeś.

### Machine: gotowe wyszukiwanie

Machine wykonuje kilka kroków sama. Kliknij **Run Machine**, wybierz jedną, wpisz domenę i kliknij **Finish**. Poniższe są już w pakiecie i darmowe:

| Machine | Kiedy jej użyć |
| --- | --- |
| Footprint L1 | Pierwsze spojrzenie na domenę |
| Footprint L2 i L3 | Szersze wyszukiwanie, z większą liczbą wyników do oczyszczenia |
| Footprint XXL | Firmy z wieloma domenami |
| Company Stalker | E-maile związane z domeną |
| Person - Email Address | E-mail konkretnej osoby |

Zacznij od L1. Pozostałe poszerzają wyszukiwanie, a wraz z nim także błędy.

## Maltego OSINT: trzy przydatne wyszukiwania w teście penetracyjnym

Przykłady używają `example.com`. Stosuj te same ruchy tylko w zakresie wpisanym w twoje zlecenie.

### Od domeny do zapomnianych serwerów

To wyszukiwanie daje najwięcej. Zacznij od domeny, znajdź subdomeny i przyjrzyj się nazwom: `old`, `dev`, `staging` i `vpn` często wskazują maszyny, których nikt nie aktualizuje.

Dobrym źródłem są **certyfikaty HTTPS**: każdy publiczny certyfikat trafia do jawnego rejestru, z nazwami stron. Możesz go przejrzeć także bez Maltego:

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

Z odnalezionych adresów IP przejdź do [Shodana](/pl/artykuly/shodan/), który pokazuje porty i usługi widziane już przez innych, bez dotykania serwera przez ciebie.

### Od e-maila do osoby

Z firmowego adresu można dojść do imienia i nazwiska, publicznych profili i schematu adresów, na przykład imię kropka nazwisko. Schemat przydaje się do przygotowania listy użytkowników na autoryzowany test haseł.

Jeśli e-mail pojawia się w wycieku danych, masz **poszlakę, nie hasło**. Trzeba sprawdzić, co zawiera ten wyciek. Jeśli jest tam hash, testuj go offline w [Hashcacie](/pl/artykuly/hashcat/); jeśli jest tylko e-mail, wiesz wyłącznie, że konto istniało.

### Od IP do innych stron

Z IP przejdziesz do sieci i innych stron na tym samym serwerze. Uważaj na **hosting współdzielony**: pod jednym adresem może działać kilkaset stron różnych osób. Sąsiedztwo nie znaczy, że należą do tej samej firmy.

## Sprawdź wynik, zanim mu uwierzysz

Linia na grafie mówi: „jedno źródło połączyło te dwie informacje”. Nie mówi, że to prawda dzisiaj. Zanim wpiszesz to do raportu, zadaj sobie trzy pytania: z jakiego źródła pochodzi, z kiedy jest i czy potwierdza to drugie źródło?

Dla domeny wystarczą trzy polecenia. Dwa pierwsze pytają publiczne usługi, a trzecie **łączy się naprawdę z serwerem**, więc potrzebujesz zgody:

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Import danych z theHarvester do Maltego

theHarvester szybciej zbiera e-maile i subdomeny, Maltego lepiej je pokazuje. Użyj ich razem. Najpierw zbierz dane i zapisz je w JSON:

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Potem zapisz ten skrypt jako `harvest_to_csv.py`. Utworzy tabelę z domeną w pierwszej kolumnie i znalezionymi danymi w drugiej:

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

Dla pliku testowego wynik wygląda tak:

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

W Maltego otwórz zakładkę **Import | Export**, wybierz **Import a 3rd Party Table** i wskaż, co zawiera każda kolumna. Program sam narysuje linie.

## Tworzenie Transform w Pythonie

Jeśli masz własne źródło, na przykład wewnętrzny inwentarz, możesz je podłączyć. Wiele poradników nadal używa `maltego-trx`, ale ten projekt został zarchiwizowany w lipcu 2026. Aktualny nazywa się **maltego-transforms** i wymaga Pythona 3.11 lub nowszego.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

Przykładowa Transform `project.py` przyjmuje domenę i zwraca jej adresy IP:

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Uruchom ją, a z drugiego terminala sprawdź, czy Transform jest widoczna:

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

W laboratorium ta Transform dla domeny `localhost` zwróciła `127.0.0.1`. Żeby użyć jej w programie, dodaj w Maltego adres lokalnego serwera, który kończy się na `/seed`. Zostaw serwer tylko na swoim komputerze: kto do niego dotrze, może korzystać z twojego źródła.

## Czy Maltego zostawia ślady?

Zwykle cel niczego nie widzi, bo Maltego pyta zewnętrzne źródła. Są jednak dwa wyjątki:

- **niektóre Transform łączą się ze stroną**, na przykład te, które robią kopię albo zrzut ekranu;
- **dostawca danych wie, czego szukałeś**, z jakiego konta i kiedy.

Dla klienta używaj osobnych kont i kluczy, przeczytaj opis Transform przed jej uruchomieniem, a po zakończeniu pracy usuń grafy i klucze. Pamiętaj też, że zbierasz dane prawdziwych ludzi: w Europie obowiązuje RODO (GDPR), nawet gdy informacja jest publiczna.

## Jak się bronić: ogranicz to, co Maltego znajdzie o tobie

- **Sprawdzaj swoją domenę** parę razy w roku i porównuj mapy.
- **Wyłącz stare subdomeny** i usuń też ich rekord DNS.
- **Nie wpisuj wewnętrznych nazw do certyfikatów**: trafiają do publicznego rejestru.
- **Sprawdzaj firmowe e-maile** w wyciekach danych i zmień zagrożone hasła.
- **Usuń szczegóły techniczne** z ogłoszeń o pracę, profili i opublikowanych dokumentów. Autora i oprogramowanie zapisane w plikach wykryjesz za pomocą FOCA.

## Alternatywy dla Maltego

| Program | Dobry wybór, gdy |
| --- | --- |
| theHarvester | Chcesz szybko zebrać e-maile i subdomeny |
| [SpiderFoot](/pl/artykuly/spiderfoot/) | Chcesz uruchomić wiele sprawdzeń automatycznie |
| Recon-ng | Pracujesz w terminalu i chcesz powtarzać te same kroki |
| Maltego | Musisz zrozumieć i pokazać powiązania |

Wszystkich da się używać za darmo, przynajmniej w jakiejś wersji. Wygodna ścieżka: zbierz dane jednym z pierwszych trzech, uporządkuj w Maltego i sprawdź ręcznie.

## Częste problemy

| Problem | Prawdopodobna przyczyna | Rozwiązanie |
| --- | --- | --- |
| Maltego się nie uruchamia | Brakuje Javy albo jest w złej wersji | Zainstaluj Javę 17 w wersji 64-bitowej albo pakiet dla Windows z dołączoną Javą |
| Zero wyników | Brakuje klucza albo skończyły się kredyty | Sprawdź ustawienia Transform i swoje konto |
| Zawsze 24 wyniki | To limit wersji darmowej | Zacznij od bardziej precyzyjnych danych |
| Nieczytelny graf | Za dużo punktów | Usuń te bez połączeń i podziel na kilka plików |

## Najczęstsze pytania

**Czy Maltego jest bezpieczne i wiarygodne?** Oficjalny program tak, jeśli pobierzesz je ze strony. Wyniki trzeba jednak sprawdzać, bo zależą od źródeł.

**Czy Maltego jest legalne?** Tak. Liczy się to, jak go używasz: zbieranie danych o osobie bez uzasadnionego powodu może naruszać prywatność, a próba wejścia do znalezionych systemów bez zgody jest przestępstwem.

**Czy można używać Maltego online?** Tak, istnieje wersja Maltego Graph w przeglądarce. Na swoim koncie zobaczysz, czy twój plan ją obejmuje.

**Czy Maltego skanuje porty?** Nie, to nie jego zadanie. Może pokazać dane już zebrane przez innych, na przykład te z Shodana. Do skanowania użyj Nmapa.

## Źródła

- [Maltego Docs: ograniczenia Community Edition](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs: instalacja, wymagania i aktywacja](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs: Machines i importowanie tabel](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
