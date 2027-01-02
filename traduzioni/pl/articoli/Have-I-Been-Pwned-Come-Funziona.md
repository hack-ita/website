---
title: "Have I Been Pwned: jak działa i czy jest bezpieczne"
description: Have I Been Pwned pokaże, czy Twój e-mail pojawił się w znanym wycieku danych. Jak rozpoznać prawdziwą stronę, odczytać wynik i co robić, gdy jesteś na liście.
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
slug: have-i-been-pwned
keyword: have i been pwned
ai_label: translated
---
**Have I Been Pwned** to bezpłatny serwis, który sprawdza, czy Twój adres e-mail pojawił się w znanym już wycieku. Wejdź na `haveibeenpwned.com`, wpisz adres i przeczytaj listę usług, z których dane wyciekły: rejestracja nie jest potrzebna i nikt nie prosi o hasło do poczty. Tu dowiesz się, jak czytać wynik, co robić, gdy jesteś na liście, i jak ten sam zbiór danych wykorzystuje się podczas testu penetracyjnego.

## Czym jest Have I Been Pwned

To archiwum naruszeń założone w 2013 roku przez australijskiego eksperta ds. bezpieczeństwa Troya Hunta, który nadal je prowadzi. Gdy jakaś strona zostaje zhakowana i dane trafiają do obiegu, Have I Been Pwned (często pisane HIBP) zapisuje, które adresy e-mail się w nich znalazły. Według stanu na 1 stycznia 2027 roku serwis obejmował **1068 naruszeń** i ponad **18 miliardów** adresów. Ta sama osoba może występować wiele razy.

Nazwa oznacza mniej więcej „czy mnie już przejęto?”. *Pwned* wzięło się ze slangu graczy: to *owned*, czyli pokonany albo przejęty, zapisane z literówką, która stała się słynna. Wymawia się to jak *owned* z dodatkowym p na początku, mniej więcej „pond”.

## Czy Have I Been Pwned jest bezpieczne?

Tak, jeśli jesteś na prawdziwej stronie. Szukasz adresu e-mail, który nie jest tajemnicą, a serwis odpowiada nazwami naruszeń. Nie pokazuje skradzionych haseł i nie wysyła ich do Ciebie.

Zanim zaczniesz, warto wiedzieć dwie rzeczy:

- Każdy może wyszukać Twój adres. Dlatego wrażliwe naruszenia, na przykład serwisów randkowych, nie pojawiają się w publicznym wyszukiwaniu: widzi je tylko ten, kto udowodni, że ma dostęp do tej skrzynki.
- Możesz zniknąć z publicznego wyszukiwania na stronie **Opt-out**, potwierdzając e-mail.

Nic nie wskazuje na to, by sam serwis został zhakowany. W marcu 2025 roku Troy Hunt dał się jednak nabrać na phishing: ktoś wyłudził listę około 16 000 subskrybentów newslettera z jego bloga. Opisał to [tego samego dnia](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) i dodał te adresy do swojego archiwum. Morał: może się to przytrafić każdemu.

### Jak rozpoznać prawdziwą stronę

Adres to `https://haveibeenpwned.com`, z końcówką `.com`. W 2022 roku ESET opisał kopię o tej samej nazwie i innej końcówce, która prosiła także o hasło do skrzynki, żeby je ukraść. Zasada jest prosta: wyszukiwanie adresu **nigdy** nie pyta o hasło do poczty. Wpisz adres ręcznie i nie ufaj linkom z poczty.

### Czy Have I Been Pwned jest po polsku?

Nie, strona jest po angielsku. Żeby z niej korzystać, wystarczy znać kilka słów, przetłumaczonych w tabeli niżej. Tłumacz w przeglądarce działa, ale zmienia też nazwy usług: jeśli jakaś nazwa brzmi dziwnie, sprawdź wersję oryginalną.

## Jak sprawdzić, czy Twój e-mail wyciekł

1. Otwórz `haveibeenpwned.com` w przeglądarce, wpisując ten adres w pasku.
2. Wpisz swój e-mail i kliknij przycisk wyszukiwania.
3. Przeczytaj listę: przy każdym naruszeniu zobaczysz nazwę usługi, datę i rodzaj danych, które wyciekły.
4. Powtórz to dla wszystkich swoich adresów, także starych.
5. Włącz **Notify me**: dostaniesz ostrzeżenie, jeśli adres pojawi się w przyszłym naruszeniu.

### Jak czytać wynik

| Co widzisz | Co to znaczy | Co zrobić |
| --- | --- | --- |
| Brak naruszeń | Nie ma Cię w archiwach, które serwis zna | Zostaw włączone powiadomienia: to nie gwarancja |
| Breach | Usługa została zhakowana i był w niej Twój e-mail | Zmień hasło w tej usłudze |
| Compromised data | Rodzaje danych, które wyciekły: hasła, telefon, adres | Decyduj na podstawie tych danych |
| Stealer logs | Twój e-mail był w danych ukradzionych przez malware z komputera | Sprawdź i oczyść komputer, potem zmień wszystko |
| Unverified | Dane wydają się częściowo prawdziwe, ale pochodzenie nie zostało potwierdzone | Ostrożnie, bez paniki |
| Paste | Adres był w tekście opublikowanym w sieci | Może to nie być naruszenie |
| Spam list | Adres był na liście używanej do spamu | Spodziewaj się większej liczby oszukańczych maili |

### „Oh no, pwned”: czy ktoś mnie zhakował?

Niekoniecznie. Oznacza to, że **usługa**, w której miałeś konto, straciła dane, a nie że ktoś wszedł do Twojej poczty. Niebezpieczeństwo pojawia się, jeśli użyłeś tego samego hasła gdzie indziej. Napastnicy automatycznie sprawdzają pary e-mail i hasło na wielu stronach: to credential stuffing.

Wyjątkiem jest wpis *stealer logs*. Wtedy dane pochodzą od infostealera, czyli malware'u, który kopiuje hasła i ciasteczka z komputera. Jeśli adres jest Twój, zainfekowane urządzenie może być Twoje.

### Czy Have I Been Pwned pozwala szukać po numerze telefonu?

Nie, już nie na stronie. Wyszukiwanie po numerze telefonu i nazwie użytkownika usunięto w maju 2025 roku, wraz z wersją 2.0. Obejmowało tylko dwa przypadki: numery, które wyciekły z Facebooka w 2021 roku, oraz nazwy użytkowników Snapchata. Nadal istnieje w API (interfejsach, z których korzystają programy), ale Troy Hunt ostrzega, żeby nie spodziewać się nowych danych tego typu. Tam numer zapisuje się w formacie międzynarodowym: numer kierunkowy kraju i numer, bez zera na początku.

Jeśli obawiasz się o swój numer, sprawdź pozycję **Phone numbers** wśród danych z naruszeń dotyczących Twojego e-maila.

## Co zrobić, gdy jesteś „pwned”

Zacznij od rodzajów danych, które wyciekły, a nie od liczby naruszeń:

1. **Hasło**: zmień je w tej usłudze i wszędzie tam, gdzie go używałeś. Zacznij od poczty, bo przez nią resetuje się hasła do wszystkich innych kont.
2. **E-mail**: spodziewaj się phishingu powołującego się na tę usługę. Nie klikaj: wejdź na stronę samodzielnie.
3. **Telefon**: uważaj na SMS-y i telefony od fałszywych pracowników banku.
4. **Dokumenty lub PESEL**: zastrzeż bezpłatnie swój numer PESEL w aplikacji mObywatel, żeby trudniej było zaciągnąć kredyt na Twoje nazwisko.
5. **Karta płatnicza**: zadzwoń do banku i poproś o wymianę karty.

Potem włącz weryfikację dwuetapową, zaczynając od poczty, i użyj [menedżera haseł](/pl/artykuly/menedzer-hasel/). Gdy każda strona ma inne hasło, naruszenie staje się tylko drobną niedogodnością. W przewodniku o wycieku danych znajdziesz swoje prawa i to, co musi zrobić firma, która straciła dane.

> Jeśli dostaniesz e-mail z szantażem i Twoim starym hasłem, hasło prawie zawsze pochodzi z jednego z tych naruszeń. Nie dowodzi to, że ktoś Cię podgląda. Nie płać.

### Czy można usunąć swój adres e-mail z naruszeń?

Z archiwum Have I Been Pwned tak, przez opt-out. Z plików krążących wśród przestępców nie: żadna usługa nie może ich odzyskać. Ktoś, kto za opłatą obiecuje „usunięcie Cię z dark web”, sprzedaje coś, czego nie może zrobić.

## Have I Been Pwned password: jak sprawdzić hasło bez jego ujawniania

Strona **Passwords** pokazuje, ile razy dane hasło pojawiło się w wyciekach. Wpisywanie hasła w serwisie wygląda na bardzo zły pomysł, ale tutaj strona go nie dostaje. Przeglądarka oblicza jego odcisk (skrót SHA-1) i wysyła tylko pierwsze **5 znaków**. Serwer odsyła wszystkie odciski zaczynające się tak samo, a porównanie odbywa się na Twoim komputerze. Metoda nazywa się *k-anonymity*.

![Jak sprawdzić hasło bez jego wysyłania](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUeSB8IFR3b2phIHByemVnbMSFZGFya2EgfCBQd25lZCBQYXNzd29yZHMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgV3Bpc3ogaGFzxYJvJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFR5bGtvIHBpZXJ3c3plIDUgem5ha8OzdyBvZGNpc2t1JnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFdzenlzdGtpZSBvZGNpc2tpIHphY3p5bmFqxIVjZSBzacSZIHRhayZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBQb3LDs3duYW5pZSB3eWtvbmFuZSBsb2thbG5pZSwgb3RvIHd5bmlrJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ4NyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMTAuMjk0IiB5PSIxMTQiIHdpZHRoPSIxNjAuNzQ2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gV3Bpc3ogaGFzxYJvPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjcuMzI4IiB5PSIxODciIHdpZHRoPSIyODQuMDEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUeWxrbyBwaWVyd3N6ZSA1IHpuYWvDs3c8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5vZGNpc2t1PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTkiIHgyPSI0NTQuNjY3IiB5Mj0iMjU5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjQuMTE1IiB5PSIyODMiIHdpZHRoPSIyMTAuNDM3IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gV3N6eXN0a2llIG9kY2lza2k8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj56YWN6eW5hasSFY2Ugc2nEmSB0YWs8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzNTUiIHgyPSIyODQiIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjYyLjcyMTUiIHk9IjM3OSIgd2lkdGg9IjI1NS44OSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFBvcsOzd25hbmllIHd5a29uYW5lPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+bG9rYWxuaWUsIG90byB3eW5pazwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDUxIiB4Mj0iMTA1LjMzMyIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR5PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ud29qYTwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnByemVnbMSFZGFya2E8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qd25lZDwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QYXNzd29yZHM8L3RleHQ+Cjwvc3ZnPgo=)

Możesz to zrobić także z terminala, bez konta i klucza. Ten skrypt pyta o hasło, nie pokazując go:

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# Odcisk SHA-1 wielkimi literami, obliczony na Twoim komputerze
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Wysyłany jest tylko 5-znakowy prefiks
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

Dla hasła `Password1`, 1 stycznia 2027 roku, odpowiedź wyglądała tak:

```text
Password:
Found in breaches: 3462096
```

Nagłówek `Add-Padding: true` dodaje fałszywe wiersze z liczbą 0: ktoś obserwujący sieć nie zgadnie prefiksu po długości odpowiedzi.

### Najczęściej wykradane hasła

Oto ile razy niektóre hasła występowały w wyciekach według stanu na 1 stycznia 2027 roku. To pierwsze, których próbują napastnicy, więc nigdy ich nie używaj:

| Hasło | Liczba wystąpień w wyciekach |
| --- | --- |
| `123456` | ponad 210 milionów |
| `12345678` | ponad 70 milionów |
| `password` | ponad 52 miliony |
| `qwerty` | ponad 30 milionów |
| `zaq12wsx` | 1,8 miliona |
| `polska` | 409 tysięcy |
| `kacper` | 161 tysięcy |

Wynik **zero** nie oznacza silnego hasła. Oznacza tylko, że jeszcze nie wyciekło: imię, rok i miasto i tak da się odgadnąć regułami [Hashcata](/pl/artykuly/hashcat/).

## Have I Been Pwned w teście penetracyjnym

Publiczne naruszenia to jedna z pierwszych rzeczy, które sprawdza napastnik atakujący firmę. W autoryzowanym teście tego samego archiwum używa się do trzech rzeczy: ustalenia, które adresy są narażone, wybrania najbardziej obiecujących nazw użytkowników i zmierzenia, ile wewnętrznych haseł jest już znanych.

> Adresy innych osób wyszukuj tylko wtedy, gdy mieści się to w pisemnym zleceniu. To dane osobowe, nawet gdy są publiczne.

### Szukanie naruszeń związanych z firmą

Lista naruszeń jest publiczna i nie wymaga klucza:

```bash
# Pobierz pełną listę naruszeń
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# Polskie strony, które wyciekły: data, domena, konto
jq -r '.[] | select(.Domain | endswith(".pl")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort
# Pięć naruszeń dodanych jako ostatnie
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Tylko archiwa pochodzące z infostealerów
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

Drugie polecenie 1 stycznia 2027 roku zwróciło takie strony z domeną `.pl`:

```text
2018-02-04	autocentrum.pl	143717
2019-09-24	agusiq-torrents.pl	90478
2021-01-04	devil-torrents.pl	63451
```

Jest ich niewiele, bo archiwum zbiera tylko wycieki, które trafiły do Troya Hunta. Brak firmy na liście nie dowodzi, że nigdy nie została zhakowana.

### Szukanie adresu przez API

Wyszukiwanie adresu przez API jest płatne: potrzebny jest klucz w cenie od 4,39 dolara miesięcznie przy płatności rocznej, za 10 zapytań na minutę. Do testowania własnych skryptów służy klucz testowy ze zmyślonymi adresami:

```bash
# Oficjalny klucz testowy: działa tylko z adresami testowymi
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Kod | Znaczenie |
| --- | --- |
| 200 | Znaleziono: odpowiedź zawiera listę naruszeń |
| 401 | Brak klucza lub klucz nieprawidłowy |
| 403 | Brak nagłówka `user-agent` |
| 404 | Brak wyników publicznych |
| 429 | Za dużo zapytań: poczekaj tyle sekund, ile podano w `Retry-After` |

Wynik `404` nie dowodzi, że adres jest czysty: wrażliwe naruszenia pozostają ukryte.

W praktyce adresy zbiera się narzędziem theHarvester, sprawdza naruszenia i w pierwszej kolejności bierze te, które pojawiają się w *stealer logs*. Hasła nie pochodzą z Have I Been Pwned, bo serwis ich nie udostępnia. Lista mówi jednak, wobec kogo ma sens powolny, wcześniej uzgodniony password spraying albo symulacja phishingu.

### Sprawdzanie całej domeny firmy

Jeśli zarządzasz domeną, zobaczysz wszystkie adresy firmowe dotknięte naruszeniami. Wchodzisz do panelu, dodajesz domenę i dowodzisz, że jest Twoja: rekordem DNS, plikiem na stronie, meta tagiem albo e-mailem na adres taki jak `security@`. Do 10 naruszonych adresów sprawdzenie jest bezpłatne.

### Znajdowanie znanych haseł w skrótach NTLM

Po autoryzowanym zrzucie danych przez secretsdump możesz powiedzieć klientowi, ile haseł z domeny jest już w obiegu, bez łamania ani jednego. Pwned Passwords przyjmuje też odciski NTLM, używane w Windows:

```bash
# hashes.txt: wiersze użytkownik:rid:lm:nt::: wygenerowane przez secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

Dla dwóch kont testowych, pierwsze z hasłem `password`, wynik jest taki:

```text
LAB\alice 52373976
LAB\bob 0
```

Także tutaj na zewnątrz wychodzi tylko 5 znaków naraz. W pracy dla klienta i tak lepiej działać offline: oficjalne narzędzie pobiera zakresy NTLM na Twój komputer. Wymaga .NET SDK 10 lub nowszego.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

W raporcie podawaj tylko liczby, nigdy haseł jawnym tekstem: ile kont, ile administratorów, ile kont serwisowych. To argument, który zrozumie też zarząd.

## Jak chronić firmę na podstawie tych danych

- **Blokuj hasła, które już wyciekły**, w momencie ich wyboru, przez to samo API albo funkcje Twojego systemu tożsamości. [Wytyczne NIST](https://pages.nist.gov/800-63-4/sp800-63b.html) wprost tego wymagają.
- **Włącz alerty dla domeny**, żebyś wiedział o naruszeniu, zanim dotrze phishing.
- **Reaguj na stealer logs** jak na zainfekowany komputer: odizoluj maszynę, zamknij sesje, dopiero potem zmień hasła. Zmiana ich na zainfekowanej maszynie oddaje je atakującemu ponownie.
- **Używaj kluczy dostępu ([passkey](/pl/artykuly/passkey/)) lub kluczy sprzętowych** dla ważnych kont: samo skradzione hasło już nie wystarcza.
- **Ogranicz próby logowania** i sprawdzaj nieudane logowania do wielu kont z tego samego adresu.

## Alternatywy dla Have I Been Pwned

| Usługa | Co dodatkowo robi | Co warto wiedzieć |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Prosty interfejs i alerty | Korzysta z danych Have I Been Pwned |
| Identity Leak Checker (HPI) | Archiwum zebrane przez niemiecką uczelnię | Serwis przeznaczony dla czytających po niemiecku |
| Kontrola haseł w Chrome, Apple i Firefox | Sprawdza wszystkie zapisane hasła | Działa tylko na hasłach zapisanych właśnie tam |
| Płatne usługi pokazujące hasła | Dane surowsze | Przetwarzanie skradzionych danych może być przestępstwem: tylko ze zleceniem i opinią prawną |

Dla osoby prywatnej wystarczy Have I Been Pwned i sprawdzenie w menedżerze haseł. Jeśli chcesz wiedzieć, co dzieje się z danymi po wycieku, przeczytaj przewodnik o [dark web](/pl/artykuly/dark-web/).

## Najczęstsze pytania o Have I Been Pwned

### Czy Have I Been Pwned jest darmowe?

Tak, w przypadku wyszukiwania na stronie, alertów, sprawdzania haseł i małych domen. Płaci się za wyszukiwania przez API i za domeny z dużą liczbą naruszonych adresów.

### Dlaczego pojawiam się w serwisie, w którym nigdy się nie zarejestrowałem?

Może to być zbiór kilku wycieków, lista spamu, usługa, która zmieniła nazwę, albo firma, która kupiła Twoje dane. Czasem ktoś wpisał Twój e-mail przez pomyłkę.

### Zmieniłem hasło, dlaczego nadal jestem na liście?

Bo lista pokazuje przeszłość. Naruszenie zostaje nawet po rozwiązaniu problemu i nie ma czego „odhaczyć”.

### Czy jest oficjalna aplikacja?

Korzysta się z przeglądarki, także w telefonie. Nie instaluj aplikacji kopiujących nazwę i żądających hasła lub płatności.

### Jak często warto sprawdzać?

Wystarczy raz, jeśli włączysz alerty. Bez alertów co trzy-cztery miesiące.

## Źródła

- [NIST SP 800-63B: hasła](https://pages.nist.gov/800-63-4/sp800-63b.html)
