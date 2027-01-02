---
title: "Hashcat: jak używać do łamania hashy na GPU z przykładami"
description: "Jak używać Hashcat na Kali i Windows: typy hashy, słownik, reguły i maski, z przykładami dla NTLM, Kerberos, Wi-Fi, ZIP i Office. Prawdziwy test i obrona."
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
slug: hashcat
keyword: hashcat
ai_label: translated
---
Hashcat odzyskuje hasło na podstawie hasha: liczy odciski milionów kandydatów i porównuje je z przechwyconym, aż trafi w prawidłowy. Nie odwraca hasha (to nieodwracalny odcisk, w postaci którego zapisuje się hasło): zgaduje, sprawdzając kolejne wartości. Działa na Linuksie, Windowsie i macOS, z kartą graficzną albo samym procesorem. W testach z autoryzacją zamienisz nim hash z bazy danych, z Windowsa lub z Wi-Fi w hasło jawne. Najpierw potrzebujesz hasha do złamania i listy słów, na przykład rockyou.

## Hashcat na Windows: instalacja i sprawdzenie karty graficznej

Na Kali, Debianie i Ubuntu instalujesz go z pakietów. Na Windowsie pobierasz archiwum z binariami z oficjalnej strony, rozpakowujesz je i uruchamiasz `hashcat.exe` z Wiersza polecenia w tym folderze. Na komputerach Apple nic więcej nie trzeba.

```bash
# Instalacja na Kali, Debianie i Ubuntu
sudo apt install hashcat
```

Żeby działać szybko, potrzebujesz właściwego sterownika do swojej karty: NVIDIA wymaga sterownika NVIDIA i CUDA Toolkit; AMD na Linuksie ROCm, na Windowsie Adrenalin Edition i HIP SDK; Intel Compute Runtime; przy samym procesorze używasz Intel CPU Runtime albo PoCL. Bez sterownika Hashcat działa tylko na procesorze, dużo wolniej.

```bash
# Wersja i rozpoznane karty
hashcat --version
hashcat -I
```

`hashcat -I` wypisuje karty, które widzi Hashcat. Jeśli pojawia się twoja GPU, jesteś gotowy. Jeśli dostajesz `No devices found`, brakuje sterownika: zainstaluj go ponownie i zrestartuj komputer. Aktualna wersja to 8.1.0, z 30 listopada 2026.

```bash
# Szybkość dla jednego typu hasha, tu NTLM
hashcat -b -m 1000
```

Benchmark (`-b`) mierzy, ile hashy na sekundę przetwarza twoja karta dla konkretnego typu. To wynik w najlepszym przypadku: w praktyce szybkość zależy od liczby hashy i rodzaju ataku. Kiedy karta się przegrzewa, zwalnia; przy 90 stopniach Hashcat zatrzymuje się sam.

## Jak używać Hashcat, przykłady poleceń: -m i -a

Każde polecenie ma zawsze tę samą budowę: `-m` wybierasz typ hasha, `-a` rodzaj ataku, potem wskazujesz plik z hashami i na końcu listę słów albo maskę. Najczęstszy błąd to zły `-m`: Hashcat nie wczyta hasha albo nigdy nie znajdzie hasła.

- `-a 0` słownik: próbuje słów z listy, jedno po drugim
- `-a 1` kombinacja: łączy słowa z dwóch list
- `-a 3` maska albo brute force: sprawdza wszystkie kombinacje wzorca
- `-a 6` słowo plus maska: dokleja znaki na końcu każdego słowa
- `-a 7` maska plus słowo: dokleja znaki z przodu

Kilka przydatnych opcji: `--show` pokazuje już znalezione hasła, `--left` hashe, które jeszcze czekają na rozwiązanie, `-o` zapisuje wynik do pliku, `-O` włącza zoptymalizowane kernele (szybsze, ale tylko dla krótkich haseł), `-w` reguluje obciążenie karty. `--session` nadaje zadaniu nazwę, dzięki której możesz je zatrzymać i wznowić.

```bash
# Długie zadanie z nazwą, potem wznowione
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Naciśnij `q`, żeby zatrzymać i zapisać stan, a `--restore` wznowi pracę dokładnie od miejsca, w którym się zatrzymała. Przydaje się w długich kampaniach.

## Hashcat modes: najczęstsze -m i jak je rozpoznać

Nie ma pewnego sposobu, żeby rozpoznać hash, patrząc na niego: typ wynika z tego, skąd pochodzi. MD5 i NTLM mają po 32 znaki szesnastkowe i są do siebie podobne. Poniżej lista typów, które najczęściej spotkasz w teście, z ich numerem `-m`.

| Typ | -m | Gdzie go znajdziesz |
| --- | --- | --- |
| MD5 | 0 | Stare bazy danych webowych |
| SHA1 | 100 | Git, starsze systemy |
| SHA2-256 | 1400 | Pobrane pliki, aplikacje webowe |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Przechwycony ruch sieciowy, Responder |
| sha512crypt ($6$) | 1800 | Pliki shadow w Linuksie |
| yescrypt ($y$) | 36100 | Pliki shadow w Debianie, Ubuntu i w nowszym Kali, od Hashcat 8 |
| bcrypt ($2) | 3200 | Nowsze aplikacje webowe |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA i WPA2 | 22000 | Handshake Wi-Fi |
| 7-Zip | 11600 | Archiwa 7z |
| Office 2013 | 9600 | Dokumenty chronione |
| ZIP (WinZip AES) | 13600 | Chronione archiwa zip |
| PDF 1.4-1.6 | 10500 | Dokumenty PDF z hasłem |
| KeePass | 13400 | Baza haseł |
| DCC2 | 2100 | Zapisane konta domenowe w Windows |

Jeśli pomylisz typ, Hashcat zwróci `Token length exception` albo `No hashes loaded`. Hash NTLM, na przykład, musi mieć 32 znaki szesnastkowe, bez spacji i bez prefiksów z przodu.

> Nasz test, Hashcat 6.2.6: dla hasha 32-znakowego polecenie `hashcat --identify hash.txt` wypisało 11 możliwych typów, w tym MD4, MD5 i NTLM. `--identify` zawęża pole, ale ostateczny wybór zależy od ciebie, bo wiesz, skąd pochodzi hash.

## Atak słownikowy: pierwsza rzecz do sprawdzenia

Atak słownikowy (`-a 0`) sprawdza każde słowo z listy. Jest szybki i łapie słabe lub powtórzone hasła, dlatego zawsze zaczyna się od niego, przed brute force. Klasyczna lista to rockyou: 14,3 miliona haseł, które kiedyś wyciekły.

```bash
# Na Kali rockyou jest skompresowana: trzeba ją raz rozpakować
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Łamanie hasha MD5 za pomocą rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

Gdy trafi, Hashcat oznacza stan jako złamany i pokazuje hash, a po dwukropku hasło. Jeśli natomiast wyczerpie listę, nie znajdując wszystkich haseł, potrzebujesz większej listy, maski albo reguł. Poza rockyou warto znać zbiory z SecLists i CrackStation.

W naszym teście (Hashcat 6.2.6, samym procesorem) przy liście ośmiu słów hasło `password` padło od razu. Reszta wymagała reguł i hybryd, które zobaczysz niżej. Jeśli wolisz CPU albo potrzebujesz rzadkiego formatu, jest też John the Ripper, klasyczna alternatywa, która sama rozpoznaje format.

```bash
# Hasła już znalezione i hashe wciąż otwarte
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcat zapamiętuje w pliku potfile hasła, które już znalazł. Jeśli uruchomisz to samo polecenie ponownie, pominie znane hashe, a ich wyniki pokażesz przez `--show`.

## Hashcat rules: z jednego słowa dziesiątki wariantów

Reguła przekształca każde słowo z listy w locie: `password` zamienia się w `Password`, `PASSWORD`, `password123`, `Password!`. W ten sposób pokrywasz warianty, które ludzie faktycznie tworzą, bez wydłużania listy. To właściwy krok, gdy zwykły słownik zawodzi.

- `c` wymusza wielką literę na początku, `u` zamienia wszystko na wielkie litery
- `$1` dokleja jedynkę na końcu słowa, `^1` dodaje ją na początku
- `r` odwraca słowo, `d` je powiela, `:` go nie zmienia

```bash
# Lista słów i gotowe reguły
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

Gotowe reguły leżą w `/usr/share/hashcat/rules`. Krótki zestaw nazywa się teraz `best66.rule`; w wersji 6.2.6 był to `best64.rule`. Mały zestaw mnoży listę kilkadziesiąt razy; duże zestawy (`dive.rule`) mnożą ją tysiące razy, ale zwalniają.

```bash
# Twoja reguła: wielka litera na początku, rok i wykrzyknik
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# Zobacz, co produkuje reguła, bez atakowania niczego
hashcat --stdout -r year.rule words.txt
```

`--stdout` wypisuje przekształcone słowa zamiast atakować: przydaje się, by sprawdzić, czy reguła robi to, co myślisz, zanim uruchomisz ją na serio.

> W naszym teście zestaw best64 (77 przekształceń) złamał `admin123`; z własną regułą (wielka litera, rok i `!`) padły `Summer2026!` i `Juventus1`. Pięć z sześciu haseł przy zaledwie ośmiu słowach na starcie. Szóste, `k9$Tz!q7Lw2`, losowe, 11 znaków, nie padło: żadna lista ani reguła go nie wygeneruje.

## Hashcat mask: przykłady wzorców i brute force

Kiedy listy zawodzą, atak maską (`-a 3`) sprawdza wszystkie kombinacje wzorca, który opisujesz sam. Każda pozycja ma symbol zastępczy: `?l` małe litery, `?u` wielkie litery, `?d` cyfry, `?s` symbole, `?a` wszystko, `?h` cyfry szesnastkowe. Zwykła litera wpisana wprost zostaje stała.

```bash
# Jedna wielka litera, pięć małych i dwie cyfry
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Dobry opis wzorca ogromnie skraca czas. Oficjalny przykład dla hasła `Julia1984`: brute force na wielkich i małych literach oraz cyfrach, przy 9 znakach, to 62 do potęgi 9 kombinacji, czyli ponad 4 lata przy 100 milionach prób na sekundę. Z właściwą maską (jedna litera, cztery małe, cztery cyfry) wychodzi 40 minut.

```bash
# Od 6 do 8 znaków, małe litery i cyfry
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

Opcją `-1` definiujesz własną grupę (tu małe litery plus cyfry) i przywołujesz ją przez `?1`. `--increment` zaczyna od krótszych haseł, a dopiero potem je wydłuża: przydaje się, gdy nie wiesz, ile znaków ma hasło. Im więcej znaków i symboli dodajesz, tym szybciej rośnie czas: długie losowe hasło pozostaje poza zasięgiem.

## Ataki hybrydowe: słowo plus cyfry

Wiele haseł w firmach to popularne słowo z kilkoma cyframi lub symbolem na końcu, żeby spełnić politykę. Atak hybrydowy łączy listę z maską: `-a 6` dokleja znaki po słowie, `-a 7` przed nim.

```bash
# Każde słowo z listy plus dwie cyfry
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

To polecenie bierze każde słowo i dokleja na końcu wszystkie pary cyfr, od `00` do `99`. Z `-a 7` i `?s?d` na początku dostajesz natomiast symbol i cyfrę przed słowem. W naszym teście hybryda `-a 6` z dwiema cyframi znalazła `azienda26`, którego żadna lista nie zawierała.

## Łamanie NTLM i NetNTLMv2 w Windows

W teście na Active Directory trafiasz na dwa hashe, o podobnych nazwach, choć to różne rzeczy. NTLM (`-m 1000`) to statyczny odcisk hasła w Windows, bardzo szybki do sprawdzenia. NetNTLMv2 (`-m 5600`) to odpowiedź challenge-response, czyli wymiana pytania i odpowiedzi przy logowaniu, która za każdym razem wygląda inaczej; łamie się ją wolniej.

```bash
# Hash NTLM z listą
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# Hash NetNTLMv2 przechwycony w sieci
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

Różnica liczy się też potem: z hashem NTLM możesz wejść bez poznawania hasła (Pass-the-Hash, czyli użycie hasha jak hasła). Z NetNTLMv2 tak nie jest: albo go złamiesz, albo przekażesz dalej przez relay. Hash NetNTLMv2 przechwycisz w sieci narzędziem Responder, które zbiera hashe NTLM w Linuksie, a pełną technikę znajdziesz na stronie o NTLM, Pass-the-Hash i relay w Active Directory.

## Hashe Kerberos: Kerberoasting i AS-REP Roasting

Dwa ataki na Active Directory dają hashe Kerberos do łamania offline. Kerberoasting prosi o bilety usług i tworzy hashe `-m 13100` (RC4). AS-REP Roasting uderza w użytkowników bez preautentykacji i tworzy hashe `-m 18200`. Do ich wyciągnięcia służy [Impacket, zestaw narzędzi w Pythonie dla SMB, Kerberos i AD](https://github.com/fortra/impacket).

![Kerberoasting, od biletu do hasła](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgS29udHJvbGVyIGRvbWVueSB8IEhhc2hjYXQmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgxbvEhWRhbmllIGJpbGV0dSB1c8WCdWdpJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEJpbGV0IHphc3p5ZnJvd2FueSBoYXPFgmVtIHVzxYJ1Z2kmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgSGFzaCB3IHRncy50eHQmcXVvdDssICZxdW90OzMgJmd0OyAxIHwgSGFzxYJvIHpuYWxlemlvbmUsIGJleiBkYWxzemVnbyBrb250YWt0dSB6IHNpZWNpxIUmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDY0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjcwLjIzMjkiIHk9IjExNCIgd2lkdGg9IjI0MC44NjgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDFu8SFZGFuaWUgYmlsZXR1IHVzxYJ1Z2k8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQwLjM3OTkiIHk9IjE4NyIgd2lkdGg9IjMwMC41NzQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBCaWxldCB6YXN6eWZyb3dhbnkgaGFzxYJlbTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnVzxYJ1Z2k8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjEwNS4zMzMiIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE5MS45MjMiIHk9IjI4MyIgd2lkdGg9IjE3Ni4xNTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEhhc2ggdyB0Z3MudHh0PC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzMyIiB4Mj0iNDU0LjY2NyIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNjEuNzI1NCIgeT0iMzU2IiB3aWR0aD0iNDM2LjU0OSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM3OCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gSGFzxYJvIHpuYWxlemlvbmUsIGJleiBkYWxzemVnbyBrb250YWt0dSB6PC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zaWVjacSFPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDI4IiB4Mj0iMTA1LjMzMyIgeTI9IjQyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkthbGk8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPktvbnRyb2xlcjwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPmRvbWVueTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5IYXNoY2F0PC90ZXh0Pgo8L3N2Zz4K)

```bash
# Kerberoasting: bilety usług, potem szukanie hasła
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting: użytkownicy bez preautentykacji
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Uważaj na typ szyfrowania (encryption type). Jeśli domena wyłączyła RC4 i używa AES, `-m` się zmienia: dla TGS-REP AES256 to `19700`, dla AS-REP AES256 to `32200`, od Hashcat 7. Zawsze sprawdź prefiks hasha (`$krb5tgs` albo `$krb5asrep`) i etype przed uruchomieniem, bo inaczej Hashcat nigdy nie znajdzie dopasowania. Pełne procedury opisują strony „Kerberoasting, od SPN do Domain Admin” i „AS-REP Roasting bez poświadczeń”.

## Hashe z Linuksa i handshake Wi-Fi

Hashe z Linuksa pochodzą z pliku shadow i mają przed sobą nazwę użytkownika: `--username` ją pomija. Typ sha512crypt (zaczyna się od `$6$`) to `-m 1800`, z założenia wolny. W nowszych systemach hash zaczyna się od `$y$`: to yescrypt, jeszcze wolniejszy, i wymaga Hashcat 8 z `-m 36100`.

```bash
# Hash z pliku shadow, z nazwą użytkownika z przodu
hashcat -m 1800 --username shadow.txt rockyou.txt
```

Dla Wi-Fi WPA i WPA2 typ to `-m 22000`. Przechwycony ruch trzeba najpierw zamienić na hash za pomocą `hcxpcapngtool` z pakietu hcxtools. Hasło WPA ma od 8 do 63 znaków, więc czysty brute force rzadko jest wykonalny: liczą się ukierunkowane listy.

```bash
# Od przechwycenia do hasha, potem szukanie hasła
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## Łamanie ZIP, PDF, Office i KeePass

Plik chroniony nie trafia do Hashcat wprost: najpierw wyciągasz jego hash, a potem szukasz hasła. Narzędzia do wyciągania są częścią John the Ripper, który jest już na Kali.

```bash
# Wyciągnij hash z chronionego pliku
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Dokument Office 2013, z nazwą pliku przed hashem
hashcat -m 9600 --username office.txt rockyou.txt
```

Wynik zaczyna się od nazwy pliku i dwukropka: `--username` pomija tę część. Numer `-m` zmienia się z wersją formatu, więc porównaj początek hasha z oficjalnymi przykładami. W starych ZIP-ach format to PKZIP (`-m 17200` i pokrewne), w tych z AES to `-m 13600`.

## Użycie znalezionych haseł: password spray

Po złamaniu hasła służą do następnego kroku: sprawdzasz je na kontach w domenie (password spray). Wyciągnij hasła z potfile i wykorzystaj je ponownie przeciwko usługom.

```bash
# Wyciągnij tylko hasła ze złamanych hashy
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

Konta blokują się po kilku błędach: próbuj **jednego hasła naraz** na wszystkich użytkownikach, potem czekaj przed następnym. NetExec robi to jednym poleceniem:

```bash
# Jedno złamane hasło, sprawdzone raz na każdym użytkowniku
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Tam, gdzie pojawia się `[+]`, para jest poprawna; jeśli obok jest `Pwn3d!`, użytkownik jest też administratorem tej maszyny. Aby otworzyć udostępnione foldery z użyciem znalezionego konta, użyj Smbclient. Potrzebna jest pisemna autoryzacja: próbowanie haseł na cudzych kontach to przestępstwo.

## Błędy Hashcat: Token length exception i inne

Niektóre komunikaty Hashcat informują tylko, na jakim jesteś etapie, a nie że coś się zepsuło. Czytaj je tak:

- `Exhausted`: sprawdzono wszystkie kombinacje, ale nie znaleziono wszystkich haseł. Zmień listę, maskę albo reguły.
- `Approaching final keyspace`: zostało kilka słów i prędkość spada. To normalne, jesteś na końcu.
- `No hashes loaded` albo `Token length exception`: `-m` jest błędny, hash jest ucięty albo ma zbędne spacje lub prefiksy.
- `Separator unmatched`: brakuje znaku dzielącego części hasha lub jest on błędny, zwykle chodzi o dwukropek między hashem a solą. Porównaj wiersz z oficjalnymi przykładami.
- `Temperature abort trigger`: karta dobiła do 90 stopni i się zatrzymała. Zmniejsz obciążenie przez `-w 2`.

I jest jeszcze podstawowe ograniczenie: Hashcat zgaduje, nie odwraca. Długie, naprawdę losowe hasło, poza każdą listą i każdym rozsądnym wzorcem, nie padnie. W naszym teście `k9$Tz!q7Lw2` oparło się liście, regułom i hybrydom. To też punkt wyjścia obrony.

## Jak się bronić przed łamaniem

Hashcat działa na komputerze atakującego: wyszukiwanie hasła nie zostawia śladu w logach sieci. Obrona działa wcześniej (na etapie przejęcia hasha) i polega na tym, by hash był trudny do złamania.

Jeśli prowadzisz stronę, nigdy nie zapisuj haseł za pomocą MD5 ani SHA-256: karta graficzna sprawdza ich za dużo na sekundę. OWASP, uznany punkt odniesienia w bezpieczeństwie webowym, zaleca funkcje celowo wolne, przede wszystkim Argon2id, a potem scrypt, bcrypt albo PBKDF2. Każdy użytkownik powinien mieć też sól (losową wartość dodawaną do hasła), żeby dwa takie same hasła nie dawały tego samego hasha. Co jakiś czas podnoś koszt obliczeń: karty atakujących są coraz szybsze.

W domenie Windows zabezpiecz najpierw cele z tej strony. Konta usług potrzebują bardzo długich haseł, najlepiej zarządzanych przez Windows (gMSA, konta, które same zmieniają hasło). Wyłącz RC4 i zostaw tylko AES. Sprawdź, czy żaden użytkownik nie ma wyłączonej preautentykacji Kerberos, i zakaż najpopularniejszych haseł. Kradzież hasha natomiast widać: na kontrolerze domeny zdarzenie 4769 z szyfrowaniem `0x17` oznacza bilet zamówiony w RC4, typowy ślad ataku Kerberoasting.

W skrócie: obrona nie czyni łamania niemożliwym, tylko sprawia, że jest tak wolne, że się nie opłaca. Potrzebne są razem: długie, unikalne hasło i wolna funkcja zapisu. W naszym teście hashe były NTLM, szybkie do sprawdzenia: przetrwało tylko losowe hasło.

## Najczęściej zadawane pytania

### Hashcat czy John the Ripper: którego wybrać?

Hashcat, gdy masz kartę graficzną i popularne hashe: do tego jest stworzony. John the Ripper, gdy pracujesz na samym procesorze, masz rzadki format albo musisz wyciągnąć hash z pliku. Wielu używa obu: John wyciąga, Hashcat szuka.

### Czy Hashcat jest legalny?

To wolne oprogramowanie i możesz go zainstalować. Używasz go bez problemów na własnych hasłach, w laboratorium albo w teście z pisemną autoryzacją. W Polsce nieuprawniony dostęp karze art. 267 Kodeksu karnego. Łamanie hashy pobranych od kogoś innego nie jest dozwolone.

### Czy Hashcat działa online, na Androidzie albo z interfejsem graficznym?

Oficjalny projekt to program do terminala na komputer, nie usługa online ani aplikacja na telefon. Unikaj serwisów obiecujących łamanie hashy: powierzasz obcym prawdziwe hasło, czasem klienta. Na telefonie brakuje mocy i sterowników, więc lepiej użyć komputera.

### Czy Hashcat działa bez karty graficznej?

Tak, na samym procesorze, z Intel CPU Runtime albo PoCL, ale dużo wolniej. Nasz test zrobiliśmy właśnie tak, na CPU: wystarcza dla kilku hashy i słabych haseł, a przy poważnych kampaniach GPU robi różnicę.

### Jak sprawdzić, jaki mam typ hasha?

Nie ma pewnego sposobu, żeby to rozpoznać na oko: MD5 i NTLM wyglądają tak samo. `hashcat --identify` wypisuje możliwe typy, ale wyboru dokonujesz, wiedząc, skąd hash pochodzi (zrzut bazy danych, Windows, przechwycenie Wi-Fi).

### Jak pobrać Hashcat na Windows?

Z oficjalnej strony pobierasz archiwum z binariami, rozpakowujesz je i uruchamiasz `hashcat.exe` z Wiersza polecenia w tym folderze. Żeby działać szybko na Windowsie, potrzebujesz też sterowników karty (NVIDIA CUDA albo AMD HIP SDK).

### Ile czasu zajmie złamanie losowego hasła z 8 znaków?

Zależy od typu hasha. Przy wszystkich 95 znakach klawiatury kombinacji jest 95 do potęgi 8, czyli około 6,6 miliona miliardów. Przy 100 miliardach prób na sekundę, co jest realne przy kilku kartach na szybkim hashu jak NTLM, wystarcza około 18 godzin. Przy bcrypt, celowo wolnym, to samo szukanie staje się niewykonalne. Zmierz swoją szybkość poleceniem `hashcat -b -m 1000` i policz.

## Źródła

- [Hashcat: oficjalna strona](https://hashcat.net/hashcat/)
- [Hashcat: opcje i typy hashy](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: atak maską](https://hashcat.net/wiki/doku.php?id=mask_attack)
