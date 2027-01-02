---
title: "Flipper Zero: co to, do czego służy i czy jest legalny?"
description: "Flipper Zero: do czego służy, cena, alternatywy i firmware. Praktyczny przewodnik po kartach NFC i RFID, bramach i BadUSB oraz tym, co wolno w Polsce."
image: /flipper-zero-hacking-radio-rfid-nfc.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Flipper Zero
  - NFC
  - RFID
  - Sub-GHz
  - BadUSB
slug: flipper-zero
keyword: flipper zero
ai_label: translated
---
**Flipper Zero to kieszonkowe urządzenie, które odczytuje, zapisuje i w niektórych przypadkach kopiuje karty, piloty i inne sygnały bezprzewodowe.** W Polsce kupno jest legalne, ale liczy się to, do czego go używasz. Tu znajdziesz cenę, alternatywy i firmware, potem praktyczne testy krok po kroku i sposoby obrony.

## Czym jest Flipper Zero

To mały przyrząd z ekranem, przyciskami i baterią, produkowany przez Flipper Devices. W środku ma anteny i układy, które zwykle znajdują się w osobnych narzędziach. Czyta sygnał, zapisuje go i, gdy technologia na to pozwala, odtwarza zamiast oryginału.

To nie magiczna różdżka: dobrze radzi sobie ze starymi technologiami albo takimi bez szyfrowania, słabo z nowoczesnymi. Większość viralowych filmów pokazuje stare instalacje albo przygotowane sceny.

## Do czego służy Flipper Zero?

Służy do poznawania i testowania przedmiotów, które komunikują się na odległość do kilku metrów. Specjaliści od bezpieczeństwa używają go, żeby pokazać klientowi, że kartę da się skopiować albo że port USB przyjmuje wszystko.

| Część | Z czym się komunikuje | Co z tym robisz |
| --- | --- | --- |
| Sub-GHz | Piloty bram i garaży, czujniki radiowe | Nasłuchujesz, zapisujesz, nadajesz ponownie tam, gdzie wolno |
| NFC (13,56 MHz) | Nowsze karty, karty miejskie, tagi | Czytasz, zapisujesz, emulujesz |
| RFID (125 kHz) | Starsze karty i breloki | Czytasz, emulujesz, kopiujesz na czystą kartę |
| Podczerwień | Telewizory, klimatyzatory, projektory | Uniwersalny pilot |
| iButton | Klucze dotykowe do bram i furtek | Czytasz, zapisujesz, emulujesz |
| USB i Bluetooth | Komputery | Działa jak klawiatura i wpisuje polecenia (BadUSB) |
| GPIO | Płytki elektroniczne i zewnętrzne moduły | Podłączasz Wi-Fi, GPS albo układ do badania |

Może też działać jako klucz bezpieczeństwa U2F, czyli drugi etap logowania do konta w internecie.

## Czy jest legalny w Polsce?

**Tak: kupno i posiadanie są legalne.** Nie istnieje zakaz dotyczący urządzenia. Nielegalne może być użycie.

| Co robisz | Czy wolno? |
| --- | --- |
| Czytasz kartę, bramę albo pilot, które są twoje | Tak |
| Testujesz systemy klienta z pisemną zgodą | Tak, w granicach zapisanych w zgodzie |
| Kopiujesz służbową kartę wstępu bez zgody firmy | Nie, nawet jeśli kartę masz w kieszeni |
| Otwierasz bramę albo drzwi, które nie są twoje | Nie, może to być przestępstwo |
| Nadajesz na niedozwolonych częstotliwościach albo zakłócasz łączność | Nie |

Każdy kraj decyduje, jakich częstotliwości możesz używać. Oficjalny firmware sam blokuje te zakazane w twoim regionie. Firmware, który zdejmuje blokadę, nie zmienia prawa: odpowiada ten, kto nadaje. Przed podróżą sprawdź przepisy w kraju docelowym: w Brazylii na przykład urząd celny skonfiskował to urządzenie.

#### Polska: gdzie leży granica

Kupno i posiadanie są legalne. Granicę wyznacza polski kodeks karny: art. 267 karze za wejście do cudzego systemu bez zgody. Kto testuje własne urządzenia albo pracuje na pisemne zlecenie, nie ma tego problemu. Uważaj na bramę na osiedlu: pilot jest twój, instalacja już nie.

## Flipper Zero cena i gdzie go kupić

W oficjalnym sklepie kosztuje **169 dolarów plus wysyłka**. Cena może się różnić w zależności od kraju i okresu. W Europie sprzedają go też dystrybutorzy, tacy jak Lab401. Dołóż kartę microSD, bo w pudełku jej nie ma.

- **Amazon**: tu Flipper Zero zwykle sprzedają firmy trzecie, nie Flipper Devices. Sprawdź, kto wysyła i ile trzeba dopłacić.
- **AliExpress i Temu**: Flipper Zero w bardzo niskiej cenie to prawie zawsze **klon**, albo etui czy akcesorium.
- **Używany**: Flipper Zero z drugiej ręki kosztuje mniej, ale poproś o pokazanie odczytu tagu i pełnej aktualizacji, od początku do końca. Potem sam zainstaluj oficjalny firmware: nie wiesz, co na nim jest wgrane.

## Co jest lepsze od Flipper Zero?

Nie ma jednego lepszego: wszystko zależy od tego, co chcesz robić, a nie od tego, co jest tańsze:

| Urządzenie | Przewaga nad Flipperem | Słabsza strona |
| --- | --- | --- |
| LilyGO T-Embed CC1101 z firmware Bruce | Wi-Fi już w zestawie, oprócz Sub-GHz i NFC | Trudniejszy start: firmware instalujesz i aktualizujesz sam |
| Proxmark3 | Karty: dużo głębiej sięga w RFID i NFC | Nie robi nic innego i wymaga nauki |
| HackRF One | Radio: odbiera i nadaje od 1 MHz do 6 GHz i pokazuje widmo | Koszt, rozmiar i wymagane umiejętności |
| Smartfon z NFC | Czytanie najpopularniejszych tagów, za darmo | Brak 125 kHz i brak Sub-GHz |

Żeby nauczyć się trochę wszystkiego, Flipper nadal jest najprostszy. Jeśli interesują cię tylko karty, zacznij od Proxmark3.

### Jaki jest następca Flipper Zero?

Formalnie nie ma następcy: nic nie wiadomo o zapowiedzi modelu Flipper Zero 2. Flipper One, zaprezentowany 21 maja 2026 i sfinansowany na Kickstarterze w listopadzie, to kieszonkowy komputer z Linuksem, a nie nowa wersja. Służy do pracy z sieciami, Wi-Fi i 5G, a nie z kartami i pilotami: to inny produkt. Jeśli potrzebujesz NFC, RFID i Sub-GHz, nie ma sensu na niego czekać.

### Czy opłaca się zbudować własnego Flippera Zero?

Pełny klon to dużo pracy: anteny, bateria i ekran muszą być zaprojektowane razem. Lepiej zbudować **jedną funkcję naraz**. Z płytką ESP32 i modułem radiowym CC1101 badasz piloty, a z modułem PN532 czytasz tagi NFC. Darmowy firmware **Bruce** obsługuje oba i jest dobrym punktem wyjścia. Nawet urządzenie złożone w domu musi respektować częstotliwości dopuszczone w twoim kraju.

## Pierwsze uruchomienie: microSD i aktualizacja

1. **Włóż kartę microSD.** Bez niej wiele aplikacji nic nie zapisze.
2. **Połącz Flippera** z telefonem przez Flipper Mobile App albo z komputerem przez qFlipper.
3. **Zainstaluj wersję Release**, czyli stabilną. Wersje Dev i Release Candidate są dla tych, którzy testują.
4. **Sprawdź region.** Aktualizacja rozpoznaje kraj i odblokowuje dozwolone tam częstotliwości.
5. **Przetestuj na czymś swoim**, na przykład na karcie miejskiej, w aplikacji NFC.

Jeśli aplikacja Sub-GHz mówi, że potrzebna jest aktualizacja, pominąłeś trzeci krok.

## Jak używać Flipper Zero: praktyczne testy

Poniższe testy dotyczą twoich przedmiotów albo autoryzowanego testu penetracyjnego. Nazwy menu są po angielsku, tak jak na ekranie.

### Kopiowanie karty RFID 125 kHz

To najłatwiejsze karty: nadają stały numer, bez hasła, każdemu, kto się zbliży. Wiele biur i siłowni wciąż z nich korzysta.

1. Otwórz **125 kHz RFID**, wybierz **Read** i przyłóż kartę do tyłu urządzenia.
2. Naciśnij **More**, potem **Save** i nadaj nazwę.
3. W menu **Saved** wybierz **Emulate**, żeby używać Flippera jako karty.
4. Żeby zrobić fizyczną kopię, wybierz **Write** i przyłóż czystą kartę **T5577**.

Jeśli nic nie odczyta, to prawdopodobnie karta NFC. Jeśli wyświetli się `Successfully written`, a drzwi się nie otwierają, sprawdź kartę: ten komunikat może się pojawić także na karcie tylko do odczytu, która już ma te same dane.

### Odczyt karty NFC i szukanie kluczy MIFARE Classic

**MIFARE Classic** jest podzielona na sektory, a każdy jest zabezpieczony dwoma kluczami. Flipper najpierw sprawdza listę znanych kluczy. Jeśli jakieś sektory pozostają zamknięte, wykorzystuje słabość szyfrowania Crypto-1: podszywa się pod kartę, zbiera odpowiedzi czytnika i wylicza klucz. Atak nazywa się **MFKey32**.

![Jak odczytać klucz karty MIFARE Classic](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM2NiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBDenl0bmlrIGRyendpJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFBvZGFqZSBzacSZIHphIGthcnTEmSZxdW90OywgJnF1b3Q7ISAyICZndDsgMSB8IE9kcG93aWFkYSBudW1lcmFtaSB6d2nEhXphbnltaSB6IGtsdWN6ZW0mcXVvdDssICZxdW90OzEgJmd0OyAyIHwgV3JhY2EgeiBvYmxpY3pvbnltIGtsdWN6ZW0gaSBrb3BpxIUga2FydHkmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzY2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjE0NiIgeTE9Ijc1IiB4Mj0iMTQ2IiB5Mj0iMzU0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQxNCIgeTE9Ijc1IiB4Mj0iNDE0IiB5Mj0iMzU0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTY3Ljg0OCIgeT0iODkiIHdpZHRoPSIyMjQuMzA0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBQb2RhamUgc2nEmSB6YSBrYXJ0xJk8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjEzOCIgeDI9IjQxMCIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iOTEuMTkzMiIgeT0iMTYyIiB3aWR0aD0iMzc3LjYxNCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gT2Rwb3dpYWRhIG51bWVyYW1pIHp3acSFemFueW1pIHo8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmtsdWN6ZW08L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIzNCIgeDI9IjE1MCIgeTI9IjIzNCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iODkuODQ1IiB5PSIyNTgiIHdpZHRoPSIzODAuMzEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFdyYWNhIHogb2JsaWN6b255bSBrbHVjemVtIGkga29wacSFPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMzAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5rYXJ0eTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMzMwIiB4Mj0iNDEwIiB5Mj0iMzMwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RmxpcHBlciBaZXJvPC90ZXh0PgogIDxyZWN0IHg9IjI4OCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQxNCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Q3p5dG5payBkcnp3aTwvdGV4dD4KPC9zdmc+Cg==)

1. Odczytaj kartę przez **NFC**, potem **Read**, i zapisz ją.
2. Otwórz zapisaną kartę i wybierz **Extract MF Keys**.
3. Zbliżaj Flippera do czytnika wielokrotnie, aż zbierze 10 odpowiedzi.
4. Wylicz klucze przez **Mfkey32** w aplikacji na telefonie albo w aplikacji MFKey na Flipperze, która potrzebuje kilku minut.
5. Odczytaj kartę ponownie: z nowymi kluczami otwierają się kolejne sektory.

Nie masz dostępu do czytnika? Na niektórych kartach działa też atak na samą kartę: po **Read** wybierz **More** i **Crack nonces in MFKey32**. Do fizycznej kopii potrzebna jest **magic card**, specjalna karta, w której można zmienić numer seryjny; zapisuje się ją aplikacją NFC Magic.

**Gdzie są granice.** Karty z nowoczesnym szyfrowaniem, jak dobrze skonfigurowana MIFARE DESFire, tak się nie otwierają. Z karty płatniczej Flipper odczyta część danych, ale nie stworzy karty, która płaci.

### Bramy i piloty: Sub-GHz

Najpierw pytanie: kod jest stały czy się zmienia? Przy stałym kodzie kopia działa. Przy **rolling code**, który zmienia się przy każdym naciśnięciu, nie.

1. Otwórz **Sub-GHz**, potem **Frequency Analyzer**, i trzymając pilot blisko Flippera, przytrzymaj wciśnięty przycisk, żeby odczytać częstotliwość.
2. Cofnij się, wybierz **Read** i ponownie naciśnij przycisk pilota.
3. Sprawdź protokół. Jeśli menu pozwala zapisać, kod jest statyczny: **Save**, a potem **Send** przy bramie.
4. Jeśli protokół jest nieznany, użyj **Read RAW**, który zapisuje sygnał dokładnie taki, jaki jest, niczym magnetofon.

W Europie Flipper nadaje tylko w zakresach `433.05 - 434.79` MHz i `868.15 - 868.55` MHz. Jeśli pojawi się `Transmission is blocked`, to nie usterka: ta częstotliwość tutaj jest zabroniona.

> Nie nagrywaj pilota od swojego samochodu przez Read RAW. Pilot może stracić synchronizację i przestać działać: oficjalna dokumentacja wyjaśnia, jak to naprawić, a czasem potrzebna jest wizyta w autoryzowanym serwisie.

### BadUSB: Flipper, który sam pisze na komputerze

Podłączony przez USB Flipper przedstawia się jako klawiatura. Komputer ufa klawiaturom, więc przyjmuje wszystko, co ta wpisze. Polecenia zapisane są w pliku tekstowym w języku **DuckyScript**. Ten przykład jest nieszkodliwy i pokazuje problem klientowi:

```text
REM Nieszkodliwy test: otwiera Notatnik i wpisuje jedną linię
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` naciska razem Windows i R, `DELAY` czeka podaną liczbę milisekund, `STRINGLN` wpisuje i naciska Enter. W autoryzowanym teście kolejnym krokiem jest zebranie dowodu, na przykład użytkownika i jego uprawnień:

```text
REM Zapisuje na komputerze, kim jest użytkownik i jakie ma uprawnienia
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Zapisz plik jako `.txt` i skopiuj go do folderu `badusb` na karcie microSD przez qFlipper.
2. Zamknij qFlipper, bo inaczej port jest zajęty.
3. Na Flipperze otwórz **Bad USB**, wybierz plik i lewym przyciskiem ustaw układ klawiatury (layout) komputera docelowego. Przy złym układzie symbole wychodzą inne.
4. Podłącz kabel i naciśnij **Run**.

Działa tylko przy odblokowanym ekranie, a ktoś stojący przy komputerze widzi, jak otwierają się okna. To technika bliska sprzętowemu keyloggerowi: obrona zaczyna się od tego, kto ma dostęp do komputera.

### Wi-Fi z płytką ESP32 i Marauder

Flipper **nie ma Wi-Fi**. Potrzebna jest zewnętrzna płytka z układem ESP32, podłączona do pinów u góry, i firmware **Marauder**. Na własnej sieci możesz zobaczyć punkty dostępu, wybrać jeden i sprawdzić, czy wytrzyma wymuszone rozłączenie:

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` szuka sieci, `list -a` wypisuje je z numerem, `select -a 0` wybiera pierwszą. `attack -t deauth` odłącza urządzenia i zakłóca pracę każdemu, kto korzysta z tej sieci: nigdy w cudzych sieciach. Do pracy nad hasłem wygodniej użyć komputera z [Kali Linux](/pl/artykuly/kali-linux/) i odpowiednią kartą Wi-Fi.

### Czy Flipper Zero może być jammerem?

**Jammer** zagłusza łączność szumem. Oficjalny firmware nie ma tej funkcji. Istnieją moduły i aplikacje od firm trzecich, ale zakłócanie Bluetooth, alarmów czy telefonów jest zabronione, nawet żartem. Kto ma alarm bezprzewodowy, może się zabezpieczyć, wybierając model, który sam zgłasza zakłócenia radiowe.

### Sterowanie Flipperem z komputera

Jest też wiersz poleceń. Najłatwiej dostać się do niego przez stronę `lab.flipper.net` w Chrome, w sekcji CLI. Z Linuksa:

```bash
# Znajduje Flippera wśród portów szeregowych
ls /dev/serial/by-id/

# Łączy się
screen /dev/ttyACM0
```

Wpisz `help`, żeby zobaczyć listę poleceń. Piny służą też do komunikacji z płytką elektroniczną: kolejnym krokiem jest JTAG, port debugowania układów.

## Firmware Flipper Zero: oficjalny, Momentum, Unleashed czy RogueMaster

**Firmware** to system operacyjny Flippera. Na start zostań przy oficjalnym. Pozostałe powstają z niego i dodają funkcje:

| Firmware | Co dodaje | Dla kogo |
| --- | --- | --- |
| Oficjalny | Stabilność i ograniczenia radiowe twojego kraju | Dla początkujących i tych, którzy pracują dla klientów |
| Momentum | Wygląd i menu do personalizacji, wiele aplikacji. Kontynuuje dawny Xtreme | Dla tych, którzy używają go codziennie |
| Unleashed | Zdjęte blokady regionalne, więcej protokołów, zapis wielu kodów rolling code | Dla tych, którzy wiedzą, jakich częstotliwości mogą używać |
| RogueMaster | Najszerszy zbiór aplikacji i animacji | Dla tych, którzy chcą wszystko wypróbować |

Unleashed ostrzega, że poszerzenie częstotliwości może uszkodzić sprzęt. Żeby się wycofać, podłącz Flippera do qFlipper i zainstaluj ponownie wersję oficjalną: dane na karcie microSD zostają.

### Aplikacje Flipper Zero i gotowe pliki

Aplikacje instaluje się z katalogu w Flipper Mobile App albo z `lab.flipper.net` przy podłączonym Flipperze. Piloty na podczerwień, skrypty BadUSB i animacje są zebrane w publicznych projektach na GitHub. Zanim uruchomisz skrypt napisany przez kogoś innego, otwórz go i przeczytaj: to plik tekstowy, a to, co w nim jest, zostanie wpisane na twoim komputerze.

### Akcesoria i moduły: które naprawdę są potrzebne

Niezbędna jest tylko karta microSD. Resztę dokupujesz, gdy masz konkretny powód. Moduły wpina się w piny u góry, nazywane GPIO:

| Akcesorium | Do czego służy | Weź je, jeśli |
| --- | --- | --- |
| Oficjalna płytka Wi-Fi (Wi-Fi Developer Board) | Ma układ ESP32-S2. Powstała do analizowania i przeprogramowywania płytek elektronicznych przez Wi-Fi lub USB | Programujesz albo chcesz wypróbować Marauder we własnej sieci |
| Video Game Module | Wyświetla obraz z Flippera na telewizorze i dodaje czujnik ruchu | Chcesz grać albo pokazywać ekran na zajęciach |
| Karty T5577 i magic card | Fizyczne kopie kart | Musisz pokazać klientowi dowód, że kartę da się skopiować |
| Silikonowe etui | Chroni przed uderzeniami | Nosisz go w kieszeni |

## Czego nie potrafi

- **Otwierać nowoczesnych samochodów.** Rolling code sprawia, że kopia już użytego sygnału nic nie daje.
- **Klonować kart płatniczych**, które działają w sklepach.
- **Włamać się do smartfona.** Seria powiadomień przez Bluetooth irytuje, ale nie otwiera telefonu, a iOS i Android w większości je blokują.
- **Znaleźć hasła do Wi-Fi** samodzielnie.
- **Otworzyć wszystkich drzwi.** Zależy to od karty, a przy nowoczesnym szyfrowaniu się kończy.

## Jak się bronić przed Flipper Zero

Flipper nie tworzy problemów, tylko pokazuje te, które już są. Zacznij od tego, czego naprawdę używasz:

| Czego używasz | Ryzyko | Co zrobić |
| --- | --- | --- |
| Karta 125 kHz | Kopiuje się w kilka sekund | Wymień ją, bo nie da się tego naprawić |
| MIFARE Classic | Klucze można odzyskać | Przejdź na karty z nowoczesnym szyfrowaniem i własne klucze, a nie fabryczne |
| Czytnik sprawdzający tylko numer karty | Wystarczy skopiować numer | Włącz szyfrowaną weryfikację w czytniku: nie wystarczy, że karta to obsługuje |
| Brama ze stałym kodem | Da się ją nagrać i powtórzyć | Odbiornik i piloty z rolling code |
| Komputer z odsłoniętymi portami USB | Polecenia wpisywane przez fałszywą klawiaturę | Blokuj ekran, kiedy wychodzisz, i zezwalaj tylko na znane urządzenia peryferyjne |

W firmie dodaj kontrolę, która kosztuje niewiele: szukaj w rejestrach wejść tej samej karty użytej w dwóch zbyt odległych miejscach albo o dziwnych porach. To typowy ślad kopii.

## Najczęstsze pytania o Flipper Zero

### Czy Flipper Zero może otworzyć bramę?

Tak, jeśli pilot używa stałego kodu i częstotliwość jest dopuszczona. Przy rolling code zwykła kopia nie działa.

### Czy Flipper Zero może skopiować kartę kredytową?

Nie. Odczyta część danych widocznych przy płatności zbliżeniowej, ale kopia nie zapłaci.

### Czy warto kupić Flipper Zero?

Tak, jeśli chcesz nauczyć się, jak działają karty, piloty i radio na jednym urządzeniu, albo robisz testy bezpieczeństwa fizycznego. Nie, jeśli liczysz na otwarcie każdych drzwi albo interesuje cię przede wszystkim Wi-Fi: po tygodniu leży w szufladzie.

### Czy można zabrać Flipper Zero do samolotu?

Zwykle tak, w bagażu podręcznym, bo ma baterię litową. Żaden przepis TSA, czyli amerykańskiej służby bezpieczeństwa lotnisk, go nie wymienia. Personel decyduje jednak indywidualnie: we wrześniu 2023 na lotnisku Gatwick pasażerowi odebrano urządzenie i przekazano je policji. Podróżuj z wyłączonym urządzeniem i sprawdź, czy jest dopuszczone w kraju przylotu.

### Czy można namierzyć Flipper Zero?

Sam z siebie nie zdradza, kim jesteś: nie ma karty SIM, a skopiowany sygnał nie niesie twojego nazwiska. Ślady zostają wokół: rejestr wejść pokazuje kartę i godzinę, kamery pokazują, kto był obecny, a transmisję radiową można namierzyć, gdy trwa.

### Czy trzeba umieć programować?

Nie, do odczytu kart, pilotów i podczerwieni. Trochę praktyki potrzeba przy BadUSB, wierszu poleceń i zewnętrznych płytkach.

### Jaki firmware jest najlepszy dla Flipper Zero?

Oficjalny, żeby zacząć, a Momentum, jeśli chcesz więcej aplikacji i personalizacji.

### Jaka karta microSD jest potrzebna?

Zwykła karta znanej marki, klasy 10. Kup ją osobno, bo w zestawie jej nie ma.

## Źródła

- [Recovering MIFARE Classic keys - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Writing data to T5577 cards - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Reading signals and RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
