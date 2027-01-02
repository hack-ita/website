---
title: "Jak odczytać usunięte wiadomości na WhatsApp: co działa"
description: Jak odczytać usunięte wiadomości na WhatsApp z kopią lub bez niej, także od nadawcy. Metody na Androidzie i iPhonie oraz aplikacje, których lepiej unikać.
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: odczytac-usuniete-wiadomosci-whatsapp
keyword: jak odczytać usunięte wiadomości na whatsapp
ai_label: translated
---
Jak odczytać usunięte wiadomości na WhatsApp? Potrzebna jest kopia zrobiona **przed** usunięciem: kopia zapasowa na Google lub iCloud, lokalna kopia na telefonie z Androidem, historia powiadomień albo czat drugiej osoby. Jeśli żadnej z nich nie ma, WhatsApp ich nie odzyska i żadna aplikacja ich nie wymyśli. Najpilniejsza sprawa jest jedna: **nie rób nowej kopii zapasowej**. Nadpisze starą, a w niej może być jeszcze twój czat.

## Jak odczytać usunięte wiadomości na WhatsApp: kiedy to możliwe

Wszystko zależy od tego, kto usunął i jaka kopia istnieje. Znajdź wiersz, który dotyczy twojej sytuacji:

| Co się stało | Czy da się odzyskać? | Od czego zacząć |
| --- | --- | --- |
| Usunąłeś sam wiadomość lub czat, nawet przez pomyłkę | Tak, jeśli kopia jest starsza niż usunięcie | Kopia Google lub iCloud |
| Nadawca usunął wiadomość | Czasem, tylko tekst | Historia powiadomień Androida |
| Odinstalowałeś WhatsApp | Tak, jeśli jest kopia | Zainstaluj ponownie i dotknij Przywróć |
| Nie masz kopii w chmurze | Czasem | Lokalne kopie, stary telefon, druga osoba |
| Wiadomość znikająca zniknęła | Prawie nigdy | Powiadomienia, odpowiedzi, które ją cytują |

Niżej jest też część techniczna: jak otworzyć szyfrowaną kopię na komputerze, co zostaje w bazie danych i jak atakujący wykorzystuje te same kopie.

## Najpierw: zabezpiecz kopię, którą już masz

1. Nie dotykaj **Utwórz kopię zapasową** i nie przywracaj telefonu do ustawień fabrycznych.
2. Otwórz **Ustawienia**, **Czaty**, **Kopia zapasowa czatów** i sprawdź datę oraz godzinę ostatniej kopii.
3. Jeśli data jest **wcześniejsza** niż usunięcie, wiadomość może tam być. Wstrzymaj automatyczne tworzenie kopii: na Androidzie codzienna zaczyna się w nocy.
4. Jeśli data jest **późniejsza**, ta kopia ci nie pomoże. Przejdź do sposobów bez kopii.
5. Usunąłeś przed chwilą z opcją „Usuń u mnie”? Dotknij **Cofnij**: masz 5 sekund.

Sprawdź też czaty zarchiwizowane, na górze listy. Zarchiwizowany czat znika z widoku, ale nie jest skasowany: znajdź go po nazwie i przywróć.

## Odzyskiwanie usuniętego czatu WhatsApp z kopią zapasową

Przywracanie nie zaczyna się w ustawieniach: trzeba odinstalować i zainstalować aplikację ponownie. Działa zarówno dla pojedynczej wiadomości, jak i całego czatu, bo kopia przywraca wszystko tak, jak było w tamtym momencie.

Jest jednak cena: **tracisz wiadomości, które przyszły po kopii**. Zanim zaczniesz, wyeksportuj ostatnie czaty, które są ci potrzebne: **Więcej**, **Eksportuj czat**. Dostaniesz plik tekstowy do czytania, którego WhatsApp nie zaimportuje z powrotem.

### Na Androidzie z kopią Google

1. Sprawdź, czy kopia jest kompletna i powstała przed usunięciem.
2. Upewnij się, że masz ten sam numer i to samo konto Google, których użyto do jej utworzenia.
3. Podłącz ładowarkę i sieć Wi-Fi.
4. Odinstaluj WhatsApp, zainstaluj go ponownie ze Sklepu Play i zweryfikuj numer.
5. Dotknij **Przywróć**. Jeśli dotkniesz **Pomiń**, następna kopia zastąpi starą.
6. Zostaw aplikację otwartą, aż pojawią się czaty. Zdjęcia i filmy dojdą później, w tle.

### Na iPhonie z iCloud

1. W **Ustawieniach** wejdź w **swoje imię**, **iCloud**, **iCloud Drive** i sprawdź, czy synchronizacja jest włączona, a WhatsApp jest włączony.
2. Odinstaluj WhatsApp i zainstaluj go ponownie z App Store.
3. Zweryfikuj numer i konto Apple.
4. Dotknij **Przywróć historię czatów** i nie zamykaj aplikacji, dopóki nie zobaczysz rozmów.

Kopii z Androida nie przywrócisz na iPhonie i odwrotnie. Do zmiany systemu służy przeniesienie czatów.

### Kiedy przywracanie nie działa

- **Nie znajduje kopii**: prawie zawsze chodzi o inny numer lub konto.
- **Pyta o hasło lub klucz**: kopia jest szyfrowana end-to-end, czyli czytelna tylko dla ciebie. Bez hasła, klucza dostępu ([passkey](/pl/artykuly/passkey/)) zapisanego na urządzeniu albo 64-cyfrowego klucza się nie otworzy. WhatsApp nie może wysłać ci jego kopii.
- **Kopia jest stara**: po 120 dniach przywracanie może się nie udać. Google może usuwać kopie, które nie były aktualizowane przez pięć miesięcy.
- **Zatrzymuje się z powodu miejsca**: zwolnij pamięć, nie kasując kopii, i spróbuj ponownie.

Aktualną procedurę z komunikatami o błędach znajdziesz w [oficjalnym przewodniku WhatsApp](https://faq.whatsapp.com/618575946635920).

## Odzyskiwanie usuniętych wiadomości WhatsApp bez kopii zapasowej

„Bez kopii” zwykle znaczy: bez kopii w chmurze. Na Androidzie jednak często jest kopia w telefonie, a wiadomości mogą być też w innym miejscu.

### Lokalne kopie z ostatnich dni na Androidzie

WhatsApp na Androidzie zapisuje codziennie kopię bazy danych w pamięci telefonu. Znajdziesz ją za pomocą menedżera plików tutaj:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

Plik `msgstore.db.crypt14` albo `msgstore.db.crypt15` to najświeższa kopia. Obok mogą być pliki z datą w nazwie, na przykład `msgstore-yyyy-mm-dd`: to kopie z poprzednich dni. To najbardziej przydatna różnica w porównaniu z Google, które przechowuje tylko ostatnią kopię.

Jak ich użyć:

1. **Od razu skopiuj cały folder `WhatsApp` na komputer.** To twoja siatka bezpieczeństwa.
2. Wybierz plik z datą wcześniejszą niż usunięcie.
3. Jeśli masz **64-cyfrowy klucz**, otwórz go na komputerze, nie dotykając telefonu: metoda jest niżej.
4. Jeśli nie masz klucza, zostaje przywracanie z aplikacji. Nadaj wybranemu plikowi nazwę głównego pliku, na przykład `msgstore.db.crypt14`, zachowując tę samą końcówkę. Odłącz na telefonie konto Google, zainstaluj WhatsApp ponownie, wstaw folder na miejsce i szukaj **Przywróć**.

Punkt 4 to próba, nie gwarancja. To metoda znana od lat, ale aktualny przewodnik WhatsApp mówi tylko o kopiach w chmurze, a my nie sprawdziliśmy jej na telefonie. Nie kasuj kopii Google, żeby to zadziałało, jak sugerują niektóre poradniki: możesz wyrzucić jedyną dobrą kopię.

### Na iPhonie bez kopii iCloud

iPhone nie ma folderu z codziennymi kopiami do przejrzenia. Zostają trzy drogi: kopia telefonu zrobiona przez Findera lub iTunes na komputerze, stary iPhone, którego jeszcze nie przywróciłeś, albo czat drugiej osoby.

### Stary telefon, komputer i druga osoba

- **Stary telefon**: jeśli WhatsApp jest nadal zainstalowany, nie aktualizuj go i nie przywracaj. Najpierw zajrzyj do czatu.
- **WhatsApp Web i wersja na komputer**: nie tworzą kopii i nie przywracają jej. Usunięcie rozchodzi się na połączone urządzenia **online**. Komputer, który był wyłączony, może mieć jeszcze tę wiadomość: włącz go bez sieci i sprawdź, zanim go połączysz.
- **Druga osoba**: jeśli wybrałeś „Usuń u mnie”, u niej nic się nie zmienia. Poproś, żeby przesłała ci wiadomość albo wyeksportowała czat. To najprostsza droga i prawie nikt o niej nie myśli.

## Jak odczytać usunięte przez kogoś wiadomości na WhatsApp?

Na Androidzie masz realną szansę: tekst zwykle już przyszedł jako powiadomienie, zanim nadawca usunął go u wszystkich. Kiedy ktoś wybiera „Usuń u wszystkich”, w czacie zostaje „Ta wiadomość została usunięta”, a takie usunięcie da się zrobić tylko w ciągu dwóch dni od wysłania.

### Historia powiadomień na Androidzie

1. Otwórz **Ustawienia**, **Powiadomienia**, **Historia powiadomień**. Na Samsungach zwykle jest w **Ustawieniach zaawansowanych**.
2. Włącz **Użyj historii powiadomień**.
3. Od tej chwili zobaczysz ignorowane niedawno powiadomienia i te z ostatnich 24 godzin.

Ograniczenia ważą więcej niż sam trik:

- Musi być **już włączona**, gdy przychodzi wiadomość. Włączona później zaczyna pusta.
- Jeśli miałeś czat otwarty albo wyciszony bez powiadomień, nie ma czego czytać.
- Zostają krótkie fragmenty tekstu. Zdjęć, filmów i wiadomości głosowych tam nie ma.
- Niektóre telefony nie mają tej opcji.

### Czytanie usuniętych wiadomości na iPhonie

Na iPhonie nie ma równoważnej historii. Zostają trzy możliwości:

- **Podgląd** powiadomienia, dopóki jest w centrum powiadomień.
- **Odpowiedź**, która cytuje wiadomość.
- **Kopia** zrobiona po przyjściu wiadomości, a przed jej usunięciem: przywracając ją, tracisz jednak wszystko, co przyszło później.

Żadna aplikacja zainstalowana później nie dodaje czwartej drogi: na iPhonie dane WhatsAppa są zamknięte przed innymi aplikacjami.

### Odpowiedzi, które cytują wiadomość

Jeśli ktoś odpowiedział na wiadomość przed jej usunięciem, ramka cytatu może nadal zawierać tekst. Przewiń czat i zobacz odpowiedzi: działa to także na iPhonie, w grupach i przy wiadomościach znikających.

### Wiadomości znikające: czy da się je odzyskać?

Prawie nigdy. Wiadomości znikające znikają po 24 godzinach, 7 dniach lub 90 dniach u wszystkich. Kopia zrobiona przed wygaśnięciem je zawiera, ale WhatsApp usuwa je przy przywracaniu. Mogą zostać w powiadomieniu, w cytacie albo w czacie, w którym były przekazane dalej.

## Odinstalowałem WhatsApp przez pomyłkę: jak go przywrócić

Odinstalowanie aplikacji nie kasuje konta. Zainstaluj WhatsApp ponownie z oficjalnego sklepu, zweryfikuj **ten sam numer** i dotknij **Przywróć**, gdy to zaproponuje. Odzyskasz czaty do ostatniej kopii.

Jeśli nie miałeś kopii, grupy i kontakty z książki adresowej wrócą, ale rozmowy nie. Zanim się poddasz, sprawdź, czy na telefonie z Androidem nadal jest folder z lokalnymi kopiami i czy masz stary telefon z czatami.

A jeśli użyłeś **Usuń konto** w ustawieniach? To inna operacja: kasuje też profil i kopię, nie tylko ikonę.

## Usunięte zdjęcia, filmy i wiadomości głosowe WhatsApp

Pliki mają życie oddzielne od wiadomości. Nawet gdy czat zniknął, zdjęcie może nadal być w telefonie.

1. **Android**: otwórz `Android/media/com.whatsapp/WhatsApp/Media` w menedżerze plików. Są tam foldery obrazów, filmów, dokumentów i wiadomości głosowych. Pliki nie są szyfrowane.
2. **Galeria**: szukaj albumu WhatsApp i kosza galerii.
3. **iPhone**: zajrzyj do aplikacji Zdjęcia. Jeśli zapisywanie było włączone, plik może zostać tam także po „Usuń u wszystkich”.
4. **Kopia**: przywracanie odtwarza pliki multimedialne. Filmy tylko wtedy, gdy miałeś włączone **Dołącz filmy**.

Jeśli przez „Usuń u mnie” usunąłeś zdjęcie z czatu, druga osoba nadal je ma.

## Otwieranie kopii WhatsApp na komputerze

Tu zaczyna się część śledcza (forensic). Służy do odczytu kopii bez ponownej instalacji aplikacji, do sprawdzenia, czy wiadomość naprawdę tam jest, zanim dotkniesz telefonu, i do pracy przy zleceniu.

Rób to **tylko na swoim telefonie albo na podstawie pisemnego zlecenia** właściciela. Otwieranie czatów innej osoby, także partnera i członków rodziny, może być przestępstwem: w Polsce art. 267 Kodeksu karnego karze tego, kto bez uprawnienia uzyskuje dostęp do cudzych informacji, przełamując albo omijając zabezpieczenie, na przykład kod PIN.

Pliki, które są ważne na Androidzie:

| Plik | Co zawiera | Czy potrzebny root? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Szyfrowana kopia z 64-cyfrowym kluczem | Nie |
| `msgstore.db.crypt14` | Szyfrowana kopia z kluczem trzymanym przez aplikację | Do skopiowania nie, do uzyskania klucza tak |
| `/data/data/com.whatsapp/databases/msgstore.db` | Aktywna baza danych, nieszyfrowana | Tak |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Klucz plików crypt15 | Tak |

Root to pełna kontrola nad telefonem. Jego uzyskanie może skasować dane: na urządzeniu z wiadomościami do zachowania to nie jest pierwszy krok.

### Kopiowanie plików przez adb

`adb` to narzędzie Google do komunikacji z Androidem z komputera. Włącz **Debugowanie USB** w opcjach programisty, podłącz kabel i zaakceptuj prośbę na ekranie.

```bash
# Sprawdź, czy telefon jest podłączony i autoryzowany
adb devices
# Wypisz lokalne kopie z datą i rozmiarem
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Skopiuj folder na komputer, zachowując daty
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Oblicz sumę kontrolną każdego pliku, aby pokazać, że się nie zmienia
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Zwróć uwagę na daty: potrzebna jest najświeższa kopia spośród tych **sprzed** usunięcia. Jeśli `adb devices` pokazuje `unauthorized`, odblokuj telefon i zaakceptuj komputer. W WhatsApp Business nazwa pakietu to `com.whatsapp.w4b` i ścieżka się zmienia.

### Odszyfrowanie pliku crypt15 kluczem 64-cyfrowym

`crypt15` to format kopii z szyfrowaniem end-to-end, także tych zapisanych na telefonie. 64-cyfrowy klucz pojawia się, gdy włączasz ochronę. Jeśli wybrałeś **hasło**, nie otworzy ono pliku: służy tylko do odzyskania klucza z serwerów WhatsApp.

Narzędzie to [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), otwartoźródłowe i napisane w Pythonie:

```bash
# Utwórz izolowane środowisko i zainstaluj narzędzia
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Pokazuje wersję WhatsAppa i ostatnie dwie cyfry numeru
wainfo msgstore.db.crypt15
# Odszyfruj: w miejsce KEY_64_DIGITS wpisz klucz bez spacji
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

Sprawdziliśmy je na wymyślonej bazie danych, zaszyfrowanej kluczem testowym. Z poprawnym kluczem:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

Pierwsza linia nie jest błędem: program szuka pliku o tej nazwie, nie znajduje go i używa cyfr. Uzyskana baza była identyczna z oryginałem. Z błędnym kluczem:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

Nie ufaj słowu „corrupted”: w naszym teście plik był zdrowy, a klucz zły. Najpierw sprawdź cyfry.

Dla pliku `crypt14` polecenie jest to samo, ale zamiast cyfr podajesz plik `key` pobrany z prywatnego folderu aplikacji, czyli z rootem. Bez klucza nic się nie odszyfruje: kto obiecuje inaczej, sprzedaje coś innego.

### Czytanie wiadomości w msgstore.db

`msgstore.db` to baza SQLite, czyli archiwum w jednym pliku, które odpytuje się poleceniami tekstowymi. Wiadomości są w tabeli `message`.

```bash
# Wiadomości w kolejności czasu, z datą czytelną w UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Szukaj słowa we wszystkich czatach
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` ma wartość 1, jeśli wiadomość jest twoja. `message_type` określa typ: 0 tekst, 1 obraz, 2 audio, 3 wideo, **15 wiadomość usunięta**. W naszym teście wiersz typu 15 istnieje, z godziną i nadawcą, ale bez tekstu:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## Co zostaje z usuniętej wiadomości w bazie danych

Usunięcie wiersza z bazy SQLite nie zawsze niszczy bajty. Zależy to od tego, jak aplikacja to skonfigurowała i ile czasu minęło. Są cztery ślady do sprawdzenia, zawsze **na kopii**.

### Tekst cytowany w odpowiedziach

Tabela `message_quoted` przechowuje tekst wiadomości, na którą ktoś odpowiedział. To zapytanie pokazuje cytaty wiadomości, których już nie ma:

```bash
# Cytaty, których oryginalna wiadomość zniknęła
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

Wiadomość 4 została usunięta, a odpowiedź 5 ją zdradziła. To najtrwalszy ślad, bo należy do wiadomości, która nadal istnieje.

### Brakujące numery

Każda wiadomość dostaje kolejny numer. Przerwa oznacza usunięte wiersze, nawet gdy tekstu już nie ma:

```bash
# Brakujące zakresy numerów w tabeli wiadomości
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

Przerwa mówi, **że** coś usunięto, ale nie co ani kto to zrobił. Także wygasłe wiadomości znikające mogą zostawić takie przerwy. Na iPhonie to samo rozumowanie dotyczy kolumny `Z_PK` tabeli `ZWAMESSAGE`, w `ChatStorage.sqlite`.

### Plik WAL

Obok aktywnej bazy leży `msgstore.db-wal`, dziennik, w którym SQLite zapisuje zmiany przed scaleniem ich z głównym plikiem. Dopóki do scalenia nie dojdzie, może zawierać już usunięte wiadomości. W teście opublikowanym przez Belkasoft, firmę produkującą narzędzia do informatyki śledczej, na Androidzie właśnie WAL zwrócił większość usuniętych wiadomości. Na iPhonie nie zwrócił żadnej.

```bash
# Szukaj czytelnego tekstu w dzienniku, bez otwierania bazy
strings -n 8 msgstore.db-wal | less
```

Uwaga na kolejność: kopiuj razem `msgstore.db` i `msgstore.db-wal` i czytaj dziennik **przed** otwarciem bazy. W naszym teście wystarczył jeden zwykły odczyt przez `sqlite3`, by plik WAL zniknął, a wraz z nim wiadomość. WAL leży w prywatnym folderze aplikacji, więc potrzebny jest root.

### Wolna przestrzeń

Usunięte wiersze mogą zostać w wolnej przestrzeni pliku, dopóki inne dane ich nie przykryją. Usunęliśmy tę samą wiadomość na trzy sposoby i szukaliśmy tekstu poleceniem `strings`:

| Sposób usunięcia | Czy tekst nadal jest w pliku? |
| --- | --- |
| `DELETE` przy wyłączonym `secure_delete` | Tak |
| `DELETE` przy włączonym `secure_delete` | Nie |
| `DELETE` po którym następuje `VACUUM` | Nie |

`secure_delete` to opcja nadpisująca zerami, `VACUUM` odbudowuje plik. Próba dotyczy SQLite w ogóle, nie pokazuje, jak WhatsApp jest skonfigurowany na twoim telefonie. Zaszyfrowana kopia to migawka bazy: otwórz ją i szukaj, ale nie spodziewaj się cudów po wolnej przestrzeni.

## Jak atakujący czyta usunięte czaty

Te same kopie, które cię ratują, są celem. Kto usuwa czat i zostawia kopię w zasięgu, skasował tylko to, co widać.

![Od odblokowanego telefonu do usuniętych czatów](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFrdWrEhWN5IHwgVGVsZWZvbiB8IEtvbXB1dGVyJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFplendhbGEgbmEgZGVidWdvd2FuaWUgVVNCIHogdHdvamVnbyBrb21wdXRlcmEmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBLb3BpdWplIGtvcGllIHphcGFzb3dlIHogb3N0YXRuaWNoIGRuaSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTenVrYSB3IHpkasSZY2lhY2ggenJ6dXR1IGVrcmFudSBrbHVjemEmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBVenlza3VqZSA2NCBjeWZyeSZxdW90OywgJnF1b3Q7ISAxICZndDsgMyB8IE9kc3p5ZnJvd3VqZSBrb3BpxJkgc3ByemVkIHVzdW5pxJljaWEmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTM1IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjUyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjUxLjU1MDciIHk9Ijg5IiB3aWR0aD0iMjc4LjIzMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFplendhbGEgbmEgZGVidWdvd2FuaWU8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5VU0IgeiB0d29qZWdvIGtvbXB1dGVyYTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MSIgeDI9IjI3NiIgeTI9IjE2MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDguNjYxNyIgeT0iMTg1IiB3aWR0aD0iMjg0LjAxIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gS29waXVqZSBrb3BpZSB6YXBhc293ZSB6PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+b3N0YXRuaWNoIGRuaTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjU3IiB4Mj0iMTA1LjMzMyIgeTI9IjI1NyIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNDguNjYxNyIgeT0iMjgxIiB3aWR0aD0iMjg0LjAxIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU3p1a2EgdyB6ZGrEmWNpYWNoIHpyenV0dTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmVrcmFudSBrbHVjemE8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTMiIHgyPSIyNzYiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijg0LjI5MjciIHk9IjM3NyIgd2lkdGg9IjIxMi43NDgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBVenlza3VqZSA2NCBjeWZyeTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDI2IiB4Mj0iMTA1LjMzMyIgeTI9IjQyNiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iODMuNjgxOCIgeT0iNDUwIiB3aWR0aD0iMzkyLjYzNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gT2Rzenlmcm93dWplIGtvcGnEmSBzcHJ6ZWQgdXN1bmnEmWNpYTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQ5OSIgeDI9IjQ1NC42NjciIHkyPSI0OTkiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkF0YWt1asSFY3k8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlRlbGVmb248L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Lb21wdXRlcjwvdGV4dD4KPC9zdmc+Cg==)

Drogi, które warto umieścić w autoryzowanym teście:

| Droga | Czego potrzeba | Co się uzyskuje |
| --- | --- | --- |
| Kopie lokalne | Odblokowany telefon i klucz | Czaty, jakie były w ostatnich dniach |
| Zrzut ekranu klucza | Dostęp do galerii lub chmury zdjęć | Klucz: wa-crypt-tools odczyta go także ze zdjęcia |
| Konto Google lub Apple | Hasło i drugi składnik | Kopia łatwiejsza do odczytu, jeśli nie jest szyfrowana end-to-end |
| Dostęp do powiadomień | Aplikacja z tym uprawnieniem | Tekst przychodzący, nawet jeśli potem zostanie usunięty |
| Połączone urządzenie | Kod QR lub zatwierdzony kod | Obecne czaty i nowe wiadomości |

Dostęp do powiadomień jest najbardziej lekceważony. Aplikacja, która go dostaje, otrzymuje od systemu każde nowe powiadomienie, nie tylko z WhatsAppa: także e-maile i kody. Niektóre oprogramowanie szpiegujące działa właśnie tak, bez łamania szyfrowania. Jeśli podejrzewasz, że ktoś ma teraz dostęp do twojego konta, zajrzyj do poradnika [WhatsApp zhakowany](/pl/artykuly/whatsapp-zhakowany/).

### Jak to zauważyć

- **Połączone urządzenia**: otwórz listę w WhatsAppie i odłącz te, których nie rozpoznajesz.
- **Dostęp do powiadomień**: w ustawieniach Androida szukaj aplikacji z tym uprawnieniem i odbierz je tym, którzy go nie potrzebują.
- **Debugowanie USB**: jeśli jest włączone, a go nie używasz, cofnij autoryzacje i wyłącz je.

```bash
# Aplikacje, które czytają powiadomienia
adb shell settings get secure enabled_notification_listeners
# Aplikacje zainstalowane przez ciebie, z oznaczeniem sklepu, z którego pochodzą
adb shell pm list packages -3 -i
```

W pierwszym wyniku powinieneś rozpoznać każdą nazwę: zegarek, samochód, launcher. Nieznaną nazwę trzeba sprawdzić. W drugim zwróć uwagę na aplikacje, przy których jako źródło nie widnieje żaden sklep.

## Aplikacje do odzyskiwania usuniętych wiadomości WhatsApp: których unikać

Aplikacja zainstalowana **po** usunięciu nie może odczytać prywatnych danych WhatsAppa na zwykłym telefonie: Android trzyma aplikacje osobno. Oto co naprawdę robią te, które znajdziesz w sieci:

- **Aplikacje zapisujące powiadomienia**: działają tylko od wiadomości po instalacji i czytają wszystkie powiadomienia. Historia Androida robi prawie to samo, nie oddając czatów obcemu.
- **Płatne programy na komputer**: często pokazują podgląd, a za resztę każą płacić. Zanim zapłacisz, zażądaj pokazania wiadomości **twojej**, o której wiesz, że ją usunąłeś.
- **Zmodyfikowane wersje WhatsAppa**: obiecują, że wiadomości nie znikną, ale powierzasz konto i czaty komuś nieznanemu.
- **Usługi, które żądają tylko numeru telefonu**: oszustwo. W 2026 roku ESET opisał CallPhantom, 28 aplikacji w Sklepie Play z ponad 7,3 mln pobrań. Obiecywały rejestry połączeń, SMS-y i rozmowy WhatsApp dowolnego numeru: dane były zmyślone i pojawiały się po zapłacie.

Zasada jest prosta: kto prosi o kod weryfikacyjny, 64-cyfrowy klucz albo dostęp do twojego konta Google, nie odzyskuje wiadomości. On ci je zabiera.

Już zapłaciłeś? Anuluj subskrypcję w Sklepie Play, poproś o zwrot i powiadom bank, jeśli kartę podałeś poza sklepem. Potem odbierz aplikacji uprawnienia i ją odinstaluj.

### Czy usunięte wiadomości WhatsApp można odzyskać za darmo?

Tak, wszystkie metody, które działają, są darmowe: przywracanie kopii, historia powiadomień, lokalne kopie i czat drugiej osoby. Darmowe są także narzędzia do otwierania kopii na komputerze.

Płatny program nie ma tajnych drzwi. Czyta te same kopie i jeśli ich nie ma, nic nie znajdzie. Nie ufaj tym, którzy oferują darmowe skanowanie, a pieniądze chcą za wynik.

## Jak nie tracić czatów i je chronić

1. **Włącz automatyczną kopię** codzienną lub tygodniową i od czasu do czasu sprawdzaj datę.
2. **Włącz szyfrowaną kopię end-to-end** (**Ustawienia**, **Czaty**, **Kopia zapasowa czatów**). Dotyczy to także kopii na telefonie.
3. **Wybierz 64-cyfrowy klucz**, jeśli chcesz móc otwierać kopie na komputerze. Przechowuj go w [menedżerze haseł](/pl/artykuly/menedzer-hasel/), nigdy w zrzucie ekranu.
4. **Na iPhonie** wyłącz WhatsApp w ogólnej kopii iCloud, gdy włączasz tę szyfrowaną: ta pierwsza nie ma ochrony WhatsAppa.
5. **Włącz historię powiadomień**, jeśli akceptujesz, że ktoś, kto odblokuje telefon, może ją przeczytać.
6. **Eksportuj ważne czaty**: służbowe, dotyczące umów i zgłoszeń. Plik zostaje, nawet jeśli zmienisz telefon.
7. **Aby naprawdę usunąć** rozmowę, skasuj czat, potem zrób nową kopię i pamiętaj o lokalnych kopiach z ostatnich dni. Druga osoba zachowa swoją.

## Często zadawane pytania

### Czy usunięte wiadomości WhatsApp zawsze da się odzyskać?

Nie. Potrzebna jest kopia powstała przed usunięciem. WhatsApp deklaruje, że nie odzyska usuniętych wiadomości za ciebie, a nowa kopia zastępuje starą.

### Czy WhatsApp ma kosz?

Nie, dla wiadomości go nie ma. Masz tylko przycisk **Cofnij** przez 5 sekund po „Usuń u mnie”. Kosz, o którym piszą niektóre poradniki, to kosz galerii i dotyczy zdjęć oraz filmów.

### Czy można odzyskać wiadomości usunięte dawno temu?

Tylko z kopii z tamtego czasu: stary telefon, kopia na komputerze albo plik wyeksportowanego czatu. Google przechowuje tylko ostatnią kopię, więc po miesiącach automatycznych kopii ta przydatna została już nadpisana.

### Czy mogę odzyskać usunięte wiadomości z innego telefonu?

Z twojego nowego telefonu tak, jeśli użyjesz tego samego numeru i konta co w kopii. Z telefonu innej osoby nie: potrzebna jest jej zgoda i jej dane logowania, a sam numer niczego nie daje.

## Źródła
