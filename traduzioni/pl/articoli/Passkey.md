---
title: "Passkey: co to jest, jak go utworzyć i jak go obejść"
description: Co to jest passkey, jak go utworzyć i usunąć w Google, Amazon oraz na iPhonie. Pokazuję, jak fałszywa strona wraca do hasła, i test do odtworzenia lokalnie.
image: /passkey.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
slug: passkey
keyword: passkey
ai_label: translated
---
**Passkey** (w polskich menu: **klucz dostępu**) to cyfrowy klucz, który zastępuje hasło. Leży w telefonie, w komputerze albo w menedżerze haseł, a używasz go tym samym gestem, którym odblokowujesz urządzenie: odciskiem palca, twarzą albo PIN-em. Nie ma tu czego zapamiętywać ani czego wpisywać w formularzu, więc fałszywa strona nie może wyłudzić go od ciebie. Tutaj zobaczysz, jak go utworzyć, gdzie go znaleźć i jak usunąć w Google, Amazon, Microsoft, Apple i WhatsApp, oraz co się stanie, gdy zgubisz telefon. Jeśli szukasz kodu, o który proszą słuchawki albo samochód, przejdź do passkey Bluetooth: ma tę samą nazwę, ale to coś innego. Jest też część ofensywna. Passkey dobrze się broni, więc atakujący obchodzą go bokiem: sprowadzają cię do hasła, kradną już otwartą sesję albo wykorzystują odzyskiwanie konta. Pokażemy, jak to robią, i jak to sprawdzić w autoryzowanym teście.

## Co to jest passkey?

Passkey to para powiązanych ze sobą kluczy: przy tworzeniu urządzenie generuje klucz **prywatny**, który zostaje w urządzeniu lub w menedżerze haseł, i klucz **publiczny**, który trafia na stronę. Strona nigdy nie dostaje sekretu: jeśli ktoś ukradnie jej bazę, same klucze publiczne nie dają wejścia nigdzie.

Przykład. Otwierasz sklep internetowy, dotykasz pola z nazwą użytkownika, pojawia się twoje konto, przykładasz palec i jesteś w środku. Bez hasła i zwykle bez kodu SMS.

Odcisk palca i twarz **nie są wysyłane na stronę**. Służą tylko do tego, by powiedzieć urządzeniu: „to ja, użyj klucza”.

### Różnica między hasłem a passkey

| Pytanie | Hasło | Passkey |
| --- | --- | --- |
| Kto je zna | Ty i, w postaci chronionej, strona | Nikt: klucz prywatny nie jest widoczny |
| Czy można je wpisać na fałszywej stronie | Tak | Nie, jest związany z prawdziwą domeną |
| Czy można je użyć gdzie indziej | Tak, i to najczęstszy problem | Nie, każda strona ma swój |
| Gdy strona zostanie zhakowana | Trzeba je zmienić | Sam klucz publiczny nie wystarcza, by wejść |
| Gdy zgubisz telefon | Nic się nie zmienia | Zależy, gdzie był zapisany |
| Słaby punkt | Kradzież i ponowne użycie | Odblokowanie urządzenia i odzyskiwanie konta |

### Passkey zsynchronizowany czy przypisany do urządzenia

- **Zsynchronizowany**: leży w menedżerze, takim jak Hasła Apple, Menedżer haseł Google, Microsoft Password Manager albo Bitwarden. Odnajdziesz go na innych urządzeniach podłączonych do tego samego konta.
- **Przypisany do urządzenia**: zostaje w jednym miejscu, na przykład w kluczu bezpieczeństwa USB albo w Windows Hello. Trudniej go skopiować, ale jeśli zgubisz ten przedmiot, zgubisz passkey.

Dla prawie wszystkich wystarczy pierwszy. Kto administruje ważnymi systemami, woli drugi, z zapasowym kluczem.

## Jak działa passkey FIDO

Pod spodem jest **WebAuthn**, standard, który pozwala stronie poprosić przeglądarkę o podpis. Połączenie WebAuthn z protokołem, który rozmawia z telefonami i kluczami fizycznymi, nazywa się FIDO2. Przy każdym logowaniu strona wysyła wyzwanie, czyli losową liczbę używaną tylko raz. Urządzenie ją podpisuje, a strona sprawdza podpis kluczem publicznym.

![Co się dzieje, gdy logujesz się passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYxMiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUeSB8IFByemVnbMSFZGFya2EgfCBVcnrEhWR6ZW5pZSB8IFN0cm9uYSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDQgfCBPdHdpZXJhc3ogc3Ryb27EmSBsb2dvd2FuaWEmcXVvdDssICZxdW90OzQgJmd0OyAyIHwgTG9zb3dlIHd5endhbmllIGkgbmF6d2EgZG9tZW55JnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFByb3NpIG8ga2x1Y3ogdGVqIGRvbWVueSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBPZGNpc2sgcGFsY2EsIHR3YXJ6IGx1YiBQSU4mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgUG9kcGlzYW5lIHd5endhbmllJnF1b3Q7LCAmcXVvdDsyICZndDsgNCB8IFBvZHBpcyBpIHByYXdkeml3eSBhZHJlcyBzdHJvbnkmcXVvdDssICZxdW90OzQgJmd0OyAxIHwgUG9kcGlzIHBvcHJhd255OiBqZXN0ZcWbIHcgxZtyb2RrdSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI2MTIiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMjA2LjgyNCIgeT0iODkiIHdpZHRoPSIzMDYuMzUyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBPdHdpZXJhc3ogc3Ryb27EmSBsb2dvd2FuaWE8L3RleHQ+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMTM4IiB4Mj0iNjE3IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjEuMDgyIiB5PSIxNjIiIHdpZHRoPSIzNzEuODM2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBMb3Nvd2Ugd3l6d2FuaWUgaSBuYXp3YSBkb21lbnk8L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjIxMSIgeDI9IjI3NyIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjIzLjAwMyIgeT0iMjM1IiB3aWR0aD0iMjczLjk5NSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUHJvc2kgbyBrbHVjeiB0ZWogZG9tZW55PC90ZXh0PgogIDxsaW5lIHgxPSIyNzMiIHkxPSIyODQiIHgyPSI0NDMiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEyMS43NSIgeT0iMzA4IiB3aWR0aD0iMzAyLjUiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjczIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIE9kY2lzayBwYWxjYSwgdHdhcnogbHViIFBJTjwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIzNTciIHgyPSI0NDMiIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzOS45NTEiIHk9IjM4MSIgd2lkdGg9IjI0MC4wOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI0MDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFBvZHBpc2FuZSB3eXp3YW5pZTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNDMwIiB4Mj0iMjc3IiB5Mj0iNDMwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjkuMzY0IiB5PSI0NTQiIHdpZHRoPSIzNTUuMjcyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNDc2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiBQb2RwaXMgaSBwcmF3ZHppd3kgYWRyZXMgc3Ryb255PC90ZXh0PgogIDxsaW5lIHgxPSIyNzMiIHkxPSI1MDMiIHgyPSI2MTciIHkyPSI1MDMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE3Ni45NzEiIHk9IjUyNyIgd2lkdGg9IjM2Ni4wNTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI1NDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjcuIFBvZHBpcyBwb3ByYXdueTogamVzdGXFmyB3IMWbcm9ka3U8L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjU3NiIgeDI9IjEwMyIgeTI9IjU3NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI5OSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHk8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QcnplZ2zEhWRhcmthPC90ZXh0PgogIDxyZWN0IHg9IjM2OCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VXJ6xIVkemVuaWU8L3RleHQ+CiAgPHJlY3QgeD0iNTQyIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNjIxIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TdHJvbmE8L3RleHQ+Cjwvc3ZnPgo=)

Dwa szczegóły robią różnicę. Przeglądarka wpisuje do podpisywanych danych **prawdziwy adres** strony. A wyzwanie, które już zostało użyte, nie ma już ważności, więc nagranie ruchu i jego odtworzenie nic nie dają.

## Generator passkey: czy istnieje?

Nie, nie potrzebujesz generatora passkey. Passkey tworzy **twoje urządzenie** w chwili, gdy strona go proponuje; jest już losowy i inny dla każdego konta. Nie widzisz go, nie kopiujesz i nie wybierasz.

Strona obiecująca „wygenerowanie passkey” do wklejenia gdzie indziej mówi o czymś innym:

- **losowe hasło**: wtedy użyj generatora w [menedżerze haseł](/pl/artykuly/menedzer-hasel/);
- kod do **Bluetooth** albo do sieci Wi-Fi;
- stronę testową dla programistów, przydatną tylko im.

Jeśli strona prosi, byś wpisał swój passkey, zamknij ją. Prawdziwego passkey się nie wpisuje.

## Passkey Google: jak go utworzyć, znaleźć i usunąć

Potrzebujesz co najmniej Windows 10, macOS Ventura, Android 9 lub iOS 16, aktualnej przeglądarki i włączonej blokady ekranu. Twórz passkey **tylko na własnym urządzeniu**: kto je odblokuje, może wejść na twoje konto Google, nawet jeśli się wylogowałeś.

### Jak dodać passkey Google?

Dodajesz go w kilku krokach:

1. Otwórz `myaccount.google.com/signinoptions/passkeys` i zaloguj się.
2. Dotknij **Utwórz klucz dostępu**. Żeby zapisać go na fizycznym kluczu, wybierz **Użyj innego urządzenia**.
3. Odblokuj urządzenie odciskiem palca, twarzą albo PIN-em.
4. Powtórz na drugim urządzeniu, żeby mieć zapas.

Jeśli nie działa od razu, to nie musi być błąd: Google ostrzega, że nowy passkey może potrzebować do 7 dni, zanim zacznie obowiązywać przy logowaniu. W trybie incognito możesz nie móc go utworzyć.

### Gdzie znajdę passkey Google

Są dwie różne listy i tu najłatwiej się pogubić.

- **Passkey twojego konta Google** jest na stronie wskazanej wyżej: Konto Google, **Zabezpieczenia i logowanie**, **Klucze dostępu i klucze bezpieczeństwa**.
- **Passkey innych stron** zapisane w Google są w **Menedżerze haseł Google**: w Chrome otwórz menu, potem **Hasła i autouzupełnianie**.

Strona pokazuje nazwę passkey, nigdy klucza. Tak właśnie powinno być.

### Usuwanie passkey Google

1. Otwórz Konto Google i dotknij **Zabezpieczenia i logowanie**.
2. W sekcji „Sposób logowania się w Google” dotknij **Klucze dostępu i klucze bezpieczeństwa**.
3. Wybierz passkey i dotknij **Usuń**.

Chcesz go zostawić, ale wchodzić najpierw hasłem? W tej samej sekcji wyłącz **Pomijaj hasło, gdy to możliwe**. Oficjalnym przewodnikiem jest strona Google o [passkey konta](https://support.google.com/accounts/answer/13548313?hl=pl).

Chrome może też tworzyć passkey sam, gdy wchodzisz na stronę z zapisanym hasłem. Wyłączysz to w ustawieniach Menedżera haseł, w opcji **Automatycznie utwórz klucz dostępu, aby szybciej się logować**.

### Logowanie na komputerze passkey z telefonu

Wpisz nazwę użytkownika, wybierz **Wypróbuj inny sposób**, a potem klucz dostępu. Na komputerze pojawi się kod QR: zeskanuj go telefonem i potwierdź odciskiem palca lub PIN-em. **Bluetooth musi być włączony** na obu urządzeniach, bo służy do sprawdzenia, czy są blisko siebie. Passkey nie jest kopiowany na komputer.

## Passkey Bluetooth: gdzie znaleźć kod

Passkey Bluetooth to **kod parowania** między dwoma urządzeniami, na przykład telefonem i samochodem. Nie ma nic wspólnego z passkey stron i nie otwiera żadnego konta.

- **Kod na ekranie**: to sześciocyfrowa liczba od 000000 do 999999, tworzona w tym momencie. Wpisz ją na drugim urządzeniu albo potwierdź, że jest taka sama na obu.
- **Bez ekranu** (słuchawki, głośniki, starsze akcesoria): jeśli prosi o kod, poszukaj go w instrukcji. Jeśli nie znajdziesz, [Google podpowiada](https://support.google.com/android/answer/9075925?hl=pl), by spróbować najczęstszych, 0000 i 1234.
- **Samochód**: zacznij parowanie z menu telefonu w samochodzie i patrz na ekran. Kod pojawi się tam albo w telefonie.

Jeśli proszą cię o kod Bluetooth, a **niczego nie parujesz**, odrzuć: prośba może pochodzić od cudzego urządzenia.

## Tworzenie i usuwanie passkey w Amazon, Microsoft, iPhonie i WhatsApp

Zasada jest wszędzie ta sama: passkey usuwa się **w dwóch miejscach**. W serwisie, żeby przestał działać. W menedżerze, w którym jest zapisany, żeby urządzenie przestało go proponować. Jeśli usuniesz go tylko z telefonu, strona nadal będzie go przyjmować z innego zsynchronizowanego urządzenia.

### Passkey Amazon

- **Utworzenie**: Moje konto, **Logowanie i bezpieczeństwo**, potem **Konfiguracja** w sekcji **Klucz dostępu**.
- **Usunięcie**: ta sama strona, otwórz **Klucz dostępu**, dotknij ikony kosza i potwierdź. Potem usuń go też z menedżera.
- **Warto wiedzieć**: Amazon pozwala na jeden passkey dla każdego menedżera. Na Amazonie z innego kraju może być potrzebny kolejny. Hasło dalej działa.

### Passkey Microsoft, Outlook i Windows

- **Utworzenie**: otwórz `account.live.com/proofs/manage`, wybierz dodanie nowego sposobu logowania, potem twarz, odcisk palca, PIN albo klucz bezpieczeństwa. Działa to też dla Outlooka, bo konto jest to samo.
- **Wybór miejsca zapisu**: menedżer haseł, telefon, klucz fizyczny albo Windows Hello. Przy **Windows Hello passkey zostaje tylko na tym komputerze** i nie odzyskasz go, jeśli zgubisz komputer albo przeinstalujesz system.
- **Gdzie zobaczysz passkey w Windows 11**: Ustawienia, **Konta**, **Klucze dostępu**.
- **Konta służbowe lub szkolne**: `mysignins.microsoft.com/security-info`, jeśli organizacja na to pozwala.

### Passkey Apple na iPhonie

- **Włączenie**: potrzebny jest Pęk kluczy iCloud i uwierzytelnianie dwuskładnikowe. Nie ma przełącznika „passkey” do włączenia.
- **Utworzenie**: wejdź na stronę lub do aplikacji, otwórz ustawienia konta i gdy zaproponuje zapisanie klucza, dotknij **Dalej**.
- **Znalezienie**: aplikacja **Hasła**, sekcja **Klucze**.
- **Usunięcie**: aplikacja Hasła, **Klucze**, wybierz konto, **Edytuj**, **Usuń**, **Usuń klucz**.

### Passkey WhatsApp

WhatsApp używa passkey do dwóch różnych rzeczy.

- **Logowanie na konto**: poszukaj opcji „klucz dostępu” w ustawieniach aplikacji. Jeśli ta opcja jest, stąd go utworzysz i nim zarządzisz. Nazwy i położenie mogą się zmieniać wraz z wersją.
- **Zabezpieczenie kopii czatów**: Ustawienia, **Czaty**, **Kopia zapasowa czatów**, **Szyfrowana kopia zapasowa end-to-end**. Ogłoszono ją 30 października 2025 r.; zastępuje hasło albo 64-cyfrowy klucz.

Passkey **nie zatrzyma** kogoś, kto przekona cię, byś podłączył jego urządzenie do swojego konta przez kod QR. Jeśli już się to stało, postępuj według przewodnika „[WhatsApp zhakowany](/pl/artykuly/whatsapp-zhakowany/)”.

### Passkey Android, Facebook i Samsung

Na **Facebooku** passkey tworzy się w Centrum kont i tam się nim zarządza, a działa to też dla Messengera. Na **Androidzie** passkey zwykle trafiają do Menedżera haseł Google; na telefonach **Samsung** menedżerem może być Samsung Pass. Sprawdź nazwę, która pojawia się w oknie zapisu: to tam go znajdziesz.

## Jak przenieść passkey na nowy telefon

Nie kopiuje się pliku. Masz trzy drogi:

1. **Ten sam ekosystem**: zaloguj się na nowym telefonie tym samym kontem Apple lub Google. Zsynchronizowane passkey pojawią się same. Google może zapytać o PIN Menedżera haseł albo o blokadę ekranu starego Androida.
2. **Z iPhone na Android albo odwrotnie**: wejdź na stronę z dotychczasowym passkey, używając kodu QR, i **utwórz nowy** na nowym telefonie. Działa to między różnymi markami.
3. **Przeniesienie między menedżerami**: istnieje standard FIDO Alliance pozwalający bezpiecznie przenieść passkey i hasła między menedżerami. Działa tylko wtedy, gdy oba menedżery go przyjęły.

Stary telefon kasuj **dopiero po** sprawdzeniu logowania z nowego.

## Zgubiłem telefon z passkey: co zrobić

Kto go znajdzie, musi najpierw go odblokować, więc długi PIN ma teraz większe znaczenie niż wcześniej. Zrób tak:

1. **Zablokuj lub wyczyść telefon** z innego urządzenia, za pomocą Znajdź (Apple) albo Znajdź moje urządzenie (Google).
2. **Zaloguj się na główne konto** z urządzenia, które jeszcze masz, albo hasłem i drugim składnikiem.
3. **Usuń passkey zgubionego telefonu** w Google, Microsoft, Amazon i innych ważnych serwisach.
4. **Odzyskaj pozostałe**, podłączając nowy telefon do tego samego menedżera.

Przy Pęku kluczy iCloud odzyskanie wymaga konta i hasła Apple, SMS-a na twój numer i kodu urządzenia. Prób jest najwyżej dziesięć; potem kopia zostaje zniszczona.

Jeśli passkey był tylko na tym urządzeniu, nie da się go odzyskać. Zalogujesz się innym sposobem i utworzysz nowy. Dlatego dla kont, które mają znaczenie, potrzebujesz **dwóch w różnych miejscach**.

## Dlaczego phishing nie działa na passkey

Każdy passkey należy do nazwy domeny, zwanej **RP ID** (identyfikator strony). To przeglądarka porównuje ją z otwartą stroną, a nie ty. Adres podobny do prawdziwego oszukuje człowieka, ale dla przeglądarki to inna nazwa i koniec.

![Fałszywa strona próbuje użyć passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtPZmlhcmEgfCBQcnplZ2zEhWRhcmthIHwgRmHFgnN6eXdhIHN0cm9uYSB8IFByYXdkeml3YSBzdHJvbmEmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDQgfCBPdHdpZXJhIGxvZ293YW5pZSBpIGRvc3RhamUgcHJhd2R6aXdlIHd5endhbmllJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAyIHwgUHJvc2kgbyBwb2RwaXMgZGxhIHByYXdkeml3ZWogc3Ryb255JnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IE9kcnp1Y2VuaWU6IGRvbWVuYSBzacSZIG5pZSB6Z2FkemEmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDEgfCBQb2thenVqZSBixYLEhWQgaSBwcm9wb251amUgaGFzxYJvJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNzIwIiBoZWlnaHQ9IjQ4NyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSI5OSIgeTE9IjEwMCIgeDI9Ijk5IiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjEwMCIgeDI9IjI3MyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NDciIHkxPSIxMDAiIHgyPSI0NDciIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNjIxIiB5MT0iMTAwIiB4Mj0iNjIxIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzg1LjI1NCIgeT0iMTE0IiB3aWR0aD0iMjk3LjQ5MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSI1MzQiIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gT3R3aWVyYSBsb2dvd2FuaWUgaTwvdGV4dD4KICA8dGV4dCB4PSI1MzQiIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+ZG9zdGFqZSBwcmF3ZHppd2Ugd3l6d2FuaWU8L3RleHQ+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjE4NiIgeDI9IjYxNyIgeTI9IjE4NiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjUzLjI0MSIgeT0iMjEwIiB3aWR0aD0iMjEzLjUxOCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gUHJvc2kgbyBwb2RwaXMgZGxhPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5wcmF3ZHppd2VqIHN0cm9ueTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMjgyIiB4Mj0iMjc3IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMDkuNzEzIiB5PSIzMDYiIHdpZHRoPSIzMDAuNTc0IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBPZHJ6dWNlbmllOiBkb21lbmEgc2nEmSBuaWU8L3RleHQ+CiAgPHRleHQgeD0iMzYwIiB5PSIzNTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnpnYWR6YTwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iMzc4IiB4Mj0iNDQzIiB5Mj0iMzc4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5OC42MzgyIiB5PSI0MDIiIHdpZHRoPSIzNDguNzI0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iNDI0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBQb2thenVqZSBixYLEhWQgaSBwcm9wb251amUgaGFzxYJvPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSI0NTEiIHgyPSIxMDMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iOTkiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5PZmlhcmE8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHJ6ZWdsxIVkYXJrYTwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkZhxYJzenl3YTwvdGV4dD4KICA8dGV4dCB4PSI0NDciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnN0cm9uYTwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlByYXdkeml3YTwvdGV4dD4KICA8dGV4dCB4PSI2MjEiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnN0cm9uYTwvdGV4dD4KPC9zdmc+Cg==)

Dlatego upada też phishing w czasie rzeczywistym, w którym proxy, takie jak Evilginx, stoi pośrodku i przekazuje wszystko prawdziwej stronie. Hasła i kody przechodzą, podpis nie. Zwróć jednak uwagę na ostatni wiersz diagramu: atak się tym nie kończy, tylko szuka innych drzwi.

## Złamany passkey: jak mimo to wejść na konto

Prawie nikt nie atakuje kryptografii. Atakuje to, co ją otacza. To są ścieżki, które warto znać i włączyć do testu przejęcia konta.

| Ścieżka | Czego potrzebuje atakujący | Co ją zatrzymuje |
| --- | --- | --- |
| Powrót do hasła lub SMS | Słabej metody, która wciąż działa | Wyłączenie tej metody |
| Cookie sesji | Malware'u albo błędu na stronie | Krótkie sesje przypisane do urządzenia |
| Złośliwe rozszerzenie | Rozszerzenia z dostępem do stron | Lista dozwolonych rozszerzeń |
| Kod urządzenia | Tego, że wpiszesz kod na prawdziwej stronie | Zablokowanie tego przepływu |
| Odzyskiwanie konta | E-maila, karty SIM albo pomocy technicznej | Odzyskiwanie równie mocne jak logowanie |
| Dodany w ukryciu passkey | Już otwartej sesji | Nowa weryfikacja przed dodaniem |

### Downgrade: sprowadzenie do hasła albo SMS-a

To najprostsza droga. Fałszywa strona mówi, że passkey „jest niedostępny”, i proponuje inną metodę. Jeśli wybierzesz hasło i kod, proxy przejmie je razem z cookie.

Proofpoint pokazał to w sierpniu 2025 r. na przykładzie Microsoft Entra ID. Proxy podawało się za przeglądarkę, która w tej usłudze nie obsługuje FIDO, na przykład Safari w Windows, a strona logowania proponowała słabe metody. Badacze zaznaczali, że do tamtej chwili **nie widzieli**, by to wykorzystywano w prawdziwych atakach.

Jak to sprawdzić na koncie testowym z włączonym passkey i kodem z aplikacji:

1. Otwórz logowanie zwykłą przeglądarką i zanotuj, jakie metody są oferowane.
2. W [Burp Suite](/pl/artykuly/burp-suite/) dodaj regułę podmieniającą nagłówek `User-Agent` na ten z przeglądarki, która nie jest obsługiwana.
3. Powtórz i porównaj. Jeśli passkey znika i pojawia się kod, ścieżka awaryjna istnieje.
4. Dokończ logowanie słabą metodą. Dowodem jest sesja uzyskana **bez passkey**, a nie sam ekran.
5. Anuluj żądanie passkey i zobacz, co proponuje strona: często wystarcza to.

### Kradzież cookie sesji

Passkey chroni moment logowania. Potem strona rozpoznaje cię po **cookie** (małym pliku, który mówi „ta przeglądarka już weszła”). Kto go skopiuje, wchodzi bez odcisku palca i bez passkey.

Kradną je programy opróżniające przeglądarki albo błąd na stronie. W teście otwórz sesję z passkey, skopiuj cookie do drugiej przeglądarki i sprawdź, czy działa. Potem wyloguj się z pierwszej i spróbuj ponownie: jeśli druga nadal jest zalogowana, wylogowanie nie zamknęło sesji na serwerze. Techniki i payloady są w materiale „przejęcie sesji”.

### Złośliwe rozszerzenia przeglądarki

Rozszerzenie, które może czytać i zmieniać strony, działa **wewnątrz prawdziwej strony**, gdzie domena jest właściwa. Może podmienić funkcje, których strona używa do żądania passkey, pokazać fałszywy błąd i popchnąć cię do hasła, albo działać w już otwartej sesji.

Chrome ma też dedykowane uprawnienie `webAuthenticationProxy`, stworzone dla programów zdalnego pulpitu: rozszerzenie, które z niego korzysta, dostaje żądania WebAuthn zamiast przeglądarki. W kontroli firmowej to jedna z pierwszych rzeczy do wyszukania:

```bash
# Szuka rozszerzeń Chrome, które proszą o uprawnienie do passkey (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

Wynik nie jest dowodem na malware: może to być narzędzie do zdalnej pomocy. Trzeba go porównać z listą zatwierdzonych.

### Phishing kodu urządzenia

Tutaj passkey **działa i jest naprawdę używany**, ale w czyimś imieniu. Atakujący rozpoczyna logowanie przeznaczone dla telewizorów i terminali, dostaje kod i wysyła go tobie z pretekstem: spotkanie, dokument. Ty otwierasz prawdziwą stronę Microsoftu, wpisujesz kod i potwierdzasz passkey. Tokeny (tymczasowe klucze sesji) trafiają do niego.

Microsoft opisał taką kampanię, aktywną od sierpnia 2024 r., przypisywaną grupie Storm-2372, z fałszywymi zaproszeniami na spotkania Teams. Domena jest prawdziwa, więc kontrola przeglądarki nie pomoże. Prosta zasada: **nigdy nie wpisuj kodu, który przysłał ci ktoś inny**. Inne przynęty są w przewodniku o phishingu.

### Odzyskiwanie konta i pomoc techniczna

Konto jest warte tyle, ile najsłabszy sposób jego odzyskania. Jeśli „nie mam już passkey” prowadzi do SMS-a, kto przejmie twój numer wymianą karty SIM, wejdzie tą drogą. Jeśli prowadzi do e-maila, atakuje się ten e-mail. W firmie dzwoni się do pomocy technicznej, udając kolegę, który zmienił telefon.

W teście przejdź każde „nie mogę się zalogować” i zapisz, jakiego dowodu żąda. Klasyczne przypadki są w materiale „atak na reset hasła”.

### Dodanie passkey atakującego

Kto ma otwartą sesję, próbuje zarejestrować **własnego** passkey. Od tej chwili zmiana hasła go nie wyrzuca. Do sprawdzenia: czy strona żąda nowej weryfikacji przed dodaniem? Czy wysyła ostrzeżenie? Czy pokazuje go na liście z datą i nazwą?

### Kod QR i bliskość

Logowanie kodem QR sprawdza przez Bluetooth, czy telefon i komputer są blisko siebie, więc kod QR wysłany e-mailem z daleka nie wystarczy. Błąd CVE-2024-9956 pozwalał stronie otwartej na telefonie zainicjować to żądanie jednym dotknięciem, jeśli urządzenie atakującego było w zasięgu Bluetooth. Chrome, Safari i Firefox na telefony to załatały. Inne oszustwa z kodami QR są w przewodniku o quishingu.

## Testowanie passkey z wirtualnym uwierzytelniaczem

Nie potrzebujesz odcisków palców ani kluczy USB. Chrome ma **wirtualny uwierzytelniacz**, czyli udawane urządzenie, które tworzy i podpisuje testowe passkey. Używaj go tylko na swoich stronach albo na stronach objętych pisemnym zleceniem.

### W przeglądarce, przez DevTools

1. Otwórz narzędzia dla programistów, menu **More tools**, potem **WebAuthn**.
2. Zaznacz **Enable virtual authenticator environment**.
3. Dodaj uwierzytelniacz: protokół `ctap2`, transport `internal`, z kluczami rezydentnymi i weryfikacją użytkownika.
4. Zarejestruj passkey na stronie. Pojawi się w tabeli, z licznikiem podpisów.

Stamtąd możesz też wyeksportować poświadczenie i je usunąć, by przetestować ścieżkę „zgubiłem urządzenie”.

### Sprawdzenie, o co naprawdę prosi strona

Wklej to w konsoli przed logowaniem. Wypisze opcje, o które prosi strona, i bity odpowiedzi:

```javascript
// Owija oryginalną funkcję i zapisuje żądanie oraz odpowiedź
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP** ma wartość 1, jeśli ktoś był obecny. **UV** ma wartość 1, jeśli sprawdzono odcisk palca lub PIN. **BE** i **BS** mówią, czy passkey może być zsynchronizowany i czy jest.
- Przy uwierzytelniaczu bez weryfikacji użytkownika w naszym teście `preferred` odpowiedział `UP: 1 | UV: 0`, a `required` został odrzucony przez przeglądarkę.
- Jeśli strona przedstawia passkey jako dwuskładnikowe logowanie, ale akceptuje UV równe 0, masz problem: wystarczy posiadanie urządzenia.

Ten sam test pokazuje ryzyko rozszerzeń: kilka linii kodu wewnątrz strony widzi każde żądanie i może je zmienić.

### Testowanie fałszywej strony lokalnie

Ten skrypt tworzy passkey na stronie testowej, a potem prosi o niego ze strony o innej nazwie. Potrzebujesz:

- **Node.js** i **Python 3**;
- **Google Chrome**: skrypt szuka go w `/usr/bin/google-chrome`, zmień ścieżkę, jeśli twój jest gdzie indziej;
- **zwykłego użytkownika**: nie uruchamiaj go jako root.

Przygotuj pusty katalog:

```bash
# Instaluje bibliotekę, która steruje Chrome
npm install playwright-core
# Serwuje bieżący katalog na porcie 8000, tylko na tym komputerze
python3 -m http.server 8000 --bind 127.0.0.1
```

Zapisz kod w `passkey-lab.js` i uruchom z innego terminala poleceniem `node passkey-lab.js`. Nazwy kończące się na `.localhost` wskazują na twój komputer.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Włącza wirtualny uwierzytelniacz: bez prawdziwego odcisku palca, bez klucza fizycznego
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // Prosi przeglądarkę o podpis dla podanej domeny
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Prawdziwa strona: tworzy passkey, najpierw ML-DSA-44, a P-384 jako zapas
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // Fałszywa strona: najpierw prosi o passkey prawdziwej strony, potem o taki dla własnej nazwy
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Oto wynik z Chrome 158 i playwright-core 1.66.1. Wyzwanie zmienia się przy każdym uruchomieniu:

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Prawdziwa strona**: podpis zawiera `origin`, adres wpisany przez przeglądarkę.
- **Fałszywa strona, która prosi o prawdziwą nazwę**: natychmiastowe odrzucenie, jeszcze zanim szuka klucza.
- **Fałszywa strona, która prosi o własną nazwę**: żaden passkey nie pasuje.

Błąd wspomina też o `.well-known/webauthn`. To plik, w którym firma upoważnia inne swoje domeny do korzystania z tego samego passkey. W teście odczytaj go na celu: zapomniana lub wygasła domena na tej liście **niweczy ochronę**.

### Co musi sprawdzić serwer

Przeglądarka wykonuje połowę pracy. Drugą połowę robi serwer i tam są błędy. Powtórz żądanie logowania w Burp i zmieniaj po jednym elemencie naraz:

| Próba | Poprawna odpowiedź | Jeśli ją przyjmie |
| --- | --- | --- |
| Wysłanie tej samej odpowiedzi dwa razy | Odrzucenie, wyzwanie już użyte | Wejdziesz, powtarzając zarejestrowane żądanie |
| Użycie wyzwania z innej sesji | Odrzucenie | Wyzwanie nie jest związane z tym, kto się loguje |
| Odpowiedź uzyskana z innego źródła | Odrzucenie | Znika obrona przed phishingiem |
| Brak weryfikacji użytkownika | Odrzucenie, jeśli jest wymagana | Drugiego składnika nie ma |
| Identyfikator passkey innego konta | Odrzucenie | Możliwy dostęp do złego konta |
| Dodanie passkey ze starą sesją | Nowa weryfikacja | Skradzione cookie staje się stałym dostępem |
| Użycie właśnie usuniętego passkey | Odrzucenie | Usunięcie jest tylko graficzne |

Zmiana `origin` w tekście łamie podpis, więc odrzucenie w tym przypadku nie mówi, które sprawdzenie zadziałało. Żeby naprawdę sprawdzić pochodzenie, potrzebna jest odpowiedź podpisana na innym adresie, w laboratorium.

## Passkey a P-256: co się zmieni w 2027

Wiele dzisiejszych passkey używa podpisu na krzywej eliptycznej o nazwie **P-256** (w kodzie ES256, numer -7). 30 grudnia 2026 r. NIST, amerykańska instytucja ds. standardów, umieścił ją wśród algorytmów **do wycofania**, razem z Ed25519. Zaleca szybką migrację i nie będzie jej już przyjmował po 31 grudnia 2027 r., z wyjątkiem weryfikacji już istniejących podpisów. Te daty dotyczą tych, którzy muszą stosować amerykańskie standardy; dla wszystkich innych są mocną wskazówką, nie blokadą. [Tabela NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) dopuszcza jeszcze P-256 w podwójnym podpisie, obok zatwierdzonego algorytmu. Nowe terminy wynikają z postępu komputerów kwantowych i najnowszych badań nad kryptografią.

**Jeśli używasz passkey**, po prostu kontynuuj: nadal są dużo lepsze niż hasło. Algorytm wybiera się przy tworzeniu, więc stary passkey się nie aktualizuje. Gdy strona proponuje utworzenie nowego, przyjmij, sprawdź logowanie i dopiero potem usuń poprzedni.

**Jeśli prowadzisz stronę**:

1. Zapisuj algorytm każdego zapisanego passkey, używając `getPublicKeyAlgorithm()`.
2. Na pierwszym miejscu ustaw ML-DSA, podpis odporny na komputery kwantowe (-48, -49, -50), potem ES384 (-35).
3. Usuń P-256 i Ed25519 z nowych rejestracji, gdy użytkownicy mają sprawdzoną alternatywę. OWASP podaje 30 czerwca 2027 r.
4. Zarejestruj zastępczy passkey, zanim odwołasz stary.

Uwaga na zgodność: są klucze fizyczne, które znają tylko ES256, i z listą bez tej wartości się nie zarejestrują. W naszym teście wirtualny uwierzytelniacz Chrome 158 zaakceptował ML-DSA-44, a ES384 odrzucił, gdy występował sam.

## Jak zauważyć, że ktoś omija passkey

Przydatne nie są błędy podpisu. Przydatne są zmiany przyzwyczajeń:

- konto, które zawsze używa passkey, loguje się hasłem i SMS-em;
- **nowy passkey** dodany tuż po logowaniu z nietypowego miejsca albo urządzenia;
- logowanie kodem urządzenia przez kogoś, kto nie używa telewizorów, terminali ani sal konferencyjnych;
- ta sama sesja używana w dwóch sieciach lub dwóch przeglądarkach;
- odzyskiwanie konta, po którym następuje usunięcie istniejących passkey;
- licznik podpisów, który się cofa: może to wskazywać na kopię, ale przy zsynchronizowanych passkey zdarza się też bez ataku.

## Jak chronić konto z passkey

### Dla ciebie

1. **Utwórz dwa passkey** w różnych miejscach dla poczty, banku i menedżera haseł.
2. **Wyłącz słabe metody**, które strona pozwala wyłączyć, zaczynając od SMS-ów. Passkey dodany obok słabego hasła nie usuwa tego hasła.
3. **Zabezpiecz konto, które synchronizuje** (Apple, Google, Microsoft albo menedżer) i użyj długiego kodu blokady.
4. **Jeśli passkey się nie pojawia, zatrzymaj się.** Sprawdź adres, zanim wybierzesz hasło, bo może to być fałszywa strona.
5. **Trzymaj mało rozszerzeń** i nie wpisuj kodów, które dostałeś od innych.
6. **Co jakiś czas sprawdzaj listę** passkey i otwartych sesji.

### Dla strony lub firmy

- **Żadnego cichego powrotu**: jeśli passkey zawiedzie, nie proponuj sam słabszej metody.
- **W Microsoft Entra ID** wymuś przez dostęp warunkowy siłę uwierzytelniania „Phishing-resistant MFA” dla administratorów i danych wrażliwych. Wtedy sztuczka z nieobsługiwaną przeglądarką trafi na blokadę.
- **Zablokuj przepływ kodu urządzenia**: w warunkach polityki otwórz **Authentication Flows**, wybierz **Device code flow**, a potem **Block access**. Zacznij w trybie samego raportowania, by zobaczyć, kto go używa.
- **Żądaj nowej weryfikacji** przed dodaniem lub usunięciem passkey i powiadamiaj użytkownika przez już znany kanał.
- **Skracaj sesje** i unieważniaj otwarte po odzyskiwaniu. W Chrome Device Bound Session Credentials wiążą sesję z kluczem urządzenia, więc skopiowane cookie szybko wygasa.
- **Używaj utrzymywanej biblioteki** do WebAuthn i wąskiego RP ID: przejęta subdomena w obrębie tej nazwy może prosić o te same passkey.

## Najczęstsze pytania o passkey

### Czy passkey jest bezpieczny?

Tak, dla prawie wszystkich jest bezpieczniejszy niż hasło z kodem SMS, bo nie da się go przekazać fałszywej stronie. Nie chroni przed zainfekowanym urządzeniem, skradzioną sesją ani słabym odzyskiwaniem konta.

### Czy passkey zastępuje weryfikację dwuetapową?

Często tak. Łączy coś, co masz, czyli urządzenie, z czymś, kim jesteś albo co wiesz, czyli odciskiem palca lub PIN-em. Google pomija drugi krok, gdy logujesz się passkey. Na stronach, które oferują go tylko jako drugi składnik, hasło zostaje.

### Czy mogę udostępnić passkey?

W Apple tak, przez grupy udostępnionych haseł w aplikacji Hasła. Kto jest w grupie, wchodzi na twoje konto, więc dotyczy to tylko zaufanych osób. Jeśli zmienisz zdanie, usuń go z grupy i utwórz nowy passkey.

### Dlaczego strona nie proponuje passkey albo mówi, że żadnego nie ma?

Komunikat „brak dostępnego passkey” oznacza, że **to urządzenie** nie znajduje go dla tej strony. Sprawdź po kolei:

1. **Konto**: czy telefon używa tego samego konta Google lub Apple, w którym go utworzyłeś?
2. **Menedżer**: może być w innym menedżerze haseł, który trzeba włączyć do autouzupełniania.
3. **Blokada ekranu i incognito**: pierwsza ma być włączona, drugie wyłączone.
4. **Bluetooth**: musi być włączony na obu urządzeniach, jeśli logujesz się kodem QR.
5. **System i przeglądarka**: zaktualizuj je. Google wymaga co najmniej Android 9 lub iOS 16.

Jeśli go nie znajdziesz, zaloguj się innym sposobem i utwórz nowy. Jeśli natomiast wcześniej się pojawiał, a teraz nie, **sprawdź adres**: może to być fałszywa strona.

### Jakie są wady passkey?

- **Zależysz od menedżera**: zsynchronizowane passkey idą za kontem Apple lub Google. Jeśli je stracisz, stracisz też je.
- **Kto odblokuje urządzenie, wchodzi**: kto zna PIN telefonu, może używać twoich passkey. Nie twórz ich na urządzeniu współdzielonym.
- **Każda usługa działa po swojemu**: na Amazonie, na przykład, możesz mieć tylko jeden passkey na menedżer, a hasło dalej działa.

### Czy passkey jest obowiązkowy? Ile kosztuje?

Nie musisz nic kupować, jeśli telefon albo komputer go obsługuje: wystarczy blokada ekranu. Klucz fizyczny jest opcjonalny i kupuje się go osobno. Zwykle to wybór: jeśli go nie ustawisz, zostajesz przy haśle i drugim składniku, i nadal jesteś narażony na phishing. Niektóre usługi jednak zaczynają go wymagać.

### Czy passkey można ukraść z komputera?

Złośliwy program działający z twoimi uprawnieniami to poważny problem także dla passkey: może poczekać na odblokowanie albo użyć otwartej sesji. Klucze przechowywane w chipie lub kluczu fizycznym są dużo trudniejsze do skopiowania. Po infekcji wyczyść komputer, zamknij wszystkie sesje i utwórz passkey na nowo.

## Źródła

- [Microsoft: tworzenie i zapisywanie passkey](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: przyspieszone przejście na nowe algorytmy](https://csrc.nist.gov/projects/crypto-transitions/timelines)
