---
title: "Nessus: co to jest, jak działa i jak zainstalować za darmo"
description: "Nessus w praktyce: jak pobrać i zainstalować go na Kali i Windows, limity wersji darmowej, skanowanie z poświadczeniami, raporty i potwierdzanie podatności."
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - easy
tags:
  - Nessus
  - Vulnerability Scanning
  - Tenable
  - Nessus Essentials
  - Vulnerability Assessment
slug: nessus
keyword: nessus
ai_label: translated
---
**Nessus to program Tenable, który szuka znanych podatności na komputerach, serwerach i urządzeniach sieciowych.** Darmowa wersja, Nessus Essentials, obejmuje dziś 5 adresów IP. Tu go zainstalujesz, wykonasz pierwszy skan i nauczysz się, które wyniki mają znaczenie, jak je potwierdzić i jak zapobiec temu, żeby ktoś ukradł konto używane do skanowania.

## Co to jest Nessus?

Nessus to **vulnerability scanner** (program wyszukujący znane podatności) stworzony przez **Tenable**. Łączy się z maszynami, które wskażesz, rozpoznaje porty, usługi i wersje i porównuje je z tysiącami gotowych sprawdzeń, zwanych **pluginami**. Na końcu dostajesz listę uporządkowaną według wagi, z opisem i poprawką.

Kto broni systemów, używa go, żeby wiedzieć, co zaktualizować najpierw. Kto robi vulnerability assessment albo penetration test, używa go, żeby nic nie przeoczyć w dużej sieci. Nessus znajduje podatności, ale ich nie wykorzystuje: wejście do systemu to już Twoja sprawa.

## Jak działa skanowanie Nessusem

![Od skanowania Nessusem do końcowej kontroli](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCBNYXN6eW5hIHwgVHkmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgU3p1a2Egb3R3YXJ0eWNoIHBvcnTDs3cgaSB1c8WCdWcmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgT2Rwb3dpYWRhIG5hendhbWkgaSB3ZXJzamFtaSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTcHJhd2R6YSBwbHVnaW55IHBhc3VqxIVjZSBkbyB0eWNoIHVzxYJ1ZyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBSYXBvcnQgdXBvcnrEhWRrb3dhbnkgd2VkxYJ1ZyB3YWdpJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFBvdHdpZXJkemFzeiBwb2RhdG5vxZvEhyByxJljem5pZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1NTgiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjU0NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNDguMjc2NSIgeT0iODkiIHdpZHRoPSIyODQuNzgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTenVrYSBvdHdhcnR5Y2ggcG9ydMOzdyBpPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+dXPFgnVnPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYxIiB4Mj0iMjc2IiB5Mj0iMTYxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2Ny4zNDM5IiB5PSIxODUiIHdpZHRoPSIyNDYuNjQ2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gT2Rwb3dpYWRhIG5hendhbWkgaTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPndlcnNqYW1pPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTciIHgyPSIxMDUuMzMzIiB5Mj0iMjU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI0MC43NjUxIiB5PSIyODEiIHdpZHRoPSIyOTkuODAzIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU3ByYXdkemEgcGx1Z2lueSBwYXN1asSFY2U8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzI2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kbyB0eWNoIHVzxYJ1ZzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjM1MyIgeDI9IjI3NiIgeTI9IjM1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iODYuNTcwOCIgeT0iMzc3IiB3aWR0aD0iMzg2Ljg1OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUmFwb3J0IHVwb3J6xIVka293YW55IHdlZMWCdWcgd2FnaTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQyNiIgeDI9IjQ1NC42NjciIHkyPSI0MjYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzMy4xMDYiIHk9IjQ1MCIgd2lkdGg9IjI3Mi40NTQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDcyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQb3R3aWVyZHphc3ogcG9kYXRub8WbxIc8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDk1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5yxJljem5pZTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjUyMiIgeDI9IjI4NCIgeTI9IjUyMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+TmVzc3VzPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYXN6eW5hPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHk8L3RleHQ+Cjwvc3ZnPgo=)

Pluginy są napisane w **NASL**, języku Nessusa. Każdy wynik podaje ich numer: zapisz go, bo przyda się do wyszukania oficjalnego opisu i do powtórzenia tylko tego jednego sprawdzenia.

## Nessus cena: czy Essentials jest darmowy?

Tak, **Nessus Essentials jest darmowy**, ale obejmuje dziś tylko **5 adresów IP**. Wiele poradników podaje jeszcze 16, ale to dawny limit. Jego pluginy docierają z 30-dniowym opóźnieniem, więc nowo ogłoszonych podatności nie zobaczy.

| Wersja | Adresy IP | Cena | Dla kogo |
| --- | --- | --- | --- |
| Essentials | 5 | Za darmo | Nauka i sieć domowa |
| Essentials Plus | 20 | 199 dolarów rocznie, za darmo dla zweryfikowanych studentów i wykładowców | Laboratorium, pluginy w czasie rzeczywistym |
| Professional | Bez limitu | 4790 dolarów rocznie | Konsultanci i penetration testerzy |
| Expert | Bez limitu | Na stronie Tenable | Osoby sprawdzające też strony, chmurę i wystawione domeny |

Te 5 adresów liczy się łącznie, a nie przy każdym skanie. Adres przestaje być liczony, jeśli nie skanujesz go przez 90 dni. Skany, które tylko wyszukują włączone hosty, nie zużywają licencji: użyj ich, żeby wybrać te pięć adresów, które się liczą.

## Nessus download: gdzie pobrać

Pobieraj Nessusa wyłącznie z oficjalnej strony `tenable.com/downloads/nessus`. Właściwy pakiet zależy od systemu:

| System | Plik do wyboru |
| --- | --- |
| Kali, Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat, Rocky, AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

Omijaj kopie z crackiem i strony obiecujące Nessus Professional za darmo: to program działający z uprawnieniami administratora i znający wszystkie Twoje podatności.

## Jak zainstalować Nessusa na Kali Linux, Debianie i Ubuntu

Przykłady używają wersji 10.12.7: zmień numer na ten, który pobrałeś. Najpierw porównaj sumę SHA256 z tą podaną na stronie pobierania.

```bash
# Zainstaluj pobrany pakiet
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Uruchom Nessus i sprawdź, czy działa
sudo systemctl start nessusd
systemctl status nessusd

# Uruchamiaj go też przy każdym włączeniu
sudo systemctl enable nessusd
```

1. Otwórz `localhost:8834` w przeglądarce, z https na początku. **8834** to domyślny port Nessusa.
2. Zaakceptuj ostrzeżenie o certyfikacie: został utworzony przez sam program.
3. Wybierz Nessus Essentials i zarejestruj się, żeby dostać na e-mail **kod aktywacyjny**.
4. Utwórz użytkownika i hasło, a potem poczekaj, aż pluginy skończą się przygotowywać. Do tego czasu nie uruchomisz skanów.

Jeśli chcesz wpisać kod z terminala albo sprawdzić licencję:

```bash
# Kod aktywacyjny i stan licencji
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### Nessus na Windows i macOS

Uruchom instalator, zaakceptuj licencję i zostaw proponowany folder. Na koniec otworzy się przeglądarka ze stroną Nessusa. W Windows usługa nazywa się **Tenable Nessus**: jeśli strona nie odpowiada, uruchom ją ponownie w Usługach.

### Nessus w Dockerze

Oficjalny obraz jest przeznaczony dla Nessus Professional albo dla skanera podłączonego do innych platform Tenable:

```bash
# Oficjalny obraz dla Dockera
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

Kontener nie przechowuje danych: jeśli go wymienisz, stracisz skany i ustawienia. Do nauki wygodniej jest zwykła instalacja.

## Jak używać Nessusa: pierwszy skan

1. **Znajdź włączone hosty.** Kliknij **New Scan** i wybierz **Host Discovery**, potem wpisz sieć, na przykład `192.168.56.0/24`.
2. **Wybierz cele.** Otwórz wynik i zaznacz adresy, które Cię interesują.
3. **Utwórz właściwy skan.** Wybierz **Basic Network Scan** i wpisz te adresy.
4. **Sprawdź porty.** W Discovery możesz przejść z popularnych portów na wszystkie.
5. **Uruchom i czytaj.** Naciśnij **Launch** i otwórz zakładkę Vulnerabilities.

Domyślnie Nessus sprawdza około 4790 popularnych portów TCP. Skanowanie portów UDP jest wyłączone: jeśli szukasz SNMP albo DNS, włącz je. Przed startem możesz też rzucić okiem na sieć za pomocą [Nmap](/pl/artykuly/nmap/).

### Który szablon skanu wybrać

| Szablon | Kiedy go użyć |
| --- | --- |
| Host Discovery | Sprawdzenie, które hosty są włączone |
| Basic Network Scan | Pierwszy przegląd dowolnej maszyny |
| Advanced Scan | Gdy sam ustalasz porty, szybkość i pluginy |
| Advanced Dynamic Scan | Szukanie konkretnej podatności, filtrowanie po CVE |
| Credential Validation | Sprawdzenie poświadczeń przed długim skanem |
| Credentialed Patch Audit | Lista brakujących aktualizacji |
| Active Directory Starter Scan | Szukanie Kerberoastingu, pustych haseł i niebezpiecznych delegacji |

Dla świeżo ogłoszonej podatności utwórz **Advanced Dynamic Scan** i filtruj po numerze CVE: sprawdzasz całą sieć pod kątem tego jednego problemu.

## Skanowanie z poświadczeniami: dlaczego znajduje znacznie więcej

Bez poświadczeń Nessus widzi to, co widzi obcy: porty i wersje. Z kontem wchodzi do maszyny i czyta aktualizacje, które są faktycznie zainstalowane. Znajduje więcej i myli się rzadziej.

| Skan | Co widzi | Kiedy jest potrzebny |
| --- | --- | --- |
| Bez poświadczeń | Usługi dostępne z sieci | Gdy chcesz wiedzieć, co widzi atakujący |
| Z poświadczeniami | Aktualizacje, programy i konfiguracje | Gdy chcesz wiedzieć, co poprawić |

Przy zleceniu wewnętrznym rób oba skany: różnica pokazuje, co jest wystawione od razu, a co pomaga komuś, kto już wszedł.

### Linux: dostęp kluczem SSH

Utwórz użytkownika tylko dla Nessusa, z zablokowanym hasłem, który loguje się kluczem. Powtórz drugą część na każdym serwerze:

```bash
# Klucze przeznaczone dla Nessusa
ssh-keygen -t ed25519 -f nessus_key

# Na serwerze Linux do sprawdzenia
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

W Nessusie otwórz **Credentials**, wybierz **SSH** i wgraj klucz prywatny `nessus_key`. Pełne kontrole wymagają uprawnień roota: nadajesz je za pomocą `sudo`, wybranego jako metoda podniesienia uprawnień. Jeśli nie znasz dobrze kluczy, zacznij od przewodnika o [SSH](/pl/artykuly/ssh/).

### Windows: co musi być otwarte

- Konto administratora maszyny, najlepiej domenowe i używane tylko do skanów.
- Porty **139** i **445** dostępne dla Nessusa.
- Usługa **Rejestr zdalny** włączona: Nessus może ją sam uruchomić podczas skanu.

Jeśli konto jest lokalne, Windows odbiera uprawnienia administratora tym, którzy logują się przez sieć. Tenable zaleca ten klucz rejestru:

```bash
:: Tylko dla kont lokalnych, nie domenowych
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: Po zakończeniu pracy przywróć wszystko do poprzedniego stanu
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

Dopóki jest włączony, pomaga jednak atakującemu: z ukradzionym hashem może używać kont lokalnych przez SMB. Wyłącz go zaraz po skończeniu pracy albo użyj konta domenowego.

### Jak sprawdzić, czy poświadczenia zadziałały

To najczęstszy błąd: skan się kończy, raport wygląda czysto, ale Nessus nigdy nie wszedł do maszyny. Szukaj tych pluginów wśród wyników:

| Plugin | Co Ci mówi |
| --- | --- |
| 19506 | Podsumowanie skanu: sprawdzone porty i czy kontrole z poświadczeniami zostały wykonane |
| 141118 | Poświadczenia są poprawne |
| 110095 | Logowanie udane, bez problemów z uprawnieniami |
| 104410 | Logowanie nieudane |
| 117887 | Odczytano aktualizacje systemu |

## Czytanie wyników i odrzucanie fałszywych alarmów

Nie zaczynaj od liczby czerwonych wierszy. Cztery pytania porządkują prawie wszystko:

- **Czy istnieje publiczny exploit?** Raport podaje to przy każdej podatności.
- **Jak prawdopodobne jest jej użycie?** Spójrz na **VPR**, ocenę Tenable, która uwzględnia prawdziwe ataki, oraz na CVSS, który mierzy tylko wagę.
- **Skąd można to osiągnąć?** Usługa w internecie jest ważniejsza niż wewnętrzna.
- **Co stoi na tej maszynie?** Kontroler domeny waży więcej niż drukarka.

Fałszywy alarm często pochodzi z wersji odczytanej z banera: dystrybucja Linuksa załatała podatność bez zmiany numeru. Przeczytaj **Plugin Output**, czyli zebrany dowód, i dopiero potem potwierdzaj. Jeśli chcesz ukryć błędny wynik, użyj **Plugin Rules**: zmieniają tylko raport, a kontrola i tak jest wykonywana.

## Od raportu Nessus do celów penetration testu

W menu **Export** wybierz format `.nessus`: to plik XML ze wszystkimi szczegółami. Ten skrypt zostawia tylko podatności wysokie i krytyczne i stawia na górze te z publicznym exploitem:

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = wysoka, 4 = krytyczna
        if int(item.get("severity")) < 3:
            continue
        rows.append([
            item.findtext("exploit_available", "false"),
            item.findtext("vpr_score", ""),
            host.get("name"),
            item.get("port"),
            item.get("pluginID"),
            item.get("pluginName"),
        ])

# Najpierw podatności z publicznym exploitem
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# Utwórz tabelę uporządkowaną według raportu
python3 report.py scan.nessus > findings.csv
```

Zapisz go jako `report.py`. Jeśli plik `.nessus` pochodzi od kogoś innego, traktuj go jako niezaufany, bo otwierasz cudzy plik XML.

### Potwierdzanie podatności ręcznie

W końcowym raporcie wpisuj tylko to, co potwierdziłeś. Kilka częstych wyników sprawdzisz w kilka sekund:

```bash
# Potwierdź podatności SMB
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# Potwierdź słabe szyfry
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Wynik Nessus | Co umożliwia |
| --- | --- |
| MS17-010 (plugin 97833) | Uruchamianie poleceń w Windows bez znajomości poświadczeń (podatność EternalBlue) |
| SMB Signing not required (57608) | Przekierowanie cudzego uwierzytelnienia na tę maszynę, czyli NTLM relay |
| SWEET32 (42873) | Słabe szyfrowanie: trudne do wykorzystania, zwykle na końcu listy |

Drugi jest oznaczony tylko jako średni, a w sieci Windows często otwiera drogę do uprawnień administratora. Sam kolor nie wystarcza: liczy się to, co możesz połączyć. Pełne omówienie znajdziesz w przewodniku o SMB.

### Przenoszenie wyników do Metasploita

```bash
# Zaimportuj raport do Metasploita
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

Po `msfconsole` polecenia wpisuje się w Metasploicie, z aktywną bazą danych. `vulns` wyświetla zaimportowane podatności, a `services -p 445 -R` ustawia hosty, na których ten port jest otwarty, jako cele następnego modułu.

## Nessus jako cel: kradzież poświadczeń skanu

Nessus wchodzi do wszystkich maszyn z potężnym kontem. Dla atakującego to prezent, a drogi są dwie.

**Przejęta maszyna czeka na skan.** Jeśli Nessus loguje się przez SSH hasłem, serwer kontrolowany przez atakującego może je zapisać. W Windows może przechwycić próbę logowania, tak jak robi to Responder. To samo konto potem otwiera wszystkie pozostałe.

**Serwer Nessus.** Przechowuje poświadczenia, raporty i listę niepoprawionych podatności. Słabe hasło na porcie 8834 jest warte tyle co mapa sieci.

| Ryzyko | Obrona |
| --- | --- |
| Hasło SSH zapisane przez przejęty serwer | Klucze SSH chronione frazą, nigdy hasło |
| Konto Windows użyte także gdzie indziej | Dedykowane konto, aktywne tylko podczas skanu, z Kerberos zamiast NTLM |
| Jedno konto do wszystkiego | Osobne konta dla serwerów, komputerów i kontrolerów domeny |
| Interfejs dostępny dla wszystkich | Nasłuch tylko lokalnie i dostęp przez tunel SSH |
| Raporty kopiowane do folderów współdzielonych | Pliki szyfrowane i dostęp tylko dla osób naprawiających |

```bash
# Nessus odpowiada tylko lokalnie
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# Z komputera otwórz tunel do serwera
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

Dwa ostatnie kroki zostawiają stronę dostępną tylko z serwera: otwierasz ją z komputera przez tunel, pod adresem `localhost:8834`.

### Wykrywanie skanu Nessusa w swojej sieci

Skan robi hałas: jeden adres sprawdza tysiące portów na wielu maszynach i zostawia serie prób logowania. Zapisuj adres i godziny swojego skanera. Jeśli zobaczysz to samo zachowanie z innego adresu albo poza godzinami, traktuj to jak atak.

## Czym jest agent Nessus?

**Agent Nessus** (dziś Tenable Agent) to niewielki program instalowany na komputerze, który ma być sprawdzony. Wykonuje kontrole od środka i wysyła wyniki do menedżera, gdy wraca sieć.

| Sytuacja | Czego użyć |
| --- | --- |
| Laptopy często poza siecią | Nessus Agent |
| Serwery zawsze włączone, z dostępnym kontem | Skan z poświadczeniami |
| Routery, drukarki, kamery | Skan sieciowy: tam agenta się nie instaluje |
| Zobaczyć to, co widzi atakujący z zewnątrz | Skan bez poświadczeń |

Agent nie działa sam: łączy się z **Nessus Manager** albo z Tenable Vulnerability Management, czyli nie z Nessus Essentials. Klucz połączenia pobierasz z menedżera:

```bash
# Połącz agenta z menedżerem
sudo /opt/nessus_agent/sbin/nessuscli agent link --key=LINKING_KEY --host=manager.example.com --port=8834
# Sprawdź, czy jest połączony
sudo /opt/nessus_agent/sbin/nessuscli agent status
```

W Windows to samo polecenie znajduje się w `C:\Program Files\Tenable\Nessus Agent\nessuscli.exe`. Trzymaj klucz w tajemnicy, jak hasło.

## Nessus, Nmap, OpenVAS czy Nuclei?

| Narzędzie | W czym jest mocne | Ograniczenie |
| --- | --- | --- |
| Nessus | Dużo znanych podatności, kontrole z poświadczeniami, gotowy raport | 5 IP w wersji darmowej |
| Nmap | Porty, usługi i ukierunkowane testy | Nie jest pełnym archiwum podatności |
| OpenVAS (Greenbone) | Wolna alternatywa, powstała z kodu Nessusa 2 | Więcej pracy przy instalacji i utrzymaniu |
| Nuclei | Podatności webowe i świeże ekspozycje, bardzo szybki | Mało widzi wewnątrz systemu |

Do nauki wystarczą Nessus Essentials i Nmap. Dla strony dołóż Nuclei, a dla dużej sieci bez budżetu spróbuj OpenVAS. Nessus do 2005 roku był otwartym oprogramowaniem: OpenVAS rozwija się od tej wersji.

## Częste problemy z Nessusem

| Problem | Rozwiązanie |
| --- | --- |
| Strona na porcie 8834 się nie otwiera | Sprawdź usługę `nessusd` i użyj `https`, nie `http` |
| Przycisk New Scan jest nieaktywny | Pluginy wciąż się przygotowują: poczekaj |
| Włączone hosty oznaczone jako wyłączone | Wyłącz **Ping the remote host** w Host Discovery |
| Osiągnięto limit hostów | Przeskanowano już 5 adresów: poczekaj 90 dni albo zmień licencję |
| Skan Linuksa bardzo wolny | Prompt `PS1` użytkownika musi mieć co najmniej cztery znaki |

Zapomniałeś hasła? Zmień je z terminala, bez ponownej instalacji:

```bash
# Znajdź swojego użytkownika i zmień hasło
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessus sam aktualizuje pluginy codziennie. Żeby zrobić to od razu:

```bash
# Aktualizuj tylko pluginy
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Najczęstsze pytania o Nessusa

### Jaka jest różnica między Nessusem a Tenable?

Tenable to firma, Nessus to jej skaner. Tenable Vulnerability Management to natomiast platforma w chmurze, która zbiera wyniki z wielu skanerów.

### Czy Nessus może zablokować serwer?

To rzadkość, ale może się zdarzyć przy starych lub przemysłowych urządzeniach. Zostaw włączone bezpieczne kontrole, nie zwiększaj szybkości i uzgodnij termin.

### Czy Nessus działa bez internetu?

Tak, z Professional i Expert, które mają rejestrację offline. Nessus Essentials jej nie obsługuje.

### Czy mogę skanować dowolny adres?

Nie. Tylko maszyny, które są Twoje albo należą do osób, które zezwoliły Ci na to na piśmie: skan bez zgody może zablokować usługę i sprowadzić na Ciebie kłopoty prawne.

### Co znaczy nazwa Nessus?

To imię centaura zabitego przez Heraklesa w mitologii greckiej.

## Źródła

- [Tenable Nessus: wersje, limity, modele skanowania](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Instalacja Tenable Nessus: Linux, Windows, Docker, offline](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus: tworzenie skanu, discovery, pluginy, waga](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
