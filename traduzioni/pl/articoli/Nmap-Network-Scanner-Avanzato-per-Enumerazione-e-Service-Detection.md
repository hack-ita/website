---
title: "Nmap: czym jest, komendy i jak skanować wszystkie porty"
description: "Nmap krok po kroku: pobieranie na Windows, Linux i macOS, gotowe komendy, skanowanie wszystkich portów, skrypty NSE oraz jak wykryć, że ktoś Cię skanuje."
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - Port Scanning
  - Nmap
  - Network Enumeration
  - NSE
  - Network Reconnaissance
slug: nmap
keyword: nmap
ai_label: translated
---
**Nmap to darmowy program, który mówi Ci, jakie komputery są w sieci i jakie porty mają otwarte.** Tutaj go zainstalujesz, uruchomisz pierwsze skanowanie i znajdziesz gotowe komendy do skopiowania. Potem zobaczysz pełną ścieżkę w teście penetracyjnym, najbardziej przydatne skrypty i ślady, jakie zostawia skanowanie.

## Do czego służy Nmap?

Nmap służy do mapowania sieci. Pełna nazwa to **Network Mapper**: to darmowy program open source, który wysyła pakiety do komputera i patrzy, jak ten odpowiada. Z tych odpowiedzi dowiadujesz się czterech rzeczy:

- które maszyny są włączone;
- które **porty** są otwarte, czyli które usługi przyjmują połączenia;
- jaki program odpowiada na każdym porcie i często jaką ma wersję;
- jaki system operacyjny prawdopodobnie stoi za tym wszystkim.

Atakujący używa go, żeby wybrać, przez co wejść. Obrońca używa go, żeby sprawdzić, co zostawił otwarte. Komenda jest ta sama, zmienia się tylko to, kto dał zgodę.

## Nmap download: Windows, Linux, macOS i Android

| System | Jak zainstalować |
| --- | --- |
| Windows | Pobierz plik `setup.exe` ze strony **nmap.org**. W środku znajdziesz też Zenmap i Npcap |
| Kali Linux | Jest już zainstalowany |
| Ubuntu i Debian | `sudo apt install nmap` |
| macOS | Pakiet `.dmg` ze strony nmap.org |
| Android | W aplikacji Termux: `pkg install nmap`. Bez roota część skanowań nie działa |

Na Linuksie zaktualizuj listę pakietów, zainstaluj Nmap i sprawdź wersję:

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

Na Windowsie uruchom instalator pobrany z nmap.org, a potem otwórz Wiersz polecenia lub PowerShell. Komendy Nmapa z tego poradnika są takie same, tylko bez `sudo`. Zaawansowane skanowania wymagają okna uruchomionego jako administrator.

### Zenmap i Nmap online

**Zenmap** to oficjalny interfejs graficzny: wybierasz profil, wpisujesz adres i widzisz komendę, którą program wykonuje. Dobry początek.

**Nmap online** to strony, które uruchamiają skanowanie na swoich serwerach. Nadają się, żeby zobaczyć otwarte porty swojego publicznego adresu. Nie widzą Twojej sieci wewnętrznej, a znają zarówno cel, jak i wynik, więc nie używaj ich na systemach klienta.

## Jak użyć Nmap?

Wystarczy jedna komenda z adresem celu. W przykładach celem jest `192.168.56.20`, maszyna laboratoryjna. Zacznij od tego:

```bash
nmap 192.168.56.20
```

Bez dodatkowych opcji Nmap sprawdza 1000 najczęściej używanych portów TCP. Jeśli nie wiesz, jakie maszyny są w sieci, najpierw poszukaj tych włączonych:

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` znajduje urządzenia bez sprawdzania portów. Druga komenda zapisuje tylko aktywne adresy, trzecia skanuje wszystkie. W sieci lokalnej Nmap używa ARP, który działa także wtedy, gdy ping jest zablokowany.

## Komendy Nmap: tabela, którą warto mieć pod ręką

| Opcja | Co robi | Kiedy się przydaje |
| --- | --- | --- |
| `-p 22,80` | Sprawdza tylko te porty | Wiesz już, czego szukasz |
| `-p-` | Sprawdza wszystkie 65535 portów TCP | Zawsze w poważnym teście |
| `-F` | Tylko 100 najczęstszych portów | Spieszysz się |
| `-sS` | Skanowanie SYN, szybkie; wymaga `sudo` | Domyślny wybór jako root |
| `-sT` | Pełne połączenie, bez specjalnych uprawnień | Nie jesteś rootem albo idziesz przez proxy |
| `-sU` | Porty UDP | DNS, SNMP, TFTP |
| `-sV` | Program i wersja | Port otwarty, nie wiesz, kto odpowiada |
| `-sC` | Podstawowe skrypty | Pierwsze informacje bez większego ryzyka |
| `-O` | System operacyjny | Musisz ustalić, czy to Windows, Linux czy coś innego |
| `-A` | `-O`, `-sV`, `-sC` i traceroute razem | Laboratorium: bardzo hałaśliwe |
| `-Pn` | Pomija sprawdzenie „czy jest włączony?” | Ping jest zablokowany |
| `-n` | Nie szuka nazw DNS | Chcesz działać szybciej |
| `-T4` | Przyspiesza | Stabilna sieć |
| `--open` | Pokazuje tylko otwarte porty | Za dużo wyników |
| `--reason` | Mówi, dlaczego port ma dany stan | Wynik budzi wątpliwości |
| `-oA scan` | Zapisuje w trzech formatach | Zawsze |

## Jak skanować porty za pomocą Nmap?

Podajesz porty albo zakres, a Nmap sprawdza tylko je. Oto najczęstsze przypadki: jeden port, kilka portów, zakres i wszystkie.

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

Żeby znaleźć ten sam port w całej sieci, na przykład SSH:

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Open, closed i filtered: co oznaczają

| Stan | Co się stało |
| --- | --- |
| `open` | Program przyjął połączenie |
| `closed` | Maszyna odpowiada, ale nie ma tam żadnego programu |
| `filtered` | Brak odpowiedzi: zwykle stoi za tym firewall |
| `open / filtered` | Nmap nie potrafi rozróżnić. Często zdarza się przy UDP |
| `unfiltered` | Port da się osiągnąć, ale to skanowanie nie mówi, czy jest otwarty |

Z `--reason` zobaczysz dowód. W tym laboratoryjnym skanowaniu port 8888 był zablokowany celowo przez firewall:

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

Nazwa w kolumnie **SERVICE** bez `-sV` to tylko nazwa zwyczajowo przypisana do tego portu: tutaj `sun-answerbook` nie ma nic do rzeczy.

### SYN scan i connect scan: różnica

![W skanowaniu SYN połączenie nigdy nie zostaje dokończone](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwgQ2VsJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNZTjogbW9nxJkgc2nEmSBwb8WCxIVjennEhz8mcXVvdDssICZxdW90OzIgJmd0OyAxIHwgU1lOIEFDSzogcG9ydCBvdHdhcnR5JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJTVDogZGFqIHNwb2vDs2omcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzIwIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjE0NiIgeTE9Ijc1IiB4Mj0iMTQ2IiB5Mj0iMzA4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQxNCIgeTE9Ijc1IiB4Mj0iNDE0IiB5Mj0iMzA4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTM3LjgwMiIgeT0iODkiIHdpZHRoPSIyODQuMzk1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTWU46IG1vZ8SZIHNpxJkgcG/FgsSFY3p5xIc/PC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIxMzgiIHgyPSI0MTAiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE0OC45NzMiIHk9IjE2MiIgd2lkdGg9IjI2Mi4wNTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFNZTiBBQ0s6IHBvcnQgb3R3YXJ0eTwvdGV4dD4KICA8bGluZSB4MT0iNDE0IiB5MT0iMjExIiB4Mj0iMTUwIiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxODMuODM0IiB5PSIyMzUiIHdpZHRoPSIxOTIuMzMyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSU1Q6IGRhaiBzcG9rw7NqPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIyODQiIHgyPSI0MTAiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTQ2IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5ObWFwPC90ZXh0PgogIDxyZWN0IHg9IjI4OCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQxNCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Q2VsPC90ZXh0Pgo8L3N2Zz4K)

`-sS` zatrzymuje się w połowie: jest szybszy, a wiele programów nie zapisuje takiego połączenia. `-sT` dokańcza je, więc łatwiej trafia do logów. W obu przypadkach firewall albo IDS widzi pakiety: „stealth” to nazwa, a nie gwarancja.

## Pełne skanowanie w teście penetracyjnym

Skanowanie od razu wszystkiego, ze skryptami i wersjami, jest wolne. Lepiej zrobić to w dwóch etapach: najpierw znajdź wszystkie porty TCP, potem dokładniej zbadaj tylko te otwarte.

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

Druga linia zapisuje otwarte porty do zmiennej. Oto fragment wyniku z maszyny testowej:

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          pyftpdlib 2.2.0
80/tcp  open  http         SimpleHTTPServer 0.6 (Python 3.13.18)
|_http-title: Directory listing for /
445/tcp open  microsoft-ds
| smb2-security-mode:
|   2:0:2:
|_    Message signing enabled but not required
```

Czytamy to tak: serwer WWW wyświetla listę plików z katalogu, więc warto go otworzyć. W SMB podpisywanie nie jest wymagane, więc ta maszyna może być celem dla NTLM relay.

> `--min-rate 1000` nadaje się do laboratorium. W wolnej sieci może gubić porty: jeśli wynik wygląda dziwnie, powtórz bez niego.

### Skanowanie UDP z Nmapem

Wielu zatrzymuje się na TCP i przegapia SNMP, DNS i TFTP. UDP jest wolny, bo otwarte porty często nie odpowiadają. Zacznij od przydatnych portów:

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

Dodanie `-sV` pomaga ustalić, czy wątpliwy port jest naprawdę otwarty.

## Skrypty Nmap (NSE) dla każdej usługi

Skrypty, nazywane **NSE**, zadają usłudze konkretne pytania: czy FTP przyjmuje anonimowych użytkowników, jakie pliki są na stronie, jaka domena Windows stoi za tym wszystkim. Oto mapa od portu do następnego kroku:

| Port | Komenda | Dalej |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | Port 21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/pl/artykuly/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | Port 25 |
| 80 i 443 web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffuf i [Burp Suite](/pl/artykuly/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMB i NetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | Port 1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | Zamontuj udostępniony katalog |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | Port 3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [Port 3389](/pl/artykuly/rdp/) |

Jeszcze trzy przydatne sprawdzenia: transfer strefy DNS, słabe szyfry TLS i informacje SNMP.

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

Żeby znaleźć skrypt i przeczytać, co robi, zanim go użyjesz:

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Szukanie podatności z Nmapem

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` sprawdza stare problemy SMB, w tym MS17-010, czyli ten z EternalBlue. Kategoria `vuln` naprawdę próbuje wykorzystać niektóre słabości i może zawiesić niestabilną usługę: na produkcji ustal to wcześniej.

`vulners` natomiast porównuje wersję z internetowym archiwum CVE. Uważaj na fałszywe alarmy: wiele dystrybucji łata błąd bez zmiany numeru wersji. Pamiętaj też, że skrypt wysyła nazwy i wersje programów do zewnętrznej usługi.

### Znajdowanie kontrolerów domeny

W sieci Windows szukaj maszyn z tymi portami otwartymi razem: Kerberos, LDAP, SMB i Global Catalog.

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### Nmap przez tunel

Jeśli dostaniesz się do sieci wewnętrznej tylko przez maszynę, którą już przejąłeś, użyj proxychains. Potrzebny jest `-sT`, bo proxy przenosi pełne połączenia, a nie ręcznie składane pakiety. Ping nie przechodzi, więc dodaj `-Pn`:

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## Firewall i IDS: co naprawdę działa

Zanim spróbujesz sztuczek, sprawdź, czy filtr w ogóle istnieje. ACK scan nie szuka otwartych portów: pokazuje, które porty firewall przepuszcza.

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| Technika | Komenda | Na ile pomaga |
| --- | --- | --- |
| Spowolnienie | `nmap -T2 --max-rate 10 192.168.56.20` | Najbardziej przydatne: zostaje poniżej progów wielu alarmów |
| Port źródłowy | `sudo nmap --source-port 53 192.168.56.20` | Tylko przy źle skonfigurowanych firewallach |
| Fragmentacja | `sudo nmap -f 192.168.56.20` | Niewiele: nowoczesne firewalle składają pakiety |
| Przynęty | `sudo nmap -D RND:5 192.168.56.20` | Myli logi, ale Twój adres jest na liście |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | Ukrywa Twój IP, ale potrzebna jest maszyna pośrednia o cechach, które dziś są rzadkie |

Jest też szczegół, który zdradza prawie każdego: skrypty webowe przedstawiają się nazwą Nmap. W laboratorium pojedyncze skanowanie z `-sV`, `http-title` i `http-enum` zostawiło w logu serwera **2212 podpisanych żądań**. Nazwę zmienia się tak:

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

Liczba żądań się jednak nie zmienia i nadal rzuca się w oczy.

## Zapisywanie wyników i porównywanie

Nmap sam nic nie zapisuje. Z `-oA` dostajesz trzy pliki: tekstowy, XML i wersję wygodną dla `grep`.

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` wznawia przerwane skanowanie. `xsltproc` zamienia XML na stronę, którą otworzysz w przeglądarce. `ndiff` porównuje dwa skanowania i pokazuje, co się zmieniło: to najprostszy sposób, żeby zauważyć nowy port.

### myNmap: cała ścieżka jedną komendą

Z myślą o CTF-ach i laboratoriach napisaliśmy **myNmap**, skrypt open source, który po kolei uruchamia pełne skanowanie, wersje, skrypty, system operacyjny i UDP. Silnikiem dalej jest Nmap.

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Jak zauważyć skanowanie Nmapem

Oto co widzi ktoś po drugiej stronie:

- **W firewallu**: jeden adres, który w krótkim czasie dotyka dziesiątek portów albo maszyn.
- **Na serwerze www**: seria błędów 404 i napis `Nmap Scripting Engine`.
- **W Wiresharku**: mnóstwo pakietów SYN bez dokończonego połączenia.

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

Jak się bronić:

- **Wyłącz to, czego nie potrzebujesz.** Zamkniętego portu nie da się zaatakować.
- **Postaw firewall**, który blokuje wszystko i otwiera tylko to, co konieczne, także między sieciami wewnętrznymi.
- **Skanuj własne maszyny** raz w tygodniu i porównuj wyniki z `ndiff`.
- **Nie ufaj zmienionemu portowi**: przeniesienie SSH na inny port zmniejsza szum, ale `-p-` i tak go znajdzie.

## Czy Nmap jest legalny?

Sam program tak. Możesz go używać na swoich maszynach, w laboratoriach i tam, gdzie masz pisemną zgodę. Skanowanie cudzych systemów bez zgody to śliski grunt: przepisy różnią się w zależności od kraju, dostawca może Cię zablokować, a jeśli po skanowaniu wejdziesz do systemu, to już bez wątpienia przestępstwo.

Autorzy Nmapa też zalecają, żeby zawsze mieć pisemną zgodę. Do bezpiecznych prób jest **scanme.nmap.org**, maszyna, którą projekt udostępnia do kilku skanów testowych.

## Częste błędy

| Problem | Prawdopodobna przyczyna | Rozwiązanie |
| --- | --- | --- |
| `Host seems down` | Ping jest zablokowany | Dodaj `-Pn` |
| Wszystkie porty `filtered` | Firewall albo rozłączony VPN | Sprawdź sieć, potem spróbuj `--reason` |
| Skanowanie nigdy się nie kończy | `-p-` ze skryptami i wersjami naraz | Podziel na dwa etapy |
| Brakuje usługi, o której wiesz, że tam jest | Jest na wysokim porcie albo na UDP | `-p-`, potem `-sU` |
| Błąd uprawnień | `-sS`, `-sU` i `-O` wymagają uprawnień | Użyj `sudo`, albo `-sT` |

## Najczęstsze pytania

**Czy Nmap jest zagrożeniem dla bezpieczeństwa?** Sam program nie. Może za to sprawiać kłopoty starym i przemysłowym urządzeniom, które czasem zawieszają się nawet przy prostym skanowaniu.

**Nmap czy Masscan?** Masscan jest szybszy w ogromnych sieciach, Nmap jest dokładniejszy i rozpoznaje usługi. Często używa się ich jeden po drugim.

**Jak długo trwa skanowanie?** Od kilku sekund do godzin: zależy od liczby portów, maszyn i firewalla. Naciśnij Enter w trakcie skanowania, żeby zobaczyć, na jakim jest etapie.

**Czy Nmap zastępuje skaner podatności?** Nie. Znajduje usługi i kilka znanych błędów; do pełnej kontroli potrzebny jest dedykowany program.

## Źródła

- [Nmap Reference Guide: wszystkie opcje](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide: stany portów, wykrywanie hostów i techniki](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap: pobieranie i Zenmap](https://nmap.org/download.html)
