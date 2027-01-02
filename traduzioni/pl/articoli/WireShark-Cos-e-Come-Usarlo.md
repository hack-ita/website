---
title: "Wireshark: co to jest, download, filtry i jak używać"
description: "Wireshark krok po kroku: download, pierwsze przechwytywanie, filtry po IP, porcie i protokole. Hasła w jawnym tekście, hashe NTLM, HTTPS i sygnały ataku."
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
slug: wireshark
keyword: wireshark
ai_label: translated
---
**Wireshark to darmowy program, który pokazuje wszystko, co przechodzi przez twoją sieć, pakiet po pakiecie.** Tu go zainstalujesz, zrobisz pierwsze przechwytywanie i nauczysz się filtrów, które naprawdę się przydają. Potem zobaczysz, jak użyć go w teście penetracyjnym do znajdowania haseł, plików i hashy oraz jak rozpoznać trwający atak.

## Co to jest Wireshark i do czego służy?

Wireshark służy do podglądania ruchu w sieci. To **sniffer**, czyli program, który rejestruje pakiety przechodzące przez kartę sieciową i pokazuje je w czytelnej postaci, jeden po drugim. Jest darmowy, open source i nie ma żadnej okrojonej wersji. Kiedyś nazywał się Ethereal.

Używa się go do trzech rzeczy:

- **Zrozumienia awarii**: widzisz, który pakiet ginie i kto nie odpowiada.
- **Ataku w autoryzowanym teście**: znajdujesz hasła w jawnym tekście, hashe i pliki przesyłane przez sieć.
- **Obrony**: rozpoznajesz skanowania, ARP spoofing i malware, który melduje się na zewnętrznym serwerze.

Hakerzy korzystają z niego głównie w tym drugim celu: w sieci, do której już się dostali, podsłuchują ruch i zbierają dane logowania po cichu.

Jedno, czego Wireshark nie zrobi: sam z siebie nigdzie się nie włamie. Czyta wyłącznie to, co dociera do twojej karty sieciowej.

## Wireshark download: Windows, Mac, Linux i Portable

Pobierz go tylko z oficjalnej strony **wireshark.org**. Aktualna stabilna wersja to 5.0.1.

| System | Co pobrać |
| --- | --- |
| Windows | Windows x64 Installer albo Arm64, jeśli masz procesor ARM |
| Mac | macOS Universal Disk Image |
| Linux | Pakiet dla twojej dystrybucji |
| Pendrive | Windows x64 PortableApps |

Podczas instalacji w Windows zaznacz też **Npcap**: to komponent, który przechwytuje pakiety. Bez niego otworzysz zapisane już pliki, ale nie nagrasz ruchu na żywo.

### Instalacja Wiresharka na Ubuntu, Debianie i Kali Linux

Na Kali zwykle jest już zainstalowany. Na Ubuntu i Debianie wystarczą te polecenia:

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

Drugie polecenie pyta, czy także zwykli użytkownicy mogą przechwytywać ruch: odpowiedz **Tak**. Trzecie dodaje cię do odpowiedniej grupy. Potem wyloguj się i zaloguj ponownie, bo inaczej nie zobaczysz interfejsów.

### Wireshark Portable, Android, iPhone i online

| Czego szukasz | Jak to zrobić |
| --- | --- |
| Wireshark Portable | To wersja PortableApps dla Windows. Do przechwytywania na żywo i tak potrzebny jest Npcap |
| Wireshark na Androida | Oficjalnej aplikacji nie ma. PCAPdroid przechwytuje ruch telefonu bez roota i zapisuje plik, który otworzysz na komputerze |
| Wireshark na iPhone | Potrzebny jest Mac: podłączasz telefon kablem USB i tworzysz interfejs `rvi0` za pomocą `rvictl` |
| Wireshark online | Są strony, które analizują wgrany plik. Z prawdziwym ruchem unikaj ich: w takim pliku mogą być hasła |

Na Macu, z podłączonym iPhonem:

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

Nie ufaj plikom APK nazwanym „Wireshark”: nie pochodzą od projektu.

## Wireshark tutorial: jak zrobić pierwsze przechwytywanie

1. Otwórz Wireshark i kliknij dwukrotnie interfejs, na którym widać ruch: Wi-Fi, `eth0` albo `tun0`, jeśli używasz VPN-u z laboratorium.
2. Otwórz stronę albo uruchom polecenie, które chcesz zobaczyć.
3. Kliknij czerwony kwadrat, żeby zatrzymać przechwytywanie.
4. Wpisz u góry filtr, na przykład `dns`, i naciśnij Enter.
5. Zapisz przez **File**, **Save As**: dostaniesz plik `.pcapng`, który otworzysz, kiedy zechcesz.

Okno ma trzy części. Na górze jest lista pakietów. Pod nią widzisz wybrany pakiet rozbity na warstwy: Ethernet, IP, TCP, aplikacja. Na dole są surowe bajty.

Zanim zaczniesz czytać pojedyncze pakiety, zerknij na całość w menu **Statistics**:

- **Protocol Hierarchy** pokazuje, jakie protokoły występują w ruchu. Jeśli widzisz FTP albo Telnet, zacznij od nich.
- **Conversations** pokazuje, kto z kim rozmawia i ile danych przesyła.
- **Endpoints** wylicza wszystkie zauważone maszyny.

## Czy Wireshark widzi cały ruch w sieci?

Nie, widzi tylko ruch, który dociera do twojej karty. Switch kieruje do każdego portu wyłącznie pakiety przeznaczone dla danej maszyny. Z dowolnego komputera widzisz więc swój ruch plus komunikaty wysyłane do wszystkich, jak ARP i LLMNR. **Tryb promiscuous**, który przyjmuje także pakiety adresowane do innych, nie wystarcza: te pakiety po prostu nie docierają.

Żeby zobaczyć resztę, masz trzy drogi:

| Sposób | Kiedy go używasz |
| --- | --- |
| Port mirroring na switchu | Zarządzasz siecią: switch kopiuje ruch na jeden port |
| Przechwytywanie na właściwej maszynie | Masz już dostęp do serwera albo komputera, który cię interesuje |
| ARP spoofing | W autoryzowanym teście: przekonujesz ofiarę, że routerem jesteś ty |

![Z ARP spoofingiem ruch przechodzi najpierw przez ciebie](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtPZmlhcmEgfCBUeSB6IFdpcmVzaGFya2llbSB8IFJvdXRlciZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBQb2RhamVzeiBzacSZIHphIHJvdXRlciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBXeXN5xYJhIGNpIHN3w7NqIHJ1Y2gmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgUHJ6ZWthenVqZXN6IGdvIGRhbGVqJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IE9kcG93aWVkxbogc2Vyd2VyYSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBPZGRhamVzeiBqxIUgb2ZpZXJ6ZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNjIuMzM2MyIgeT0iMTE0IiB3aWR0aD0iMjU2LjY2MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFBvZGFqZXN6IHNpxJkgemEgcm91dGVyPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIxNjMiIHgyPSIxMDUuMzMzIiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3MS43NzM3IiB5PSIxODciIHdpZHRoPSIyMzcuNzg2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gV3lzecWCYSBjaSBzd8OzaiBydWNoPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjM2IiB4Mj0iMjc2IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDMuODkyIiB5PSIyNjAiIHdpZHRoPSIyNTAuODgzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUHJ6ZWthenVqZXN6IGdvIGRhbGVqPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzMDkiIHgyPSI0NTQuNjY3IiB5Mj0iMzA5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTIuMTc0IiB5PSIzMzMiIHdpZHRoPSIyMzQuMzE5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gT2Rwb3dpZWTFuiBzZXJ3ZXJhPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzgyIiB4Mj0iMjg0IiB5Mj0iMzgyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3OC41MTQ3IiB5PSI0MDYiIHdpZHRoPSIyMjQuMzA0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gT2RkYWplc3ogasSFIG9maWVyemU8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1NSIgeDI9IjEwNS4zMzMiIHkyPSI0NTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5PZmlhcmE8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR5IHo8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5XaXJlc2hhcmtpZW08L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Um91dGVyPC90ZXh0Pgo8L3N2Zz4K)

Pierwsze polecenie sprawia, że pakiety przechodzą dalej do routera, więc ofiara nie zostaje bez sieci. Drugie uruchamia oszustwo: tu `192.168.56.20` to ofiara, a `192.168.56.1` to router.

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

Pozostałe techniki opisuje przewodnik po sniffingu sieciowym.

## Filtry Wireshark: przechwytywanie i wyświetlanie

Wireshark ma dwa rodzaje filtrów, zapisywane na dwa różne sposoby. Najczęstszy błąd to ich pomylenie.

| Typ | Kiedy działa | Przykład |
| --- | --- | --- |
| Filtr przechwytywania | Przed zapisem: to, co wykluczysz, nie trafi do pliku | `host 192.168.56.20 and port 80` |
| Filtr wyświetlania | Po zapisie: ukrywa pakiety, ale zostają w pliku | `ip.addr == 192.168.56.20 && tcp.port == 80` |

W razie wątpliwości przechwytuj wszystko i filtruj potem. Filtr przechwytywania przydaje się, gdy sieć jest bardzo obciążona albo gdy chcesz pominąć własną sesję [SSH](/pl/artykuly/ssh/) za pomocą `not port 22`.

### Filtrowanie po adresie IP

| Co chcesz zobaczyć | Filtr |
| --- | --- |
| Cały ruch jednego IP | `ip.addr == 192.168.56.20` |
| Tylko źródłowy IP | `ip.src == 192.168.56.20` |
| Tylko docelowy IP | `ip.dst == 192.168.56.20` |
| Całą podsieć | `ip.addr == 192.168.56.0/24` |
| Rozmowę między dwiema maszynami | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Filtrowanie po porcie i protokole

| Co chcesz zobaczyć | Filtr |
| --- | --- |
| Jeden port TCP | `tcp.port == 443` |
| Port źródłowy | `tcp.srcport == 443` |
| Port docelowy | `tcp.dstport == 80` |
| Jeden port UDP | `udp.port == 53` |
| Kilka portów naraz | `tcp.port in {80, 443, 8080}` |
| Jeden protokół | `http`, `dns`, `dhcp`, `arp`, `icmp`, `tls`, `quic` |

Jeśli szukasz HTTPS, filtr nazywa się `tls`. Część stron używa jednak HTTP/3, który działa na UDP: dopisz `quic`, inaczej go nie zobaczysz.

### Filtrowanie po adresie MAC, tekście oraz z AND, OR, NOT

| Co chcesz zobaczyć | Filtr |
| --- | --- |
| Jeden adres MAC | `eth.addr == 02:00:00:00:00:01` |
| Producenta kart sieciowych | `eth.addr[0:3] == 02:00:00` |
| Jedno słowo w pakiecie | `frame contains "password"` |
| Słowo bez względu na wielkość liter | `frame matches "(?i)passw"` |
| Dwa warunki naraz (AND) | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| Jeden z dwóch (OR) | `tcp.port == 80 or tcp.port == 443` |
| Wszystko oprócz szumu (NOT) | `!(arp or dns)` |

Pierwsze trzy bajty MAC-a to **OUI** i mówią, kto wyprodukował kartę. Wireshark pokazuje już nazwę producenta; dla pojedynczego adresu jest narzędzie OUI Lookup na wireshark.org. MAC da się podrobić, więc traktuj go jako wskazówkę.

> **Uważaj na `!=`**: od wersji 3.6 `ip.addr != 192.168.56.20` naprawdę wyklucza ten adres. W starych poradnikach przeczytasz coś przeciwnego.

## Wireshark OUI Lookup: od adresu MAC do producenta

Narzędzie OUI Lookup na stronie Wiresharka podaje, kto wyprodukował kartę sieciową. Wystarczą ci pierwsze trzy bajty adresu MAC, czyli **OUI**.

1. Otwórz **wireshark.org/tools/oui-lookup.html**.
2. Wklej adres MAC albo jego pierwsze trzy bajty.
3. Odczytaj nazwę producenta.

W teście pozwala ustalić, z czym masz do czynienia: drukarką, kamerą czy maszyną wirtualną. Nowe telefony i komputery często używają losowego MAC-a w Wi-Fi, a wtedy producent się nie pojawi.

## Szukanie haseł w jawnym tekście w Wiresharku

Niektóre protokoły wysyłają login i hasło bez szyfrowania. Te filtry prowadzą cię prosto do właściwego pakietu:

| Protokół | Filtr | Co znajdziesz |
| --- | --- | --- |
| HTTP, formularz logowania | `http.request.method == "POST"` | Pola formularza |
| HTTP Basic | `http.authbasic` | Login i hasło już zdekodowane |
| Cookie | `http.cookie or http.set_cookie` | Sesja do ponownego użycia |
| FTP | `ftp.request.command in {"USER", "PASS"}` | Dane logowania |
| Telnet | `telnet` | Wszystko, co zostaje wpisane |
| POP3 | `pop.request.command == "PASS"` | Hasło do poczty |
| IMAP | `imap.request contains "LOGIN"` | Login i hasło |
| SMTP | `smtp.req.command == "AUTH"` | Dane logowania w Base64 |
| SNMP | `snmp.community` | Community string, która działa jak hasło |
| LDAP | `ldap.simple` | Hasło przy prostym bindzie |

Gdy znajdziesz pakiet, kliknij prawym przyciskiem, wybierz **Follow**, **TCP Stream**: Wireshark złoży całą rozmowę. To sesja FTP z laboratorium:

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

Przy dużym pliku lepiej użyć TSharka, czyli wersji terminalowej. Pierwsze polecenie wylicza znalezione dane logowania, drugie wyciąga formularze logowania:

```bash
tshark -r lab.pcapng -q -z credentials
tshark -r lab.pcapng -Y 'http.request.method == "POST"' -T fields -e urlencoded-form.key -e urlencoded-form.value
```

```text
Packet     Protocol         Username         Info
------     --------         --------         --------
4          HTTP basic auth  labuser
31         FTP              labuser          Username in packet: 28
```

Pierwsza kolumna to numer pakietu: otwórz go w Wiresharku i odczytaj hasło.

## Wyciąganie plików z przechwyconego ruchu

Jeśli plik przeszedł bez szyfrowania, Wireshark go złoży. Wejdź w **File**, **Export Objects** i wybierz HTTP, SMB, FTP-DATA albo TFTP. Z terminala:

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

Szukaj skryptów, konfiguracji i kopii zapasowych: często mają kolejne hasła. Filtr `smb2.filename` pokazuje nazwy plików otwartych na udziałach SMB. Wyciągnięty plik otwieraj na maszynie wirtualnej: może to być malware.

## Wyciąganie hasha NTLMv2 z Wiresharka

Gdy Windows uwierzytelnia się przez NTLM, hasło nie leci w jawnym tekście. Leci za to odpowiedź policzona z hasła, i tę odpowiedź można atakować offline. Potrzebne są dwa pakiety: wyzwanie serwera i odpowiedź klienta, które znajdziesz filtrem `ntlmssp.messagetype == 0x00000003`.

Te polecenia zbierają elementy i układają je w formacie [Hashcata](/pl/artykuly/hashcat/). Działają dla pliku z **jednym** uwierzytelnieniem; jeśli jest ich więcej, najpierw wydziel właściwą rozmowę.

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

W laboratorium, z TShark 4.2.2, uzyskany w ten sposób hash złamano Hashcatem i otrzymano hasło użyte w próbie. Jeśli hasło jest długie i losowe, nie uda się go odzyskać.

Dwa podobne filtry, przydatne w Active Directory:

- `kerberos.msg_type == 13 && kerberos.etype == 23` pokazuje bilety serwisowe z szyfrowaniem RC4, czyli te, których szuka się przy Kerberoastingu. Reszta jest w przewodniku po Kerberosie.
- `llmnr or nbns or mdns` pokazuje komputery, które pytają całą sieć o jakąś nazwę: tam Responder może odpowiedzieć zamiast prawdziwego serwera.

## Czy Wireshark widzi ruch HTTPS?

Widzi, z jakimi stronami się łączysz, ale nie same strony ani to, co piszesz. Nawet bez kluczy sporo się dowiesz:

| Filtr | Co pokazuje |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | Nazwę żądanej strony, jeśli nie ukrywa jej ECH |
| `tls.handshake.ja4` | Odcisk programu, który się łączy, przydatny do rozpoznania malware |
| `dns.qry.name contains "example"` | Nazwę wyszukiwaną chwilę wcześniej, jeśli DNS nie jest szyfrowany |

Żeby odczytać treść, potrzebne są klucze sesji. Firefox, Chrome i curl zapisują je do pliku, gdy ustawiona jest zmienna `SSLKEYLOGFILE`. Zamknij przeglądarkę, potem:

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. Uruchom przechwytywanie i odwiedź stronę z nowo otwartej przeglądarki.
2. Wejdź w **Edit**, **Preferences**, **Protocols**, **TLS**.
3. W polu **(Pre)-Master-Secret log filename** wybierz plik `keys.log`.
4. Filtruj przez `http or http2`: teraz widzisz żądania i odpowiedzi.

Działa na twojej przeglądarce albo na maszynie, którą kontrolujesz. Kluczy z innego komputera nie da się odgadnąć, przechwytując ruch. Usuń plik, gdy skończysz: kto go ma, odszyfruje wszystko.

## Czy Wireshark podsłuchuje Wi-Fi?

Tak, ale zwykle widzisz tylko własny ruch. Do podsłuchu innych potrzebna jest karta w **trybie monitor**, która odbiera wszystko, co leci na kanale. W Linuksie wiele kart to obsługuje, w Windows tylko nieliczne.

Sieć WPA2 i tak pozostaje zaszyfrowana. Wireshark ją odszyfruje tylko wtedy, gdy znasz hasło i przechwyciłeś cztery początkowe pakiety, czyli **handshake**, który znajdziesz filtrem `eapol`. Klucz wpisujesz w **Preferences**, **Protocols**, **IEEE 802.11**: hasło, dwukropek i nazwę sieci. Przy WPA3 samo hasło nie wystarcza, żeby czytać cudzy ruch.

Filtr `wlan.fc.type_subtype == 0x0c` pokazuje pakiety rozłączeń: jeśli jest ich bardzo dużo, ktoś może wyrzucać klientów z sieci.

## Przechwytywanie na zdalnym komputerze

W teście często masz shell na serwerze bez interfejsu graficznego. Przez SSH przechwytujesz ruch tam i oglądasz go w czasie rzeczywistym na swoim komputerze:

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22` jest ważne: bez niego przechwyciłbyś też połączenie, którym płyną przechwytywane dane. Jeśli chcesz zostawić przechwytywanie włączone na długo, `dumpcap` zachowa tylko ostatnie dziesięć plików po około 100 MB i nie zapcha dysku:

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Rozpoznawanie ataku za pomocą Wiresharka

Oto te same narzędzia z perspektywy obrońcy. Każdy filtr daje wskazówkę, którą trzeba potem sprawdzić.

| Podejrzenie | Filtr | Na co patrzeć |
| --- | --- | --- |
| Skanowanie portów | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Jeden IP do bardzo wielu portów |
| ARP spoofing | `arp.duplicate-address-detected` | Dwa adresy MAC dla jednego IP, często routera |
| DNS tunneling | `dns.qry.name.len > 50` | Długie, losowe nazwy pod jedną domeną |
| Malware, który się melduje | `tls.handshake.type == 1` | Połączenia z tą samą stroną w regularnych odstępach |
| Brute force na stronie | `http.response.code >= 400` | Seria błędów na stronie logowania |
| Problemy w sieci | `tcp.analysis.retransmission` | Pakiety wysłane ponownie: zwykle to awaria, a nie atak |

Przy malware otwórz **Statistics**, **I/O Graph**: co 60 sekund wyraźny skok rzuca się w oczy, na liście pakietów już nie. O tunelowaniu DNS więcej znajdziesz w przewodniku po DNS tunnelingu.

## Jak się bronić przed podsłuchem

- **Szyfruj wszystko**: HTTPS, SSH, SFTP i LDAPS zamiast HTTP, Telnetu, FTP i zwykłego LDAP.
- **Używaj SNMPv3** z szyfrowaniem zamiast SNMP v1 i v2c.
- **Włącz Dynamic ARP Inspection i DHCP Snooping** na switchach: blokują ARP spoofing.
- **Wyłącz LLMNR i NetBIOS** i wymuś podpisywanie SMB.
- **Używaj WPA3** w Wi-Fi, a w publicznych sieciach VPN-u.

Ktoś, kto tylko słucha, nie wysyła pakietów, więc prawie nie da się go wykryć. [Nmap](/pl/artykuly/nmap/) może spróbować ustalić, czy karta w tej samej sieci działa w trybie promiscuous, ale wynik to poszlaka, a nie dowód:

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Który jest lepszy, Wireshark czy tcpdump?

Żaden nie jest lepszy we wszystkim: wybierasz zależnie od zadania.

| Program | Używaj, gdy |
| --- | --- |
| Wireshark | Musisz zrozumieć i prześledzić rozmowę myszką |
| TShark | Chcesz tych samych filtrów w skrypcie |
| tcpdump | Jesteś na zdalnym serwerze i chcesz tylko zapisać ruch |
| dumpcap | Musisz przechwytywać godzinami przy małej ilości pamięci |

Najwygodniej połączyć je tak: zapisujesz ruch tcpdumpem na serwerze, a potem otwierasz plik w Wiresharku na swoim komputerze.

## Czy używanie Wiresharka jest legalne?

Tak, program jest legalny i możesz go używać w swojej sieci oraz na maszynach, którymi zarządzasz. Wszystko się zmienia, gdy przechwytujesz cudzą komunikację bez zgody: w Polsce **art. 267** kodeksu karnego karze także tego, kto posługuje się oprogramowaniem, by zdobyć informacje, do których nie jest uprawniony.

Dotyczy to także Wi-Fi w kawiarni czy hotelu: to, że sieć jest otwarta, nie daje ci prawa czytać ruchu klientów. W firmie potrzebne jest pisemne zlecenie, które określa, w jakich sieciach możesz przechwytywać ruch i jak długo przechowujesz pliki.

## Częste błędy

| Problem | Prawdopodobna przyczyna | Rozwiązanie |
| --- | --- | --- |
| Brak interfejsów w Windows | Brak Npcap | Zainstaluj Wireshark ponownie i zostaw zaznaczony Npcap |
| Brak interfejsów w Linuksie | Nie jesteś w grupie `wireshark` | Powtórz polecenia instalacji, potem wyloguj się i zaloguj ponownie |
| Czerwony pasek filtra | Wpisałeś filtr przechwytywania zamiast wyświetlania | Użyj `tcp.port == 80`, a nie `port 80` |
| Brak pakietów HTTP | Strona używa HTTPS | Filtruj przez `tls` albo `quic` |
| Widzisz tylko swój komputer | Po drodze jest switch | Port mirroring albo przechwytywanie na właściwej maszynie |

## Gdzie ćwiczyć

Zacznij od własnej sieci: przechwytuj podczas otwierania strony i szukaj zapytania DNS, handshake'u TCP i TLS. Potem przejdź do gotowych plików: strona **SampleCaptures** na wiki Wiresharka ma ich niemal do każdego protokołu, a **malware-traffic-analysis.net** udostępnia przykłady prawdziwych infekcji z zadaniami. Pliki z tej drugiej witryny mogą zawierać malware: używaj odizolowanej maszyny wirtualnej.

## Najczęstsze pytania

**Czy Wireshark jest darmowy?** Tak, także do użytku w firmie. Nie ma wersji płatnej z większą liczbą funkcji.

**Czy trudno się go nauczyć?** Podstawy nie są trudne: z pięcioma filtrami (`ip.addr`, `tcp.port`, `dns`, `http`, `tls`) rozwiążesz już wiele przypadków. Czas jest potrzebny na poznanie protokołów.

**Czy ChatGPT może przeanalizować zrzut ruchu z Wiresharka?** Może pomóc w czytaniu części wyeksportowanej jako tekst albo w napisaniu filtra, ale może pomylić nazwy pól: Wireshark zaznacza na czerwono źle napisany filtr. Nie wgrywaj prawdziwego ruchu, bo może zawierać hasła i dane osobowe.

**Czy ktoś może zauważyć, że używam Wiresharka?** Samo przechwytywanie nie zostawia śladów w sieci. Ślady zostawiają ARP spoofing oraz program zainstalowany na kontrolowanym komputerze firmowym.

## Źródła

- [Wireshark User Guide: instalacja, filtry przechwytywania i wyświetlania](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark: FAQ, download i wersja stabilna](https://www.wireshark.org/faq.html)
- [Wireshark Wiki: TLS i Wi-Fi, jak odszyfrować](https://wiki.wireshark.org/TLS)
