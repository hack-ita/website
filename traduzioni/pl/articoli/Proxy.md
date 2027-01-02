---
title: "Proxy: co to jest, jak je ustawić i jak używają go hakerzy"
description: Czym jest proxy, jak je ustawić na Windows, Androidzie i iPhonie oraz dlaczego z darmowych działało tylko 34,5%. Dalej SOCKS5 i pivoting, z przykładami.
image: /proxy.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - proxy
  - socks5
  - pivoting
  - tunneling
  - mitmproxy
slug: proxy
keyword: proxy
ai_label: translated
---
Zanim zaczniesz grzebać w ustawieniach, warto wiedzieć, że **proxy nie jest VPN-em**. Zwykle obsługuje jeden program, sam z siebie nie szyfruje ruchu, a ten, kto go prowadzi, widzi przynajmniej, które strony otwierasz. Tutaj znajdziesz, jak je ustawić, ile ryzykujesz z darmowymi i jak proxy wykorzystuje się w atakach: Burp, SOCKS, pivoting i kradzież sesji.

## Co to znaczy proxy?

Proxy to pośrednik: komputer, który stoi między tobą a Internetem, przyjmuje twoje żądanie, wysyła je do strony w twoim imieniu i odsyła odpowiedź. Strona widzi jego adres IP, nie twój. Po angielsku „proxy” znaczy „delegat”, czyli ktoś, kto działa za ciebie. Poza informatyką „proxy war” to wojna zastępcza, a w statystyce wskaźnik proxy zastępuje dane, które trudno zmierzyć.

![Żądanie przechodzące przez proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtUeSB8IFByb3h5IHwgU3Ryb25hJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IENoY8SZIHN0cm9uxJkmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgUHl0YSBvIG5pxIUgeiB3xYJhc255bSBhZHJlc2VtIElQJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IE9kcG93aWFkYSBwcm94eSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBQcnpla2F6dWplIGNpIHN0cm9uxJkmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDE2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjExMS42NDIiIHk9Ijg5IiB3aWR0aD0iMTU4LjA1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gQ2hjxJkgc3Ryb27EmTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEzOCIgeDI9IjI3NiIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQ2LjAxMSIgeT0iMTYyIiB3aWR0aD0iMjQ2LjY0NiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFB5dGEgbyBuacSFIHogd8WCYXNueW08L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5hZHJlc2VtIElQPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzQiIHgyPSI0NTQuNjY3IiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjUuODQ4IiB5PSIyNTgiIHdpZHRoPSIyMDYuOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBPZHBvd2lhZGEgcHJveHk8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMDciIHgyPSIyODQiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjcwLjYxODEiIHk9IjMzMSIgd2lkdGg9IjI0MC4wOTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBQcnpla2F6dWplIGNpIHN0cm9uxJk8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM4MCIgeDI9IjEwNS4zMzMiIHkyPSIzODAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlR5PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qcm94eTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlN0cm9uYTwvdGV4dD4KPC9zdmc+Cg==)

Używa się go z bardzo różnych powodów:

- **Firma i szkoła:** blokowanie stron, rejestrowanie przeglądania, kontrola pobieranych plików.
- **Lokalizacja:** zobaczenie strony tak, jak wygląda z innego kraju.
- **Szybkość:** trzymanie kopii często żądanych stron (cache).
- **Strony WWW:** stanie przed serwerami, rozdzielanie odwiedzin i obsługa HTTPS.
- **Testy bezpieczeństwa:** zatrzymanie żądania, jego zmiana i sprawdzenie, jak reaguje aplikacja.
- **Atak:** ukrycie, skąd się łączysz, albo wejście do sieci wewnętrznej przez komputer, który już jest przejęty.

### Co widzi ten, kto prowadzi proxy

| Ruch | Co widzi proxy |
| --- | --- |
| Strona w HTTP | Wszystko: strony, formularze, ciasteczka, hasła. Może też zmienić odpowiedź |
| Strona w HTTPS | Nazwę strony, godziny i ilość danych. Nie treść |
| HTTPS z własnym certyfikatem zainstalowanym na urządzeniu | Znowu wszystko, jak w pierwszym przypadku |

Ostatni wiersz jest najważniejszy. Jeśli usługa prosi cię o zainstalowanie **certyfikatu**, żeby skorzystać z jej proxy, dajesz jej możliwość otwarcia zaszyfrowanego ruchu. Na zarządzanym komputerze firmowym albo w laboratorium to normalne. W przypadku darmowej usługi już nie.

## Typy serwerów proxy

| Typ | Gdzie stoi | Do czego służy |
| --- | --- | --- |
| **Forward proxy** | Przed osobą, która przegląda | To klasyczne proxy: wychodzi do Internetu w imieniu użytkowników |
| **Reverse proxy** | Przed serwerami | Przyjmuje odwiedziny i kieruje je do serwerów za sobą |
| **Proxy przezroczyste** | W sieci | Przechwytuje ruch bez żadnej konfiguracji po twojej stronie |
| **Proxy webowe** | Na stronie | Wpisujesz adres na stronie, a serwis otwiera się w jej środku |
| **Proxy SOCKS5** | W programie lub na serwerze | Przenosi połączenia każdego rodzaju, nie tylko strony |
| **Proxy rezydencjalne** | W domach | Wychodzi z łącza zwykłego użytkownika, więc wygląda jak przypadkowy odwiedzający |
| **Proxy z datacenter** | Na wynajętym serwerze | Szybkie i tanie, ale jego adres łatwo rozpoznać |

Sprzedawcy mówią też o proxy „anonimowych” i „wysokiej anonimowości” (elite). Różnica leży w nagłówkach, czyli liniach, które towarzyszą żądaniu. Proxy może się zadeklarować nagłówkiem `Via` i wpisać twój adres do `X-Forwarded-For`. Anonimowe nie wpisuje twojego adresu, elitarne nie pisze nawet, że jest proxy. Mimo to i tak to ono zna ciebie.

### HTTP czy SOCKS5: co wybrać

**Proxy HTTP** rozumie sieć WWW. Dla strony HTTPS dostaje polecenie `CONNECT` i otwiera rurę do serwera. **Proxy SOCKS5** nie patrzy, co przenosi: nadaje się do przeglądarek, SSH, poczty i skanów. Żaden z nich nie szyfruje odcinka między tobą a proxy, jeśli nie robi tego już program, którego używasz.

Przy SOCKS5 jest szczegół, który zdradza wielu: **kto tłumaczy nazwę strony na adres**. Z `curl` widać to dobrze.

```bash
# Nazwa jest rozwiązywana przez twój komputer: kto prowadzi twój DNS, widzi ją
curl --socks5 127.0.0.1:1080 http://intranet.example/
# Nazwa jest rozwiązywana przez proxy: z twojego komputera nie wychodzi
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

W naszym teście z nieistniejącą nazwą pierwsze polecenie zatrzymało się od razu, bez dotykania proxy. Przy drugim błąd pojawił się na serwerze po drugiej stronie. W Firefoksie ten sam wybór to pole **Proxy DNS podczas używania SOCKS v5**.

## Proxy, VPN i Tor: różnice

| Pytanie | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| Co tędy przechodzi? | Zwykle jeden program | Całe urządzenie | Przeglądarka Tor albo skonfigurowane programy |
| Szyfruje odcinek do serwera? | Nie sam z siebie | Tak | Tak, warstwami |
| Kto wie, kim jesteś i dokąd idziesz? | Prowadzący proxy | Prowadzący VPN | Żaden pojedynczy węzeł |
| Szybkość | Wysoka, jeśli serwer jest dobry | Wysoka | Niska |
| Kiedy wybrać | Test, aplikacja, sieć firmowa | Publiczne Wi-Fi, dostęp do pracy | Anonimowość wobec strony |

Wybierz **proxy**, jeśli chcesz, żeby jeden program wychodził z innego adresu. Wybierz VPN, jeśli chcesz chronić cały ruch w sieci, której nie ufasz. Wybierz **Tor**, jeśli nikt, nawet ten, kto prowadzi usługę, nie powinien móc powiązać cię ze stroną: jak to działa, wyjaśniono w przewodniku po [dark web](/pl/artykuly/dark-web/).

Żadne z trzech nie ukryje cię, jeśli logujesz się na swoje konto. Ciasteczka, logowania i cechy przeglądarki rozpoznają cię nawet wtedy, gdy adres IP się zmienił.

## Darmowe proxy webowe: jak działają i jakie niosą ryzyko

**Proxy webowe** (proxy site, proxy online) to strona z polem: wpisujesz adres, a serwis otwiera się w jej środku. Nie instalujesz nic i do obejrzenia publicznej strony z innego kraju zwykle wystarcza. Ograniczenia pojawiają się szybko: filmy, które nie ruszają, logowania, które się nie udają, ciągłe kontrole „nie jestem robotem”.

Ryzyko wynika z tego, jak to działa: stronę pobiera i przepisuje **samo proxy**, a potem wysyła ją do ciebie. Może więc przeczytać także to, co wpisujesz w formularzach strony HTTPS, bo zaszyfrowane połączenie kończy się na jego serwerze.

Listy **free proxy** to coś innego: adresy i porty do wpisania w ustawieniach. Grupa badaczy testowała je codziennie przez 30 miesięcy. Z ponad 640 600 darmowych proxy zebranych z 11 list:

- tylko **34,5%** działało przynajmniej raz;
- **16 923** zmieniało zawartość stron;
- **42 206** wyglądało na działające na routerach MikroTik, czyli urządzeniach, o których udostępnianiu właściciel może nie wiedzieć.

**Jakie jest najlepsze darmowe proxy?** Takie, które sam prowadzisz, na przykład na własnym serwerze z `ssh -D`, albo darmowy plan dostawcy, który ma nazwę, siedzibę i jasną politykę prywatności. Nigdy anonimowy adres z listy. Jeśli naprawdę musisz z niego skorzystać, rób to bez logowania do jakiegokolwiek konta, tylko na stronach HTTPS, bez instalowania certyfikatów i programów. Jeśli przeglądarka ostrzega, że certyfikat jest nieważny, zamknij stronę.

### Proxy rezydencjalne: gdy wyjście to czyjś dom

**Proxy rezydencjalne** sprzedaje adresy domowych łączy. Niektórzy ludzie zgadzają się na to za kilka groszy. Wielu o tym nie wie: kod trafia do darmowych aplikacji, darmowych VPN albo pudełek TV, które są już zainfekowane w chwili zakupu.

W styczniu 2026 Google uderzyło w jedną z takich sieci, **IPIDEA**, i naliczyło ponad 600 aplikacji na Androida z jej kodem w środku. Dla kogoś, kto trafia do takiej sieci, szkoda jest realna: działania nieznajomego idą z jego adresu, a jego urządzenie staje się furtką do domowej sieci.

Uważaj na aplikacje, które płacą za „niewykorzystane pasmo”, i na pudełka obiecujące wszystkie serwisy streamingowe za darmo.

### Czy proxy otwiera zablokowane strony?

Czasem tak, jeśli blokada patrzy tylko na adres albo DNS. Często nie: platformy wideo, gry i serwisy streamingowe rozpoznają adresy proxy i je odrzucają. W sieci szkolnej albo firmowej obejście filtra może naruszać regulamin. A nielegalna treść pozostaje nielegalna, nawet oglądana przez proxy.

## Jak włączyć proxy?

Żeby włączyć proxy, potrzebujesz dwóch danych: **adresu** (albo nazwy) i **portu**, na przykład `proxy.example` i `8080`. Dostaniesz je od administratora sieci albo od usługi. Jeśli zamiast tego masz adres kończący się na `.pac`, to skrypt, który sam wybiera proxy: wpisz go w opcji automatycznej konfiguracji.

### Proxy w Windows

1. Otwórz **Ustawienia**, **Sieć i Internet**, **Proxy**.
2. W sekcji **Ręczna konfiguracja serwera proxy**, obok **Użyj serwera proxy**, wybierz **Konfiguruj**.
3. Włącz przełącznik, wpisz adres i port, potem **Zapisz**.
4. Jeśli są strony do otwierania bez proxy, wpisz je w wyjątkach, oddzielając średnikiem.

Połączenia VPN mają osobne ustawienie proxy, jak mówi [przewodnik Microsoftu](https://support.microsoft.com/pl-pl/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1). Z terminala sprawdzisz tak:

```powershell
# Proxy użytkownika: ProxyEnable na 0 oznacza wyłączony
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Adres i port wpisane w ustawieniach
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy programów używających WinHTTP to inne ustawienie
netsh winhttp show proxy
```

### Proxy na Androidzie

1. Otwórz **Ustawienia**, **Sieć i internet**, **Internet**.
2. Dotknij sieci Wi-Fi, do której jesteś podłączony: otworzą się **Szczegóły sieci**. Potem wybierz **Zmień**.
3. Otwórz **Opcje zaawansowane**, znajdź **Serwer proxy** i wybierz **Ręcznie**.
4. Wypełnij **Nazwa hosta serwera proxy** i **Numer portu serwera proxy**, potem zapisz.

To nazwy z czystego Androida: twoja marka mogła je zmienić, wtedy szukaj „proxy” w ustawieniach. Android sam ostrzega, że z proxy korzysta przeglądarka i że **inne aplikacje mogą je zignorować**.

### Proxy na iPhonie

1. Otwórz **Ustawienia**, **Wi-Fi**.
2. Dotknij **(i)** obok sieci, do której jesteś podłączony.
3. Przewiń do pozycji konfiguracji proxy i przełącz na tryb ręczny.
4. Wpisz serwer i port, potem zapisz.

Tu też działa to tylko dla tej sieci. Przy danych komórkowych proxy nie jest używane.

### Proxy w przeglądarce i na Macu

**Chrome** zwykle korzysta z proxy systemu. **Firefox** może mieć własne: w ustawieniach, w panelu **Ogólne**, znajdź część o sieci i wybierz **Ręczna konfiguracja serwerów proxy**. To wygodne w testach, bo reszta komputera dalej wychodzi normalnie.

Na **Macu** otwórz **Ustawienia systemowe**, **Sieć**, wybierz usługę, potem **Szczegóły** i **Proxy**.

Chrome przyjmuje też proxy przy starcie, przydatne dla osobnego profilu:

```bash
# Osobny profil, który wychodzi przez lokalne proxy SOCKS5
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Proxy z terminala w Linuksie

```bash
# Tylko dla jednego polecenia
curl -x http://proxy.example:8080 http://example.com/
# Wszystkie programy w tym oknie, które czytają te zmienne
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Adresy, do których dotrzesz bez proxy
export no_proxy=localhost,127.0.0.1
# Wyłącza wszystko
unset http_proxy https_proxy no_proxy
```

Jeśli `curl` wydaje się ignorować proxy, które mu podałeś, sprawdź `no_proxy`: w naszym teście adres z tej listy szedł bezpośrednio, mimo proxy wpisanego w poleceniu. `curl --noproxy ''` kasuje listę.

### Jak wyłączyć proxy i kiedy się martwić

Wróć do tego samego ekranu i wyłącz przełącznik albo wybierz **Brak** na Androidzie. Na iPhonie wyłącz proxy w tej samej pozycji, w której je włączyłeś; w Firefoksie wybierz **Bez serwera proxy**. Jeśli przeglądarka mówi, że nie może połączyć się z serwerem proxy, zwykle w ustawieniach został stary adres.

Jeśli w domu znajdziesz proxy, **którego nie ustawiałeś**, potraktuj to poważnie. Niektóre złośliwe programy ustawiają proxy, żeby ruch z przeglądarki przechodził przez ich własne oprogramowanie. Wyłącz je, sprawdź programy i rozszerzenia zainstalowane niedawno, zrób skanowanie i zobacz, czy pojawił się certyfikat, którego nie znasz. Jeśli włącza się samo, coś je przywraca. Na komputerze firmowym to normalne: najpierw zapytaj, zanim cokolwiek ruszysz.

## Proxy przechwytujące: Burp Suite i mitmproxy

Od tego miejsca pracujemy tylko na swoich systemach albo za pisemną zgodą. Wyniki, które widzisz, pochodzą z naszego odizolowanego laboratorium, z wersjami podanymi tam, gdzie mają znaczenie.

**Proxy przechwytujące** stoi między przeglądarką a testowaną aplikacją. Zatrzymuje każde żądanie, pokazuje je w czytelnej postaci i pozwala zmienić je, zanim wyjdzie. To najszybszy sposób, żeby zobaczyć, że kontrola zrobiona tylko na stronie nic nie chroni: wystarczy zmienić cenę, identyfikator albo rolę, po tym, jak przeglądarka już je zaakceptowała.

- [Burp Suite](/pl/artykuly/burp-suite/) nasłuchuje na `127.0.0.1:8080` i ma najpełniejszy interfejs do aplikacji webowych.
- OWASP ZAP jest darmowy i otwarty.
- mitmproxy działa w terminalu i steruje się nim za pomocą skryptów w Pythonie.

```bash
# Zwykłe proxy na porcie 8080, które wypisuje żądania
mitmdump -p 8080
# Zapisuje cały ruch do pliku, który można otworzyć później
mitmdump -p 8080 -w traffic.mitm
# Stoi przed jednym serwerem, bez konfigurowania klienta
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Przechwytuje jeden program na tym samym komputerze
mitmproxy --mode local:curl
```

### Dlaczego HTTPS daje błąd i jak to naprawić

Żeby czytać HTTPS, proxy w locie tworzy fałszywy certyfikat dla każdej strony. Klient go odrzuca, dopóki nie zaufa urzędowi certyfikacji, który go podpisał. Z `curl` i mitmproxy 12.3.2 zobaczyliśmy to:

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

A w oknie proxy to samo, widziane z drugiej strony:

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

Po wskazaniu certyfikatu proxy żądanie przechodzi, a wystawcą certyfikatu strony staje się mitmproxy:

```bash
# Ufa certyfikatowi mitmproxy tylko w tym poleceniu
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

Na telefonie testowym ustaw proxy w Wi-Fi i otwórz `mitm.it`, żeby pobrać certyfikat. Na iPhonie trzeba jeszcze włączyć pełne zaufanie w **Ustawienia**, **Ogólne**, **Informacje**, **Ustawienie zaufania certyfikatu**. Wszystkie kroki są w [dokumentacji mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/).

Jeśli przeglądarka działa, a aplikacja nie, typowe powody są trzy: aplikacja ignoruje proxy, nie ufa certyfikatom dodanym przez użytkownika albo używa **certificate pinning** (przyjmuje tylko certyfikat wybrany z góry). Aplikacja, która odmawia rozmowy z twoim proxy, w tym miejscu jest zrobiona dobrze.

> Usuń certyfikat testowy, kiedy skończysz. Kto ukradnie klucz prywatny tego proxy, może podszywać się pod dowolną stronę przed twoim urządzeniem.

## Proxy SOCKS i pivoting: wejście do sieci wewnętrznej

**Pivoting** to użycie przejętego komputera jako przejścia do sieci, do której z zewnątrz nie sięgniesz. W naszym laboratorium są trzy maszyny:

| Maszyna | Adres | Do czego sięga |
| --- | --- | --- |
| Atakujący | `10.10.14.5` | Tylko pivot |
| Pivot | `10.10.14.20` i `172.16.5.1` | Obie sieci |
| Serwer wewnętrzny | `172.16.5.10` | Tylko sieć wewnętrzna |

Z maszyny atakującego serwer wewnętrzny nie odpowiada. Każda poniższa technika to zmienia.

![Proxy SOCKS przez pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdGFrdWrEhWN5IHwgUGl2b3QgfCBTZXJ3ZXIgd2V3bsSZdHJ6bnkmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDIgfCBPdHdpZXJhIHR1bmVsIGkgbG9rYWxueSBwcm94eSBTT0NLUyZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IFByb3NpIG8gc3Ryb27EmSBzZXJ3ZXJhIHdld27EmXRyem5lZ28mcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCDFgcSFY3p5IHNpxJkgeiBzaWVjaSB3ZXduxJl0cnpuZWomcXVvdDssICZxdW90OzMgJmd0OyAyIHwgT2Rwb3dpYWRhIHBpdm90b3dpJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IE9kcG93aWVkxbogd3JhY2EgdHVuZWxlbSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1NjAiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNTQ4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNTQ4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNjQuMDY5NyIgeT0iMTE0IiB3aWR0aD0iMjUzLjE5NCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIE90d2llcmEgdHVuZWwgaSBsb2thbG55PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+cHJveHkgU09DS1M8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjU2Ljk0MzUiIHk9IjIxMCIgd2lkdGg9IjI2Ny40NDYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBQcm9zaSBvIHN0cm9uxJkgc2Vyd2VyYTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPndld27EmXRyem5lZ288L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyODIiIHgyPSIyNzYiIHkyPSIyODIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI2Ny45NjciIHk9IjMwNiIgd2lkdGg9IjIwMi43MzMiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiDFgcSFY3p5IHNpxJkgeiBzaWVjaTwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPndld27EmXRyem5lajwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzc4IiB4Mj0iNDU0LjY2NyIgeTI9IjM3OCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjU0LjI5MiIgeT0iNDAyIiB3aWR0aD0iMjMwLjA4MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIE9kcG93aWFkYSBwaXZvdG93aTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQ1MSIgeDI9IjI4NCIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDUuNzcyNyIgeT0iNDc1IiB3aWR0aD0iMjg5Ljc4OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0OTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIE9kcG93aWVkxbogd3JhY2EgdHVuZWxlbTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTI0IiB4Mj0iMTA1LjMzMyIgeTI9IjUyNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkF0YWt1asSFY3k8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QaXZvdDwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNlcndlcjwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj53ZXduxJl0cnpueTwvdGV4dD4KPC9zdmc+Cg==)

### ssh -D: proxy SOCKS z tym, co już masz

Jeśli masz dostęp [SSH](/pl/artykuly/ssh/) do pivota, nie musisz niczego wgrywać.

```bash
# Proxy SOCKS na porcie 1080 twojego komputera, bez otwierania shella
ssh -D 1080 -N -f james@10.10.14.20
# Dowód: wewnętrzna strona przychodzi przez pivot
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` tworzy proxy, `-N` nie wykonuje poleceń, `-f` wysyła SSH w tle. Jeśli natomiast znajdziesz już otwarte SOCKS na jakiejś maszynie, zacznij od przewodnika o porcie 1080. Jeśli pivot może wychodzić, ale ty nie możesz wejść, robi się to odwrotnie:

```bash
# Z pivota: proxy SOCKS otwiera się na maszynie atakującego
ssh -R 1080 -N -f james@10.10.14.5
```

Z samym portem po `-R` SSH działa jako SOCKS: port otwiera się u ciebie, połączenia wychodzą z pivota. Użyj konta założonego specjalnie do tego: ten pivot ma w ręku klucz, który otwiera drogę do twojej maszyny.

### proxychains: przez proxy także programy, które go nie obsługują

Proxychains przechwytuje połączenia programu i kieruje je do proxy. Na końcu `/etc/proxychains4.conf` wpisz swój i usuń linię przykładową:

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Pełne skanowanie trzech portów przez pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

Z naszego laboratorium, z proxychains 4.17 i Nmap 7.94:

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

Co zwykle idzie źle:

- **Skanowanie SYN (`-sS`)**: nie przechodzi. Sam buduje pakiety i omija proxy. U nas odpowiedział `failed to determine route`. Użyj `-sT`.
- **Ping i UDP**: proxychains przenosi tylko TCP. Potrzebujesz `-Pn`, bo inaczej host wygląda na wyłączony.
- **Porty zamknięte albo filtrowane**: nie ufaj tej różnicy, przez proxy oba przypadki się mieszają.
- **Programy kompilowane statycznie**, jak wiele napisanych w Go: ignorują proxychains. Szukaj ich opcji dla proxy.
- **Powolność**: wybierz kilka portów albo wgraj skaner na pivot.

### chisel: SOCKS wewnątrz HTTP

Chisel to jeden program, który jest klientem i serwerem. Tunel biegnie wewnątrz połączenia WWW, co przydaje się, gdy z pivota wychodzi się tylko na porty przeglądarkowe.

```bash
# Atakujący: czeka na pivot i przyjmuje tunele w odwrotnym kierunku
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot: łączy się na zewnątrz i otwiera SOCKS na maszynie atakującego
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

Serwer potwierdza jedną linią, która kończy się na `R:127.0.0.1:1080=>socks: Listening`. Od tej chwili curl i proxychains używasz jak wcześniej. Bez `--auth` każdy, kto znajdzie twój port, może użyć serwera: zawsze go ustawiaj. Bez TLS pierwsze żądanie jest czytelne w sieci, i widnieje w nim `chisel-v3`.

### ligolo-ng: trasa zamiast proxy

Ligolo-ng nie używa SOCKS. Tworzy wirtualną kartę sieciową na twoim komputerze: sieć wewnętrzna staje się trasą, a programy działają bez proxychains.

```bash
# Atakujący: uruchamia serwer z certyfikatem wygenerowanym przez siebie
sudo ./proxy -selfcert
# Pivot: łączy się, nie są potrzebne uprawnienia administratora
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

Odcisk certyfikatu wyświetla polecenie `certificate_fingerprint` w konsoli serwera. Potem, w tej samej konsoli:

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

W naszym teście `nmap -sS` dał ten sam wynik co skanowanie z proxychains, w krótszym czasie. Serwer musi jednak utworzyć kartę sieciową, więc na **twoim** komputerze potrzebne są uprawnienia administratora. Przy starcie ostrzega też, że domyślna nazwa `ligolo` w certyfikacie jest wskazówką dla obrońców.

### Który wybrać

| Narzędzie | Co wgrać na pivot | Działa z `nmap -sS`? | Kiedy się opłaca |
| --- | --- | --- | --- |
| `ssh -D` | Nic | Nie | Masz już klucz lub hasło SSH |
| chisel | Jeden plik | Nie | Wychodzisz tylko ruchem webowym |
| ligolo-ng | Jeden plik | Tak | Duża sieć, wiele narzędzi, długi test |

Pełna metoda, z kilkoma przeskokami jeden po drugim, jest w przewodniku po pivotingu.

## Znajdowanie otwartego proxy

**Otwarte proxy** przyjmuje żądania od każdego. Jeśli stoi na maszynie z jedną nogą w sieci wewnętrznej, to gotowy pivot: bez exploita, wystarczy poprosić. Porty do sprawdzenia to `3128` (Squid), `8080`, `8888` i `1080` (SOCKS).

```bash
# Szuka proxy w autoryzowanej sieci
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Sprawdza, czy proxy naprawdę otwiera adres wewnętrzny
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# Ta sama próba ręcznie
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

W naszym teście Nmap odpowiedział `Potentially OPEN proxy`, a `curl` pokazało stronę wewnętrzną. Argumenty mają znaczenie: bez nich skrypt próbuje dotrzeć do strony w Internecie i może nie zauważyć proxy, które ma dostęp tylko do sieci wewnętrznej.

W raporcie napisz, co da się osiągnąć: panele, usługi nasłuchujące na `127.0.0.1` proxy, adresy chmury. To ta sama szkoda co przy SSRF (serwer przekonany do wykonywania żądań za ciebie). Squid ma własny przewodnik: port 3128.

## Reverse proxy: do czego służy i jak się go nadużywa

**Reverse proxy** stoi przed serwerami strony. Nginx, HAProxy, Traefik i sieci takie jak Cloudflare wykonują tę pracę: przyjmują odwiedziny, obsługują HTTPS i przekazują żądanie do aplikacji. **Nginx Proxy Manager** to panel, który pozwala to zrobić z przeglądarki, bardzo popularny na domowych serwerach.

Problem zaczyna się, gdy proxy i aplikacja **nie rozumieją tego samego**.

### X-Forwarded-For: podszywanie się pod inny adres

Aplikacja za proxy zawsze widzi adres proxy. Prawdziwy adres przychodzi w nagłówku, który jednak może wysłać także odwiedzający.

```bash
# Odwiedzający podaje wymyślony adres
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

Z najczęściej kopiowaną konfiguracją Nginx, `$proxy_add_x_forwarded_for`, w naszym teście aplikacja dostała to:

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

Fałszywa wartość jest **pierwsza**, prawdziwa ostatnia. Aplikacja, która czyta pierwszą, daje się oszukać: a wtedy da się obejść limity prób, listy dozwolonych adresów i logi. Sprawdź to z `127.0.0.1` na panelu, który odpowiada tylko lokalnie.

Naprawia się to tak: pierwsze proxy w łańcuchu **nadpisuje** nagłówek, a aplikacja ufa tylko proxy, które zna.

```nginx
# Odrzuca to, co wpisał odwiedzający
proxy_set_header X-Forwarded-For $remote_addr;
```

### Ukośnik zapomniany w proxy_pass

```nginx
# Źle: brakuje ukośnika po /api
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

W naszym teście, prosząc o `/api../admin`, serwer za proxy dostał `/v1/../admin`. Jeśli aplikacja rozwiąże tę ścieżkę względną, wychodzi się z publikowanego katalogu i trafia do `/admin`. Przy `location /api/` trik nie działa.

```bash
# --path-as-is nie pozwala curl samodzielnie poprawić ścieżki
curl --path-as-is http://127.0.0.1:8088/api../admin
```

Kiedy zaś proxy i serwer nie zgadzają się co do tego, **gdzie kończy się** żądanie, dochodzi się do HTTP request smuggling. A jeśli odkryjesz prawdziwy adres serwera, może ze starego rekordu DNS, spróbujesz z nim rozmawiać, omijając proxy i jego zabezpieczenia. Dlatego serwer powinien przyjmować połączenia tylko od swojego reverse proxy.

## Adversary-in-the-middle: proxy, które kradnie sesję

W ataku **adversary-in-the-middle** (AiTM) fałszywa strona nie jest kopią: to reverse proxy przed **prawdziwą** stroną. Ofiara widzi autentyczną stronę, wpisuje hasło i przechodzi też weryfikację drugim składnikiem. Proxy zatrzymuje ciasteczko sesji, czyli dowód, że logowanie już się odbyło.

![Kradzież sesji przez reverse proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYxMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtPZmlhcmEgfCBTdHJvbmEgYXRha3VqxIVjZWdvIHwgUHJhd2R6aXdhIHN0cm9uYSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBPdHdpZXJhIGxpbmsgaSB3cGlzdWplIGhhc8WCbyZxdW90OywgJnF1b3Q7ISAyICZndDsgMyB8IFByemVrYXp1amUgaGFzxYJvIHByYXdkeml3ZWogc3Ryb25pZSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBQeXRhIG8gZHJ1Z2kgc2vFgmFkbmlrJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFdwaXN1amUga29kJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgUHJ6ZWthenVqZSBrb2QmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCBDaWFzdGVjemtvIHNlc2ppIHpvc3RhamUgdSBhdGFrdWrEhWNlZ28mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNjEwIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTk4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjU5OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjU5OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjM2LjcyMDUiIHk9IjExNCIgd2lkdGg9IjMwNy44OTIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBPdHdpZXJhIGxpbmsgaSB3cGlzdWplIGhhc8WCbzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjYzLjM0NSIgeT0iMTg3IiB3aWR0aD0iMjExLjk3OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIFByemVrYXp1amUgaGFzxYJvPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+cHJhd2R6aXdlaiBzdHJvbmllPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTkiIHgyPSI0NTQuNjY3IiB5Mj0iMjU5IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNDYuMzk2IiB5PSIyODMiIHdpZHRoPSIyNDUuODc1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUHl0YSBvIGRydWdpIHNrxYJhZG5pazwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMzMiIgeDI9IjI4NCIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTEyLjc5NyIgeT0iMzU2IiB3aWR0aD0iMTU1LjczOCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFdwaXN1amUga29kPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDA1IiB4Mj0iMjc2IiB5Mj0iNDA1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNzQuMTMiIHk9IjQyOSIgd2lkdGg9IjE5MC40MDYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNDUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj41LiBQcnpla2F6dWplIGtvZDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDc4IiB4Mj0iNDU0LjY2NyIgeTI9IjQ3OCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjI2Ljk0MyIgeT0iNTAyIiB3aWR0aD0iMjg0Ljc4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjUyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Ni4gQ2lhc3RlY3prbyBzZXNqaSB6b3N0YWplIHU8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iNTQ3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5hdGFrdWrEhWNlZ288L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1NzQiIHgyPSIyODQiIHkyPSI1NzQiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5PZmlhcmE8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlN0cm9uYTwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmF0YWt1asSFY2VnbzwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlByYXdkeml3YTwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5zdHJvbmE8L3RleHQ+Cjwvc3ZnPgo=)

Microsoft opisał kampanię tego typu przeciwko ponad 10 000 organizacjom, zrobioną przy użyciu Evilginx2. Z ukradzionym ciasteczkiem atakujący wchodzili na pocztę bez ponownego logowania i wtrącali się w rozmowy o płatnościach.

Słaby punkt jest jeden: **adres w pasku nie jest właściwy**. Kłódka nie pomaga, bo proxy też ma ważny certyfikat. Kody SMS i aplikacje z kodami nie wystarczą. [Passkey](/pl/artykuly/passkey/) albo klucz sprzętowy tak, bo odpowiada tylko domenie, dla której powstał.

W autoryzowanym teście ustala się wcześniej odbiorców, czas trwania i koniec zbieranych sesji. Jak się do tego przygotować, jest w przewodniku po Evilginx.

## Jak wykryć proxy lub tunel w sieci

| Sygnał | Co to może być | Gdzie patrzeć |
| --- | --- | --- |
| `sshd` otwierający połączenia do wielu hostów wewnętrznych | `ssh -D` | Połączenia serwera, log SSH |
| Połączenie webowe, które zostaje otwarte godzinami | chisel lub podobne | Logi firmowego proxy i firewalla |
| `chisel-v3` w żądaniu z `Upgrade: websocket` | chisel bez TLS | IDS, przechwycenie ruchu |
| Certyfikat o nazwie `ligolo`, port `11601` | ligolo-ng z wartościami domyślnymi | Logi TLS |
| Jeden serwer próbujący wielu portów wewnętrznych | Skanowanie przez pivot | Wewnętrzny firewall |
| Udane logowanie z nowego miejsca lub dostawcy, potem dziwne reguły w poczcie | Ukradzione ciasteczko przez AiTM | Logi logowań, poczta |

Nazwy i porty zmienia się w minutę. Lepiej patrzeć na **zachowanie**: serwer, który nie ma powodu rozmawiać z komputerami wewnętrznymi, a zaczyna to robić.

### Jak zobaczyć tunel SSH z pivota

```bash
# Otwarte połączenia z programem, który ich używa
sudo ss -tnp state established
# Próby przekierowania nieudane lub odrzucone przez SSH
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

W naszym teście, przy używanym proxy, na pivocie widać było **ten sam proces** `sshd` z dwoma połączeniami: jednym od atakującego i jednym do serwera wewnętrznego.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

Po skanowaniu w logu naszego pivota były też porty zamknięte:

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Zamykanie drogi

1. Tam, gdzie przekierowania SSH nie są potrzebne, wpisz `AllowTcpForwarding no` w `sshd_config`. W naszym teście proxy nadal otwierało się na komputerze atakującego, ale każde żądanie było odrzucane i zapisywane w logu. Kto ma shell, może i tak wgrać inne narzędzie: to przeszkoda, nie mur.
2. **Ogranicz wyjścia.** Serwer ma sięgać tylko adresów, których potrzebuje. Chisel i ligolo-ng łączą się od wewnątrz na zewnątrz.
3. **Rozdziel sieci**, żeby pivot nie widział wszystkiego.
4. Na firmowym proxy wymagaj uwierzytelnienia i zabroń celów wewnętrznych oraz `127.0.0.1`.
5. Przeciw AiTM używaj passkey lub kluczy sprzętowych i przyjmuj logowania tylko z zarządzanych urządzeń. Jeśli konto zostało przejęte, **unieważnij sesje**: sama zmiana hasła może nie wystarczyć.

## Najczęstsze pytania o proxy

### Czy lepiej mieć proxy włączone, czy wyłączone?

W domu wyłączone: jeśli nie masz do czego go użyć, niczego ci nie brakuje. W firmie zostaw to, co ustawił administrator. Opcja Windows, która **automatycznie wykrywa** ustawienia, to coś innego i nie oznacza, że używasz proxy.

### Czy używanie proxy jest legalne?

Proxy to zwykłe narzędzie sieciowe: Windows ma nawet ekran do jego ustawienia. Liczy się to, co z nim robisz: wejście do systemu bez pozwolenia w Polsce jest przestępstwem według artykułu 267 kodeksu karnego, nawet jeśli łączysz się przez dziesięć proxy. W konkretnym przypadku zapytaj prawnika. Prowadzący proxy może mieć logi, które prowadzą do ciebie.

### Skąd wiem, czy używam proxy?

Sprawdź ustawienia sieci urządzenia i Firefoksa, które mogą się różnić. Potem porównaj swój publiczny adres IP na stronie, która go pokazuje, w przeglądarce i w telefonie na danych komórkowych. Proxy przezroczyste nie pojawia się w ustawieniach: wskazówką jest certyfikat znanej strony wystawiony przez twoją firmę, a nie przez publiczny urząd certyfikacji.

## Źródła

- [MDN: serwer proxy i tunele](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft: używanie serwera proxy w Windows, z oficjalnymi stronami pozostałych systemów](https://support.microsoft.com/pl-pl/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy: certyfikaty, tryby i opcje](https://docs.mitmproxy.org/stable/concepts/certificates/)
