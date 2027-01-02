---
title: "Dark web: czym jest, jak wejść i jak działa naprawdę"
description: Czym jest dark web, czym różni się od deep web i Tora, jaka gospodarka przestępcza faktycznie tam krąży oraz co jest prawdą w legendach o Red Room.
image: /dark-web-cose-come-funziona.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - dark web
  - deep web
  - tor
  - onion
  - black hat
slug: dark-web
keyword: dark web
ai_label: translated
---
# Dark web: deep web, legalność i bezpieczeństwo

Dark web to usługi i treści hostowane w sieciach zaprojektowanych tak, by nie dało się do nich dotrzeć wprost z tradycyjnego internetu, na przykład usługi .onion w sieci Tor. Są dostępne tylko za pomocą specjalnego oprogramowania. Dark web sam w sobie nie jest siedliskiem przestępców ani po prostu „niebezpieczną częścią internetu”. To warstwa sieci o konkretnych właściwościach technicznych, takich jak anonimowość dla tego, kto publikuje, i dla tego, kto przegląda. Można ją wykorzystać do ochrony dziennikarza równie dobrze jak do sprzedaży skradzionych danych. O legalności decyduje to, jak z niej korzystasz, a nie sam dostęp.

**W skrócie:**

* **[Deep web](/pl/artykuly/deep-web/)** — wszystko, czego wyszukiwarki nie indeksują (e-maile, intranety, bazy danych): w większości legalne i codzienne
* **Dark web** — część deep web dostępna tylko za pomocą dedykowanego oprogramowania, zaprojektowana z myślą o anonimowości
* **Darknet** — ściślej mówiąc sieć nakładkowa (najpopularniejsza jest Tor), na której działa dark web; w języku potocznym oba terminy są jednak używane jako synonimy
* **Tor** — najczęściej używana sieć anonimizująca, służąca do dotarcia do dark web, oparta na onion routingu
* **.onion** — adres stron dostępnych wyłącznie wewnątrz sieci Tor
* **Legalność** — korzystanie z Tora i wchodzenie na dark web nie jest przestępstwem; przestępstwem są nielegalne działania, które tam podejmiesz

## Surface web, deep web i dark web: różnice

Określenia „deep web” i „dark web” są niemal wszędzie używane jako synonimy, ale opisują różne poziomy tego samego trójwarstwowego schematu.

| Poziom | Co obejmuje | Jak się dostać |
| --- | --- | --- |
| Surface web | Strony indeksowane przez Google i inne wyszukiwarki, czyli to, co przeglądasz na co dzień | Zwykła przeglądarka |
| Deep web | Wszystko, co NIE jest indeksowane: twoja skrzynka e-mail, bankowość online, elektroniczna dokumentacja medyczna, wewnętrzna baza danych firmy, artykuł za paywallem | Bezpośredni dostęp lub logowanie, bez specjalnego oprogramowania |
| Dark web | Bardzo konkretna i znacznie mniejsza część deep web, zaprojektowana tak, by była nieosiągalna bez dedykowanego oprogramowania i zapewniała anonimowość tym, którzy publikują, i tym, którzy odwiedzają | Specjalne oprogramowanie, np. Tor Browser |

Deep web to w zdecydowanej większości legalna i codzienna treść, po prostu niepubliczna. Twoja poczta webowa nie jest „dark web” tylko dlatego, że Google jej nie indeksuje. Cały dark web jest częścią deep web, ale deep web to niemal w całości coś innego.

## Jak to działa: Tor i onion routing

Najczęstszy sposób dotarcia do dark web to **Tor** (The Onion Router), sieć anonimizująca, która powstała z projektu Marynarki Wojennej Stanów Zjednoczonych, a dziś rozwija ją Tor Project, organizacja non-profit. Mechanizm, od którego sieć wzięła nazwę, to **onion routing**: ruch jest owijany w kilka warstw szyfrowania, po jednej dla każdego węzła, przez który przejdzie. W przypadku zwykłej strony internetowej obwód prowadzi przez trzy przekaźniki: węzeł wejściowy, pośredni i wyjściowy, który łączy się z resztą sieci. Każdy węzeł zdejmuje jedną warstwę szyfrowania i zna tylko poprzedni i następny przystanek, nigdy całej trasy.

Przy usługach .onion mechanizm jest inny. Zarówno klient, jak i usługa budują każde swój obwód z trzech przekaźników do losowo wybranego **punktu rendezvous**, co daje łącznie około sześciu hopów. Nie ma węzła wyjściowego, bo połączenie nigdy nie opuszcza sieci Tor. Dlatego usługi .onion pozostają chronione także od strony tego, kto je publikuje, a nie tylko od strony odwiedzających.

Tor **nie gwarantuje doskonałej anonimowości**. Żeby naprawdę chronić tożsamość, trzeba nie logować się na osobiste konta, nie wpisywać danych identyfikacyjnych w formularzach, nie instalować wtyczek ani rozszerzeń w przeglądarce (mogą obejść zabezpieczenia) i nie korzystać przez tę sieć z usług takich jak torrenty, które i tak ujawniają prawdziwy adres IP.

Strony dostępne tylko w tej sieci używają adresów kończących się na **.onion** zamiast .com czy .pl. To ciągi generowane z kryptograficznego klucza samej usługi, a nie rejestrowane w żadnej instytucji jak zwykłe domeny. Nie należą do normalnego systemu DNS: tradycyjna przeglądarka nie wie nawet, jak je rozwiązać, i są osiągalne wyłącznie przez sieć Tor.

## Jak bezpiecznie wejść na dark web

Żeby wejść na dark web, pobierz [Tor Browser](https://www.torproject.org/) z oficjalnej strony Tor Project. To jedyne źródło, z którego warto go ściągać, bo zmodyfikowane kopie rozpowszechniane gdzie indziej są częstym nośnikiem malware. Instalacja przebiega tak samo jak w przypadku każdej przeglądarki. Po uruchomieniu automatycznie kieruje cały ruch przez sieć Tor i pozwala odwiedzać zarówno zwykłe strony .com/.pl (anonimowo), jak i strony .onion. Na iPhone'ach Tor Project nie udostępnia oficjalnej aplikacji. Polecaną alternatywą jest **Onion Browser**, niezależnie rozwijany, ale wprost wspierany przez Tor Project jako rozwiązanie na iOS.

Kilka prostych zasad ogranicza większość realnych zagrożeń:

* **Nie pobieraj plików** z nieznanych stron .onion: to najczęstszy wektor infekcji w tym kontekście.
* **Nie używaj swoich prawdziwych danych** ani nie loguj się na osobiste konta podczas wizyty w dark web.
* **Nie instaluj wtyczek ani rozszerzeń** w Tor Browser: mogą osłabić anonimowość, którą sieć gwarantuje domyślnie.
* **Nie ufaj wszystkiemu, co czytasz**: brak jakiejkolwiek kontroli nad tym, kto publikuje, sprawia, że dark web to podatny grunt dla oszustw, jeszcze bardziej niż dla treści stricte nielegalnych.

W sprawie VPN warto wyjaśnić coś, co obala popularną radę w sieci: sam Tor Project **odradza** łączenie VPN z Torem, chyba że dokładnie wiesz, jak skonfigurować oba. Źle zrobione połączenie może zmniejszyć anonimowość zamiast ją zwiększyć. Do zwykłego przeglądania przez Tor Browser samo użycie Tora jest już konfiguracją zaprojektowaną tak, by była bezpieczna domyślnie.

### Tor a VPN: to nie to samo

|  | Tor | VPN |
| --- | --- | --- |
| Kieruje ruch przez | Trzy (lub więcej) niezależne przekaźniki | Jeden serwer dostawcy |
| Dostęp do stron .onion | Tak | Nie |
| Komu trzeba ufać | Żaden pojedynczy węzeł nie widzi całej trasy | Dostawca VPN widzi cały twój ruch |
| Szybkość | Wolniejsza | Zazwyczaj szybsza |
| Główny cel | Anonimowość i odporność na cenzurę | Prywatność połączenia wobec twojego ISP |

VPN ukrywa twój ruch przed dostawcą internetu, ale sam dostawca VPN może go zobaczyć. Tor rozkłada zaufanie na wiele niezależnych węzłów, ale jest wolniejszy i sam w sobie nie ukrywa przed twoim ISP, że używasz Tora. To narzędzia o różnych celach, a nie zamienniki.

### Jak wejść na dark web z telefonu

Na **Androidzie** dostępny jest oficjalny Tor Browser. Instalujesz go ze Sklepu Play albo ze strony Tor Project. Na **iPhonie** używa się Onion Browser, aplikacji polecanej przez Tor Project.

W sklepach znajdziesz wiele aplikacji nazywających się „dark web browser”, które nie mają nic wspólnego z Torem. Zawsze sprawdź, kto je wydaje. Na telefonie obowiązują te same zasady co na komputerze, z jedną dodatkową: nie otwieraj pobranych plików w innych aplikacjach, bo one łączą się bez Tora.

### Sprawdzanie, czy Tor Browser jest oryginalny

Tor Project podpisuje każdy plik. Tymi poleceniami w systemie Linux pobierasz jego klucz i sprawdzasz instalator. Nazwy plików zmieniają się przy każdej wersji, więc użyj tych, które faktycznie pobrałeś:

```bash
# Importuje klucz deweloperów Tor Browser
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Zapisuje klucz do pliku
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Sprawdza podpis pobranego pliku
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

Jeśli w wyniku zobaczysz `Good signature`, plik jest oryginalny. Przy jakimkolwiek innym wyniku nie instaluj go.

### Dodatkowe poziomy bezpieczeństwa

Tor Browser ma wbudowany suwak bezpieczeństwa (Ustawienia → Prywatność i bezpieczeństwo → Poziom bezpieczeństwa), który na najwyższym poziomie wyłącza JavaScript na wszystkich stronach. Mocno zmniejsza to powierzchnię ataku dla exploitów przeglądarki, ale przez to część interaktywnych funkcji stron przestaje działać. Osoby o wyższych wymaganiach co do anonimowości często idą dalej niż sam Tor Browser. **Whonix** kieruje przez Tor cały ruch systemu, nie tylko przeglądarki, używając dwóch oddzielnych maszyn wirtualnych. Dzięki temu nawet skompromitowana aplikacja nie zdoła przez błąd ominąć Tora i ujawnić prawdziwego adresu IP. Do okazjonalnego użytku najpopularniejszą alternatywą jest **Tails**, system operacyjny uruchamiany z pendrive'a, który nie zostawia śladów na używanym komputerze.

## Czym są strony .onion

Adres .onion jest generowany automatycznie z klucza publicznego usługi w chwili jej tworzenia. Dlatego wygląda jak losowy ciąg znaków (w obecnej wersji protokołu 56 znaków), a nie jak swobodnie wybrana nazwa. Ta konstrukcja eliminuje potrzebę centralnego urzędu przydzielającego adresy. Każdy może stworzyć usługę .onion bez rejestrowania jej gdziekolwiek. Ma to jednak bezpośrednią konsekwencję dla sposobu znajdowania tych stron: nie istnieje publiczny rejestr do przeglądania, a adres trzeba przekazać bezpośrednio albo znaleźć przez dedykowaną wyszukiwarkę.

## Jak znaleźć strony .onion

Nie ma publicznego rejestru adresów .onion, więc sposób ich znajdowania jest różny. Najbardziej wiarygodne jest źródło bezpośrednie. Wiele serwisów podaje swój adres .onion otwarcie na oficjalnej stronie albo sygnalizuje go nagłówkiem **Onion-Location**. Tor Browser rozpoznaje go automatycznie i proponuje przekierowanie do wersji .onion, gdy odwiedzasz ją w zwykłym internecie.

**Wyszukiwarki dark web.** Alternatywnie istnieją dedykowane wyszukiwarki, które indeksują sieć Tor od środka. **Ahmia** jest jedną z najbardziej znanych, bo stosuje wyraźne filtry przeciwko treściom takim jak materiały z wykorzystywaniem seksualnym dzieci. Nie jest to standard dla wszystkich wyszukiwarek dark web. Ograniczenie konstrukcyjne pozostaje to samo co zawsze: wyszukiwarka może zindeksować tylko to, do czego dotrze, podążając za znanymi linkami. Wiele usług .onion pozostaje nieosiągalnych właśnie dlatego, że zaprojektowano je tak, by nie dało się do nich dotrzeć.

Inną nazwą, która często się pojawia, jest **The Hidden Wiki**, jeden z najbardziej znanych i długowiecznych katalogów .onion w historii dark web. W odróżnieniu od Ahmii nie stosuje jednak żadnych filtrów. Bez rozróżnienia miesza linki do legalnych usług z linkami do treści nielegalnych i wielokrotnie była klonowana przez fałszywe wersje, których celem było wykradanie danych odwiedzających. Dlatego nie jest to rozsądny punkt startowy. Przefiltrowana wyszukiwarka albo bezpośrednie źródło danej usługi to bezpieczniejsze wybory.

## Bezpieczne strony .onion do odwiedzenia

**Oficjalnej strony dark web nie ma.** Dark web nie ma właściciela, więc ten, kto przedstawia swój serwis jako „oficjalną stronę” albo „dark web .com”, używa tej nazwy, żeby przyciągnąć odwiedzających. Istnieją natomiast znane serwisy, które mają również wersję .onion:

| Strona | Co tam znajdziesz |
| --- | --- |
| BBC News i Deutsche Welle | Wiadomości, czytelne także tam, gdzie są cenzurowane |
| ProPublica, The Guardian, The New York Times | Dziennikarstwo i śledztwa |
| SecureDrop | Skrzynki, przez które redakcje anonimowo przyjmują dokumenty |
| Ahmia | Wyszukiwarka filtrująca najgorsze treści |
| Tor Project | Oficjalne programy i poradniki |

Żeby tam trafić, otwórz zwykłą stronę w Tor Browser. Jeśli istnieje wersja .onion, na pasku pojawi się przycisk przejścia do niej. To bezpieczniejsze niż kopiowanie adresu z listy, bo fałszywe kopie zmieniają kilka z 56 znaków.

## Co można znaleźć w dark web

Treści dzielą się mniej więcej na dwie kategorie. Druga zajmuje znacznie więcej miejsca w mediach, mimo że niekoniecznie jest bardziej rozpowszechniona:

**Legalne zastosowania.** Platformy do sygnalizowania nieprawidłowości, jak SecureDrop, z których redakcje, m.in. New York Times i Guardian, odbierają dokumenty od anonimowych źródeł w bezpieczny sposób. Dalej **GlobaLeaks**, podobne rozwiązanie używane także w walce z korupcją, oraz **OnionShare**, narzędzie open source do anonimowego udostępniania plików przez sieć Tor bez pośrednictwa zewnętrznego serwera. Są też lustrzane strony .onion serwisów, które chcesz mieć dostępne nawet pod cenzurą: BBC News, ProPublica, a nawet Facebook prowadzą własną usługę .onion właśnie z tego powodu. Są wreszcie fora aktywistów, dysydentów politycznych i dziennikarzy działających pod reżimami, które ograniczają samą sieć Tor (Chiny, Rosja, Iran, Turcja). Mało znana ciekawostka techniczna: nie wszystkie strony .onion są publiczne w równym stopniu. Usługa może wymagać klucza uwierzytelniającego oprócz samego adresu, przez co pozostaje niewidoczna i niedostępna dla każdego, kto nie otrzymał go bezpośrednio od osoby ją prowadzącej.

**Nielegalne zastosowania.** Rynki sprzedające skradzione dane, skompromitowane dane logowania (często finał udanej kampanii phishingu), gotowy malware, narkotyki, broń i podrobione towary; fora black hat, na których kupuje się i sprzedaje exploity oraz przejęte dostępy. Najbardziej znane rynki tego typu, przede wszystkim Silk Road i AlphaBay, zostały rozbite przez międzynarodowe operacje policyjne: ich administratorów aresztowano, a środki zajęto. Dream Market zakończył działalność w 2019 roku w mniej jasnych okolicznościach. Te przypadki pokazują niestabilność kryminalnych rynków, które mogą nagle przestać działać w wyniku działań policji, konfiskat albo decyzji samych administratorów. W dark web dostępne są też treści i działania skrajnie szkodliwe, w tym materiały związane z wykorzystywaniem seksualnym dzieci, będące przedmiotem śledztw i międzynarodowych operacji. To zjawiska wykraczające poza cel tego artykułu, wspomniane wyłącznie dla kompletności obrazu.

## Strony dark web

**Uwaga:** Rynki dark web wymienione w tym artykule podajemy wyłącznie w celach informacyjnych, edukacyjnych i badawczych z zakresu cyberbezpieczeństwa i Threat Intelligence. Chodzi o udokumentowanie, jak zmienia się działalność przestępcza w sieci, o analizę ryzyka oraz o uświadamianie czytelników i specjalistów w kwestii cyberzagrożeń. HackITA nie promuje, nie wspiera i nie zachęca do korzystania z tych platform ani do kupowania nielegalnych towarów i usług. Nie podajemy linków dostępowych, adresów onion ani wskazówek, jak przeprowadzać transakcje.

### Rynki dark web monitorowane w 2026 roku

W dark web działa wiele rynków służących do nielegalnego handlu. Niektóre mają zasięg międzynarodowy, inne są skierowane głównie do konkretnych regionów lub społeczności językowych.

Poniżej znajdują się wybrane rynki, które najczęściej pojawiają się w monitoringu i analizach opublikowanych w 2026 roku. Wymieniamy je wyłącznie w celach dokumentacyjnych i badawczych: nie jest to rekomendacja, ocena wiarygodności ani zachęta do korzystania.

### Rynki zachodnie i międzynarodowe

| Rynek | Region i ogólna charakterystyka | Zgłaszany status |
| --- | --- | --- |
| **TorZon Market** | Rynek o szerokim asortymencie i międzynarodowym zasięgu. | Według monitoringu z listopada 2026 online; wymieniany przez UNODC wśród głównych pozostałych rynków zachodnich. |
| **WeTheNorth** | Rynek nastawiony głównie na Kanadę. | Zgłoszony jako online 24 listopada 2026. |
| **Black Ops** | Rynek o szerokim asortymencie, ze znacznym udziałem produktów cyfrowych. | Zgłoszony jako online 24 listopada 2026. |
| **Catharsis** | Rynek obecny w międzynarodowym ekosystemie rynków podziemnych. | Zgłoszony jako online 24 listopada 2026. |
| **Mars Market** | Rynek, który pojawił się po rozpadzie wcześniejszych dużych rynków. | Zgłoszony jako online 24 listopada 2026. |
| **Vortex** | Rynek obecny w różnych katalogach monitorujących. | Zgłoszony jako online 19 listopada 2026. |
| **Omega** | Rynek widoczny w monitoringu podziemnego ekosystemu. | Zgłoszony jako online 19 listopada 2026. |
| **CannaExpress (CannaEx)** | Niszowy rynek odnotowany w specjalistycznych katalogach. | Zgłoszony jako online 19 listopada 2026; profil handlowy wymaga weryfikacji. |
| **Atlas Market** | Rynek obecny w systemach monitorujących podziemne platformy. | Zgłoszony jako online 24 listopada 2026; niewiele publicznych informacji. |
| **Flugsvamp 4.0** | Szwedzki rynek, opisany także w raporcie CAN, szwedzkiej rady ds. informacji o alkoholu i innych narkotykach. | Obecność udokumentowana w raporcie z 2026 roku i zgłoszenie jako online 24 listopada 2026. |
| **DrugHub** | Rynek kojarzony głównie z handlem nielegalnymi substancjami. | Status niejednoznaczny: część źródeł monitorujących podaje, że jest online, inne w listopadzie 2026 wskazywały, że jest offline. |
| **Awazon** | Rynek, który pojawił się w 2025 roku i nadal figuruje w niektórych specjalistycznych katalogach. | Według DNM Watch aktywny, ale słabo udokumentowany i bez wystarczających niezależnych potwierdzeń. |

### Rynki ekosystemu rosyjskojęzycznego

Podziemne rynki to nie tylko platformy zachodnie. Bardzo dużą część przestępczej gospodarki dark web tworzą rynki głównie rosyjskojęzyczne.

Według analizy opublikowanej przez TRM Labs w październiku 2026 roku ekosystem ten odpowiadał za około 95% wartości obrotów wykrytych na badanych rynkach darknetu od stycznia do września 2026 roku, bez transakcji w Monero.

| Rynek | Region i ogólna charakterystyka | Udokumentowana aktywność |
| --- | --- | --- |
| **Kraken Market** | Jeden z głównych rynków rosyjskojęzycznych, silnie obecny w podziemnej gospodarce Europy Wschodniej. | W analizie z października 2026 TRM Labs wskazuje go jako największy działający obecnie rynek darknetu. |
| **Blacksprut** | Rynek należący do ekosystemu rosyjskojęzycznego. | Około 140 milionów dolarów obrotu w transakcjach wykrytych przez TRM Labs od stycznia do września 2026. |
| **Mega Darknet Market** | Rynek ekosystemu rosyjskojęzycznego, który pojawił się po zamknięciu Hydry. | Około 90 milionów dolarów obrotu w transakcjach wykrytych w tym samym okresie. |
| **OMG!OMG!** | Rynek kojarzony głównie z ekosystemem rosyjskojęzycznym. | Około 50 milionów dolarów obrotu w transakcjach wykrytych w tym samym okresie. |

Dane finansowe dotyczące tych ostatnich rynków opisują transakcje zaobserwowane w podanym okresie. Nie są sprawdzeniem w czasie rzeczywistym, czy platformy są osiągalne.

### Zmienność i wiarygodność rynków

Obecność rynku w specjalistycznych katalogach nie gwarantuje, że nadal działa, że jego administratorzy są tymi, za których się podają, ani że handel toczy się normalnie.

Trzeba też brać pod uwagę nagłe zamknięcia, przejęcia przez służby oraz tak zwane *exit scamy*, czyli sytuacje, w których administratorzy kończą działalność i zabierają środki użytkowników.

Do najważniejszych przykładów z ostatnich lat należą:

* **Abacus Market**: zakończył działalność w lipcu 2025 roku, prawdopodobnie był to exit scam.
* **Archetyp Market**: zlikwidowany w czerwcu 2025 roku w operacji prowadzonej przez niemiecką policję.
* **DarkMatter**: zgłoszony jako exit scam w 2026 roku.
* **Nexus Market**: zgłoszony jako exit scam we wrześniu 2026 roku.

Te przypadki pokazują, jak niestabilny jest ten ekosystem i jak szybko może się zmieniać układ sił między platformami.

Osobom zajmującym się cyberbezpieczeństwem i Threat Intelligence monitorowanie tych środowisk może dostarczyć przydatnych informacji o rozwoju zagrożeń, obiegu skompromitowanych danych i mechanizmach zorganizowanej cyberprzestępczości.

###### *Uwaga metodologiczna: podane statusy to obserwacje i zgłoszenia dostępne w konkretnych dniach listopada 2026 roku. Informacje pochodzą z publicznych źródeł monitoringu i analiz, a nie z certyfikacji platform. Nie podajemy adresów onion, mirrorów ani instrukcji dostępu.*

## Gospodarka podziemna: nie tylko narkotyki

Obraz rynków, które sprzedają wyłącznie nielegalne substancje, jest już uproszczony. Znaczna część współczesnej cyberprzestępczości kręci się wokół dostępów i danych, a nie fizycznych towarów. Zrozumienie, jak to działa, pomaga zrozumieć, dlaczego niektóre ataki układają się w łańcuch, a nie są odosobnionym działaniem jednego przestępcy.

| Co się sprzedaje | Co to znaczy |
| --- | --- |
| Dane logowania i ciasteczka sesyjne | Nazwy użytkowników, hasła i tokeny sesji wykradzione przez malware, phishing lub wyciek danych. Ważne ciasteczko sesji pozwala ponownie użyć już uwierzytelnionego dostępu bez znajomości hasła |
| Initial access | Już uzyskany dostęp do sieci firmowej (VPN, RDP, konto uprzywilejowane), sprzedany przez tego, kto go skompromitował, temu, kto wykorzysta go później. Ten, kto wchodzi, i ten, kto atakuje, to często różne osoby |
| Exploity i podatności | Kod lub informacje do wykorzystania luk jeszcze niezałatanych (0-day) albo już znanych (n-day). Wartość mocno zależy od wagi i rozpowszechnienia atakowanego oprogramowania |
| Strony wycieków grup ransomware | Strony .onion, na których grupa publikuje dane wykradzione firmie, która odmówiła zapłaty, albo grozi ich publikacją. To model znany jako podwójne wymuszenie |

Ten podział ról, czyli kto zdobywa dostęp, kto go kupuje, kto prowadzi atak, a kto szantaż, to jeden z najbardziej konkretnych aspektów tego, jak dziś działa zorganizowana cyberprzestępczość. To łańcuch o różnych specjalizacjach, a nie praca jednego hakera zamkniętego w ciemnym pokoju.

### Dark web a Telegram

Część tego handlu przeniosła się na **Telegram**: kanały i boty sprzedają skradzione karty, hasła i tani malware. Kaspersky śledził ponad 800 zablokowanych kanałów w latach 2021–2024 i odnotował wzrost liczby blokad. Najcenniejsze transakcje wciąż odbywają się na forach dark web, gdzie liczy się reputacja. Telegram jednak nie jest dark web: otwiera się go zwykłą aplikacją, a konto jest przypisane do numeru telefonu.

## Jak sprawdzić, czy twoje dane są w dark web

Nie trzeba wchodzić na dark web, żeby to sprawdzić. Wpisz swój e-mail w **[Have I Been Pwned](/pl/artykuly/have-i-been-pwned/)** (`haveibeenpwned.com`), bezpłatnej usłudze: pokaże ci, w których wyciekach danych się pojawiasz. **Raportu o dark webie od Google już nie ma**: skanowanie zostało zatrzymane 15 stycznia 2026 roku, a usługę zamknięto 16 lutego.

Jeśli znajdziesz swój e-mail:

1. Zmień hasło w tym serwisie i we wszystkich, gdzie go wcześniej używałeś.
2. Włącz drugi składnik uwierzytelniania, zaczynając od poczty.
3. Zamknij sesje otwarte na innych urządzeniach: nowe hasło nie zawsze je przerywa.
4. Jeśli w wycieku są dane karty, zablokuj ją w banku.

Usunięcie danych z dark web nie jest możliwe, a kto obiecuje to za pieniądze, nie może tego dotrzymać. Możesz jedynie sprawić, że staną się bezwartościowe. Co robić w takiej sytuacji, opisuje przewodnik o wycieku danych.

## Mit pełnej anonimowości: dwie rzeczy, o których prawie nikt nie wie

Dwa bardzo rozpowszechnione przekonania o dark web są w praktyce błędne. Zrozumienie ich to chyba najbardziej pouczająca część tego artykułu.

**Płacenie bitcoinami nie oznacza anonimowości.** Każda transakcja zostaje zapisana na zawsze, jawnie, w publicznym blockchainie, a każdy może ją sprawdzić. Firmy specjalizujące się w analizie blockchaina współpracują na co dzień z organami ścigania, odtwarzając przepływ środków między portfelami. Słaby punkt pojawia się niemal zawsze wtedy, gdy ktoś wymienia kryptowaluty na złote lub dolary na regulowanej giełdzie, która z mocy prawa musi identyfikować swoich użytkowników. Kilka głośnych spraw, w tym Silk Road, rozwiązano, śledząc pieniądze w blockchainie, a nie łamiąc Tora.

**To, że marketplace działa normalnie, niczego nie gwarantuje.** Najgłośniejszy przypadek to Hansa Market. Gdy holenderska policja przejęła nad nim kontrolę w czerwcu 2017 roku, nie zamknęła go. Utrzymała go w działaniu pod przykrywką przez około miesiąc, właśnie wtedy, gdy tysiące użytkowników niedawno zamkniętego AlphaBay (koordynowana operacja pod nazwą Operation Bayonet) przenosiło się tam, wierząc, że to bezpieczna przystań. W tych tygodniach holenderska policja rejestrowała hasła w postaci jawnej, przechwytywała zamówienia, zanim wiadomości zostały zaszyfrowane PGP, i zebrała ponad 10 000 rzeczywistych adresów dostaw, które następnie przekazano Europolowi. Strona, która przyjmuje logowanie i normalnie realizuje zamówienie, może w danym momencie być prowadzona przez tych, którzy właśnie prowadzą śledztwo wobec jej użytkowników.

## Laboratorium: stwórz własną testową stronę .onion

Żeby naprawdę zrozumieć, jak to działa, stwórz własną. Potrzebna jest maszyna z Linuksem i serwer WWW odpowiadający tylko lokalnie:

```bash
sudo apt install tor nginx
```

Dopisz te dwie linie do pliku `/etc/tor/torrc`. Określają, gdzie przechowywać klucze i na jaki port kierować odwiedziny:

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Sprawdź konfigurację, uruchom ponownie Tor i odczytaj adres, który utworzył:

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

W tym samym katalogu znajduje się klucz prywatny: kto go skopiuje, może podszywać się pod twoją stronę. Zauważ też, że nie otworzyłeś żadnego portu na routerze, bo Tor używa wyłącznie połączeń wychodzących. To wygodne dla tego, kto publikuje, i dlatego ten sam system może posłużyć atakującemu do utrzymania dostępu do sieci.

## Tor w firmie: jak go rozpoznać i ograniczyć

Atakujący używają Tora, żeby ukryć, skąd przychodzą, i żeby komunikować się z zainfekowanymi komputerami. W [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/) to technika **T1090.003**, [proxy](/pl/artykuly/proxy/) wieloprzeskokowe.

Tego, kto **wchodzi** na twoją stronę przez Tor, da się rozpoznać, bo węzły wyjściowe są publiczne:

```bash
# Pobiera adresy węzłów wyjściowych Tora
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Zlicza wizyty przychodzące z tych węzłów, adres po adresie
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

Wiele prób logowania z tych węzłów zasługuje na blokadę na stronie logowania. Blokowanie całej strony z kolei odcina też tych, którzy używają Tora ze względu na prywatność.

Połączeń **wychodzących** z sieci wewnętrznej do Tora szuka się na komputerach: program `tor` lub `proxychains`, którego nikt nie instalował, albo ciągłe zaszyfrowane połączenia z wieloma nieznanymi adresami. Na serwerze prawie nigdy nie ma ku temu uzasadnienia.

## Legendy o dark web: co jest prawdą, a co nie

Wokół dark web od lat krążą opowieści, które zbudowały jego mroczną sławę, ale słabo wytrzymują konfrontację z faktami.

**Red Room.** Najbardziej rozpowszechniona legenda mówi o ukrytych stronach, na których można na żywo oglądać ekstremalną przemoc, płacąc kryptowalutą. Mimo dziesiątek relacji w sieci nie ma wiarygodnych publicznych dowodów, że taki Red Room kiedykolwiek działał tak, jak opisano. Większość udokumentowanych przypadków okazała się oszustwem: ofiara ma zapłacić za transmisję, która potem nie istnieje, a po tym następują kolejne żądania pieniędzy.

**Płatni zabójcy.** Na przestrzeni lat różne strony .onion ogłaszały, że przyjmują zlecenia zabójstw. Śledztwa, które je objęły, nigdy nie udokumentowały przypadku, w którym zabójstwo faktycznie wykonano przez jedną z tych usług. Prawie wszystkie okazały się przekrętami na wyłudzenie pieniędzy od łatwowiernych. W niektórych przypadkach osoba próbująca zlecić takie zabójstwo i tak trafiała przed sąd za samą próbę.

**Sekretne „poziomy” internetu.** Bardzo popularna na forach i w filmach historia opisuje sieć jako podzieloną na coraz bardziej ukryte i niebezpieczne warstwy. Nie odpowiada żadnej rzeczywistej strukturze technicznej, bo internet nie jest zorganizowany w poziomy. Powstała jako czysta creepypasta, ta sama kategoria miejskiej legendy internetowej, do której należy Red Room.

Wspólny wątek jest zawsze ten sam: strach i ciekawość to idealna przynęta na oszustwo. Kto wchodzi na dark web, spodziewając się najgorszego, często odkrywa, że realne ryzyko jest znacznie bardziej banalne: dać się oszukać, zainfekować albo zidentyfikować, a nie to, co opisują krążące w sieci horrory.

## Czy dark web jest nielegalny?

Nie, i warto to jasno powiedzieć, bo to najczęściej źle rozumiany punkt całego tematu. Korzystanie z Tora i wchodzenie na dark web nie jest przestępstwem w Polsce ani w większości krajów świata. Wyjątkiem są państwa takie jak Chiny, Rosja, Iran i Turcja, gdzie sama sieć Tor jest ograniczana lub zakazana. Nielegalne pozostają konkretne działania podejmowane już w jej obrębie: kupno nielegalnych towarów lub usług, dostęp do zakazanych treści albo ich rozpowszechnianie, oszustwa czy bezprawny dostęp do systemów informatycznych. To dokładnie te same czyny, które są przestępstwami także w pozostałej części internetu, a nie nowe reguły wynikające z kontekstu. „Trafiłem na to przypadkiem” nie jest skuteczną linią obrony, jeśli po natrafieniu na nielegalne treści świadomie je pobierasz, przechowujesz lub dalej rozpowszechniasz.

### Czy policja może cię namierzyć?

Tak, i zwykle bez łamania Tora. Znane śledztwa wykorzystują błędy: e-mail użyty o jeden raz za dużo, adres dostawy, płatność bitcoinami albo serwis prowadzony potajemnie przez policję, jak Hansa. Otwarcie legalnej strony .onion nie wpakuje cię w kłopoty. Kupno, sprzedaż lub pobranie nielegalnych materiałów już tak.

### Silk Road, najsłynniejszy rynek

Silk Road to przypadek, który przybliżył dark web wszystkim. Ross Ulbricht uruchomił go w 2011 roku a sprzedawano tam przede wszystkim narkotyki, za które płacono bitcoinami. W 2013 roku amerykańskie władze zamknęły stronę i aresztowały go w publicznej bibliotece w Kalifornii. W 2015 roku został skazany na dożywocie, a 21 stycznia 2025 roku otrzymał ułaskawienie od prezydenta Trumpa. Zdradziły go przede wszystkim ślady pozostawione poza Torem: we wczesnych wiadomościach o projekcie użył adresu e-mail ze swoim imieniem i nazwiskiem.

## Czy film „Unfriended: Dark Web” pokazuje prawdę?

Nie, to horror z 2018 roku: chłopak bierze laptop, który nie jest jego, i trafia na celownik grupy przestępczej. Film wykorzystuje prawdziwe nazwy i lęki, ale przemoc transmitowana na żywo za pieniądze należy do legend opisanych powyżej.

## FAQ

**Co to jest dark web?** To część internetu dostępna wyłącznie za pomocą specjalnego oprogramowania, np. Tora, zaprojektowana tak, by gwarantować anonimowość zarówno tym, którzy publikują, jak i tym, którzy przeglądają. To niewielka część szerszego deep web, czyli wszystkiego, czego wyszukiwarki nie indeksują.

**Jaka jest różnica między deep web a dark web?** Deep web to cała treść niezaindeksowana przez Google (e-maile, bazy danych, intranety firm) i w zdecydowanej większości w pełni legalna i codzienna. Dark web to jego konkretna podczęść, dostępna tylko przez Tora lub podobne oprogramowanie i zaprojektowana z myślą o zaawansowanej anonimowości.

**Jak wejść na dark web?** Pobierając Tor Browser z oficjalnej strony Tor Project, jedynego bezpiecznego źródła, i korzystając z niego jak ze zwykłej przeglądarki, z adresami .onion.

**Czy korzystanie z Tora jest legalne w Polsce?** Tak, na tej samej podstawie prawnej co każde inne oprogramowanie. Samo użycie Tora nie czyni żadnej działalności nielegalną. Przestępstwem może być konkretne zachowanie, a nie narzędzie użyte do jego realizacji.

**Co tak naprawdę jest w dark web?** Mieszanka legalnych usług na rzecz prywatności i wolności informacji (sygnalizowanie nieprawidłowości, lustrzane strony redakcji cenzurowanych gdzie indziej) oraz rynków i forów poświęconych nielegalnej działalności. Media eksponują tę drugą kategorię bardziej, niż wynikałoby to z rzeczywistego wykorzystania sieci.

**Czy korzystanie z dark web jest niebezpieczne?** Główne ryzyko nie jest prawne, lecz praktyczne: malware rozprowadzany przez pobrane pliki, oszustwa na marketplace'ach bez jakichkolwiek gwarancji oraz całkowity brak moderacji i kontroli jakości znalezionych treści.

**Czy do wejścia na dark web potrzebny jest VPN?** Nie. Tor Browser sam w sobie jest zaprojektowany tak, by był bezpieczny domyślnie, a sam Tor Project odradza łączenie go z VPN, chyba że umiesz poprawnie skonfigurować oba narzędzia razem.

**Czy Tor całkowicie ukrywa tożsamość?** Nie. Bardzo mocno utrudnia śledzenie ruchu, ale logowanie na osobiste konta, dane wpisane w formularzu czy wtyczka przeglądarki mogą nadal cię zidentyfikować. Anonimowość zależy także od zachowania, a nie tylko od narzędzia.

**Czy można używać Tora, nie wchodząc na dark web?** Tak. Większość osób korzystających z Tor Browser robi to, by anonimowo przeglądać zwykły internet, nigdy nie odwiedzając strony .onion. Tor i dark web to nie synonimy.

**Czy Google indeksuje dark web?** Nie. Strony .onion nie należą do tradycyjnego systemu DNS i nie są dostępne dla standardowych robotów wyszukiwarek. Potrzebne są dedykowane wyszukiwarki, które indeksują sieć Tor od środka.

**Czy Red Room naprawdę istnieje?** Nie ma wiarygodnych publicznych dowodów na istnienie działającego Red Room w sposób opisywany przez legendę. Większość udokumentowanych przypadków kojarzonych z tą nazwą okazała się oszustwem w celu wymuszenia pieniędzy.

**Jaka jest różnica między Torem a dark web?** Tor to oprogramowanie i sieć używane do anonimowego dotarcia do dark web, a dark web to zbiór treści i usług dostępnych przez tę sieć. Można używać Tora, nigdy nie dotykając dark web, ale nie da się wejść na dark web bez oprogramowania takiego jak Tor.
