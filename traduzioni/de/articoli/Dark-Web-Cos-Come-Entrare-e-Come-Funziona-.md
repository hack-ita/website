---
title: "Darknet: Was es ist, wie man reinkommt und was legal ist"
description: "Darknet erklärt: was es ist, der Unterschied zu Deep Web und Tor, wie man mit dem Tor-Browser reinkommt und was an den Red-Room-Legenden wirklich dran ist."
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
slug: darknet
keyword: darknet
ai_label: translated
---

# Darknet: Deep Web, Legalität und Sicherheit

Das Darknet umfasst Dienste und Inhalte, die auf Netzen liegen, die nicht direkt über das normale Web erreichbar sind – wie die .onion-Dienste des Tor-Netzes – und nur mit speziellen Programmen aufgerufen werden. Es ist weder von Haus aus ein Unterschlupf für Kriminelle noch einfach „der gefährliche Teil des Internets“. Es ist eine Netzebene mit ganz bestimmten technischen Eigenschaften – Anonymität für Veröffentlichende und Surfende –, und sie taugt genauso dazu, einen Journalisten zu schützen, wie dazu, gestohlene Daten zu verkaufen. Ob etwas legal ist, entscheidet die Nutzung, nicht der Zugang an sich.

**Kurz gesagt:**

* **[Deep Web](/de/artikel/deep-web/)** — alles, was Suchmaschinen nicht indexieren (E-Mails, Intranets, Datenbanken): meistens legal und alltäglich
* **Dark Web (Darknet)** — der Teil des Deep Web, der nur mit speziellen Programmen erreichbar ist und auf Anonymität ausgelegt wurde
* **Overlay-Netz** — genau genommen heißt nur dieses Netz Darknet, auf dem das Dark Web läuft (Tor ist das verbreitetste); im Alltag werden Darknet und Dark Web aber gleichbedeutend verwendet
* **Tor** — das meistgenutzte Anonymisierungsnetz, um das Darknet zu erreichen, über Onion-Routing
* **.onion** — die Adresse von Seiten, die nur innerhalb des Tor-Netzes erreichbar sind
* **Legalität** — Tor zu nutzen und ins Darknet zu gehen ist kein Delikt; strafbar sind die illegalen Aktivitäten, die dort eventuell stattfinden

## Surface Web, Deep Web und Dark Web: die Unterschiede

Deep Web und Darknet werden fast überall als Synonyme verwendet, beschreiben aber verschiedene Ebenen desselben Drei-Schichten-Modells.

| Ebene | Was dazugehört | Wie man zugreift |
| ----- | -------------- | ---------------- |
| Surface Web | Die Seiten, die Google und andere Suchmaschinen indexieren – das, was du jeden Tag besuchst | Normaler Browser |
| Deep Web | Alles, was NICHT indexiert ist: dein E-Mail-Postfach, das Online-Banking, Online-Patientenakten, eine interne Unternehmensdatenbank, ein Artikel hinter einer Paywall | Direkter Zugang oder Login, keine spezielle Software |
| Darknet | Ein bestimmter und viel kleinerer Teil des Deep Web, der genau dafür gebaut ist, ohne spezielle Software unerreichbar zu bleiben und Anonymität für Veröffentlichende und Besuchende zu garantieren | Spezielle Software wie Tor Browser |

Das Deep Web ist in der überwiegenden Mehrzahl der Fälle völlig legal und alltäglich, es ist nur nicht öffentlich: Dein Webmail ist nicht „Darknet“, bloß weil Google es nicht indexiert. Jedes Darknet ist Deep Web, aber das Deep Web ist fast vollständig etwas anderes.

## Wie es funktioniert: Tor und das Onion-Routing

Der häufigste Weg ins Darknet führt über **Tor** (The Onion Router), ein Anonymisierungsnetz, das aus einem Projekt der US-Marine hervorging und heute vom Tor Project gepflegt wird, einer gemeinnützigen Organisation. Namensgeber ist das Prinzip **Onion-Routing**: Der Datenverkehr wird in mehrere Verschlüsselungsschichten gepackt, eine für jeden Knoten, den er durchläuft. Bei einer normalen Internetseite läuft die Verbindung über drei Relays: einen Eingangsknoten, einen Zwischenknoten und einen Austrittsknoten, der zum übrigen Internet hin offen ist. Jeder Knoten entfernt eine Verschlüsselungsschicht und kennt nur den Schritt davor und den danach, nie den ganzen Weg.

Bei .onion-Diensten funktioniert das anders: Client und Dienst bauen jeweils einen eigenen Kreis aus drei Relays zu einem zufällig gewählten **Rendezvous-Punkt** auf, insgesamt also rund sechs Hops. Und es gibt keinen Austrittsknoten, weil die Verbindung das Tor-Netz nie verlässt. Das ist der Grund, warum Onion-Dienste auch auf Seite des Betreibers geschützt bleiben, nicht nur für Besuchende.

Tor **garantiert keine perfekte Anonymität**. Wirklich geschützt bleibt deine Identität nur, wenn du dich nicht mit persönlichen Konten anmeldest, keine identifizierenden Daten in Formulare einträgst, keine Plugins oder Erweiterungen im Browser installierst (sie können die Schutzmaßnahmen umgehen) und Dienste wie Torrents nicht über das Netz laufen lässt, denn die legen trotzdem deine echte IP-Adresse offen.

Seiten, die nur innerhalb dieses Netzes erreichbar sind, haben Adressen, die auf **.onion** enden statt auf .com oder .de. Das sind Zeichenfolgen, die aus dem kryptografischen Schlüssel des Dienstes selbst erzeugt werden und bei keiner zentralen Stelle registriert sind wie normale Domains. Sie gehören nicht zum normalen DNS-System: Ein herkömmlicher Browser weiß gar nicht, wie er sie auflösen soll, und erreichbar sind sie nur über das Tor-Netz.

## Wie komme ich über den Tor-Browser ins Darknet?

Der Standardweg ist, den **[Tor Browser](https://www.torproject.org/)** von der offiziellen Seite des Tor Project herunterzuladen. Das ist die einzige sichere Quelle, denn veränderte Kopien, die anderswo verteilt werden, sind ein häufiger Träger von Malware. Die Installation ist genauso wie bei jedem anderen Browser. Einmal geöffnet, leitet er automatisch den gesamten Datenverkehr über das Tor-Netz und erlaubt dir, sowohl normale .com- und .de-Seiten (anonym) als auch .onion-Seiten zu besuchen. Auf dem iPhone veröffentlicht das Tor Project keine offizielle App. Als Alternative empfiehlt es **Onion Browser**, von Dritten entwickelt, aber ausdrücklich vom Tor Project für iOS unterstützt.

Wenige praktische Regeln verringern die meisten konkreten Risiken:

* **Lade keine Dateien** von unbekannten .onion-Seiten herunter: In diesem Umfeld ist das der häufigste Infektionsweg überhaupt.
* **Verwende keine echten Zugangsdaten** und melde dich beim Surfen im Darknet nicht mit persönlichen Konten an.
* **Installiere keine Plugins oder Erweiterungen** im Tor Browser: Sie können den Schutz aushebeln, den das Netz von Haus aus bietet.
* **Glaube nicht alles, was du liest**: Weil niemand kontrolliert, wer veröffentlicht, ist das Darknet ein fruchtbarer Boden für Betrug, noch mehr als für echte illegale Inhalte.

Zum Thema VPN eine Klarstellung, die einen weit verbreiteten Rat im Netz widerlegt: Das Tor Project selbst **rät davon ab**, ein VPN mit Tor zu kombinieren, es sei denn, du weißt genau, wie man beides konfiguriert. Eine schlecht gemachte Kombination kann die Anonymität eher verringern als erhöhen. Für normales Surfen genügt der Tor Browser allein: Er ist schon in der Standardeinstellung auf Sicherheit ausgelegt.

### Tor vs. VPN: Das ist nicht dasselbe

|  | Tor | VPN |
| --- | --- | --- |
| Leitet den Datenverkehr über | Drei (oder mehr) unabhängige Relays | Einen einzelnen Server des Anbieters |
| Greift auf .onion-Seiten zu | Ja | Nein |
| Wem man vertrauen muss | Kein einzelner Knoten sieht den ganzen Weg | Der VPN-Anbieter sieht deinen gesamten Datenverkehr |
| Geschwindigkeit | Langsamer | Meist schneller |
| Hauptziel | Anonymität und Widerstand gegen Zensur | Privatsphäre der Verbindung gegenüber deinem ISP |

Ein VPN verbirgt deinen Datenverkehr vor deinem Internetanbieter, doch der VPN-Anbieter selbst kann ihn sehen. Tor verteilt das Vertrauen auf mehrere unabhängige Knoten, ist aber langsamer und verbirgt allein nicht vor deinem ISP, dass du Tor nutzt. Das sind Werkzeuge mit unterschiedlichen Zielen, keines ersetzt das andere.

### Darknet-App fürs Handy: So kommst du vom Telefon rein

Auf **Android** gibt es den offiziellen Tor Browser: Du installierst ihn über den Google Play Store oder die Seite des Tor Project. Auf dem **iPhone** nimmst du Onion Browser, die App, die das Tor Project empfiehlt.

In den Stores findest du viele Apps mit Namen wie „Darknet-Browser“, die mit Tor nichts zu tun haben. Prüfe immer, wer sie veröffentlicht. Für das Handy gelten dieselben Regeln wie für den Computer, mit einer zusätzlichen: Öffne heruntergeladene Dateien nicht mit anderen Apps, denn die verbinden sich ohne Tor.

### Prüfen, ob dein Tor Browser echt ist

Das Tor Project signiert jede Datei. Mit diesen Befehlen unter Linux holst du seinen Schlüssel und prüfst den Installer. Die Dateinamen ändern sich mit jeder Version, also verwende die, die du heruntergeladen hast:

```bash
# Schlüssel der Tor-Browser-Entwickler importieren
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Schlüssel in einer Datei speichern
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Signatur der heruntergeladenen Datei prüfen
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

Wenn du `Good signature` liest, ist die Datei echt. Bei jedem anderen Ergebnis installiere sie nicht.

### Zusätzliche Sicherheitsstufen

Der Tor Browser hat einen integrierten Sicherheitsregler (Einstellungen → Datenschutz & Sicherheit → Sicherheitsstufe). Auf der höchsten Stufe deaktiviert er JavaScript auf allen Seiten. Das verkleinert die Angriffsfläche für Exploits im Browser deutlich, auf Kosten einiger interaktiver Funktionen der Seiten. Wer höhere Ansprüche an Anonymität hat, geht oft über den Tor Browser hinaus: **Whonix** leitet den gesamten Systemverkehr (nicht nur den des Browsers) über Tor, und zwar über zwei getrennte virtuelle Maschinen. So kann auch eine kompromittierte Anwendung die echte IP-Adresse nicht versehentlich an Tor vorbei preisgeben. Für eine gelegentliche Nutzung ist **Tails** die verbreitetste Alternative: ein Live-System, das man von einem USB-Stick startet und das auf dem verwendeten Computer keine Spuren hinterlässt.

## Was sind .onion-Seiten?

Eine .onion-Adresse wird beim Erstellen automatisch aus dem öffentlichen Schlüssel des Dienstes erzeugt. Deshalb wirkt sie wie eine zufällige Zeichenfolge (in der aktuellen Protokollversion 56 Zeichen) statt wie ein frei gewählter Name. Dieses Design macht eine zentrale Stelle überflüssig, die Adressen vergibt: Jeder kann einen .onion-Dienst anlegen, ohne ihn irgendwo zu registrieren. Es hat aber eine direkte Folge dafür, wie man diese Seiten findet. Es gibt kein öffentliches Verzeichnis, und eine Adresse muss direkt weitergegeben oder über eine spezielle Suchmaschine gefunden werden.

## .onion-Seiten finden

Es gibt kein öffentliches, durchsuchbares Verzeichnis der .onion-Adressen, deshalb gibt es mehrere Wege. Am zuverlässigsten ist die direkte Quelle: Viele Dienste veröffentlichen ihre .onion-Adresse offen auf der offiziellen Seite, oder sie verweisen über **Onion-Location** darauf. Das ist eine HTTP-Kopfzeile, die der Tor Browser automatisch erkennt und die dir anbietet, beim Aufrufen aus dem normalen Web auf die .onion-Version umzuleiten.

**Darknet-Suchmaschinen.** Als Alternative gibt es eigene Suchmaschinen, die innerhalb des Tor-Netzes crawlen. **Ahmia** gehört zu den bekanntesten, weil es die schlimmsten Inhalte, etwa Darstellungen von Kindesmissbrauch, ausdrücklich herausfiltert. Diese Gestaltungsentscheidung teilen nicht alle Darknet-Suchmaschinen. Die strukturelle Grenze bleibt dieselbe: Eine Suchmaschine kann nur indexieren, was sie über bekannte Links erreicht, und viele .onion-Dienste bleiben unerreichbar, gerade weil sie so gebaut sind.

Ein weiterer Name, der oft fällt, ist **The Hidden Wiki**, eines der bekanntesten und langlebigsten .onion-Verzeichnisse der Darknet-Geschichte. Anders als Ahmia filtert es aber nichts. Es mischt ohne Unterschied Links zu legitimen Diensten und zu illegalen Inhalten und wurde mehrfach von gefälschten Versionen geklont, die Daten der Besuchenden stehlen sollten. Genau deshalb ist es kein empfehlenswerter Ausgangspunkt. Eine gefilterte Suchmaschine oder die direkte Quelle eines Dienstes sind sicherere Wahlen.

## Sichere Darknet-Seiten zum Besuchen

**Eine offizielle Darknet-Seite gibt es nicht.** Das Darknet hat keinen Eigentümer. Wer sich als „offizielle Seite“ oder „Darknet .com“ ausgibt, nutzt den Namen, um Besuche anzulocken. Es gibt aber bekannte Seiten, die zusätzlich eine .onion-Version haben:

| Seite | Was du dort findest |
| --- | --- |
| BBC News und Deutsche Welle | Nachrichten, auch dort lesbar, wo sie zensiert werden |
| ProPublica, The Guardian, The New York Times | Journalismus und Recherchen |
| SecureDrop | Briefkästen, über die Redaktionen Dokumente anonym empfangen |
| Ahmia | Eine Suchmaschine, die die schlimmsten Inhalte herausfiltert |
| Tor Project | Offizielle Programme und Anleitungen |

Um dorthin zu gelangen, öffne die normale Seite mit dem Tor Browser. Wenn eine .onion-Version existiert, erscheint in der Leiste ein Button, um dorthin zu wechseln. Das ist sicherer, als eine Adresse aus einer Liste zu kopieren, denn falsche Kopien ändern nur wenige der 56 Zeichen.

## Was man im Darknet findet

Die Inhalte teilen sich grob in zwei Kategorien. Die zweite nimmt viel mehr mediale Aufmerksamkeit ein, obwohl sie nicht unbedingt die verbreitetere ist:

**Legitime Nutzung.** Whistleblowing-Plattformen wie SecureDrop, die Redaktionen wie die New York Times und der Guardian nutzen, um Dokumente von anonymen Quellen sicher zu empfangen, und **GlobaLeaks**, ein ähnliches Framework, das auch im Antikorruptionsbereich eingesetzt wird. **OnionShare**, ein Open-Source-Tool, um Dateien anonym über das Tor-Netz zu teilen, ohne Drittserver. .onion-Spiegel von Seiten, die auch unter Zensur erreichbar bleiben sollen: BBC News, ProPublica und sogar Facebook betreiben aus diesem Grund einen eigenen .onion-Dienst. Foren von Aktivisten, politischen Dissidenten und Journalisten, die unter Regimen arbeiten, die das Tor-Netz selbst einschränken (China, Russland, Iran, Türkei). Eine wenig bekannte technische Besonderheit: Nicht alle .onion-Seiten sind gleich öffentlich. Ein Dienst kann neben der Adresse einen Authentifizierungsschlüssel verlangen und bleibt damit für alle unsichtbar und unzugänglich, die ihn nicht direkt vom Betreiber erhalten haben.

**Illegale Nutzung.** Märkte, die gestohlene Daten verkaufen, kompromittierte Zugangsdaten (oft das Ergebnis einer erfolgreichen Phishing-Kampagne), einsatzbereite Malware, Drogen, Waffen und gefälschte Waren. Foren von Black Hats, in denen Exploits und kompromittierte Zugänge gekauft und verkauft werden. Die bekanntesten Marktplätze dieser Art, vor allem Silk Road und AlphaBay, wurden von internationalen Polizeieinsätzen zerschlagen: Die Betreiber wurden verhaftet und die Gelder beschlagnahmt. Dream Market hingegen stellte 2019 unter weniger klaren Umständen den Betrieb ein. Diese Fälle zeigen die Instabilität krimineller Marktplätze, die ihren Betrieb plötzlich einstellen können, infolge von Polizeiaktionen, Beschlagnahmungen oder Entscheidungen ihrer eigenen Betreiber. Im Darknet gibt es außerdem Inhalte und Aktivitäten von äußerster Schwere, darunter Material im Zusammenhang mit sexueller Ausbeutung von Minderjährigen, das Gegenstand internationaler Ermittlungen und Gegenmaßnahmen ist. Diese Phänomene gehen über das Ziel dieses Beitrags hinaus und werden nur der Vollständigkeit halber erwähnt.

## Darknet-Seiten

**Hinweis:** Die in diesem Artikel genannten Darknet-Marktplätze werden ausschließlich zu Informations-, Bildungs- und Forschungszwecken im Bereich Cybersicherheit und Threat Intelligence aufgeführt. Ziel ist es, die Entwicklung krimineller Aktivitäten im Netz zu dokumentieren, ihre Risiken zu analysieren und Leser wie Fachleute für Cyberbedrohungen zu sensibilisieren. HackITA bewirbt, unterstützt und fördert weder die Nutzung dieser Plattformen noch den Kauf illegaler Waren und Dienstleistungen. Zugangslinks, Onion-Adressen oder Hinweise zur Abwicklung von Transaktionen gibt es hier nicht.

### Darknet-Marktplätze, die 2026 beobachtet wurden

Im Darknet gibt es zahlreiche Marktplätze für illegalen Handel. Einige sind international tätig, andere richten sich vor allem an bestimmte Regionen oder Sprachgemeinschaften.

Im Folgenden stehen einige der Marktplätze, die in den 2026 veröffentlichten Beobachtungen und Analysen am häufigsten genannt werden. Sie sind nur zu Dokumentations- und Forschungszwecken aufgeführt: Die Nennung ist keine Empfehlung, keine Bewertung der Zuverlässigkeit und keine Einladung zur Nutzung.

### Westliche und internationale Marktplätze

| Marktplatz | Region und allgemeine Merkmale | Gemeldeter Status |
| --- | --- | --- |
| **TorZon Market** | Marktplatz mit breitem Angebot und internationaler Präsenz. | In Beobachtungen vom November 2026 als online gemeldet; vom UNODC unter den wichtigsten verbliebenen westlichen Märkten genannt. |
| **WeTheNorth** | Marktplatz mit überwiegend kanadischer Ausrichtung. | Am 24. November 2026 als online gemeldet. |
| **Black Ops** | Marktplatz mit breitem Angebot und einem bedeutenden Anteil digitaler Produkte. | Am 24. November 2026 als online gemeldet. |
| **Catharsis** | Marktplatz im internationalen Ökosystem der Untergrundmärkte. | Am 24. November 2026 als online gemeldet. |
| **Mars Market** | Marktplatz, der nach der Zersplitterung der früheren großen Märkte auftauchte. | Am 24. November 2026 als online gemeldet. |
| **Vortex** | Marktplatz, der in mehreren Beobachtungsverzeichnissen geführt wird. | Am 19. November 2026 als online gemeldet. |
| **Omega** | Marktplatz, der in Beobachtungen des Untergrund-Ökosystems auftaucht. | Am 19. November 2026 als online gemeldet. |
| **CannaExpress (CannaEx)** | Nischenmarktplatz, der in Fachverzeichnissen geführt wird. | Am 19. November 2026 als online gemeldet; Einordnung des Angebots noch zu prüfen. |
| **Atlas Market** | Marktplatz, der von Beobachtungssystemen für Untergrundplattformen erfasst wird. | Am 24. November 2026 als online gemeldet; kaum öffentliche Informationen. |
| **Flugsvamp 4.0** | Schwedischer Marktplatz, auch dokumentiert im Bericht des CAN, des schwedischen Zentralverbands für Aufklärung über Alkohol und andere Drogen. | In einem Bericht von 2026 dokumentiert und am 24. November 2026 als online gemeldet. |
| **DrugHub** | Marktplatz, der vor allem mit dem Handel illegaler Substanzen verbunden wird. | Status uneindeutig: Einige Beobachter melden ihn als online, andere führten ihn im November 2026 als offline. |
| **Awazon** | Marktplatz, der 2025 auftauchte und noch in einigen Fachverzeichnissen genannt wird. | Von DNM Watch als aktiv geführt, aber kaum dokumentiert und nicht ausreichend unabhängig bestätigt. |

### Marktplätze im russischsprachigen Ökosystem

Untergrundmarktplätze beschränken sich nicht auf westliche Plattformen. Ein sehr großer Teil der kriminellen Wirtschaft im Darknet entfällt auf überwiegend russischsprachige Märkte.

Laut einer im Oktober 2026 veröffentlichten Analyse von TRM Labs entfielen auf dieses Ökosystem rund 95 % des wirtschaftlichen Volumens, das zwischen Januar und September 2026 auf den untersuchten Darknet-Märkten erfasst wurde, Monero-Transaktionen nicht eingerechnet.

| Marktplatz | Region und allgemeine Merkmale | Dokumentierte Aktivität |
| --- | --- | --- |
| **Kraken Market** | Einer der wichtigsten russischsprachigen Marktplätze, stark vertreten in der Schattenwirtschaft Osteuropas. | In der Analyse vom Oktober 2026 von TRM Labs als größter derzeit aktiver Darknet-Marktplatz bezeichnet. |
| **Blacksprut** | Marktplatz aus dem russischsprachigen Ökosystem. | Rund 140 Millionen Dollar Transaktionsvolumen, von TRM Labs zwischen Januar und September 2026 erfasst. |
| **Mega Darknet Market** | Marktplatz aus dem russischsprachigen Ökosystem, entstanden nach der Schließung von Hydra. | Rund 90 Millionen Dollar Transaktionsvolumen, im selben Zeitraum erfasst. |
| **OMG!OMG!** | Marktplatz, der vor allem dem russischsprachigen Ökosystem zugerechnet wird. | Rund 50 Millionen Dollar Transaktionsvolumen, im selben Zeitraum erfasst. |

Die Zahlen zu diesen letzten Marktplätzen beschreiben Transaktionen, die im genannten Zeitraum beobachtet wurden. Sie sagen nichts darüber aus, ob die Plattformen in diesem Moment erreichbar sind.

### Wie unbeständig und wie verlässlich Marktplätze sind

Dass ein Marktplatz in Fachverzeichnissen steht, garantiert nicht, dass er noch in Betrieb ist, dass seine Betreiber echt sind oder dass der Handel normal weiterläuft.

Zu bedenken sind auch plötzliche Schließungen, Beschlagnahmungen und sogenannte *Exit-Scams*, bei denen die Betreiber den Betrieb einstellen und mit dem Geld der Nutzer verschwinden.

Zu den wichtigsten Beispielen der letzten Jahre gehören:

* **Abacus Market**: Betrieb im Juli 2025 eingestellt, wahrscheinlich ein Exit-Scam.
* **Archetyp Market**: im Juni 2025 bei einem Einsatz unter Leitung der deutschen Polizei abgeschaltet.
* **DarkMatter**: 2026 als Exit-Scam gemeldet.
* **Nexus Market**: im September 2026 als Exit-Scam gemeldet.

Diese Fälle zeigen, wie instabil dieses Ökosystem ist und wie schnell sich die Kräfteverhältnisse zwischen den Plattformen verschieben können.

Wer in der Cybersicherheit oder der Threat Intelligence arbeitet, kann aus der Beobachtung dieser Umgebungen nützliche Erkenntnisse gewinnen: über die Entwicklung der Bedrohungen, den Umlauf kompromittierter Daten und die Dynamik der organisierten Cyberkriminalität.

###### *Hinweis zur Methode: Die angegebenen Status beruhen auf Beobachtungen und Meldungen, die an bestimmten Tagen im November 2026 vorlagen. Die Informationen stammen aus öffentlichen Beobachtungs- und Analysequellen, nicht aus einer Zertifizierung der Plattformen. Onion-Adressen, Mirrors oder Zugangsanleitungen werden nicht angegeben.*

## Die Schattenwirtschaft: Nicht nur Drogen

Das Bild von Märkten, die nur illegale Substanzen verkaufen, ist inzwischen verkürzt. Ein großer Teil des modernen Cybercrime dreht sich um Zugänge und Daten, nicht um physische Waren. Wer versteht, wie das funktioniert, sieht auch, warum bestimmte Angriffe wie eine Kette ablaufen, statt als Tat eines einzelnen Kriminellen.

| Was gehandelt wird | Was es bedeutet |
| --- | --- |
| Zugangsdaten und Session-Cookies | Benutzernamen, Passwörter und Sitzungstoken, die über Malware, Phishing oder Datenlecks gestohlen wurden. Ein gültiges Session-Cookie erlaubt, einen bereits authentifizierten Zugang wiederzuverwenden, ohne das Passwort zu kennen |
| Initial Access | Ein bereits erlangter Zugang zu einem Firmennetz (VPN, RDP, privilegiertes Konto), verkauft von dem, der ihn kompromittiert hat, an den, der ihn später ausnutzt. Wer eindringt und wer angreift, sind oft verschiedene Personen |
| Exploits und Schwachstellen | Code oder Informationen, um noch nicht behobene Lücken (0-Day) oder bereits bekannte (n-Day) auszunutzen. Der Wert hängt stark von der Schwere und der Verbreitung der betroffenen Software ab |
| Leak-Seiten von Ransomware | .onion-Seiten, auf denen eine Gruppe Daten veröffentlicht oder deren Veröffentlichung androht, die sie von einem Unternehmen gestohlen hat, das nicht zahlen wollte. Das ist das bekannte Modell der doppelten Erpressung |

Diese Aufteilung der Rollen (wer den Zugang beschafft, wer ihn kauft, wer den Angriff führt, wer die Erpressung betreibt) zeigt besonders anschaulich, wie organisierte Cyberkriminalität heute tatsächlich funktioniert. Das ist eine Lieferkette mit unterschiedlichen Spezialisierungen, nicht die Arbeit eines einzelnen Hackers in einem dunklen Raum.

### Darknet und Telegram

Ein Teil dieses Handels ist auf **Telegram** abgewandert: Kanäle und Bots verkaufen gestohlene Karten, Passwörter und günstige Malware. Kaspersky hat zwischen 2021 und 2024 über 800 gesperrte Kanäle verfolgt und ein Wachstum der Sperrungen beobachtet. Die hochpreisigen Verkäufe laufen weiterhin in den Foren des Darknet, wo Reputation zählt. Telegram ist allerdings nicht das Darknet: Man öffnet es mit einer normalen App, und es ist an eine Telefonnummer gebunden.

## Wie du erfährst, ob deine Daten im Darknet auftauchen

Dafür musst du nicht ins Darknet. Gib deine E-Mail-Adresse bei **[Have I Been Pwned](/de/artikel/have-i-been-pwned/)** (`haveibeenpwned.com`) ein, einem kostenlosen Dienst. Er zeigt dir, in welchen Datenlecks sie auftaucht. Den **Dark-Web-Report von Google gibt es nicht mehr**: Die Scans wurden am 15. Januar 2026 eingestellt, und der Dienst wurde am 16. Februar geschlossen.

Wenn du deine E-Mail-Adresse findest:

1. Ändere das Passwort dieser Seite und aller anderen, auf denen du es wiederverwendet hast.
2. Aktiviere den zweiten Faktor, zuerst beim E-Mail-Konto.
3. Beende die Sitzungen auf deinen anderen Geräten: Ein neues Passwort beendet sie nicht immer.
4. Wenn Kartendaten betroffen sind, sperre die Karte bei der Bank.

Daten aus dem Darknet zu löschen ist nicht möglich, und wer das gegen Bezahlung verspricht, kann es nicht halten. Du kannst sie nur wertlos machen. Was nach einem Datenleck zu tun ist, erklärt der Leitfaden zu Datenlecks.

## Der Mythos der totalen Anonymität: Zwei Dinge, die fast niemand weiß

Zwei weit verbreitete Überzeugungen zum Darknet sind in der Praxis falsch. Sie zu verstehen ist vielleicht der lehrreichste Teil dieses Beitrags.

**Mit Bitcoin zu bezahlen heißt nicht, anonym zu sein.** Jede Transaktion bleibt für immer im Klartext in der öffentlichen Blockchain gespeichert, und jeder kann sie einsehen. Forensik-Firmen arbeiten routinemäßig mit den Strafverfolgungsbehörden zusammen, um den Geldfluss zwischen Wallets nachzuzeichnen. Die Schwachstelle taucht fast immer dann auf, wenn jemand Kryptowährungen über eine regulierte Börse in Euro oder Dollar umtauscht, denn solche Börsen müssen ihre Nutzer von Gesetzes wegen identifizieren. Mehrere bedeutende Gerichtsverfahren, Silk Road eingeschlossen, wurden gelöst, indem man dem Geld in der Blockchain folgte, nicht dadurch, dass man Tor geknackt hätte.

**Ein Marktplatz, der normal funktioniert, ist keine Garantie für irgendetwas.** Der drastischste Fall ist Hansa Market. Als die niederländische Polizei ihn im Juni 2017 übernahm, schloss sie ihn nicht. Sie hielt ihn etwa einen Monat lang verdeckt in Betrieb, genau als Tausende Nutzer des gerade geschlossenen AlphaBay (koordinierte Schließung unter dem Namen Operation Bayonet) dorthin abwanderten, weil sie ihn für einen sicheren Zufluchtsort hielten. In diesen Wochen zeichnete die niederländische Polizei die Passwörter im Klartext auf und fing Bestellungen ab, bevor die Nachrichten mit PGP verschlüsselt wurden. Sie sammelte über 10.000 echte Lieferadressen, die dann an Europol weitergegeben wurden. Eine Seite, die Logins akzeptiert und Bestellungen normal abwickelt, kann in diesem Moment trotzdem von denen betrieben werden, die bereits gegen ihre Nutzer ermitteln.

## Labor: Eine eigene Test-.onion-Seite erstellen

Um wirklich zu verstehen, wie es funktioniert, erstelle selbst eine. Du brauchst eine Linux-Maschine mit einem Webserver, der nur lokal antwortet:

```bash
sudo apt install tor nginx
```

Füge diese zwei Zeilen in die Datei `/etc/tor/torrc` ein. Sie legen fest, wo die Schlüssel gespeichert werden und an welchen Port die Besuche weitergeleitet werden:

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Prüfe die Konfiguration, starte Tor neu und lies die Adresse aus, die Tor erzeugt hat:

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

Im selben Ordner liegt der private Schlüssel: Wer ihn kopiert, kann deine Seite vortäuschen. Beachte außerdem, dass du keinen Port am Router geöffnet hast, weil Tor nur ausgehende Verbindungen nutzt. Das ist praktisch für Veröffentlichende, und genau deshalb kann ein Angreifer dasselbe System nutzen, um sich einen Zugang zu einem Netzwerk offen zu halten.

## Tor im Unternehmen erkennen und eingrenzen

Angreifer nutzen Tor, um zu verbergen, woher sie kommen, und um mit infizierten Computern zu sprechen. In [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/) ist das die Technik **T1090.003**, Multi-hop-Proxy.

Wer von Tor aus **auf** deine Seite kommt, lässt sich erkennen, denn die Austrittsknoten sind öffentlich:

```bash
# Adressen der Tor-Austrittsknoten herunterladen
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Besuche zählen, die von diesen Knoten kommen, Adresse für Adresse
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

Viele Anmeldeversuche von diesen Knoten rechtfertigen eine Sperre auf der Login-Seite. Die ganze Seite zu sperren hingegen schließt auch Menschen aus, die Tor für ihre Privatsphäre nutzen.

Wer **aus** dem internen Netz Richtung Tor hinausgeht, den findet man auf den Computern: Anzeichen sind ein Programm `tor` oder `proxychains`, das niemand installiert hat, oder dauerhafte verschlüsselte Verbindungen zu vielen Adressen, die man nie gesehen hat. Auf einem Server gibt es dafür fast nie einen gültigen Grund.

## Darknet-Legenden: Was stimmt und was nicht

Rund ums Darknet kursieren seit Jahren Geschichten, die seinen finsteren Ruf geprägt haben, die einer Faktenprüfung aber kaum standhalten.

**Die „Red Rooms“.** Die verbreitetste Legende erzählt von versteckten Seiten, auf denen man live extreme Gewalt miterleben kann, wenn man mit Kryptowährung bezahlt. Trotz Dutzender Berichte online gibt es keine verlässlichen öffentlichen Belege, dass ein solcher Red Room je so funktioniert hat, wie beschrieben. Die meisten dokumentierten Fälle erwiesen sich als Betrug: Das Opfer soll für einen Stream bezahlen, den es dann nie gibt, gefolgt von weiteren Geldforderungen.

**Bezahlte Killer.** Mehrere .onion-Seiten haben im Laufe der Zeit behauptet, Auftragsmorde anzubieten. Die Ermittlungen dazu haben nie einen Fall dokumentiert, in dem tatsächlich ein Mord über einen dieser Dienste begangen wurde. Fast alle erwiesen sich als Betrug, um Menschen, die daran glaubten, Geld abzuknöpfen. In einigen Fällen wurde schon derjenige angeklagt, der sie beauftragen wollte, allein für den Versuch.

**Die „geheimen Ebenen“ des Internets.** Eine sehr beliebte Geschichte in Foren und Videos beschreibt das Netz als in immer verborgenere und gefährlichere Ebenen geteilt. Sie entspricht keiner realen technischen Struktur, denn das Internet ist nicht in Ebenen organisiert. Sie entstand als reine Creepypasta, eine Form moderner Internet-Sage, zu der auch die Red Rooms gehören.

Der rote Faden ist immer derselbe: Angst und Neugier sind der perfekte Köder für einen Betrug. Wer das Darknet mit dem Schlimmsten im Kopf betritt, stellt oft fest, dass das reale Risiko viel banaler ist. Man wird betrogen, infiziert oder identifiziert. Mit den Horrorgeschichten aus dem Netz hat das wenig zu tun.

## Ist das Darknet illegal?

Nein, und das sollte man klarstellen, denn es ist der am häufigsten missverstandene Punkt des ganzen Themas. Tor zu nutzen und ins Darknet zu gehen ist in Deutschland und in den meisten Ländern der Welt kein Delikt. Ausnahmen sind Staaten wie China, Russland, Iran und die Türkei, in denen das Tor-Netz selbst eingeschränkt oder verboten ist. Strafbar bleiben die konkreten Aktivitäten, die man dort eventuell ausführt: Waren oder Dienste illegal kaufen, verbotene Inhalte aufrufen oder verbreiten, Betrug begehen oder unbefugt auf Computersysteme zugreifen. Das sind genau dieselben Delikte, die auch im übrigen Internet strafbar sind, keine neuen Regeln, die nur wegen des Kontexts gelten. „Ich habe das zufällig gefunden“ schützt rechtlich nicht, wenn man illegale Inhalte, sobald man sie findet, bewusst herunterlädt, speichert oder weiterverbreitet.

### Kann die Polizei dich aufspüren?

Ja, und meistens ohne Tor zu knacken. Die bekannten Ermittlungen nutzen Fehler aus: die eigene E-Mail-Adresse, die man einmal zu oft benutzt hat, eine Lieferadresse, eine Zahlung in Bitcoin oder eine Seite, die heimlich von der Polizei betrieben wird, wie Hansa. Eine legale .onion-Seite aufzurufen bringt dich nicht in Schwierigkeiten. Illegales Material zu kaufen, zu verkaufen oder herunterzuladen schon.

### Silk Road: der bekannteste Darknet-Marktplatz

Silk Road ist der Fall, der das Darknet allen bekannt gemacht hat. Ross Ulbricht eröffnete den Marktplatz 2011 und verkaufte vor allem Drogen, bezahlt in Bitcoin. 2013 schlossen die US-Behörden die Seite und verhafteten ihn in einer öffentlichen Bibliothek in Kalifornien. 2015 wurde er zu lebenslanger Haft verurteilt, und am 21. Januar 2025 begnadigte ihn Präsident Trump. Verraten wurde er vor allem durch Spuren außerhalb von Tor: In den ersten Nachrichten zum Projekt hatte er eine E-Mail-Adresse mit seinem Namen verwendet.

## Darknet-Film „Unfriended: Dark Web“: Erzählt er die Wahrheit?

Nein, es ist ein Horrorfilm von 2018: Ein junger Mann nimmt einen Laptop, der ihm nicht gehört, und gerät ins Visier einer kriminellen Gruppe. Er verwendet echte Namen und Ängste, aber die Live-Gewalt gegen Bezahlung gehört zu den oben erklärten Legenden.

## FAQ

**Was ist das Darknet?** Es ist der Teil des Internets, der nur mit speziellen Programmen wie Tor erreichbar ist und auf Anonymität für Veröffentlichende und Surfende ausgelegt ist. Es ist ein kleiner Teil des größeren Deep Web, zu dem alles gehört, was Suchmaschinen nicht indexieren.

**Worin unterscheidet sich das Deep Web vom Darknet?** Das Deep Web umfasst alle Inhalte, die Google nicht indexiert (E-Mails, Datenbanken, interne Firmennetze), und ist größtenteils völlig legal und alltäglich. Das Darknet ist ein spezifischer Teilbereich davon, nur mit Tor oder ähnlicher Software erreichbar und auf erweiterte Anonymität ausgelegt.

**Wie kommt man ins Darknet?** Indem du den Tor Browser von der offiziellen Seite des Tor Project herunterlädst, der einzigen sicheren Quelle, und dann wie mit jedem anderen Browser .onion-Adressen aufrufst.

**Ist die Nutzung von Tor in Deutschland legal?** Ja, rechtlich gilt dasselbe wie für jede andere Software. Die Nutzung von Tor macht eine Aktivität allein nicht illegal. Strafbar wird das konkrete Verhalten, nicht das Werkzeug, mit dem es ausgeführt wird.

**Was findet man wirklich im Darknet?** Eine Mischung aus legitimen Diensten für Privatsphäre und Informationsfreiheit (Whistleblowing, Spiegel von anderswo zensierten Medien) und Märkten oder Foren für illegale Aktivitäten. Die mediale Wahrnehmung betont die zweite Kategorie stärker, als es der tatsächlichen Nutzung des Netzes entspricht.

**Was passiert, wenn man ins Darknet geht?** Das größte Risiko ist nicht rechtlich, sondern praktisch: Malware über Downloads, Betrug auf Marktplätzen ohne jede Garantie und das völlige Fehlen von Moderation oder Qualitätskontrolle bei jedem Inhalt.

**Brauche ich ein VPN, um ins Darknet zu kommen?** Nein, es ist nicht nötig. Der Tor Browser allein ist schon in der Standardeinstellung auf Sicherheit ausgelegt, und das Tor Project selbst rät davon ab, zusätzlich ein VPN zu nutzen, es sei denn, man weiß genau, wie man es zusammen mit Tor richtig konfiguriert.

**Verbirgt Tor die Identität vollständig?** Nein. Es verringert die Nachverfolgbarkeit des Datenverkehrs enorm. Eine Anmeldung mit persönlichen Konten, in Formulare eingegebene Daten oder ein Browser-Plugin können dich trotzdem identifizieren. Anonymität hängt auch vom Verhalten ab, nicht nur vom Werkzeug.

**Kann man Tor nutzen, ohne ins Darknet zu gehen?** Ja. Die meisten, die den Tor Browser verwenden, surfen damit anonym im normalen Web, ohne je eine .onion-Seite zu besuchen. Tor und Darknet sind keine Synonyme.

**Indexiert Google das Darknet?** Nein. .onion-Seiten gehören nicht zum traditionellen DNS-System und sind für die Crawler der Standardsuchmaschinen nicht erreichbar. Dafür braucht es eigene Suchmaschinen, die innerhalb des Tor-Netzes crawlen.

**Gibt es die Red Rooms wirklich?** Es gibt keine verlässlichen öffentlichen Belege, dass ein funktionierender Red Room so existiert, wie die Legende sie beschreibt. Die meisten dokumentierten Fälle, die mit diesem Namen in Verbindung stehen, erwiesen sich als Erpressungsbetrug.

**Was ist der Unterschied zwischen Tor und Darknet?** Tor ist die Software und das Netz, mit denen man anonym das Darknet erreicht. Das Darknet ist die Gesamtheit der Inhalte und Dienste, die über dieses Netz erreichbar sind. Man kann Tor nutzen, ohne je das Darknet zu berühren, aber ohne Software wie Tor kommt man nicht ins Darknet.
