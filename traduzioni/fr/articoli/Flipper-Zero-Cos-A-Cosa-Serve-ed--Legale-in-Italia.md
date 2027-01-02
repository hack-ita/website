---
title: "Flipper Zero : c'est quoi, à quoi ça sert et est-il légal ?"
description: "Flipper Zero : à quoi il sert, prix, alternatives et firmware. Guide des badges NFC et RFID, portails et BadUSB, avec ce qui est permis et interdit en France."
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
**Le Flipper Zero est un appareil de poche qui lit, enregistre et, dans certains cas, copie badges, télécommandes et autres signaux sans fil.** En France, l'acheter est légal : tout dépend de l'usage qu'on en fait. Vous trouverez ici le prix, les alternatives et le firmware, puis les essais pratiques pas à pas et les moyens de vous protéger.

## Qu'est-ce que le Flipper Zero ?

C'est un petit appareil avec écran, boutons et batterie, fabriqué par Flipper Devices. Il contient les antennes et les puces que l'on trouve d'habitude dans des outils séparés. Il lit un signal, l'enregistre et, quand la technologie le permet, le rejoue à la place de l'original.

Ce n'est pas une baguette magique : il fonctionne bien avec les technologies anciennes ou non chiffrées, beaucoup moins avec les modernes. La plupart des vidéos virales montrent des installations datées ou des scènes préparées.

## À quoi sert le Flipper Zero et ce qu'il contient

Le Flipper Zero sert à comprendre et à tester les objets qui communiquent à quelques mètres. Les spécialistes de la sécurité s'en servent pour montrer à un client qu'un badge peut être copié, ou qu'un port USB accepte n'importe quoi.

| Partie | Avec quoi il communique | Ce que l'on peut en faire |
| --- | --- | --- |
| Sub-GHz | Télécommandes de portails et de garages, capteurs radio | Écouter, enregistrer, rejouer là où c'est permis |
| NFC (13,56 MHz) | Badges récents, cartes de transport, tags | Lire, enregistrer, émuler |
| RFID (125 kHz) | Badges et porte-clés plus anciens | Lire, émuler, copier sur une carte vierge |
| Infrarouge | TV, climatiseurs, projecteurs | Télécommande universelle |
| iButton | Clés à contact de portes et de portails | Lire, enregistrer, émuler |
| USB et Bluetooth | Ordinateur | Fait office de clavier et tape des commandes (BadUSB) |
| GPIO | Cartes électroniques et modules externes | Connecter Wi-Fi, GPS ou un circuit à étudier |

Il peut aussi servir de clé de sécurité U2F, c'est-à-dire de second facteur pour se connecter à un compte en ligne.

## Est-il légal en France ?

**Oui : l'acheter et l'avoir sur soi est légal.** Il n'existe aucune interdiction sur l'appareil. Ce qui peut être illégal, c'est l'usage.

| Ce que vous faites | Est-ce permis ? |
| --- | --- |
| Lire un badge, un portail ou une télécommande qui vous appartiennent | Oui |
| Tester les systèmes d'un client avec une autorisation écrite | Oui, dans les limites fixées par écrit |
| Copier le badge du bureau sans demander à l'entreprise | Non, même si le badge est dans votre poche |
| Ouvrir un portail ou une porte qui ne vous appartient pas | Non, cela peut constituer un délit |
| Émettre sur des fréquences non autorisées ou perturber une communication | Non |

Chaque pays décide quelles fréquences vous pouvez utiliser. Le firmware officiel bloque lui-même les fréquences interdites dans votre zone. Un firmware qui retire ce blocage ne change pas la loi : c'est celui qui émet qui répond de ses actes. Avant un voyage, vérifiez les règles du pays de destination : au Brésil, par exemple, l'appareil a été saisi à la douane.

#### France : où se trouve la limite

L'acheter et le posséder sont légaux. Le Code pénal français sanctionne celui qui entre ou se maintient dans un système informatique d'autrui sans autorisation (articles 323-1 à 323-3). L'article 323-3-1 vise celui qui détient ou cède des outils adaptés à ces attaques sans motif légitime ; la recherche et la sécurité informatique comptent parmi les motifs admis. En pratique, si vous l'utilisez dans le cadre d'un travail, gardez sur vous l'autorisation écrite du client.

## Prix du Flipper Zero et où l'acheter

Sur la boutique officielle, le Flipper Zero coûte **169 dollars plus les frais de port**. Le prix peut varier selon le pays et la période. En Europe, des revendeurs comme Lab401 le vendent aussi. Ajoutez une microSD, car elle n'est pas dans la boîte.

- **Amazon** : ce sont en général des vendeurs tiers, pas Flipper Devices, qui vendent le Flipper Zero. Vérifiez qui expédie et combien cela coûte en plus.
- **AliExpress et Temu** : un Flipper Zero à prix très bas est presque toujours un **clone**, ou alors une coque ou un accessoire.
- **Occasion** : un Flipper Zero d'occasion coûte moins cher, mais faites-vous montrer la lecture d'un tag et une mise à jour complète, du début à la fin. Réinstallez ensuite vous-même le firmware officiel : vous ne savez pas ce qu'il y a dessus.

## Alternatives au Flipper Zero

Le choix dépend de ce que vous voulez faire, pas de ce qui coûte le moins cher :

| Appareil | Mieux que le Flipper pour | Moins bien pour |
| --- | --- | --- |
| LilyGO T-Embed CC1101 avec firmware Bruce | Wi-Fi déjà inclus, en plus du Sub-GHz et du NFC | Moins immédiat : vous installez et mettez à jour le firmware vous-même |
| Proxmark3 | Badges : il va beaucoup plus loin sur RFID et NFC | Ne fait que cela et demande de l'étude |
| HackRF One | Radio : reçoit et émet de 1 MHz à 6 GHz et affiche le spectre | Coût, encombrement et compétences requises |
| Smartphone avec NFC | Lire les tags les plus courants, gratuitement | Pas de 125 kHz ni de Sub-GHz |

Pour apprendre un peu de tout, le Flipper reste le plus simple. Si vous ne vous intéressez qu'aux badges, commencez par le Proxmark3.

### Flipper Zero 2 et Flipper One : est-ce la même chose ?

Non. Un **Flipper Zero 2** ne semble pas avoir été annoncé. Le **Flipper One**, présenté le 21 mai 2026 et financé sur Kickstarter en novembre, est un ordinateur Linux de poche. Il travaille sur les réseaux, le Wi-Fi et la 5G, pas sur les badges et les télécommandes : c'est un produit différent, pas le successeur. Si vous avez besoin de NFC, RFID et Sub-GHz, inutile de l'attendre.

### Kode Dot ou Flipper Zero : lequel choisir

Le **Kode Dot** est un petit ordinateur de poche avec écran couleur tactile, Wi-Fi et Bluetooth, né d'une collecte de fonds. On le programme avec Arduino IDE ou PlatformIO, et chaque programme devient une application. Il est conçu avant tout pour qui **construit** des projets.

Le Flipper Zero est conçu pour qui **analyse** des objets déjà existants : la partie Sub-GHz, RFID et NFC est prête à l'emploi et s'appuie sur des années de guides et d'applications. Pour les badges et les télécommandes, choisissez le Flipper ; pour créer votre propre appareil, choisissez le Kode Dot.

## Premier démarrage : microSD et mise à jour

1. **Insérez la microSD.** Sans elle, plusieurs applications ne peuvent rien enregistrer.
2. **Connectez le Flipper** à votre téléphone avec Flipper Mobile App, ou à l'ordinateur avec qFlipper.
3. **Installez la version Release**, la version stable. Les versions Dev et Release Candidate sont réservées à ceux qui font des essais.
4. **Vérifiez la zone.** La mise à jour reconnaît le pays et débloque les fréquences autorisées là-bas.
5. **Testez sur un objet à vous**, par exemple la carte de bus avec l'application NFC.

Si l'application Sub-GHz indique qu'une mise à jour est nécessaire, c'est que vous avez sauté la troisième étape.

## Comment utiliser le Flipper Zero : les essais pratiques

Les essais suivants valent pour vos propres objets ou pour un test d'intrusion autorisé. Les noms des menus sont en anglais, comme à l'écran.

### Copier un badge RFID à 125 kHz

Ce sont les badges les plus faciles : ils émettent un numéro fixe, sans mot de passe, à quiconque s'approche. Beaucoup de bureaux et de salles de sport les utilisent encore.

1. Ouvrez **125 kHz RFID**, choisissez **Read** et posez le badge contre l'arrière de l'appareil.
2. Appuyez sur **More**, puis **Save**, et donnez-lui un nom.
3. Depuis **Saved**, choisissez **Emulate** pour utiliser le Flipper comme badge.
4. Pour en faire une copie physique, choisissez **Write** et posez une carte vierge **T5577**.

Si rien n'est lu, le badge est probablement NFC. Si le message `Successfully written` apparaît mais que la porte ne s'ouvre pas, vérifiez la carte : le message peut aussi apparaître sur une carte en lecture seule qui contient déjà les mêmes données.

### Lire un badge NFC et trouver les clés MIFARE Classic

Une **MIFARE Classic** est divisée en secteurs, chacun fermé par deux clés. Le Flipper essaie d'abord une liste de clés connues. Si certains secteurs restent fermés, il exploite une faiblesse du chiffrement Crypto-1 : il se fait passer pour le badge, recueille les réponses du lecteur et en déduit la clé. L'attaque s'appelle **MFKey32**.

![Comment on récupère la clé d'un badge MIFARE Classic](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM2NiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBMZWN0ZXVyIGRlIGxhIHBvcnRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IElsIHNlIHByw6lzZW50ZSBjb21tZSBsZSBiYWRnZSZxdW90OywgJnF1b3Q7ISAyICZndDsgMSB8IElsIHLDqXBvbmQgYXZlYyBkZXMgbm9tYnJlcyBsacOpcyDDoCBsYSBjbMOpJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IElsIHJldmllbnQgYXZlYyBsYSBjbMOpIGNhbGN1bMOpZSBldCBsYSBjb3BpZSBkdSBiYWRnZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzNjYiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzNTQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzNTQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMTcuMTk0IiB5PSI4OSIgd2lkdGg9IjMyNS42MTIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIElsIHNlIHByw6lzZW50ZSBjb21tZSBsZSBiYWRnZTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI4OS44NDUiIHk9IjE2MiIgd2lkdGg9IjM4MC4zMSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gSWwgcsOpcG9uZCBhdmVjIGRlcyBub21icmVzIGxpw6lzIMOgIGxhPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5jbMOpPC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMzQiIHgyPSIxNTAiIHkyPSIyMzQiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjcyLjUxMSIgeT0iMjU4IiB3aWR0aD0iNDE0Ljk3OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gSWwgcmV2aWVudCBhdmVjIGxhIGNsw6kgY2FsY3Vsw6llIGV0IGxhIGNvcGllPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMzAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kdSBiYWRnZTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMzMwIiB4Mj0iNDEwIiB5Mj0iMzMwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+RmxpcHBlciBaZXJvPC90ZXh0PgogIDxyZWN0IHg9IjI4OCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQxNCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+TGVjdGV1ciBkZSBsYSBwb3J0ZTwvdGV4dD4KPC9zdmc+Cg==)

1. Lisez le badge avec **NFC**, puis **Read**, et enregistrez-le.
2. Ouvrez le badge enregistré et choisissez **Extract MF Keys**.
3. Approchez le Flipper du lecteur plusieurs fois, jusqu'à ce qu'il ait recueilli 10 réponses.
4. Calculez les clés avec **Mfkey32** dans l'application du téléphone, ou avec l'application MFKey sur le Flipper, qui met quelques minutes.
5. Relisez le badge : avec les nouvelles clés, d'autres secteurs s'ouvrent.

Vous n'avez pas accès au lecteur ? Avec certaines cartes, l'attaque sans lecteur fonctionne aussi : après **Read**, choisissez **More** puis **Crack nonces in MFKey32**. Pour une copie physique, il faut une **magic card**, une carte spéciale dont on peut changer le numéro de série, écrite avec l'application NFC Magic.

**Les limites.** Les badges à chiffrement moderne, comme MIFARE DESFire bien configuré, ne s'ouvrent pas ainsi. Pour une carte bancaire, le Flipper lit certaines données, mais il ne crée pas de carte capable de payer.

### Portails et télécommandes : Sub-GHz

Première question : le code est-il fixe ou change-t-il ? Avec un code fixe, la copie fonctionne. Avec le **rolling code**, qui change à chaque pression, non.

1. Ouvrez **Sub-GHz**, puis **Frequency Analyzer**, et maintenez le bouton de la télécommande enfoncé près du Flipper pour lire la fréquence.
2. Revenez en arrière, choisissez **Read** et appuyez de nouveau sur la télécommande.
3. Regardez le protocole. Si le menu vous laisse enregistrer, il est statique : **Save**, puis **Send** devant le portail.
4. Si le protocole est inconnu, utilisez **Read RAW**, qui enregistre le signal tel quel, comme un magnétophone.

En Europe, le Flipper n'émet qu'entre `433.05 - 434.79` MHz et `868.15 - 868.55` MHz. Si le message `Transmission is blocked` apparaît, ce n'est pas une panne : cette fréquence est interdite ici.

> N'enregistrez pas la télécommande de votre voiture avec Read RAW. La télécommande peut perdre sa synchronisation et cesser de fonctionner : la documentation officielle explique comment y remédier, et il faut parfois passer par le concessionnaire.

### BadUSB : le Flipper qui écrit tout seul sur l'ordinateur

Branché en USB, le Flipper se présente comme un clavier. L'ordinateur fait confiance aux claviers, donc il accepte tout ce qui est tapé. Les commandes sont dans un fichier texte écrit en **DuckyScript**. Celui-ci est inoffensif et montre le problème à un client :

```text
REM Essai inoffensif : ouvre le Bloc-notes et écrit une ligne
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` appuie sur Windows et R ensemble, `DELAY` attend en millisecondes, `STRINGLN` écrit et appuie sur Entrée. Dans un test autorisé, l'étape suivante consiste à recueillir une preuve, par exemple l'utilisateur et ses droits :

```text
REM Enregistre sur le PC qui est l'utilisateur et quels droits il a
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Enregistrez le fichier au format `.txt` et copiez-le dans le dossier `badusb` de la microSD avec qFlipper.
2. Fermez qFlipper, sinon le port est occupé.
3. Sur le Flipper, ouvrez **Bad USB**, choisissez le fichier et, avec le bouton de gauche, la disposition du clavier (layout) de l'ordinateur cible. Avec la mauvaise disposition, les symboles ne sortent pas comme prévu.
4. Branchez le câble et appuyez sur **Run**.

Ça ne marche qu'avec l'écran déverrouillé, et la personne devant l'écran voit les fenêtres s'ouvrir. C'est une technique proche de celle d'un keylogger matériel : la défense commence par limiter qui peut toucher l'ordinateur.

### Wi-Fi avec la carte ESP32 et Marauder

Le Flipper **n'a pas de Wi-Fi**. Il faut une carte externe avec puce ESP32, branchée sur les broches du haut, et le firmware **Marauder**. Sur votre propre réseau, vous pouvez voir les points d'accès, en choisir un et vérifier s'il résiste à une déconnexion forcée :

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` cherche les réseaux, `list -a` les liste avec un numéro, `select -a 0` choisit le premier. `attack -t deauth` déconnecte les appareils et perturbe quiconque utilise ce réseau : jamais sur les réseaux d'autrui. Pour travailler sur le mot de passe, mieux vaut un ordinateur avec [Kali Linux](/fr/articles/kali-linux/) et une carte Wi-Fi adaptée.

### Le Flipper Zero peut-il servir de brouilleur ?

Un **brouilleur** couvre les communications avec du bruit. Le firmware officiel n'a pas cette fonction. Il existe des modules et des applications tiers, mais perturber le Bluetooth, les alarmes ou les téléphones est interdit, même pour plaisanter. Si vous avez une alarme sans fil, vous pouvez vous protéger avec un modèle qui signale lui-même le brouillage radio.

### Piloter le Flipper depuis l'ordinateur

Il existe aussi une ligne de commande. Le plus simple est le site `lab.flipper.net` avec Chrome, à la rubrique CLI. Sous Linux :

```bash
# Repère le Flipper parmi les ports série
ls /dev/serial/by-id/

# Se connecte
screen /dev/ttyACM0
```

Saisissez `help` pour la liste des commandes. Les broches servent aussi à dialoguer avec une carte électronique : l'étape suivante est le JTAG, le port de débogage des puces.

## Firmware Flipper Zero : officiel, Momentum, Unleashed ou RogueMaster

Le **firmware** est le système d'exploitation du Flipper. Pour commencer, gardez l'officiel. Les autres en sont issus et ajoutent des fonctions :

| Firmware | Ce qu'il ajoute | Pour qui |
| --- | --- | --- |
| Officiel | Stabilité et limites radio de votre pays | Les débutants et ceux qui travaillent pour des clients |
| Momentum | Apparence et menus à personnaliser, beaucoup d'applications. Poursuit l'ancien Xtreme | Ceux qui l'utilisent chaque jour |
| Unleashed | Blocages de zone retirés, plus de protocoles, sauvegarde de nombreux rolling codes | Ceux qui savent quelles fréquences ils peuvent utiliser |
| RogueMaster | La plus vaste collection d'applications et d'animations | Ceux qui veulent tout essayer |

Unleashed prévient qu'élargir les fréquences peut endommager le matériel. Pour revenir en arrière, branchez le Flipper à qFlipper et réinstallez la version officielle : les données de la microSD restent.

### Applications pour Flipper Zero et fichiers prêts à l'emploi

Les applications s'installent depuis le catalogue de Flipper Mobile App, ou depuis `lab.flipper.net` avec le Flipper branché. Les télécommandes infrarouges, les scripts BadUSB et les animations sont rassemblés dans des projets publics sur GitHub. Avant de lancer un script écrit par d'autres, ouvrez-le et lisez-le : c'est un fichier texte, et il tapera sur votre ordinateur tout ce qui y est écrit.

## Ce qu'il ne peut pas faire

- **Ouvrir les voitures modernes.** Le rolling code rend inutile la copie d'un signal déjà utilisé.
- **Cloner des cartes de crédit** qui fonctionnent dans les magasins.
- **Entrer dans un smartphone.** Les notifications en rafale via Bluetooth dérangent, mais n'ouvrent pas le téléphone, et iOS et Android les ont en grande partie bloquées.
- **Trouver le mot de passe du Wi-Fi tout seul.**
- **Ouvrir n'importe quelle porte.** Cela dépend du badge, et ceux à chiffrement moderne lui résistent.

## Comment se défendre contre le Flipper Zero

Le Flipper ne crée pas les problèmes : il révèle ceux qui existent déjà. Partez de ce que vous utilisez vraiment :

| Ce que vous utilisez | Le risque | Que faire |
| --- | --- | --- |
| Badge à 125 kHz | Il se copie en quelques secondes | Remplacez-le, il n'existe pas de correctif |
| MIFARE Classic | Les clés peuvent être retrouvées | Passez à des badges à chiffrement moderne et à des clés propres, pas celles d'usine |
| Lecteur qui vérifie seulement le numéro du badge | Il suffit de copier le numéro | Activez la vérification chiffrée sur le lecteur : il ne suffit pas que le badge la prenne en charge |
| Portail à code fixe | Il s'enregistre et se rejoue | Récepteur et télécommandes à rolling code |
| Ordinateur avec des ports USB ouverts | Des commandes tapées par un faux clavier | Verrouillez l'écran quand vous vous éloignez et n'autorisez que les périphériques connus |

En entreprise, ajoutez un contrôle peu coûteux : cherchez dans les journaux d'accès le même badge utilisé à deux endroits trop éloignés, ou à des heures inhabituelles. C'est la signature typique d'une copie.

## Questions fréquentes sur le Flipper Zero

### Le Flipper Zero peut-il ouvrir un portail ?

Oui, si la télécommande utilise un code fixe et que la fréquence est autorisée. Avec le rolling code, la simple copie ne fonctionne pas.

### Le Flipper Zero peut-il copier une carte de crédit ?

Non. Il lit certaines données exposées par le sans-contact, mais la copie ne peut pas payer.

### Quels sont les avis sur le Flipper Zero ?

Il vaut son prix si vous voulez apprendre comment fonctionnent badges, télécommandes et radio avec un seul appareil, ou si vous faites des tests de sécurité physique. Il déçoit si vous espérez ouvrir n'importe quelle porte, ou si vous vous intéressez surtout au Wi-Fi : au bout d'une semaine, il finit au fond d'un tiroir.

### Peut-on emporter un Flipper Zero en avion ?

Le plus souvent, oui, dans le bagage à main, car il contient une batterie au lithium. Aucune règle de la TSA, l'agence de sécurité des aéroports américains, ne le mentionne. Le personnel décide toutefois au cas par cas : en septembre 2023, à l'aéroport de Gatwick, un passager s'est vu retirer l'appareil, remis ensuite à la police. Voyagez avec l'appareil éteint et vérifiez qu'il est autorisé dans le pays d'arrivée.

### Peut-on pister un Flipper Zero ?

Seul, il ne révèle pas qui vous êtes : il n'a pas de carte SIM, et un signal copié ne porte pas votre nom. En revanche, les traces restent autour de vous : le journal des accès note le badge et l'heure, les caméras montrent qui était là, et une transmission radio peut être localisée pendant qu'elle a lieu.

### Faut-il savoir programmer ?

Pas pour lire des badges, des télécommandes ou des signaux infrarouges. Un peu de pratique est nécessaire pour BadUSB, la ligne de commande et les cartes externes.

### Quel est le meilleur firmware pour Flipper Zero ?

L'officiel pour débuter, Momentum si vous voulez plus d'applications et de personnalisation.

### Quelle microSD faut-il ?

Une carte normale de marque, classe 10. Achetez-la à part, car elle n'est pas dans l'emballage.

## Sources

- [Récupération des clés MIFARE Classic - Documentation Flipper Zero](https://docs.flipper.net/zero/nfc/mfkey32)
- [Écriture de données sur les cartes T5577 - Documentation Flipper Zero](https://docs.flipper.net/zero/rfid/write-data)
- [Lecture des signaux et RAW - Documentation Flipper Zero](https://docs.flipper.net/zero/sub-ghz/read)
