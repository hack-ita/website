---
title: "Maltego : c'est quoi, téléchargement et prise en main OSINT"
description: "Maltego expliqué simplement : c'est quoi, s'il est gratuit, téléchargement et première recherche. Transforms, Machines et exemples OSINT pour le pentest."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
slug: maltego
keyword: maltego
ai_label: translated
---
**Maltego est un programme qui cherche des informations publiques sur des domaines, des e-mails, des personnes et des réseaux, et les affiche sous forme de carte de liens.** Il existe une version gratuite. Voici comment l'installer, faire une première recherche et l'utiliser dans un test de sécurité sans prendre une piste pour une preuve.

## C'est quoi Maltego ?

Maltego est un programme d'**OSINT**, c'est-à-dire de recherche dans les sources publiques. Vous partez d'une donnée, par exemple un domaine, un e-mail ou une adresse IP. Maltego interroge plusieurs sources et dessine une **carte** de ce qui est relié.

Il sert quand les données sont nombreuses et que ce sont les liens qui comptent : deux sites sur le même serveur, la même personne derrière deux entreprises, un vieux sous-domaine oublié. Un pentester s'en sert pour préparer un test autorisé. Un défenseur s'en sert pour voir ce qui circule sur sa propre entreprise.

Cinq mots suffisent pour comprendre le programme :

| Mot | Ce que cela veut dire | Exemple |
| --- | --- | --- |
| **Entity** | Un point sur la carte | `example.com`, une adresse IP, un e-mail |
| **Transform** | La recherche qui part d'un point et en trouve d'autres | Du domaine à ses adresses IP |
| **Link** | La ligne entre deux points | Ce domaine utilise cette IP |
| **Pivot** | Repartir d'un point qu'on vient de trouver | De l'IP aux autres sites hébergés là |
| **Machine** | Plusieurs Transform lancées à la suite | Footprint L1 sur un domaine |

![Maltego interroge les sources et dessine les liens](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUzNyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb3VzIHwgTWFsdGVnbyB8IFNvdXJjZXMgcHVibGlxdWVzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNhaXNpc3NleiB1biBkb21haW5lJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFRyYW5zZm9ybSA6IHF1ZSBzYXZlei12b3VzID8mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgQWRyZXNzZXMgSVAsIGUtbWFpbHMsIHNvdXMtZG9tYWluZXMmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgQ2FydGUgZGVzIGxpZW5zJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFBpdm90IHN1ciB1biBub3V2ZWF1IHBvaW50JnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjUzNyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjUyNSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1MjUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1MjUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2Ny43MjkxIiB5PSIxMTQiIHdpZHRoPSIyNDUuODc1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU2Fpc2lzc2V6IHVuIGRvbWFpbmU8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNi41NDMiIHk9IjE4NyIgd2lkdGg9IjMwNS41ODEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBUcmFuc2Zvcm0gOiBxdWUgc2F2ZXotdm91czwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPj88L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjQ1NC42NjciIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0Ni45NzQiIHk9IjI4MyIgd2lkdGg9IjI0NC43MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEFkcmVzc2VzIElQLCBlLW1haWxzLDwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnNvdXMtZG9tYWluZXM8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzNTUiIHgyPSIyODQiIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijk3LjU4MjEiIHk9IjM3OSIgd2lkdGg9IjE4Ni4xNjkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBDYXJ0ZSBkZXMgbGllbnM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQyOCIgeDI9IjEwNS4zMzMiIHkyPSI0MjgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ1Ljc3MjciIHk9IjQ1MiIgd2lkdGg9IjI4OS43ODgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDc0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBQaXZvdCBzdXIgdW4gbm91dmVhdSBwb2ludDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjUwMSIgeDI9IjI3NiIgeTI9IjUwMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYWx0ZWdvPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U291cmNlczwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5wdWJsaXF1ZXM8L3RleHQ+Cjwvc3ZnPgo=)

## Maltego gratuit ? Offres et prix

Oui, il existe une offre gratuite sans date d'expiration. Elle s'appelle **Basic** et comprend la Community Edition, souvent abrégée en Maltego CE. Voici les prix relevés sur le site officiel le 1er janvier 2027 :

| Offre | Prix | Crédits par mois |
| --- | --- | --- |
| Basic | 0 euro | 200 |
| Basic+ | 0 euro, avec un e-mail gouvernemental ou d'une organisation | 1 000 |
| Entry | 3 000 euros par an | 10 000 |
| Professional | 7 500 euros par an | 20 000 ou 40 000 |
| Enterprise | Sur demande | À négocier |

La version gratuite a deux limites que vous remarquerez vite : **24 résultats par Transform** et **10 000 entités par graphe**. Les crédits servent à payer les données vendues par Maltego, et ceux qui ne sont pas utilisés sont perdus en fin de mois.

Dans les anciens guides vous trouverez encore les noms Classic et XL : aujourd'hui ils ne figurent plus sur la page des prix. Si vous devez utiliser l'offre gratuite pour le travail, vérifiez d'abord le contrat sur le site.

### Maltego license key, keygen et crack

Vous n'avez pas besoin de clé de licence pour l'offre gratuite : vous vous connectez avec un compte, le **Maltego ID**. Les « keygen » et les « crack » sont des programmes d'origine inconnue à exécuter sur votre PC, c'est-à-dire la façon la plus classique de se faire infecter par un malware. De plus, les recherches passent par les serveurs de Maltego et d'autres fournisseurs : un programme modifié ne vous donne donc pas les données payantes.

## Maltego download et installation

Téléchargez-le uniquement depuis **maltego.com**. Il faut Java 64 bits, version 8, 11 ou 17, et au moins 8 Go de RAM.

| Système | Que choisir |
| --- | --- |
| Windows | Le fichier EXE avec Java inclus, si vous n'avez pas déjà Java |
| Mac | Le fichier DMG, à glisser dans Applications |
| Linux | Le paquet DEB, RPM ou ZIP |
| Kali Linux | Le paquet `maltego`, avec `apt` |

Sur Kali :

```bash
sudo apt update
sudo apt install maltego
```

Sur Ubuntu et Debian, téléchargez le DEB puis, depuis le même dossier, utilisez son nom à la place de celui de l'exemple :

```bash
sudo apt install ./Maltego.deb
```

Au premier lancement, choisissez **Maltego ID**, puis **Online Activation** et **Browser Login**. Connectez-vous dans le navigateur et revenez dans le programme.

## Utiliser Maltego : la première recherche

1. Ouvrez un nouveau graphe.
2. Glissez une entité **Domain** sur la feuille et saisissez le domaine : le vôtre, ou un domaine pour lequel vous avez une autorisation.
3. Faites un clic droit : la liste des Transform adaptées à un domaine apparaît.
4. Lancez d'abord celles qui portent sur le DNS : elles trouvent des noms, des serveurs de messagerie et des adresses IP.
5. Choisissez un résultat intéressant et repartez de là. C'est le pivot.

Lancez une Transform à la fois. Avec « tout en même temps », vous consommez des crédits et vous remplissez le graphe de données que vous n'avez pas demandées.

### Les Machines : une recherche toute prête

Une Machine exécute seule plusieurs étapes. Cliquez sur **Run Machine**, choisissez-en une, saisissez le domaine et cliquez sur **Finish**. Celles-ci sont déjà incluses et gratuites :

| Machine | Quand l'utiliser |
| --- | --- |
| Footprint L1 | Premier coup d'œil sur un domaine |
| Footprint L2 et L3 | Recherche plus large, avec davantage de résultats à trier |
| Footprint XXL | Entreprises avec beaucoup de domaines |
| Company Stalker | E-mails liés à un domaine |
| Person - Email Address | E-mails d'une personne |

Commencez par L1. Les autres élargissent la recherche et, avec elle, le risque d'erreurs.

## Maltego OSINT : trois recherches utiles dans un pentest

Les exemples utilisent `example.com`. Ne reproduisez ces manipulations que sur le périmètre défini dans votre mission.

### Du domaine aux serveurs oubliés

C'est la recherche qui rapporte le plus. Partez du domaine, trouvez les sous-domaines et regardez les noms : `old`, `dev`, `staging` et `vpn` désignent souvent des machines que personne ne met à jour.

Une source excellente, ce sont les **certificats HTTPS** : chaque certificat public finit dans un registre ouvert à tous, avec les noms des sites. Vous pouvez le lire même sans Maltego :

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

À partir des IP trouvées, allez sur [Shodan](/fr/articles/shodan/), qui affiche les ports et services déjà vus par d'autres, sans que vous touchiez au serveur.

### De l'e-mail à la personne

À partir d'une adresse professionnelle, vous pouvez remonter au nom, aux profils publics et au format des adresses, par exemple prénom point nom. Ce format sert à préparer la liste des utilisateurs pour un test de mots de passe autorisé.

Si l'e-mail apparaît dans une fuite de données, vous avez trouvé un **indice, pas un mot de passe**. Il faut voir ce que contient cette fuite. S'il y a un hash, il se teste hors ligne avec [Hashcat](/fr/articles/hashcat/) ; s'il n'y a que l'e-mail, vous savez seulement que ce compte existait.

### De l'IP aux autres sites hébergés

À partir de l'IP, vous pouvez passer au réseau et aux autres sites hébergés là. Attention aux **hébergements mutualisés** : sur une même adresse peuvent vivre des centaines de sites appartenant à d'autres. Être proches ne veut pas dire appartenir à la même entreprise.

## Vérifier un résultat avant d'y croire

Une ligne sur le graphe dit « une source a relié ces deux données ». Elle ne dit pas que c'est vrai aujourd'hui. Avant de l'écrire dans un rapport, posez-vous trois questions : de quelle source vient-elle, de quand date-t-elle, et une deuxième source la confirme-t-elle ?

Pour un domaine, trois commandes suffisent. Les deux premières interrogent des services publics, la troisième **contacte réellement le serveur**, donc elle nécessite une autorisation :

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Importer des données de theHarvester dans Maltego

theHarvester est plus rapide pour collecter des e-mails et des sous-domaines, Maltego est plus fort pour les afficher. Utilisez-les ensemble. D'abord, collectez et enregistrez en JSON :

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Enregistrez ensuite ce script sous `harvest_to_csv.py`. Il crée un tableau avec le domaine dans la première colonne et ce qui a été trouvé dans la seconde :

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

Avec un fichier de test, le résultat est celui-ci :

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

Dans Maltego, ouvrez l'onglet **Import | Export**, choisissez **Import a 3rd Party Table** et indiquez ce que contient chaque colonne. Le programme trace les liens tout seul.

## Créer une Transform en Python

Si vous avez une source à vous, par exemple un inventaire interne, vous pouvez la connecter. Beaucoup de guides utilisent encore `maltego-trx`, mais ce projet a été archivé en juillet 2026. L'actuel s'appelle **maltego-transforms** et demande Python 3.11 ou une version ultérieure.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

Ce `project.py` prend un domaine et renvoie ses adresses IP :

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Lancez-le puis, depuis un autre terminal, vérifiez que la Transform est bien là :

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

En laboratoire, la fonction, avec le domaine `localhost`, a renvoyé `127.0.0.1`. Pour l'utiliser dans le programme, ajoutez à Maltego l'adresse du serveur local, qui se termine par `/seed`. Laissez le serveur uniquement sur votre PC : quiconque l'atteint peut utiliser votre source.

## Maltego laisse-t-il des traces ?

En général la cible ne voit rien, parce que Maltego interroge des sources externes. Il y a toutefois deux exceptions :

- **certaines Transform contactent le site**, par exemple celles qui en font une copie ou une capture d'écran ;
- **le fournisseur des données sait ce que vous avez cherché**, avec quel compte et à quel moment.

Pour un client, utilisez des comptes et des clés séparés, lisez la description de la Transform avant de la lancer et, à la fin du travail, supprimez les graphes et les clés. N'oubliez pas non plus que vous collectez des données sur des personnes réelles : en Europe, le RGPD (le règlement européen sur les données personnelles) s'applique, même quand l'information est publique.

## Comment vous défendre : réduire ce que Maltego trouve sur vous

- **Faites la recherche sur votre domaine** deux fois par an et comparez les cartes.
- **Désactivez les vieux sous-domaines** et supprimez aussi l'enregistrement DNS.
- **Ne mettez pas de noms confidentiels dans les certificats** : ils finissent dans un registre public.
- **Contrôlez les e-mails de l'entreprise** dans les fuites de données et changez les mots de passe concernés.
- **Retirez les détails techniques** des offres d'emploi, des profils et des documents publiés. L'auteur et les logiciels cachés dans les fichiers se repèrent avec FOCA.

## Alternatives à Maltego

| Programme | Bon choix quand |
| --- | --- |
| theHarvester | Vous voulez des e-mails et des sous-domaines rapidement |
| [SpiderFoot](/fr/articles/spiderfoot/) | Vous voulez lancer beaucoup de contrôles automatiquement |
| Recon-ng | Vous travaillez en terminal et voulez répéter les mêmes étapes |
| Maltego | Vous devez comprendre et montrer les liens |

Tous sont utilisables gratuitement, au moins dans une version. Une méthode pratique consiste à collecter avec l'un des trois premiers, mettre en ordre avec Maltego et vérifier à la main.

## Problèmes courants

| Problème | Cause probable | Solution |
| --- | --- | --- |
| Maltego ne démarre pas | Java est absent ou la version n'est pas la bonne | Installez Java 17 64 bits, ou le paquet Windows avec Java inclus |
| Aucun résultat | Une clé manque, ou les crédits sont épuisés | Vérifiez les réglages de la Transform et votre compte |
| Toujours 24 résultats | C'est la limite de la version gratuite | Partez d'une donnée plus précise |
| Graphe illisible | Trop de points | Supprimez ceux sans liens et divisez en plusieurs fichiers |

## Questions fréquentes

**Maltego est-il sûr et fiable ?** Le programme officiel, oui, si vous le téléchargez depuis le site. En revanche, les résultats doivent être vérifiés : ils dépendent des sources.

**Maltego est-il légal ?** Oui. Tout dépend de l'usage : collecter des données sur une personne sans motif valable peut porter atteinte à sa vie privée, et tenter d'accéder aux systèmes trouvés sans autorisation constitue une infraction.

**Peut-on utiliser Maltego en ligne ?** Oui, il existe une version de Maltego Graph pour le navigateur. Depuis votre compte, vous voyez si votre offre l'inclut.

**Maltego scanne-t-il les ports ?** Non, ce n'est pas son rôle. Il peut vous montrer des données déjà collectées par d'autres, comme celles de Shodan. Pour un scan, utilisez Nmap.

## Sources

- [Maltego Docs : limites de la Community Edition](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs : installation, prérequis et activation](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs : Machines et import de tableaux](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
