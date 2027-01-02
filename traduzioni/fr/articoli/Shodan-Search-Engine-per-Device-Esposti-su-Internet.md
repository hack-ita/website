---
title: "Shodan : c'est quoi, comment l'utiliser et les dorks"
description: Shodan trouve webcams, serveurs et bases de données exposés sur Internet. Compte gratuit, filtres, dorks, recherche par IP, API et retrait de vos données.
image: /shodan-search-engine-guide.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
slug: shodan
keyword: shodan
ai_label: translated
---
**Shodan est le moteur de recherche des appareils connectés à Internet : il montre quels ports sont ouverts et ce qui répond.** Vous apprenez ici à l'utiliser en partant de zéro : compte gratuit, filtres, dorks prêts à l'emploi et ligne de commande. Ensuite vous voyez comment il sert dans un test d'intrusion et comment faire disparaître vos machines des résultats.

## Qu'est-ce que Shodan et à quoi sert-il ?

Shodan est un moteur de recherche qui trouve des appareils et des services, et non des pages web comme Google : serveurs, routeurs, caméras, imprimantes, bases de données et systèmes de contrôle industriel. Shodan se connecte à chaque adresse d'Internet, essaie les ports les plus courants et garde la réponse. Cette réponse s'appelle **banner** : elle contient en général le nom du programme, sa version et quelques réglages.

Ceux qui attaquent s'en servent pour trouver une cible faible sans lui envoyer le moindre paquet. Ceux qui défendent s'en servent pour découvrir ce qu'ils ont laissé ouvert avant les autres.

## Comment fonctionne Shodan

![Shodan recueille d'abord les réponses, vous cherchez dans l'archive](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQzOSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBcHBhcmVpbCB8IFNob2RhbiB8IFZvdXMmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVGVzdGUgbGVzIHBvcnRzIGxlcyBwbHVzIGNvdXJhbnRzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFLDqXBvbmQgYXZlYyBsZSBiYW5uZXImcXVvdDssICZxdW90OzMgJmd0OyAyIHwgVm91cyBjaGVyY2hleiBhdmVjIHVuIGZpbHRyZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBWb3VzIHJlY2V2ZXogbGVzIGRvbm7DqWVzIGTDqWrDoCBjb2xsZWN0w6llcyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0MzkiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjQyNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjQyNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNDI3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNTkuMDYyMSIgeT0iODkiIHdpZHRoPSIyNjMuMjA5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gVGVzdGUgbGVzIHBvcnRzIGxlcyBwbHVzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Y291cmFudHM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjE2MSIgeDI9IjEwNS4zMzMiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjYyLjcyMTUiIHk9IjE4NSIgd2lkdGg9IjI1NS44OSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFLDqXBvbmQgYXZlYyBsZSBiYW5uZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyMzQiIHgyPSIyNzYiIHkyPSIyMzQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxMy42NTQiIHk9IjI1OCIgd2lkdGg9IjMxMS4zNTkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBWb3VzIGNoZXJjaGV6IGF2ZWMgdW4gZmlsdHJlPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzA3IiB4Mj0iMjg0IiB5Mj0iMzA3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjUuMjEiIHk9IjMzMSIgd2lkdGg9IjI4OC4yNDciIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBWb3VzIHJlY2V2ZXogbGVzIGRvbm7DqWVzPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM3NiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+ZMOpasOgIGNvbGxlY3TDqWVzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0MDMiIHgyPSI0NTQuNjY3IiB5Mj0iNDAzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5BcHBhcmVpbDwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2hvZGFuPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm91czwvdGV4dD4KPC9zdmc+Cg==)

Quand vous cherchez, vous lisez donc une archive : l'appareil ne voit pas votre adresse. Mais l'archive a une date. Shodan réanalyse Internet au moins une fois par semaine, et la recherche affiche les **30 derniers jours** : un port peut donc déjà être fermé.

## Shodan est-il gratuit ? Quel est son tarif et comment fonctionnent les crédits

Oui : pour commencer, un compte gratuit suffit. Les limites arrivent avec les **crédits de recherche** : on en consomme un quand on utilise un filtre ou qu'on ouvre la deuxième page. Un crédit vaut 100 résultats et se renouvelle au début du mois.

| Ce que vous utilisez | Ce qu'il vous faut |
| --- | --- |
| Recherche avec un seul mot, première page | Compte gratuit, aucun crédit |
| InternetDB (ports et CVE d'une IP) | Rien, pas même un compte |
| Filtres, pages suivantes, téléchargement | Crédits de recherche |
| Nouvelle analyse d'une IP | Crédits de scan, un par IP |
| Filtre `vuln` | Forfait qui l'inclut ou compte universitaire |

La **Membership** se paie une seule fois, 49 dollars, et donne 100 crédits par mois : pour étudier, c'est le choix le plus raisonnable. Par le passé elle a été vendue plusieurs fois à quelques dollars, y compris pendant le Black Friday. Avec une adresse e-mail universitaire, vous pouvez demander gratuitement la mise à niveau académique. Les prix changent : consultez la page officielle avant de payer.

## Comment utiliser Shodan : la première recherche

1. Inscrivez-vous sur **shodan.io** et connectez-vous.
2. Tapez le nom d'un produit, par exemple `nginx`, puis regardez les résultats.
3. Ajoutez un filtre : `nginx country:FR` n'affiche que la France.
4. Ouvrez une IP : vous trouvez ports, banners, certificat et date de la dernière analyse.
5. Utilisez la colonne de gauche pour voir les pays, ports et organisations les plus fréquents.

Quatre règles suffisent pour presque tout :

- Un filtre s'écrit `filtre:valeur`, **sans espace** après les deux-points.
- Si la valeur contient des espaces, il faut des guillemets : `org:"Acme Corporation"`.
- Quand vous combinez plusieurs filtres, ils s'appliquent tous.
- Le signe moins devant exclut : `-country:US`.

Le filtre `country:FR` limite la recherche à la France, `city:` à une ville. La position est estimée à partir de l'adresse IP, elle peut donc être fausse.

### Cartes, images et extension pour le navigateur

En plus de la recherche sur shodan.io, il existe trois autres moyens :

- **Shodan Maps** (`maps.shodan.io`) place les résultats sur une carte : pratique pour voir où se concentre un problème.
- **Shodan Images** (`images.shodan.io`) n'affiche que les captures d'écran collectées.
- **L'extension officielle** pour Chrome et Firefox affiche IP, pays et ports ouverts du site que vous visitez.

Nul besoin de télécharger un programme pour commencer : le site ou le client en ligne de commande suffisent. Méfiez-vous des applications qui vous demandent votre clé API.

### Télécharger Shodan : applis, APK et Android

Pour chercher, il n'y a rien à télécharger : shodan.io s'ouvre aussi dans le navigateur du téléphone. Sur ordinateur, vous pouvez installer le client officiel avec Python, comme expliqué plus loin.

Les **APK** qui circulent en dehors des stores officiels sont un risque : une appli qui demande votre clé API peut utiliser vos crédits, et vous ne savez pas ce qu'elle fait d'autre. Si vous avez besoin d'un accès rapide depuis le téléphone, ajoutez shodan.io à l'écran d'accueil.

## Filtres Shodan : le tableau à garder sous la main

| Filtre | Exemple | Ce qu'il trouve |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Tout ce qui répond dans votre réseau |
| `org` et `asn` | `org:"Acme Corporation"` | Adresses d'une entreprise ou d'un opérateur |
| `hostname` | `hostname:example.com` | Machines avec ce nom DNS |
| `port` | `port:3389` | Un port précis |
| `product` et `version` | `product:nginx version:1.18.0` | Programme et version |
| `http.title` | `http.title:"Index of /"` | Titre de la page |
| `http.html` | `http.html:"admin login"` | Texte dans la page |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Sites avec la même icône |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Certificats émis pour ce nom |
| `has_screenshot` | `has_screenshot:true` | Services dont il existe une image |
| `after` et `before` | `after:01/12/2026` | Date de l'analyse, jour/mois/année |
| `hash` | `port:23 -hash:0` | Avec le signe moins, retire les réponses vides |

## Shodan dorks : les recherches qui trouvent les services ouverts

Un **dork** est une recherche toute prête pour un cas précis. Celles-ci cherchent des services qui répondent sans mot de passe ou qui en montrent trop. Lors de la reconnaissance d'un test d'intrusion, ajoutez toujours `net:` ou `org:` avec le périmètre écrit dans l'autorisation.

| Ce qui est exposé | Dork | Pourquoi c'est grave |
| --- | --- | --- |
| Bureau distant VNC sans mot de passe | `"authentication disabled" "RFB 003.008"` | N'importe qui voit et utilise l'écran |
| MongoDB sans mot de passe | `"MongoDB Server Information" port:27017 -authentication` | Données lisibles et supprimables |
| API de Docker | `"Docker Containers:" port:2375` | On peut aller jusqu'à prendre le contrôle du serveur |
| Dossiers partagés Windows | `"Authentication: disabled" port:445` | Fichiers ouverts à tous |
| FTP anonyme | `"220" "230 Login successful." port:21` | Fichiers téléchargeables, parfois modifiables |
| Débogage Android | `"Android Debug Bridge" "Device" port:5555` | Commandes sur le téléphone ou la TV |
| Jenkins sans login | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Code et identifiants des projets |
| Automates industriels Siemens | `"Siemens, SIMATIC" port:161` | Un automate industriel sur Internet |

Un résultat ne prouve pas la faille. Certains sont des **honeypots**, c'est-à-dire des pièges posés exprès pour observer ceux qui attaquent, et d'autres ont déjà été corrigés. Pour chaque service, commencez par les guides sur [RDP](/fr/articles/rdp-port-3389/), MongoDB et Elasticsearch.

## Shodan webcam et caméras : trouver les caméras exposées

Les webcams et caméras finissent sur Shodan parce que le routeur les rend accessibles depuis l'extérieur, souvent avec le mot de passe d'usine. Ces recherches reconnaissent les modèles grâce au banner :

| Ce qui est recherché | Recherche |
| --- | --- |
| Flux vidéo RTSP avec une image enregistrée | `port:554 has_screenshot:true` |
| Téléphones utilisés comme caméra | `"Server: IP Webcam Server" "200 OK"` |
| Programme Yawcam pour PC | `"Server: yawcam" "Mime-Type: text/html"` |

**Trouver une caméra ne vous autorise pas à l'ouvrir.** Essayer un mot de passe sur une installation qui ne vous appartient pas peut être un délit, même si le mot de passe est « admin ». Pour contrôler votre maison, cherchez votre IP publique et regardez si le port 554 ou la page de connexion apparaît. Le fonctionnement de ce protocole est expliqué dans le guide sur le port 554 RTSP.

## Shodan IP : chercher une adresse IP gratuitement avec InternetDB

InternetDB est le service de Shodan pour qui veut une réponse rapide. Ni compte ni clé ne sont nécessaires :

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` contient les ports vus ouverts, `vulns` les CVE liés à la version trouvée. C'est pratique pour trier une longue liste d'IP avant les vrais tests.

## Shodan API key et ligne de commande

La **clé API** (API key, la clé personnelle pour utiliser Shodan depuis un programme) se trouve dans la page de votre compte. Mettez-la dans la variable `SHODAN_API_KEY` et ne l'enregistrez jamais dans un dépôt public.

```bash
# Environnement séparé et client officiel
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Enregistrez la clé sur l'ordinateur
shodan init "$SHODAN_API_KEY"
# Crédits restants
shodan info
```

> Si `No module named 'pkg_resources'` apparaît, il manque setuptools : le client 1.31.0 en a besoin, mais les versions récentes de Python ne l'installent plus toutes seules. C'est pourquoi il figure déjà dans la commande ci-dessus.

Les commandes à utiliser en premier :

```bash
# Nombre de résultats, sans les télécharger
shodan count port:3389 country:FR
# Tout ce que Shodan sait d'une IP
shodan host 203.0.113.10
# Même les analyses passées
shodan host --history 203.0.113.10
```

`count` ne consomme pas de crédits : commencez par là et réduisez la recherche jusqu'à ce que le nombre soit gérable. `--history` remonte jusqu'à 90 jours.

### Télécharger les résultats sans gaspiller de crédits

Téléchargez une fois, puis travaillez sur le fichier. `parse` et `convert` lisent depuis votre disque et ne coûtent rien.

```bash
# Téléchargez une seule fois (100 résultats = 1 crédit)
shodan download --limit 500 acme net:203.0.113.0/24
# Filtrez ensuite le fichier autant de fois que vous voulez, gratuitement
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Tableur pour le rapport
shodan convert acme.json.gz xlsx
```

## Shodan dans un test d'intrusion : du nom de l'entreprise aux cibles

Supposons que vous n'ayez qu'un domaine et une autorisation signée. Le déroulement est le suivant :

1. **Trouvez les machines.** Partez du domaine, des certificats et du réseau de l'entreprise.
2. **Regardez l'ensemble.** Ports et produits bizarres ressortent des statistiques.
3. **Cherchez ce que personne ne se rappelle** : serveurs de test, panneaux, anciens VPN.
4. **Confirmez** avec votre propre scan : Shodan peut être en retard de plusieurs jours.
5. **Testez la faille** uniquement sur les cibles confirmées et couvertes par la mission.

```bash
# Sous-domaines et enregistrements DNS, avec les détails des IP
shodan domain --details example.com
# Ports, produits et CVE les plus fréquents sur le réseau
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

Si `stats` affiche peu de machines, élargissez avec Amass, qui cherche les sous-domaines dans beaucoup d'autres sources.

### Trouver le serveur derrière un CDN

Un CDN, par exemple Cloudflare, cache l'adresse réelle du site. Souvent, cependant, le serveur répond encore à tous avec le même certificat ou la même icône. Dans le premier cas, `ssl.cert.subject.cn:example.com` suffit. Dans le second, il faut le nombre que Shodan calcule à partir de l'icône :

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Enregistrez le script sous `favicon_hash.py` et utilisez le nombre dans le filtre `http.favicon.hash`. Une IP qui n'appartient pas au CDN est une candidate. Si elle répond vraiment, un attaquant peut contourner le pare-feu web : la défense consiste à n'accepter que le trafic provenant des adresses du CDN.

### Confirmer avec Nmap et Nuclei

```bash
# Confirmez avec Nmap les adresses trouvées
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

À partir de là, les paquets partent de vous et apparaissent dans les logs. [Nmap](/fr/articles/nmap/) indique si le port est toujours ouvert, Nuclei vérifie les failles connues. Nmap peut aussi interroger seulement l'archive de Shodan, sans toucher la cible :

```bash
# Consultez les données de Shodan sans envoyer de paquets à la cible
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Attention aux **CVE** (les numéros qui identifient une faille). Shodan les déduit presque toujours de la version et les marque comme non vérifiés. Une distribution Linux peut avoir corrigé le défaut sans changer le numéro de version : dans le rapport, n'écrivez que ce que vous avez confirmé.

## Shodan API : utiliser l'API de Shodan avec Python

Ce script liste les services de votre réseau et s'arrête aux 200 premiers :

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` passe automatiquement à la page suivante et consomme un crédit tous les 100 résultats : la limite dans le code vous évite de les épuiser par erreur. Pour de nombreuses adresses isolées, InternetDB est préférable.

## Alternative à Shodan : quel service choisir

Les alternatives à Shodan sont Censys, ZoomEye, FOFA et InternetDB.

| Service | Quand le choisir |
| --- | --- |
| Censys | Certificats et hôtes décrits en détail |
| ZoomEye | Second avis, avec une bonne couverture en Asie |
| FOFA | Recherche de panneaux et d'applications web |
| InternetDB | Contrôle rapide de nombreuses IP, gratuit |

Chacun observe Internet à des moments différents. Pour une mission importante, utilisez-en au moins deux : ce qui manque dans l'un est souvent dans l'autre.

### Censys ou Shodan : lequel choisir ?

Partez de **Shodan** si vous cherchez des appareils, des caméras, des installations industrielles ou si vous voulez des dorks déjà prêts : il a plus d'exemples publics et un client simple. Partez de **Censys** si vous travaillez sur les certificats ou si vous voulez reconstituer toutes les machines liées à un domaine.

## Comment retirer vos appareils de Shodan

Bloquer les adresses de Shodan ne suffit pas : les autres continuent de vous voir. Ce qui compte, c'est de fermer ce qui ne sert pas.

| Ce que vous trouvez | Ce que vous faites |
| --- | --- |
| Bureau distant, SSH, panneaux d'administration | Accès seulement par VPN, avec second facteur |
| Bases de données et API de Docker | Écoute seulement en local ou sur le réseau interne, accès avec mot de passe |
| Caméras, NAS, imprimantes | Supprimez la redirection de port sur le routeur et désactivez UPnP (ouverture automatique des ports) |
| Site derrière un CDN | Le pare-feu n'accepte que les adresses du CDN |
| Version ancienne | Mettez à jour : la masquer dans le banner ne ferme pas la faille |

Après la correction, demandez une nouvelle analyse, qui coûte un crédit de scan par IP :

```bash
# Demandez une nouvelle analyse après avoir fermé le port
shodan scan submit 203.0.113.10
```

Si vous n'avez pas de crédits, attendez l'analyse suivante. Un service fermé disparaît de la recherche au plus tard après 30 jours.

### Shodan Monitor : être alerté quand un port s'ouvre

Shodan Monitor surveille vos réseaux et vous écrit quand quelque chose change. Avec la Membership, vous pouvez surveiller 16 adresses IP.

```bash
# Créez l'alerte sur votre réseau et affichez son ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Alertes utiles : nouveau service, base ouverte, faille, certificat expiré
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# Même chose en partant du domaine
shodan alert domain example.com
```

À la place de `ALERT_ID`, mettez le code affiché par `alert list`. L'alerte la plus importante est `new_service` : elle signale chaque port qui n'existait pas avant. Ajoutez aussi le domaine, car une machine allumée dans le cloud peut se trouver en dehors de votre réseau.

## Shodan est-il légal ?

**Oui : chercher sur Shodan est légal**, car vous lisez des données déjà collectées. Tout change quand vous vous connectez à l'appareil.

| Ce que vous faites | Est-ce permis ? |
| --- | --- |
| Chercher et lire les résultats | Oui |
| Contrôler vos IP ou celles d'un client, avec son autorisation | Oui |
| Entrer dans un service d'autrui sans mot de passe | Non : en France, cela peut constituer un accès frauduleux à un système de traitement automatisé de données (article 323-1 du code pénal) |
| Essayer le mot de passe d'usine | Non, la même règle s'applique |

Si vous tombez par hasard sur un service exposé et dangereux, ne l'ouvrez pas : prévenez le propriétaire ou le CERT-FR avec l'IP, le port et la date.

## Questions fréquentes sur Shodan

### Shodan peut-il trouver ma position ou mon ordinateur à la maison ?

La position exacte, non : pour une IP, il affiche le pays et la ville, donc une estimation. Pour l'ordinateur de la maison, il voit le routeur, c'est-à-dire l'adresse publique. Un PC derrière le routeur n'apparaît que si quelqu'un a ouvert un port vers lui.

### À quelle fréquence Shodan se met-il à jour ?

Au moins une fois par semaine. Les réseaux suivis avec Shodan Monitor sont réanalysés plusieurs fois par jour.

### Pourquoi un filtre ne donne-t-il aucun résultat ?

En général il y a un espace après les deux-points, les guillemets manquent, ou le filtre n'est pas compris dans votre forfait, comme `vuln`.

### Que signifie le nom Shodan ?

Il vient de SHODAN, l'intelligence artificielle ennemie du jeu vidéo System Shock. Dans les arts martiaux japonais, shodan désigne le premier dan de la ceinture noire, mais cela n'a rien à voir avec le moteur de recherche.

### Shodan et Google, est-ce la même chose ?

Non. Google lit le contenu des pages, Shodan la réponse des services, y compris ceux qui n'ont aucun site.

## Sources

- [Shodan Help Center : syntaxe de recherche, crédits, crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center : surveillance réseau, périodes, vulnérabilités](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center : hashes de propriété et favicon](https://help.shodan.io/mastery/property-hashes)
