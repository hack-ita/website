---
title: "Proxy : définition, configuration et usages des hackers"
description: Qu'est-ce qu'un proxy, comment le régler sous Windows, Android et iPhone, et pourquoi seuls 34,5 % des proxys gratuits ont fonctionné. Puis SOCKS5 et pivoting.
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
Un **proxy** est un ordinateur placé entre vous et Internet : vous lui envoyez votre requête, il la transmet au site et vous renvoie la réponse. Le site voit l'adresse IP du proxy, pas la vôtre. **Ce n'est pas un VPN** : en général il ne concerne qu'un seul programme et ne chiffre pas le trafic à lui seul, et celui qui le gère voit au moins les sites que vous ouvrez. Voici comment le configurer, ce que vous risquez avec les proxys gratuits et comment un proxy sert à attaquer : Burp, SOCKS, pivoting et vol de session.

## Qu'est-ce qu'un proxy ?

En anglais, « proxy » désigne un délégué, un mandataire : celui qui agit à votre place. En informatique, un serveur proxy fait exactement cela : il parle au site pour vous. Le mot sert aussi ailleurs : « guerre par procuration » se dit proxy war, et en statistique un indicateur proxy remplace une donnée difficile à mesurer.

![Une requête qui passe par un proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb3VzIHwgUHJveHkgfCBTaXRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEplIHZldXggbGEgcGFnZSBkdSBzaXRlJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IElsIGxhIGRlbWFuZGUgYXZlYyBzb24gYWRyZXNzZSBJUCZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBJbCByw6lwb25kIGF1IHByb3h5JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IElsIHZvdXMgcmVtZXQgbGEgcGFnZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0MTYiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNjEuOTUxMSIgeT0iODkiIHdpZHRoPSIyNTcuNDMxIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gSmUgdmV1eCBsYSBwYWdlIGR1IHNpdGU8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMzgiIHgyPSIyNzYiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0Mi4xNTkiIHk9IjE2MiIgd2lkdGg9IjI1NC4zNSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIElsIGxhIGRlbWFuZGUgYXZlYyBzb248L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5hZHJlc3NlIElQPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzQiIHgyPSI0NTQuNjY3IiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNjEuNjExIiB5PSIyNTgiIHdpZHRoPSIyMTUuNDQ0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gSWwgcsOpcG9uZCBhdSBwcm94eTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMwNyIgeDI9IjI4NCIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNzEuMzg4NSIgeT0iMzMxIiB3aWR0aD0iMjM4LjU1NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIElsIHZvdXMgcmVtZXQgbGEgcGFnZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgwIiB4Mj0iMTA1LjMzMyIgeTI9IjM4MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Vm91czwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHJveHk8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TaXRlPC90ZXh0Pgo8L3N2Zz4K)

On l'utilise pour des raisons très différentes :

- **Entreprise et école :** bloquer des sites, enregistrer la navigation, contrôler les fichiers téléchargés.
- **Position :** voir un site comme il apparaît depuis un autre pays.
- **Vitesse :** garder une copie des pages souvent demandées (cache).
- **Sites web :** se placer devant les serveurs, répartir les visites et gérer le HTTPS.
- **Tests de sécurité :** arrêter une requête, la modifier et voir comment réagit l'application.
- **Attaque :** cacher d'où l'on arrive ou entrer dans un réseau interne en passant par un ordinateur déjà compromis.

### Ce que voit celui qui gère le proxy

| Trafic | Ce que voit le proxy |
| --- | --- |
| Site en HTTP | Tout : pages, formulaires, cookies, mots de passe. Il peut aussi modifier la réponse |
| Site en HTTPS | Nom du site, horaires et volume de données. Pas le contenu |
| HTTPS avec un certificat à lui installé sur votre appareil | De nouveau tout, comme dans le premier cas |

La dernière ligne est la plus importante. Si un service vous demande d'installer un **certificat** pour utiliser son proxy, vous lui donnez le pouvoir d'ouvrir le trafic chiffré. C'est normal sur un ordinateur d'entreprise géré ou dans un laboratoire. Pas pour un service gratuit.

## Types de serveurs proxy

| Type | Où il se trouve | À quoi il sert |
| --- | --- | --- |
| **Forward proxy** | Devant ceux qui naviguent | C'est le proxy classique : il sort sur Internet pour le compte des utilisateurs |
| **Reverse proxy** | Devant les serveurs | Reçoit les requêtes des visiteurs et les répartit vers les serveurs situés derrière |
| **Proxy transparent** | Sur le réseau | Intercepte le trafic sans que vous ayez rien configuré |
| **Proxy web** | Dans une page | Vous écrivez une adresse dans la page et le site s'ouvre là-dedans |
| **Proxy SOCKS5** | Dans un programme ou sur un serveur | Transporte des connexions de tout type, pas seulement des pages web |
| **Proxy résidentiel** | Chez les particuliers | Sort par la ligne d'un utilisateur ordinaire, donc ressemble à n'importe quel visiteur |
| **Proxy de datacenter** | Dans un serveur loué | Rapide et bon marché, mais son adresse se reconnaît facilement |

Les vendeurs parlent aussi de proxys « anonymes » et « à haut anonymat » (elite). La différence tient aux en-têtes, les lignes qui accompagnent la requête. Un proxy peut se déclarer avec `Via` et écrire votre adresse dans `X-Forwarded-For`. Un proxy anonyme n'écrit pas votre adresse, un proxy elite n'écrit même pas qu'il est un proxy. Dans tous les cas, c'est lui qui vous connaît.

### HTTP ou SOCKS5 : lequel choisir

Un **proxy HTTP** comprend le web. Pour un site en HTTPS il reçoit la commande `CONNECT` et ouvre un tunnel vers le serveur. Un **proxy SOCKS5** ne regarde pas ce qu'il transporte : il convient au navigateur, à SSH, au courrier et aux scans. Aucun des deux ne chiffre le tronçon entre vous et le proxy, sauf si le programme que vous utilisez le fait déjà.

Avec SOCKS5 il y a un détail qui trahit beaucoup de monde : **qui traduit le nom du site en adresse**. Avec `curl` on le voit bien.

```bash
# Le nom est résolu par votre ordinateur : celui qui gère votre DNS le voit
curl --socks5 127.0.0.1:1080 http://intranet.example/
# Le nom est résolu par le proxy : il ne sort pas de votre ordinateur
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

Dans notre test avec un nom inexistant, la première commande s'est arrêtée tout de suite, sans toucher au proxy. Avec la seconde, l'erreur est apparue sur le serveur situé de l'autre côté. Dans Firefox, le même choix correspond à la case **Utiliser le proxy pour le DNS avec SOCKS v5**.

## Proxy, VPN et Tor : les différences

| Question | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| Qu'est-ce qui passe par là ? | En général un programme | Tout l'appareil | Le navigateur Tor ou les programmes configurés |
| Chiffre-t-il le trajet jusqu'au serveur ? | Pas à lui seul | Oui | Oui, en couches |
| Qui sait qui vous êtes et où vous allez ? | Le gestionnaire du proxy | Le gestionnaire du VPN | Aucun nœud seul |
| Vitesse | Élevée, si le serveur est bon | Élevée | Faible |
| Quand le choisir | Un test, une application, un réseau d'entreprise | Wi-Fi public, accès au travail | Anonymat vis-à-vis du site |

Choisissez le **proxy** si vous voulez faire sortir un seul programme par une autre adresse. Choisissez un VPN si vous voulez protéger tout le trafic sur un réseau auquel vous ne faites pas confiance. Choisissez **Tor** si personne, pas même celui qui gère le service, ne doit pouvoir vous relier au site : son fonctionnement est expliqué dans le guide sur le [dark web](/fr/articles/dark-web/).

Aucun des trois ne vous cache si vous vous connectez avec votre compte. Cookies, connexions et caractéristiques du navigateur vous reconnaissent même quand l'adresse IP a changé.

## Proxy gratuit : fonctionnement et risques

Un **proxy web** (proxy site, proxy en ligne) est une page avec un champ : vous écrivez l'adresse et le site s'ouvre à l'intérieur. Vous n'installez rien, et pour voir une page publique depuis un autre pays cela peut suffire. Les limites arrivent vite : vidéos qui ne se lancent pas, connexions qui échouent, contrôles « je ne suis pas un robot » à répétition.

Le risque tient au fonctionnement : c'est lui qui télécharge la page et la réécrit, puis vous l'envoie. Il peut donc lire aussi ce que vous tapez dans les formulaires d'un site HTTPS, car la connexion chiffrée s'arrête sur son serveur.

Les listes de **proxys gratuits** sont autre chose : adresses et ports à saisir dans les réglages. Un groupe de chercheurs les a testées chaque jour pendant 30 mois. Sur plus de 640 600 proxys gratuits récoltés dans 11 listes :

- seulement **34,5 %** ont fonctionné au moins une fois ;
- **16 923** modifiaient le contenu des pages ;
- **42 206** semblaient tourner sur des routeurs MikroTik, c'est-à-dire des appareils que leur propriétaire partage peut-être sans le savoir.

**Quel est le meilleur proxy gratuit ?** Celui que vous gérez vous-même, par exemple sur votre serveur avec `ssh -D`, ou l'offre gratuite d'un fournisseur qui a un nom, un siège et une politique de confidentialité claire. Jamais une adresse anonyme tirée d'une liste. Si vous devez vraiment en utiliser un, faites-le sans vous connecter à aucun compte, uniquement sur des sites HTTPS, sans installer de certificat ni de programme. Si le navigateur signale que le certificat n'est pas valable, fermez l'onglet.

### Proxys résidentiels : quand la sortie est chez quelqu'un

Un **proxy résidentiel** loue l'adresse de lignes domestiques. Certaines personnes acceptent en échange de petites sommes. Beaucoup ne le savent pas : le code arrive dans des applications gratuites, des VPN gratuits ou des box TV déjà infectées à l'achat.

En janvier 2026 Google a visé un de ces réseaux, **IPIDEA**, et a compté plus de 600 applications Android contenant son code. Pour celui qui se retrouve dans un réseau de ce type, le préjudice est concret : les actions d'un inconnu partent de son adresse, et son appareil devient une porte vers le réseau familial.

Méfiez-vous des applications qui vous paient pour la « bande passante inutilisée » et des box qui promettent tout le streaming gratuit.

### Un proxy permet-il d'accéder aux sites bloqués ?

Parfois oui, si le blocage ne regarde que l'adresse ou le DNS. Souvent non : plateformes vidéo, jeux et services de streaming reconnaissent les adresses des proxys et les refusent. Sur un réseau scolaire ou d'entreprise, contourner le filtre peut enfreindre le règlement. Et un contenu illégal reste illégal même vu à travers un proxy.

### Un proxy pour YouTube fonctionne-t-il ?

Parfois, mais avec deux limites précises. La première est la vitesse : pour une vidéo en HD 1080p, YouTube [recommande 5 Mbps en continu](https://support.google.com/youtube/answer/3037019), et avec un proxy tout ce flux passe par son serveur. Si la vidéo se bloque, baissez la qualité : en 480p, 1,1 Mbps suffisent.

La seconde est l'adresse partagée. Quand un réseau envoie un trafic qui semble automatisé, Google peut [vous demander un reCAPTCHA](https://support.google.com/websearch/answer/86640) dans la Recherche, et il dit que cela arrive aussi avec les VPN.

Ne vous connectez pas à votre compte Google depuis un proxy web : la page est réécrite par lui, donc il peut aussi lire votre mot de passe.

## Comment configurer un proxy

Il vous faut deux données : l'**adresse** (ou le nom) et le **port**, par exemple `proxy.example` et `8080`. Ce sont l'administrateur du réseau ou le service qui vous les donnent. Si en revanche vous avez une adresse qui se termine par `.pac`, c'est un script qui choisit le proxy tout seul : saisissez-la dans le réglage de configuration automatique.

### Proxy sous Windows

1. Ouvrez **Paramètres**, **Réseau et Internet**, **Proxy**.
2. Dans **Configuration manuelle du proxy**, à côté de **Utiliser un serveur proxy**, cliquez sur **Configurer**.
3. Activez le bouton, saisissez l'adresse et le port, puis **Enregistrer**.
4. S'il y a des sites à ouvrir sans proxy, mettez-les dans les exceptions, séparés par un point-virgule.

Les connexions VPN ont un réglage proxy à part, comme l'indique le [guide de Microsoft](https://support.microsoft.com/fr-fr/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1). Depuis le terminal, vérifiez ainsi :

```powershell
# Proxy de l'utilisateur : ProxyEnable à 0 signifie désactivé
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Adresse et port saisis dans les paramètres
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy des programmes qui utilisent WinHTTP, qui est un réglage différent
netsh winhttp show proxy
```

### Proxy sous Android

1. Ouvrez **Paramètres**, **Réseau et Internet**, **Internet**.
2. Appuyez sur le réseau Wi-Fi auquel vous êtes connecté : les **Détails du réseau** s'ouvrent. Choisissez ensuite **Modifier**.
3. Ouvrez les **Options avancées**, trouvez **Proxy** et choisissez **Manuel**.
4. Renseignez **Nom d'hôte du proxy** et **Port du proxy**, puis enregistrez.

Ce sont les noms d'Android sans personnalisation : votre marque a pu les changer, cherchez alors « proxy » dans les paramètres. C'est Android lui-même qui prévient que le proxy est utilisé par le navigateur et que **d'autres applications pourraient l'ignorer**.

### Proxy sur iPhone

1. Ouvrez **Réglages**, **Wi-Fi**.
2. Touchez le **(i)** à côté du réseau auquel vous êtes connecté.
3. Faites défiler jusqu'à l'option de configuration du proxy et passez en mode manuel.
4. Saisissez le serveur et le port, puis enregistrez.

Là aussi, cela ne vaut que pour ce réseau. Avec les données mobiles, le proxy n'est pas utilisé.

### Proxy dans le navigateur et sur Mac

**Chrome** suit en général le proxy du système. **Firefox** peut avoir le sien : dans les paramètres, panneau **Général**, cherchez la partie réseau et choisissez **Configuration manuelle du proxy**. C'est pratique pour les tests, car le reste de l'ordinateur continue de sortir normalement.

Sur **Mac**, ouvrez **Réglages Système**, **Réseau**, choisissez le service, puis **Détails** et **Proxys**.

Chrome accepte aussi un proxy au démarrage, utile pour un profil séparé :

```bash
# Un profil séparé qui sort par un proxy SOCKS5 local
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Proxy dans le terminal sous Linux

```bash
# Une seule commande
curl -x http://proxy.example:8080 http://example.com/
# Tous les programmes de cette fenêtre qui lisent ces variables
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Adresses à atteindre sans proxy
export no_proxy=localhost,127.0.0.1
# Désactive tout
unset http_proxy https_proxy no_proxy
```

Si `curl` semble ignorer le proxy que vous lui avez donné, regardez `no_proxy` : dans notre test, la requête vers une adresse de cette liste est partie en direct même avec le proxy indiqué dans la commande. `curl --noproxy ''` annule la liste.

### Comment retirer le proxy et quand s'inquiéter

Revenez dans le même écran et désactivez le proxy, ou choisissez **Aucun** sur Android. Sur iPhone, désactivez le proxy depuis le même élément où vous l'avez activé ; dans Firefox, choisissez **Pas de proxy**. Si le navigateur indique qu'il ne parvient pas à se connecter au serveur proxy, une ancienne adresse est généralement restée dans les réglages.

Si chez vous vous trouvez un proxy que **vous n'avez pas mis**, prenez-le au sérieux. Certains malwares en configurent un pour faire passer la navigation par leur programme. Désactivez-le, vérifiez les programmes et extensions installés récemment, faites une analyse et regardez si un certificat inconnu est apparu. S'il se rallume tout seul, quelque chose le remet en place. Sur un ordinateur d'entreprise, en revanche, c'est normal : demandez avant d'y toucher.

## Proxys d'interception : Burp Suite et mitmproxy

À partir d'ici, travaillez uniquement sur vos propres systèmes ou avec une autorisation écrite. Les résultats que vous voyez viennent de notre laboratoire isolé, avec les versions indiquées quand cela compte.

Un **proxy d'interception** se place entre votre navigateur et l'application que vous testez. Il arrête chaque requête, vous la montre en clair et vous laisse la modifier avant qu'elle parte. C'est le moyen le plus rapide de constater qu'un contrôle fait uniquement dans la page ne protège rien : il suffit de changer le prix, l'identifiant ou le rôle après que le navigateur a déjà donné son accord.

- [Burp Suite](/fr/articles/burp-suite/) écoute sur `127.0.0.1:8080` et offre l'interface la plus complète pour les applications web.
- OWASP ZAP est gratuit et libre.
- mitmproxy fonctionne dans le terminal et se pilote avec des scripts Python.

```bash
# Proxy normal sur le port 8080, qui affiche les requêtes
mitmdump -p 8080
# Enregistre tout le trafic dans un fichier à rouvrir ensuite
mitmdump -p 8080 -w traffic.mitm
# Se place devant un seul serveur, sans configurer le client
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Capture un seul programme du même ordinateur
mitmproxy --mode local:curl
```

### Pourquoi HTTPS donne une erreur et comment la résoudre

Pour lire le HTTPS, le proxy crée à la volée un faux certificat pour chaque site. Le client le refuse tant qu'il ne fait pas confiance à l'autorité qui l'a signé. Avec `curl` et mitmproxy 12.3.2, nous avons obtenu ceci :

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

Et dans la fenêtre du proxy, la même chose vue de l'autre côté :

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

En indiquant le certificat du proxy, la requête passe, et c'est mitmproxy qui devient l'émetteur du certificat du site :

```bash
# Fait confiance au certificat de mitmproxy uniquement pour cette commande
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

Sur un téléphone de test, réglez le proxy du Wi-Fi et ouvrez `mitm.it` pour télécharger le certificat. Sur iPhone il faut aussi activer la confiance totale dans **Réglages**, **Général**, **Informations**, **Réglages des certificats**. Toutes les étapes sont dans la [documentation de mitmproxy](https://docs.mitmproxy.org/stable/concepts/certificates/).

Si le navigateur fonctionne et une application non, les raisons typiques sont trois : l'application ignore le proxy, elle ne fait pas confiance aux certificats ajoutés par l'utilisateur, ou elle utilise le **certificate pinning** (elle n'accepte qu'un certificat choisi à l'avance). Une application qui refuse de parler à votre proxy, à cet endroit, est bien conçue.

> Retirez le certificat de test quand vous avez fini. Celui qui vole la clé privée de ce proxy peut se faire passer pour n'importe quel site devant votre appareil.

## Proxy SOCKS et pivoting : entrer dans un réseau interne

Le **pivoting** consiste à utiliser un ordinateur compromis comme passage vers un réseau que vous n'atteignez pas depuis l'extérieur. Dans notre laboratoire il y a trois machines :

| Machine | Adresse | Ce qu'elle atteint |
| --- | --- | --- |
| Attaquant | `10.10.14.5` | Seulement le pivot |
| Pivot | `10.10.14.20` et `172.16.5.1` | Les deux réseaux |
| Serveur interne | `172.16.5.10` | Seulement le réseau interne |

Depuis l'attaquant, le serveur interne ne répond pas. Chaque technique ci-dessous le rend accessible.

![Un proxy SOCKS à travers le pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhcXVhbnQgfCBQaXZvdCB8IFNlcnZldXIgaW50ZXJuZSZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IE91dnJlIGxlIHR1bm5lbCBldCB1biBwcm94eSBTT0NLUyBsb2NhbCZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IERlbWFuZGUgbGEgcGFnZSBkdSBzZXJ2ZXVyIGludGVybmUmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBTZSBjb25uZWN0ZSBkZXB1aXMgbGUgcsOpc2VhdSBpbnRlcm5lJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFLDqXBvbmQgYXUgcGl2b3QmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgTGEgcsOpcG9uc2UgcmV2aWVudCBkYW5zIGxlIHR1bm5lbCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1ODMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNTcxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNTcxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNDIuODgzNyIgeT0iMTE0IiB3aWR0aD0iMjk1LjU2NiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIE91dnJlIGxlIHR1bm5lbCBldCB1biBwcm94eTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlNPQ0tTIGxvY2FsPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI3Ni4wMTA5IiB5PSIyMTAiIHdpZHRoPSIyMjkuMzEyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gRGVtYW5kZSBsYSBwYWdlIGR1PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+c2VydmV1ciBpbnRlcm5lPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjgyIiB4Mj0iMjc2IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNDYuMzk2IiB5PSIzMDYiIHdpZHRoPSIyNDUuODc1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+My4gU2UgY29ubmVjdGUgZGVwdWlzIGxlPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+csOpc2VhdSBpbnRlcm5lPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzNzgiIHgyPSI0NTQuNjY3IiB5Mj0iMzc4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNzMuNzQ1IiB5PSI0MDIiIHdpZHRoPSIxOTEuMTc3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUsOpcG9uZCBhdSBwaXZvdDwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQ1MSIgeDI9IjI4NCIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDMuMjY4OSIgeT0iNDc1IiB3aWR0aD0iMjk0Ljc5NiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0OTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIExhIHLDqXBvbnNlIHJldmllbnQgZGFucyBsZTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI1MjAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnR1bm5lbDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTQ3IiB4Mj0iMTA1LjMzMyIgeTI9IjU0NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkF0dGFxdWFudDwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBpdm90PC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2VydmV1cjwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5pbnRlcm5lPC90ZXh0Pgo8L3N2Zz4K)

### ssh -D : un proxy SOCKS avec ce qui existe déjà

Si vous avez un accès [SSH](/fr/articles/ssh/) au pivot, vous n'avez rien à charger.

```bash
# Proxy SOCKS sur le port 1080 de votre ordinateur, sans ouvrir de shell
ssh -D 1080 -N -f james@10.10.14.20
# Test : la page interne arrive à travers le pivot
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` crée le proxy, `-N` n'exécute aucune commande, `-f` envoie SSH en arrière-plan. Si vous trouvez plutôt un SOCKS déjà ouvert sur une machine, partez du guide sur le port 1080. Si le pivot peut sortir mais que vous ne pouvez pas entrer, on fait l'inverse :

```bash
# Depuis le pivot : le proxy SOCKS s'ouvre sur la machine de l'attaquant
ssh -R 1080 -N -f james@10.10.14.5
```

Avec le seul port après `-R`, SSH fait office de SOCKS : le port s'ouvre chez vous, les connexions partent du pivot. Utilisez un compte créé exprès : ce pivot a en main une clé qui donne accès à votre machine.

### proxychains : faire passer aussi les programmes qui ne gèrent pas les proxys

Proxychains intercepte les connexions d'un programme et les envoie dans le proxy. Au bas de `/etc/proxychains4.conf`, mettez le vôtre et supprimez la ligne d'exemple :

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Scan complet de trois ports à travers le pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

Depuis notre laboratoire, avec proxychains 4.17 et Nmap 7.94 :

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

Ce qui se passe mal en général :

- **Scan SYN (`-sS`)** : ne passe pas. Il construit les paquets à la main et contourne le proxy. Chez nous il a répondu `failed to determine route`. Utilisez `-sT`.
- **Ping et UDP** : proxychains ne transporte que le TCP. Il faut `-Pn`, sinon l'hôte semble éteint.
- **Ports fermés ou filtrés** : ne vous fiez pas à la différence, à travers un proxy les deux cas se confondent.
- **Programmes compilés en statique**, comme beaucoup de programmes écrits en Go : ils ignorent proxychains. Cherchez leur option pour le proxy.
- **Lenteur** : choisissez peu de ports, ou chargez le scanner sur le pivot.

### chisel : un SOCKS à l'intérieur de HTTP

Chisel est un programme unique qui joue à la fois le client et le serveur. Le tunnel passe dans une connexion web, utile quand depuis le pivot on ne peut sortir que vers des ports de navigateur.

```bash
# Attaquant : attend le pivot et accepte les tunnels inversés
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot : se connecte vers l'extérieur et ouvre un SOCKS sur la machine de l'attaquant
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

Le serveur confirme par une ligne qui se termine par `R:127.0.0.1:1080=>socks: Listening`. Dès lors, curl et proxychains s'utilisent comme avant. Sans `--auth`, quiconque trouve votre port peut utiliser le serveur : mettez-le toujours. Sans TLS, la première requête est lisible sur le réseau, et elle porte en clair la mention `chisel-v3`.

### ligolo-ng : une route à la place du proxy

Ligolo-ng n'utilise pas SOCKS. Il crée une carte réseau virtuelle sur votre ordinateur : le réseau interne devient une route, et les programmes fonctionnent sans proxychains.

```bash
# Attaquant : lance le serveur avec un certificat qu'il a généré
sudo ./proxy -selfcert
# Pivot : se connecte, pas besoin de droits d'administrateur
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

L'empreinte du certificat est affichée par la commande `certificate_fingerprint` dans la console du serveur. Puis, toujours dans la console :

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

Dans notre test, `nmap -sS` a donné le même résultat que le scan avec proxychains, en moins de temps. Le serveur doit toutefois créer la carte réseau, donc sur **votre** ordinateur il faut les droits d'administrateur. Au démarrage, il avertit aussi que le nom par défaut `ligolo` dans le certificat est un indice pour ceux qui défendent.

### Lequel utiliser

| Outil | À charger sur le pivot | Compatible avec `nmap -sS` ? | Quand c'est utile |
| --- | --- | --- | --- |
| `ssh -D` | Rien | Non | Vous avez déjà une clé ou un mot de passe SSH |
| chisel | Un fichier | Non | On ne sort qu'avec du trafic web |
| ligolo-ng | Un fichier | Oui | Grand réseau, beaucoup d'outils, test long |

La méthode complète, avec plusieurs sauts l'un après l'autre, est dans le guide sur le pivoting.

## Trouver un proxy ouvert

Un **proxy ouvert** accepte les requêtes de n'importe qui. S'il se trouve sur une machine qui a un pied dans le réseau interne, c'est un pivot déjà prêt : pas d'exploit, il suffit de demander. Les ports à surveiller sont `3128` (Squid), `8080`, `8888` et `1080` (SOCKS).

```bash
# Cherche les proxys dans le réseau autorisé
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Vérifie si le proxy ouvre vraiment une adresse interne
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# Le même test à la main
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

Dans notre test, Nmap a répondu `Potentially OPEN proxy`, et `curl` a affiché la page interne. Les arguments comptent : sans eux, le script essaie d'atteindre un site sur Internet et peut ne pas remarquer un proxy qui n'a accès qu'au réseau interne.

Dans le rapport, indiquez ce qu'on atteint : tableaux de bord, services à l'écoute sur `127.0.0.1` du proxy, adresses du cloud. C'est le même dommage qu'une SSRF (un serveur convaincu de faire des requêtes à votre place). Squid a son propre guide : port 3128.

## Reverse proxy : à quoi il sert et comment on en abuse

Un **reverse proxy** se place devant les serveurs d'un site. Nginx, HAProxy, Traefik et des réseaux comme Cloudflare font ce travail : ils accueillent le visiteur, gèrent le HTTPS et transmettent la requête à l'application. **Nginx Proxy Manager** est un panneau qui permet de le faire depuis le navigateur, très utilisé sur les serveurs domestiques.

Le problème survient quand proxy et application **ne comprennent pas la même chose**.

### X-Forwarded-For : se faire passer pour une autre adresse

L'application placée derrière le proxy voit toujours l'adresse du proxy. La vraie arrive écrite dans un en-tête, que le visiteur peut cependant envoyer lui aussi.

```bash
# Le visiteur déclare une adresse inventée
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

Avec la configuration Nginx la plus copiée, `$proxy_add_x_forwarded_for`, dans notre test l'application a reçu ceci :

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

La valeur fausse est la **première**, la vraie la dernière. Une application qui lit la première se laisse piéger : elle contourne les limites de tentatives, les listes d'adresses autorisées et les journaux. Essayez avec `127.0.0.1` sur un panneau qui ne répond qu'en local.

On corrige ainsi : le premier proxy de la chaîne **écrase** l'en-tête, et l'application ne fait confiance qu'aux proxys qu'elle connaît.

```nginx
# Jette ce qu'a écrit le visiteur
proxy_set_header X-Forwarded-For $remote_addr;
```

### Une barre oubliée dans proxy_pass

```nginx
# Faux : il manque la barre après /api
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

Dans notre test, en demandant `/api../admin`, le serveur derrière a reçu `/v1/../admin`. Si l'application résout ce chemin relatif, on sort du dossier publié et on arrive sur `/admin`. Avec `location /api/` l'astuce ne fonctionne pas.

```bash
# --path-as-is empêche curl de corriger le chemin tout seul
curl --path-as-is http://127.0.0.1:8088/api../admin
```

Quand en revanche proxy et serveur ne s'accordent pas sur **où se termine** une requête, on arrive au HTTP request smuggling. Et si vous découvrez la vraie adresse du serveur, par exemple grâce à un ancien enregistrement DNS, vous essayez de lui parler sans passer par le proxy ni par ses protections. C'est pourquoi le serveur doit n'accepter de connexions que de son reverse proxy.

## Adversary-in-the-middle : le proxy qui vole la session

Dans l'**adversary-in-the-middle** (AiTM), le faux site n'est pas une copie : c'est un reverse proxy placé devant le **vrai** site. La victime voit la page authentique, saisit son mot de passe et passe aussi le second facteur. Le proxy garde le cookie de session, c'est-à-dire la preuve que la connexion a déjà eu lieu.

![Le vol de session avec un reverse proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYzMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaWN0aW1lIHwgU2l0ZSBkZSBsJiN4Mjc7YXR0YXF1YW50IHwgVnJhaSBzaXRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IE91dnJlIGxlIGxpZW4gZXQgc2Fpc2l0IGxlIG1vdCBkZSBwYXNzZSZxdW90OywgJnF1b3Q7ISAyICZndDsgMyB8IFRyYW5zbWV0IGxlIG1vdCBkZSBwYXNzZSBhdSB2cmFpIHNpdGUmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgRGVtYW5kZSBsZSBzZWNvbmQgZmFjdGV1ciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTYWlzaXQgbGUgY29kZSZxdW90OywgJnF1b3Q7ISAyICZndDsgMyB8IFRyYW5zbWV0IGxlIGNvZGUmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCBMZSBjb29raWUgZGUgc2Vzc2lvbiByZXN0ZSDDoCBsJiN4Mjc7YXR0YXF1YW50JnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjYzMyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjYyMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI2MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI2MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzOC44MzkxIiB5PSIxMTQiIHdpZHRoPSIzMDMuNjU1IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gT3V2cmUgbGUgbGllbiBldCBzYWlzaXQgbGUgbW90PC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+ZGUgcGFzc2U8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIyNi45NDMiIHk9IjIxMCIgd2lkdGg9IjI4NC43OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIFRyYW5zbWV0IGxlIG1vdCBkZSBwYXNzZTwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmF1IHZyYWkgc2l0ZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjgyIiB4Mj0iNDU0LjY2NyIgeTI9IjI4MiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjIxLjkzNiIgeT0iMzA2IiB3aWR0aD0iMjk0Ljc5NiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIERlbWFuZGUgbGUgc2Vjb25kIGZhY3RldXI8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzNTUiIHgyPSIyODQiIHkyPSIzNTUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEwNS40NzkiIHk9IjM3OSIgd2lkdGg9IjE3MC4zNzYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDAxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBTYWlzaXQgbGUgY29kZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQyOCIgeDI9IjI3NiIgeTI9IjQyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjY1LjQ2MyIgeT0iNDUyIiB3aWR0aD0iMjA3Ljc0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ3NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gVHJhbnNtZXQgbGUgY29kZTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTAxIiB4Mj0iNDU0LjY2NyIgeTI9IjUwMSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjIxLjkzNiIgeT0iNTI1IiB3aWR0aD0iMjk0Ljc5NiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI1NDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjYuIExlIGNvb2tpZSBkZSBzZXNzaW9uIHJlc3RlPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjU3MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+w6AgbCdhdHRhcXVhbnQ8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI1OTciIHgyPSIyODQiIHkyPSI1OTciIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5WaWN0aW1lPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5TaXRlIGRlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+bCdhdHRhcXVhbnQ8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VnJhaSBzaXRlPC90ZXh0Pgo8L3N2Zz4K)

Microsoft a décrit une campagne de ce type visant plus de 10 000 organisations, réalisée avec Evilginx2. Avec le cookie volé, les attaquants entraient dans la messagerie sans refaire la connexion et s'insinuaient dans les conversations sur les paiements.

Le point faible est unique : **l'adresse dans la barre n'est pas la bonne**. Le cadenas n'aide pas, car le proxy a lui aussi un certificat valide. Les codes SMS et les applications à codes ne suffisent pas. Une [passkey](/fr/articles/passkey/) ou une clé physique, en revanche, suffit, car elle ne répond qu'au domaine pour lequel elle a été créée.

Dans un test autorisé, on convient à l'avance des destinataires, de la durée et de la clôture des sessions collectées. Pour la préparation, voir le guide sur Evilginx.

## Comment repérer un proxy ou un tunnel dans le réseau

| Signal | Ce que cela peut être | Où regarder |
| --- | --- | --- |
| `sshd` qui ouvre des connexions vers de nombreux hôtes internes | `ssh -D` | Connexions du serveur, journal SSH |
| Une connexion web qui reste ouverte des heures | chisel ou similaire | Journaux du proxy d'entreprise et du pare-feu |
| `chisel-v3` dans une requête avec `Upgrade: websocket` | chisel sans TLS | IDS, capture réseau |
| Certificat au nom `ligolo`, port `11601` | ligolo-ng avec les valeurs par défaut | Journaux TLS |
| Un seul serveur qui essaie beaucoup de ports internes | Scan à travers un pivot | Pare-feu interne |
| Connexion réussie depuis un lieu ou un fournisseur nouveau, puis règles étranges dans la messagerie | Cookie volé par AiTM | Journaux de connexion, messagerie |

Les noms et les ports se changent en une minute. Il vaut mieux regarder le **comportement** : un serveur qui n'a aucune raison de parler aux ordinateurs internes et qui commence à le faire.

### Voir un tunnel SSH depuis le pivot

```bash
# Connexions ouvertes avec le programme qui les utilise
sudo ss -tnp state established
# Tentatives de transfert échouées ou refusées par SSH
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

Dans notre test, avec le proxy en service, on voyait sur le pivot le **même processus** `sshd` avec deux connexions : une venant de l'attaquant et une vers le serveur interne.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

Après le scan, le journal de notre pivot contenait aussi les ports fermés :

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Barrer la route

1. Là où les redirections SSH ne servent pas, mettez `AllowTcpForwarding no` dans `sshd_config`. Dans notre test le proxy s'ouvrait encore sur l'ordinateur de l'attaquant, mais chaque requête était refusée et consignée dans le journal. Celui qui a un shell peut quand même charger autre chose : c'est un obstacle, pas un mur.
2. **Limitez les sorties.** Un serveur ne doit atteindre que les adresses dont il a besoin. Chisel et ligolo-ng partent de l'intérieur vers l'extérieur.
3. **Séparez les réseaux**, pour qu'un pivot ne voie pas tout.
4. Sur le proxy d'entreprise, exigez une authentification et interdisez les destinations internes et `127.0.0.1`.
5. Contre l'AiTM, utilisez des passkeys ou des clés physiques et n'acceptez les connexions que depuis des appareils gérés. Si un compte est compromis, **révoquez les sessions** : changer le mot de passe peut ne pas suffire.

## Questions fréquentes sur les proxys

### Vaut-il mieux garder le proxy activé ou désactivé ?

Chez vous, désactivé : si vous n'en avez pas besoin, rien ne vous manque. Au travail, gardez celui que l'administrateur a configuré. L'option Windows qui **détecte automatiquement** les paramètres est autre chose et ne signifie pas que vous utilisez un proxy.

### Utiliser un proxy est-il légal ?

Le proxy est un outil réseau ordinaire : Windows propose même un écran pour le configurer. Ce qui compte, c'est ce que vous en faites : entrer dans un système sans autorisation reste une infraction en France selon l'article 323-1 du code pénal, même en passant par dix proxys. Pour un cas concret, demandez l'avis d'un avocat. Le gestionnaire du proxy peut avoir des journaux qui remontent jusqu'à vous.

### Comment trouver mon serveur proxy ?

Regardez les réglages réseau de l'appareil et ceux de Firefox, qui peuvent être différents. Comparez ensuite votre adresse IP publique sur un site qui l'affiche, depuis le navigateur puis depuis le téléphone en données mobiles. Un proxy transparent n'apparaît pas dans les réglages : un indice est le certificat d'un site connu émis par votre entreprise plutôt que par une autorité publique.

## Sources

- [MDN : serveur proxy et tunnels](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft : utiliser un serveur proxy dans Windows, avec les pages officielles des autres systèmes](https://support.microsoft.com/fr-fr/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy : certificats, modes et options](https://docs.mitmproxy.org/stable/concepts/certificates/)
