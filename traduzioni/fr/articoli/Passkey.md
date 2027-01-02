---
title: "Passkey : qu'est-ce que c'est, création et contournement"
description: Qu'est-ce qu'une passkey, comment la créer et la supprimer sur Google, Amazon et iPhone, et comment un faux site vous ramène au mot de passe. Avec un test.
image: /passkey.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
slug: passkey
keyword: passkey
ai_label: translated
---
Une **passkey** est une clé numérique qui remplace le mot de passe. Elle se trouve sur votre téléphone, sur votre ordinateur ou dans un gestionnaire de mots de passe, et vous l'utilisez avec le même geste que pour déverrouiller l'appareil : empreinte, visage ou code PIN. Rien à retenir et rien à saisir sur une page, donc un faux site ne peut pas vous la faire taper. Voici comment la créer, où la retrouver et comment la supprimer sur Google, Amazon, Microsoft, Apple et WhatsApp, et ce qui se passe si vous perdez votre téléphone. Si vous cherchez le code que demandent écouteurs ou voiture, passez à la passkey Bluetooth : elle porte le même nom mais c'est autre chose. Ensuite vient la partie offensive. La passkey résiste bien, alors les attaquants la contournent : ils vous ramènent au mot de passe, volent la session déjà ouverte ou passent par la récupération du compte. On voit comment, et comment le tester dans un cadre autorisé.

## Qu'est-ce qu'une passkey ?

Une passkey, c'est une paire de clés liées entre elles : l'appareil en génère deux quand vous la créez. La clé **privée** reste sur l'appareil ou dans votre gestionnaire de mots de passe. La clé **publique** part vers le site. Le site ne reçoit jamais de secret : si l'on vole sa base de données, les clés publiques ne permettent d'entrer nulle part.

Un exemple : vous ouvrez une boutique en ligne, vous touchez le champ du nom d'utilisateur, votre compte apparaît, vous posez le doigt et vous êtes dedans. Pas de mot de passe et, en général, pas de code par SMS.

L'empreinte et le visage **ne sont jamais envoyés au site**. Ils servent seulement à dire à l'appareil : « c'est bien moi, utilise la clé ».

### Différence entre mot de passe et passkey

| Question | Mot de passe | Passkey |
| --- | --- | --- |
| Qui la connaît | Vous et, sous forme protégée, le site | Personne : la clé privée ne se voit pas |
| Peut-on la saisir sur un faux site | Oui | Non, elle est liée au vrai domaine |
| Peut-on la réutiliser ailleurs | Oui, et c'est le problème le plus courant | Non, chaque site a la sienne |
| Si le site est piraté | Il faut la changer | La clé publique ne suffit pas pour entrer |
| Si vous perdez le téléphone | Rien ne change | Cela dépend de l'endroit où elle était enregistrée |
| Point faible | Vol et réutilisation | Déverrouillage de l'appareil et récupération du compte |

### Passkey synchronisée ou liée à l'appareil

- **Synchronisée** : elle est dans un gestionnaire comme Mots de passe d'Apple, le Gestionnaire de mots de passe Google, Microsoft Password Manager ou Bitwarden. Vous la retrouvez sur les autres appareils liés au même compte.
- **Liée à l'appareil** : elle reste à un seul endroit, par exemple une clé de sécurité USB ou Windows Hello. Elle est plus difficile à copier, mais si vous perdez l'objet, vous perdez la passkey.

Pour presque tout le monde, la première convient. Ceux qui administrent des systèmes importants préfèrent la seconde, avec une clé de secours.

## Comment fonctionne une passkey

Elle repose sur **WebAuthn**, le standard qui permet à un site de demander une signature au navigateur. L'ensemble formé par WebAuthn et le protocole qui dialogue avec les téléphones et les clés physiques s'appelle FIDO2. À chaque connexion, le site envoie un défi, c'est-à-dire un nombre aléatoire utilisé une seule fois. L'appareil le signe et le site vérifie la signature avec la clé publique.

![Ce qui se passe quand vous vous connectez avec une passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb3VzIHwgTmF2aWdhdGV1ciB8IEFwcGFyZWlsIHwgU2l0ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDQgfCBPdXZyZSBsYSBwYWdlIGRlIGNvbm5leGlvbiZxdW90OywgJnF1b3Q7NCAmZ3Q7IDIgfCBEw6lmaSBhbMOpYXRvaXJlIGV0IG5vbSBkZSBkb21haW5lJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IERlbWFuZGUgbGEgY2zDqSBkZSBjZSBkb21haW5lJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IEVtcHJlaW50ZSwgdmlzYWdlIG91IFBJTiZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBEw6lmaSBzaWduw6kmcXVvdDssICZxdW90OzIgJmd0OyA0IHwgU2lnbmF0dXJlIGV0IGFkcmVzc2UgcsOpZWxsZSBkZSBsYSBwYWdlJnF1b3Q7LCAmcXVvdDs0ICZndDsgMSB8IFNpZ25hdHVyZSB2YWxpZGUgOiB2b3VzIMOqdGVzIGRlZGFucyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI2MzUiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNjIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNjIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNjIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNjIzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMjEwLjA5OCIgeT0iODkiIHdpZHRoPSIyOTkuODAzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBPdXZyZSBsYSBwYWdlIGRlIGNvbm5leGlvbjwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIxMzgiIHgyPSI2MTciIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI3My45ODYiIHk9IjE2MiIgd2lkdGg9IjM0Ni4wMjciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIETDqWZpIGFsw6lhdG9pcmUgZXQgbm9tIGRlIGRvbWFpbmU8L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjIxMSIgeDI9IjI3NyIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM5LjU2NiIgeT0iMjM1IiB3aWR0aD0iMjQwLjg2OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gRGVtYW5kZSBsYSBjbMOpIGRlIGNlPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kb21haW5lPC90ZXh0PgogIDxsaW5lIHgxPSIyNzMiIHkxPSIzMDciIHgyPSI0NDMiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEzMi45MjEiIHk9IjMzMSIgd2lkdGg9IjI4MC4xNTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjczIiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEVtcHJlaW50ZSwgdmlzYWdlIG91IFBJTjwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIzODAiIHgyPSI0NDMiIHkyPSIzODAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI5MS4zNzYiIHk9IjQwNCIgd2lkdGg9IjEzNy4yNDkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSI0MjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIETDqWZpIHNpZ27DqTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNDUzIiB4Mj0iMjc3IiB5Mj0iNDUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNDcuNDA4IiB5PSI0NzciIHdpZHRoPSIzOTkuMTg1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNDk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiBTaWduYXR1cmUgZXQgYWRyZXNzZSByw6llbGxlIGRlIGxhIHBhZ2U8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjUyNiIgeDI9IjYxNyIgeTI9IjUyNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTc0LjA4MiIgeT0iNTUwIiB3aWR0aD0iMzcxLjgzNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjU3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ny4gU2lnbmF0dXJlIHZhbGlkZSA6IHZvdXMgw6p0ZXMgZGVkYW5zPC90ZXh0PgogIDxsaW5lIHgxPSI2MjEiIHkxPSI1OTkiIHgyPSIxMDMiIHkyPSI1OTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iOTkiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5OYXZpZ2F0ZXVyPC90ZXh0PgogIDxyZWN0IHg9IjM2OCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QXBwYXJlaWw8L3RleHQ+CiAgPHJlY3QgeD0iNTQyIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNjIxIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TaXRlPC90ZXh0Pgo8L3N2Zz4K)

Deux détails comptent. Le navigateur inscrit dans les données signées **l'adresse réelle** de la page. Et un défi déjà utilisé ne vaut plus rien : enregistrer le trafic pour le rejouer ne sert donc à rien.

## Générateur de passkey : en existe-t-il un ?

Non, vous n'avez pas besoin d'un générateur de passkey. La passkey est créée **par votre appareil** au moment où le site vous la propose ; elle est déjà aléatoire et différente pour chaque compte. Vous ne la voyez pas, ne la copiez pas et ne la choisissez pas.

Un site qui promet de « générer une passkey » à coller ailleurs parle en réalité d'autre chose :

- un **mot de passe aléatoire** : utilisez alors le générateur d'un [gestionnaire de mots de passe](/fr/articles/gestionnaire-de-mot-de-passe/) ;
- un code pour le **Bluetooth** ou pour un réseau Wi-Fi ;
- une page de test pour développeurs, utile seulement à eux.

Si une page vous demande de saisir votre passkey, fermez-la. Une vraie passkey ne se saisit pas.

## Passkey Google : comment la créer, la retrouver et la supprimer

Dans les menus de Google, d'Apple et de Microsoft, la passkey s'appelle « clé d'accès ». Dans les menus de Google, d'Apple et de Microsoft, la passkey s'appelle « clé d'accès ». Dans les menus de Google, d'Apple et de Microsoft, la passkey s'appelle « clé d'accès ». Dans les menus de Google, d'Apple et de Microsoft, la passkey s'appelle « clé d'accès ». Il faut au minimum Windows 10, macOS Ventura, Android 9 ou iOS 16, un navigateur à jour et le verrouillage de l'écran activé. Créez la passkey **uniquement sur un appareil à vous** : quiconque peut le déverrouiller peut entrer dans votre compte Google, même si vous vous êtes déconnecté.

### Créer une passkey Google

Vous la créez en quatre étapes :

1. Ouvrez `myaccount.google.com/signinoptions/passkeys` et connectez-vous.
2. Touchez **Créer une clé d'accès**. Pour la mettre sur une clé physique, choisissez **Utiliser un autre appareil**.
3. Déverrouillez l'appareil avec votre empreinte, votre visage ou votre code PIN.
4. Répétez sur un second appareil, pour avoir une solution de secours.

Si ça ne marche pas tout de suite, ce n'est pas forcément une erreur : Google prévient qu'une nouvelle passkey peut mettre jusqu'à 7 jours avant de pouvoir servir à la connexion. En navigation privée, vous n'arriverez peut-être pas à la créer.

### Où trouver la passkey Google

Il existe deux listes différentes, et c'est là que l'on s'y perd.

- **La passkey de votre compte Google** se trouve sur la page indiquée plus haut : Compte Google, **Sécurité et connexion**, **Clés d'accès et clés de sécurité**.
- **Les passkeys des autres sites** enregistrées avec Google sont dans le **Gestionnaire de mots de passe Google** : dans Chrome, ouvrez le menu, puis **Mots de passe et saisie automatique**.

La page affiche le nom de la passkey, jamais la clé. C'est normal.

### Supprimer une passkey Google

1. Ouvrez votre compte Google et touchez **Sécurité et connexion**.
2. Dans la section « Comment vous connecter à Google », touchez **Clés d'accès et clés de sécurité**.
3. Choisissez la passkey et touchez **Supprimer**.

Vous voulez la garder mais vous connecter d'abord avec le mot de passe ? Dans la même section, désactivez **Ignorer le mot de passe si possible**. Le guide officiel est la page de Google sur les [passkeys du compte](https://support.google.com/accounts/answer/13548313?hl=fr).

Chrome peut aussi créer une passkey tout seul quand vous vous connectez à un site dont le mot de passe est enregistré. On désactive cette option dans les paramètres du Gestionnaire de mots de passe, à la ligne **Créer automatiquement une clé d'accès pour vous connecter plus vite**.

### Se connecter depuis un ordinateur avec la passkey du téléphone

Saisissez votre nom d'utilisateur, choisissez **Essayer une autre méthode**, puis la passkey. Un code QR apparaît sur l'ordinateur : scannez-le avec le téléphone et confirmez avec l'empreinte ou le PIN. Le **Bluetooth doit être activé** sur les deux appareils, car il sert à vérifier qu'ils sont proches. La passkey n'est pas copiée sur l'ordinateur.

## Passkey Bluetooth : où se trouve le code

La passkey Bluetooth est le **code d'appairage** entre deux appareils, par exemple téléphone et voiture. Elle n'a rien à voir avec les passkeys des sites et n'ouvre aucun compte.

- **Un code à l'écran** : c'est un numéro de six chiffres, de 000000 à 999999, créé à ce moment-là. Saisissez-le sur l'autre appareil, ou confirmez s'il est identique sur les deux.
- **Pas d'écran** (écouteurs, enceintes, anciens accessoires) : si l'on vous demande un code, cherchez-le dans le manuel. Si vous ne le trouvez pas, [Google suggère](https://support.google.com/android/answer/9075925?hl=fr) d'essayer les plus courants, 0000 et 1234.
- **Voiture** : lancez l'appairage depuis le menu du téléphone de la voiture et regardez l'écran. Le code apparaît là ou sur le mobile.

Si l'on vous demande un code Bluetooth alors que **vous n'appairez rien**, refusez : la demande peut venir de l'appareil de quelqu'un d'autre.

## Créer et supprimer une passkey sur Amazon, Microsoft, iPhone et WhatsApp

La règle vaut partout : la passkey se supprime **à deux endroits**. Sur le site, pour qu'elle ne soit plus valable. Dans le gestionnaire où elle est enregistrée, pour que l'appareil arrête de la proposer. Si vous la retirez seulement du téléphone, le site continue de l'accepter depuis un autre appareil synchronisé.

### Passkey Amazon

- **Créer** : Votre compte, **Connexion et sécurité**, puis **Configurer** à côté de Passkey.
- **Supprimer** : même page, ouvrez **Passkey**, touchez l'icône de la corbeille et confirmez. Puis retirez-la aussi du gestionnaire.
- **À savoir** : Amazon n'en accepte qu'une par gestionnaire de passkeys. Sur un Amazon d'un autre pays, il peut en falloir une autre. Le mot de passe continue de fonctionner.

### Passkey Microsoft, Outlook et Windows

- **Créer** : ouvrez `account.live.com/proofs/manage`, choisissez d'ajouter un nouveau moyen de connexion, puis visage, empreinte, PIN ou clé de sécurité. Cela vaut aussi pour Outlook, puisque le compte est le même.
- **Choisir où l'enregistrer** : gestionnaire de mots de passe, téléphone, clé physique ou Windows Hello. Avec **Windows Hello, elle reste uniquement sur cet ordinateur** et ne se récupère pas si vous le perdez ou réinstallez le système.
- **Voir celles de Windows 11** : Paramètres, **Comptes**, **Clés d'accès**.
- **Comptes professionnels ou scolaires** : `mysignins.microsoft.com/security-info`, si l'organisation l'autorise.

### Passkey Apple sur iPhone

- **Activer** : il faut le trousseau iCloud et l'authentification à deux facteurs. Il n'y a pas d'interrupteur « passkey » à activer.
- **Créer** : allez sur le site ou dans l'appli, ouvrez les réglages du compte et, quand il vous propose d'enregistrer une passkey, touchez **Continuer**.
- **Retrouver** : appli **Mots de passe**, rubrique **Clés d'accès**.
- **Supprimer** : appli Mots de passe, **Clés d'accès**, choisissez le compte, **Modifier**, **Supprimer**, **Supprimer la clé d'accès**.

### Passkey WhatsApp

WhatsApp utilise les passkeys pour deux choses différentes.

- **Se connecter à votre compte** : cherchez « passkey » dans les paramètres de l'appli. Si l'option existe, c'est là que vous la créez et la gérez. Les noms et l'emplacement peuvent changer selon la version.
- **Protéger la sauvegarde des discussions** : Réglages, **Discussions**, **Sauvegarde des discussions**, **Sauvegarde chiffrée de bout en bout**. Elle a été annoncée le 30 octobre 2025 et remplace le mot de passe ou la clé à 64 chiffres.

La passkey **n'arrête pas** la personne qui vous convainc de relier son appareil à votre compte avec un QR code. Si c'est déjà arrivé, suivez le guide sur [WhatsApp piraté](/fr/articles/whatsapp-pirate/).

### Passkey Facebook, Android et Samsung

Sur **Facebook**, la passkey se crée et se gère depuis l'Espace Comptes, et elle vaut aussi pour Messenger. Sur **Android**, les passkeys finissent en général dans le Gestionnaire de mots de passe Google ; sur les téléphones **Samsung**, le gestionnaire peut être Samsung Pass. Regardez le nom affiché dans la fenêtre d'enregistrement : c'est là que vous la retrouverez.

## Transférer une passkey sur un nouveau téléphone

On ne copie pas un fichier. Vous avez trois options :

1. **Même écosystème** : connectez-vous sur le nouveau téléphone avec le même compte Apple ou Google. Les passkeys synchronisées arrivent toutes seules. Google peut vous demander le PIN du Gestionnaire de mots de passe ou le verrouillage de l'écran de l'ancien Android.
2. **D'iPhone vers Android ou l'inverse** : connectez-vous au site avec l'ancienne passkey, en utilisant le QR code, et **créez-en une nouvelle** sur le nouveau téléphone. Cela fonctionne entre marques différentes.
3. **Transfert entre gestionnaires** : il existe une norme de la FIDO Alliance pour transférer passkeys et mots de passe d'un gestionnaire à l'autre, de façon protégée. Elle ne fonctionne que si les deux gestionnaires l'ont adoptée.

Effacez l'ancien téléphone **après** avoir testé la connexion depuis le nouveau.

## Vous avez perdu le téléphone avec vos passkeys : que faire

Celui qui le trouve doit d'abord le déverrouiller : un code PIN long compte donc plus que jamais. Procédez ainsi :

1. **Verrouillez ou effacez le téléphone** depuis un autre appareil, avec Localiser d'Apple ou de Google.
2. **Connectez-vous au compte principal** depuis un appareil que vous avez encore, ou avec le mot de passe et le second facteur.
3. **Retirez la passkey du téléphone perdu** depuis Google, Microsoft, Amazon et les autres sites importants.
4. **Récupérez les autres** en reliant le nouveau téléphone au même gestionnaire.

Avec le trousseau iCloud, la récupération exige le compte et le mot de passe Apple, un SMS envoyé à votre numéro et le code de l'appareil. Il y a au maximum dix tentatives : ensuite, la copie est détruite.

Si la passkey n'existait que sur cet appareil, elle ne se récupère pas. Connectez-vous avec une autre méthode et créez-en une nouvelle. C'est pourquoi il en faut **deux, à des endroits différents**, pour les comptes importants.

## Pourquoi le phishing ne fonctionne pas contre une passkey

Chaque passkey appartient à un nom de domaine, appelé **RP ID** (l'identifiant du site). C'est le navigateur qui le compare à la page ouverte, pas vous. Une adresse qui ressemble à la bonne trompe une personne, mais pour le navigateur c'est un autre nom, point final.

![Une fausse page tente d'utiliser la passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQ4NSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaWN0aW1lIHwgTmF2aWdhdGV1ciB8IEZhdXggc2l0ZSB8IFZyYWkgc2l0ZSZxdW90OywgJnF1b3Q7ISAzICZndDsgNCB8IE91dnJlIHVuZSBjb25uZXhpb24gZXQgcmXDp29pdCB1biB2cmFpIGTDqWZpJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAyIHwgRGVtYW5kZSB1bmUgc2lnbmF0dXJlIHBvdXIgbGUgdnJhaSBzaXRlJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFJlZnVzIDogbGUgZG9tYWluZSBuZSBjb3JyZXNwb25kIHBhcyZxdW90OywgJnF1b3Q7ISAzICZndDsgMSB8IEFmZmljaGUgdW5lIGVycmV1ciBldCBwcm9wb3NlIGxlIG1vdCBkZSBwYXNzZSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI0ODUiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNDczIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNDczIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNDczIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNDczIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iNDAzLjE2NiIgeT0iODkiIHdpZHRoPSIyNjEuNjY4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjUzNCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4xLiBPdXZyZSB1bmUgY29ubmV4aW9uIGV0PC90ZXh0PgogIDx0ZXh0IHg9IjUzNCIgeT0iMTM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5yZcOnb2l0IHVuIHZyYWkgZMOpZmk8L3RleHQ+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjE2MSIgeDI9IjYxNyIgeTI9IjE2MSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjI5LjE2NiIgeT0iMTg1IiB3aWR0aD0iMjYxLjY2OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gRGVtYW5kZSB1bmUgc2lnbmF0dXJlPC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMjMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5wb3VyIGxlIHZyYWkgc2l0ZTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMjU3IiB4Mj0iMjc3IiB5Mj0iMjU3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMzkuMTgxIiB5PSIyODEiIHdpZHRoPSIyNDEuNjM4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMzAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSZWZ1cyA6IGxlIGRvbWFpbmUgbmU8L3RleHQ+CiAgPHRleHQgeD0iMzYwIiB5PSIzMjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNvcnJlc3BvbmQgcGFzPC90ZXh0PgogIDxsaW5lIHgxPSIyNzMiIHkxPSIzNTMiIHgyPSI0NDMiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjY3LjYyOTYiIHk9IjM3NyIgd2lkdGg9IjQxMC43NDEiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjczIiB5PSIzOTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIEFmZmljaGUgdW5lIGVycmV1ciBldCBwcm9wb3NlIGxlIG1vdCBkZTwvdGV4dD4KICA8dGV4dCB4PSIyNzMiIHk9IjQyMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+cGFzc2U8L3RleHQ+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9IjQ0OSIgeDI9IjEwMyIgeTI9IjQ0OSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI5OSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VmljdGltZTwvdGV4dD4KICA8cmVjdCB4PSIxOTQiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPk5hdmlnYXRldXI8L3RleHQ+CiAgPHJlY3QgeD0iMzY4IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5GYXV4IHNpdGU8L3RleHQ+CiAgPHJlY3QgeD0iNTQyIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNjIxIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5WcmFpIHNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

C'est pourquoi le phishing en temps réel échoue aussi, celui où un proxy comme Evilginx se place au milieu et relaie tout vers le vrai site. Mots de passe et codes passent, la signature non. Regardez toutefois la dernière ligne du schéma : l'attaque ne s'arrête pas là, elle trouve une autre porte d'entrée.

## Passkey piratée : comment on entre quand même dans un compte

Presque personne ne s'attaque à la cryptographie : on s'attaque à ce qui l'entoure. Voici les chemins à connaître et à intégrer dans un test de prise de contrôle de compte.

| Parcours | Ce qu'il faut à l'attaquant | Ce qui l'arrête |
| --- | --- | --- |
| Retour au mot de passe ou au SMS | Une méthode faible encore active | Retirer cette méthode |
| Cookie de session | Un malware ou une faille du site | Sessions courtes et liées à l'appareil |
| Extension malveillante | Une extension avec accès aux pages | Liste d'extensions autorisées |
| Code d'appareil | Que vous saisissiez un code sur une vraie page | Bloquer ce flux |
| Récupération du compte | E-mail, SIM ou service client | Une récupération aussi solide que la connexion |
| Passkey ajoutée en cachette | Une session déjà ouverte | Nouvelle vérification avant l'ajout |

### Downgrade : vous ramener au mot de passe ou au SMS

C'est la voie la plus directe. La fausse page affirme que la passkey « n'est pas disponible » et propose une autre méthode. Si vous choisissez le mot de passe et le code, le proxy les récupère avec le cookie.

Proofpoint l'a montré en août 2025 contre Microsoft Entra ID. Le proxy se présentait comme un navigateur qui ne prend pas en charge FIDO pour ce service, comme Safari sous Windows, et la page de connexion proposait alors les méthodes faibles. Les chercheurs précisaient qu'ils **ne l'avaient pas vu utilisé** dans de vraies attaques jusque-là.

Voici comment le tester, sur un compte de test où la passkey et le code par application sont tous deux activés :

1. Ouvrez la connexion avec le navigateur habituel et notez les méthodes proposées.
2. Dans [Burp Suite](/fr/articles/burp-suite/), ajoutez une règle qui remplace l'en-tête `User-Agent` par celui d'un navigateur non pris en charge.
3. Recommencez et comparez. Si la passkey disparaît et qu'un code apparaît, le repli existe.
4. Terminez la connexion avec la méthode faible. La preuve est la session obtenue **sans passkey**, pas l'écran.
5. Annulez la demande de passkey et regardez ce que propose le site : souvent, cela suffit.

### Vol du cookie de session

La passkey protège le moment de la connexion. Ensuite, le site vous reconnaît grâce à un **cookie** (un petit fichier qui signifie « ce navigateur est déjà connecté »). Quiconque le copie entre sans empreinte ni passkey.

Il est volé par les logiciels qui vident les navigateurs, ou par une faille de la page. Dans le test, ouvrez une session avec la passkey, copiez le cookie dans un second navigateur et vérifiez s'il fonctionne. Déconnectez-vous ensuite du premier et recommencez : si le second reste connecté, la déconnexion ne ferme pas la session côté serveur. Techniques et payloads sont décrits dans session hijacking.

### Extensions de navigateur malveillantes

Une extension capable de lire et de modifier les pages agit **à l'intérieur du vrai site**, là où le domaine est le bon. Elle peut remplacer les fonctions que la page utilise pour demander la passkey, afficher une fausse erreur et vous pousser vers le mot de passe, ou agir dans la session déjà ouverte.

Chrome dispose aussi d'une autorisation dédiée, `webAuthenticationProxy`, créée pour les logiciels de bureau à distance : l'extension qui l'utilise reçoit les requêtes WebAuthn à la place du navigateur. Lors d'un contrôle en entreprise, c'est l'un des premiers éléments à chercher :

```bash
# Cherche les extensions Chrome qui demandent l'autorisation liée aux passkeys (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

Un résultat n'est pas une preuve de malware : ce peut être un outil d'assistance à distance. Il faut le comparer à la liste de ceux qui sont approuvés.

### Phishing par code d'appareil

Ici, la passkey **fonctionne et sert vraiment**, mais pour le compte de quelqu'un d'autre. L'attaquant lance une connexion prévue pour les téléviseurs et les terminaux, reçoit un code et vous l'envoie sous un prétexte : une réunion, un document. Vous ouvrez la vraie page de Microsoft, saisissez le code et confirmez avec la passkey. Les jetons (les clés temporaires de session) partent chez lui.

Microsoft a décrit une campagne de ce type, active depuis août 2024 et attribuée au groupe Storm-2372, avec de fausses invitations à des réunions Teams. Le domaine est le bon, donc le contrôle du navigateur ne peut pas vous aider. Règle simple : **ne saisissez jamais un code que quelqu'un d'autre vous a envoyé**. Les autres appâts sont dans le guide sur le phishing.

### Récupération du compte et assistance

Un compte vaut ce que vaut sa récupération la plus faible. Si « je n'ai plus la passkey » mène à un SMS, celui qui obtient votre numéro par un échange de SIM entre par là. Si cela mène à un e-mail, c'est cet e-mail qu'on attaque. En entreprise, on appelle le support en se faisant passer pour un collègue qui a changé de téléphone.

Dans le test, parcourez chaque « je n'arrive pas à me connecter » et notez quelle preuve est demandée. Les cas classiques sont décrits dans password reset attack.

### Ajouter une passkey de l'attaquant

Celui qui a une session ouverte essaie d'enregistrer **sa propre** passkey. À partir de là, changer le mot de passe ne le met pas dehors. À vérifier : le site demande-t-il une nouvelle vérification avant de l'ajouter ? Envoie-t-il une alerte ? L'affiche-t-il dans la liste avec la date et le nom ?

### Le code QR et la proximité

La connexion par QR code vérifie en Bluetooth que le téléphone et l'ordinateur sont proches : un QR code envoyé par e-mail depuis loin ne suffit donc pas. Une faille, CVE-2024-9956, permettait à une page ouverte sur le téléphone de lancer cette demande d'un seul toucher, si l'appareil de l'attaquant se trouvait dans la portée du Bluetooth. Chrome, Safari et Firefox pour mobile l'ont corrigée. Les autres pièges avec les QR codes sont dans le guide sur le quishing.

## Tester les passkeys avec un authentificateur virtuel

Pas besoin d'empreinte ni de clé USB. Chrome propose un **authentificateur virtuel**, c'est-à-dire un faux appareil qui crée et signe des passkeys de test. Utilisez-le seulement sur vos propres sites ou sur ceux inclus dans un mandat écrit.

### Depuis le navigateur, avec DevTools

1. Ouvrez les outils pour développeurs, menu **More tools**, puis **WebAuthn**.
2. Cochez **Enable virtual authenticator environment**.
3. Ajoutez un authentificateur : protocole `ctap2`, transport `internal`, avec clés résidentes et vérification de l'utilisateur activées.
4. Enregistrez une passkey sur le site. Elle apparaît dans le tableau, avec le compteur de signatures.

Vous pouvez aussi exporter l'identifiant et le supprimer, pour tester le parcours « j'ai perdu l'appareil ».

### Voir ce que le site demande vraiment

Collez ceci dans la console avant de vous connecter. Il affiche les options demandées par le site et les bits de la réponse :

```javascript
// Enveloppe la fonction d'origine et enregistre la requête et la réponse
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP** vaut 1 si quelqu'un était présent. **UV** vaut 1 si l'empreinte ou le PIN ont été vérifiés. **BE** et **BS** indiquent si la passkey peut être synchronisée et si elle l'est.
- Avec un authentificateur sans vérification de l'utilisateur, dans notre test `preferred` a répondu `UP: 1 | UV: 0`, alors que `required` a été refusé par le navigateur.
- Si le site présente la passkey comme un accès à deux facteurs mais accepte UV à 0, vous avez trouvé un problème : la possession de l'appareil suffit.

La même démonstration montre le risque des extensions : quelques lignes dans la page voient chaque requête et peuvent la modifier.

### Tester le faux site en local

Ce script crée une passkey sur un site de test, puis la demande depuis un site portant un autre nom. Il vous faut :

- **Node.js** et **Python 3** ;
- **Google Chrome** : le script le cherche dans `/usr/bin/google-chrome`, changez le chemin si le vôtre est ailleurs ;
- un **utilisateur normal** : ne le lancez pas en root.

Préparez un dossier vide :

```bash
# Installe la bibliothèque qui pilote Chrome
npm install playwright-core
# Sert le dossier courant sur le port 8000, uniquement sur cet ordinateur
python3 -m http.server 8000 --bind 127.0.0.1
```

Enregistrez le code dans `passkey-lab.js` et lancez-le depuis un autre terminal avec `node passkey-lab.js`. Les noms qui se terminent par `.localhost` pointent vers votre ordinateur.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Active l'authentificateur virtuel : pas d'empreinte réelle, pas de clé physique
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // Demande au navigateur une signature pour le domaine indiqué
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Vrai site : crée la passkey, ML-DSA-44 en premier et P-384 en secours
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // Faux site : demande d'abord la passkey du vrai site, puis une pour son propre nom
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Voici le résultat avec Chrome 158 et playwright-core 1.66.1. Le défi change à chaque lancement :

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Vrai site** : la signature contient `origin`, l'adresse écrite par le navigateur.
- **Faux site qui demande le vrai nom** : refus immédiat, avant même de chercher la clé.
- **Faux site qui demande son propre nom** : aucune passkey ne correspond.

L'erreur cite aussi `.well-known/webauthn`. C'est le fichier par lequel une entreprise autorise d'autres de ses domaines à utiliser la même passkey. Dans le test, lisez-le sur la cible : un domaine oublié ou expiré dans cette liste **annule la protection**.

### Ce que le serveur doit vérifier

Le navigateur fait la moitié du travail. L'autre moitié revient au serveur, et c'est là que se trouvent les erreurs. Rejouez la demande de connexion dans Burp et modifiez un élément à la fois :

| Test | Réponse correcte | S'il l'accepte |
| --- | --- | --- |
| Renvoyer deux fois la même réponse | Refus, le défi a déjà servi | On entre en rejouant une requête enregistrée |
| Utiliser un défi d'une autre session | Refus | Le défi n'est pas lié à celui qui se connecte |
| Réponse obtenue depuis une autre origine | Refus | La protection contre le phishing tombe |
| Vérification de l'utilisateur absente | Refus, si elle est requise | Le second facteur n'existe pas |
| Identifiant d'une passkey d'un autre compte | Refus | Accès possible au mauvais compte |
| Ajouter une passkey avec une ancienne session | Nouvelle vérification | Un cookie volé devient un accès durable |
| Utiliser une passkey tout juste supprimée | Refus | La suppression n'est qu'à l'écran |

Changer `origin` dans le texte casse la signature, donc un refus dans ce cas ne dit pas quel contrôle s'est déclenché. Pour vraiment tester l'origine, il faut une réponse signée sur une autre adresse, en laboratoire.

## Passkey et P-256 : ce qui change en 2027

Beaucoup de passkeys actuelles utilisent une signature sur courbe elliptique appelée **P-256** (dans le code ES256, numéro -7). Le 30 décembre 2026, le NIST, l'organisme américain de normalisation, l'a placée parmi les algorithmes **à abandonner**, avec Ed25519. Il recommande de migrer tout de suite et ne l'acceptera plus après le 31 décembre 2027, sauf pour vérifier des signatures déjà existantes. Ces dates valent pour ceux qui doivent suivre les normes américaines : pour les autres, c'est une indication forte, pas un blocage. Le [tableau du NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) admet encore P-256 dans une double signature, à côté d'un algorithme approuvé. Les nouvelles échéances découlent des progrès des ordinateurs quantiques et de recherches récentes sur la cryptographie.

**Si vous utilisez des passkeys**, continuez : elles restent bien meilleures qu'un mot de passe. L'algorithme se choisit à la création, donc une passkey ancienne ne se met pas à jour. Quand un site vous propose d'en créer une nouvelle, acceptez, testez la connexion, puis supprimez l'ancienne.

**Si vous gérez un site :**

1. Enregistrez l'algorithme de chaque passkey, avec `getPublicKeyAlgorithm()`.
2. Placez en premier ML-DSA, la signature résistante aux ordinateurs quantiques (-48, -49, -50), puis ES384 (-35).
3. Retirez P-256 et Ed25519 des nouvelles inscriptions dès que les utilisateurs disposent d'une alternative éprouvée. L'OWASP indique le 30 juin 2027.
4. Faites enregistrer la remplaçante avant de révoquer l'ancienne.

Attention à la compatibilité : certaines clés physiques ne connaissent que ES256 et, avec une liste qui ne contient pas cette valeur, ne s'enregistrent pas. Dans notre test, l'authentificateur virtuel de Chrome 158 a accepté ML-DSA-44 et refusé ES384 tout seul.

## Comment repérer qu'on contourne la passkey

Les événements utiles ne sont pas les erreurs de signature. Ce sont les changements d'habitude :

- un compte qui utilise toujours la passkey se connecte avec mot de passe et SMS ;
- une **nouvelle passkey** ajoutée peu après une connexion depuis un lieu ou un appareil inhabituel ;
- une connexion par code d'appareil de la part de quelqu'un qui n'utilise ni TV, ni terminaux, ni salles de réunion ;
- la même session utilisée depuis deux réseaux ou deux navigateurs différents ;
- une récupération de compte suivie de la suppression des passkeys existantes ;
- un compteur de signatures qui recule : cela peut indiquer une copie, mais avec des passkeys synchronisées cela arrive aussi sans attaque.

## Comment défendre un compte avec la passkey

### Pour vous

1. **Créez deux passkeys** à des endroits différents pour l'e-mail, la banque et le gestionnaire de mots de passe.
2. **Retirez les méthodes faibles** que le site vous laisse retirer, à commencer par les SMS. Une passkey ajoutée à côté d'un mot de passe faible ne le supprime pas.
3. **Protégez le compte qui synchronise** (Apple, Google, Microsoft ou le gestionnaire) et utilisez un code de déverrouillage long.
4. **Si la passkey n'apparaît pas, arrêtez-vous.** Vérifiez l'adresse avant de choisir le mot de passe : il peut s'agir d'une fausse page.
5. **Gardez peu d'extensions** et ne saisissez pas de codes reçus d'autres personnes.
6. **Vérifiez de temps en temps la liste** des passkeys et des sessions ouvertes.

### Pour un site ou une entreprise

- **Pas de repli silencieux** : si la passkey échoue, ne proposez pas de vous-même une méthode plus faible.
- **Sur Microsoft Entra ID**, imposez par accès conditionnel la force d'authentification « Phishing-resistant MFA » pour les administrateurs et les données sensibles. Ainsi, l'astuce du navigateur non pris en charge se retrouve bloquée.
- **Bloquez le code d'appareil** : dans les conditions de la stratégie, ouvrez **Authentication Flows**, choisissez **Device code flow**, puis **Block access**. Commencez en mode rapport seul pour voir qui l'utilise.
- **Demandez une nouvelle vérification** avant d'ajouter ou de retirer une passkey, et prévenez l'utilisateur par un canal déjà connu.
- **Raccourcissez les sessions** et révoquez celles qui sont ouvertes après une récupération. Dans Chrome, les Device Bound Session Credentials lient la session à une clé de l'appareil : le cookie copié expire alors vite.
- **Utilisez une bibliothèque maintenue** pour WebAuthn et un RP ID strict : un sous-domaine compromis à l'intérieur de ce nom peut demander les mêmes passkeys.

## Questions fréquentes sur les passkeys

### La passkey est-elle sûre ?

Oui, pour presque tout le monde, elle est plus sûre qu'un mot de passe avec code par SMS, car elle ne peut pas être remise à un faux site. Elle ne protège pas contre un appareil infecté, une session volée ou une récupération faible.

### La passkey remplace-t-elle la vérification en deux étapes ?

Souvent, oui. Elle réunit une chose que vous avez, l'appareil, et une chose que vous êtes ou savez, l'empreinte ou le PIN. Google saute la deuxième étape quand vous vous connectez avec une passkey. Sur les sites qui ne la proposent que comme second facteur, en revanche, le mot de passe reste.

### Puis-je partager une passkey ?

Avec Apple, oui, via les groupes de mots de passe partagés dans l'appli Mots de passe. Quiconque est dans le groupe entre dans votre compte, donc cela ne vaut que pour des personnes de confiance. Si vous changez d'avis, retirez-la du groupe et créez une nouvelle passkey.

### Pourquoi le site ne me propose-t-il pas la passkey, ou dit-il qu'il n'y en a aucune ?

Le message « aucune passkey disponible » signifie que **cet appareil** n'en trouve aucune pour ce site. Vérifiez dans l'ordre :

1. **Compte** : le téléphone utilise-t-il le même compte Google ou Apple que celui avec lequel vous l'avez créée ?
2. **Gestionnaire** : elle peut se trouver dans un autre gestionnaire de mots de passe, qu'il faut activer pour le remplissage automatique.
3. **Verrouillage de l'écran et navigation privée** : le premier doit être activé, la seconde désactivée.
4. **Bluetooth** : il doit être activé sur les deux appareils si vous vous connectez avec le QR code.
5. **Système et navigateur** : mettez-les à jour. Google demande au moins Android 9 ou iOS 16.

Si vous ne la trouvez pas, connectez-vous avec une autre méthode et créez-en une nouvelle. Si elle apparaissait avant et n'apparaît plus, **regardez l'adresse** : il peut s'agir d'un faux site.

### Quels sont les inconvénients des passkeys ?

- **Vous dépendez du gestionnaire** : les passkeys synchronisées suivent votre compte Apple ou Google. Si vous le perdez, vous perdez aussi celles-ci.
- **Qui déverrouille l'appareil entre** : quiconque connaît le PIN du téléphone peut utiliser vos passkeys. Ne les créez pas sur un appareil partagé.
- **Chaque service fait à sa façon** : sur Amazon, par exemple, vous ne pouvez en créer qu'une par gestionnaire, et le mot de passe continue de fonctionner.

### La passkey est-elle obligatoire ? Combien coûte-t-elle ?

Vous n'avez rien à acheter si le téléphone ou l'ordinateur la prend en charge : le verrouillage de l'écran suffit. La clé physique est facultative et s'achète à part. En général, c'est un choix : si vous ne la configurez pas, vous restez sur mot de passe et second facteur, et vous restez exposé au phishing. Certains services commencent toutefois à la rendre obligatoire.

### Les passkeys peuvent-elles être volées depuis l'ordinateur ?

Un programme malveillant qui tourne avec vos droits pose un vrai problème, même avec les passkeys : il peut attendre le déverrouillage ou utiliser la session ouverte. Les clés conservées dans une puce ou une clé physique sont bien plus difficiles à copier. Après une infection, nettoyez l'ordinateur, fermez toutes les sessions et recréez les passkeys.

## Sources

- [Microsoft : créer et enregistrer une passkey](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP : Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST : transition accélérée des algorithmes](https://csrc.nist.gov/projects/crypto-transitions/timelines)
