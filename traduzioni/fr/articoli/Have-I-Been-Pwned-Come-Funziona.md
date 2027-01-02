---
title: "Have I Been Pwned : est-il fiable ? Mode d'emploi complet"
description: Have I Been Pwned vous dit si votre email figure dans une fuite de données. Comment repérer le vrai site, lire le résultat et agir si vous êtes touché.
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
slug: have-i-been-pwned
keyword: have i been pwned
ai_label: translated
---
**Have I Been Pwned** est un site gratuit qui vous dit si votre adresse email figure dans une fuite de données déjà connue. Ouvrez `haveibeenpwned.com`, saisissez l'adresse et lisez la liste des services touchés : inutile de vous inscrire, et personne ne vous demande le mot de passe de votre messagerie. Voici comment lire le résultat, que faire si vous êtes dans la liste et comment on utilise la même archive lors d'un pentest.

## Qu'est-ce que Have I Been Pwned

C'est une archive de fuites créée en 2013 par l'expert australien en sécurité Troy Hunt, qui la gère toujours. Quand un site se fait pirater et que les données se retrouvent en circulation, Have I Been Pwned (souvent écrit HIBP) enregistre les adresses email qui s'y trouvaient. Au 1er janvier 2027, le site recensait **1 068 fuites** et plus de **18 milliards** d'adresses. Une même personne peut apparaître plusieurs fois.

Le nom veut dire « suis-je piraté ? ». *Pwned* vient du jargon des joueurs : c'est *owned*, c'est-à-dire vaincu ou possédé, avec une faute de frappe devenue célèbre. Cela se prononce comme *owned* avec un p devant, à peu près « pond ».

## Have I Been Pwned est-il fiable ?

Oui, si vous êtes sur le vrai site. Vous cherchez une adresse email, qui n'est pas un secret, et le site répond avec les noms des fuites. Il n'affiche pas les mots de passe volés et ne vous les envoie pas.

Deux points à connaître avant de l'utiliser :

- Tout le monde peut chercher votre adresse. C'est pourquoi les fuites sensibles, comme celles des sites de rencontres, n'apparaissent pas dans la recherche publique : seul celui qui prouve posséder la boîte les voit.
- Vous pouvez être retiré de la recherche publique via la page **Opt-out**, en confirmant votre email.

Le site lui-même ne semble pas avoir été piraté. En revanche, en mars 2025, c'est Troy Hunt lui-même qui a été victime d'un phishing : on lui a volé la liste d'environ 16 000 abonnés à la newsletter de son blog. Il l'a raconté [le jour même](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) et a chargé ces adresses dans son archive. Leçon : ça peut arriver à tout le monde.

### Comment reconnaître le vrai site

L'adresse est `https://haveibeenpwned.com`, avec la terminaison `.com`. En 2022, ESET a décrit une copie au même nom mais avec une autre terminaison, qui demandait aussi le mot de passe pour le voler. La règle est simple : la recherche d'email ne demande **jamais** le mot de passe de votre messagerie. Tapez l'adresse à la main et méfiez-vous des liens reçus par email.

### Have I Been Pwned existe-t-il en français ?

Non, le site est en anglais. Pour l'utiliser, quelques mots suffisent, et vous les trouverez traduits dans le tableau plus bas. Le traducteur du navigateur fonctionne, mais il change aussi les noms des services : si un nom vous paraît bizarre, regardez la version originale.

## Comment vérifier si votre email a été piraté

1. Ouvrez `haveibeenpwned.com` en tapant cette adresse dans le navigateur.
2. Entrez votre email et cliquez sur le bouton de recherche.
3. Lisez la liste : pour chaque fuite, vous trouvez le nom du service, la date et les types de données exposées.
4. Répétez avec toutes vos adresses, même les anciennes.
5. Activez **Notify me** : vous recevez une alerte si l'adresse apparaît dans une future fuite.

### Comment lire le résultat

| Ce que vous lisez | Ce que ça veut dire | Que faire |
| --- | --- | --- |
| Aucune fuite | Vous n'êtes pas dans les archives connues du site | Gardez les alertes actives : ce n'est pas une garantie |
| Breach | Un service a été piraté et votre email s'y trouvait | Changez le mot de passe de ce service |
| Compromised data | Les types de données exposées : mot de passe, téléphone, adresse | Décidez selon ces éléments |
| Stealer logs | Votre email se trouvait dans des données volées par un malware sur un ordinateur | Contrôlez et nettoyez l'ordinateur, puis changez tout |
| Unverified | Les données semblent en partie vraies, mais l'origine n'est pas prouvée | Prudence, sans paniquer |
| Paste | L'adresse se trouvait dans un texte publié en ligne | Ce n'est peut-être pas une fuite |
| Spam list | L'adresse figurait dans une liste utilisée pour le spam | Attendez-vous à davantage d'arnaques par email |

### « Oh no, pwned » : suis-je piraté ?

Pas forcément. Cela signifie qu'un **service** où vous aviez un compte a perdu ses données, pas que quelqu'un est entré dans votre messagerie. Le danger apparaît si vous utilisiez le même mot de passe ailleurs. Les attaquants testent automatiquement les couples email et mot de passe sur de nombreux sites : c'est le credential stuffing.

Seule exception : la mention *stealer logs*. Là, les données viennent d'un infostealer, un malware qui copie les mots de passe et les cookies de l'ordinateur d'une personne. Si l'adresse est la vôtre, l'appareil infecté peut être le vôtre.

### Peut-on chercher un numéro de téléphone ?

Non, plus depuis le site. La recherche par téléphone et par nom d'utilisateur a été retirée en mai 2025, avec la version 2.0. Elle ne servait que pour deux cas : les numéros sortis de Facebook en 2021 et les noms d'utilisateur de Snapchat. Elle reste dans les API (les interfaces que les programmes utilisent), mais Troy Hunt prévient de ne pas attendre de nouvelles données de ce type. Dans ce cas, le numéro s'écrit au format international : indicatif du pays et numéro, sans le zéro initial.

Si vous craignez pour votre numéro, regardez la rubrique **Phone numbers** parmi les données exposées dans les fuites de votre email.

## Have I Been Pwned : que faire si vous êtes dans la liste ?

Commencez par les types de données exposés, pas par le nombre de fuites :

1. **Mot de passe** : changez-le sur ce service et partout où vous l'aviez réutilisé. Commencez par la messagerie, car avec elle on réinitialise tous les autres comptes.
2. **Email** : attendez-vous à du phishing qui cite ce service. Ne cliquez pas : allez sur le site par vous-même.
3. **Téléphone** : méfiez-vous des SMS et des appels de faux conseillers de votre banque.
4. **Documents ou numéro de sécurité sociale** : conservez la preuve et vérifiez que personne n'ouvre de contrat à votre nom.
5. **Carte de paiement** : appelez votre banque et faites-la remplacer.

Ensuite, activez la double authentification, à commencer par la messagerie, et utilisez un [gestionnaire de mots de passe](/fr/articles/gestionnaire-de-mot-de-passe/). Avoir un mot de passe différent pour chaque site transforme une fuite en simple désagrément. Le guide sur la fuite de données détaille vos droits et ce que doit faire l'entreprise qui a perdu les données.

> Si vous recevez un email de chantage avec un de vos anciens mots de passe, il vient presque toujours d'une de ces fuites. Cela ne prouve pas que quelqu'un vous espionne. Ne payez pas.

### Peut-on supprimer son email des fuites ?

Dans l'archive de Have I Been Pwned, oui, avec l'opt-out. Dans les fichiers qui circulent chez les criminels, non : aucun service ne peut les rappeler. Qui vous promet de vous « supprimer du dark web » contre paiement vend quelque chose qu'il ne peut pas faire.

## Have I Been Pwned password : vérifier un mot de passe sans le révéler

La page **Passwords** indique combien de fois un mot de passe est apparu dans des vols de données. Saisir un mot de passe sur un site semble une très mauvaise idée, mais ici le site ne le reçoit pas. Le navigateur calcule son empreinte (hash SHA-1) et n'envoie que les **5 premiers caractères**. Le serveur répond avec toutes les empreintes qui commencent ainsi, et la comparaison se fait sur votre ordinateur. La méthode s'appelle *k-anonymity*.

![Comment vérifier un mot de passe sans l'envoyer](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWb3VzIHwgVm90cmUgbmF2aWdhdGV1ciB8IFB3bmVkIFBhc3N3b3JkcyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTYWlzaXNzZXogbGUgbW90IGRlIHBhc3NlJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IFNldWxzIGxlcyA1IHByZW1pZXJzIGNhcmFjdMOocmVzIGRlIGwmI3gyNztlbXByZWludGUmcXVvdDssICZxdW90OzMgJmd0OyAyIHwgVG91dGVzIGxlcyBlbXByZWludGVzIHF1aSBjb21tZW5jZW50IGFpbnNpJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IENvbXBhcmFpc29uIGZhaXRlIGVuIGxvY2FsLCB2b2ljaSBsZSByw6lzdWx0YXQmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDg3IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDc1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQ4LjI3NjUiIHk9IjExNCIgd2lkdGg9IjI4NC43OCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIFNhaXNpc3NleiBsZSBtb3QgZGUgcGFzc2U8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzNy4xNTEiIHk9IjE4NyIgd2lkdGg9IjI2NC4zNjUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjA5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBTZXVscyBsZXMgNSBwcmVtaWVyczwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmNhcmFjdMOocmVzIGRlIGwnZW1wcmVpbnRlPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTkiIHgyPSI0NTQuNjY3IiB5Mj0iMjU5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjYuOTQzIiB5PSIyODMiIHdpZHRoPSIyODQuNzgiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBUb3V0ZXMgbGVzIGVtcHJlaW50ZXMgcXVpPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Y29tbWVuY2VudCBhaW5zaTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM1NSIgeDI9IjI4NCIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDIuNDk4NSIgeT0iMzc5IiB3aWR0aD0iMjk2LjMzNiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIENvbXBhcmFpc29uIGZhaXRlIGVuIGxvY2FsLDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnZvaWNpIGxlIHLDqXN1bHRhdDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDUxIiB4Mj0iMTA1LjMzMyIgeTI9IjQ1MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlZvdHJlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+bmF2aWdhdGV1cjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlB3bmVkPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlBhc3N3b3JkczwvdGV4dD4KPC9zdmc+Cg==)

Vous pouvez aussi le faire depuis le terminal, sans compte ni clé. Ce script demande le mot de passe sans l'afficher :

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# Empreinte SHA-1 en majuscules, calculée sur votre ordinateur
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Seul le préfixe de 5 caractères part
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

Avec le mot de passe `Password1`, le 1er janvier 2027, la réponse était :

```text
Password:
Found in breaches: 3462096
```

L'en-tête `Add-Padding: true` ajoute de fausses lignes avec un compteur à 0 : celui qui observe le réseau ne peut pas deviner le préfixe à la longueur de la réponse.

### Les mots de passe les plus volés

Voici combien de fois certains mots de passe apparaissaient le 1er janvier 2027. Ce sont les premiers que testent les attaquants : ne les utilisez jamais.

| Mot de passe | Nombre de fois dans les vols |
| --- | --- |
| `123456` | plus de 210 millions |
| `12345678` | plus de 70 millions |
| `password` | plus de 52 millions |
| `qwerty` | plus de 30 millions |
| `azerty` | 3,3 millions |
| `loulou` | 1 million |
| `doudou` | 899 000 |
| `marseille` | 674 000 |

Un **zéro** ne signifie pas que le mot de passe est solide. Cela signifie seulement qu'il n'a pas encore fuité : le nom, l'année et la ville se devinent quand même avec les règles de [Hashcat](/fr/articles/hashcat/).

## Have I Been Pwned dans un pentest

Les fuites publiques sont l'une des premières choses qu'un attaquant regarde sur une entreprise. Dans un test autorisé, la même archive sert à trois choses : comprendre quelles adresses sont exposées, choisir les noms d'utilisateur les plus prometteurs et mesurer combien de mots de passe internes sont déjà connus.

> Les recherches sur les adresses d'autres personnes ne se font que si elles entrent dans la mission écrite. Ce sont des données personnelles, même quand elles sont publiques.

### Chercher les fuites liées à une entreprise

La liste des fuites est publique et ne demande pas de clé :

```bash
# Télécharge la liste complète des fuites
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# Sites français touchés : date, domaine, compte
jq -r '.[] | select(.Domain | endswith(".fr")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort | tail -5
# Les cinq dernières fuites ajoutées
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Seulement les archives provenant d'infostealers
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

La deuxième commande, le 1er janvier 2027, donnait ces sites avec le domaine `.fr`, les 5 derniers par date :

```text
2025-08-04	bouyguestelecom.fr	5685771
2025-12-17	pass.sports.gouv.fr	6366133
2026-01-30	anps.fr	5600
2026-11-22	decathlon.fr	137535
2026-12-21	ccijp.fr	84944
```

L'archive ne contient que les vols parvenus à Troy Hunt. L'absence d'une entreprise ne prouve pas qu'elle n'a jamais été piratée.

### Chercher une adresse avec l'API

La recherche par email via l'API est payante : il faut une clé, à partir de 4,39 dollars par mois avec un paiement annuel, pour 10 requêtes par minute. Pour tester vos scripts, il existe une clé de test, avec des adresses fictives :

```bash
# Clé de test officielle : ne fonctionne qu'avec les adresses de test
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Code | Signification |
| --- | --- |
| 200 | Trouvé : la réponse liste les fuites |
| 401 | Clé absente ou invalide |
| 403 | En-tête `user-agent` manquant |
| 404 | Aucun résultat public |
| 429 | Trop de requêtes : attendez les secondes indiquées dans `Retry-After` |

Un `404` ne prouve pas que l'adresse est propre : les fuites sensibles restent cachées.

En pratique, on collecte les adresses avec theHarvester, on regarde les fuites et on donne la priorité à ceux qui apparaissent dans les *stealer logs*. Les mots de passe ne viennent pas de Have I Been Pwned, qui ne les fournit pas. La liste indique en revanche sur qui il vaut la peine de tenter un password spraying lent et validé avec le client, ou une simulation de phishing.

### Contrôler tout le domaine de votre entreprise

Si vous gérez un domaine, vous pouvez voir toutes les adresses professionnelles concernées. Entrez dans le tableau de bord, ajoutez le domaine et prouvez qu'il vous appartient avec un enregistrement DNS, un fichier sur le site, une balise meta ou un email à une adresse comme `security@`. Jusqu'à 10 adresses touchées, le contrôle est gratuit.

### Trouver des mots de passe déjà connus dans les hash NTLM

Après un dump autorisé avec secretsdump, vous pouvez dire au client combien de mots de passe du domaine circulent déjà, sans en craquer un seul. Pwned Passwords accepte aussi les empreintes NTLM, celles qu'utilise Windows :

```bash
# hashes.txt : lignes utilisateur:rid:lm:nt::: produites par secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

Avec deux comptes de laboratoire, dont le premier a le mot de passe `password`, le résultat est :

```text
LAB\alice 52373976
LAB\bob 0
```

Là aussi, seuls 5 caractères sortent à la fois. Pour un client, mieux vaut de toute façon travailler hors ligne : l'outil officiel télécharge les intervalles NTLM sur votre ordinateur. Il nécessite le .NET SDK 10 ou une version supérieure.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

Dans le rapport, n'écrivez que des chiffres, jamais les mots de passe en clair : combien de comptes, combien d'administrateurs, combien de comptes de service. C'est une preuve que la direction comprend aussi.

## Comment défendre une entreprise avec ces données

- **Bloquez les mots de passe déjà exposés** au moment du choix, avec la même API ou avec les fonctions de votre système d'identité. Les [recommandations du NIST](https://pages.nist.gov/800-63-4/sp800-63b.html) demandent justement cette vérification.
- **Activez les alertes sur le domaine** pour connaître une fuite avant que le phishing n'arrive.
- **Traitez les stealer logs** comme un ordinateur infecté : isolez la machine, fermez les sessions, puis changez les mots de passe. Les changer avant sur la machine infectée revient à les offrir de nouveau.
- **Utilisez des [passkeys](/fr/articles/passkey/) ou des clés physiques** pour les comptes importants : un mot de passe volé ne suffit plus à lui seul.
- **Limitez les tentatives de connexion** et surveillez les échecs de connexion sur de nombreux comptes venant d'une même adresse.

## Quelles sont les alternatives à Have I Been Pwned ?

| Service | Ce qu'il apporte en plus | À savoir |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Interface simple et alertes | Utilise les données de Have I Been Pwned |
| Identity Leak Checker (HPI) | Archive constituée par un institut universitaire allemand | Le site est conçu pour qui lit l'allemand |
| Contrôle des mots de passe de Chrome, Apple et Firefox | Compare tous les mots de passe enregistrés | Ne vérifie que ceux qui y sont enregistrés |
| Services payants qui affichent les mots de passe | Données plus brutes | Traiter des données volées peut être un délit : seulement avec mandat et avis juridique |

Pour une personne, Have I Been Pwned et le contrôle de votre gestionnaire de mots de passe suffisent. Si vous voulez savoir ce qui arrive aux données après un vol, lisez le guide sur le [dark web](/fr/articles/dark-web/).

## Questions fréquentes sur Have I Been Pwned

### Have I Been Pwned est-il gratuit ?

Oui, pour la recherche sur le site, les alertes, la vérification des mots de passe et les petits domaines. On paie les recherches via l'API et les domaines avec beaucoup d'adresses touchées.

### Pourquoi mon adresse apparaît-elle pour un site où je ne me suis jamais inscrit ?

Cela peut venir de plusieurs vols regroupés, d'une liste de spam, d'un service qui a changé de nom ou d'une entreprise qui a acheté vos données. Parfois, quelqu'un a saisi votre email par erreur.

### J'ai changé mon mot de passe, pourquoi suis-je encore touché ?

Parce que la liste raconte le passé. La fuite reste même après que vous avez réglé le problème, et il n'y a rien à « cocher ».

### Existe-t-il une application officielle ?

Le site s'utilise depuis le navigateur, y compris sur téléphone. Ne téléchargez pas les applications qui en copient le nom et réclament un mot de passe ou un paiement.

### À quelle fréquence faut-il vérifier ?

Une fois suffit si vous activez les alertes. Sans alertes, tous les trois ou quatre mois.

## Sources

- [NIST SP 800-63B : mots de passe](https://pages.nist.gov/800-63-4/sp800-63b.html)
