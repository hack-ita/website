---
title: "Récupérer un message WhatsApp supprimé : ce qui marche"
description: "Pour récupérer un message WhatsApp supprimé avec ou sans sauvegarde, même côté expéditeur : Android, iPhone, notifications, copies locales et msgstore.db."
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: recuperer-message-whatsapp-supprime
keyword: récupérer message whatsapp supprimé
ai_label: translated
---
Pour **récupérer un message WhatsApp supprimé**, il faut une copie faite **avant** la suppression : la sauvegarde sur Google ou iCloud, une copie locale sur le téléphone Android, l'historique des notifications ou la discussion de l'autre personne. Si aucune de ces copies n'existe, WhatsApp ne peut pas vous le restituer et aucune application ne peut l'inventer. Une seule chose est urgente : **ne faites pas de nouvelle sauvegarde**. Elle remplacerait l'ancienne, qui contient peut-être encore votre discussion.

## Comment récupérer un message WhatsApp supprimé : quand c'est possible

Ça dépend de qui a supprimé et de la copie qui existe. Repérez la ligne qui vous concerne :

| Ce qui s'est passé | Est-ce récupérable ? | Par où commencer |
| --- | --- | --- |
| Vous avez supprimé un message ou une discussion, même par erreur | Oui, si la sauvegarde est antérieure à la suppression | Sauvegarde Google ou iCloud |
| L'expéditeur a supprimé le message | Parfois, seulement le texte | Historique des notifications d'Android |
| Vous avez désinstallé WhatsApp | Oui, s'il existe une sauvegarde | Réinstallez et appuyez sur Restaurer |
| Vous n'avez pas de sauvegarde dans le cloud | Parfois | Copies locales, ancien téléphone, autre personne |
| Le message éphémère a disparu | Presque jamais | Notifications, réponses qui le citent |

Plus bas, il y a aussi la partie technique : comment ouvrir la sauvegarde chiffrée sur l'ordinateur, ce qui reste dans la base de données et comment un attaquant exploite les mêmes copies.

## Avant tout : sauvegardez la copie que vous avez déjà

1. Ne touchez pas à **Sauvegarder** et ne restaurez pas le téléphone aux réglages d'usine.
2. Ouvrez **Paramètres**, **Discussions**, **Sauvegarde des discussions** et lisez la date et l'heure de la dernière sauvegarde.
3. Si la date est **antérieure** à la suppression, le message peut s'y trouver. Suspendez la sauvegarde automatique : sur Android, la quotidienne se lance la nuit.
4. Si la date est **postérieure**, cette sauvegarde ne vous est pas utile. Passez aux pistes sans sauvegarde.
5. Vous venez de supprimer avec « Supprimer pour moi » ? Appuyez sur **Annuler** : vous avez 5 secondes.

Regardez aussi les discussions archivées, en haut de la liste. Une discussion archivée disparaît de la vue mais n'est pas supprimée : cherchez-la par son nom et faites-la ressortir.

## Récupérer une discussion WhatsApp supprimée avec la sauvegarde

La restauration ne se lance pas depuis les paramètres : il faut désinstaller puis réinstaller l'application. Cela fonctionne aussi bien pour un message que pour une discussion entière, car la sauvegarde remet tout tel qu'il était à ce moment-là.

Il y a un prix à payer : **vous perdez les messages reçus après la sauvegarde**. Avant de continuer, exportez les discussions récentes dont vous avez besoin, depuis **Plus**, **Exporter la discussion**. Vous obtenez un fichier texte à lire, que WhatsApp ne peut pas réimporter.

### Récupérer un message WhatsApp supprimé sur Android avec la sauvegarde Google

1. Vérifiez que la sauvegarde est complète et qu'elle date d'avant la suppression.
2. Contrôlez que vous avez le même numéro et le même compte Google que ceux utilisés pour la créer.
3. Branchez le chargeur et un réseau Wi-Fi.
4. Désinstallez WhatsApp, réinstallez-le depuis le Play Store et vérifiez le numéro.
5. Appuyez sur **Restaurer**. Si vous appuyez sur **Ignorer**, la sauvegarde suivante remplacera l'ancienne.
6. Laissez l'application ouverte jusqu'à l'apparition des discussions. Photos et vidéos arrivent ensuite, en arrière-plan.

### Récupérer un message WhatsApp supprimé sur iPhone avec iCloud

1. Dans **Réglages**, **votre nom**, **iCloud**, **iCloud Drive**, vérifiez que la synchronisation est active et que WhatsApp est activé.
2. Désinstallez WhatsApp et réinstallez-le depuis l'App Store.
3. Vérifiez le numéro et le compte Apple.
4. Appuyez sur **Restaurer l'historique des discussions** et ne fermez pas l'application tant que vous ne voyez pas les conversations.

Une sauvegarde faite sur Android ne se restaure pas sur iPhone, ni l'inverse. Pour changer de système, utilisez le transfert des discussions.

### Quand la restauration ne fonctionne pas

- **Elle ne trouve pas la sauvegarde** : presque toujours, le numéro ou le compte n'est pas le bon.
- **Elle demande un mot de passe ou une clé** : la sauvegarde est chiffrée de bout en bout, donc lisible uniquement par vous. Sans mot de passe, sans [passkey](/fr/articles/passkey/) (la clé d'accès enregistrée sur l'appareil) ni clé de 64 chiffres, elle ne s'ouvre pas. WhatsApp ne peut pas vous en envoyer une copie.
- **La sauvegarde est ancienne** : au-delà de 120 jours, la restauration peut échouer. Google peut supprimer les sauvegardes non mises à jour depuis cinq mois.
- **Elle s'arrête faute d'espace** : libérez de la mémoire sans supprimer la sauvegarde, puis réessayez.

La procédure à jour, avec les messages d'erreur, est dans le [guide officiel de WhatsApp](https://faq.whatsapp.com/618575946635920).

### Un message supprimé définitivement peut-il être récupéré ?

Dans WhatsApp, non : une fois passées les 5 secondes pour annuler, le message ne revient pas et WhatsApp ne peut pas le remettre à votre place. Il n'y a pas de corbeille à vider ou à ouvrir.

Hors de la discussion, il peut encore exister dans une sauvegarde plus ancienne, dans une copie locale sur Android, dans l'historique des notifications, dans une réponse qui le cite ou sur le téléphone de l'autre personne. Si aucune de ces copies n'existe, il est vraiment perdu.

## Récupérer des messages WhatsApp supprimés sans sauvegarde

« Sans sauvegarde » veut en général dire sans copie dans le cloud. Sur Android, il existe pourtant souvent une copie sur le téléphone, et les messages peuvent aussi se trouver ailleurs.

### Les copies locales des jours précédents sur Android

WhatsApp pour Android enregistre chaque jour une copie de la base de données dans la mémoire du téléphone. Avec un gestionnaire de fichiers, vous la trouvez ici :

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

Le fichier `msgstore.db.crypt14` ou `msgstore.db.crypt15` est la copie la plus récente. À côté, il peut y avoir des fichiers avec une date dans le nom, du type `msgstore-yyyy-mm-dd` : ce sont les copies des jours précédents. C'est la différence la plus utile par rapport à Google, qui ne conserve que la dernière sauvegarde.

Comment les utiliser :

1. **Copiez tout de suite le dossier `WhatsApp` sur un ordinateur.** C'est votre filet de sécurité.
2. Choisissez le fichier dont la date est antérieure à la suppression.
3. Si vous avez la **clé de 64 chiffres**, ouvrez-le sur l'ordinateur sans toucher au téléphone : la méthode est plus bas.
4. Si vous n'avez pas la clé, il reste la restauration depuis l'application. Renommez le fichier choisi en fichier principal, par exemple `msgstore.db.crypt14`, en gardant la même fin. Dissociez le compte Google du téléphone, réinstallez WhatsApp, remettez le dossier à sa place et cherchez **Restaurer**.

Le point 4 est un essai, pas une garantie. C'est une méthode connue depuis des années, mais le guide actuel de WhatsApp ne parle que des sauvegardes dans le cloud, et nous ne l'avons pas testée sur un téléphone. Ne supprimez pas la sauvegarde Google pour la faire marcher, comme le suggèrent certains guides : vous risquez de jeter la seule copie valable.

### Sur iPhone sans sauvegarde iCloud

L'iPhone n'a pas de dossier de copies quotidiennes à parcourir. Il reste trois pistes : une sauvegarde du téléphone faite avec Finder ou iTunes sur l'ordinateur, un ancien iPhone que vous n'avez pas encore restauré, ou la discussion de l'autre personne.

### Ancien téléphone, ordinateur et autre personne

- **Ancien téléphone** : si WhatsApp y est encore installé, ne le mettez pas à jour et ne le restaurez pas. Regardez d'abord la discussion.
- **WhatsApp Web et Desktop** : ils ne font pas de sauvegarde et ne la restaurent pas. La suppression se propage aux appareils connectés **en ligne**. Un ordinateur resté éteint peut encore avoir le message : allumez-le hors réseau et regardez avant de le reconnecter.
- **L'autre personne** : si vous avez choisi « Supprimer pour moi », rien ne change dans sa discussion. Demandez-lui de vous transférer le message ou d'exporter la discussion. C'est la piste la plus simple, et presque personne n'y pense.

## Récupérer un message WhatsApp supprimé par l'expéditeur : comment le lire

Quand quelqu'un choisit « Supprimer pour tout le monde », le texte est remplacé par « Ce message a été supprimé ». Cela peut se faire dans les **deux jours** qui suivent l'envoi. Sur Android, vous avez une vraie chance : le texte est souvent déjà passé par une notification.

### L'historique des notifications sur Android

1. Ouvrez **Paramètres**, **Notifications**, **Historique des notifications**. Sur les Samsung, il se trouve en général dans **Paramètres avancés**.
2. Activez **Utiliser l'historique des notifications**.
3. Dès lors, vous retrouvez les notifications ignorées récemment et celles des dernières 24 heures.

Les limites comptent plus que l'astuce :

- Il doit être **déjà activé** quand le message arrive. Activé après, il démarre vide.
- Si la discussion était ouverte ou mise en sourdine sans notification, il n'y a rien à lire.
- Il ne reste que quelques lignes de texte. Photos, vidéos et messages vocaux n'y figurent pas.
- Certains téléphones n'ont pas cette option.

### Lire les messages supprimés sans application

L'historique des notifications fait partie d'Android : vous n'installez rien et aucun inconnu ne lit vos discussions. Activez-le dès maintenant, car il ne récupère pas le passé.

Sans application, il reste deux autres pistes : regarder les réponses qui citent le message, ou demander à un autre membre du groupe qui était resté hors réseau. Sur Samsung et Xiaomi, le chemin peut être différent et, sur certains modèles, l'option manque : cherchez « historique des notifications » dans la barre de recherche des paramètres.

### Lire les messages supprimés sur iPhone

Sur iPhone, il n'existe pas d'équivalent de l'historique des notifications. Il vous reste trois possibilités :

- L'**aperçu** de la notification, tant qu'elle est encore dans le centre de notifications.
- Une **réponse** qui cite le message.
- Une **sauvegarde** faite après l'arrivée du message et avant sa suppression : mais en la restaurant, vous perdez tout ce qui est arrivé ensuite.

Installer une application après coup n'ajoute pas une quatrième piste : sur iPhone, les données de WhatsApp sont fermées aux autres applications.

### Les réponses qui citent le message

Si quelqu'un a répondu au message avant sa suppression, le cadre de citation peut encore contenir le texte. Faites défiler la discussion et regardez les réponses : cela fonctionne aussi sur iPhone, dans les groupes et avec les messages éphémères.

### Messages éphémères : peut-on les récupérer ?

Presque jamais. Les messages éphémères disparaissent après 24 heures, 7 jours ou 90 jours, pour tout le monde. Une sauvegarde créée avant l'expiration les contient, mais WhatsApp les supprime lors de la restauration. Ils peuvent subsister dans une notification, une citation ou une discussion où ils ont été transférés.

## J'ai supprimé WhatsApp par erreur : comment le restaurer

Désinstaller l'application ne supprime pas le compte. Réinstallez WhatsApp depuis la boutique officielle, vérifiez **le même numéro** et appuyez sur **Restaurer** quand il vous le propose. Vous retrouvez les discussions jusqu'à la dernière sauvegarde.

Si vous n'aviez pas de sauvegarde, les groupes et les contacts du répertoire reviennent, les conversations non. Avant de baisser les bras, regardez si le téléphone Android contient encore le dossier des copies locales et si vous avez un ancien téléphone avec les discussions.

Vous avez en revanche utilisé **Supprimer le compte** dans les paramètres ? C'est une autre opération : elle efface aussi le profil et la sauvegarde, pas seulement l'icône.

## Photos, vidéos et messages vocaux WhatsApp supprimés

Les fichiers ont une vie séparée des messages. Même quand la discussion a disparu, la photo peut encore se trouver sur le téléphone.

1. **Android** : ouvrez `Android/media/com.whatsapp/WhatsApp/Media` avec le gestionnaire de fichiers. On y trouve les dossiers des images, vidéos, documents et notes vocales. Les fichiers ne sont pas chiffrés.
2. **Galerie** : cherchez l'album WhatsApp et la corbeille de la galerie.
3. **iPhone** : regardez dans l'app Photos. Si l'enregistrement était activé, le fichier peut rester là même après « Supprimer pour tout le monde ».
4. **Sauvegarde** : la restauration remet les fichiers multimédias. Les vidéos seulement si vous aviez activé **Inclure les vidéos**.

Si avec « Supprimer pour moi » vous avez retiré une photo de votre discussion, l'autre personne l'a encore.

## Ouvrir la sauvegarde WhatsApp sur l'ordinateur

Ici commence la partie forensique. Elle sert à lire une copie sans réinstaller l'application, à vérifier si un message est bien là avant de toucher au téléphone, et à travailler dans le cadre d'une mission.

Faites-le **uniquement sur votre propre téléphone ou dans le cadre d'une mission écrite** du propriétaire. Ouvrir les discussions d'une autre personne, partenaire et famille compris, peut constituer une infraction : l'article 323-1 du code pénal français punit celui qui accède frauduleusement à un système informatique.

Les fichiers qui comptent sur Android :

| Fichier | Ce qu'il contient | Le root est-il nécessaire ? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Sauvegarde chiffrée avec la clé de 64 chiffres | Non |
| `msgstore.db.crypt14` | Sauvegarde chiffrée avec une clé conservée par l'application | Non pour la copier, oui pour la clé |
| `/data/data/com.whatsapp/databases/msgstore.db` | Base de données active, en clair | Oui |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Clé des fichiers crypt15 | Oui |

Le root est le contrôle complet du téléphone. L'obtenir peut effacer les données : sur un appareil contenant des messages à sauvegarder, ce n'est pas la première chose à faire.

### Copier les fichiers avec adb

`adb` est l'outil de Google pour dialoguer avec Android depuis l'ordinateur. Activez le **Débogage USB** dans les options pour les développeurs, branchez le câble et acceptez la demande à l'écran.

```bash
# Vérifiez que le téléphone est connecté et autorisé
adb devices
# Listez les copies locales avec date et taille
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Copiez le dossier sur l'ordinateur en gardant les dates
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Calculez l'empreinte de chaque fichier, pour prouver qu'elle ne change pas
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Regarde les dates : il vous faut la copie la plus récente parmi celles **antérieures** à la suppression. Si `adb devices` affiche `unauthorized`, déverrouillez le téléphone et acceptez l'ordinateur. Avec WhatsApp Business, le nom du paquet est `com.whatsapp.w4b` et le chemin change.

### Déchiffrer un fichier crypt15 avec la clé de 64 chiffres

`crypt15` est le format des sauvegardes chiffrées de bout en bout, y compris celles enregistrées sur le téléphone. La clé de 64 chiffres apparaît quand vous activez la protection. Si vous avez choisi un **mot de passe**, il n'ouvre pas le fichier : il sert seulement à récupérer la clé auprès des serveurs de WhatsApp.

L'outil est [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), libre et écrit en Python :

```bash
# Créez un environnement isolé et installez les outils
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Affichez la version de WhatsApp et les deux derniers chiffres du numéro
wainfo msgstore.db.crypt15
# Déchiffrez : à la place de KEY_64_DIGITS, écrivez la clé sans espaces
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

Nous l'avons testé sur une base de données inventée, chiffrée avec une clé de test. Avec la bonne clé :

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

La première ligne n'est pas une erreur : le programme cherche un fichier portant ce nom, ne le trouve pas et utilise les chiffres. La base obtenue était identique à l'original. Avec une mauvaise clé :

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

Ne vous fiez pas au mot « corrupted » : dans notre test, le fichier était sain et la clé était fausse. Vérifiez d'abord les chiffres.

Pour un fichier `crypt14`, la commande est la même, mais à la place des chiffres il faut mettre le fichier `key` pris dans le dossier privé de l'application, donc avec le root. Sans clé, on ne déchiffre rien : qui promet le contraire vend autre chose.

### Lire les messages dans msgstore.db

`msgstore.db` est une base SQLite, c'est-à-dire une archive dans un seul fichier qu'on interroge avec des commandes textuelles. Les messages se trouvent dans la table `message`.

```bash
# Messages dans l'ordre chronologique, avec la date lisible en UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Cherchez un mot dans toutes les discussions
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` vaut 1 si le message est le vôtre. `message_type` indique le type : 0 texte, 1 image, 2 audio, 3 vidéo, **15 message supprimé**. Dans notre test, la ligne de type 15 existe, avec l'heure et l'expéditeur, mais sans texte :

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## Ce qui reste d'un message supprimé dans la base de données

Supprimer une ligne d'une base SQLite ne détruit pas toujours les octets. Cela dépend de la façon dont l'application l'a configurée et du temps écoulé. Il y a quatre traces à chercher, toujours **sur une copie**.

### Le texte cité dans les réponses

La table `message_quoted` conserve le texte du message auquel quelqu'un a répondu. Cette requête affiche les citations de messages qui n'existent plus :

```bash
# Citations dont le message original a disparu
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

Le message 4 avait été supprimé, la réponse 5 l'a trahi. C'est la trace qui dure le plus longtemps, car elle appartient à un message encore vivant.

### Les numéros manquants

Chaque message reçoit un numéro séquentiel. Un saut indique des lignes retirées, même quand le texte n'existe plus :

```bash
# Plages de numéros manquants dans la table des messages
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

Le trou indique **qu'**il y a eu un retrait, sans dire quoi ni par qui. Les messages éphémères expirés peuvent aussi en laisser. Sur iPhone, le même raisonnement vaut pour la colonne `Z_PK` de la table `ZWAMESSAGE`, dans `ChatStorage.sqlite`.

### Le fichier WAL

À côté de la base active se trouve `msgstore.db-wal`, un journal où SQLite écrit les modifications avant de les intégrer au fichier principal. Tant que cette intégration n'a pas eu lieu, il peut contenir des messages déjà supprimés. Lors d'un test publié par Belkasoft, qui produit des outils forensiques, sur Android c'est précisément le WAL qui a restitué la plupart des messages supprimés. Sur iPhone, aucun n'est revenu.

```bash
# Cherchez du texte lisible dans le journal, sans ouvrir la base de données
strings -n 8 msgstore.db-wal | less
```

Attention à l'ordre : copiez ensemble `msgstore.db` et `msgstore.db-wal`, et lisez le journal **avant** d'ouvrir la base. Dans notre test, une simple lecture avec `sqlite3` a suffi à faire disparaître le fichier WAL, et avec lui le message. Le WAL se trouve dans le dossier privé de l'application, donc il faut le root.

### L'espace libre

Les lignes supprimées peuvent rester dans l'espace libre du fichier tant que d'autres données ne les recouvrent pas. Nous avons supprimé le même message de trois façons et cherché le texte avec `strings` :

| Mode de suppression | Le texte est-il encore dans le fichier ? |
| --- | --- |
| `DELETE` avec `secure_delete` désactivé | Oui |
| `DELETE` avec `secure_delete` activé | Non |
| `DELETE` suivi de `VACUUM` | Non |

`secure_delete` est l'option qui écrase avec des zéros, `VACUUM` reconstruit le fichier. L'essai concerne SQLite en général, il ne démontre pas la configuration de WhatsApp sur votre téléphone. Une sauvegarde chiffrée est une photo de la base : ouvrez-la et cherchez, mais n'attendez pas de miracles de l'espace libre.

## Comment un attaquant lit les discussions supprimées

Les mêmes copies qui vous sauvent sont aussi une cible. Celui qui supprime une discussion mais laisse traîner la sauvegarde n'a supprimé que ce qu'il voit.

![Du téléphone déverrouillé aux discussions supprimées](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU1OCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhcXVhbnQgfCBUw6lsw6lwaG9uZSB8IE9yZGluYXRldXImcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQXV0b3Jpc2UgbGUgZMOpYm9nYWdlIFVTQiBkZSBzb24gb3JkaW5hdGV1ciZxdW90OywgJnF1b3Q7ISAyICZndDsgMSB8IENvcGllIGxlcyBzYXV2ZWdhcmRlcyBkZXMgam91cnMgcHLDqWPDqWRlbnRzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IENoZXJjaGUgZGFucyBsZXMgcGhvdG9zIGxhIGNhcHR1cmUgZCYjeDI3O8OpY3JhbiBkZSBsYSBjbMOpJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgT2J0aWVudCBsZXMgNjQgY2hpZmZyZXMmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDMgfCBEw6ljaGlmZnJlIGxhIGNvcGllIGFudMOpcmlldXJlIMOgIGxhIHN1cHByZXNzaW9uJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU1OCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNTQ2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI1NDYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzMy4yNTM3IiB5PSI4OSIgd2lkdGg9IjMxNC44MjYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBBdXRvcmlzZSBsZSBkw6lib2dhZ2UgVVNCIGRlPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+c29uIG9yZGluYXRldXI8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQzLjY1NDEiIHk9IjE4NSIgd2lkdGg9IjI5NC4wMjUiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBDb3BpZSBsZXMgc2F1dmVnYXJkZXMgZGVzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+am91cnMgcHLDqWPDqWRlbnRzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTciIHgyPSIxMDUuMzMzIiB5Mj0iMjU3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI0My4yNjg5IiB5PSIyODEiIHdpZHRoPSIyOTQuNzk2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gQ2hlcmNoZSBkYW5zIGxlcyBwaG90b3MgbGE8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzI2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5jYXB0dXJlIGQnw6ljcmFuIGRlIGxhIGNsw6k8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTMiIHgyPSIyNzYiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjY2Ljk1ODciIHk9IjM3NyIgd2lkdGg9IjI0Ny40MTYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBPYnRpZW50IGxlcyA2NCBjaGlmZnJlczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDI2IiB4Mj0iMTA1LjMzMyIgeTI9IjQyNiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMTA0LjQ4MyIgeT0iNDUwIiB3aWR0aD0iMzUxLjAzNSIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gRMOpY2hpZmZyZSBsYSBjb3BpZSBhbnTDqXJpZXVyZSDDoCBsYTwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjQ5NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+c3VwcHJlc3Npb248L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI1MjIiIHgyPSI0NTQuNjY3IiB5Mj0iNTIyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5BdHRhcXVhbnQ8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPlTDqWzDqXBob25lPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+T3JkaW5hdGV1cjwvdGV4dD4KPC9zdmc+Cg==)

Les pistes à mettre dans un test autorisé :

| Piste | Ce qu'il faut | Ce qu'on obtient |
| --- | --- | --- |
| Copies locales | Téléphone déverrouillé et clé | Les discussions telles qu'elles étaient les jours précédents |
| Capture d'écran de la clé | Accès à la galerie ou au cloud des photos | La clé : wa-crypt-tools la lit aussi depuis une image |
| Compte Google ou Apple | Mot de passe et second facteur | La sauvegarde, plus facile à lire si elle n'est pas chiffrée de bout en bout |
| Accès aux notifications | Une application avec cette permission | Le texte à l'arrivée, même si le message est supprimé ensuite |
| Appareil connecté | Un QR code ou un code approuvé | Les discussions présentes et les nouveaux messages |

L'accès aux notifications est le plus sous-estimé. Une application qui l'obtient reçoit du système chaque nouvelle notification, pas seulement celles de WhatsApp : e-mails et codes compris. Certains logiciels espions fonctionnent ainsi, sans casser le chiffrement. Si vous pensez que quelqu'un est dans votre compte maintenant, suivez le guide sur [WhatsApp piraté](/fr/articles/whatsapp-pirate/).

### Comment s'en apercevoir

- **Appareils connectés** : ouvrez la liste dans WhatsApp et déconnectez ceux que vous ne reconnaissez pas.
- **Accès aux notifications** : dans les paramètres d'Android, cherchez les applications qui ont cette permission et retirez-la à celles qui n'en ont pas besoin.
- **Débogage USB** : s'il est activé et que vous ne vous en servez pas, révoquez les autorisations et désactivez-le.

```bash
# Applications qui lisent les notifications
adb shell settings get secure enabled_notification_listeners
# Applications installées par vous, avec la boutique d'origine
adb shell pm list packages -3 -i
```

Dans le premier résultat, vous devriez reconnaître chaque nom : horloge, auto, lanceur. Un nom inconnu doit être recherché. Dans le second, regardez les applications sans boutique comme source.

## Applications pour récupérer des messages WhatsApp supprimés : lesquelles éviter

Une application installée **après** la suppression ne peut pas lire les données privées de WhatsApp sur un téléphone classique : Android sépare les applications. Voici ce que font vraiment celles qu'on trouve un peu partout :

- **Applications qui enregistrent les notifications** : elles ne fonctionnent que pour les messages postérieurs à l'installation et lisent toutes les notifications. L'historique d'Android fait presque la même chose sans donner les discussions à un inconnu.
- **Logiciels payants pour ordinateur** : ils affichent souvent un aperçu et demandent de l'argent pour le reste. Avant de payer, exigez de voir un message **à vous** dont vous savez qu'il a été supprimé.
- **Versions modifiées de WhatsApp** : elles promettent de ne pas laisser disparaître les messages, mais vous confiez votre compte et vos discussions à un inconnu.
- **Services qui demandent seulement un numéro de téléphone** : arnaque. En 2026, ESET a décrit CallPhantom, 28 applications du Play Store avec plus de 7,3 millions de téléchargements. Elles promettaient des journaux d'appels, des SMS et des appels WhatsApp de n'importe quel numéro : les données étaient inventées et apparaissaient après le paiement.

La règle est simple : celui qui demande le code de vérification, la clé de 64 chiffres ou l'accès à votre compte Google ne récupère pas vos messages. Il vous les prend.

Vous avez déjà payé ? Résiliez l'abonnement depuis le Play Store, demandez le remboursement et prévenez votre banque si vous avez donné votre carte en dehors de la boutique. Ensuite, retirez les autorisations à l'application et désinstallez-la.

### Peut-on récupérer gratuitement les messages WhatsApp supprimés ?

Toutes les méthodes qui fonctionnent sont gratuites : la restauration de la sauvegarde, l'historique des notifications, les copies locales, la discussion de l'autre personne. Les outils pour ouvrir la sauvegarde sur l'ordinateur sont eux aussi libres.

Un logiciel payant n'a pas de porte secrète. Il lit les mêmes copies, et si elles n'existent pas, il ne trouve rien. Méfiez-vous de ceux qui proposent l'analyse gratuitement et demandent de l'argent pour voir le résultat.

## Comment ne plus perdre vos discussions et les garder en sécurité

1. **Activez la sauvegarde automatique** quotidienne ou hebdomadaire et vérifiez la date de temps en temps.
2. **Activez la sauvegarde chiffrée de bout en bout** dans **Paramètres**, **Discussions**, **Sauvegarde des discussions**. Cela vaut aussi pour les copies sur le téléphone.
3. **Choisissez la clé de 64 chiffres** si vous voulez pouvoir ouvrir les copies sur l'ordinateur. Gardez-la dans un [gestionnaire de mots de passe](/fr/articles/gestionnaire-de-mot-de-passe/), jamais dans une capture d'écran.
4. **Sur iPhone**, désactivez WhatsApp dans la sauvegarde générale d'iCloud quand vous activez celle qui est chiffrée : la première n'a pas la protection de WhatsApp.
5. **Activez l'historique des notifications**, si vous acceptez que celui qui déverrouille le téléphone puisse le lire.
6. **Exportez les discussions importantes** : travail, contrats, plaintes. Le fichier reste même si vous changez de téléphone.
7. **Pour vraiment effacer** une conversation, supprimez la discussion, puis faites une nouvelle sauvegarde et n'oubliez pas les copies locales des jours précédents. L'autre personne garde la sienne.

## Questions fréquentes

### Peut-on récupérer un message supprimé sur WhatsApp ?

Non, pas toujours : il faut une copie antérieure à la suppression. WhatsApp ne peut pas récupérer à votre place les messages supprimés, et une nouvelle sauvegarde remplace l'ancienne.

### Existe-t-il une corbeille dans WhatsApp ?

Non, pas pour les messages. Vous avez seulement le bouton **Annuler** pendant 5 secondes après « Supprimer pour moi ». La corbeille que citent certains guides est celle de la galerie et concerne les photos et vidéos.

### Peut-on récupérer des messages supprimés depuis longtemps ?

Seulement à partir d'une copie de l'époque : un ancien téléphone, une sauvegarde sur l'ordinateur ou le fichier d'une discussion exportée. Google ne conserve que la dernière sauvegarde, donc après des mois de sauvegardes automatiques, celle qui était utile a déjà été remplacée.

### Peut-on récupérer les messages supprimés depuis un autre téléphone ?

Depuis votre nouveau téléphone, oui, si vous utilisez le même numéro et le même compte que la sauvegarde. Depuis le téléphone d'une autre personne, non : il faut son accord et ses identifiants, et avec le seul numéro on n'obtient rien.

## Sources
