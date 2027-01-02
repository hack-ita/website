---
title: "How to recover deleted WhatsApp messages: what works"
description: Find out how to recover deleted WhatsApp messages with or without a backup, even from the sender. Covers Android, iPhone, local copies and apps to avoid.
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: recover-deleted-whatsapp-messages
keyword: how to recover deleted whatsapp messages
ai_label: translated
---
Wondering how to recover deleted WhatsApp messages? You need a copy made **before** the deletion: a Google or iCloud backup, a local copy on your Android phone, the notification history, or the other person's chat. If none of these exists, WhatsApp can't give them back, and no app can make them up. One thing is urgent: **don't make a new backup**. It overwrites the old one, which may still contain your chat.

## How to recover deleted WhatsApp messages: when it's possible

It depends on who deleted the message and which copy exists. Find the row that applies to you:

| What happened | Can you recover it? | Where to start |
| --- | --- | --- |
| You deleted a message or a chat yourself, even by mistake | Yes, if the backup is older than the deletion | Google or iCloud backup |
| The sender deleted the message | Sometimes, only the text | Android notification history |
| You uninstalled WhatsApp | Yes, if there's a backup | Reinstall and tap Restore |
| You don't have a cloud backup | Sometimes | Local copies, an old phone, the other person |
| The disappearing message is gone | Almost never | Notifications, replies that quote it |

Further down there's also the technical part: how to open the encrypted backup on a computer, what's left in the database, and how an attacker exploits the same copies.

## First of all: save the copy you already have

1. Don't tap **Back up** and don't factory reset the phone.
2. Open **Settings**, **Chats**, **Chat backup** and check the date and time of the last backup.
3. If the date is **earlier** than the deletion, the message may be inside it. Turn off automatic backup: on Android the daily one runs at night.
4. If the date is **later**, that backup won't help you. Move on to the options without a backup.
5. Did you delete with “Delete for me” just seconds ago? Tap **Undo**: you have 5 seconds.

Check archived chats too, at the top of the list. An archived chat disappears from view but isn't deleted: search for it by name and unarchive it.

## Recover a deleted WhatsApp chat from a backup

Restoring doesn't start from settings: you have to uninstall and reinstall the app. It works for a single message or a whole chat, because the backup puts everything back the way it was at that time.

There's a cost: **you lose the messages that arrived after the backup**. Before you go ahead, export the recent chats you need, from **More**, **Export chat**. You get a text file to read, which WhatsApp can't import again.

### How to recover deleted WhatsApp messages from Android with a Google backup

To recover deleted WhatsApp messages from Android with a Google backup, follow these steps.

1. Check that the backup is complete and was made before the deletion.
2. Make sure you have the same phone number and the same Google account used to create it.
3. Plug in the charger and connect to Wi-Fi.
4. Uninstall WhatsApp, reinstall it from the Play Store and verify your number.
5. Tap **Restore**. If you tap **Skip**, the next backup replaces the old one.
6. Keep the app open until the chats appear. Photos and videos arrive later, in the background.

### How to recover deleted WhatsApp messages on iPhone with iCloud

To recover deleted WhatsApp messages on iPhone with an iCloud backup, start with these steps.

1. In **Settings**, **your name**, **iCloud**, **iCloud Drive**, check that syncing is turned on and that WhatsApp is switched on.
2. Uninstall WhatsApp and reinstall it from the App Store.
3. Verify your number and your Apple account.
4. Tap **Restore chat history** and don't close the app until you see your conversations.

A backup made on Android can't be restored on iPhone, and the other way around either. To switch systems, use the chat transfer.

### When the restore doesn't work

- **It can't find the backup**: almost always the number or the account isn't the right one.
- **It asks for a password or a key**: the backup is end-to-end encrypted, meaning only you can read it. Without the password, [passkey](/en/articles/passkey/) (the access key saved on the device) or the 64-digit key, it won't open. WhatsApp can't send you a copy of it.
- **The backup is old**: after 120 days the restore may fail. Google can delete backups that haven't been updated in five months.
- **It stops because of storage space**: free up memory without deleting the backup, then try again.

The up-to-date procedure, with error messages, is in the [official WhatsApp guide](https://faq.whatsapp.com/618575946635920).

### Can a permanently deleted message be recovered?

No. Inside WhatsApp, once the 5 seconds to undo have passed, the message doesn't come back, and WhatsApp can't restore it for you. There's no trash to empty or open.

Outside the chat it may still exist in an older backup, in a local copy on Android, in the notification history, in a reply that quotes it, or on the other person's phone. If none of these copies exist, it's really gone.

## How to recover deleted WhatsApp messages without backup

To recover deleted WhatsApp messages without backup, you first need to know what counts as a backup here. “Without backup” usually means without a copy in the cloud. On Android, though, there's often a copy on the phone, and the messages can also be somewhere else.

### Local copies from the past few days on Android

WhatsApp for Android saves a copy of the database in the phone's memory every day. With a file manager you can find it here:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

The file `msgstore.db.crypt14` or `msgstore.db.crypt15` is the most recent copy. Next to it there may be files with a date in the name, like `msgstore-yyyy-mm-dd`: these are the copies from previous days. This is the most useful difference compared with Google, which keeps only the latest backup.

How to use them:

1. **Copy the whole `WhatsApp` folder to a computer right away.** It's your safety net.
2. Choose the file dated before the deletion.
3. If you have the **64-digit key**, open it on the computer without touching the phone: the method is further down.
4. If you don't have the key, you're left with restoring from the app. Rename the chosen file as the main one, for example `msgstore.db.crypt14`, keeping the same ending. Disconnect the Google account from the phone, reinstall WhatsApp, put the folder back in place and look for **Restore**.

Step 4 is an attempt, not a guarantee. It's a method that's been known for years, but WhatsApp's current guide only talks about cloud backups, and we haven't tested it on a phone. Don't delete the Google backup to make it work, as some guides suggest: you could throw away the only good copy.

### On iPhone without an iCloud backup

iPhone has no folder of daily copies to browse. Three options are left: a phone backup made with Finder or iTunes on a computer, an old iPhone you haven't restored yet, or the other person's chat.

### Old phone, computer and the other person

- **Old phone**: if WhatsApp is still installed, don't update it and don't restore it. Look at the chat first.
- **WhatsApp Web and Desktop**: they don't back up and can't restore anything. Deletion spreads to devices linked **online**. A computer that was switched off may still have the message: turn it on without a network and look, before connecting it.
- **The other person**: if you chose “Delete for me”, nothing changes in their chat. Ask them to forward you the message or to export the chat. It's the simplest route, and almost nobody thinks of it.

## WhatsApp messages deleted by the sender: how to read them

When someone chooses “Delete for everyone”, the text is replaced by “This message was deleted”. They can do it within **two days** of sending. On Android you have a real chance: the text had already passed through a notification.

### Notification history on Android

1. Open **Settings**, **Notifications**, **Notification history**. On Samsung phones it's usually under **Advanced settings**.
2. Turn on **Use notification history**.
3. From then on you'll find the notifications you dismissed recently and those from the last 24 hours.

The limits matter more than the trick:

- It has to be **already on** when the message arrives. If you turn it on later, it starts empty.
- If you had the chat open or muted with no notifications, there's nothing to read.
- Only a few lines of text are kept. Photos, videos and voice notes aren't.
- Some phones don't have this option.

### Reading deleted messages on iPhone

iPhone doesn't have an equivalent history. You have three options:

- The notification **preview**, as long as it's still in the notification center.
- A **reply** that quotes the message.
- A **backup** made after the message arrived and before it was deleted: but restoring it, you lose everything that arrived after.

An app installed later doesn't add a fourth route: on iPhone, WhatsApp's data is closed off from other apps.

### Replies that quote the message

If someone replied to the message before it was deleted, the quote box may still contain the text. Scroll through the chat and look at the replies: it also works on iPhone, in groups and with disappearing messages.

### Disappearing messages: can they be recovered?

Almost never. Disappearing messages vanish after 24 hours, 7 days or 90 days, for everyone. A backup made before the expiry contains them, but WhatsApp deletes them when you restore. They may survive in a notification, in a quote or in a chat where they were forwarded.

## I deleted WhatsApp by mistake: how to restore it

Uninstalling the app doesn't delete your account. Reinstall WhatsApp from the official store, verify **the same number** and tap **Restore** when it offers. You get your chats back up to the last backup.

If you didn't have a backup, your groups and the contacts in your address book come back, but the conversations don't. Before giving up, check whether the Android phone still has the folder with local copies and whether you have an old phone with the chats.

Did you use **Delete account** in the settings instead? That's a different operation: it deletes your profile and backup too, not just the app icon.

## Deleted WhatsApp photos, videos and voice notes

Files have a life separate from messages. Even when the chat is gone, the photo may still be on the phone.

1. **Android**: open `Android/media/com.whatsapp/WhatsApp/Media` with the file manager. Inside are the folders for images, videos, documents and voice notes. The files aren't encrypted.
2. **Gallery**: search for the WhatsApp album and the gallery's trash.
3. **iPhone**: look in the Photos app. If saving was on, the file may still be there after “Delete for everyone”.
4. **Backup**: the restore brings back media files. Videos only if you had **Include videos** turned on.

If you removed a photo from your chat with “Delete for me”, the other person still has it.

## Opening a WhatsApp backup on a computer

This is where the forensic part begins. It lets you read a copy without reinstalling the app, to check whether a message is really there before touching the phone, and to work on an authorized engagement.

Do it **only on your own phone or with written authorization** from the owner. Opening another person's chats, partners and family members included, can be a crime: in the United States the Computer Fraud and Abuse Act punishes anyone who accesses a computer without authorization, phones included.

The files that matter on Android:

| File | What it contains | Do you need root? |
| --- | --- | --- |
| `msgstore.db.crypt15` | Encrypted backup with the 64-digit key | No |
| `msgstore.db.crypt14` | Encrypted backup with a key kept by the app | No to copy it, yes for the key |
| `/data/data/com.whatsapp/databases/msgstore.db` | Live database, in plain text | Yes |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | Key for crypt15 files | Yes |

Root is full control of the phone. Getting it can erase data: on a device with messages you need to keep, it isn't the first move.

### Copying files with adb

`adb` is Google's tool for talking to Android from a computer. Turn on **USB debugging** in the developer options, connect the cable and accept the prompt on the screen.

```bash
# Check that the phone is connected and authorized
adb devices
# List the local copies with date and size
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# Copy the folder to the computer, keeping the dates
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# Compute the hash of each file, to show that it doesn't change
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

Check the dates: you need the most recent copy **before** the deletion. If `adb devices` says `unauthorized`, unlock the phone and accept the computer. With WhatsApp Business the package name is `com.whatsapp.w4b` and the path changes.

### Decrypting a crypt15 file with the 64-digit key

`crypt15` is the format for end-to-end encrypted backups, including those saved on the phone. The 64-digit key appears when you turn on the protection. If you chose a **password**, it won't open the file: it's only used to have the key returned by WhatsApp's servers.

The tool is [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools), free and written in Python:

```bash
# Create an isolated environment and install the tools
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# Show WhatsApp version and last two digits of the number
wainfo msgstore.db.crypt15
# Decrypt: in place of KEY_64_DIGITS write the key without spaces
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

We tested it on a made-up database, encrypted with a test key. With the right key:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

The first line isn't an error: the program looks for a file with that name, doesn't find it and uses the digits. The resulting database was identical to the original. With a wrong key:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

Don't trust the word “corrupted”: in our test the file was fine and the key was wrong. Check the digits first.

For a `crypt14` file the command is the same, but instead of the digits you use the `key` file taken from the app's private folder, so with root. Without a key you can't decrypt anything: anyone who promises otherwise is selling something else.

### Reading messages in msgstore.db

`msgstore.db` is a SQLite database, meaning a single-file archive you query with text commands. Messages are stored in the table `message`.

```bash
# Messages in time order, with the date readable in UTC
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# Search for a word in all chats
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` equals 1 if the message is yours. `message_type` gives the type: 0 text, 1 image, 2 audio, 3 video, **15 deleted message**. In our test the type 15 row is there, with time and sender, but without text:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## What's left of a deleted message in the database

Deleting a row from an SQLite database doesn't always destroy the bytes. It depends on how the app is configured and how much time has passed. There are four traces to look for, always **on a copy**.

### Quoted text in replies

The table `message_quoted` keeps the text of the message someone replied to. This search shows quotes of messages that no longer exist:

```bash
# Quotes whose original message is gone
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

Message 4 was deleted, and reply 5 gave it away. It's the trace that lasts longest, because it belongs to a message that's still alive.

### Missing numbers

Each message gets a sequential number. A gap means rows were removed, even when the text is gone:

```bash
# Missing number ranges in the messages table
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

The gap says **that** something was removed, not what or from whom. Expired disappearing messages can leave gaps too. On iPhone the same reasoning applies to the column `Z_PK` of the table `ZWAMESSAGE`, inside `ChatStorage.sqlite`.

### The WAL file

Next to the live database is `msgstore.db-wal`, a log where SQLite writes changes before merging them into the main file. Until the merge happens it can contain messages that were already deleted. In a test published by Belkasoft, which makes forensic tools, the WAL alone returned most of the deleted messages on Android. On iPhone none came back.

```bash
# Search for readable text in the log, without opening the database
strings -n 8 msgstore.db-wal | less
```

Watch the order: copy `msgstore.db` and `msgstore.db-wal` together, and read the log **before** opening the database. In our test, a simple read with `sqlite3` was enough to make the WAL file disappear, and with it the message. The WAL sits in the app's private folder, so you need root.

### Free space

Deleted rows can remain in the file's free space until other data overwrites them. We deleted the same message in three ways and searched for the text with `strings`:

| How it's deleted | Is the text still in the file? |
| --- | --- |
| `DELETE` with `secure_delete` off | Yes |
| `DELETE` with `secure_delete` on | No |
| `DELETE` followed by `VACUUM` | No |

`secure_delete` is the option that overwrites with zeros, `VACUUM` rebuilds the file. The test is about SQLite in general, it doesn't show how WhatsApp is configured on your phone. An encrypted backup is a snapshot of the database: open it and search, but don't expect miracles from free space.

## How an attacker reads deleted chats

The same copies that save you are also a target. Whoever deletes a chat and leaves the backup lying around has deleted only what they can see.

![From an unlocked phone to the deleted chats](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUzNSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhY2tlciB8IFBob25lIHwgQ29tcHV0ZXImcXVvdDssICZxdW90OzEgJmd0OyAyIHwgQXV0aG9yaXplcyBVU0IgZGVidWdnaW5nIGZvciB0aGVpciBvd24gY29tcHV0ZXImcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBDb3BpZXMgdGhlIGJhY2t1cHMgZnJvbSB0aGUgcGFzdCBmZXcgZGF5cyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBTZWFyY2hlcyB0aGUgcGhvdG9zIGZvciB0aGUga2V5IHNjcmVlbnNob3QmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDEgfCBHZXRzIHRoZSA2NCBkaWdpdHMmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDMgfCBEZWNyeXB0cyB0aGUgY29weSBtYWRlIGJlZm9yZSB0aGUgZGVsZXRpb24mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTM1IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1MjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjUyMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQ0LjQyNDUiIHk9Ijg5IiB3aWR0aD0iMjkyLjQ4NCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEF1dGhvcml6ZXMgVVNCIGRlYnVnZ2luZzwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmZvciB0aGVpciBvd24gY29tcHV0ZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjEiIHgyPSIyNzYiIHkyPSIxNjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU0LjA1NDUiIHk9IjE4NSIgd2lkdGg9IjI3My4yMjQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjA3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBDb3BpZXMgdGhlIGJhY2t1cHMgZnJvbTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnRoZSBwYXN0IGZldyBkYXlzPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTciIHgyPSIxMDUuMzMzIiB5Mj0iMjU3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI0MC4zNzk5IiB5PSIyODEiIHdpZHRoPSIzMDAuNTc0IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU2VhcmNoZXMgdGhlIHBob3RvcyBmb3IgdGhlPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+a2V5IHNjcmVlbnNob3Q8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTMiIHgyPSIyNzYiIHkyPSIzNTMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijg4LjkxNTEiIHk9IjM3NyIgd2lkdGg9IjIwMy41MDMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBHZXRzIHRoZSA2NCBkaWdpdHM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQyNiIgeDI9IjEwNS4zMzMiIHkyPSI0MjYiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjU4LjQ1MTIiIHk9IjQ1MCIgd2lkdGg9IjQ0My4wOTgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0NzIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIERlY3J5cHRzIHRoZSBjb3B5IG1hZGUgYmVmb3JlIHRoZSBkZWxldGlvbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQ5OSIgeDI9IjQ1NC42NjciIHkyPSI0OTkiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkF0dGFja2VyPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5QaG9uZTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkNvbXB1dGVyPC90ZXh0Pgo8L3N2Zz4K)

Routes to include in an authorized test:

| Route | What it takes | What it gets |
| --- | --- | --- |
| Local copies | Unlocked phone and key | Chats as they were in recent days |
| Key screenshot | Access to the gallery or photo cloud | The key: wa-crypt-tools can read it from an image too |
| Google or Apple account | Password and second factor | The backup, easier to read if it isn't end-to-end |
| Notification access | An app with that permission | Incoming text, even if it's deleted afterward |
| Linked device | A QR or an approved code | Existing chats, new messages |

Notification access is the most underrated. An app that gets it receives every new notification from the system, not just WhatsApp's: emails and codes included. Some spyware works this way, without breaking the encryption. If you think someone is inside your account right now, follow the guide on [hacked WhatsApp](/en/articles/whatsapp-hacked/).

### How to tell

- **Linked devices**: open the list in WhatsApp and disconnect any you don't recognize.
- **Notification access**: in Android settings, look for apps with that permission and remove it from those that don't need it.
- **USB debugging**: if it's on and you don't use it, revoke the authorizations and turn it off.

```bash
# Apps that read notifications
adb shell settings get secure enabled_notification_listeners
# Apps you installed yourself, with their source store
adb shell pm list packages -3 -i
```

In the first result you should recognize every name: watch, car, launcher. An unknown name needs checking. In the second, look for apps with no store as their source.

## Apps to recover deleted WhatsApp messages: which to avoid

An app installed **after** the deletion can't read WhatsApp's private data on a normal phone: Android keeps apps separate. Here's what the ones you find around actually do:

- **Notification-saving apps**: they only work from messages arriving after installation, and they read every notification. Android's own history does almost the same without handing your chats to a stranger.
- **Paid computer programs**: they often show a preview and ask for money for the rest. Before paying, insist on seeing a message **of yours** that you know you deleted.
- **Modified versions of WhatsApp**: they promise not to let messages vanish, but you're handing your account and chats to a stranger.
- **Services that ask only for a phone number**: a scam. In 2026 ESET described CallPhantom, 28 Play Store apps with over 7.3 million downloads. They promised call logs, SMS and WhatsApp calls from any number: the data was made up and appeared after payment.

The rule is simple: anyone who asks for your verification code, your 64-digit key or access to your Google account isn't recovering messages. They're taking them.

Have you already paid? Cancel the subscription from the Play Store, ask for a refund and tell your bank if you gave your card outside the store. Then remove the app's permissions and uninstall it.

### Can you recover deleted WhatsApp messages for free?

Yes. All the methods that work are free: restoring the backup, the notification history, local copies, the other person's chat. The tools for opening the backup on a computer are free too.

A paid program has no secret door. It reads the same copies, and if they aren't there, it finds nothing. Be wary of anyone who offers a free scan and asks for money to see the result.

## How to never lose chats again and keep them safe

1. **Turn on automatic backup** daily or weekly and check the date now and then.
2. **Turn on end-to-end encrypted backup** in **Settings**, **Chats**, **Chat backup**. It also covers the copies on the phone.
3. **Choose the 64-digit key** if you want to be able to open the copies on a computer. Keep it in a [password manager](/en/articles/password-manager/), never in a screenshot.
4. **On iPhone** turn WhatsApp off in iCloud's general backup when you turn on the encrypted one: the first one doesn't have WhatsApp's protection.
5. **Turn on notification history**, if you accept that anyone who unlocks the phone can read it.
6. **Export important chats**: work, contracts, police reports. The file stays even if you change phones.
7. **To really delete** a conversation, delete the chat, then make a new backup and remember the local copies from previous days. The other person keeps theirs.

## Frequently asked questions

### Can deleted WhatsApp messages always be recovered?

No. You need a copy made before the deletion. WhatsApp says it can't recover deleted messages on your behalf, and a new backup replaces the old one.

### Is there a WhatsApp trash?

No, there isn't one for messages. You only have the **Undo** button for 5 seconds after “Delete for me”. The trash some guides mention is the gallery's, and it concerns photos and videos.

### Can messages deleted a long time ago be recovered?

Yes, but only from a copy made back then: an old phone, a backup on the computer or the file of an exported chat. Google keeps only the latest backup, so after months of automatic backups the useful one has already been overwritten.

### Can I recover deleted messages from another phone?

From your new phone, yes, if you use the same number and the same account as the backup. From another person's phone, no: you need their consent and their credentials, and with just the number you get nothing.

## Sources
