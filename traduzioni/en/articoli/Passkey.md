---
title: "Passkey: What It Is, How to Make One and How It's Bypassed"
description: Learn what a passkey is, how to create and delete one on Google, Amazon and iPhone, and how a fake site can push you back to a password, plus a local test.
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
A **passkey** is a digital key that replaces the password. It lives on your phone, your computer or a password manager, and you use it with the same gesture you use to unlock the device: fingerprint, face or PIN. There's nothing to remember and nothing to type on a page, so a fake site can't get you to type it in. Here's how to create one, where to find it and how to delete it on Google, Amazon, Microsoft, Apple and WhatsApp, and what happens if you lose your phone. If you're looking for the code that headphones or cars ask for, go to the Bluetooth passkey section: same name, different thing. Then there's the offensive side. Passkeys hold up well, so attackers go around them: they push you back to a password, steal the session you already have open or go through account recovery. Let's look at how, and how to test it during an authorized engagement.

## What is a passkey?

A passkey is a pair of linked keys. When you create one, your device generates both. The **private** key stays on the device or in your password manager. The **public** key goes to the site. The site never gets a secret. If someone steals its database, the public keys won't get anyone in.

Here's an example. You open an online store and tap the username field. Your account shows up, you press your finger down and you're in. No password and, usually, no text message code.

Your fingerprint and face are **not sent to the site**. They only tell the device: “It's me, use the key.”

### Password vs passkey

| Question | Password | Passkey |
| --- | --- | --- |
| Who knows it | You, and the site in protected form | No one: the private key is never visible |
| Can you type it into a fake site | Yes | No, it's tied to the real domain |
| Can it be reused elsewhere | Yes, and that's the most common problem | No, each site has its own |
| If the site is breached | It has to be changed | The public key isn't enough to get in |
| If you lose your phone | Nothing changes | Depends on where it was saved |
| Weak point | Theft and reuse | Device unlock and account recovery |

### Synced or device-bound passkey

- **Synced**: it lives in a manager such as Apple Passwords, Google Password Manager, Microsoft Password Manager or Bitwarden. You find it on your other devices signed into the same account.
- **Device-bound**: it stays in one place only, for example a USB security key or Windows Hello. It's harder to copy, but if you lose the object you lose the passkey.

For almost everyone the first option works fine. People who run critical systems prefer the second, with a backup key.

## How does a passkey work?

Here's how a passkey works underneath: it runs on **WebAuthn**, the standard that lets a site ask the browser for a signature. WebAuthn together with the protocol that talks to phones and hardware keys is called FIDO2. At each sign-in the site sends a challenge, a random number used only once. The device signs it, and the site checks the signature with the public key.

![What happens when you sign in with a passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYxMiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtZb3UgfCBCcm93c2VyIHwgRGV2aWNlIHwgU2l0ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDQgfCBPcGVuIHRoZSBzaWduLWluIHBhZ2UmcXVvdDssICZxdW90OzQgJmd0OyAyIHwgUmFuZG9tIGNoYWxsZW5nZSBhbmQgZG9tYWluIG5hbWUmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgQXNrcyBmb3IgdGhhdCBkb21haW4mI3gyNztzIGtleSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBGaW5nZXJwcmludCwgZmFjZSBvciBQSU4mcXVvdDssICZxdW90OzMgJmd0OyAyIHwgU2lnbmVkIGNoYWxsZW5nZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDQgfCBTaWduYXR1cmUgYW5kIHRoZSBwYWdlJiN4Mjc7cyByZWFsIGFkZHJlc3MmcXVvdDssICZxdW90OzQgJmd0OyAxIHwgVmFsaWQgc2lnbmF0dXJlOiB5b3UmI3gyNztyZSBpbiZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI2MTIiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNjAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMjM5LjU2NiIgeT0iODkiIHdpZHRoPSIyNDAuODY4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBPcGVuIHRoZSBzaWduLWluIHBhZ2U8L3RleHQ+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMTM4IiB4Mj0iNjE3IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTguNTc4IiB5PSIxNjIiIHdpZHRoPSIzNzYuODQzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBSYW5kb20gY2hhbGxlbmdlIGFuZCBkb21haW4gbmFtZTwvdGV4dD4KICA8bGluZSB4MT0iNjIxIiB5MT0iMjExIiB4Mj0iMjc3IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTQuNzIxIiB5PSIyMzUiIHdpZHRoPSIyOTAuNTU4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBc2tzIGZvciB0aGF0IGRvbWFpbidzIGtleTwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iMjg0IiB4Mj0iNDQzIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMzguMzE0IiB5PSIzMDgiIHdpZHRoPSIyNjkuMzcyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iMzMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiBGaW5nZXJwcmludCwgZmFjZSBvciBQSU48L3RleHQ+CiAgPGxpbmUgeDE9Ijk5IiB5MT0iMzU3IiB4Mj0iNDQzIiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyNTkuMDE5IiB5PSIzODEiIHdpZHRoPSIyMDEuOTYyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iNDAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiBTaWduZWQgY2hhbGxlbmdlPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSI0MzAiIHgyPSIyNzciIHkyPSI0MzAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0Ny43OTMiIHk9IjQ1NCIgd2lkdGg9IjM5OC40MTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSI0NzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjYuIFNpZ25hdHVyZSBhbmQgdGhlIHBhZ2UncyByZWFsIGFkZHJlc3M8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjUwMyIgeDI9IjYxNyIgeTI9IjUwMyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjIwLjExNCIgeT0iNTI3IiB3aWR0aD0iMjc5Ljc3MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjU0OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ny4gVmFsaWQgc2lnbmF0dXJlOiB5b3UncmUgaW48L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjU3NiIgeDI9IjEwMyIgeTI9IjU3NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI5OSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+WW91PC90ZXh0PgogIDxyZWN0IHg9IjE5NCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+QnJvd3NlcjwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkRldmljZTwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

Two details make the difference. The browser writes **the real address** of the page into the data it signs. And a challenge that has already been used is no longer valid, so recording the traffic and replaying it doesn't help.

## Passkey generator: is there one?

No, you don't need a passkey generator. **Your device** creates the passkey at the moment the site offers it, and it's already random and different for every account. You don't see it, copy it or choose it.

A site that promises to “generate a passkey” to paste somewhere else is talking about something else:

- a **random password**: for that, use the generator in a [password manager](/en/articles/password-manager/);
- a code for **Bluetooth** or a Wi-Fi network;
- a test page for developers, useful only to them.

If a page asks you to type your passkey, close it. A real passkey is never typed.

## Google passkey: how to create, find and delete it

You need at least Windows 10, macOS Ventura, Android 9 or iOS 16, an up-to-date browser and the screen lock turned on. Create the passkey **only on a device you own**: anyone who can unlock it can get into your Google account, even if you've signed out.

### How can I get a Google passkey?

You create one on a device you own, in four steps:

1. Open `myaccount.google.com/signinoptions/passkeys` and sign in.
2. Tap **Create a passkey**. To store it on a hardware key, choose **Use another device**.
3. Unlock the device with fingerprint, face or PIN.
4. Repeat on a second device, so you have a backup.

If it doesn't work right away, it's not necessarily an error: Google warns that a new passkey can take up to 7 days before it works for sign-in. In incognito browsing you may not be able to create it.

### Where do I find my Google passkey?

There are two different lists, and that's where people get confused.

- **Your Google Account passkey** is on the page linked above: Google Account, **Security & sign-in**, **Passkeys and security keys**.
- **Passkeys for other sites** saved with Google are in **Google Password Manager**: in Chrome open the menu, then **Passwords and autofill**.

The page shows the passkey's name, never the key. That's correct.

### Delete a Google passkey

1. Open your Google Account and tap **Security & sign-in**.
2. In “How you sign in to Google,” tap **Passkeys and security keys**.
3. Choose the passkey and tap **Remove**.

Want to keep it but sign in with the password first? In the same section, turn off **Skip password when possible**. The official guide is Google's page on [account passkeys](https://support.google.com/accounts/answer/13548313?hl=en).

Chrome can also create passkeys by itself when you sign in to a site with a saved password. Turn it off in the Password Manager settings, under **Automatically create a passkey to sign in faster**.

### Passkey login from a computer using your phone

Enter your username, choose **Try another way**, then the passkey. A QR code appears on the computer: scan it with your phone and confirm with fingerprint or PIN. **Bluetooth must be on** on both devices, because it checks that they're nearby. The passkey is not copied to the computer.

## Bluetooth passkey: where to find the code

A Bluetooth passkey is the **pairing code** between two devices, for example a phone and a car. It has nothing to do with site passkeys and doesn't open any account.

- **A code on screen**: a six-digit number, from 000000 to 999999, created at that moment. Type it on the other device, or confirm if it matches on both.
- **No screen** (headphones, speakers, older accessories): if it asks for a code, look in the manual. If you can't find it, [Google suggests](https://support.google.com/android/answer/9075925?hl=en) trying the most common ones, 0000 and 1234.
- **Car**: start pairing from the car's phone menu and watch the screen. The code appears there or on the phone.

If you're asked for a Bluetooth code and **you're not pairing anything**, decline: the request may come from someone else's device.

## Creating and deleting a passkey on Amazon, Microsoft, iPhone and WhatsApp

The rule applies everywhere: delete the passkey **in two places**. On the site, so it stops working. In the manager where it's saved, so the device stops offering it. If you remove it only from the phone, the site keeps accepting it from another synced device.

### Amazon passkey

- **Create**: Your Account, **Login & security**, then **Set up** next to Passkey.
- **Delete**: same page, open **Passkeys**, tap the trash icon and confirm. Then remove it from the manager too.
- **Good to know**: Amazon lets you have one per passkey manager. On a different country's Amazon site you may need another one. The password keeps working.

### Microsoft passkey: Outlook and Windows

- **Create**: open `account.live.com/proofs/manage`, choose to add a new sign-in method, then face, fingerprint, PIN or security key. It also works for Outlook, because the account is the same.
- **Choose where to save it**: password manager, phone, hardware key or Windows Hello. With **Windows Hello it stays on that computer only**, and it can't be recovered if you lose the computer or reinstall the system.
- **See the ones on Windows 11**: Settings, **Accounts**, **Passkeys**.
- **Work or school accounts**: `mysignins.microsoft.com/security-info`, if your organization allows it.

### How to create a passkey on iPhone

- **Set up**: you need iCloud Keychain and two-factor authentication. There's no “passkey” switch to turn on.
- **Create**: go to the site or app, open the account settings and, when it offers to save a passkey, tap **Continue**.
- **Find**: Passwords app, **Passkeys** section.
- **Delete**: Passwords app, **Passkeys**, choose the account, **Edit**, **Delete**, then **Delete passkey**.

### WhatsApp passkey

WhatsApp uses passkeys for two different things.

- **Signing in to your account**: search for “passkey” in the app settings. If the option is there, create and manage it from there. Names and location can change with the version.
- **Protecting your chat backup**: Settings, **Chats**, **Chat backup**, **End-to-end encrypted backup**. It was announced on October 30, 2025 and replaces the password or the 64-digit key.

A passkey **does not stop** someone who convinces you to link their device to your account with a QR code. If it has already happened, follow the guide to [hacked WhatsApp](/en/articles/whatsapp-hacked/).

### Facebook, Android and Samsung passkeys

On **Facebook** the passkey is created and managed from Accounts Center, and it also works for Messenger. On **Android**, passkeys usually end up in Google Password Manager; on **Samsung** phones the manager may be Samsung Pass. Check the name shown in the save dialog: that's where you'll find it again.

## Moving a passkey to a new phone

You can't copy a file. You have three options:

1. **Same ecosystem**: sign in on the new phone with the same Apple or Google account. Synced passkeys arrive on their own. Google may ask for the PIN of Google Password Manager or the screen lock of the old Android.
2. **iPhone to Android or back**: sign in to the site with the old passkey, using the QR code, and **create a new one** on the new phone. It works between different brands.
3. **Moving between managers**: there's a standard from the FIDO Alliance to move passkeys and passwords from one manager to another securely. It only works if both managers have adopted it.

Wipe the old phone **after** you've tested access from the new one.

## What happens if I lose my phone with my passkeys?

If the passkey was only on that device, it can't be recovered, so you sign in another way and create a new one. Whoever finds the phone has to unlock it first, so a long PIN matters more than before. Do this:

1. **Lock or erase the phone** from another device, with Find My (Apple) or Find Hub (Google).
2. **Sign in to your main account** from a device you still have, or with your password and second factor.
3. **Remove the lost phone's passkey** from Google, Microsoft, Amazon and the other important sites.
4. **Recover the others** by connecting the new phone to the same manager.

With iCloud Keychain, recovery requires your Apple account and password, a text to your number and the device code. You get at most ten attempts: after that, the copy is destroyed.

That's why you need two passkeys in different places for the accounts that matter.

## Why phishing doesn't work against a passkey

Each passkey belongs to a domain name, called the **RP ID** (the site identifier). The browser checks it against the open page, not you. An address that looks like the real one fools a person, but to the browser it's just a different name.

![A fake page tries to use the passkey](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQ2MiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaWN0aW0gfCBCcm93c2VyIHwgRmFrZSBzaXRlIHwgUmVhbCBzaXRlJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyA0IHwgT3BlbnMgYSBzaWduLWluIGFuZCBnZXRzIGEgcmVhbCBjaGFsbGVuZ2UmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCBBc2tzIGZvciBhIHNpZ25hdHVyZSBmb3IgdGhlIHJlYWwgc2l0ZSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBSZWplY3RlZDogdGhlIGRvbWFpbiBkb2VzbiYjeDI3O3QgbWF0Y2gmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDEgfCBTaG93cyBhbiBlcnJvciBhbmQgb2ZmZXJzIHRoZSBwYXNzd29yZCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjcyMCIgaGVpZ2h0PSI0NjIiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iOTkiIHkxPSI3NSIgeDI9Ijk5IiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI3MyIgeTE9Ijc1IiB4Mj0iMjczIiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ0NyIgeTE9Ijc1IiB4Mj0iNDQ3IiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjYyMSIgeTE9Ijc1IiB4Mj0iNjIxIiB5Mj0iNDUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzkxLjYxIiB5PSI4OSIgd2lkdGg9IjI4NC43OCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSI1MzQiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gT3BlbnMgYSBzaWduLWluIGFuZCBnZXRzIGE8L3RleHQ+CiAgPHRleHQgeD0iNTM0IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnJlYWwgY2hhbGxlbmdlPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSIxNjEiIHgyPSI2MTciIHkyPSIxNjEiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIyNS44OTIiIHk9IjE4NSIgd2lkdGg9IjI2OC4yMTciIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIEFza3MgZm9yIGEgc2lnbmF0dXJlIGZvcjwvdGV4dD4KICA8dGV4dCB4PSIzNjAiIHk9IjIzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+dGhlIHJlYWwgc2l0ZTwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMjU3IiB4Mj0iMjc3IiB5Mj0iMjU3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMDYuNDM5IiB5PSIyODEiIHdpZHRoPSIzMDcuMTIyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMzAzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSZWplY3RlZDogdGhlIGRvbWFpbiBkb2Vzbid0PC90ZXh0PgogIDx0ZXh0IHg9IjM2MCIgeT0iMzI2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5tYXRjaDwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iMzUzIiB4Mj0iNDQzIiB5Mj0iMzUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2MC4xMTgyIiB5PSIzNzciIHdpZHRoPSI0MjUuNzY0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iMzk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj40LiBTaG93cyBhbiBlcnJvciBhbmQgb2ZmZXJzIHRoZSBwYXNzd29yZDwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNDI2IiB4Mj0iMTAzIiB5Mj0iNDI2IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9Ijk5IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5WaWN0aW08L3RleHQ+CiAgPHJlY3QgeD0iMTk0IiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjczIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Ccm93c2VyPC90ZXh0PgogIDxyZWN0IHg9IjM2OCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+RmFrZSBzaXRlPC90ZXh0PgogIDxyZWN0IHg9IjU0MiIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjYyMSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UmVhbCBzaXRlPC90ZXh0Pgo8L3N2Zz4K)

That's why real-time phishing fails too, the kind where a proxy like Evilginx sits in the middle and forwards everything to the real site. Passwords and codes go through, the signature doesn't. But look at the last line of the diagram: the attack doesn't end there, it moves to another door.

## How attackers still get into an account with a passkey

Almost nobody attacks the cryptography. They attack what surrounds it. These are the routes to know, and to include in an account takeover test.

| Route | What the attacker needs | What stops it |
| --- | --- | --- |
| Fallback to password or SMS | A weak method still enabled | Remove that method |
| Session cookie | Malware or a flaw in the site | Short sessions tied to the device |
| Malicious extension | An extension with access to pages | List of allowed extensions |
| Device code | You enter a code on a real page | Block that flow |
| Account recovery | Email, SIM or customer support | Recovery as strong as sign-in |
| Passkey added secretly | An already open session | New check before adding it |

### Downgrade: pushing you back to a password or SMS

This is the most direct route. The fake page says the passkey “isn't available” and offers another method. If you choose password and code, the proxy captures them together with the cookie.

Proofpoint showed this in August 2025 against Microsoft Entra ID. The proxy declared a browser that doesn't support FIDO for that service, such as Safari on Windows, and the sign-in page offered the weak methods. The researchers specified that they **had not seen it used** in real attacks until then.

How to test it, on a test account with both a passkey and an app code enabled:

1. Open sign-in with your normal browser and note the methods offered.
2. In [Burp Suite](/en/articles/burp-suite/) add a rule that replaces the `User-Agent` header with that of an unsupported browser.
3. Repeat and compare. If the passkey disappears and a code appears, the fallback exists.
4. Complete sign-in with the weak method. The proof is the session obtained **without a passkey**, not the screen.
5. Cancel the passkey request and see what the site offers: often that's enough.

### Stealing the session cookie

The passkey protects the moment of sign-in. After that, the site recognizes you by a **cookie** (a small file that says “this browser has already signed in”). Anyone who copies it gets in without a fingerprint and without a passkey.

Programs that drain browsers steal it, or a flaw in the page does. In the test, open a session with the passkey, copy the cookie into a second browser and check whether it works. Then sign out of the first and try again: if the second stays signed in, sign-out didn't close the session on the server. Techniques and payloads are in session hijacking.

### Malicious browser extensions

An extension that can read and change pages works **inside the real site**, where the domain is correct. It can replace the functions the page uses to ask for the passkey, show a fake error and push you to the password, or act within a session that's already open.

Chrome also has a dedicated permission, `webAuthenticationProxy`, created for remote desktop programs: an extension that uses it receives WebAuthn requests instead of the browser. In a corporate audit it's one of the first things to search for:

```bash
# Finds Chrome extensions that request the passkey permission (Linux)
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

A hit is not proof of malware: it could be a remote support tool. Compare it with the list of approved ones.

### Device code phishing

Here the passkey **works and is really used**, but on someone else's behalf. The attacker starts a sign-in meant for TVs and terminals, gets a code and sends it to you with an excuse: a meeting, a document. You open the real Microsoft page, enter the code and confirm with your passkey. The tokens (the session's temporary keys) go to them.

Microsoft described a campaign like this, active since August 2024, attributed to the group Storm-2372, with fake Teams meeting invitations. The domain is real, so browser checks can't help you. Simple rule: **never enter a code someone else sent you**. Other lures are in the guide to phishing.

### Account recovery and customer support

An account is only as strong as its weakest recovery route. If “I no longer have my passkey” leads to a text, whoever gets your number through a SIM swap gets in that way. If it leads to an email, they attack that. At a company, they call support pretending to be a colleague who changed phones.

In the test, go through every “I can't sign in” and write down which proof it asks for. The classic cases are covered in password reset attack.

### Adding the attacker's own passkey

Anyone with an open session tries to register **their own** passkey. From that moment, changing the password won't kick them out. To check: does the site ask for a new verification before adding it? Does it send an alert? Does it list it with date and name?

### The QR code and proximity

Sign-in with the QR code checks over Bluetooth that phone and computer are close, so a QR sent by email from far away isn't enough. A flaw, CVE-2024-9956, let a page open on the phone start that request with a single tap, if the attacker's device was within Bluetooth range. Chrome, Safari and Firefox for mobile fixed it. Other QR tricks are in the guide to quishing.

## Testing passkeys with a virtual authenticator

You don't need fingerprint readers or USB keys. Chrome has a **virtual authenticator**, a fake device that creates and signs test passkeys. Use it only on your own sites or on ones included in a written engagement.

### From the browser, with DevTools

1. Open the developer tools, **More tools** menu, then **WebAuthn**.
2. Tick **Enable virtual authenticator environment**.
3. Add an authenticator: protocol `ctap2`, transport `internal`, with resident keys and user verification.
4. Register a passkey on the site. It appears in the table, with the signature counter.

From there you can also export the credential and delete it to test the “I lost the device” path.

### See what the site really asks for

Paste this into the console before signing in. It writes the options the site requests and the bits of the response:

```javascript
// Wraps the original function and logs request and response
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

- **UP** is 1 if someone was present. **UV** is 1 if fingerprint or PIN was checked. **BE** and **BS** tell you whether the passkey can be synced and whether it is.
- With an authenticator that has no user verification, in our test `preferred` responded `UP: 1 | UV: 0`, while `required` was rejected by the browser.
- If the site presents the passkey as two-factor sign-in but accepts UV at 0, you've found a problem: possession of the device is enough.

The same test shows the risk of extensions: a few lines inside the page can see and change every request.

### Testing the fake site locally

This script creates a passkey on a test site and then asks for it from a site with a different name. You'll need:

- **Node.js** and **Python 3**;
- **Google Chrome**: the script looks for it in `/usr/bin/google-chrome`, change the path if yours is elsewhere;
- a **regular user**: don't run it as root.

Prepare an empty folder:

```bash
# Installs the library that drives Chrome
npm install playwright-core
# Serves the current folder on port 8000, on this computer only
python3 -m http.server 8000 --bind 127.0.0.1
```

Save the code in `passkey-lab.js` and start it from another terminal with `node passkey-lab.js`. Names that end in `.localhost` point to your computer.

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // Turns on the virtual authenticator: no real fingerprint, no physical key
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

  // Asks the browser for a signature for the given domain
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // Real site: creates the passkey, ML-DSA-44 first and P-384 as fallback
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

  // Fake site: first asks for the real site's passkey, then one for its own name
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Here's the result with Chrome 158 and playwright-core 1.66.1. The challenge changes on every run:

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **Real site**: the signature contains `origin`, the address written by the browser.
- **Fake site asking for the real name**: immediate rejection, before it even looks for the key.
- **Fake site asking for its own name**: no passkey matches.

The error also cites `.well-known/webauthn`. It's the file a company uses to authorize its other domains to use the same passkey. In the test, read it on the target: a forgotten or expired domain in that list **defeats the protection**.

### What the server must check

The browser does half the work. The other half belongs to the server, and that's where the bugs are. Repeat the sign-in request in Burp and change one element at a time:

| Test | Correct response | If accepted |
| --- | --- | --- |
| Send the same response twice | Rejection, the challenge is already used | You get in by replaying a recorded request |
| Use a challenge from another session | Rejection | The challenge isn't tied to who signs in |
| Response obtained from another origin | Rejection | The phishing defense falls |
| User verification missing | Rejection, if required | The second factor is missing |
| Identifier of another account's passkey | Rejection | Possible access to the wrong account |
| Add a passkey with an old session | New verification | A stolen cookie becomes stable access |
| Use a just-deleted passkey | Rejection | The removal is cosmetic only |

Changing `origin` in the text breaks the signature, so a rejection in that case doesn't tell you which check fired. To really test the origin, you need a response signed for another address, in a lab.

## Passkeys and P-256: what changes in 2027

Many passkeys today use an elliptic-curve signature called **P-256** (in code ES256, number -7). On December 30, 2026, NIST, the US standards body, put it among the algorithms **to phase out**, along with Ed25519. It recommends migrating now and says it will no longer allow it after December 31, 2027, except to verify signatures that already exist. These dates apply to those who must follow US standards; for everyone else they're a strong indication, not a block. [NIST's table](https://csrc.nist.gov/projects/crypto-transitions/timelines) still allows P-256 inside a dual signature, alongside an approved algorithm. The new dates come from progress in quantum computers and recent research on cryptography.

**If you use passkeys**, keep going: they're still much better than a password. The algorithm is chosen at creation, so an old passkey doesn't update. When a site offers you a new one, accept, test sign-in, then delete the previous one.

**If you run a site**:

1. Record the algorithm of every saved passkey, with `getPublicKeyAlgorithm()`.
2. Put ML-DSA first, the signature resistant to quantum computers (-48, -49, -50), then ES384 (-35).
3. Remove P-256 and Ed25519 from new registrations as soon as users have a tested alternative. OWASP indicates June 30, 2027.
4. Have users register the replacement before you revoke the old one.

Watch out for compatibility: some hardware keys only know ES256 and, with a list that lacks that value, won't register. In our test, Chrome 158's virtual authenticator accepted ML-DSA-44 and rejected ES384 on its own.

## How to tell someone is bypassing the passkey

The useful events aren't signature errors. They're changes in habit:

- an account that always uses the passkey signs in with password and SMS;
- a **new passkey** added shortly after a sign-in from an unusual place or device;
- a device-code sign-in from someone who doesn't use TVs, terminals or meeting rooms;
- the same session used from two networks or two different browsers;
- an account recovery followed by removal of the existing passkeys;
- a signature counter that goes backwards: it may indicate a copy, but with synced passkeys it also happens without an attack.

## How to protect an account with a passkey

### For you

1. **Create two passkeys** in different places for email, banking and your password manager.
2. **Remove the weak methods** the site lets you remove, starting with SMS. Adding a passkey next to a weak password doesn't get rid of it.
3. **Protect the account that syncs** (Apple, Google, Microsoft or your manager) and use a long unlock code.
4. **If the passkey doesn't show up, stop.** Check the address before choosing the password, because it may be a fake page.
5. **Keep few extensions** and don't enter codes received from others.
6. **Check the list now and then** of your passkeys and open sessions.

### For a site or company

- **No silent fallback**: if the passkey fails, don't automatically offer a weaker method.
- **On Microsoft Entra ID**, require the “Phishing-resistant MFA” authentication strength with conditional access for administrators and sensitive data. That way the unsupported-browser trick ends in a block.
- **Block the device code flow**: in the policy conditions open **Authentication Flows**, choose **Device code flow** and then **Block access**. Start in report-only mode to see who uses it.
- **Ask for new verification** before adding or removing a passkey, and alert the user through a channel they already know.
- **Shorten sessions** and revoke open ones after a recovery. In Chrome, Device Bound Session Credentials tie the session to a device key, so a copied cookie expires quickly.
- **Use a maintained library** for WebAuthn and a tight RP ID: a compromised subdomain under that name can request the same passkeys.

## Frequently asked questions about passkeys

### Is a passkey secure?

Yes, for almost everyone it's safer than a password with an SMS code, because it can't be handed to a fake site. It doesn't protect against an infected device, a stolen session or a weak recovery route.

### Does a passkey replace two-step verification?

Often, yes. It combines something you have, the device, with something you are or know, a fingerprint or PIN. Google skips the second step when you sign in with a passkey. On sites that offer it only as a second factor, the password stays.

### Can I share a passkey?

With Apple, yes, through shared password groups in the Passwords app. Anyone in the group can get into your account, so only do it with people you trust. If you change your mind, remove it from the group and create a new passkey.

### Why doesn't the site offer me a passkey, or say I don't have one?

The message “no passkey available” means **this device** can't find one for that site. Check in order:

1. **Account**: does the phone use the same Google or Apple account you created the passkey with?
2. **Manager**: it may be in another password manager, which has to be enabled for autofill.
3. **Screen lock and incognito**: the first must be on, the second off.
4. **Bluetooth**: it must be on for both devices if you sign in with the QR code.
5. **System and browser**: keep them updated. Google requires at least Android 9 or iOS 16.

If you can't find it, sign in another way and create a new one. If it used to appear and now doesn't, **check the address**: you may be on a fake site.

### What are the downsides of passkeys?

- **You depend on the manager**: synced passkeys follow your Apple or Google account. If you lose access to it, you lose those too.
- **Whoever unlocks the device gets in**: anyone who knows your phone PIN can use your passkeys. Don't create them on a shared device.
- **Each service does its own thing**: on Amazon, for example, you can create only one per manager, and the password keeps working.

### Is a passkey required? How much does it cost?

You don't need to buy anything if your phone or computer supports it: a screen lock is enough. A hardware key is optional and sold separately. Usually it's a choice: if you don't set one up, you keep using a password and a second factor, and stay exposed to phishing. Some services, however, are making it mandatory.

### Can someone steal a passkey from a computer?

Malware running with your permissions is a serious risk even with passkeys: it can wait for you to unlock the device or use an open session. Keys kept in a chip or a hardware key are much harder to copy. After an infection, clean the computer, close all sessions and recreate the passkeys.

## Sources

- [Microsoft: creating and saving a passkey](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: accelerated algorithm transition](https://csrc.nist.gov/projects/crypto-transitions/timelines)
