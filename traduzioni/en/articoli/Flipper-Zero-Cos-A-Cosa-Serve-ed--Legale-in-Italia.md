---
title: "Flipper Zero: What It Does and Is It Legal in the US?"
description: "Flipper Zero explained: what it reads and copies, its price, the best alternatives and firmware, plus hands-on badge and gate tests and what's legal in the US."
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
**The Flipper Zero is a pocket device that reads, saves and, in some cases, copies badges, remote controls and other wireless signals.** In the United States buying one is legal: what matters is what you do with it. Here you'll find the price, alternatives and firmware, then step-by-step hands-on tests and ways to protect yourself.

## What is a Flipper Zero?

So what is a Flipper Zero? It's a small gadget with a screen, buttons and a battery, made by Flipper Devices. Inside it packs the antennas and chips that usually live in separate tools. It reads a signal, saves it and, when the technology allows, replays it in place of the original.

It's not a magic wand. It works well with old or unencrypted technology, and much less well with modern systems. Most of the viral videos show outdated systems or staged scenes.

## Flipper Zero uses and what's inside

What does a Flipper Zero do? Mostly, it helps you understand and test objects that talk over short distances. Security pros use it to show a client that a badge can be copied, or that a USB port accepts anything.

| Part | What it talks to | What you do with it |
| --- | --- | --- |
| Sub-GHz | Gate and garage remotes, radio sensors | Listen, save, retransmit where it's allowed |
| NFC (13.56 MHz) | Newer badges, transit cards, tags | Read, save, emulate |
| RFID (125 kHz) | Older badges and key fobs | Read, emulate, copy onto a blank card |
| Infrared | TVs, air conditioners, projectors | Universal remote |
| iButton | Contact keys for doors and gates | Read, save, emulate |
| USB and Bluetooth | Computers | Acts as a keyboard and types commands (BadUSB) |
| GPIO | Circuit boards and external modules | Connect Wi-Fi, GPS or a circuit to study |

It can also work as a U2F security key, a second factor for signing in to a web account.

## Is it legal in the United States?

**Yes: it's legal to buy one and carry it.** There's no ban on the device itself. What can be illegal is how you use it.

| What you do | Is it allowed? |
| --- | --- |
| Read a badge, gate or remote that belongs to you | Yes |
| Test a client's systems with written authorization | Yes, within the limits in that authorization |
| Copy the office badge without asking the company | No, even if you're the one holding the badge |
| Open a gate or door that isn't yours | No, it can be a crime |
| Transmit on unauthorized frequencies or jam a communication | No |

Each country decides which frequencies you can use. The official firmware automatically blocks the ones banned in your area. Firmware that removes the block doesn't change the law: the person transmitting is responsible. Before a trip, check the rules of the country you're visiting. In Brazil, for example, the device was seized at customs.

#### Flipper Zero in the US and Canada

In the United States you can buy and own it freely. In April 2023 [Amazon removed it from sale](https://www.bleepingcomputer.com/news/technology/flipper-zero-banned-by-amazon-for-being-a-card-skimming-device-/), classifying it as a tool for copying cards, a charge the maker rejects. That was a store's policy, not a law. Accessing other people's systems without permission and any radio jamming remain prohibited.

In Canada the government announced a ban in February 2024, then talked about limiting it to legitimate uses. If you live there, check the rule in force before you order one.

## Flipper Zero price and where to buy it

The Flipper Zero price at the official store is **$169 plus shipping**. The price can vary by country and over time. Retailers such as Lab401 also sell it in Europe. Add a microSD card, since it isn't in the box.

- **Amazon**: listings usually come from third parties, not Flipper Devices. Check who ships it and how much extra it costs.
- **AliExpress and Temu**: a very low price almost always means a **clone**, or just a case or an accessory.
- **Used**: a second-hand Flipper costs less, but ask the seller to show you a tag being read and a full update from start to finish. Then reinstall the official firmware yourself, since you can't know what's on it.

## Flipper Zero alternatives

The right choice depends on what you want to do, not on which one is cheapest:

| Device | Better than the Flipper for | Worse for |
| --- | --- | --- |
| LilyGO T-Embed CC1101 with Bruce firmware | Wi-Fi built in, plus Sub-GHz and NFC | Less plug-and-play: you install and update the firmware yourself |
| Proxmark3 | Badges: goes much deeper on RFID and NFC | Does only that, and takes study |
| HackRF One | Radio: receives and transmits from 1 MHz to 6 GHz and shows the spectrum | Cost, bulk and the skills required |
| Smartphone with NFC | Reading the most common tags, for free | No 125 kHz and no Sub-GHz |

To learn a bit of everything, the Flipper is still the easiest. If you're only interested in badges, start with the Proxmark3.

### Flipper Zero 2 and Flipper One: are they the same thing?

No. There's no announced Flipper Zero 2. The **Flipper One**, unveiled on May 21, 2026 and funded on Kickstarter in November, is a pocket Linux computer. It works on networks, Wi-Fi and 5G, not on badges and remotes. It's a different product, not a successor. If you need NFC, RFID and Sub-GHz, don't wait for it.

### Kode Dot or Flipper Zero: which to choose

The **Kode Dot** is a small pocket computer with a touchscreen, Wi-Fi and Bluetooth, launched through crowdfunding. You program it with Arduino IDE or PlatformIO, and every program becomes an app. It's built above all for people who **build** projects.

The Flipper Zero is for people who **analyze** existing objects: the Sub-GHz, RFID and NFC side works out of the box and has years of guides and apps. For badges and remotes, pick the Flipper. To make your own device, pick the Kode Dot.

## Flipper Zero first-time setup: microSD card and update

1. **Insert the microSD card.** Without it, many apps can't save anything.
2. **Connect the Flipper** to your phone with the Flipper Mobile App, or to your computer with qFlipper.
3. **Install the Release version**, the stable one. Dev and Release Candidate builds are for people who test.
4. **Check your region.** The update detects your country and unlocks the frequencies allowed there.
5. **Test on something of yours**, such as your bus pass, using the NFC app.

If the Sub-GHz app says an update is needed, you skipped step three.

## How to use the Flipper Zero: hands-on tests

The tests below are only for your own objects or for an authorized penetration test. Menu names are in English, as they appear on screen.

### Copying a 125 kHz RFID badge

These are the easiest badges: they broadcast a fixed number, with no password, to anyone who comes close. Many offices and gyms still use them.

1. Open **125 kHz RFID**, choose **Read**, and hold the badge against the back.
2. Press **More**, then **Save**, and give it a name.
3. From **Saved**, choose **Emulate** to use the Flipper as the badge.
4. To make a physical copy, choose **Write** and hold a blank **T5577** card against it.

If it reads nothing, the badge is probably NFC. If it displays `Successfully written` but the door won't open, check the card: the message can also appear on a read-only card that already holds the same data.

### Reading an NFC badge and finding MIFARE Classic keys

A **MIFARE Classic** is split into sectors, each locked by two keys. The Flipper first tries a list of known keys. If some sectors stay locked, it exploits a weakness in the Crypto-1 cipher: it poses as the badge, collects the reader's responses and derives the key from them. The attack is called **MFKey32**.

![How the MIFARE Classic badge key is recovered](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM0MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCBEb29yIHJlYWRlciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBQcmVzZW50cyBpdHNlbGYgYXMgdGhlIGJhZGdlJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwgUmVwbGllcyB3aXRoIG51bWJlcnMgdGllZCB0byB0aGUga2V5JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJldHVybnMgd2l0aCB0aGUgY2FsY3VsYXRlZCBrZXkgYW5kIHRoZSBiYWRnZSBjb3B5JnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM0MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjMzMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjMzMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjEyOS4zMjgiIHk9Ijg5IiB3aWR0aD0iMzAxLjM0NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gUHJlc2VudHMgaXRzZWxmIGFzIHRoZSBiYWRnZTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5MC40MjI4IiB5PSIxNjIiIHdpZHRoPSIzNzkuMTU0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBSZXBsaWVzIHdpdGggbnVtYmVycyB0aWVkIHRvIHRoZSBrZXk8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIxMSIgeDI9IjE1MCIgeTI9IjIxMSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNzcuMTMzNCIgeT0iMjM1IiB3aWR0aD0iNDA1LjczMyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gUmV0dXJucyB3aXRoIHRoZSBjYWxjdWxhdGVkIGtleSBhbmQgdGhlPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5iYWRnZSBjb3B5PC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIzMDciIHgyPSI0MTAiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTQ2IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5GbGlwcGVyIFplcm88L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5Eb29yIHJlYWRlcjwvdGV4dD4KPC9zdmc+Cg==)

1. Read the badge with **NFC**, then **Read**, and save it.
2. Open the saved badge and choose **Extract MF Keys**.
3. Hold the Flipper near the reader several times, until it has collected 10 responses.
4. Calculate the keys with **Mfkey32** in the phone app, or with the MFKey app on the Flipper, which takes a few minutes.
5. Read the badge again. With the new keys, more sectors open.

No access to the reader? On some cards the card-only attack also works: after **Read**, choose **More** and **Crack nonces in MFKey32**. For a physical copy you need a **magic card**, a special card whose serial number can be changed, written with the NFC Magic app.

**Where it stops.** Badges with modern encryption, such as well-configured MIFARE DESFire, can't be cracked this way. From a credit card the Flipper reads some data, but it can't create a card that pays.

### Gates and remotes: Sub-GHz

First question: is the code fixed or does it change? With a fixed code, copying works. With a **rolling code**, which changes with every press, it doesn't.

1. Open **Sub-GHz**, then **Frequency Analyzer**, and press and hold the remote button near the Flipper to read the frequency.
2. Go back, choose **Read**, and press the remote again.
3. Check the protocol. If the menu lets you save it, it's static: **Save**, then **Send** in front of the gate.
4. If the protocol is unknown, use **Read RAW**, which records the signal as it is, like a tape recorder.

In Europe the Flipper only transmits between `433.05 - 434.79` MHz and `868.15 - 868.55` MHz. If `Transmission is blocked` shows up, it's not a fault: that frequency is banned in Europe.

> Don't record your car remote with Read RAW. The remote can lose sync and stop working. The official documentation explains how to fix it, and sometimes you have to go to the dealer.

### BadUSB: the Flipper that types on your computer by itself

Connected via USB, the Flipper shows up as a keyboard. Computers trust keyboards, so they accept everything it types. The commands live in a text file written in **DuckyScript**. This one is harmless and shows the problem to a client:

```text
REM Harmless test: opens Notepad and writes a line
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r` presses Windows and R together, `DELAY` pauses for a number of milliseconds, `STRINGLN` types and presses Enter. In an authorized test, the next step is to collect evidence, for example the user and their rights:

```text
REM Saves on the PC who the user is and what rights they have
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. Save the file as `.txt` and copy it to the `badusb` folder on the microSD card with qFlipper.
2. Close qFlipper, otherwise the port is busy.
3. On the Flipper, open **Bad USB**, choose the file and, with the left button, set the keyboard layout of the target computer. With the wrong layout, the symbols come out wrong.
4. Plug in the cable and press **Run**.

It only works with the screen unlocked, and anyone standing there sees the windows open. It's a technique close to a hardware keylogger: defense starts with controlling who can touch the computer.

### Flipper Zero Wi-Fi with an ESP32 board and Marauder

The Flipper **doesn't have Wi-Fi**. You need an external board with an ESP32 chip, connected to the pins on top, and the **Marauder** firmware. On your own network you can see access points, pick one, and test whether it holds up under a forced disconnection:

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall` scans for networks, `list -a` lists them with a number, `select -a 0` picks the first one. `attack -t deauth` disconnects devices and disrupts anyone using that network, so never do it on other people's networks. To attack the password, it's better to use a computer with [Kali Linux](/en/articles/kali-linux/) and a suitable Wi-Fi adapter.

### Can the Flipper Zero act as a jammer?

A **jammer** drowns out communications with noise. The official firmware doesn't have this feature. Third-party modules and apps exist, but jamming Bluetooth, alarms or phones is banned, even as a joke. If you have a wireless alarm, choose a model that flags radio interference on its own.

### Controlling the Flipper from your computer

There's also a command line. The easiest way is the `lab.flipper.net` site with Chrome, under CLI. On Linux:

```bash
# Finds the Flipper among the serial ports
ls /dev/serial/by-id/

# Connects
screen /dev/ttyACM0
```

Type `help` for the list of commands. The pins can also talk to an electronic board: the next step is JTAG, the debug port on chips.

## Flipper Zero firmware: official, Momentum, Unleashed or RogueMaster

The **firmware** is the Flipper's operating system. To start, stick with the official one. The others are all based on it and add features:

| Firmware | What it adds | For whom |
| --- | --- | --- |
| Official | Stability and the radio limits of your country | Beginners and people who work for clients |
| Momentum | Looks and menus you can customize, many apps. Continues the old Xtreme | People who use it every day |
| Unleashed | Regional blocks removed, more protocols, saving many rolling codes | People who know which frequencies they can use |
| RogueMaster | The largest collection of apps and animations | People who want to try everything |

Unleashed warns that widening the frequencies can damage the hardware. To go back, connect the Flipper to qFlipper and reinstall the official version: the data on the microSD card stays.

### Flipper Zero apps and ready-made files

Apps install from the catalog inside the Flipper Mobile App, or from `lab.flipper.net` with the Flipper connected. Infrared remotes, BadUSB scripts and animations are collected in public projects on GitHub. Before running a script someone else wrote, open it and read it: it's a text file, and it types whatever is in it on your computer.

### Flipper Zero accessories and modules: which ones you really need

Only the microSD card is essential. Everything else is worth adding once you have a specific reason. Modules plug into the pins on top, called GPIO:

| Accessory | What it's for | Get it if |
| --- | --- | --- |
| Official Wi-Fi Developer Board | Has an ESP32-S2 chip. Built to analyze and reprogram circuit boards over Wi-Fi or USB | You write code, or you want to try Marauder on your own network |
| Video Game Module | Puts the screen on a TV and adds a motion sensor | You want to play or show the screen in a classroom |
| T5577 cards and magic cards | Physical copies of badges | You need to prove to a client that the badge can be copied |
| Silicone case | Protects against bumps | You carry it in your pocket |

## What it can't do

- **Opening modern cars.** Rolling codes make copying an already-used signal pointless.
- **Cloning credit cards** that work in stores.
- **Getting into a smartphone.** Rapid-fire Bluetooth notifications are annoying, but they don't unlock the phone, and iOS and Android have mostly blocked them.
- **Finding a Wi-Fi password on its own.**
- **Opening any door.** It depends on the badge, and with modern encryption it stops.

## How to protect yourself from the Flipper Zero

The Flipper doesn't create the problems: it shows the ones already there. Start with what you actually use:

| What you use | The risk | What to do |
| --- | --- | --- |
| 125 kHz badge | Copied in seconds | Replace it; there's no way to fix it |
| MIFARE Classic | The keys can be recovered | Switch to badges with modern encryption and your own keys, not factory ones |
| Reader that only checks the badge number | Copying the number is enough | Turn on encrypted verification on the reader: it's not enough that the badge supports it |
| Gate with a fixed code | It gets recorded and replayed | Receiver and remotes with rolling codes |
| Computer with open USB ports | Commands typed by a fake keyboard | Lock the screen when you step away and allow only known peripherals |

At work, add a low-cost check: search the access logs for the same badge used in two places too far apart, or at odd hours. That's the typical sign of a copy.

## Frequently asked questions about the Flipper Zero

### Can the Flipper Zero open a gate?

Yes, if the remote uses a fixed code and the frequency is allowed. With a rolling code, simple copying doesn't work.

### Can the Flipper Zero copy a credit card?

No. It reads some data exposed by contactless payment, but a copy can't pay.

### Is the Flipper Zero worth buying?

Yes, if you want to learn how badges, remotes and radio signals work with a single device, or if you do physical security testing. No, if you hope to open any door or mainly care about Wi-Fi: after a week it ends up in a drawer.

### Can you fly with a Flipper Zero?

Usually yes: it goes in carry-on luggage because it has a lithium battery. The TSA has no rule that mentions it. Staff decide case by case, however: in September 2023 a passenger at Gatwick Airport had it taken away and handed over to the police. Travel with the device switched off, and check that it's allowed in the country you're arriving in.

### Can a Flipper Zero be traced?

On its own, it doesn't reveal who you are: it has no SIM card, and a copied signal doesn't carry your name. The traces are in everything around it: the access log records the badge and the time, cameras show who was there, and a radio transmission can be located while it's happening.

### Do I need programming skills?

Not for reading badges, remotes and infrared signals. Some practice helps for BadUSB, the command line and external boards.

### What is the best firmware for the Flipper Zero?

The official one to start, and Momentum if you want more apps and customization.

### Which micro SD card for Flipper Zero?

A standard branded card, class 10. Buy it separately, since it's not in the box.

## Sources

- [Recovering MIFARE Classic keys - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Writing data to T5577 cards - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Reading signals and RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
