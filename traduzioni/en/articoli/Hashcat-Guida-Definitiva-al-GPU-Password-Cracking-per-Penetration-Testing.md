---
title: "Hashcat: how to use it to crack hashes, with examples"
description: "Use Hashcat on Kali and Windows: hash types, wordlists, rules and masks, with examples for NTLM, Kerberos, Wi-Fi, ZIP and Office. Real tests and defense."
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
slug: hashcat
keyword: hashcat
ai_label: translated
---
What is Hashcat? It is a password cracker that recovers a password from its hash: it computes the fingerprint of millions of candidate passwords and compares it with the one you captured, until it finds the right one. It doesn't reverse the hash (the hash is the irreversible fingerprint a password is stored as): it guesses by trying. It runs on Linux, Windows and macOS, with a graphics card or with the CPU alone, and it's the tool you use in an authorized test to turn a hash taken from a database, from Windows or from Wi-Fi into a plain-text password. First you need the hash to crack and a wordlist such as rockyou.

## How do I install Hashcat and check my graphics card?

On Kali, Debian and Ubuntu, install it from the packages. On Windows, download the binary archive from the official page, extract it, and run `hashcat.exe` from Command Prompt inside that folder. On Apple computers, nothing else is needed.

```bash
# Install on Kali, Debian and Ubuntu
sudo apt install hashcat
```

For speed you need the right driver for your card: NVIDIA needs the NVIDIA driver and the CUDA Toolkit; AMD needs ROCm on Linux, and Adrenalin Edition and the HIP SDK on Windows; Intel needs the Compute Runtime; with the CPU alone, use Intel CPU Runtime or PoCL. Without the driver, Hashcat runs only on the processor, much more slowly.

```bash
# Version and recognized cards
hashcat --version
hashcat -I
```

`hashcat -I` lists the graphics cards Hashcat can see. If your GPU shows up, you're ready. If it returns `No devices found`, the driver is missing: reinstall it and restart. The current version is 8.1.0, released on November 30, 2026.

```bash
# Speed for a single hash type, here NTLM
hashcat -b -m 1000
```

The benchmark (`-b`) measures how many hashes per second your card tries for one specific type. It's the best case: in practice, speed depends on the number of hashes and the type of attack. If the card overheats it slows down; at 90 degrees, Hashcat stops on its own.

## Hashcat attack modes and command examples: -m and -a

Every Hashcat command follows the same order: with `-m` you choose the hash type, with `-a` the attack type, then you point to the file with the hashes and, last, the wordlist or the mask. A wrong `-m` is the most common mistake: Hashcat either won't load the hash or never finds the password.

- `-a 0` dictionary: tries a wordlist, one word at a time
- `-a 1` combination: combines the words of two lists
- `-a 3` mask or brute force: tries every combination of a pattern
- `-a 6` wordlist plus mask: appends characters to the end of each word
- `-a 7` mask plus wordlist: adds characters in front

Some useful options: `--show` shows the passwords already found, `--left` the hashes still to crack, `-o` saves the result to a file, `-O` uses optimized kernels (faster, but limited to short passwords), `-w` sets how hard the card works. `--session` names the job, so you can stop it and resume it later.

```bash
# Long job with a name, then resumed
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

Press `q` to stop and save the state, then `--restore` resumes exactly where it left off: useful in long campaigns.

## Hashcat modes: the most common hash types for -m

There's no sure way to recognize a hash by looking at it: the type depends on where it comes from. An MD5 and an NTLM are both 32 hexadecimal characters and look alike. This Hashcat cheat sheet lists the types you meet most often in a test, with their `-m` number.

| Type | -m | Where you find it |
| --- | --- | --- |
| MD5 | 0 | Old web databases |
| SHA1 | 100 | Git, older systems |
| SHA2-256 | 1400 | Downloaded files, web apps |
| NTLM | 1000 | Windows, Active Directory |
| NetNTLMv2 | 5600 | Network captures, Responder |
| sha512crypt ($6$) | 1800 | Linux shadow files |
| yescrypt ($y$) | 36100 | Shadow files on recent Debian, Ubuntu and Kali, from Hashcat 8 |
| bcrypt ($2) | 3200 | Recent web apps |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPA and WPA2 | 22000 | Wi-Fi handshakes |
| 7-Zip | 11600 | 7z archives |
| Office 2013 | 9600 | Protected documents |
| ZIP (WinZip AES) | 13600 | Protected zip archives |
| PDF 1.4-1.6 | 10500 | PDFs with a password |
| KeePass | 13400 | Password vault |
| DCC2 | 2100 | Domain credentials cached in Windows |

If you pick the wrong type, Hashcat returns `Token length exception` or `No hashes loaded`. An NTLM hash, for example, must be 32 hexadecimal characters with no spaces and no prefixes in front.

> Our test with Hashcat 6.2.6: on a 32-character hash, the command `hashcat --identify hash.txt` listed 11 possible types, including MD4, MD5 and NTLM. `--identify` narrows it down, but you make the final choice knowing where the hash comes from.

## Hashcat wordlist attack: the first thing to try

The Hashcat wordlist attack (`-a 0`) tries each word in a list. It's fast and catches weak or reused passwords, so always start here, before brute force. The classic list is rockyou: 14.3 million real passwords leaked in the past.

```bash
# On Kali rockyou is compressed: extract it once
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# Look up the password for an MD5 hash with rockyou
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

When it finds one, Hashcat marks the hash as cracked and shows the hash followed by the password after a colon. If it runs through the list without finding everything, you need a bigger list, a mask or rules. Besides rockyou, the SecLists and CrackStation collections are worth a look.

In our test (Hashcat 6.2.6, CPU only), with a list of eight words, the word `password` fell right away. The others needed rules and hybrids, shown below. If you prefer the CPU or need a rare format, there's the classic alternative John the Ripper, which detects the format on its own.

```bash
# Passwords already found and hashes still open
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcat remembers the passwords already found in a file called potfile. If you run the same command again, it skips the hashes already known, and you can review them with `--show`.

## Hashcat rules: from one word to dozens of variants

A rule transforms every word in the list on the fly: `password` becomes `Password`, `PASSWORD`, `password123`, `Password!`. That covers the variants people actually build, without making the list longer. It's the right step when the plain wordlist fails.

- `c` forces an initial capital, `u` converts everything to uppercase
- `$1` adds a 1 at the end of the word, `^1` puts it at the start
- `r` writes the word backwards, `d` duplicates it, `:` leaves it unchanged

```bash
# Wordlist plus ready-made rules
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

Ready-made rules are in `/usr/share/hashcat/rules`. The short collection is now called `best66.rule`; in 6.2.6 it was `best64.rule`. A small rule set multiplies the list a few dozen times over; large sets (`dive.rule`) multiply it by thousands, but they slow things down.

```bash
# A rule of your own: initial capital, year and exclamation mark
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# See what a rule produces, without attacking anything
hashcat --stdout -r year.rule words.txt
```

`--stdout` prints the transformed words instead of attacking: useful to check that a rule does what you expect before you run it for real.

> In our test, with the best64 rule of 77 transformations, `admin123` fell; with a custom rule (initial capital, year and `!`), `Summer2026!` and `Juventus1` fell. Five passwords out of six with just eight starting words. The sixth, `k9$Tz!q7Lw2`, a random 11-character password, survived: no list and no rule produces it.

## Hashcat mask attack and brute force

The Hashcat mask attack (`-a 3`) tries every combination of a pattern you define. Each position takes a character set: `?l` lowercase, `?u` uppercase, `?d` digits, `?s` symbols, `?a` everything, `?h` hexadecimal digits. A plain letter you type stays fixed.

```bash
# One capital, five lowercase letters and two digits
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

Describing the pattern well cuts the time enormously. The official example on the password `Julia1984`: pure brute force on 9 characters of uppercase, lowercase and digits means 62 to the power of 9 combinations, more than 4 years at 100 million per second. With the right mask (one letter, four lowercase, four digits), it drops to 40 minutes.

```bash
# 6 to 8 characters, lowercase letters and digits
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

With `-1` you define your own group (here lowercase plus digits) and call it with `?1`. `--increment` tries short lengths first and then extends: useful when you don't know how many characters the password has. The more characters and symbols you add, the faster the cracking time grows: a long random password stays out of reach.

## Hybrid attacks: a word plus numbers

Many corporate passwords are a common word plus a few digits or a symbol at the end, to satisfy the password policy. The hybrid attack combines a list and a mask: `-a 6` adds characters after the word, `-a 7` before.

```bash
# Each word in the list followed by two digits
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

This command takes each word and appends every pair of digits to it, from `00` to `99`. With `-a 7` and `?s?d` in front, you get a symbol and a digit before the word instead. In our test, the hybrid `-a 6` with two digits caught `azienda26`, which no list contained.

## Cracking Windows NTLM and NetNTLMv2 hashes with Hashcat

In an Active Directory test you meet two hashes with similar names that are different things. NTLM (`-m 1000`) is the static fingerprint of the password in Windows, very fast to try. NetNTLMv2 (`-m 5600`) is a challenge-response (an authentication back-and-forth that changes every time), slower to crack.

```bash
# NTLM hash with a wordlist
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# NetNTLMv2 hash captured on the network
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

The difference matters afterward too: with an NTLM hash you can get in without even finding the password (Pass-the-Hash, that is, reusing the hash as if it were the password). With NetNTLMv2 you can't: you either crack it or relay it. You capture NetNTLMv2 hashes on the network with Responder, which collects NTLM hashes on Linux, and you'll find the full technique on the page about NTLM, Pass-the-Hash and relay in Active Directory.

## Kerberos hashes: Kerberoasting and AS-REP Roasting

Two attacks on Active Directory give you Kerberos hashes to crack offline. Kerberoasting requests service tickets and produces `-m 13100` hashes (RC4). AS-REP Roasting targets users without pre-authentication and produces `-m 18200` hashes. You extract them with [Impacket, the Python toolkit for SMB, Kerberos and AD](https://github.com/fortra/impacket).

![Kerberoasting, from the ticket to the password](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwgRG9tYWluIGNvbnRyb2xsZXIgfCBIYXNoY2F0JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNlcnZpY2UgdGlja2V0IHJlcXVlc3QmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVGlja2V0IGVuY3J5cHRlZCB3aXRoIHRoZSBzZXJ2aWNlIGFjY291bnQgcGFzc3dvcmQmcXVvdDssICZxdW90OzEgJmd0OyAzIHwgSGFzaCBpbiB0Z3MudHh0JnF1b3Q7LCAmcXVvdDszICZndDsgMSB8IFBhc3N3b3JkIGZvdW5kLCB3aXRoIG5vIGZ1cnRoZXIgY29udGFjdCB3aXRoIHRoZSBuZXR3b3JrJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ2NCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2NC44NDAxIiB5PSIxMTQiIHdpZHRoPSIyNTEuNjUzIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gU2VydmljZSB0aWNrZXQgcmVxdWVzdDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTAuNzgwMyIgeT0iMTg3IiB3aWR0aD0iMjc5Ljc3MyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFRpY2tldCBlbmNyeXB0ZWQgd2l0aCB0aGU8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5zZXJ2aWNlIGFjY291bnQgcGFzc3dvcmQ8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjEwNS4zMzMiIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE5MS45MjMiIHk9IjI4MyIgd2lkdGg9IjE3Ni4xNTQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIEhhc2ggaW4gdGdzLnR4dDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjMzMiIgeDI9IjQ1NC42NjciIHkyPSIzMzIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQ5LjM5OSIgeT0iMzU2IiB3aWR0aD0iNDYxLjIwMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM3OCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gUGFzc3dvcmQgZm91bmQsIHdpdGggbm8gZnVydGhlciBjb250YWN0IHdpdGg8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnRoZSBuZXR3b3JrPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDI4IiB4Mj0iMTA1LjMzMyIgeTI9IjQyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkthbGk8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkRvbWFpbjwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPmNvbnRyb2xsZXI8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+SGFzaGNhdDwvdGV4dD4KPC9zdmc+Cg==)

```bash
# Kerberoasting: service tickets, then the password search
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting: users without pre-authentication
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

Watch the encryption type. If the domain has disabled RC4 and uses AES, the `-m` changes: for TGS-REP AES256 it's `19700`, for AS-REP AES256 it's `32200`, from Hashcat 7. Always check the hash prefix (`$krb5tgs` or `$krb5asrep`) and the etype before you run it, or Hashcat will never find a match. The full procedures are in the pages on Kerberoasting (from SPN to Domain Admin) and on AS-REP Roasting without credentials.

## Linux hashes and Wi-Fi handshakes

Linux hashes come from the shadow file and have the username in front: `--username` skips it. The sha512crypt type (starting with `$6$`) is `-m 1800`, slow by design. On recent systems the hash starts with `$y$`: that's yescrypt, even slower, and it requires Hashcat 8 with `-m 36100`.

```bash
# Hash from the shadow file, with the username in front
hashcat -m 1800 --username shadow.txt rockyou.txt
```

For Wi-Fi, WPA and WPA2 use type `-m 22000`. The capture must first be converted into a hash with `hcxpcapngtool`, from the hcxtools package. A WPA password runs from 8 to 63 characters, so pure brute force is rarely practical: targeted wordlists are what count.

```bash
# From the capture to the hash, then the password search
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## Cracking ZIP, PDF, Office and KeePass files

You can't pass a protected file straight to Hashcat: first you extract its hash, then you look for the password. The tools that extract it come with John the Ripper, already included on Kali.

```bash
# Extract the hash from the protected file
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Office 2013 document, with the file name in front of the hash
hashcat -m 9600 --username office.txt rockyou.txt
```

The result starts with the file name and a colon: `--username` skips that part. The `-m` number changes with the format version, so compare the start of the hash with the official examples. In old ZIPs the format is PKZIP (`-m 17200` and related); in AES ones it's `-m 13600`.

## Using the cracked passwords: password spray

Once cracked, passwords feed the next step: trying them on domain accounts (password spray). Extract the passwords from the potfile and reuse them against services.

```bash
# Extract only the passwords from the cracked hashes
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

Accounts lock out after a few failures: try **one password at a time** on all users, then wait before the next one. NetExec does this with one command:

```bash
# A cracked password, tried once on every user
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

Where `[+]` appears, the pair is valid; if `Pwn3d!` sits next to it, the user is also an administrator on that machine. To open the shared folders with the account you found, use Smbclient. You need written authorization: trying passwords on someone else's accounts is a crime.

## Hashcat errors: Token length exception and the others

Some Hashcat messages tell you where you are, not that something is broken. Read them like this:

- `Exhausted`: all combinations have been tried without finding everything. Change the list, mask or rules.
- `Approaching final keyspace`: only a few words remain and speed drops. That's normal, you're near the end.
- `No hashes loaded` or `Token length exception`: the `-m` is wrong, or the hash is cut off or has extra spaces and prefixes.
- `Separator unmatched`: the character that separates the parts of the hash is missing or wrong, usually the colon between hash and salt. Compare the line with the official examples.
- `Temperature abort trigger`: the card hit 90 degrees and stopped. Lower the load with `-w 2`.

And there's the basic limit: Hashcat guesses, it doesn't reverse. A long, truly random password, outside every list and every reasonable pattern, doesn't fall. In our test, `k9$Tz!q7Lw2` held up against lists, rules and hybrids. That's also the starting point for defense.

## How to defend against cracking

Hashcat runs on the attacker's computer, so the password search leaves no trace in network logs. Defense has to act earlier, at the moment the hash is stolen, and make that hash hard to crack.

If you run a website, never store passwords with MD5 or SHA-256: a graphics card tries far too many per second. OWASP, the leading web security project, recommends slow functions built for this, first Argon2id, then scrypt, bcrypt or PBKDF2. Every user should also have a salt (a random value added to the password), so two identical passwords don't produce the same hash. Raise the cost factor now and then: attackers' cards keep getting faster.

On a Windows domain, protect the targets covered on this page first. Service accounts need very long passwords, preferably managed by Windows (gMSA, accounts that change their own passwords). Turn off RC4 and keep only AES. Check that no user has Kerberos pre-authentication disabled, and ban the most common passwords. Hash theft, though, leaves a trace: on the domain controller, event 4769 with encryption type `0x17` indicates a ticket requested in RC4, the typical sign of Kerberoasting.

The rule that sums it all up: defense doesn't make cracking impossible, it makes it so slow that it isn't worth the effort. You need a long, unique password together with a slow storage function. In our test the hashes were NTLM, fast to try: only the random password held out.

## Frequently asked questions

### Hashcat vs John the Ripper: which should you use?

It depends on your hardware. With a graphics card and common hashes, Hashcat is built for the job. Use John the Ripper when you work with the CPU alone, have a rare format, or need to extract the hash from a file. Many people use both: John extracts, Hashcat cracks.

### Is Hashcat legal?

The program is free, and you can install it. Using it on your own passwords, in a lab or in a test with written authorization is fine. In the United States, accessing a system without permission is a crime under the Computer Fraud and Abuse Act. Cracking hashes taken from someone else is not allowed.

### Is there an online, Android or GUI version of Hashcat?

The official project is a command-line program for computers. Avoid sites that promise to crack hashes: you'd be handing a real password, maybe a client's, to strangers. Phones lack the power and drivers, so run it on a computer.

### Does Hashcat work without a graphics card?

Yes, with the CPU alone using Intel CPU Runtime or PoCL, but it's much slower. Our test was run exactly that way, on CPU: it works for a few hashes and weak passwords, while for serious campaigns the GPU makes the difference.

### How do I know what type of hash I have?

You can't tell for sure just by looking: MD5 and NTLM have the same format. `hashcat --identify` lists the possible types, but you make the choice knowing where the hash comes from (a database dump, Windows, a Wi-Fi capture).

### Can I download Hashcat for Windows?

Yes. From the official page, download the binary archive, extract it, and run `hashcat.exe` from Command Prompt inside that folder. For full speed on Windows you also need your card's drivers (NVIDIA CUDA or AMD HIP SDK).

### How long does it take to crack a random 8-character password?

It depends on the hash type. With all 95 keyboard characters, the combinations are 95 to the power of 8, about 6.6 quadrillion. At 100 billion attempts per second, a speed several graphics cards can reach against a fast hash like NTLM, about 18 hours is enough. On bcrypt, slow by design, the same search becomes impractical. Measure your speed with `hashcat -b -m 1000` and do the math.

## Sources

- [Hashcat: official page](https://hashcat.net/hashcat/)
- [Hashcat: options and hash types](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: mask attack](https://hashcat.net/wiki/doku.php?id=mask_attack)
