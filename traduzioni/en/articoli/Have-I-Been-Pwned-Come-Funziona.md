---
title: "Have I Been Pwned: Is It Safe? How It Works and What to Do"
description: Have I Been Pwned tells you if your email was caught in a data breach. Learn how to spot the real site, read results, and what to do if you're on the list.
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
**Have I Been Pwned** is a free site that tells you whether your email address shows up in a data breach that has already been made public. Open `haveibeenpwned.com`, type in your address, and read the list of breached services: you don't need to sign up, and nobody asks for your email password. Here you'll find how to read the result, what to do if you're on the list, and how the same archive is used in a penetration test.

## What is Have I Been Pwned?

It's a breach archive created in 2013 by Australian security expert Troy Hunt, who still runs it. When a site gets hacked and its data ends up circulating, Have I Been Pwned (often written HIBP) records which email addresses were in it. As of January 1, 2027, it counted **1,068 breaches** and over **18 billion** email addresses. The same person can show up many times.

The name means “have I been hacked?” Pwned comes from gamer slang: it's *owned*, meaning beaten or taken over, spelled with a typo that became famous. You say it like *owned* with a p in front, roughly “poned.”

## Is Have I Been Pwned safe?

Yes, if you're on the real site. You type in an email address, which isn't a secret, and the site replies with the names of the breaches. It doesn't show stolen passwords, and it doesn't send them to you.

Two things to know before you use it:

- Anyone can search for your address. That's why sensitive breaches, like dating sites, don't appear in public search: only someone who proves they own that inbox can see them.
- You can remove yourself from public search on the **Opt-out** page, by confirming your email.

The site itself doesn't appear to have been breached. In March 2025, though, Troy Hunt himself fell for a phishing attack: someone got hold of the list of about 16,000 subscribers to his blog newsletter. He told the story [the same day](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/) and loaded those addresses into his archive. The lesson: it can happen to anyone.

### How to recognize the real site

The address is `https://haveibeenpwned.com`, ending in `.com`. In 2022 ESET described a copy with the same name but a different ending, which also asked for your password to steal it. The rule is simple: the email search **never** asks for your mailbox password. Type the address in yourself, and be wary of links that arrive by email.

## How to check your email on Have I Been Pwned

1. Open `haveibeenpwned.com` in your browser.
2. Enter your email and press the search button.
3. Read the list: for each breach you'll see the service name, the date, and the types of data that leaked.
4. Repeat with all your addresses, including old ones.
5. Turn on **Notify me**: you'll get an alert if the address shows up in a future breach.

### How to read the result

| What you see | What it means | What to do |
| --- | --- | --- |
| No breaches | You're not in any breach the site knows about | Keep alerts on: this is not a guarantee |
| Breach | A service was hacked and your email was in it | Change the password on that service |
| Compromised data | The types of data leaked: passwords, phone number, address | Decide based on these |
| Stealer logs | Your email was in data stolen by malware on a computer | Check and clean the computer, then change everything |
| Unverified | The data looks partly real, but the source isn't proven | Be cautious, don't panic |
| Paste | The address was in text posted online | It may not be a breach |
| Spam list | The address was in a list used for spam | Expect more scam emails |

### “Oh no, pwned”: did someone hack me?

Not necessarily. It means a **service** where you had an account lost its data, not that someone got into your email. You're at risk if you reused the same password somewhere else. Attackers automatically try email and password pairs on many sites: it's called credential stuffing.

The exception is *stealer logs*. In that case the data comes from an infostealer, malware that copies passwords and cookies from a person's computer. If the address is yours, the infected device may be yours too.

### Can you search by phone number?

Not on the site anymore. Phone number and username search was removed in May 2025, with version 2.0. It only covered two cases: numbers leaked from Facebook in 2021 and Snapchat usernames. It remains in the APIs (the interfaces programs use), but Troy Hunt warns not to expect new data of that kind. The phone number format there is the country code followed by the number, without the leading zero.

If you're worried about your number, look for **Phone numbers** among the data leaked in breaches of your email.

## What to do if you've been “pwned”

Start from the types of data that leaked, not from the number of breaches:

1. **Password**: change it on that service and everywhere you reused it. Start with your email, since it's what resets all the others.
2. **Email**: expect phishing that mentions that service. Don't click: go to the site on your own.
3. **Phone**: watch out for texts and calls from fake bank staff.
4. **Documents or Social Security number**: freeze your credit for free (credit freeze) with Equifax, Experian, and TransUnion, so nobody can open loans in your name.
5. **Payment card**: call your bank and have it replaced.

Then turn on two-step verification, starting with your email, and use a [password manager](/en/articles/password-manager/). Having a different password for each site turns a breach into a nuisance. The guide on data breaches covers your rights and what the company that lost the data has to do.

> If you get an extortion email with one of your old passwords, it almost always comes from one of these breaches. It doesn't prove anyone is spying on you. Don't pay.

### Can you delete your email from breaches?

From the Have I Been Pwned archive, yes, with the opt-out. From the files circulating among criminals, no: no service can pull them back. Anyone who promises to “delete you from the dark web” for a fee is selling something they can't do.

## Have I Been Pwned password check: testing a password without revealing it

The **Passwords** page tells you how many times a password has appeared in breaches. Typing a password into a website sounds like a terrible idea, but here the site never receives it. Your browser calculates its fingerprint (SHA-1 hash) and sends only the first **5 characters**. The server replies with all the fingerprints that start that way, and the comparison happens on your computer. The method is called *k-anonymity*.

![How to check a password without sending it](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4NyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtZb3UgfCBZb3VyIGJyb3dzZXIgfCBQd25lZCBQYXNzd29yZHMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgVHlwZSB0aGUgcGFzc3dvcmQmcXVvdDssICZxdW90OzIgJmd0OyAzIHwgT25seSB0aGUgZmlyc3QgNSBjaGFyYWN0ZXJzIG9mIHRoZSBoYXNoJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IEFsbCB0aGUgaGFzaGVzIHRoYXQgc3RhcnQgd2l0aCB0aG9zZSBjaGFyYWN0ZXJzJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IENvbXBhcmlzb24gZG9uZSBsb2NhbGx5LCBoZXJlJiN4Mjc7cyB0aGUgcmVzdWx0JnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ4NyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ3NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NzUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI3OC44OTk5IiB5PSIxMTQiIHdpZHRoPSIyMjMuNTM0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gVHlwZSB0aGUgcGFzc3dvcmQ8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxMi44ODMiIHk9IjE4NyIgd2lkdGg9IjMxMi45IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gT25seSB0aGUgZmlyc3QgNSBjaGFyYWN0ZXJzIG9mPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+dGhlIGhhc2g8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI1OSIgeDI9IjQ1NC42NjciIHkyPSIyNTkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNS4wMDIiIHk9IjI4MyIgd2lkdGg9IjMwOC42NjMiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBbGwgdGhlIGhhc2hlcyB0aGF0IHN0YXJ0IHdpdGg8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj50aG9zZSBjaGFyYWN0ZXJzPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzU1IiB4Mj0iMjg0IiB5Mj0iMzU1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1MS4xNjU1IiB5PSIzNzkiIHdpZHRoPSIyNzkuMDAyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQwMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gQ29tcGFyaXNvbiBkb25lIGxvY2FsbHksPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+aGVyZSdzIHRoZSByZXN1bHQ8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1MSIgeDI9IjEwNS4zMzMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Zb3U8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPllvdXI8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5icm93c2VyPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHduZWQ8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UGFzc3dvcmRzPC90ZXh0Pgo8L3N2Zz4K)

You can do it from the terminal too, without an account or a key. This script asks for the password without showing it:

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# SHA-1 hash in uppercase, calculated on your computer
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# Only the 5-character prefix is sent
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

With the password `Password1`, on January 1, 2027, it returned this:

```text
Password:
Found in breaches: 3462096
```

The `Add-Padding: true` header adds fake lines with a count of 0: someone watching the network can't guess the prefix from the length of the response.

### The most stolen passwords

Here's how many times some passwords appeared in breaches on January 1, 2027. These are the first ones attackers try, so never use them:

| Password | Times in breaches |
| --- | --- |
| `123456` | over 210 million |
| `12345678` | over 70 million |
| `password` | over 52 million |
| `qwerty` | over 30 million |
| `iloveyou` | 7 million |
| `dragon` | 4.4 million |

A **zero** doesn't mean a strong password. It just means it hasn't leaked yet: names, years, and cities still get guessed with the rules in [Hashcat](/en/articles/hashcat/).

## Have I Been Pwned in a penetration test

Public breaches are among the first things an attacker checks about a company. In an authorized test, the same archive helps with three things: understanding which addresses are exposed, choosing the most promising usernames, and measuring how many internal passwords are already known.

> Searches on other people's addresses should only be done if they're in the written scope of the engagement. Email addresses are personal data even when they're public.

### Searching breaches tied to a company

The breach list is public and doesn't need a key:

```bash
# Download the full list of breaches
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# UK sites breached: date, domain, account
jq -r '.[] | select(.Domain | endswith(".co.uk")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort | tail -5
# The last five breaches added
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# Only archives coming from infostealers
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

The second command, on January 1, 2027, returned these sites with domain `.co.uk`, the last 5 by date:

```text
2022-04-30	fanpass.co.uk	112251
2023-01-14	planet-ice.co.uk	240488
2023-07-09	rightdev.co.uk	65376
2024-03-23	ecb.co.uk	43299
2024-07-01	centraltickets.co.uk	722860
```

The archive only collects breaches that reached Troy Hunt. A company not showing up doesn't prove it's never been breached.

### Searching an address with the API

Email search through the API is paid: you need a key, starting at $4.39 a month with annual billing, for 10 requests per minute. To test your scripts there's a test key, with fake addresses:

```bash
# Official test key: only works with test addresses
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| Code | Meaning |
| --- | --- |
| 200 | Found: the response lists the breaches |
| 401 | Key missing or invalid |
| 403 | The `user-agent` header is missing |
| 404 | No public results |
| 429 | Too many requests: wait the seconds given in `Retry-After` |

Getting `404` doesn't prove the address is clean: sensitive breaches stay hidden.

In practice you collect addresses with theHarvester, check the breaches, and prioritize anyone who appears in *stealer logs*. Have I Been Pwned doesn't hand out passwords, though. The list does tell you whom it makes sense to target with a slow, agreed-upon password spraying attempt, or with a phishing simulation.

### Checking your company's whole domain

If you manage a domain, you can see all the company addresses involved. Log in to the dashboard, add the domain, and prove you own it with a DNS record, a file on the site, a meta tag, or an email sent to an address like `security@`. Up to 10 breached addresses are checked for free.

### Finding known passwords in NTLM hashes

After an authorized dump with secretsdump, you can tell the client how many domain passwords are already out there, without cracking any. Pwned Passwords also accepts NTLM hashes, the ones Windows uses:

```bash
# hashes.txt: lines user:rid:lm:nt::: produced by secretsdump
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

With two lab accounts, the first with the password `password`, the result is:

```text
LAB\alice 52373976
LAB\bob 0
```

Again, only 5 characters leave your machine at a time. For a client it's still better to work offline: the official tool downloads the NTLM ranges to your computer. It requires .NET SDK 10 or later.

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

In the report, write only the numbers, never plaintext passwords: how many accounts, how many admins, how many service accounts. It's the kind of evidence even management understands.

## How to protect a company with this data

- **Block passwords that have already leaked** when they're chosen, using the same API or your identity system's features. The [NIST guidelines](https://pages.nist.gov/800-63-4/sp800-63b.html) ask for exactly this check.
- **Turn on domain alerts**, so you know about a breach before the phishing arrives.
- **Treat a stealer log hit like an infected computer**: isolate the machine, end the sessions, then change the passwords. Changing them on an infected machine just gives them away again.
- **Use [passkeys](/en/articles/passkey/) or hardware keys** for important accounts: a stolen password alone isn't enough anymore.
- **Limit login attempts** and watch for failed logins across many accounts from the same address.

## Alternatives to Have I Been Pwned

| Service | What it adds | Good to know |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | Simple interface and alerts | Uses Have I Been Pwned data |
| Identity Leak Checker (HPI) | Collection run by a German university institute | The site is built for German readers |
| Password check in Chrome, Apple, and Firefox | Checks all the passwords you saved | Only works on passwords saved there |
| Paid services that show passwords | More raw data | Handling stolen data can be a crime: only with authorization and legal advice |

For one person, Have I Been Pwned and your password manager's check are enough. If you want to know what happens to data after a theft, read the guide on the [dark web](/en/articles/dark-web/).

## Frequently asked questions about Have I Been Pwned

### Is Have I Been Pwned free?

Yes, for searching on the site, alerts, password checks, and small domains. You pay for API searches and for domains with many breached addresses.

### Why am I listed in a breach of a site I never signed up for?

It could be a collection of several breaches, a spam list, a service that changed its name, or a company that bought your data. Sometimes someone typed your email by mistake.

### Why am I still listed after changing my password?

Because the list shows the past. The breach stays on record even after you've fixed things, and there's nothing to “tick off.”

### Is there an official app?

You use it from a browser, including on your phone. Don't download apps that copy the name and ask for passwords or payments.

### How often should you check?

Once is enough if you turn on alerts. Without alerts, every three or four months.

## Sources

- [NIST SP 800-63B: Passwords](https://pages.nist.gov/800-63-4/sp800-63b.html)
