---
title: "Deep Web: What It Is, How to Access It, Deep vs Dark Web"
description: "Deep web explained: what it is, how to get in, which search engines to use, and how it differs from the dark web. Plus finding and protecting hidden pages."
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: deep web
ai_label: translated
---
The **deep web** is everything online that Google doesn't show: your email, home banking, medical records, archives with internal search. You use it every day with a normal browser, almost always after logging in. The **dark web** is something else: a small part hidden on purpose, which opens only with programs like Tor. Here you'll find the difference, how to get into the deep web, which search engines to use, and how an ethical hacker finds pages a company thought were invisible.

## What is the deep web?

Any page a search engine never adds to its index is deep web. A search engine works in three steps: it finds a page, reads it, and adds it to its index, the list it draws results from. Skip one of those steps and the page exists, but it never shows up in a search.

It happens for ordinary reasons:

| Why it stays out | Example |
| --- | --- |
| It needs a login | Email, home banking, customer areas, private chats |
| The page only appears after a search | Train timetables, a library catalog |
| It needs a subscription | Paid articles, scientific journals |
| The site asks not to show it | Pages with a `noindex` rule |
| Nobody ever linked to it | A file uploaded and forgotten on the server |

The first four rows are by design. The last one is often a mistake, and it's the one that matters to people doing [OSINT](/en/articles/maltego/) (gathering information from open sources) and penetration testing.

> “Not on Google” doesn't mean “protected”. If a page opens without a login, anyone who knows the address can read it.

## Deep web vs dark web: how they differ

Deep web vs dark web comes down to this: the dark web is a small, deliberately hidden part of the deep web.

| Aspect | Surface web | Deep web | Dark web |
| --- | --- | --- | --- |
| What it is | Pages you find with Google | Pages outside the index | A small part hidden on purpose |
| How you open it | Normal browser | Normal browser, usually with a login | Tor Browser or similar programs |
| Addresses | `.it`, `.com` | `.it`, `.com` | `.onion` |
| Example | An online newspaper | Your email inbox | A forum you can only reach with Tor |
| Is it legal? | Yes | Yes | Entering: yes. Buying drugs or stolen data: no |

Everything on the dark web is off Google, so it belongs to the deep web. The reverse isn't true: your inbox is deep web, and it has nothing to do with the dark web. For the hidden part, see the guide to the [dark web](/en/articles/dark-web/).

### Is the deep web really 90% of the internet?

Nobody knows. The figure travels alongside the iceberg picture, and nearly every estimate goes back to a 2001 study by Michael Bergman, when the web was a very different place. That the unindexed part is much bigger is reasonable. An exact, up-to-date number, though, doesn't exist.

## How to access the deep web

There's no single door: how you get in depends on what you're after.

1. For your own data, open the site and log in: email, bank, online health records.
2. For documents and research, use the specialized search engines in the next section.
3. For a deleted page, look for a copy in the Wayback Machine.
4. For a public archive, go to the site and use its search box: Google sees the box, not every result.

No step here needs special software.

### Do you need a deep web browser?

No. Tor Browser is for `.onion` sites, which means the dark web. It's a version of Firefox that routes traffic through many volunteer computers. Using it to read your email doesn't take you anywhere new.

### How to access the deep web on your phone

The same way: a browser or an app, and a login. App stores have apps with “Deep Web” in the name that promise secret access. They're browsers with a catchy label: before you install one, check who publishes it and what permissions it asks for. For `.onion` sites on Android, there's the official Tor Browser.

### Is there a website that gets you into the deep web?

No, and be wary of anyone selling them. Lists of “deep web links” almost always contain `.onion` addresses, so dark web ones, and many are dead or scam copies of other sites.

## Deep web search engines

These tools look where Google struggles. They're legal, free to use, and open in the browser you already have.

| Tool | What you find |
| --- | --- |
| Wayback Machine | Old versions of sites, even ones that are gone |
| Google Scholar and BASE | Scientific articles and theses |
| PubMed | Medical research |
| WorldCat and Library of Congress | Library catalogs, worldwide and in the United States |
| crt.sh | Site certificates, and so their subdomains |
| [Shodan](/en/articles/shodan/) | Devices and services connected to the internet |
| Ahmia | `.onion` sites, that is, dark web ones |

## How hackers find hidden pages

For an attacker, the interesting deep web is the one created by mistake: backups, old panels, internal documents. In penetration tests this phase is called reconnaissance (gathering information before the attack). In the examples, `example.com` is a placeholder: put in only a domain you own or have written permission to test.

![From a forgotten page to the data](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ0MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhY2tlciB8IFB1YmxpYyBzb3VyY2VzIHwgQ29tcGFueSBzaXRlJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEZpbmRzIG9sZCBhZGRyZXNzZXMgYW5kIHN1YmRvbWFpbnMmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgQSBwYXRoIEdvb2dsZSBkb2VzbiYjeDI3O3Qgc2hvdyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCBPcGVucyB0aGUgcGFnZSB3aXRob3V0IGxvZ2luJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwgVGhlIHNlcnZlciByZXBsaWVzIHdpdGggdGhlIGRhdGEmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDQxIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDI5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQyOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQyOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjU0LjQzOTciIHk9IjExNCIgd2lkdGg9IjI3Mi40NTQiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBGaW5kcyBvbGQgYWRkcmVzc2VzIGFuZDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPnN1YmRvbWFpbnM8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxODYiIHgyPSIyNzYiIHkyPSIxODYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjQxLjM0MjkiIHk9IjIxMCIgd2lkdGg9IjI5OC42NDgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBBIHBhdGggR29vZ2xlIGRvZXNuJ3Qgc2hvdzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjU5IiB4Mj0iMTA1LjMzMyIgeTI9IjI1OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTI2LjQzOSIgeT0iMjgzIiB3aWR0aD0iMzA3LjEyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjMwNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gT3BlbnMgdGhlIHBhZ2Ugd2l0aG91dCBsb2dpbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjMzMiIgeDI9IjQ1NC42NjciIHkyPSIzMzIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjEwNy4zNzIiIHk9IjM1NiIgd2lkdGg9IjM0NS4yNTciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIFRoZSBzZXJ2ZXIgcmVwbGllcyB3aXRoIHRoZSBkYXRhPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDA1IiB4Mj0iMTA1LjMzMyIgeTI9IjQwNSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPkF0dGFja2VyPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QdWJsaWM8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5zb3VyY2VzPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkNvbXBhbnkgc2l0ZTwvdGV4dD4KPC9zdmc+Cg==)

### Google dorks: what the index has already picked up

A dork is a search using operators that narrow the results. It finds files that ended up in the index by mistake.

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

The last line shows subdomains other than the main one. Thousands of ready-made searches are in the [Google Hacking Database](https://www.exploit-db.com/google-hacking-database), curated by OffSec. The documents you find can also reveal more: with FOCA you read usernames and software names left in the metadata (hidden information inside a file).

### robots.txt and sitemap: the list the site publishes itself

The file `robots.txt` tells search engines which folders not to visit. It's public, so sometimes it points straight at exactly what someone wanted to hide.

```bash
# Folders the site asks not to visit
curl -s https://example.com/robots.txt | grep -i disallow
# Addresses listed in the sitemap
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine: yesterday's addresses

A panel removed from the menu may still be running. The archive keeps the addresses seen over the years:

```bash
# All archived addresses of the domain, without duplicates
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# Only files that should usually not be public
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### Certificates: subdomains nobody advertised

Almost every HTTPS certificate ends up in a public log. There you'll find names like `dev`, `vpn` or `staging`.

```bash
# Names found in the domain's certificates
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

To widen the search to other sources, there are Subfinder and Amass.

### JavaScript files: addresses written in the code

Code that runs in the browser often contains the paths to APIs (the interfaces applications use to exchange data).

```bash
# Paths in quotes inside a JavaScript file
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf: trying names one by one

If no source helps, you try a list of common names and see how the server responds.

```bash
# Tries the names in the list and shows only useful responses
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# Same for backup files
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc` picks which codes to show, and `-rate` limits requests per second so you don't overwhelm the server. Filters, subdomains and parameters are in the ffuf guide; the alternative is Gobuster.

### From the page you found to the data

Finding an address is half the job. The serious test is checking whether it's really protected:

| What you find | What you try | If it works |
| --- | --- | --- |
| An internal page | Opening it without a login | Access control is missing |
| `/api/invoices?id=10` | Changing 10 to 11 with a test user of yours | It's an IDOR: you see other people's data |
| A `/.git/` folder | Reading `/.git/HEAD` | The source code can be rebuilt |
| A cloud storage bucket | Listing files without credentials | The bucket (the cloud folder) is public |
| An old panel | Looking for the version and default credentials | An entry point into the network |

```bash
# Response code of each address found: 200 without login deserves attention
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# Exposed Git repository: if it replies with 'ref:', the problem is there
curl -s https://example.com/.git/HEAD
# S3 bucket readable by anyone
aws s3 ls s3://example-bucket --no-sign-request
```

In an authorized test you stop at the minimum proof: one document, no mass copies. For cloud storage there's S3Scanner.

## Lab: hide a page and find it again

It takes five minutes and your own computer. This test site has a “secret” folder mentioned only in `robots.txt`.

```bash
# Creates the test site
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# Start it, reachable only from your own computer
python3 -m http.server 8080 --bind 127.0.0.1
```

From a second terminal, play the attacker:

```bash
# The site itself gives away the folder
curl -s http://127.0.0.1:8080/robots.txt
# The response is 200: the file opens without login
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# A list of four names is enough to find it even without robots.txt
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

The first command shows `Disallow: /old-backup/`, the second `200`, the last `old-backup` and `js`. None of these pages is on Google, yet all of them open.

## How to protect pages that should stay hidden

There's only one rule: **hiding isn't protecting**. Every private page must ask who you are, even if nobody knows its address.

| Measure | What it does | Enough on its own? |
| --- | --- | --- |
| Login and permissions checked by the server | Blocks anyone who shouldn't get in | Yes, it's the foundation |
| `noindex` | Removes the page from Google results | No, the page stays open |
| `robots.txt` | Asks search engines not to visit it | No, and the file is public |
| Long, random address | Makes it hard to guess | No, it can end up in a chat or in logs |

A detail many people get wrong: if you block a page in `robots.txt`, Google can't read its `noindex`, and the address can still show up. [Google's documentation](https://developers.google.com/search/docs/crawling-indexing/block-indexing) explains it: to remove a page from the index, you need `noindex` without a block, or a password.

On Nginx, a folder is closed like this:

```nginx
# Password required and no presence in search engines
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# Hidden files such as .git and .env never served
location ~ /\.(?!well-known) {
    deny all;
}
```

Anyone searching for hidden pages leaves traces: hundreds of 404 errors from the same address within minutes. To see them:

```bash
# IP addresses that requested the most nonexistent pages
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

Then, every month, run this guide's searches on yourself again: dorks, certificates and archive. If you can find it, someone else can too.

## Is the deep web legal? Is it dangerous?

Yes, it's legal: you use it every time you check your email. Entering a protected area without permission is a crime in most countries, and in the US the federal Computer Fraud and Abuse Act bans it. Guessing an address doesn't make it an invitation: if you find other people's data exposed, stop and tell whoever runs the site.

Viruses have nothing to do with whether a page appears on Google, either. There are two real risks: phishing, meaning fake login pages that steal your password, and your data leaking from a breached service. For the second case, read what to do after a data breach.

## Deep web levels and the Mariana's Web legend

Online you'll find a diagram with five, seven or eight levels, down to **Mariana's Web**, a secret bottom layer reachable only with quantum computers. No documented network has this name, and there's no technical classification into levels. There are really only three categories: indexed, not indexed, and reachable only through networks like Tor.

### Creepy videos and red rooms

The “deep web videos” you find on YouTube are, well, on YouTube. They're usually fiction or puzzle games with a punchy title. **Red rooms**, live feeds of paid violence, are considered a hoax: none has ever been proven. The sites selling access want your money.

The same goes for “human experiments” and “human dolls”: they're horror stories written as if they were true, copied from site to site with no source you can check.

### Counterfeit money on the deep web

Counterfeit money ads show up on the dark web, on Telegram and even on mainstream social media. They're often scams targeting buyers, and buying counterfeit money to spend is a crime anyway.

## Deep web and Telegram

Telegram isn't the deep web. Private chats, though, don't appear on Google, so the technical definition includes them. “Deep web” channels and groups often offer archives of stolen passwords or links: inside are malware, scams and real people's data. People who work in defense watch them to see whether their company has been named, without buying or downloading anything.

## Deep Web documentary and album

“Deep Web” is also the title of a 2015 documentary by Alex Winter. It covers Silk Road, the hidden marketplace, and the trial of Ross Ulbricht. Despite the title, it's really about the dark web. “No Love Deep Web”, by contrast, is an album by the group Death Grips, released in 2012.

## Deep web FAQ

### What's the difference between deep web and dark web?

The deep web is everything search engines don't show, like your email. The dark web is the small part that opens only through networks like Tor.

### How do you access the deep web?

With a normal browser: open the site and log in, or use its internal search. Tor is only needed for `.onion` addresses.

### Can I find the deep web with Google?

By definition, no, but Google can lead you to the right site. From there, use the login or the site's internal search box. Dorks, on the other hand, find pages that are in the index and shouldn't be there.

### What's the best deep web search engine?

It depends on what you're looking for: Google Scholar or BASE for studies, WorldCat for books, Wayback Machine for vanished sites, Ahmia for `.onion` sites.

### Can the police see what I do on the deep web?

Reading your email or your bank account is normal activity. In an investigation, service providers may have to hand over the data they keep, as with any other website.

## Sources

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG: reconnaissance, metafiles; ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [Local lab tested on 1/1/2027: python http.server, curl, ffuf](https://github.com/ffuf/ffuf)
