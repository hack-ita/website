---
title: "SpiderFoot: What It Is, How to Install and Use It for OSINT"
description: SpiderFoot gathers public information on domains, emails and IPs. Installation, official site, commands, passive scans and how to read OSINT results.
image: /spiderfoot-osint-reconnaissance.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - SpiderFoot
  - OSINT Automation
  - Attack Surface Mapping
  - Digital Reconnaissance
  - Threat Intelligence
featured: false
slug: spiderfoot
keyword: spiderfoot
ai_label: translated
---
SpiderFoot is a free, open source tool that automates OSINT (open-source intelligence, the gathering of public information). Give it a domain, an email or an IP, and it queries dozens of sources and connects what it finds. It runs on your own computer, with a local web page or from the terminal. The commands below apply to version 4.0, on Kali or from source with Python 3. Use them in a lab or against targets you have written permission to test.

## SpiderFoot for OSINT: what it finds and how it works

SpiderFoot starts from one piece of data and finds others: **every result from a module becomes the starting point for the next ones**. A module is a component that queries a source or performs an operation. The data it produces is called an event.

![From a domain to open ports](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtZb3UgfCBTcGlkZXJGb290IHwgUHVibGljIHNvdXJjZXMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRG9tYWluIGV4YW1wbGUuY29tJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IENlcnRpZmljYXRlcyBhbmQgRE5TJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFN1YmRvbWFpbiBkZXYuZXhhbXBsZS5jb20mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgSVAgYWRkcmVzcyBvZiB0aGUgc3ViZG9tYWluJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFBvcnRzIGtub3duIHRvIFNob2RhbiZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBSZXN1bHRzIGFuZCBjb3JyZWxhdGlvbnMmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTY0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTUyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjU1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjU1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjcwLjIzMjkiIHk9IjExNCIgd2lkdGg9IjI0MC44NjgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBEb21haW4gZXhhbXBsZS5jb208L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0OS42NyIgeT0iMTg3IiB3aWR0aD0iMjM5LjMyNyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIENlcnRpZmljYXRlcyBhbmQgRE5TPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzYiIHgyPSI0NTQuNjY3IiB5Mj0iMjM2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTMuNjU0IiB5PSIyNjAiIHdpZHRoPSIzMTEuMzU5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gU3ViZG9tYWluIGRldi5leGFtcGxlLmNvbTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMwOSIgeDI9IjI4NCIgeTI9IjMwOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjE2LjE1OCIgeT0iMzMzIiB3aWR0aD0iMzA2LjM1MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIElQIGFkZHJlc3Mgb2YgdGhlIHN1YmRvbWFpbjwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzgyIiB4Mj0iNDU0LjY2NyIgeTI9IjM4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM5LjQ2MiIgeT0iNDA2IiB3aWR0aD0iMjU5Ljc0MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0MjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFBvcnRzIGtub3duIHRvIFNob2RhbjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQ1NSIgeDI9IjI4NCIgeTI9IjQ1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTQuMDU0NSIgeT0iNDc5IiB3aWR0aD0iMjczLjIyNCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI1MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjYuIFJlc3VsdHMgYW5kIGNvcnJlbGF0aW9uczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTI4IiB4Mj0iMTA1LjMzMyIgeTI9IjUyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPllvdTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNwaWRlckZvb3Q8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QdWJsaWM8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+c291cmNlczwvdGV4dD4KPC9zdmc+Cg==)

- **What you can search for:** domain or subdomain, hostname, IP address, network in CIDR format (a block of addresses), ASN (the number that identifies an operator's network), email, phone number, username, person's name, Bitcoin address.
- **What it can find:** subdomains, emails, social profiles, cloud buckets (online storage), data leaks, open ports, document metadata and [dark web](/en/articles/dark-web/) results through TOR.
- **Who it's for:** anyone running a penetration test (an authorized simulated attack) who needs to gather information on a target, and defenders who want to know what their company exposes.

In our lab test, version 4.0.0 lists 232 modules. Of these, 85 require an API key (a personal code to use an external service). You can start without one: most modules work anyway, and many services that ask for a key have a free tier.

SpiderFoot doesn't exploit vulnerabilities. It produces a list of leads to verify.

## How to download and install SpiderFoot

On Kali, use the package: it's the quickest route. On another system with Python 3, use the source code. The command name changes, `spiderfoot` on Kali and `python3 ./sf.py` from source, but the options are the same.

### Kali Linux

```bash
# Install on Kali
sudo apt install spiderfoot

# Web page, reachable only from your computer
spiderfoot -l 127.0.0.1:5001
```

Leave the terminal open and point your browser to `http://127.0.0.1:5001`. The package also installs `spiderfoot-cli`, which connects to a SpiderFoot that's already running: to launch scans from the terminal, just use `spiderfoot`.

### From source

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

The `pip3` command installs the required libraries. If a module doesn't load at startup, first check that this step finished without errors.

### Docker

There's no official image of the project on Docker Hub: guides that write `docker pull spiderfoot/spiderfoot` point to a name that doesn't exist today. The image (the package the container runs from) is built from source, with the Dockerfile already in the folder:

```bash
# Inside the spiderfoot-4.0 folder
docker build -t spiderfoot .

# Port open only on your computer, results saved in a volume
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

Don't remove `127.0.0.1` from `-p`: with just `5001:5001`, Docker opens the port on all interfaces, and anyone on your network can reach a page that starts without a password.

### Windows and Android

On Windows, the easy way is Kali in a virtual machine or the Docker container. There is no official SpiderFoot for Android: the project distributes neither an app nor an APK file. If you find one with this name, it isn't from the project. You can, however, open a SpiderFoot running on your computer from your phone's browser, after setting a password on it.

## Official site, SpiderFoot online and SpiderFoot HX

The official project is on [GitHub, smicallef's page](https://github.com/smicallef/spiderfoot), and the most convenient safe package is the one from Kali. On Google, the first result is often a different site, so check where you are:

| Address | What it is |
| --- | --- |
| github.com/smicallef/spiderfoot | The original code, to download |
| spiderfoot.net | The old site: today it redirects to Intel 471, the company that acquired SpiderFoot |
| spiderfoot.tools | An online service that says it is not affiliated with the project |
| spiderfoot.xyz | An independent guide |

**SpiderFoot HX** was the online version run by the company: its pages are gone. Today you install the free original version instead of using it from a website. Before you type a client's domain or an email into an online service with the same name, remember that the search is kept on its systems.

## How to use SpiderFoot: first scan from the GUI and which mode to pick

To use SpiderFoot, start your first scan in **Passive** mode: it collects data without touching the target or its affiliates.

1. Open `New Scan` and name the scan.
2. Enter the target, for example `example.com`.
3. Choose a mode, or select individual modules.
4. Press `Run Scan Now`.
5. Open `Browse` to read the results, sorted by data type.

| Mode | What it does | Touches the target? | When to use it |
| --- | --- | --- | --- |
| Passive | Enables only modules that don't contact it | No | First pass or rules that forbid direct contact |
| Footprint | Looks for what the target shows on the Internet | Yes, it hits the target's web pages heavily | Mapping a company you're allowed to contact |
| Investigate | Collects some data and checks blacklists and malicious-site sources | Possibly: check the modules | Suspicious domain or IP |
| All | Enables all modules | Yes | Full collection, when you can wait |

Footprint sounds harmless, but it generates visits the target can see in its logs. Even with Passive, a trace remains elsewhere: external services receive your requests and can tie them to your API key. On an engagement, use keys dedicated to that client and revoke them at the end.

Run time depends on the modules enabled, the size of the target and API limits.

## SpiderFoot login: how to set a password

SpiderFoot has no default credentials: **the basic web page opens without a password**. To turn on the login, create a file named `passwd` in the SpiderFoot data folder, with one line in this format:

`user:password`

When the file exists, SpiderFoot asks for a username and password. The password is stored in plain text in the file, so choose one you don't use anywhere else. If you work alone, keep the program listening on `127.0.0.1`: anyone who reaches a page without a password can read the results.

## SpiderFoot commands: using it from the terminal and saving results

To save a scan, use `>` followed by the file name. **The `-f` option doesn't take a file name**: it only filters the output to the data types requested with `-t`.

```bash
# Passive scan from the terminal, output in CSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Only the chosen modules: certificates, WHOIS and email
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# List of modules and data types
spiderfoot -M
spiderfoot -T
```

| Option | Effect |
| --- | --- |
| `-s` | The target |
| `-u` | Selects modules by use case: `all`, `footprint`, `investigate`, `passive` |
| `-m` | Uses only the modules you list |
| `-t` | Asks for certain data types; modules are chosen automatically |
| `-f` | Shows only the types requested with `-t` |
| `-x` | Uses only modules that accept the target directly |
| `-o` | Format: `tab`, `csv` or `json` |
| `-q` | Hides messages, **errors included** |
| `-max-threads` | How many modules run together |

An empty file doesn't prove the target is clean. Run the command again without `-q`: if there was an error, you'll now see it.

## Finding subdomains: from passive checks to DNS guessing

Subdomains show attackers which systems exist. Names like `dev`, `staging`, `admin` or `vpn` deserve a first look, because they can point to test environments or access points.

Of the three commands below, **only the first is passive**. The second can also enable modules that contact the target, and the third definitely contacts it.

```bash
# First pass: only modules that don't touch the target
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# Only subdomains, from modules that accept the domain directly: may touch the target
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# Tries common names: this module touches the target
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

The first command saves all data types. In the second, `-f` shows only the names, while `-t` chooses modules based on data type, regardless of whether they touch the target. The `-x` option cuts the noise, but it also stops the chain: it doesn't use modules that work only on data discovered along the way. If contact is forbidden, stop at the first.

Each CSV row has four parts: module, data type, source data and found data. With this command, keep only subdomains, without duplicates:

```bash
# From the CSV to a clean list of subdomains
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| Module | What you get | Touches the target? |
| --- | --- | --- |
| `sfp_crt` | Names in old certificates from crt.sh | No |
| `sfp_certspotter` | Names from CertSpotter certificates | No |
| `sfp_dnsbrute` | Subdomains with common names | Yes |
| `sfp_dnszonexfer` | The full DNS list, if the server allows zone transfer | Yes |
| `sfp_spider` | Data contained in web pages | Yes |
| `sfp_subdomain_takeover` | Subdomains someone else could take over | Yes |
| `sfp_s3bucket` | Amazon S3 buckets with the target's name, and tries to read their listing | No, it contacts Amazon |
| `sfp_archiveorg` | Old file versions and interesting pages from the Wayback Machine | No |

A name found in an old certificate may no longer exist. To widen the search, compare the list with Amass, dedicated to subdomain enumeration.

## SpiderFoot email search: emails, usernames and data leaks

To search for an email with SpiderFoot, enter it as the target, on the web page or after `-s`. If you start from a domain, you search for the company's addresses instead.

- `sfp_email` collects email addresses.
- `sfp_hunter` asks hunter.io for the emails of a domain.
- `sfp_accounts` searches for the same username on nearly 200 sites.
- `sfp_github` searches for linked public repositories.
- The [Have I Been Pwned](/en/articles/have-i-been-pwned/) integration flags whether an email appears in known data leaks.

Attackers use this data to reconstruct a company's address format and pick people to target. MITRE ATT&CK, the public catalog of attack techniques, calls this identity gathering T1589.

An email in a data leak **doesn't mean the password still works**. Check the date and whether the data is in plain text or a hash (a fingerprint of the password). A hash can't be reversed: you have to crack it, that is, try candidate passwords until one produces the same fingerprint. Password reuse is only tested if the engagement calls for it. Even the same username on two sites can belong to different people.

## Reading results: a correlation is not proof

Start from the correlations, then go back to the data that generated them. Since version 4.0, 37 ready-made rules read the results and flag what deserves attention. Each flag is a lead to confirm by hand.

| Rule | What it suggests | What to verify |
| --- | --- | --- |
| `database_exposed` | Database open to the Internet | Whether it still responds and who owns it |
| `remote_desktop_exposed` | Remote desktop reachable | Whether the port is open today |
| `cloud_bucket_open` | Cloud storage open | Whether it really belongs to the target |
| `dns_zone_transfer_possible` | DNS hands out the list of names | Whether the server accepts the request |
| `dev_or_test_system` | Test system | Whether it's active and holds real data |
| `outlier_webserver` | Server different from the others | Whether it's a forgotten system |
| `open_port_version` | The port reveals the version | Whether the declared version is true |
| `email_in_multiple_breaches` | Email in several data leaks | Dates and type of data exposed |

The risk level is written into the rule, not measured on the target. INFO doesn't mean a flaw.

Two data types often mislead:

- `WEBSERVER_BANNER` is the text the server uses to introduce itself. Reading “Apache 2.4” tells you what to check, not that the server is vulnerable.
- `CO_HOSTED_SITE` points to another site on the same IP. It may be a client on the same hosting: without confirmation, leave it out of the test.

## SpiderFoot in a pentest: verifying hosts and ports

After SpiderFoot, check which subdomains respond, then which ports and services are open. This is where you contact the target: it's active scanning (T1595) and it can show up in its logs.

Start from `subdomains.txt`, created above, and remove any names your authorization doesn't cover.

```bash
# Which subdomains respond, with title and technologies
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# Ports and versions on an authorized host
nmap -sV -Pn 192.168.56.20 -oA host
```

In `live.txt` you find hosts that respond over the web, with status code, title and technologies. A missing name can still have other active services. To filter long lists, see the guide to httpx for HTTP probing.

In the Nmap output, look at the `open` ports and the version column. With `-Pn` the scan runs even if the host seems down, so it may take longer. The other options are on the page about [Nmap commands for scanning ports](/en/articles/nmap/).

## Repeating the scan every day

A scheduled scan surfaces new subdomains and exposures. This script creates a folder for each day and saves the CSV there:

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

Save it as `/opt/scripts/daily_osint_scan.sh`, make it executable, and add this line with `crontab -e` to run it every night at 2 a.m.:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

The user running it must be able to write to `/var/scans`. Compare two days' files: a new name needs checking, while a vanished one may be due to a source that didn't respond.

## Creating custom modules and rules

Write a module to query a source SpiderFoot doesn't know. Write a rule to flag a combination of data already collected.

### Custom module in Python

Save this code in SpiderFoot's `modules` folder, in a Python file with the same name as the class: `sfp_custom_example`.

```python
from spiderfoot import SpiderFootPlugin, SpiderFootEvent

class sfp_custom_example(SpiderFootPlugin):
    meta = {
        'name': 'Custom Example Module',
        'summary': 'Queries an internal source',
        'useCases': ['Footprint', 'Investigate'],
        'categories': ['Passive DNS'],
    }

    opts = {'api_key': ''}
    optdescs = {'api_key': 'API key for the service'}
    results = None

    def setup(self, sfc, userOpts=dict()):
        self.sf = sfc
        self.results = self.tempStorage()
        for opt in userOpts:
            self.opts[opt] = userOpts[opt]

    def watchedEvents(self):
        return ['DOMAIN_NAME']

    def producedEvents(self):
        return ['INTERNET_NAME']

    def handleEvent(self, event):
        eventData = event.data
        if eventData in self.results:
            return
        self.results[eventData] = True

        res = self.sf.fetchUrl(f"https://api.example.com/lookup?domain={eventData}")
        if res['content']:
            evt = SpiderFootEvent('INTERNET_NAME', f"subdomain.{eventData}", self.__class__.__name__, event)
            self.notifyListeners(evt)
```

- `watchedEvents` says which data triggers the module.
- `producedEvents` says which data it can return.
- `handleEvent` does the work and skips values already seen.
- `notifyListeners` passes the result to the other modules.

The code is a skeleton: if the source responds, it always creates the name `subdomain` followed by the domain. Replace that part with reading the real response, or you'll generate fake data that other modules will use. Then restart SpiderFoot and search for `sfp_custom_example` in the `-M` list. If it's not there, double-check the folder and file name.

### Correlation rules in YAML

A rule is a query against the results database, written in YAML (a text format based on fields). It has four main sections:

| Section | What it's for | Example in words |
| --- | --- | --- |
| `collections` | Selects the data | Take the open ports |
| `aggregation` | Groups it | Join them by host |
| `analysis` | Evaluates it | Keep only the groups that matter |
| `headline` | Writes the message shown | Service to verify on this host |

The safest way to start is to copy a similar ready-made rule and change one part at a time. Some examples floating around use the keys `trigger` and `action` instead: they don't follow this structure and don't work, so don't start from those.

With `-C` you apply the rules to a scan already done, without collecting data again. If a rule finds something, read the message from `headline` and trace back to the data that triggered it. The catch is collection: if no module looked for ports, a port rule flags nothing, even if they're open.

## SpiderFoot alternatives: which tool to choose

Choose SpiderFoot when you want to cover many sources with little setup. Other tools make more sense when you need more control or a narrower search.

| Tool | How it works | When to prefer it |
| --- | --- | --- |
| SpiderFoot | Automated collection and correlation | Broad mapping and repeated checks |
| Maltego | Graph you build by hand | Following links between people, domains and companies |
| Recon-ng | Modules from the terminal, good for scripts | Checking every single step |
| theHarvester | Quick, targeted collection | A first pass on emails and subdomains |

You can also combine them: collect with SpiderFoot, then follow a specific relationship in the [Maltego graph](/en/articles/maltego/). For a repeatable terminal workflow, look at Recon-ng, and for a quick list of addresses, theHarvester is enough.

## Common problems

- **The scan stays at 0%:** the chosen modules may not accept that type of target. A domain module won't run against an IP.
- **No results:** check you spelled the domain correctly, remove `-q` and read the errors.
- **Rate limit exceeded:** the source blocked the queries. Add the API key in the settings or check your plan.
- **A module won't load:** a Python library may be missing. Run the installation of `requirements.txt` again.
- **Results not saved:** check disk space and the permissions on the data folder.

## How to detect SpiderFoot and reduce what it finds

A passive scan is hard to detect, because it happens outside your network. The most useful defense is reducing public data: run SpiderFoot on your own domain and fix what comes up, in this order.

1. **Close exposed services.** Take databases and remote desktops off the Internet, and put remote access behind a VPN. Make cloud buckets private.
2. **Shut down forgotten systems.** Decommission test environments and delete their DNS records. A record pointing to an abandoned service can allow a subdomain takeover (someone else takes control of the subdomain).
3. **Block zone transfers.** Allow them only to your secondary DNS servers.
4. **Make leaked passwords useless.** Turn on multi-factor authentication, change passwords that appear in a data leak, and block their reuse.
5. **Watch new certificates.** Certificate logs are public: an internal name written into a certificate becomes visible to everyone.
6. **Clean your documents.** Strip metadata before publishing, and limit technical details in job postings.

Active modules, on the other hand, leave traces. In DNS logs, look for many requests for non-existent names in a short time, and zone transfer attempts. In web logs, look for a single address visiting many pages in sequence. Rate-limit requests and set up alerts on these signals: they show a scan is happening, not which tool ran it.

Some data can't be withdrawn: historical WHOIS, old certificates and leaks already published. Treat it as known to attackers.

Protect your own SpiderFoot too. Its database collects emails, weak points and client data: keep the web page local, set a password and delete scans you no longer need.

## Frequently asked questions about SpiderFoot

### Is SpiderFoot free to use?

Yes, SpiderFoot 4.0 is free software under the MIT license. Some external services it queries may cost money: many offer a free plan with request limits.

### Is using SpiderFoot legal?

It depends on what you search for, on whom, and with which modules. Checking public sources is different from contacting other people's systems, and public personal data has its own rules too. For a test you need written authorization that lists the targets and permitted activities. In the United States, accessing a system without permission is punished under the Computer Fraud and Abuse Act.

### Is SpiderFoot safe to use?

Yes, if you configure it properly. The code is open, and Kali ships it as a package: download it from there or from the official project. The real risk is configuration, because the web page starts without a password. Keep it reachable only from your own computer.

### Is there a way to use SpiderFoot online?

Not in the original version: you use it from the browser, but the program runs on your own machine. Sites offering SpiderFoot online aren't part of the project. If you want to reach it from outside home, run it on your own server with a password and limit who can get in.

## Sources

- [SpiderFoot on Kali Linux: package and options](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK: gathering information on the target](https://attack.mitre.org/tactics/TA0043/)
