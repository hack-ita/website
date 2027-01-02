---
title: "Maltego: What It Is, Download and How to Use It for OSINT"
description: "Maltego explained: what it is, whether it's free, how to download it and run your first search. Plus Transforms, Machines and OSINT examples for pentests."
image: /maltego-osint-visual-analysis.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - osint
  - threat-intelligence
  - Graph Analysis
  - Digital Footprinting
  - Attack Surface Discovery
slug: maltego
keyword: maltego
ai_label: translated
---
**Maltego is a program that searches public information about domains, emails, people and networks, and shows it as a map of connections.** There's a free version. Here you'll see how to install it, how to run your first search and how to use it in a security test without mistaking a clue for proof.

## What is Maltego and what is it used for?

Maltego is one of the **OSINT** tools, programs that search public sources. You start from a piece of data, such as a domain, an email or an IP address. Maltego queries several sources and draws a **map** of what's connected to it.

It's useful when there's a lot of data and the connections matter: two sites on the same server, the same person behind two companies, an old subdomain someone forgot. Pentesters use it to prepare an authorized test. Defenders use it to see what's out there about their own company.

Five terms are enough to understand the program:

| Term | What it means | Example |
| --- | --- | --- |
| **Entity** | A point on the map | `example.com`, an IP, an email |
| **Transform** | The search that starts from a point and finds others | From a domain to its IPs |
| **Link** | The line between two points | This domain uses this IP |
| **Pivot** | Starting again from a point you just found | From an IP to the other sites hosted there |
| **Machine** | Several Transforms run in a row | Footprint L1 on a domain |

![Maltego asks the sources and draws the links](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUxNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtZb3UgfCBNYWx0ZWdvIHwgUHVibGljIHNvdXJjZXMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgRW50ZXIgYSBkb21haW4mcXVvdDssICZxdW90OzIgJmd0OyAzIHwgVHJhbnNmb3JtOiB3aGF0IGRvIHlvdSBrbm93PyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBJUCwgZW1haWwsIHN1YmRvbWFpbnMmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgTGluayBtYXAmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUGl2b3QgdG8gYSBuZXcgcG9pbnQmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTE0IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNTAyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjUwMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjUwMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9Ijk3LjU4MjEiIHk9IjExNCIgd2lkdGg9IjE4Ni4xNjkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBFbnRlciBhIGRvbWFpbjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MyIgeDI9IjI3NiIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM1LjIyNSIgeT0iMTg3IiB3aWR0aD0iMjY4LjIxNyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIFRyYW5zZm9ybTogd2hhdCBkbyB5b3U8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5rbm93PzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjU5IiB4Mj0iNDU0LjY2NyIgeTI9IjI1OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQ1LjYyNSIgeT0iMjgzIiB3aWR0aD0iMjQ3LjQxNiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIElQLCBlbWFpbCwgc3ViZG9tYWluczwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjMzMiIgeDI9IjI4NCIgeTI9IjMzMiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTI0LjkzMSIgeT0iMzU2IiB3aWR0aD0iMTMxLjQ3MSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNzgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIExpbmsgbWFwPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI0MDUiIHgyPSIxMDUuMzMzIiB5Mj0iNDA1IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI3Ny43NDQzIiB5PSI0MjkiIHdpZHRoPSIyMjUuODQ1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQ1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gUGl2b3QgdG8gYSBuZXcgcG9pbnQ8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0NzgiIHgyPSIyNzYiIHkyPSI0NzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Zb3U8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYWx0ZWdvPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UHVibGljPC90ZXh0PgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjgxLjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPnNvdXJjZXM8L3RleHQ+Cjwvc3ZnPgo=)

## Can you use Maltego for free? Plans and pricing

Yes, there's a free plan with no expiry date. It's called **Basic** and includes the Community Edition, often shortened to Maltego CE. These are the prices as listed on the official site on January 1, 2027:

| Plan | Price | Credits per month |
| --- | --- | --- |
| Basic | 0 euros | 200 |
| Basic+ | 0 euros, with a government or organization email | 1,000 |
| Entry | 3,000 euros a year | 10,000 |
| Professional | 7,500 euros a year | 20,000 or 40,000 |
| Enterprise | On request | To be agreed |

The free version has two limits you'll notice soon: **24 results per Transform** and **10,000 entities per graph**. Credits pay for data sold by Maltego, and unused ones are lost at the end of the month.

In older guides you'll still find the names Classic and XL, but they're no longer on the pricing page. If you need to use the free plan for work, check the contract on the site first.

### Maltego license key, keygen and crack

You don't need a license key for the free plan. You sign in with an account, your **Maltego ID**. “Keygens” and “cracks” are programs from unknown people that you run on your PC, which is the classic way to get malware. On top of that, searches go through Maltego's servers and other providers' servers, so a modified program won't give you paid data for free.

## Maltego download and installation

Download it only from **maltego.com**. You need 64-bit Java, version 8, 11 or 17, and at least 8 GB of RAM.

| System | What to choose |
| --- | --- |
| Windows | The EXE file with Java included, if you don't already have Java |
| Mac | The DMG file, to drag into Applications |
| Linux | The DEB, RPM or ZIP package |
| Kali Linux | The `maltego` package, with `apt` |

On Kali:

```bash
sudo apt update
sudo apt install maltego
```

On Ubuntu and Debian, download the DEB and, from the same folder, run this command with your file's name in place of the example one:

```bash
sudo apt install ./Maltego.deb
```

At first launch, choose **Maltego ID**, then **Online Activation** and **Browser Login**. Sign in through the browser and return to the program.

## How can I use Maltego? Your first search

1. Open a new graph.
2. Drag a **Domain** entity onto the canvas and type the domain: yours, or one you have permission to test.
3. Right-click: a list of Transforms suited to a domain appears.
4. Run the DNS ones first. They find names, mail servers and IP addresses.
5. Pick an interesting result and start again from there. This is the pivot.

Run one Transform at a time. Running them all together uses up credits and fills the graph with data you didn't ask for.

### Machines: a ready-made search

A Machine runs several steps on its own. Press **Run Machine**, choose one, enter the domain and press **Finish**. These are already included and free:

| Machine | When to use it |
| --- | --- |
| Footprint L1 | First look at a domain |
| Footprint L2 and L3 | Wider search, with more results to clean up |
| Footprint XXL | Companies with many domains |
| Company Stalker | Emails tied to a domain |
| Person - Email Address | A person's email |

Start with L1. The others widen the search and, with it, the mistakes too.

## Maltego OSINT: three useful searches in a penetration test

The examples use `example.com`. Use the same moves only within the scope set out in your engagement.

### From the domain to forgotten servers

This is the search that pays off most. Start from the domain, find the subdomains and look at the names: `old`, `dev`, `staging` and `vpn` often point to machines nobody updates.

A great source is **HTTPS certificates**. Every public certificate ends up in an open registry that anyone can read, with the names of the sites. You can check it even without Maltego:

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

From the IPs you find, go to [Shodan](/en/articles/shodan/). It shows ports and services that others have already seen, without you touching the server.

### From email to person

From a company address you can work your way back to the name, public profiles and the email format, for example first name dot last name. The format helps you build a list of users for an authorized password test.

If the email shows up in a data breach, you've found a **clue, not a password**. You need to check what that breach contains. If there's a hash, test it offline with [Hashcat](/en/articles/hashcat/). If there's only the email, all you know is that the account existed.

### From the IP to other sites

From the IP you can move to the network and to the other sites hosted there. Watch out for **shared hosting**: hundreds of other people's sites can live on the same address. Being close doesn't mean belonging to the same company.

## Check a result before you trust it

A line on the graph says that a source linked these two pieces of data. It doesn't say it's true today. Before putting it in a report, ask three questions: where does it come from, how old is it, and does a second source confirm it?

For a domain, three commands are enough. The first two ask public services for information. The third **actually contacts the server**, so you need permission:

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## Import data from theHarvester into Maltego

theHarvester is faster at collecting emails and subdomains, and Maltego is better at showing them. Use them together. First collect and save the results as JSON:

```bash
theHarvester -d example.com -b crtsh -f harvest
```

Then save this script as `harvest_to_csv.py`. It builds a table with the domain in the first column and what was found in the second:

```python
import csv
import json
import sys

domain, source, target = sys.argv[1:4]
with open(source) as f:
    data = json.load(f)
found = data.get("hosts", []) + data.get("emails", [])
with open(target, "w", newline="") as f:
    table = csv.writer(f)
    table.writerow(["domain", "found"])
    for value in sorted(set(found)):
        table.writerow([domain, value.split(":")[0]])
print(len(set(found)), "rows")
```

```bash
python3 harvest_to_csv.py example.com harvest.json maltego.csv
```

With a test file, the result looks like this:

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

In Maltego, open the **Import | Export** tab, choose **Import a 3rd Party Table** and specify what each column contains. The program draws the lines on its own.

## Build a Transform in Python

If you have a source of your own, such as an internal inventory, you can connect it. Many guides still use `maltego-trx`, but that project was archived in July 2026. The current one is called **maltego-transforms** and requires Python 3.11 or later.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

This `project.py` takes a domain and returns its IP addresses:

```python
import socket

from maltego.entities import Domain, IPv4Address
from maltego.model.context import MaltegoContext
from maltego.server import MaltegoServerSettings, ServerHTTPSettings, register_transform, run_server


@register_transform(display_name="Domain to IP [Lab]", transform_set="Lab")
async def domain_to_ip(input_entity: Domain, context: MaltegoContext) -> list[IPv4Address]:
    found = socket.getaddrinfo(input_entity.value, None, socket.AF_INET, socket.SOCK_STREAM)
    return [IPv4Address(item[4][0]) for item in found]


if __name__ == "__main__":
    run_server(settings=MaltegoServerSettings(
        server_name="Lab", ns="lab.dns", author="Lab",
        http_settings=ServerHTTPSettings(protocol="http"),
    ))
```

Start it and, from another terminal, check that the Transform is there:

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

In the lab, the function with the domain `localhost` returned `127.0.0.1`. To use it in the program, add the local server's address to Maltego. It ends with `/seed`. Keep the server on your PC only: anyone who can reach it can use your source.

## Does Maltego leave traces?

Usually the target sees nothing, because Maltego asks external sources. There are two exceptions:

- **some Transforms contact the site**, for example those that make a copy or take a screenshot;
- **the data provider knows what you searched for**, with which account and when.

For a client, use separate accounts and keys, read the Transform's description before running it, and at the end of the job delete graphs and keys. Remember too that you're collecting data about real people. In Europe the GDPR, the EU's data protection regulation, applies even when the information is public.

## How to protect yourself: reducing what Maltego finds about you

- **Run the search on your own domain** a couple of times a year and compare the maps.
- **Shut down old subdomains** and remove their DNS records too.
- **Don't put internal names in certificates**: they end up in a public registry.
- **Look for company emails** in data breaches and change the passwords involved.
- **Remove technical details** from job postings, profiles and published documents. Authors and software hidden in files can be found with FOCA.

## Is there a free alternative to Maltego?

Yes. All four can be used for free, at least in one version.

| Program | Right choice when |
| --- | --- |
| theHarvester | You want emails and subdomains quickly |
| [SpiderFoot](/en/articles/spiderfoot/) | You want to run many checks automatically |
| Recon-ng | You work from the terminal and want to repeat the same steps |
| Maltego | You need to understand and show the connections |

A handy route is to collect with one of the first three, organize the results in Maltego and verify by hand.

## Common problems

| Problem | Likely cause | Solution |
| --- | --- | --- |
| Maltego won't start | Java is missing or the wrong version | Install 64-bit Java 17, or the Windows package with Java included |
| Zero results | A key is missing, or credits have run out | Check the Transform settings and your account |
| Always 24 results | That's the limit of the free version | Start from a more precise piece of data |
| Unreadable graph | Too many points | Delete those with no links and split the work across several files |

## Frequently asked questions

**Is Maltego legit?** The official program is, as long as you download it from the site. The results, though, need checking: they depend on the sources.

**Is Maltego legal?** Yes. What matters is how you use it. Collecting data on a person without a valid reason can breach privacy, and trying to access systems you find without permission is a crime.

**Can you use Maltego online?** Yes, there's a browser version called Maltego Graph. Your account shows whether your plan includes it.

**Does Maltego scan ports?** No, that's not its job. It can show data already collected by others, such as Shodan's. For a scan, use Nmap.

## Sources

- [Maltego Docs: Community Edition limits](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs: installation, requirements and activation](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs: Machines and importing tables](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
