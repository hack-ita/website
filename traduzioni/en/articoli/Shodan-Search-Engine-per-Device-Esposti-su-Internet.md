---
title: "Shodan Guide: What It Is, How It Works and Dork Searches"
description: "Shodan finds webcams, servers and databases exposed on the internet. Practical guide: free account, filters, dorks, IP lookup, API and how to remove your data."
image: /shodan-search-engine-guide.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - servizi
tags:
  - Shodan
  - OSINT
  - Cybersecurity
  - Network Reconnaissance
  - Internet of Things (IoT)
slug: shodan
keyword: shodan
ai_label: translated
---
**Shodan is the search engine for devices connected to the internet: it shows which ports are open and what they answer.** Here you learn to use it from scratch: free account, filters, ready-made dorks and the command line. Then you see how it fits into a penetration test and how to take your own machines out of sight.

## What is Shodan and what is it used for?

Google searches web pages. Shodan searches **devices and services**: servers, routers, cameras, printers, databases and industrial control systems. It connects to every address on the internet, tries the most common ports and saves the answer. That answer is called a **banner**, and it usually contains the program name, the version and some settings.

Attackers use it to find a weak target without sending it a single packet. Defenders use it to see what they left open before anyone else does.

## How Shodan works

![Shodan collects answers first, you search the archive](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtEZXZpY2UgfCBTaG9kYW4gfCBZb3UmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgVHJpZXMgdGhlIG1vc3QgY29tbW9uIHBvcnRzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFJlcGxpZXMgd2l0aCB0aGUgYmFubmVyJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFlvdSBzZWFyY2ggd2l0aCBhIGZpbHRlciZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBZb3UgcmVjZWl2ZSBkYXRhIGFscmVhZHkgY29sbGVjdGVkJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQxNiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNDA0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzMS43MTI5IiB5PSI4OSIgd2lkdGg9IjMxNy45MDgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBUcmllcyB0aGUgbW9zdCBjb21tb24gcG9ydHM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEzOCIgeDI9IjEwNS4zMzMiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjU5LjA2MjEiIHk9IjE2MiIgd2lkdGg9IjI2My4yMDkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBSZXBsaWVzIHdpdGggdGhlIGJhbm5lcjwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjIxMSIgeDI9IjI3NiIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM3LjM0NCIgeT0iMjM1IiB3aWR0aD0iMjYzLjk4IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gWW91IHNlYXJjaCB3aXRoIGEgZmlsdGVyPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMjg0IiB4Mj0iMjg0IiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzAuMjE3IiB5PSIzMDgiIHdpZHRoPSIyNzguMjMyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4gWW91IHJlY2VpdmUgZGF0YSBhbHJlYWR5PC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Y29sbGVjdGVkPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODAiIHgyPSI0NTQuNjY3IiB5Mj0iMzgwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5EZXZpY2U8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNob2RhbjwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPllvdTwvdGV4dD4KPC9zdmc+Cg==)

When you search, then, you are reading an archive: the device never sees your address. But the archive isn't live. Shodan rescans the internet at least once a week, and search shows the last **30 days**, so a port may already be closed.

## Is Shodan free? How much does it cost and how do credits work?

Yes, a free account is enough to start. The limits come with **search credits**: one is used when you apply a filter or open the second page. One credit covers 100 results, and it renews at the start of each month.

| What you use | What you need |
| --- | --- |
| Search with one word, first page | Free account, no credits |
| InternetDB (ports and CVEs of an IP) | Nothing, not even an account |
| Filters, later pages, downloads | Search credits |
| New scan of an IP | Scan credits, one per IP |
| Filter `vuln` | A plan that includes it, or a university account |

The **Membership** is a one-time payment of $49 and gives you 100 credits a month. For studying, it's the most sensible choice. It has been sold for a few dollars several times in the past, including during Black Friday. With a university email you can request the academic upgrade for free. Prices change, so check the official page before you pay.

## How to use Shodan: your first search

1. Sign up at **shodan.io** and log in.
2. Type a product name, for example `nginx`, and look at the results.
3. Add a filter: `nginx country:US` shows only the United States.
4. Open an IP: you'll find ports, banners, the certificate and the date of the last scan.
5. Use the left column to see the most common countries, ports and organizations.

Four rules cover almost everything:

- A filter is written `filter:value`, **with no spaces** after the colon.
- If the value has spaces, you need quotes: `org:"Acme Corporation"`.
- Multiple filters together all apply.
- A minus sign in front excludes: `-country:US`.

The filter `country:US` searches the United States, and `city:` searches a city. Location is estimated from the IP address, so it can be wrong.

### Shodan Maps, images and browser extension

Besides searching on shodan.io, there are three other options:

- **Shodan Maps** (`maps.shodan.io`) puts the results on a map. It's useful for seeing where a problem is concentrated.
- **Shodan Images** (`images.shodan.io`) shows only the screenshots it has collected.
- The **official extension** for Chrome and Firefox shows the IP, country and open ports of the site you're visiting.

You don't need to download anything to get started: the website or the command-line client is enough. Be wary of apps that ask for your API key.

## Shodan cheat sheet: the filters to keep handy

| Filter | Example | What it finds |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | Everything that answers on your own network |
| `org` and `asn` | `org:"Acme Corporation"` | Addresses of a company or an operator |
| `hostname` | `hostname:example.com` | Machines with that DNS name |
| `port` | `port:3389` | A specific port |
| `product` and `version` | `product:nginx version:1.18.0` | Program and version |
| `http.title` | `http.title:"Index of /"` | Page title |
| `http.html` | `http.html:"admin login"` | Text inside the page |
| `http.favicon.hash` | `http.favicon.hash:988833170` | Sites with the same icon |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | Certificates issued for that name |
| `has_screenshot` | `has_screenshot:true` | Services that have a screenshot |
| `after` and `before` | `after:01/12/2026` | Scan date, day/month/year |
| `hash` | `port:23 -hash:0` | With a minus sign, removes empty responses |

## Shodan dorks: searches that find open services

A **dork** is a ready-made search for one specific case. These look for services that answer without a password or show too much. During reconnaissance in a penetration test, always add `net:` or `org:` with the scope written in the authorization.

| What is exposed | Dork | Why it's serious |
| --- | --- | --- |
| VNC remote desktop without a password | `"authentication disabled" "RFB 003.008"` | Anyone can see and use the screen |
| MongoDB without a password | `"MongoDB Server Information" port:27017 -authentication` | Data can be read and deleted |
| Docker API | `"Docker Containers:" port:2375` | You can end up controlling the server |
| Windows shared folders | `"Authentication: disabled" port:445` | Files open to everyone |
| Anonymous FTP | `"220" "230 Login successful." port:21` | Files can be downloaded, sometimes changed |
| Android debugging | `"Android Debug Bridge" "Device" port:5555` | Commands on the phone or TV |
| Jenkins without login | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | Project code and credentials |
| Siemens industrial controllers | `"Siemens, SIMATIC" port:161` | An industrial controller on the internet |

A result doesn't prove the flaw. Some are **honeypots**, traps set up on purpose to watch attackers, and others have already been fixed. For individual services, start with the guides on [RDP](/en/articles/rdp/), MongoDB and Elasticsearch.

## Shodan webcam and camera searches: finding exposed cameras

Cameras end up on Shodan because the router makes them reachable from outside, often with the factory password. These searches recognize models from the banner:

| What it looks for | Search |
| --- | --- |
| RTSP video streams with a saved image | `port:554 has_screenshot:true` |
| Phones used as cameras | `"Server: IP Webcam Server" "200 OK"` |
| Yawcam program on PCs | `"Server: yawcam" "Mime-Type: text/html"` |

**Finding a camera doesn't authorize you to open it.** Trying a password on someone else's system can be a crime, even if the password is “admin”. To check your own home, search for your public IP and see whether port 554 or the login page shows up. The port 554 RTSP guide explains how that protocol works.

## Free Shodan IP lookup with InternetDB

InternetDB is Shodan's service for anyone who wants a fast answer. You don't need an account or a key:

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports` are the open ports it has seen, and `vulns` are the CVEs linked to the version it found. It's handy for sorting a long list of IPs before the real tests.

## Shodan CLI: searching from the command line

The **API key** (your personal key for using Shodan from a program) is on your account page. Put it in the variable `SHODAN_API_KEY`, and never save it in a public repository.

```bash
# Separate environment and official client
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# Save the key on the computer
shodan init "$SHODAN_API_KEY"
# Credits left
shodan info
```

> If you see `No module named 'pkg_resources'`, setuptools is missing. Client 1.31.0 needs it, but recent versions of Python no longer install it on their own. That's why it's already in the command above.

The commands to run first:

```bash
# How many results there are, without downloading them
shodan count port:3389 country:US
# Everything Shodan knows about an IP
shodan host 203.0.113.10
# Past scans too
shodan host --history 203.0.113.10
```

`count` doesn't use any credits. Start there and narrow the search until the number is manageable. `--history` goes back up to 90 days.

### Downloading results without wasting credits

Download once, then work with the file. `parse` and `convert` read from your disk and cost nothing.

```bash
# Download once (100 results = 1 credit)
shodan download --limit 500 acme net:203.0.113.0/24
# Then filter the file as many times as you want, free
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# Spreadsheet for the report
shodan convert acme.json.gz xlsx
```

## Shodan in a penetration test: from company name to targets

Suppose you have only a domain and a signed authorization. The routine goes like this:

1. **Find the machines.** Start from the domain, certificates and network of the company.
2. **Look at the whole picture.** Odd ports and products stand out in the statistics.
3. **Look for what nobody remembers**: test servers, panels, old VPNs.
4. **Confirm** with your own scan, since Shodan can be days behind.
5. **Test the flaw** only on confirmed targets that are within the engagement.

```bash
# Subdomains and DNS records, with IP details
shodan domain --details example.com
# Most common ports, products and CVEs on the network
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

If `stats` shows only a few machines, widen the search with Amass, which looks for subdomains across many other sources.

### Finding the server behind a CDN

A CDN, such as Cloudflare, hides the site's real address. Often, though, the server still answers everyone with the same certificate or the same icon. In the first case, `ssl.cert.subject.cn:example.com` is enough. In the second you need the number Shodan calculates from the icon:

```python
import codecs
import sys

import mmh3
import requests

icon = requests.get(sys.argv[1], timeout=10).content
print(mmh3.hash(codecs.encode(icon, "base64")))
```

```bash
pip install mmh3 requests
python3 favicon_hash.py https://example.com/favicon.ico
```

Save the script as `favicon_hash.py` and use the number in the filter `http.favicon.hash`. An IP that doesn't belong to the CDN is a candidate. If it really responds, an attacker can bypass the web firewall. The defense is to accept traffic only from the CDN's addresses.

### Confirming with Nmap and Nuclei

```bash
# Use Nmap to confirm the addresses you found
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

From here on, the packets come from you and show up in the logs. [Nmap](/en/articles/nmap/) tells you whether the port is still open, and Nuclei checks for known flaws. Nmap can also query only Shodan's archive, without touching the target:

```bash
# Check Shodan data without sending packets to the target
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

Be careful with **CVEs** (the numbers that identify a flaw). Shodan almost always infers them from the version and marks them as unverified. A Linux distribution may have fixed the bug without changing the version number, so in the report write only what you have confirmed.

## Using the Shodan API with Python

This script lists the services on your network and stops after the first 200:

```python
import os

import shodan

api = shodan.Shodan(os.environ["SHODAN_API_KEY"])

try:
    for number, item in enumerate(api.search_cursor("net:203.0.113.0/24"), 1):
        print(item["ip_str"], item["port"], item.get("product", "-"), item["timestamp"])
        if number == 200:
            break
except shodan.APIError as error:
    print("Shodan:", error)
```

`search_cursor` moves to the next page on its own and uses one credit every 100 results. The limit in the code keeps you from running out of credits by mistake. For many single addresses, InternetDB is the better choice.

## Shodan alternatives

| Service | When to choose it |
| --- | --- |
| Censys | Certificates and hosts described in detail |
| ZoomEye | A second opinion, with good coverage in Asia |
| FOFA | Searching for web panels and applications |
| InternetDB | Quick checks of many IPs, free |

Each one scans the internet at different times. On an important engagement, use at least two: what's missing in one is often in the other.

### Censys vs Shodan: which one should you choose?

Start with **Shodan** if you're looking for devices, cameras or industrial systems, or you want ready-made dorks. It has more public examples and a simple client. Start with **Censys** if you work on certificates or want to map all the machines tied to a domain.

## How to remove your devices from Shodan

Blocking Shodan's addresses isn't enough, because others can still see you. What counts is closing what you don't need.

| What you find | What you do |
| --- | --- |
| Remote desktop, SSH, admin panels | Allow access only through a VPN, with a second factor |
| Databases and the Docker API | Listen only locally or on the internal network, and require a password |
| Cameras, NAS, printers | Remove the port forwarding rule on the router and turn off UPnP (automatic port openings) |
| Site behind a CDN | Have the firewall accept only the CDN's addresses |
| Old version | Update it: hiding it in the banner doesn't close the flaw |

After the fix, request a new scan, which costs one scan credit per IP:

```bash
# Request a new scan after closing the port
shodan scan submit 203.0.113.10
```

If you have no credits, wait for the next scan. A closed service disappears from search after 30 days at most.

### Shodan Monitor: getting alerted when a port opens

Shodan Monitor watches your networks and alerts you when something changes. The Membership covers 16 IP addresses.

```bash
# Create the alert for your network and show its ID
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# Useful alerts: new service, open database, flaw, expired certificate
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# Same thing starting from the domain
shodan alert domain example.com
```

Replace `ALERT_ID` with the code shown by `alert list`. The most important alert is `new_service`, which flags every port that wasn't there before. Add your domain too, because a machine running in the cloud can sit outside your network.

## Is Shodan legal?

**Yes, searching Shodan is legal**, because you're reading data that has already been collected. Things change when you connect to the device.

| What you do | Is it allowed? |
| --- | --- |
| Search and read the results | Yes |
| Check your own IPs, or a client's with their authorization | Yes |
| Log into someone else's service without a password | No: in the United States it can violate the federal Computer Fraud and Abuse Act |
| Try the factory password | No, the same rule applies |

If you happen to find an exposed and dangerous service, don't open it. Notify the owner or CISA with the IP, port and date.

## Frequently asked questions about Shodan

### Can Shodan find my location or my home computer?

Not your exact location. For an IP it shows the country and city, which is an estimate. For your home computer, it sees the router, meaning the public address. A PC behind the router shows up only if someone opened a port toward it.

### How often does Shodan update?

At least once a week. Networks followed with Shodan Monitor are rescanned several times a day.

### Why does a filter return no results?

Usually there's a space after the colon, the quotes are missing, or the filter isn't included in your plan, like `vuln`.

### What does Shodan stand for?

It comes from SHODAN, the rogue artificial intelligence in the video game System Shock. In Japanese martial arts, shodan is the first degree of black belt, but it has nothing to do with the search engine.

### Is Shodan the same as Google?

No. Google reads the content of pages, while Shodan reads the response of services, including those that have no website.

## Sources

- [Shodan Help Center: search syntax, credits, crawling](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center: network monitoring, timeframes, vulnerabilities](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center: property hashes and favicon](https://help.shodan.io/mastery/property-hashes)
