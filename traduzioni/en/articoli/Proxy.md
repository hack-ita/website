---
title: "Proxy Server Explained: Setup, Free Proxy Risks, Hacking"
description: What a proxy server is, how to set it up on Windows, Android and iPhone, and why only 34.5% of free ones worked. Then SOCKS5 and pivoting, with lab proof.
image: /proxy.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - proxy
  - socks5
  - pivoting
  - tunneling
  - mitmproxy
slug: proxy-server
keyword: proxy server
ai_label: translated
---
A **proxy server** is a computer that sits between you and the internet. You send it your request, it forwards it to the site, and it sends the reply back to you. The site sees the proxy's IP address, not yours. **It is not a VPN.** A proxy usually covers one program, it does not encrypt the traffic on its own, and whoever runs it can see at least which sites you open. Here you'll find how to set one up, what free ones really risk, and how attackers use proxies: Burp, SOCKS, pivoting and session theft.

## What is a proxy server?

In short, a **proxy** is someone who acts in your place, like a **delegate** who votes for you. On the web, a proxy server talks to the site on your behalf. The word shows up outside computers too: a proxy war is a conflict fought through other parties, and in statistics a proxy is a stand-in variable for something hard to measure.

![A request passing through a proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtZb3UgfCBQcm94eSB8IFNpdGUmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgSSB3YW50IHRoZSBzaXRlJiN4Mjc7cyBwYWdlJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IEFza3Mgd2l0aCBpdHMgSVAgYWRkcmVzcyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBSZXBsaWVzIHRvIHRoZSBwcm94eSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBEZWxpdmVycyB0aGUgcGFnZSB0byB5b3UmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzkzIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjcxLjAwMzMiIHk9Ijg5IiB3aWR0aD0iMjM5LjMyNyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIEkgd2FudCB0aGUgc2l0ZSdzIHBhZ2U8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMzgiIHgyPSIyNzYiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzMy4yOTkiIHk9IjE2MiIgd2lkdGg9IjI3Mi4wNjkiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBBc2tzIHdpdGggaXRzIElQIGFkZHJlc3M8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIxMSIgeDI9IjQ1NC42NjciIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI1NC4yOTIiIHk9IjIzNSIgd2lkdGg9IjIzMC4wODIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSZXBsaWVzIHRvIHRoZSBwcm94eTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTYuNTU4MyIgeT0iMzA4IiB3aWR0aD0iMjY4LjIxNyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIERlbGl2ZXJzIHRoZSBwYWdlIHRvIHlvdTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzU3IiB4Mj0iMTA1LjMzMyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+WW91PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qcm94eTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

People use them for very different reasons:

- **Companies and schools:** blocking sites, logging browsing, checking downloaded files.
- **Location:** seeing a site the way it looks from another country.
- **Speed:** keeping a cached copy of pages that are requested often.
- **Websites:** sitting in front of servers, spreading the load and handling HTTPS.
- **Security testing:** stopping a request, changing it and seeing how the application reacts.
- **Attacks:** hiding where the traffic comes from, or reaching an internal network through a machine already compromised.

### What the proxy operator can see

| Traffic | What the proxy can see |
| --- | --- |
| HTTP site | Everything: pages, forms, cookies, passwords. It can even change the response |
| HTTPS site | Site name, timing and amount of data. Not the content |
| HTTPS with its own certificate installed on your device | Everything again, as in the first case |

The last row matters most. If a service asks you to install a **certificate** to use its proxy, you are giving it the power to open your encrypted traffic. That is normal on a managed company computer or in a lab. For a free service, it isn't.

## Types of proxy servers

| Type | Where it sits | What it's for |
| --- | --- | --- |
| **Forward proxy** | In front of users browsing | It's the classic proxy: it goes out to the internet on behalf of users |
| **Reverse proxy** | In front of servers | Receives visitors' requests and routes them to the servers behind it |
| **Transparent proxy** | On the network | Intercepts traffic without you having configured anything |
| **Web proxy** | On a web page | You type an address into the page and the site opens inside it |
| **SOCKS5 proxy** | In a program or on a server | Carries connections of any kind, not just web pages |
| **Residential proxy** | In homes | Exits through a regular user's line, so it looks like an ordinary visitor |
| **Datacenter proxy** | On a rented server | Fast and cheap, but its address is easy to recognize |

Sellers also talk about “anonymous” and “elite” (high anonymity) proxies. The difference lies in the headers, the lines that travel with the request. A proxy can announce itself with `Via` and write your address in `X-Forwarded-For`. An anonymous one doesn't write your address; an elite one doesn't even say it's a proxy. It still knows who you are, though.

### HTTP or SOCKS5: which one to pick

An **HTTP proxy** understands the web. For an HTTPS site, it receives the `CONNECT` command and opens a pipe to the server. A **SOCKS5 proxy** doesn't look at what it carries: it works for browsers, SSH, email and scans. Neither one encrypts the link between you and the proxy, unless the program you use already does.

With SOCKS5 there's one detail that catches many people: **who resolves the site name into an address**. `curl` shows it clearly.

```bash
# The name is resolved by your computer: whoever runs your DNS sees it
curl --socks5 127.0.0.1:1080 http://intranet.example/
# The name is resolved by the proxy: it doesn't leave your computer
curl --socks5-hostname 127.0.0.1:1080 http://intranet.example/
```

In our test with a name that doesn't exist, the first command stopped right away without touching the proxy. With the second, the error showed up on the server on the other end. In Firefox, the same choice is the checkbox **Proxy DNS when using SOCKS v5**.

## Proxy, VPN, and Tor: the differences

| Question | Proxy | VPN | Tor |
| --- | --- | --- | --- |
| What goes through it? | Usually one program | The whole device | The Tor browser or programs you configure |
| Encrypts the link to the server? | Not on its own | Yes | Yes, in layers |
| Who knows who you are and where you go? | The proxy operator | The VPN operator | No single node alone |
| Speed | High, if the server is good | High | Low |
| When to choose it | A test, an app, a company network | Public Wi-Fi, access to work | Anonymity toward the site |

Pick a **proxy** if you only need one program to exit from a different address. Pick a VPN if you want to protect all the traffic on a network you don't trust. Pick **Tor** if nobody, not even the service operator, should be able to link you to the site. How it works is explained in the guide to the [dark web](/en/articles/dark-web/).

None of the three hides you if you log in to your own account. Cookies, logins and browser fingerprint details still identify you even when the IP address has changed.

## What are the risks of a free web proxy?

The biggest risk is that the proxy site fetches the page, rewrites it, and sends you the result. That means it can read what you type, even into the forms of an HTTPS site, because your encrypted connection ends on its server.

A **web proxy** (proxy site, online proxy) is a page with a box: you type an address and the site opens inside it. Nothing to install, and for a public page from another country it may be enough. The limits show up fast: videos that won't play, logins that fail, and endless “I'm not a robot” checks.

Free proxy lists are a different thing: addresses and ports you enter in the settings. A group of researchers tested them every day for 30 months. Out of more than 640,600 free proxies collected from 11 lists:

- only **34.5%** worked at least once;
- **16,923** altered the content of the pages;
- **42,206** seemed to run on MikroTik routers, that is, devices the owner may not know they are sharing.

**What's the best free proxy?** One you run yourself, for example on your own server with `ssh -D`, or the free tier of a provider with a name, a registered location and a clear privacy policy. Never an anonymous address taken from a list. If you really must use one, don't log in to any account, use only HTTPS sites, and don't install certificates or programs. If the browser warns that the certificate is invalid, close it.

### Residential proxies: when the exit is someone's home

A **residential proxy** sells access to home internet connections. Some people agree in exchange for a little money. Many don't know it: the code arrives inside free apps, free VPNs, or TV boxes that are already infected when you buy them.

In January 2026 Google disrupted one of these networks, **IPIDEA**, and counted more than 600 Android apps carrying its code. For someone who ends up on a network like that, the harm is real: a stranger's actions come from their address, and their device becomes a door into the home network.

Be wary of apps that pay you for your “unused bandwidth” and of boxes that promise free streaming for everything.

### Can a proxy unblock sites?

Sometimes, if the block only looks at the address or the DNS. Often not: video platforms, games and streaming services recognize proxy addresses and refuse them. On a school or company network, getting around the filter can break the rules. And illegal content stays illegal even when seen through a proxy.

### Does a proxy work for YouTube?

Sometimes, but it has two clear limits. The first is speed: for 1080p HD video, YouTube [recommends a steady 5 Mbps](https://support.google.com/youtube/answer/3037019), and with a proxy all of that data goes through its server. If the video stutters, lower the quality: at 480p, 1.1 Mbps is enough.

The second is the shared address. When traffic from a network looks automated, Google may [ask you to solve a reCAPTCHA](https://support.google.com/websearch/answer/86640) in Search, and it says this happens with VPNs too.

Don't sign in to your Google account through a web proxy: it rewrites the page, so it can read your password too.

## How do I access a proxy server?

You need two details: the **address** (or host name) and the **port**, for example `proxy.example` and `8080`. Your network admin or the service gives them to you. If the address ends with `.pac` instead, it's a script that picks the proxy by itself: it goes in the automatic configuration setting.

### Proxy on Windows

1. Open **Settings**, **Network & Internet**, **Proxy**.
2. Under **Manual proxy setup**, next to **Use a proxy server**, select **Set up**.
3. Turn the switch on, type the address and port, then **Save**.
4. If there are sites to open without the proxy, add them to the exceptions separated by a semicolon.

VPN connections have their own proxy setting, as the [Microsoft guide](https://support.microsoft.com/en-us/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1) explains. From the terminal, you check it like this:

```powershell
# User proxy: ProxyEnable set to 0 means off
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyEnable"
# Address and port written in the settings
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -Name "ProxyServer"
# Proxy for programs that use WinHTTP, which is a different setting
netsh winhttp show proxy
```

### Proxy on Android

1. Open **Settings**, **Network & internet**, **Internet**.
2. Tap the Wi-Fi network you're connected to: the **Network details** screen opens. Then choose **Edit**.
3. Open **Advanced options**, find **Proxy**, and choose **Manual**.
4. Fill in **Proxy hostname** and **Proxy port**, then save.

These are the names in stock Android. Your phone brand may have changed them, so search “proxy” in Settings. Android itself warns that the browser uses the proxy and that **other apps might ignore it**.

### Proxy on iPhone

1. Open **Settings**, **Wi-Fi**.
2. Tap the **(i)** next to the network you're connected to.
3. Scroll down to the proxy setting and switch to Manual.
4. Enter the server and port, then save.

Here too, it applies only to that network. On cellular data, the proxy isn't used.

### Proxy in the browser and on a Mac

**Chrome** normally follows the system proxy. **Firefox** can have its own: in Settings, under the **General** panel, find the network section and choose **Manual proxy configuration**. That makes it handy for testing, because the rest of the computer keeps going out normally.

On a **Mac**, open **System Settings**, **Network**, pick the service, then **Details** and **Proxies**.

Chrome also accepts a proxy at launch, which is useful for a separate profile:

```bash
# A separate profile that exits through a local SOCKS5 proxy
google-chrome --user-data-dir=/tmp/proxy-profile --proxy-server="socks5://127.0.0.1:1080"
```

### Setting a proxy from the terminal on Linux

```bash
# Just one command
curl -x http://proxy.example:8080 http://example.com/
# All programs in this window that read these variables
export http_proxy=http://proxy.example:8080
export https_proxy=http://proxy.example:8080
# Addresses to reach without a proxy
export no_proxy=localhost,127.0.0.1
# Turns everything off
unset http_proxy https_proxy no_proxy
```

If `curl` seems to ignore the proxy you set, check `no_proxy`: in our test, an address on that list went direct even with the proxy written in the command. `curl --noproxy ''` clears the list.

### How to remove a proxy, and when to worry

Go back to the same screen and turn the switch off, or choose **None** on Android. On iPhone, turn the proxy off from the same setting where you turned it on; in Firefox, choose **No proxy**. If the browser says it can't connect to the proxy server, there's usually an old address still left in the settings.

If you find a proxy at home that you **didn't set**, take it seriously. Some malware sets one to route browsing through its own program. Turn it off, check recently installed programs and extensions, run a scan, and look for a certificate you don't recognize. If it turns back on by itself, something is putting it back. On a company computer, though, it's normal: ask before you touch it.

## Interception proxies: Burp Suite and mitmproxy

From here on, work only on systems you own or have written permission to test. The outputs you see come from our isolated lab, with versions noted where they matter.

An **interception proxy** sits between your browser and the application you're testing. It stops every request, shows it to you in plain text, and lets you change it before it goes out. It's the fastest way to see that a check done only in the page protects nothing: change the price, the ID, or the role after the browser's checks have already passed.

- [Burp Suite](/en/articles/burp-suite/) listens on `127.0.0.1:8080` and has the most complete interface for web applications.
- OWASP ZAP is free and open source.
- mitmproxy works from the terminal and is driven by Python scripts.

```bash
# Regular proxy on port 8080, which prints the requests
mitmdump -p 8080
# Saves all traffic to a file to reopen later
mitmdump -p 8080 -w traffic.mitm
# Sits in front of one server, without configuring the client
mitmdump -p 8082 --mode reverse:http://127.0.0.1:9000
# Captures only one program on the same computer
mitmproxy --mode local:curl
```

### Why HTTPS throws errors, and how to fix it

To read HTTPS, the proxy creates a fake certificate for each site on the fly. The client rejects it until it trusts the authority that signed it. With `curl` and mitmproxy 12.3.2, we saw this:

```text
curl: (60) SSL certificate problem: unable to get local issuer certificate
```

And in the proxy window, the same thing seen from the other side:

```text
Client TLS handshake failed. The client does not trust the proxy's certificate for localhost (tlsv1 alert unknown ca)
```

When you point the client at the proxy's certificate, the request goes through, and mitmproxy becomes the issuer of the site's certificate:

```bash
# Trusts mitmproxy's certificate only for this command
curl -v -x http://127.0.0.1:8081 --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem https://localhost:8443/
```

On a test phone, set the Wi-Fi proxy and open `mitm.it` to download the certificate. On iPhone, you also have to turn on full trust in **Settings**, **General**, **About**, **Certificate Trust Settings**. All the steps are in the [mitmproxy documentation](https://docs.mitmproxy.org/stable/concepts/certificates/).

If the browser works and an app doesn't, there are three usual reasons: the app ignores the proxy, it doesn't trust certificates added by the user, or it uses **certificate pinning** (it accepts only a certificate chosen in advance). An app that refuses to talk to your proxy at that point is well built.

> Remove the test certificate when you're done. Anyone who steals that proxy's private key can pose as any site in front of your device.

## Why hackers use a proxy server: SOCKS and pivoting

Hackers use a compromised computer as a stepping stone, a technique called **pivoting**, to reach a network they can't get to from outside. Our lab has three machines:

| Machine | Address | What it reaches |
| --- | --- | --- |
| Attacker | `10.10.14.5` | Only the pivot |
| Pivot | `10.10.14.20` and `172.16.5.1` | Both networks |
| Internal server | `172.16.5.10` | Only the internal network |

From the attacker's machine, the internal server doesn't respond. Each technique below makes it reachable.

![A SOCKS proxy through the pivot](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU4MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtBdHRhY2tlciB8IFBpdm90IHwgSW50ZXJuYWwgc2VydmVyJnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAyIHwgT3BlbnMgdGhlIHR1bm5lbCBhbmQgYSBsb2NhbCBTT0NLUyBwcm94eSZxdW90OywgJnF1b3Q7ISAxICZndDsgMiB8IEFza3MgZm9yIHRoZSBpbnRlcm5hbCBzZXJ2ZXImI3gyNztzIHBhZ2UmcXVvdDssICZxdW90OyEgMiAmZ3Q7IDMgfCBDb25uZWN0cyBmcm9tIHRoZSBpbnRlcm5hbCBuZXR3b3JrJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IFJlcGxpZXMgdG8gdGhlIHBpdm90JnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFRoZSByZXBseSBnb2VzIGJhY2sgdGhyb3VnaCB0aGUgdHVubmVsJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU4MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU3MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NzEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2NC44NDAxIiB5PSIxMTQiIHdpZHRoPSIyNTEuNjUzIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+MS4gT3BlbnMgdGhlIHR1bm5lbCBhbmQgYTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxNTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPmxvY2FsIFNPQ0tTIHByb3h5PC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI3Mi43MzY3IiB5PSIyMTAiIHdpZHRoPSIyMzUuODYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjMyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiBBc2tzIGZvciB0aGUgaW50ZXJuYWw8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMjU1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5zZXJ2ZXIncyBwYWdlPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMjgyIiB4Mj0iMjc2IiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMjQuMDU0IiB5PSIzMDYiIHdpZHRoPSIyOTAuNTU4IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+My4gQ29ubmVjdHMgZnJvbSB0aGUgaW50ZXJuYWw8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzUxIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5uZXR3b3JrPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzNzgiIHgyPSI0NTQuNjY3IiB5Mj0iMzc4IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNTkuMyIgeT0iNDAyIiB3aWR0aD0iMjIwLjA2NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0MjQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIFJlcGxpZXMgdG8gdGhlIHBpdm90PC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUxIiB4Mj0iMjg0IiB5Mj0iNDUxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzNS4zNzIzIiB5PSI0NzUiIHdpZHRoPSIzMTAuNTg5IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQ5NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gVGhlIHJlcGx5IGdvZXMgYmFjayB0aHJvdWdoPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjUyMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+dGhlIHR1bm5lbDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTQ3IiB4Mj0iMTA1LjMzMyIgeTI9IjU0NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPkF0dGFja2VyPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+UGl2b3Q8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5JbnRlcm5hbDwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5zZXJ2ZXI8L3RleHQ+Cjwvc3ZnPgo=)

### ssh -D: a SOCKS proxy with what's already there

If you have [SSH](/en/articles/ssh/) access to the pivot, you don't need to upload anything.

```bash
# SOCKS proxy on port 1080 of your computer, without opening a shell
ssh -D 1080 -N -f james@10.10.14.20
# Test: the internal page arrives through the pivot
curl --socks5-hostname 127.0.0.1:1080 http://172.16.5.10/
```

`-D` creates the proxy, `-N` runs no commands, `-f` sends SSH to the background. If you find a SOCKS proxy already open on a machine, start with the guide to port 1080. If the pivot can get out but you can't get in, do it the other way around:

```bash
# From the pivot: the SOCKS proxy opens on the attacker's machine
ssh -R 1080 -N -f james@10.10.14.5
```

With only the port after `-R`, SSH acts as a SOCKS proxy: the port opens on your side, and the connections start from the pivot. Use a purpose-made account, since that pivot is holding a key that gets in from your side.

### proxychains: routing tools that don't know about proxies

Proxychains intercepts a program's connections and sends them through the proxy. At the end of `/etc/proxychains4.conf`, add yours and remove the example line:

```ini
[ProxyList]
socks5 127.0.0.1 1080
```

```bash
# Full scan of three ports through the pivot
proxychains4 nmap -sT -Pn -n -p 22,80,443 172.16.5.10
```

From our lab, with proxychains 4.17 and Nmap 7.94:

```text
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:80  ...  OK
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:443 <--socket error or timeout!
[proxychains] Strict chain  ...  127.0.0.1:1080  ...  172.16.5.10:22 <--socket error or timeout!

PORT    STATE  SERVICE
22/tcp  closed ssh
80/tcp  open   http
443/tcp closed https
```

Here's what usually goes wrong:

- **SYN scan (`-sS`)**: it doesn't go through. It builds packets by hand and skips the proxy. In our lab, it replied `failed to determine route`. Use `-sT` instead.
- **Ping and UDP**: proxychains carries only TCP. You need `-Pn`, otherwise the host looks down.
- **Closed or filtered ports**: don't trust the difference; through a proxy, the two cases look the same.
- **Statically compiled programs**, like many written in Go: they ignore proxychains. Look for their own proxy option.
- **Slowness**: pick fewer ports, or upload the scanner to the pivot.

### chisel: a SOCKS proxy inside HTTP

Chisel is a single program that acts as both client and server. The tunnel travels inside a web connection, which helps when the pivot can only get out to browser-style ports.

```bash
# Attacker: waits for the pivot and accepts reverse tunnels
chisel server -p 8000 --reverse --auth user:ChangeMe
# Pivot: connects outward and opens a SOCKS on the attacker's machine
chisel client --auth user:ChangeMe 10.10.14.5:8000 R:socks
```

The server confirms with a line ending in `R:127.0.0.1:1080=>socks: Listening`. From then on, curl and proxychains work as before. Without `--auth`, anyone who finds your port can use the server, so always set it. Without TLS, the first request can be read on the network, and it carries `chisel-v3` in plain text.

### ligolo-ng: a route instead of a proxy

Ligolo-ng doesn't use SOCKS. It creates a virtual network interface on your computer: the internal network becomes a route, and programs work without proxychains.

```bash
# Attacker: starts the server with a certificate they generated
sudo ./proxy -selfcert
# Pivot: connects; no administrator rights needed
./agent -connect 10.10.14.5:11601 -accept-fingerprint CERTIFICATE_FINGERPRINT
```

The certificate fingerprint is printed by the command `certificate_fingerprint` in the server console. Then, still in the console:

```text
session
interface_create --name ligolo
interface_add_route --name ligolo --route 172.16.5.0/24
tunnel_start --tun ligolo
```

In our test, `nmap -sS` gave the same result as the proxychains scan, in less time. The server, however, has to create the network interface, so your **own** computer needs administrator rights. At startup it also warns that the default name `ligolo` in the certificate is a clue for defenders.

### Which one to use

| Tool | Upload to the pivot | Works with `nmap -sS`? | When it makes sense |
| --- | --- | --- | --- |
| `ssh -D` | Nothing | No | You already have an SSH key or password |
| chisel | One file | No | Only web traffic can get out |
| ligolo-ng | One file | Yes | Large network, many tools, long test |

The full method, with several hops one after another, is in the guide to pivoting.

## Finding an open proxy

An **open proxy** accepts requests from anyone. If it sits on a machine with one foot in the internal network, it's a ready-made pivot: no exploit needed, just ask. The ports to check are `3128` (Squid), `8080`, `8888` and `1080` (SOCKS).

```bash
# Looks for proxies on the authorized network
nmap -sV -p 1080,3128,8080,8888 10.10.14.0/24
# Checks whether the proxy really opens an internal address
nmap -Pn -p 8080 --script http-open-proxy --script-args proxy.url=http://172.16.5.10/,proxy.pattern=intranet 10.10.14.20
# The same test by hand
curl -i -x http://10.10.14.20:8080 http://172.16.5.10/
```

In our test, Nmap replied `Potentially OPEN proxy`, and `curl` showed the internal page. The arguments matter: without them, the script tries to reach a site on the internet and may not notice a proxy that only reaches inside.

In the report, write down what you can reach: admin panels, services listening on `127.0.0.1` from the proxy, cloud metadata addresses. It's the same damage as an SSRF (a server tricked into making requests for you). Squid has its own guide: port 3128.

## Reverse proxies: what they do and how they get abused

A **reverse proxy** sits in front of a site's servers. Nginx, HAProxy, Traefik, and networks like Cloudflare do this job: they take the visitor's connection, handle HTTPS, and pass the request to the application. **Nginx Proxy Manager** is a web panel that lets you do this from the browser, and it's popular on home servers.

Trouble starts when the proxy and the application **don't agree on what a request means**.

### X-Forwarded-For: posing as another address

The application behind the proxy always sees the proxy's address. The real one arrives in a header, which the visitor can also send.

```bash
# The visitor declares a made-up address
curl -H 'X-Forwarded-For: 203.0.113.9' http://127.0.0.1:8088/
```

With the most copied Nginx configuration, `$proxy_add_x_forwarded_for`, in our test the application received this:

```text
X-Forwarded-For: 203.0.113.9, 127.0.0.1
```

The fake value is the **first**, the real one is the last. An application that reads the first one gets fooled: it skips attempt limits, allowlists and logs. Try `127.0.0.1` on a panel that only answers locally.

The fix is this: the first proxy in the chain **overwrites** the header, and the application trusts only the proxies it knows.

```nginx
# Throws away what the visitor wrote
proxy_set_header X-Forwarded-For $remote_addr;
```

### A forgotten slash in proxy_pass

```nginx
# Wrong: missing slash after /api
location /api {
    proxy_pass http://127.0.0.1:9000/v1/;
}
```

In our test, when we requested `/api../admin`, the server behind received `/v1/../admin`. If the application resolves the dot-dot segments, you leave the published folder and reach `/admin`. With `location /api/`, the trick doesn't work.

```bash
# --path-as-is stops curl from fixing the path by itself
curl --path-as-is http://127.0.0.1:8088/api../admin
```

When the proxy and the server disagree on **where a request ends**, you get HTTP request smuggling. And if you find the server's real address, maybe from an old DNS record, you can try talking to it without going through the proxy and its protections. That's why the server should accept connections only from its reverse proxy.

## Adversary-in-the-middle: the proxy that steals the session

In an **adversary-in-the-middle** (AiTM) attack, the fake site isn't a copy: it's a reverse proxy in front of the **real** site. The victim sees the genuine page, types the password, and gets past the second factor too. The proxy keeps the session cookie, which is proof that the login already happened.

![Session theft with a reverse proxy](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYzMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtWaWN0aW0gfCBBdHRhY2tlciYjeDI3O3Mgc2l0ZSB8IFJlYWwgc2l0ZSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBPcGVucyB0aGUgbGluayBhbmQgdHlwZXMgdGhlIHBhc3N3b3JkJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAzIHwgUGFzc2VzIHRoZSBwYXNzd29yZCB0byB0aGUgcmVhbCBzaXRlJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IEFza3MgZm9yIHRoZSBzZWNvbmQgZmFjdG9yJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IEVudGVycyB0aGUgY29kZSZxdW90OywgJnF1b3Q7ISAyICZndDsgMyB8IFBhc3NlcyB0aGUgY29kZSBhbG9uZyZxdW90OywgJnF1b3Q7ISAzICZndDsgMiB8IFRoZSBzZXNzaW9uIGNvb2tpZSBzdGF5cyB3aXRoIHRoZSBhdHRhY2tlciZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI2MzMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI2MjEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNjIxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNjIxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzkuOTk0NyIgeT0iMTE0IiB3aWR0aD0iMzAxLjM0NCIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIE9wZW5zIHRoZSBsaW5rIGFuZCB0eXBlcyB0aGU8L3RleHQ+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTU5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5wYXNzd29yZDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE4NiIgeDI9IjI3NiIgeTI9IjE4NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjM1LjYxIiB5PSIyMTAiIHdpZHRoPSIyNjcuNDQ2IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gUGFzc2VzIHRoZSBwYXNzd29yZCB0bzwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPnRoZSByZWFsIHNpdGU8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjI4MiIgeDI9IjQ1NC42NjciIHkyPSIyODIiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIyNC40MzkiIHk9IjMwNiIgd2lkdGg9IjI4OS43ODgiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzI4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBBc2tzIGZvciB0aGUgc2Vjb25kIGZhY3RvcjwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM1NSIgeDI9IjI4NCIgeTI9IjM1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iOTUuMDc4MyIgeT0iMzc5IiB3aWR0aD0iMTkxLjE3NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEVudGVycyB0aGUgY29kZTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQyOCIgeDI9IjI3NiIgeTI9IjQyOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQzLjg5MiIgeT0iNDUyIiB3aWR0aD0iMjUwLjg4MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIFBhc3NlcyB0aGUgY29kZSBhbG9uZzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNTAxIiB4Mj0iNDU0LjY2NyIgeTI9IjUwMSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjMwLjIxNyIgeT0iNTI1IiB3aWR0aD0iMjc4LjIzMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI1NDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjYuIFRoZSBzZXNzaW9uIGNvb2tpZSBzdGF5czwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI1NzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPndpdGggdGhlIGF0dGFja2VyPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNTk3IiB4Mj0iMjg0IiB5Mj0iNTk3IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+VmljdGltPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj5BdHRhY2tlcidzPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+c2l0ZTwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5SZWFsIHNpdGU8L3RleHQ+Cjwvc3ZnPgo=)

Microsoft described a campaign of this kind against more than 10,000 organizations, built with Evilginx2. With the stolen cookie, attackers got into email without logging in again and inserted themselves into payment conversations.

The weak point is one thing: **the address in the bar isn't the right one**. The padlock doesn't help, because the proxy has a valid certificate too. SMS codes and app codes aren't enough. A [passkey](/en/articles/passkey/) or a hardware key is, because it only responds to the domain it was made for.

In an authorized test, you agree in advance on recipients, duration, and how the collected sessions will be ended. How to set it up is in the guide to Evilginx.

## How to spot a proxy or a tunnel on the network

| Signal | What it might be | Where to look |
| --- | --- | --- |
| `sshd` that opens connections to many internal hosts | `ssh -D` | Server connections, SSH log |
| A web connection that stays open for hours | chisel or similar | Corporate proxy and firewall logs |
| `chisel-v3` in a request with `Upgrade: websocket` | chisel without TLS | IDS, network capture |
| Certificate with name `ligolo`, port `11601` | ligolo-ng with default values | TLS logs |
| A single server that tries many internal ports | Scan through a pivot | Internal firewall |
| Successful login from a new place or provider, then strange mailbox rules | Cookie stolen with AiTM | Sign-in logs, mail |

Names and ports can be changed in a minute. Behavior holds up better: a server that has no reason to talk to internal machines and starts doing it.

### Spotting an SSH tunnel from the pivot

```bash
# Open connections, with the program that uses them
sudo ss -tnp state established
# Forwarding attempts that failed or were refused by SSH
sudo journalctl -u ssh | grep -E "connect_to|refused local port forward"
```

In our test, with the proxy in use, the pivot showed the **same process** `sshd` with two connections: one from the attacker and one to the internal server.

```text
10.10.14.20:22      10.10.14.5:48856 users:(("sshd",pid=19230,fd=4))
172.16.5.1:48920  172.16.5.10:80    users:(("sshd",pid=19230,fd=5))
```

After the scan, the log on our pivot also showed the closed ports:

```text
connect_to 172.16.5.10 port 443: failed.
connect_to 172.16.5.10 port 22: failed.
```

### Closing the path

1. Where SSH forwarding isn't needed, set `AllowTcpForwarding no` in `sshd_config`. In our test, the proxy still opened on the attacker's machine, but every request was refused and logged. Anyone with a shell can still upload something else: it's a speed bump, not a wall.
2. **Restrict outbound traffic.** A server should reach only the addresses it needs. Chisel and ligolo-ng connect from the inside out.
3. **Separate the networks**, so a pivot can't see everything.
4. On the corporate proxy, require authentication and block internal destinations and `127.0.0.1`.
5. Against AiTM, use passkeys or hardware keys, and accept sign-ins only from managed devices. If an account has been hit, **revoke the sessions**: changing the password may not be enough.

## Frequently asked questions about proxy servers

### Should I leave the proxy on or off?

At home, off: if you have no proxy to use, you're missing nothing. At work, leave the one your admin set up. The Windows option that **detects settings automatically** is something else, and it doesn't mean you're using a proxy.

### Is using a proxy server legal?

A proxy is an ordinary networking tool: Windows even has a settings screen for it. What matters is what you do with it. Getting into a system without permission is a crime in the United States under the Computer Fraud and Abuse Act, even if you route through ten proxies. For a specific case, ask a lawyer. The operator may have logs that lead back to you.

### How do I know if I'm using a proxy?

Check your device's network settings and Firefox's, which can differ. Then compare your public IP address on a site that shows it, once in the browser and once on the phone over mobile data. A transparent proxy doesn't show up in the settings. One clue is a well-known site's certificate issued by your company instead of a public authority.

## Sources

- [MDN: proxy servers and tunnels](https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Proxy_servers_and_tunneling)
- [Microsoft: using a proxy server in Windows, with the official pages for other systems](https://support.microsoft.com/en-us/windows/usare-un-server-proxy-in-windows-03096c53-0554-4ffe-b6ab-8b1deee8dae1)
- [mitmproxy: certificates, modes, and options](https://docs.mitmproxy.org/stable/concepts/certificates/)
