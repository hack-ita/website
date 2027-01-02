---
title: "Dark Web: What It Is, How to Access It and How It Works"
description: What the dark web is, how it differs from the deep web and Tor, the criminal economy that really runs on it, and which Red Room legends are actually true.
image: /dark-web-cose-come-funziona.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - dark web
  - deep web
  - tor
  - onion
  - black hat
slug: dark-web
keyword: dark web
ai_label: translated
---

# Dark Web: Deep Web, Legality and Security

The dark web includes services and content hosted on networks built so they cannot be reached directly from the regular web, like the .onion services of the Tor network, and you can only access them with specific software. It is not a den of criminals by default, and it is not simply “the dangerous part of the internet.” It is a network layer with precise technical properties, anonymity for both publishers and visitors, that can protect a journalist just as well as it can be used to sell stolen data. How it is used determines legality, not access itself.

**In short:**

* **[Deep web](/en/articles/deep-web/)**: everything search engines don't index (email, intranets, databases). Mostly legal and everyday.
* **Dark web**: the part of the deep web you can only reach with dedicated software, built for anonymity.
* **Darknet**: strictly speaking, the overlay network (Tor is the most widespread) that the dark web runs on. In everyday speech, though, the two terms are used as synonyms.
* **Tor**: the most widely used anonymity network for reaching the dark web, using onion routing.
* **.onion**: the address of sites you can reach only inside the Tor network.
* **Legality**: using Tor and accessing the dark web is not a crime. The illegal activities carried out there are.

## Deep web vs dark web: what's the difference?

“Deep web” and “dark web” are used as synonyms almost everywhere, but they describe different layers of the same three-layer model.

| Layer | What it includes | How you access it |
| --- | --- | --- |
| Surface web | Pages indexed by Google and other search engines, what you browse every day | Regular browser |
| Deep web | Everything that is NOT indexed: your email inbox, online banking, online medical records, an internal company database, an article behind a paywall | Direct access or login, no special software |
| Dark web | A specific and much smaller portion of the deep web, built to stay unreachable without dedicated software and to guarantee anonymity for publishers and visitors | Specific software such as Tor Browser |

The deep web is, in the vast majority of cases, perfectly legal and everyday content that is simply not public. Your webmail isn't “dark web” just because Google doesn't index it. Every dark web site is deep web, but the deep web is almost entirely something else.

## How it works: Tor and onion routing

The most common way to reach the dark web is **Tor** (The Onion Router), an anonymity network that grew out of a US Navy project and is now maintained by the Tor Project, a nonprofit organization. The mechanism behind the name is **onion routing**: traffic is wrapped in several layers of encryption, one for each node it will pass through. For a regular website, the circuit goes through three relays: an entry node, a middle node, and an exit node that faces the rest of the internet. Each node removes one layer of encryption and knows only the step before and the step after it, never the whole path.

For .onion services the mechanism changes. The client and the service each build their own three-relay circuit to a randomly chosen **rendezvous point**, for a total of about six hops. There is no exit node, because the connection never leaves the Tor network. That's why onion services stay protected on the publisher's side too, not just the visitor's.

Tor **does not guarantee perfect anonymity**. Truly protecting your identity means not logging into personal accounts, not entering identifying details in forms, not installing plugins or extensions in the browser (they can bypass protections), and not using services like torrents over the network, which still expose your real IP address.

Sites you can reach only inside this network use addresses that end in **.onion** instead of .com or .org. These strings are generated from the service's own cryptographic key and are not registered with an authority like regular domains. They are not part of the regular DNS system: a standard browser doesn't even know how to resolve them, and you can reach them only through the Tor network.

## How to access the dark web safely

The standard way in is to download **[Tor Browser](https://www.torproject.org/)** from the official Tor Project website. It's the only place to download it from, because modified copies distributed elsewhere are a common malware vector. Installation is the same as for any browser. Once it's open, it automatically routes all traffic through the Tor network and lets you visit both regular .com sites (anonymously) and .onion sites. On iPhone, the Tor Project doesn't publish an official app. The alternative it recommends is **Onion Browser**, developed by a third party but explicitly supported by the Tor Project for iOS.

A few practical rules cut most of the real risk:

* **Don't download files** from unknown .onion sites. In this context it's by far the most common infection vector.
* **Don't use your real credentials** or log into personal accounts while browsing the dark web.
* **Don't install plugins or extensions** in Tor Browser. They can undermine the anonymity the network provides by default.
* **Don't trust everything you read.** With no oversight of who publishes, the dark web is fertile ground for scams, even more than for outright illegal content.

On VPNs, here's a clarification that goes against a very common piece of online advice: the Tor Project itself **advises against** pairing a VPN with Tor unless you know exactly how to configure both. A badly done combination can reduce your anonymity instead of increasing it. For normal browsing with Tor Browser, using it alone is already the setup designed to be safe by default.

### Tor vs VPN: they're not the same thing

|  | Tor | VPN |
| --- | --- | --- |
| Routes traffic through | Three (or more) independent relays | A single provider server |
| Reaches .onion sites | Yes | No |
| Who you have to trust | No single node sees the whole path | The VPN provider sees all your traffic |
| Speed | Slower | Usually faster |
| Main goal | Anonymity and resistance to censorship | Connection privacy from your ISP |

A VPN hides your traffic from your internet provider, but the VPN provider itself can see it. Tor spreads trust across several independent nodes, but it's slower and, on its own, doesn't hide from your ISP the fact that you're using Tor. They're tools with different goals, and neither replaces the other.

### Dark web apps for Android and iPhone

On **Android**, the official Tor Browser is available. Install it from the Google Play Store or from the Tor Project website. On **iPhone**, use Onion Browser, the app the Tor Project recommends.

App stores are full of apps called “dark web browser” that have nothing to do with Tor, so always check who publishes them. On your phone the same rules as on a computer apply, with one extra: don't open downloaded files with other apps, because those connect without Tor.

### Checking that Tor Browser is genuine

The Tor Project signs every file. With these commands on Linux, you import its key and check the installer. File names change with each version, so use the ones you downloaded:

```bash
# Import the Tor Browser developers' key
gpg --auto-key-locate nodefault,wkd --locate-keys torbrowser@torproject.org
# Save the key to a file
gpg --output ./tor.keyring --export 0xEF6E286DDA85EA2A4BA7DE684E2C6E8793298290
# Check the signature of the downloaded file
gpgv --keyring ./tor.keyring tor-browser-linux.tar.xz.asc tor-browser-linux.tar.xz
```

If the output shows `Good signature`, the file is the original. With any other result, don't install it.

### Additional security levels

Tor Browser has a built-in security slider (Settings → Privacy & Security → Security Level). At the highest level, it disables JavaScript on all sites. That greatly reduces the attack surface for browser exploits, at the cost of breaking some interactive features of pages. People with higher anonymity needs often go beyond Tor Browser alone. **Whonix** routes all system traffic (not just the browser's) through Tor using two separate virtual machines, so that even a compromised application can't reveal your real IP address by bypassing Tor by mistake. For more occasional use, **Tails**, a live operating system that boots from a USB stick and leaves no trace on the computer you use, is the most widespread alternative.

## What are .onion sites?

A .onion address is generated automatically from the service's public key when the service is created. That's why it looks like a random string of characters (56 characters in the current version of the protocol) instead of a name chosen freely. This design removes the need for a central authority to assign addresses, and anyone can create a .onion service without registering it anywhere. It has a direct consequence for how these sites are found, though: there is no public directory you can search, so an address has to be shared directly or found through a dedicated search engine.

## Where do I find dark web sites?

There's no public directory of .onion addresses, so the most reliable way to find one is to go to the source. Many services publish their .onion address in plain text on their official site, or flag it with **Onion-Location**, a header that Tor Browser recognizes automatically. It offers to redirect you to the .onion version of a site when you visit it from the regular web.

**Dark web search engines.** Dedicated search engines also crawl inside the Tor network. **Ahmia** is one of the best known because it applies explicit filters against content such as child sexual abuse material, a design choice not all dark web search engines share. The structural limit is the same as always: a search engine can only index what it can reach by following known links, and many .onion services stay unreachable precisely because they're designed that way.

Another name that comes up often is **The Hidden Wiki**, one of the best-known and longest-running .onion directories in dark web history. Unlike Ahmia, however, it applies no filter. It mixes links to legitimate services and links to illegal content without distinction, and it has been cloned several times by fake versions designed to steal data from visitors. That's exactly why it's not a good starting point. A filtered search engine or a service's direct source are safer choices.

## Safe .onion sites to visit

**There is no official dark web site.** The dark web has no owner, so anyone who presents themselves as an “official site” or “dark web .com” is using the name to attract visits. What exists instead are well-known sites that also have a .onion version:

| Site | What you find there |
| --- | --- |
| BBC News and Deutsche Welle | News, readable even where it's censored |
| ProPublica, The Guardian, The New York Times | Journalism and investigations |
| SecureDrop | The drop boxes newsrooms use to receive documents anonymously |
| Ahmia | A search engine that filters out the worst content |
| Tor Project | Official programs and guides |

To get there, open the regular site with Tor Browser. If a .onion version exists, a button appears in the address bar to switch to it. That's safer than copying an address from a list, because fake copies change just a few of the 56 characters.

## What you find on the dark web

The content roughly divides into two categories. The second gets far more media coverage than the first, even though it isn't necessarily the most common.

**Legitimate use.** Whistleblowing platforms like SecureDrop, used by outlets such as The New York Times and The Guardian to receive documents from anonymous sources securely, and **GlobaLeaks**, a similar framework also used in anti-corruption work. **OnionShare**, an open-source tool for sharing files anonymously over the Tor network without going through a third-party server. .onion mirrors of sites that want to stay reachable even under censorship: BBC News, ProPublica, and even Facebook maintain their own .onion service for this reason. Forums for activists, political dissidents, and journalists working under regimes that restrict the Tor network itself (China, Russia, Iran, Turkey). A little-known technical detail: not all .onion sites are public in the same way. A service can require an authentication key in addition to the address, staying invisible and inaccessible to anyone who didn't receive the key directly from its operator.

**Illegal use.** Markets selling stolen data, compromised credentials (often the end point of a successful phishing campaign), ready-to-use malware, drugs, weapons and counterfeit goods, and black hat forums where exploits and compromised access are bought and sold. The markets of this kind that became best known to the general public, Silk Road and AlphaBay above all, were dismantled by international police operations, with their operators arrested and their funds seized. Dream Market, on the other hand, stopped operating in 2019 in less clear circumstances. These cases show how unstable criminal marketplaces are: they can suddenly cease operations after law enforcement action, seizures, or decisions by their own operators. The dark web also hosts content and activity of extreme gravity, including material related to child exploitation, which is the subject of investigations and international enforcement operations. These phenomena are beyond the scope of this guide and are mentioned only for completeness.

## Dark web sites

**Note:** The dark web marketplaces named in this article are listed strictly for information, education and research in cybersecurity and threat intelligence. The goal is to document how criminal activity online is evolving, analyze the risks and make readers and professionals more aware of cyber threats. HackITA does not promote, support or encourage the use of these platforms or the purchase of illegal goods and services. We do not provide access links, onion addresses or directions for making transactions.

### Dark web marketplaces tracked in 2026

The dark web is home to many marketplaces used for illegal trade. Some operate internationally, while others mainly serve specific regions or language communities.

Below are some of the marketplaces mentioned most often in the monitoring and analysis published in 2026. They are included purely for documentation and research: a listing here is not a recommendation, a judgment on reliability or an invitation to use them.

### Western and international marketplaces

| Marketplace | Region and general profile | Reported status |
| --- | --- | --- |
| **TorZon Market** | General marketplace with an international presence. | Reported online in November 2026 monitoring; cited by UNODC among the main Western markets still standing. |
| **WeTheNorth** | Marketplace focused mainly on Canada. | Reported online on November 24, 2026. |
| **Black Ops** | General marketplace with a sizable share of digital products. | Reported online on November 24, 2026. |
| **Catharsis** | Marketplace that is part of the international underground market ecosystem. | Reported online on November 24, 2026. |
| **Mars Market** | Marketplace that appeared in the ecosystem left after the earlier large markets broke apart. | Reported online on November 24, 2026. |
| **Vortex** | Marketplace listed in several monitoring directories. | Reported online on November 19, 2026. |
| **Omega** | Marketplace that shows up in monitoring of the underground ecosystem. | Reported online on November 19, 2026. |
| **CannaExpress (CannaEx)** | Niche marketplace listed in specialized directories. | Reported online on November 19, 2026; what it actually sells still needs to be verified. |
| **Atlas Market** | Marketplace covered by systems that monitor underground platforms. | Reported online on November 24, 2026; little public information available. |
| **Flugsvamp 4.0** | Swedish marketplace, also documented in a report by CAN, the Swedish Council for Information on Alcohol and Other Drugs. | Documented in a 2026 report and reported online on November 24, 2026. |
| **DrugHub** | Marketplace associated mainly with the trade in illegal substances. | Status unclear: some monitors report it online, while others listed it as offline in November 2026. |
| **Awazon** | Marketplace that emerged in 2025 and is still mentioned by some specialized directories. | Listed as active by DNM Watch, but poorly documented and without enough independent confirmation. |

### Marketplaces in the Russian-speaking ecosystem

Underground marketplaces are not limited to Western platforms. A very large part of the dark web's criminal economy consists of markets that are mostly Russian-speaking.

According to an analysis published by TRM Labs in October 2026, this ecosystem accounted for about 95% of the economic volume detected across the darknet markets analyzed between January and September 2026, excluding Monero transactions.

| Marketplace | Region and general profile | Documented activity |
| --- | --- | --- |
| **Kraken Market** | One of the main Russian-speaking marketplaces, with a strong presence in Eastern Europe's underground economy. | Identified by TRM Labs as the largest darknet marketplace currently operating in its October 2026 analysis. |
| **Blacksprut** | Marketplace that belongs to the Russian-speaking ecosystem. | About $140 million in transaction volume detected by TRM Labs between January and September 2026. |
| **Mega Darknet Market** | Marketplace in the Russian-speaking ecosystem that emerged after Hydra was shut down. | About $90 million in transaction volume detected over the same period. |
| **OMG!OMG!** | Marketplace associated mainly with the Russian-speaking ecosystem. | About $50 million in transaction volume detected over the same period. |

The figures for these last marketplaces describe transactions observed during the period in question. They are not a real-time check of whether the platforms can be reached.

### How volatile and trustworthy marketplaces are

A listing in a specialized directory does not guarantee that a marketplace is still running, that its operators are who they claim to be or that trade is continuing as normal.

Sudden closures, seizures and so-called *exit scams*, where the operators shut down and take the users' funds with them, also have to be taken into account.

Some of the most significant examples of recent years:

* **Abacus Market**: ceased operations in July 2025, in what was likely an exit scam.
* **Archetyp Market**: taken down in June 2025 by an operation led by German police.
* **DarkMatter**: reported as an exit scam in 2026.
* **Nexus Market**: reported as an exit scam in September 2026.

These cases show how unstable this ecosystem is and how quickly the balance between platforms can shift.

For people who work in cybersecurity and threat intelligence, monitoring these environments can provide useful information on how threats evolve, how compromised data circulates and how organized cybercrime works.

###### *Note on method: the statuses listed reflect observations and reports available on specific dates in November 2026. The information comes from public monitoring and analysis sources, not from any certification of the platforms. No onion addresses, mirrors or access instructions are provided.*

## The underground economy: it's not just drugs

The image of markets selling only illegal substances is outdated. A large share of modern cybercrime revolves around access and data, not physical goods. Understanding how it works helps explain why certain attacks happen in chains instead of as the isolated work of a single criminal.

| What's traded | What it means |
| --- | --- |
| Credentials and session cookies | Usernames, passwords and session tokens stolen through malware, phishing or data breaches. A valid session cookie lets you reuse an already authenticated session without even knowing the password |
| Initial access | Access already gained to a corporate network (VPN, RDP, privileged account), sold by whoever compromised it to whoever will exploit it later. The one who gets in and the one who attacks are often different people |
| Exploits and vulnerabilities | Code or information to exploit flaws not yet fixed (0-day) or already known (n-day). The value varies a lot depending on the severity and spread of the affected software |
| Ransomware leak sites | .onion pages where a group publishes, or threatens to publish, data stolen from a company that refused to pay. This is the model known as double extortion |

This separation of roles (who gets access, who buys it, who runs the attack, who handles the extortion) is one of the most concrete aspects of how organized cybercrime actually works today. It's a supply chain with different specializations, not the work of a lone hacker in a dark room.

### Dark web and Telegram

Part of this trade has moved to **Telegram**, where channels and bots sell stolen cards, passwords and cheap malware. Kaspersky tracked more than 800 channels blocked between 2021 and 2024, and it saw the number of takedowns grow. The highest-value sales still happen on dark web forums, where reputation matters. Telegram, though, is not the dark web. You open it with a regular app, and it's tied to a phone number.

## How to check if your data is on the dark web

You don't need to enter the dark web to find out. Enter your email on **[Have I Been Pwned](/en/articles/have-i-been-pwned/)** (`haveibeenpwned.com`), a free service that tells you which data breaches your email appears in. Google's dark web report no longer exists: scans stopped on January 15, 2026, and the service was shut down on February 16.

If you find your email:

1. Change the password on that site and on every other site where you reused it.
2. Turn on two-factor authentication, starting with your email.
3. Sign out of sessions open on other devices. A new password doesn't always end them.
4. If card data is involved, have your bank block the card.

Removing your data from the dark web isn't possible, and anyone who promises to do it for a fee can't deliver. You can only make it useless. What to do after a data breach is explained in the data breach guide.

## The myth of total anonymity: two things almost nobody knows

Two widespread beliefs about the dark web are wrong in practice, and understanding them is probably the most instructive part of this article.

**Paying in Bitcoin doesn't make you anonymous.** Every transaction stays recorded forever, in plain sight, on the public blockchain, and anyone can look it up. Forensic analysis firms routinely work with law enforcement to trace the flow of funds between wallets. The weak point almost always comes when someone converts cryptocurrency into dollars on a regulated exchange, which by law must identify its users. Several significant court cases, Silk Road included, were solved by following the money on the blockchain, not by breaking Tor.

**A marketplace that works normally is no guarantee of anything.** The most striking case is Hansa Market. When Dutch police took control of it in June 2017, they didn't shut it down. They kept it running undercover for about a month, just as thousands of users of the recently closed AlphaBay (a coordinated takedown called Operation Bayonet) were flocking to it, believing it a safe haven. During those weeks, the Dutch police recorded passwords in plain text, intercepted orders before the messages were encrypted with PGP, and collected more than 10,000 real delivery addresses, which were then shared with Europol. A site that accepts your login and processes an order normally can still, at that moment, be run by people who are already investigating who uses it.

## Lab: creating a test .onion site

To really understand how it works, create your own. You need a Linux machine with a web server that responds only locally:

```bash
sudo apt install tor nginx
```

Add these two lines to the file `/etc/tor/torrc`. They say where to keep the keys and which port to send visits to:

```text
HiddenServiceDir /var/lib/tor/my-website/
HiddenServicePort 80 127.0.0.1:80
```

Check the configuration, restart Tor, and read the address it created:

```bash
sudo -u debian-tor tor --verify-config
sudo systemctl restart tor
sudo cat /var/lib/tor/my-website/hostname
```

The private key sits in the same folder, and anyone who copies it can impersonate your site. Note too that you haven't opened any port on your router, because Tor only makes outbound connections. That's convenient for publishers, and it's also why an attacker can use the same system to keep access to a network.

## Tor in the enterprise: how to spot it and limit it

Attackers use Tor to hide where they connect from and to talk to infected computers. In [MITRE ATT&CK](https://attack.mitre.org/techniques/T1090/003/) it's technique **T1090.003**, multi-hop [proxy](/en/articles/proxy-server/).

Visitors **arriving** on your site from Tor can be identified, because exit nodes are public:

```bash
# Download the Tor exit node addresses
curl -s https://check.torproject.org/torbulkexitlist -o tor-exit.txt
# Count the visits coming from those nodes, address by address
grep -F -w -f tor-exit.txt /var/log/nginx/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

If you see many login attempts from those nodes, block them on the login page. Blocking the whole site, on the other hand, also shuts out people who use Tor for their privacy.

Machines **connecting out** to Tor from the internal network can be spotted by checking the computers themselves: a program such as `tor` or `proxychains` that nobody installed, or continuous encrypted connections to many addresses never seen before. On a server there is almost never a valid reason for that.

## Dark web legends: what's true and what isn't

For years, stories have circulated that gave the dark web its sinister reputation, but they don't hold up well to a fact check.

**The “Red Rooms.”** The most widespread legend claims there are hidden sites where you could watch extreme violence live, paid for in cryptocurrency. Despite dozens of online accounts, there's no reliable public evidence that a Red Room of this kind has ever worked as described. Most documented cases turned out to be scams, in which the victim is asked to pay for a stream that doesn't exist, followed by further demands for money.

**Hitmen for hire.** Over time, several .onion sites have claimed to offer contract killings. The investigations that followed never documented a case in which a murder was actually carried out through one of these services. Nearly all of them turned out to be cons to extract money from people who believed them. In some cases, people who tried to commission a killing ended up prosecuted anyway, for the attempt alone.

**The “secret layers” of the internet.** A story very popular on forums and videos describes the web as divided into ever more hidden and dangerous levels. It doesn't match any real technical structure, since the internet isn't organized in layers. It originated as pure creepypasta, the same category of internet urban legend that the Red Rooms belong to.

The common thread is always the same: fear and curiosity are the perfect bait for a scam. People who enter the dark web expecting the worst often find that the real risk is much more mundane (being scammed, infected, or identified), not the horror stories circulating online.

## Is the dark web illegal?

No, and it's worth being clear about this, because it's the most misunderstood point of the whole topic. Using Tor and accessing the dark web is not a crime in the United States or in most countries around the world. The exceptions are places like China, Russia, Iran and Turkey, where the Tor network itself is restricted or banned. What remains illegal are the specific activities you might carry out once inside: buying illegal goods or services, accessing or distributing prohibited content, committing fraud, or illegally accessing computer systems. These are exactly the same crimes as anywhere else on the internet, not new rules created by the context. “I found this by accident” is not a valid legal defense if, once you've come across illegal content, you knowingly download, keep or redistribute it.

### Can police track you on the dark web?

Yes, and usually without breaking Tor. Known investigations exploit mistakes: an email you used one time too many, a delivery address, a Bitcoin payment, or a site secretly run by police, like Hansa. Opening a legal .onion page won't get you in trouble. Buying, selling or downloading illegal material will.

### Silk Road and Ross Ulbricht: the most famous case

Silk Road is the case that made the dark web known to everyone. Ross Ulbricht launched it in 2011, and it sold mostly drugs, paid for in Bitcoin. In 2013, US authorities shut the site down and arrested him in a public library in California. He was sentenced to life in prison in 2015, and on January 21, 2025, he received a pardon from President Trump. What gave him away were mostly traces left outside Tor: in early posts about the project, he had used an email address containing his name.

## Does the movie *Unfriended: Dark Web* tell the truth?

No. It's a 2018 horror film about a young man who takes a laptop that isn't his and ends up in the sights of a criminal group. It uses real names and real fears, but the paid live violence belongs to the legends explained above.

## FAQ

**What is the dark web?** It's the part of the internet you can only reach with specific software such as Tor, built to guarantee anonymity for both publishers and visitors. It's a small part of the broader deep web, which is everything search engines don't index.

**What's the difference between the deep web and the dark web?** The deep web is all content not indexed by Google (email, databases, company intranets), and it's mostly completely legal and everyday. The dark web is a specific subset of it, accessible only with Tor or similar software and built for advanced anonymity.

**How do you access the dark web?** By downloading Tor Browser from the official Tor Project site, the only safe source, and browsing to .onion addresses just as you would with a regular browser.

**Is it legal to use Tor in the United States?** Yes, on the same legal footing as any other software. Using Tor doesn't make an activity illegal in itself. What can become a crime is the specific behavior, not the tool used to carry it out.

**What is really on the dark web?** A mix of legitimate services for privacy and freedom of information (whistleblowing, mirrors of sites censored elsewhere) and markets or forums dedicated to illegal activity. Media coverage emphasizes the second category far more than actual use of the network warrants.

**Is it risky to visit the dark web?** The main risk isn't legal but practical: malware distributed through downloads, scams on marketplaces with no guarantees, and a total absence of moderation or quality control over any content you find.

**Do you need a VPN to get on the dark web?** No, it isn't necessary. Tor Browser on its own is already designed to be safe by default, and the Tor Project itself advises against pairing a VPN with it unless you know how to configure the two together correctly.

**Does Tor completely hide your identity?** No. It greatly reduces how traceable your traffic is, but logging into personal accounts, entering data in a form, or using a browser plugin can still identify you. Anonymity depends on behavior as well as on the tool.

**Can you use Tor without going to the dark web?** Yes. Most people who use Tor Browser do so to browse the regular web anonymously, without ever visiting a .onion site. Tor and the dark web are not synonyms.

**Does Google index the dark web?** No. .onion sites aren't part of the traditional DNS system and can't be reached by standard search engine crawlers. Dedicated search engines that crawl inside the Tor network are needed.

**Do Red Rooms really exist?** There's no reliable public evidence that a working Red Room exists the way the legend describes. Most documented cases linked to that name turned out to be extortion scams.

**What's the difference between Tor and the dark web?** Tor is the software and network used to reach the dark web anonymously. The dark web is the set of content and services reachable through that network. You can use Tor without ever touching the dark web, but you can't access the dark web without software like Tor.
