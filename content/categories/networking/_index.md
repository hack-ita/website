---
title: Networking
seo_title: "Porte e protocolli di rete: le guide al pentest | HackITA"
hero_title: "Porte e protocolli di rete, uno per uno"
description: "Oltre 120 porte spiegate una per una, da FTP a MongoDB, e i protocolli che le usano: a che cosa servono, come si controllano e quando sono un rischio."
image_alt: "Categoria Networking: porte e protocolli di rete"
tutti_label: "Tutte le porte e i protocolli"
url: "categorie/networking"
weight: 40
image: "/images/networking-new.png"
tags: 
    - "Mappe porte"
    - "Servizi comuni"
    - "Protocol notes"
subcategories:
    - porte
    - servizi
    - protocolli
---

Una porta aperta dice quale servizio risponde e, spesso, quale versione. Ogni guida spiega a che cosa serve la porta, come si interroga e quali errori di configurazione la rendono pericolosa. Per il metodo completo parti dalla guida alle [porte TCP e UDP nel penetration test](/articoli/porte-tcp-udp-pentest/).

## Le porte più cercate

| Porta | Servizio | Guida |
|---|---|---|
| 20, 21 | FTP | [Porte 20 e 21 FTP](/articoli/porta-ftp-20/) |
| 22 | SSH | [SSH](/articoli/ssh/) |
| 23 | Telnet | [Porta 23 Telnet](/articoli/porta-23-telnet/) |
| 25 | SMTP | [Porta 25 SMTP](/articoli/porta-25-smtp/) |
| 53 | DNS | [DNS](/articoli/dns/) |
| 80 | HTTP | [Porta 80 HTTP](/articoli/porta-80-http/) |
| 135 | RPC di Windows | [Porta 135 RPC](/articoli/porta-135-rpc/) |
| 389 | LDAP | [Porta 389 LDAP](/articoli/porta-389-ldap/) |
| 443 | HTTPS | [Porta 443 HTTPS](/articoli/porta-443-https/) |
| 445 | SMB | [SMB](/articoli/smb/) |
| 1433 | SQL Server | [Porta 1433 MSSQL](/articoli/porta-1433-mssql/) |
| 3306 | MySQL | [Porta 3306 MySQL](/articoli/porta-3306-mysql/) |
| 3389 | Desktop remoto | [Porta 3389 RDP](/articoli/porta-3389-rdp/) |
| 5432 | PostgreSQL | [Porta 5432 PostgreSQL](/articoli/porta-5432-postgresql/) |
| 5985 | WinRM | [Porta 5985 WinRM](/articoli/porta-5985-winrm/) |
| 6379 | Redis | [Porta 6379 Redis](/articoli/porta-6379-redis/) |

## I protocolli da conoscere prima

[IP](/articoli/ip-internet-protocol/), [TCP](/articoli/tcp/), [UDP](/articoli/udp/), [ICMP](/articoli/icmp/), [ARP](/articoli/arp/), [DHCP](/articoli/dhcp/) e [VLAN](/articoli/vlan/). Con questi sette leggi quasi ogni cattura di [Wireshark](/articoli/wireshark/).

Le guide per trovare le porte aperte sono fra gli [strumenti](/categorie/tools/): comincia da [Nmap](/articoli/nmap/).
