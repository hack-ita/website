---
title: Nmapの使い方：コマンド・オプション・脆弱性検出を解説
description: Nmapの使い方を初心者向けに解説。インストール、ポートスキャンのコマンドとオプション一覧、NSEスクリプト、UDPスキャンから、スキャンを検知する方法まで紹介します。
image: /nmap-pentesting-port-scanning-network-recon-nse.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - Port Scanning
  - Nmap
  - Network Enumeration
  - NSE
  - Network Reconnaissance
slug: nmap
keyword: nmap
ai_label: translated
---
**Nmapは、ネットワーク上にどのコンピュータがあり、どのポートが開いているかを調べる無料のプログラムです。** ここではNmapのインストールから最初のスキャン、すぐに使えるコマンドまでを説明します。そのあと、ペネトレーションテストでの進め方、役立つスクリプト、スキャンで残る痕跡も紹介します。

## Nmapは何ができるのか

Nmap（Network Mapper）は、パケットを送ってコンピュータの応答を見る無料のオープンソースプログラムです。その応答から次の4つがわかります。

- どのマシンが起動しているか。
- どの**ポート**が開いているか、つまりどのサービスが接続を受け付けているか。
- 各ポートでどのプログラムが応答しているか、多くの場合そのバージョン。
- 背後にあるOSがおそらく何か。

攻撃者は侵入口を選ぶためにNmapを使います。防御側は、自分が何を開けたままにしているかを確認するために使います。コマンドは同じで、違いは誰から許可を得ているかだけです。

## Nmapのダウンロードとインストール：Windows、Linux、Mac、Android

| システム | インストール方法 |
| --- | --- |
| Windows | **nmap.org**から `setup.exe` をダウンロードします。中にZenmapとNpcapも含まれます |
| Kali Linux | 最初からインストールされています |
| Ubuntu、Debian | `sudo apt install nmap` |
| Mac | nmap.orgの `.dmg` パッケージ |
| Android | Termuxアプリで `pkg install nmap`。rootなしでは一部のスキャンは動きません |

Linuxでは、一覧を更新してから次のようにインストールし、バージョンを確認します。

```bash
sudo apt update && sudo apt install nmap
nmap --version
```

Windowsでは、nmap.orgのインストーラーでインストールしてから、コマンドプロンプトかPowerShellを開きます。このガイドのNmapコマンドはそのまま使えます。ただし`sudo`は付けません。高度なスキャンには、管理者として開いたウィンドウが必要です。

### Zenmapとonline nmap

**Zenmap**は、Nmapの公式のグラフィカルインターフェースです。プロファイルを選び、アドレスを入力すると、実行されるコマンドも表示されるので、始めるのに向いています。

オンライン版のNmapは、運営者のサーバーからスキャンを実行するサイトです。自分のグローバルIPのポートを確認するには便利です。ただし内部ネットワークは見えず、対象も結果も運営者側に残るため、顧客のシステムには使わないでください。

## Nmapの使い方：最初のスキャン

オプションを付けない場合、Nmapはよく使われる上位1,000のTCPポートを調べます。例では対象を`192.168.56.20`（検証用のマシン）とします。まずは次のコマンドから始めます。

```bash
nmap 192.168.56.20
```

どのマシンが起動しているかわからない場合は、まず起動中のマシンを探します。

```bash
nmap -sn 192.168.56.0/24
nmap -sn 192.168.56.0/24 -oG - | awk '/Up/{print $2}' > hosts.txt
nmap -iL hosts.txt
```

`-sn` はポートを見ずにデバイスを探します。2つ目のコマンドは有効なアドレスだけを保存し、3つ目はそのすべてをスキャンします。ローカルネットワークでは、Nmapはpingがブロックされていても動くARPを使います。

## Nmapのオプション一覧：表で確認

| オプション | 内容 | 使う場面 |
| --- | --- | --- |
| `-p 22,80` | 指定したポートだけを調べる | 調べたいポートがわかっているとき |
| `-p-` | TCPの65535ポートすべてを調べる | 本格的なテストでは常に |
| `-F` | よく使われる上位100ポートだけ | 急いでいるとき |
| `-sS` | SYNスキャン、高速。`sudo` が必要 | rootのときの既定の選択 |
| `-sT` | 通常の接続を完了させる。特権は不要 | rootでない、またはプロキシ経由のとき |
| `-sU` | UDPポート | DNS、SNMP、TFTP |
| `-sV` | プログラムとバージョン | ポートは開いているが、何が応答しているかわからないとき |
| `-sC` | 基本的なスクリプト | 特別なリスクなしで最初の情報を得たいとき |
| `-O` | OSの検出 | WindowsかLinuxか、それ以外かを知る必要があるとき |
| `-A` | `-O`、`-sV`、`-sC`、traceroute をまとめて実行 | 検証環境用。ノイズが多い |
| `-Pn` | 「起動しているか」の確認を省略 | pingがブロックされているとき |
| `-n` | DNS名を調べない | 速くしたいとき |
| `-T4` | 速度を上げる | 回線が安定しているとき |
| `--open` | 開いているポートだけを表示 | 結果が多すぎるとき |
| `--reason` | ポートがその状態になった理由を表示 | 結果に納得できないとき |
| `-oA scan` | 3つの形式で保存 | 常に |

## Nmapでポートを指定してポートスキャンする

よくあるケースは、1つのポート、複数のポート、範囲の指定、すべてのポートです。

```bash
nmap -p 22 192.168.56.20
nmap -p 80,443 192.168.56.20
nmap -p 1-1024 192.168.56.20
nmap -p- 192.168.56.20
```

同じポート（例：SSH）をネットワーク全体で探すには次のようにします。

```bash
nmap -p 22 --open 192.168.56.0/24
```

### Nmapのfilteredとclosedの違い

filteredは応答がない状態で、多くはファイアウォールが遮断したものです。closedは、マシンは応答するものの、そのポートで待ち受けるプログラムがない状態です。

| 状態 | 何が起きたか |
| --- | --- |
| `open` | プログラムが接続を受け付けた |
| `closed` | マシンは応答するが、そのポートにプログラムがない |
| `filtered` | 応答なし。多くの場合ファイアウォールが原因 |
| `open / filtered` | Nmapには区別できない。UDPでよく起きる |
| `unfiltered` | ポートには到達できるが、このスキャンでは開いているかどうかわからない |

`--reason` を付けると根拠が見えます。この検証環境のスキャンでは、ポート8888がファイアウォールによって意図的に遮断されていました。

```text
PORT     STATE    SERVICE        REASON
22/tcp   closed   ssh            reset ttl 64
80/tcp   open     http           syn-ack ttl 64
8888/tcp filtered sun-answerbook no-response
```

`-sV` を付けない場合、**SERVICE**列に出る名前は、そのポートでよく使われる名前にすぎません。この例では`sun-answerbook`は関係ありません。

### SYNスキャンとconnectスキャンの違い

![SYNスキャンでは接続が完了しない](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtObWFwIHwg5a++6LGh44Oe44K344OzJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IFNZTjog5o6l57aa44Gn44GN44G+44GZ44GLPyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCBTWU4gQUNLOiDjg53jg7zjg4jplovmlL4mcXVvdDssICZxdW90OzEgJmd0OyAyIHwgUlNUOiDmjqXntprjgpLmi5LlkKYmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iMzIwIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjE0NiIgeTE9Ijc1IiB4Mj0iMTQ2IiB5Mj0iMzA4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQxNCIgeTE9Ijc1IiB4Mj0iNDE0IiB5Mj0iMzA4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTU3LjQ0OCIgeT0iODkiIHdpZHRoPSIyNDUuMTA1IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiBTWU46IOaOpee2muOBp+OBjeOBvuOBmeOBiz88L3RleHQ+CiAgPGxpbmUgeDE9IjE0NiIgeTE9IjEzOCIgeDI9IjQxMCIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTU4LjQxMSIgeT0iMTYyIiB3aWR0aD0iMjQzLjE3OSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gU1lOIEFDSzog44Od44O844OI6ZaL5pS+PC90ZXh0PgogIDxsaW5lIHgxPSI0MTQiIHkxPSIyMTEiIHgyPSIxNTAiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjE4Mi4xIiB5PSIyMzUiIHdpZHRoPSIxOTUuNzk5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiBSU1Q6IOaOpee2muOCkuaLkuWQpjwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMjg0IiB4Mj0iNDEwIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIyNTIiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjE0NiIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+Tm1hcDwvdGV4dD4KICA8cmVjdCB4PSIyODgiIHk9IjI0IiB3aWR0aD0iMjUyIiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0MTQiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuWvvuixoeODnuOCt+ODszwvdGV4dD4KPC9zdmc+Cg==)

`-sS` は途中で止めます。速く、多くのプログラムは接続を記録しません。`-sT` は接続を完了させるため、ログに残りやすくなります。どちらの場合も、ファイアウォールやIDSはパケットを見ています。「stealth」は名前にすぎず、保証ではありません。

## ペネトレーションテストのためのフルスキャン

スクリプトとバージョン検出を付けて最初から全部スキャンすると遅くなります。2段階に分けるのがよいです。まずすべてのTCPポートを見つけ、次に開いているポートだけを詳しく調べます。

```bash
target=192.168.56.20
ports=$(nmap -p- -n -Pn --min-rate 1000 -oG - $target | grep -oP '\d+(?=/open/tcp)' | paste -sd,)
echo $ports
nmap -n -Pn -sV -sC -p $ports -oA scan $target
```

2行目は、開いているポートを変数に入れています。検証用マシンでの結果の一部は次のとおりです。

```text
PORT    STATE SERVICE      VERSION
21/tcp  open  ftp          pyftpdlib 2.2.0
80/tcp  open  http         SimpleHTTPServer 0.6 (Python 3.13.18)
|_http-title: Directory listing for /
445/tcp open  microsoft-ds
| smb2-security-mode:
|   2:0:2:
|_    Message signing enabled but not required
```

読み方を説明します。Webサイトはフォルダのファイル一覧を表示しているので、開いてみる価値があります。SMBは署名が必須になっていないので、このマシンはNTLMリレーの標的になりえます。

> `--min-rate 1000` は検証環境に向いています。遅いネットワークではポートを取りこぼすことがあります。結果がおかしいと感じたら、このオプションを外して再実行してください。

### Nmapでudpをスキャンする

TCPだけで止めると、SNMP、DNS、TFTPを見落とします。UDPは遅くなりがちです。開いているポートが応答しないことが多いためです。まずは役立つポートから始めます。

```bash
sudo nmap -sU --top-ports 20 192.168.56.20
sudo nmap -sU -sV -p 53,67,69,123,161,500 192.168.56.20
```

`-sV` を加えると、怪しいポートが本当に開いているかどうかを確認しやすくなります。

## Nmapのscript（NSE）をサービスごとに使う

スクリプト（**NSE**）は、サービスに対して具体的な質問をします。例えば、FTPが匿名ユーザーを受け付けるか、Webサイトにどんなファイルがあるか、背後にどのWindowsドメインがあるかなどです。次の表は、ポートから次の手順への対応です。

| ポート | コマンド | 次に |
| --- | --- | --- |
| 21 FTP | `nmap -p 21 --script ftp-anon 192.168.56.20` | ポート21 |
| 22 SSH | `nmap -p 22 --script ssh-auth-methods 192.168.56.20` | [SSH](/ja/articles/ssh/) |
| 25 SMTP | `nmap -p 25 --script smtp-commands,smtp-open-relay 192.168.56.20` | ポート25 |
| 80と443 Web | `nmap -p 80,443 --script http-title,http-enum 192.168.56.20` | ffufと[Burp Suite](/ja/articles/burp-suite/) |
| 389 LDAP | `nmap -p 389 --script ldap-rootdse 192.168.56.20` | ldapsearch |
| 445 SMB | `nmap -p 445 --script smb2-security-mode 192.168.56.0/24` | SMBとNetExec |
| 1433 MSSQL | `nmap -p 1433 --script ms-sql-info 192.168.56.20` | ポート1433 |
| 2049 NFS | `nmap -p 2049 --script nfs-showmount 192.168.56.20` | 共有フォルダをマウントする |
| 3306 MySQL | `nmap -p 3306 --script mysql-info 192.168.56.20` | ポート3306 |
| 3389 RDP | `nmap -p 3389 --script rdp-ntlm-info 192.168.56.20` | [ポート3389](/ja/articles/remote-desktop-rdp-port-3389/) |

ほかに役立つ確認が3つあります。DNSのゾーン転送、弱いTLS暗号、SNMPの情報です。

```bash
nmap -p 53 --script dns-zone-transfer --script-args dns-zone-transfer.domain=example.com 192.168.56.20
nmap -p 443 --script ssl-enum-ciphers 192.168.56.20
sudo nmap -sU -p 161 --script snmp-info 192.168.56.20
```

スクリプトを探し、使う前に何をするか確認するには次のようにします。

```bash
nmap --script-help ftp-anon
ls /usr/share/nmap/scripts | grep smb
```

### Nmapで脆弱性を検出できますか?

一部の脆弱性は検出できます。

```bash
nmap -p 445 --script "smb-vuln*" 192.168.56.20
nmap -sV --script vuln 192.168.56.20
nmap -sV --script vulners 192.168.56.20
```

`smb-vuln*` は、MS17-010を含む古いSMBの問題を確認します。MS17-010は、EternalBlueとして知られるものです。`vuln` カテゴリーは実際にいくつかの弱点を試すため、壊れやすいサービスを停止させることがあります。本番環境では、事前に合意を取ってください。

`vulners` は、バージョンをオンラインのCVEアーカイブと照合します。誤検知にご注意ください。多くのディストリビューションは、バージョン番号を変えずに不具合を修正しています。また、このスクリプトはプログラム名とバージョンを外部サービスに送信します。

### ドメインコントローラーを探す

Windowsのネットワークでは、次のポートが同時に開いているマシンを探します。Kerberos、LDAP、SMB、Global Catalog。

```bash
nmap -n -p 88,389,445,636,3268 --open 192.168.56.0/24
```

### トンネル経由でNmapを使う

既に侵害したマシンを経由しないと内部ネットワークに届かない場合は、proxychainsを使います。`-sT` が必要です。プロキシは組み立てたパケットではなく、完全な接続を転送するからです。pingは通らないので、`-Pn` を追加します。

```bash
proxychains4 -q nmap -sT -Pn -n -p 22,80,445 192.168.56.20
```

## ファイアウォールとIDS：実際に効く方法

トリックを試す前に、フィルタリングがあるかを確認します。ACKスキャンは開いているポートを探すものではありません。ファイアウォールがどのポートを通すかを示します。

```bash
sudo nmap -sA -p 80,8888 192.168.56.20
```

| 手法 | コマンド | 効果 |
| --- | --- | --- |
| 速度を落とす | `nmap -T2 --max-rate 10 192.168.56.20` | 最も有効。多くのアラートのしきい値の下にとどまれる |
| 送信元ポート | `sudo nmap --source-port 53 192.168.56.20` | 設定が不適切なファイアウォールにだけ有効 |
| フラグメント化 | `sudo nmap -f 192.168.56.20` | 効果は小さい。最近のファイアウォールはパケットを再構成する |
| デコイ | `sudo nmap -D RND:5 192.168.56.20` | ログを混乱させるが、自分のアドレスはリストに残る |
| Idle scan | `sudo nmap -sI 192.168.56.30 192.168.56.20` | 自分のIPを隠せるが、今では珍しい特性を持つ中継マシンが必要 |

また、ほとんどの人が見落とす点があります。Webスクリプトは、Nmapという名前を名乗ります。検証環境では、`-sV`、`http-title`、`http-enum` を付けた1回のスキャンで、サーバーのログに**2,212件の署名付きリクエスト**が残りました。名前は次のように変えられます。

```bash
nmap -p 80 --script http-title --script-args http.useragent="Mozilla/5.0" 192.168.56.20
```

ただし、リクエストの数は変わらないので、それでも目立ちます。

## スキャン結果の保存と比較

Nmapは何も自動では保存しません。`-oA` を使うと、テキスト、XML、そして`grep` で使いやすい形式の3つのファイルができます。

```bash
nmap -sV -oA scan 192.168.56.20
nmap --resume scan.nmap
xsltproc scan.xml -o report.html
ndiff monday.xml friday.xml
```

`--resume` は中断したスキャンを再開します。`xsltproc` はXMLをブラウザで開けるページに変換します。`ndiff` は2つのスキャンを比較し、何が変わったかを示します。新しく開いたポートに気づくいちばん簡単な方法です。

### myNmap：全手順を1つのコマンドで

CTFや検証環境向けに、**myNmap**を作りました。完全スキャン、バージョン、スクリプト、OS、UDPを順に実行するオープンソースのスクリプトです。エンジンは引き続きNmapです。

```bash
git clone https://github.com/hack-ita/mynmap.git
cd mynmap
chmod +x mynmap
sudo ./mynmap 192.168.56.20
```

## Nmapのスキャンに気づくには

相手側からは次のように見えます。

- **ファイアウォールでは**: 短時間に何十ものポートやマシンに触れる、1つのアドレス。
- **Webサーバーでは**: 404エラーが大量に出て、`Nmap Scripting Engine` という表示。
- **Wiresharkでは**: 接続が完了しない大量のSYNパケット。

```text
GET /HNAP1 Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)
```

防御するには次のようにします。

- **使わないものは閉じる。** 閉じたポートは攻撃されません。
- **すべてを遮断し、必要なものだけ開けるファイアウォールを導入する。** 内部ネットワーク間でも同様です。
- **週に1回、自分でスキャンし**、結果を`ndiff` と比べる。
- **ポート番号の変更を過信しない。** SSHを別のポートに移すとノイズは減りますが、`-p-` で見つけられてしまいます。

## Nmapは違法ですか？

プログラム自体は合法です。自分の機器、検証環境、書面による許可がある場所では使えます。他人のシステムを許可なくスキャンするのは危険な領域です。法律は国によって異なり、プロバイダーがアクセスを遮断することもあります。さらに、スキャン後にシステムへ侵入すれば、その行為が犯罪であることは明らかです。

Nmapの開発者も、必ず書面による許可を得ておくよう勧めています。問題なく試せる場所として、プロジェクトが数回のテスト用スキャンのために用意している**scanme.nmap.org**があります。

## よくあるエラーと対処法

| 問題 | 考えられる原因 | 対処法 |
| --- | --- | --- |
| `Host seems down` | pingがブロックされている | `-Pn` を追加 |
| すべてのポートが`filtered` | ファイアウォール、またはVPNが切断されている | ネットワークを確認してから、`--reason` を試す |
| スキャンが終わらない | `-p-` でスクリプトとバージョンを同時に実行 | 2段階に分ける |
| 存在するはずのサービスが見つからない | 高いポート番号またはUDPにある | `-p-` を試し、その後に`-sU` |
| 権限エラー | `-sS`、`-sU`、`-O` は特権が必要 | `sudo` を使うか、`-sT` |

## よくある質問

**Nmapはセキュリティ上のリスクですか?** PCに入れておくこと自体は問題ありません。古い機器や産業用機器には問題が起きることがあり、単純なスキャンでも止まってしまうことがあります。

**NmapとMasscanはどちらを使うべきですか?** Masscanは巨大なネットワークでは高速で、Nmapはより精密でサービスを識別できます。両方を順に使うことも多いです。

**スキャンにはどのくらい時間がかかりますか?** 数秒から数時間までです。調べるポートの数、マシンの数、ファイアウォールによって変わります。スキャン中にEnterキーを押すと、進捗を確認できます。

**Nmapは脆弱性スキャナーの代わりになりますか?** いいえ。サービスと既知の問題の一部を見つけるものです。完全なチェックには専用のプログラムが必要です。

## 出典

- [Nmap Reference Guide：全オプション](https://nmap.org/book/man-briefoptions.html)
- [Nmap Reference Guide：ポートの状態、ホスト検出、手法](https://nmap.org/book/man-port-scanning-basics.html)
- [Nmap：ダウンロードとZenmap](https://nmap.org/download.html)
