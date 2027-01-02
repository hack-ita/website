---
title: Wireshark とは？使い方・ダウンロード・フィルタ入門
description: Wiresharkの使い方を解説。ダウンロードからインストール、最初のキャプチャ、IPアドレスやポート番号で絞り込むフィルタまで手順つきで紹介します。
image: /wireshark-guide-network-protocol-analyzer-hackita (1).webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - recon
tags:
  - Wireshark
featured: false
slug: wireshark
keyword: wireshark
ai_label: translated
---
**Wiresharkは、ネットワーク上を流れるパケットを1つずつ表示する無料のプログラムです。** この記事では、インストールから最初のキャプチャ、実際に使うフィルタまでを説明します。そのあとは、ペネトレーションテストでパスワードやファイル、ハッシュを見つける使い方と、進行中の攻撃を見分ける方法を紹介します。

## Wiresharkは何ができますか？

Wiresharkは、ネットワーク上を流れるパケットを記録し、1つずつ中身を表示できる**スニッファー**です。無料のオープンソースで、ダウンロードできる版でも機能が制限されることはありません。以前はEtherealという名前でした。

主に次の3つの用途があります：

- **障害の切り分け**：どのパケットが失われ、どの機器が応答しないかがわかります。
- **許可を得たテストでの攻撃**：ネットワークを流れる平文のパスワード、ハッシュ、ファイルを見つけられます。
- **防御**：スキャン、ARPスプーフィング、外部のサーバーと通信を続けるマルウェアを見分けられます。

攻撃者が使うのは2つ目の用途です。すでに侵入したネットワークで、目立たずに通信を盗み聞きして認証情報を集めます。

Wiresharkにできないこともあります。単体では何も突破しません。届いた通信を読むだけです。

## Wiresharkのダウンロード（Windows、Mac、Linux、Portable）

Windows、Mac、Linux、Portable版に対応しています。ダウンロードは公式サイトの**wireshark.org**からだけにしてください。現時点での安定版は5.0.1です。

| 環境 | ダウンロードするもの |
| --- | --- |
| Windows | Windows x64 Installer。ARMプロセッサの場合はArm64 |
| Mac | macOS Universal Disk Image |
| Linux | 使っているディストリビューションのパッケージ |
| USBメモリ | Windows x64 PortableApps |

Windowsでは、インストール中に**Npcap**も入れてください。パケットをキャプチャするための部品です。Npcapがないと、保存済みのファイルは開けますが、リアルタイムの記録はできません。

### Wiresharkのインストール（Ubuntu、Debian、Kali Linux）

[Kali Linux](/ja/articles/kali-linux/)では通常すでに入っています。UbuntuとDebianでは、次のコマンドでインストールします：

```bash
sudo apt update && sudo apt install wireshark
sudo dpkg-reconfigure wireshark-common
sudo usermod -aG wireshark $USER
```

2つ目のコマンドで、一般ユーザーにもキャプチャを許可するか聞かれます。**はい**を選んでください。3つ目のコマンドで、必要なグループにユーザーを追加します。その後いったんログアウトして再ログインしてください。そうしないとインターフェースが表示されません。

### Wireshark Portable、Android、iPhone、オンラインの場合

| 探しているもの | 方法 |
| --- | --- |
| Wireshark Portable | Windows向けのPortableApps版です。リアルタイムでキャプチャするには、やはりNpcapが必要です |
| Android向けのWireshark | 公式アプリはありません。PCAPdroidなら、root化せずにスマートフォンの通信をキャプチャし、PCで開けるファイルに保存できます |
| iPhone向けのWireshark | Macが必要です。スマートフォンをUSBで接続し、`rvi0`のインターフェースを`rvictl`で作成します |
| オンラインのWireshark | ファイルをアップロードして解析するサイトもあります。実際の通信には使わないでください。パスワードが含まれている可能性があります |

iPhoneを接続したMacでは、次のコマンドを実行します：

```bash
rvictl -s DEVICE_UDID
sudo tcpdump -i rvi0 -w trace.pcap
```

「Wireshark」という名前のAPKには注意してください。プロジェクトから配布されたものではありません。

## Wiresharkの使い方：最初のキャプチャ

次の5つの手順で、最初のキャプチャを取れます。

1. Wiresharkを開き、通信が流れているインターフェースをダブルクリックします。Wi-Fi、`eth0`、検証用VPNを使っている場合は`tun0`のいずれかです。
2. 観察したいサイトを開くか、観察したいコマンドを実行します。
3. 赤い四角のボタンを押してキャプチャを停止します。
4. 上部にフィルタを入力します。例は`dns`です。Enterキーを押します。
5. **File**、**Save As**の順に選んで保存します。`.pcapng`形式のファイルができ、あとから開き直せます。

ウィンドウは3つに分かれています。上部はパケットの一覧です。その下には、選んだパケットが層ごとに表示されます。Ethernet、IP、TCP、アプリケーションの順です。最下部には生のバイト列があります。

個々のパケットを読む前に、**Statistics**メニューで全体像を確認しましょう：

- **Protocol Hierarchy**：使われているプロトコルがわかります。FTPやTelnetが見えたら、そこから調べ始めましょう。
- **Conversations**：誰が誰と、どれくらいの量で通信しているかを表示します。
- **Endpoints**：確認できたすべての機器を一覧にします。

## なぜ自分の通信しか見えないのですか？

スイッチが、各ポートにその機器宛てのパケットだけを届けるからです。そのため、どのPCからも見えるのは自分の通信と、ARPやLLMNRのような全体向けのメッセージだけです。他人宛てのパケットも受け取る**プロミスキャスモード**を使っても足りません。そもそもそのパケットは届いていないからです。

残りの通信を見るには、次の3つの方法があります：

| 方法 | 使う場面 |
| --- | --- |
| スイッチのポートミラーリング | ネットワークを管理している場合。スイッチが通信を別のポートへコピーします |
| 対象のマシンでキャプチャ | 対象のサーバーやPCへすでにアクセスできる場合 |
| ARPスプーフィング | 許可を得たテストの場合。被害者に、ルーターは自分だと思わせます |

![ARPスプーフィングでは通信がまず自分の端末を通る](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ5MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvooqvlrrPogIUgfCBXaXJlc2hhcmvjgpLkvb/jgYboh6rliIYgfCDjg6vjg7zjgr/jg7wmcXVvdDssICZxdW90OzIgJmd0OyAxIHwg44Or44O844K/44O844KS5ZCN5LmX44KLJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOiiq+Wus+iAheOBjOmAmuS/oeOCkumAgeOBo+OBpuOBj+OCiyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCDkuK3ntpnjgZnjgosmcXVvdDssICZxdW90OzMgJmd0OyAyIHwg44K144O844OQ44O844GL44KJ44Gu5b+c562UJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IOiiq+Wus+iAheOBq+WxiuOBkeOCiyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0OTEiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEwMCIgeDI9IjEwMS4zMzMiIHkyPSI0NzkiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTAwIiB4Mj0iMjgwIiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIxMDAiIHgyPSI0NTguNjY3IiB5Mj0iNDc5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iOTAuNDU1OSIgeT0iMTE0IiB3aWR0aD0iMjAwLjQyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIOODq+ODvOOCv+ODvOOCkuWQjeS5l+OCizwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMTYzIiB4Mj0iMTA1LjMzMyIgeTI9IjE2MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTEuOTM1OSIgeT0iMTg3IiB3aWR0aD0iMjc3LjQ2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIOiiq+Wus+iAheOBjOmAmuS/oeOCkumAgeOBo+OBpuOBj+OCizwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjIzNiIgeDI9IjI3NiIgeTI9IjIzNiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMzA3LjY0MyIgeT0iMjYwIiB3aWR0aD0iMTIzLjM4MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyODIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIOS4ree2meOBmeOCizwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzA5IiB4Mj0iNDU0LjY2NyIgeTI9IjMwOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjU5LjQ5MyIgeT0iMzMzIiB3aWR0aD0iMjE5LjY4MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIOOCteODvOODkOODvOOBi+OCieOBruW/nOetlDwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjM4MiIgeDI9IjI4NCIgeTI9IjM4MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTAwLjA4NiIgeT0iNDA2IiB3aWR0aD0iMTgxLjE2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSI0MjgiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjUuIOiiq+Wus+iAheOBq+WxiuOBkeOCizwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDU1IiB4Mj0iMTA1LjMzMyIgeTI9IjQ1NSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuiiq+Wus+iAhTwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+V2lyZXNoYXJr44KSPC90ZXh0PgogIDx0ZXh0IHg9IjI4MCIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+5L2/44GG6Ieq5YiGPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNjkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuODq+ODvOOCv+ODvDwvdGV4dD4KPC9zdmc+Cg==)

1つ目のコマンドで、パケットがルーターへ転送されるようにします。そうしないと被害者はネットワークに接続できなくなります。2つ目のコマンドでなりすましを開始します。ここでは`192.168.56.20`が被害者、`192.168.56.1`がルーターです。

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo arpspoof -i eth0 -t 192.168.56.20 -r 192.168.56.1
```

ほかの手法は、ネットワークスニッフィングのガイドにまとめています。

## Wiresharkのフィルタ：キャプチャとディスプレイ

Wiresharkには2種類のフィルタがあり、書き方も異なります。この2つを混同するのが最もよくあるミスです。

| 種類 | 動作するタイミング | 例 |
| --- | --- | --- |
| キャプチャフィルタ | キャプチャの前に適用。除外したものは保存されません | `host 192.168.56.20 and port 80` |
| ディスプレイフィルタ | キャプチャの後に適用。非表示になるだけで、パケットはファイルに残ります | `ip.addr == 192.168.56.20 && tcp.port == 80` |

迷ったら全部キャプチャして、あとからフィルタをかけてください。キャプチャフィルタが役立つのは、ネットワークの負荷が高いときや、`not port 22`で自分の[SSH](/ja/articles/ssh/)セッションを除外したいときです。

### WiresharkでIPアドレスをフィルタする

| 見たいもの | フィルタ |
| --- | --- |
| あるIPの通信すべて | `ip.addr == 192.168.56.20` |
| 送信元IPのみ | `ip.src == 192.168.56.20` |
| 宛先IPのみ | `ip.dst == 192.168.56.20` |
| サブネット全体 | `ip.addr == 192.168.56.0/24` |
| 2台の機器の間の通信 | `ip.addr == 192.168.56.10 && ip.addr == 192.168.56.20` |

### Wiresharkでポート番号とプロトコルをフィルタする

| 見たいもの | フィルタ |
| --- | --- |
| TCPポート1つ | `tcp.port == 443` |
| 送信元ポート | `tcp.srcport == 443` |
| 宛先ポート | `tcp.dstport == 80` |
| UDPポート1つ | `udp.port == 53` |
| 複数のポートをまとめて | `tcp.port in {80, 443, 8080}` |
| プロトコル1つ | `http`、`dns`、`dhcp`、`arp`、`icmp`、`tls`、`quic` |

HTTPSを見たい場合のフィルタ名は`tls`です。ただし一部のサイトはHTTP/3を使い、UDP上で通信します。`quic`を追加しないと表示されません。

### MACアドレス、文字列、AND・OR・NOTでフィルタする

| 見たいもの | フィルタ |
| --- | --- |
| MACアドレス1つ | `eth.addr == 02:00:00:00:00:01` |
| 特定メーカーのネットワークカード | `eth.addr[0:3] == 02:00:00` |
| パケット内の文字列 | `frame contains "password"` |
| 大文字・小文字を問わない文字列 | `frame matches "(?i)passw"` |
| 2つの条件を両方満たす（AND） | `ip.addr == 192.168.56.20 && tcp.port == 443` |
| どちらかを満たす（OR） | `tcp.port == 80 or tcp.port == 443` |
| ノイズ以外すべて（NOT） | `!(arp or dns)` |

MACアドレスの先頭3バイトは**OUI**と呼ばれ、ネットワークカードのメーカーを示します。Wiresharkはメーカー名をすでに表示します。1つのアドレスだけを調べたい場合は、wireshark.orgのOUI Lookupを使えます。MACアドレスは偽装できるので、手がかりとして扱ってください。

> **`!=`に注意**：バージョン3.6以降、`ip.addr != 192.168.56.20`は実際にそのアドレスを除外します。古いガイドには逆のことが書かれています。

## Wiresharkで平文のパスワードを探す

一部のプロトコルは、ユーザー名とパスワードを暗号化せずに送信します。次のフィルタを使うと、目的のパケットにすぐたどり着けます：

| プロトコル | フィルタ | 見つかるもの |
| --- | --- | --- |
| HTTP、ログインフォーム | `http.request.method == "POST"` | フォームの入力欄 |
| HTTP Basic | `http.authbasic` | デコード済みのユーザー名とパスワード |
| Cookie | `http.cookie or http.set_cookie` | 再利用できるセッション |
| FTP | `ftp.request.command in {"USER", "PASS"}` | 認証情報 |
| Telnet | `telnet` | 入力されたすべての内容 |
| POP3 | `pop.request.command == "PASS"` | メールのパスワード |
| IMAP | `imap.request contains "LOGIN"` | ユーザー名とパスワード |
| SMTP | `smtp.req.command == "AUTH"` | Base64形式の認証情報 |
| SNMP | `snmp.community` | コミュニティ文字列（パスワードと同じ役割） |
| LDAP | `ldap.simple` | 単純バインドのパスワード |

パケットが見つかったら、右クリックして**Follow**、**TCP Stream**を選びます。Wiresharkが会話全体を組み立て直します。次は検証環境のFTPセッションです：

```text
220 pyftpdlib 2.2.0 ready.
USER labuser
331 Username ok, send password.
PASS LabPass123
230 Login successful.
```

ファイルが大きい場合は、ターミナル版のTSharkが向いています。1つ目のコマンドは見つかった認証情報を一覧表示し、2つ目はログインフォームを抽出します：

```bash
tshark -r lab.pcapng -q -z credentials
tshark -r lab.pcapng -Y 'http.request.method == "POST"' -T fields -e urlencoded-form.key -e urlencoded-form.value
```

```text
Packet     Protocol         Username         Info
------     --------         --------         --------
4          HTTP basic auth  labuser
31         FTP              labuser          Username in packet: 28
```

最初の列はパケット番号です。Wiresharkでそのパケットを開くと、パスワードが読めます。

## キャプチャからファイルを取り出す

暗号化されていないファイルが通信を流れた場合、Wiresharkはそのファイルを組み立て直せます。**File**、**Export Objects**の順に選び、HTTP、SMB、FTP-DATA、TFTPのいずれかを選択します。ターミナルからは次のとおりです：

```bash
mkdir -p http-files smb-files
tshark -r lab.pcapng -q --export-objects http,http-files
tshark -r lab.pcapng -q --export-objects smb,smb-files
```

スクリプト、設定ファイル、バックアップを探しましょう。ほかのパスワードが含まれていることが多いです。フィルタ`smb2.filename`では、SMB共有で開かれているファイル名を表示できます。抽出したファイルは仮想マシンで開いてください。マルウェアの可能性があります。

## WiresharkからNTLMv2ハッシュを取り出す

WindowsがNTLMで認証するとき、パスワード自体は平文で流れません。ただし、パスワードから計算された応答が流れ、それをオフラインで攻撃できます。必要なのは2つのパケットです。サーバーからのチャレンジと、クライアントからの応答で、`ntlmssp.messagetype == 0x00000003`で探せます。

次のコマンドは、それらの要素を取り出して[Hashcat](/ja/articles/hashcat/)用の形式にまとめます。認証が**1回だけ**の場合に使えます。複数ある場合は、先に会話を切り出してください。

```bash
chal=$(tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000002' -T fields -e ntlmssp.ntlmserverchallenge)
tshark -r lab.pcapng -Y 'ntlmssp.messagetype == 0x00000003' -T fields -e ntlmssp.auth.username -e ntlmssp.auth.domain -e ntlmssp.ntlmv2_response.ntproofstr -e ntlmssp.auth.ntresponse | awk -v c="$chal" '{print $1"::"$2":"c":"$3":"substr($4,33)}' > hash.txt
hashcat -m 5600 hash.txt /usr/share/wordlists/rockyou.txt
```

検証環境でTShark 4.2.2を使った場合、このように得たハッシュはHashcatでクラックでき、テストに使ったパスワードが得られました。ただし、パスワードが長くてランダムな場合は、解読できません。

Active Directoryで役立つ、似たフィルタが2つあります：

- `kerberos.msg_type == 13 && kerberos.etype == 23`：RC4で暗号化されたサービスチケットを表示します。Kerberoastingで狙われるものです。詳細はKerberosのガイドにあります。
- `llmnr or nbns or mdns`：ネットワーク全体に名前を問い合わせるPCを表示します。そこではResponderが本物のサーバーの代わりに応答できます。

## WiresharkでHTTPSの通信は見えますか？

いいえ、ページの中身や入力した内容は見えません。見えるのは、どのサイトと通信しているかです。鍵がなくても、次の情報はかなり得られます：

| フィルタ | 分かること |
| --- | --- |
| `tls.handshake.extensions_server_name contains "example"` | 要求されたサイト名（ECHで隠されていない場合） |
| `tls.handshake.ja4` | 接続しているプログラムのフィンガープリント。マルウェアの識別に役立ちます |
| `dns.qry.name contains "example"` | DNSが暗号化されていない場合に、直前に検索された名前 |

中身を読むには、セッションの鍵が必要です。Firefox、Chrome、curlは、変数`SSLKEYLOGFILE`が設定されていると、その鍵をファイルに保存します。ブラウザを閉じてから、次のコマンドを実行します：

```bash
export SSLKEYLOGFILE=$HOME/keys.log
firefox
```

1. キャプチャを開始し、今開いたブラウザからサイトにアクセスします。
2. **Edit**、**Preferences**、**Protocols**、**TLS**の順に選びます。
3. **(Pre)-Master-Secret log filename**で、`keys.log`というファイルを選びます。
4. `http or http2`でフィルタすると、リクエストとレスポンスが読めるようになります。

この方法は、自分のブラウザや管理しているマシンで使えます。他人のPCの鍵は、通信をキャプチャしても推測できません。作業が終わったらファイルを削除してください。そのファイルを持つ人は、すべてを復号できてしまいます。

## WiresharkでWi-Fiをキャプチャするために必要なもの

Wi-Fiでは、通常は自分の通信しか見えません。ほかの機器の通信を聞くには、**モニターモード**に対応したネットワークカードが必要です。モニターモードは、チャネル上を流れるすべての通信を受信します。対応しているカードはLinuxでは多く、Windowsでは少数です。

WPA2のネットワークも暗号化されたままです。Wiresharkが復号できるのは、パスワードを持っていて、最初の4つのパケット（**ハンドシェイク**）をキャプチャしている場合だけです。ハンドシェイクは`eapol`で探せます。鍵は**Preferences**、**Protocols**、**IEEE 802.11**に入力します。パスワード、コロン、ネットワーク名の順に書きます。WPA3では、パスワードを知っているだけでは他人の通信は読めません。

フィルタ`wlan.fc.type_subtype == 0x0c`は切断パケットを表示します。大量にある場合、誰かがクライアントを切断している可能性があります。

## リモートのコンピュータでキャプチャする

テストでは、GUIのないサーバーのシェルを使うことがよくあります。SSHでそのサーバー上でキャプチャし、リアルタイムで手元のPCから確認します：

```bash
ssh user@192.168.56.20 "sudo tcpdump -i eth0 -U -w - 'not port 22'" | wireshark -k -i -
```

`not port 22`は重要です。これがないと、キャプチャを転送している接続まで取り込んでしまいます。長時間動かし続けるなら、`dumpcap`を使うと、約100 MBのファイルを最新10個だけ残し、ディスクを埋めずにすみます：

```bash
dumpcap -i eth0 -b filesize:100000 -b files:10 -w capture.pcapng
```

## Wiresharkで攻撃を見分ける

ここでは、防御側の視点で同じツールを使います。各フィルタは手がかりにすぎないので、あとで確認してください。

| 疑わしいもの | フィルタ | 確認すること |
| --- | --- | --- |
| ポートスキャン | `tcp.flags.syn == 1 && tcp.flags.ack == 0` | 1つのIPから非常に多くのポートへの通信 |
| ARPスプーフィング | `arp.duplicate-address-detected` | 同じIPに2つのMACアドレス。多くはルーターのもの |
| DNSトンネリング | `dns.qry.name.len > 50` | 同じドメイン配下の、長くランダムな名前 |
| 外部と通信するマルウェア | `tls.handshake.type == 1` | 同じサイトへ一定間隔で接続している |
| Webへのブルートフォース | `http.response.code >= 400` | ログインページでのエラーの連続 |
| ネットワークの不調 | `tcp.analysis.retransmission` | パケットの再送。多くは攻撃ではなく障害です |

マルウェアは、**Statistics**、**I/O Graph**の順に開いて確認します。60秒ごとの正確なピークは、グラフならすぐに分かりますが、パケット一覧では気づきにくいです。不審なDNS名については、DNSトンネリングのガイドに詳しくあります。

## Wiresharkを使う攻撃者から身を守るには

- **すべて暗号化する**：HTTP、Telnet、FTP、単純なLDAPの代わりに、HTTPS、SSH、SFTP、LDAPSを使います。
- **SNMPv3を使う**：暗号化に対応したもので、SNMP v1とv2cの代わりにします。
- **スイッチでDynamic ARP InspectionとDHCP Snoopingを有効にする**：ARPスプーフィングを防ぎます。
- **LLMNRとNetBIOSを無効にし**、SMBの署名を必須にします。
- **Wi-FiではWPA3を使い**、公共のネットワークではVPNを使います。

聞いているだけの相手はパケットを送信しないため、見つけるのはほぼ不可能です。[Nmap](/ja/articles/nmap/)で同じネットワーク上のカードがプロミスキャスモードかどうかを推測することはできますが、結果は手がかりであって証拠ではありません：

```bash
nmap -sn --script sniffer-detect 192.168.56.20
```

## Wiresharkとtcpdumpはどちらがおすすめですか？

用途によって使い分けるのがおすすめです。

| プログラム | 使う場面 |
| --- | --- |
| Wireshark | マウスで会話を理解し、追いかけたいとき |
| TShark | 同じフィルタをスクリプトに組み込みたいとき |
| tcpdump | リモートのサーバーにいて、記録だけしたいとき |
| dumpcap | メモリが少ない中で何時間もキャプチャしたいとき |

一番使いやすい組み合わせは、サーバーでtcpdumpを使って記録し、そのファイルを手元のPCでWiresharkで開く方法です。

## Wiresharkを使うのは合法ですか？

はい、プログラム自体は合法で、自分のネットワークや管理しているマシンでは使えます。ただし、許可なく他人の通信を傍受すると話は別です。日本では通信の秘密が法律で守られているため、書面による許可を取ることが不可欠です。

これは、カフェやホテルのWi-Fiでも同じです。ネットワークが誰でも接続できる状態でも、客の通信を読む許可にはなりません。会社で行う場合は、どのネットワークをキャプチャできるか、ファイルをどのくらいの期間保存するかを書いた書面による指示が必要です。

## よくあるトラブル

| 問題 | 考えられる原因 | 解決策 |
| --- | --- | --- |
| Windowsでインターフェースがない | Npcapがない | Npcapのチェックを入れたままWiresharkを再インストール |
| Linuxでインターフェースがない | `wireshark`グループに入っていない | インストールのコマンドを繰り返し、いったんログアウトして再ログイン |
| フィルタ欄が赤い | キャプチャフィルタの書き方を、ディスプレイフィルタの場所に入れている | `tcp.port == 80`を使い、`port 80`は使わない |
| HTTPのパケットが見えない | サイトがHTTPSを使っている | `tls`または`quic`でフィルタする |
| 自分のPCの通信しか見えない | 間にスイッチがある | ポートミラーリング、または対象のマシンでキャプチャ |

## 練習できる場所

まずは自分のネットワークから始めましょう。サイトを開きながらキャプチャし、DNSのリクエスト、TCPのハンドシェイク、TLSのハンドシェイクを探します。そのあとは、用意されたファイルで練習します。WiresharkのWikiにある**SampleCaptures**ページには、ほぼすべてのプロトコルの例があります。**malware-traffic-analysis.net**には、実際の感染例を使った演習があります。2つ目のサイトのファイルにはマルウェアが含まれている可能性があるので、隔離した仮想マシンを使ってください。

## よくある質問

**Wiresharkは無料ですか？** はい、業務での利用も無料です。機能が増える有料版はありません。

**学ぶのは難しいですか？** いいえ、基本は難しくありません。`ip.addr`、`tcp.port`、`dns`、`http`、`tls`の5つのフィルタだけでも、多くのケースに対応できます。プロトコルを理解するには時間がかかります。

**ChatGPTでWiresharkのキャプチャを解析できますか？** テキストとして書き出した一部を読んだり、フィルタを書いたりする手助けはできます。ただし、フィールド名を間違えることがあります。フィルタの書き方が誤っていると、Wiresharkは赤く表示します。本物の通信はアップロードしないでください。パスワードや個人情報が含まれている可能性があるからです。

**Wiresharkを使っていることは、ほかの人に気づかれますか？** キャプチャだけでは、ネットワーク上に痕跡は残りません。痕跡を残すのはARPスプーフィングと、監視されている会社のPCにインストールされたプログラムです。

## 出典

- [Wireshark User Guide：インストール、キャプチャフィルタとディスプレイフィルタ](https://www.wireshark.org/docs/wsug_html_chunked/ChWorkBuildDisplayFilterSection.html)
- [Wireshark：FAQ、ダウンロード、安定版](https://www.wireshark.org/faq.html)
- [Wireshark Wiki：TLSとWi-Fiの復号方法](https://wiki.wireshark.org/TLS)
