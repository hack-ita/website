---
title: Maltegoとは？使い方・無料版・OSINT調査入門
description: Maltegoとは何か、無料版でできること、ダウンロードと最初の調査手順を解説。TransformとMachineの使い方、OSINTの実例、結果の確かめ方も紹介します。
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
**Maltegoは、ドメイン、メールアドレス、人物、ネットワークに関する公開情報を検索し、つながりを地図のように表示するプログラムです。** 無料で使えるプランがあります。ここでは、インストール、最初の調査、そして調査結果を誤解せずにペネトレーションテストで使う方法を説明します。

## Maltegoとは何ですか？

Maltegoは、OSINT（公開情報を使った調査）のためのプログラムです。ドメイン、メールアドレス、IPアドレスのような始点となるデータを入れると、Maltegoが複数のソースに問い合わせ、関連するものを**地図**として描きます。

データが多く、つながりが重要になる場面で役立ちます。例えば、同じサーバーにある2つのサイト、1人の人物が関わる2つの企業、古くて忘れられたサブドメインなどです。攻撃者は許可されたテストの準備に使い、防御側は自社について公開されている情報を確認するために使います。

プログラムを理解するには、次の5つの用語で十分です：

| 用語 | 意味 | 例 |
| --- | --- | --- |
| **Entity**（エンティティ） | 地図上の1つの点 | `example.com`、IP、メール |
| **Transform** | 1つの点から出発し、別の点を見つける検索 | ドメインから、そのIPアドレスへ |
| **Link** | 2つの点を結ぶ線 | このドメインはこのIPを使う |
| **Pivot** | 見つけたばかりの点から再び調べること | IPから、同じ場所にある他のサイトへ |
| **Machine** | 複数のTransformを順番に実行するもの | ドメインに対するFootprint L1 |

![Maltegoがソースに問い合わせ、線を描く様子](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ4OSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvjgYLjgarjgZ8gfCBNYWx0ZWdvIHwg5YWs6ZaL44K944O844K5JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOODieODoeOCpOODs+OCkuWFpeWKmyZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCBUcmFuc2Zvcm3vvJrkvZXjgYzliIbjgYvjgaPjgabjgYTjgovjgYs/JnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IElQ44CB44Oh44O844Or44CB44K144OW44OJ44Oh44Kk44OzJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IOOBpOOBquOBjOOCiuOBruODnuODg+ODlyZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCDmlrDjgZfjgYTngrnjgbjjga5QaXZvdCZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI0ODkiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjQ3NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjQ3NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNDc3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTAwLjA4NiIgeT0iODkiIHdpZHRoPSIxODEuMTYyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4g44OJ44Oh44Kk44Oz44KS5YWl5YqbPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTM4IiB4Mj0iMjc2IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTguNjYxIiB5PSIxNjIiIHdpZHRoPSIzMDEuMzQ0IiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4gVHJhbnNmb3Jt77ya5L2V44GM5YiG44GL44Gj44Gm44GEPC90ZXh0PgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+44KL44GLPzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjM0IiB4Mj0iNDU0LjY2NyIgeTI9IjIzNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjMwLjQxIiB5PSIyNTgiIHdpZHRoPSIyNzcuODQ3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gSVDjgIHjg6Hjg7zjg6vjgIHjgrXjg5bjg4njg6HjgqTjg7M8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMDciIHgyPSIyODQiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjkwLjQ1NTkiIHk9IjMzMSIgd2lkdGg9IjIwMC40MjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzUzIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiDjgaTjgarjgYzjgorjga7jg57jg4Pjg5c8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM4MCIgeDI9IjEwNS4zMzMiIHkyPSIzODAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9Ijg2LjIxODciIHk9IjQwNCIgd2lkdGg9IjIwOC44OTYiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iNDI2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj41LiDmlrDjgZfjgYTngrnjgbjjga5QaXZvdDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQ1MyIgeDI9IjI3NiIgeTI9IjQ1MyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44GC44Gq44GfPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5NYWx0ZWdvPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+5YWs6ZaL44K944O844K5PC90ZXh0Pgo8L3N2Zz4K)

## Maltegoの価格はいくらですか？

無料で使えるプランがあり、期限はありません。名前はBasicで、Community Edition（略称Maltego CE）が含まれます。2027年1月1日に公式サイトで確認した価格は次のとおりです。

| プラン | 価格 | 月あたりのクレジット |
| --- | --- | --- |
| Basic | 0ユーロ | 200 |
| Basic+ | 0ユーロ、政府機関または組織のメールアドレスがある場合 | 1,000 |
| Entry | 年額3,000ユーロ | 10,000 |
| Professional | 年額7,500ユーロ | 20,000または40,000 |
| Enterprise | 要問い合わせ | 応相談 |

無料版には、すぐに気づく2つの制限があります。**Transformごとの結果は24件まで**、**グラフごとのエンティティは10,000個まで**です。クレジットはMaltegoが販売するデータに使われ、未使用分は月末に失われます。

古いガイドにはClassicやXLという名前が今でも出てきますが、現在の価格ページにはもうありません。業務で無料版を使うなら、先に公式サイトで契約内容を確認してください。

### ライセンスキー、keygen、crackについて

無料版にライセンスキーは必要ありません。アカウント、つまり**Maltego ID**でログインします。「keygen」や「crack」は出所の分からないプログラムで、こうしたものをPCで実行するのは、マルウェアに感染する典型的なパターンです。さらに検索はMaltegoや他の提供元のサーバーを経由するため、改造版で有料データが手に入るわけではありません。

## Maltegoのダウンロードとインストール

公式サイトのmaltego.comからだけダウンロードしてください。64ビットのJava（バージョン8、11、または17）と、8GB以上のRAMが必要です。

| OS | 選ぶもの |
| --- | --- |
| Windows | Javaがまだなければ、Java同梱のEXEファイル |
| Mac | DMGファイル。アプリケーションフォルダにドラッグ |
| Linux | DEB、RPM、またはZIPパッケージ |
| Kali Linux | `apt`で`maltego`パッケージ |

Kaliでは：

```bash
sudo apt update
sudo apt install maltego
```

UbuntuとDebianでは、DEBファイルをダウンロードし、保存したフォルダで次を実行します。ファイル名は実際のものに置き換えてください：

```bash
sudo apt install ./Maltego.deb
```

初回起動時に**Maltego ID**を選び、次に**Online Activation**と**Browser Login**を選びます。ブラウザでログインしてから、プログラムに戻ってください。

## Maltegoの使い方：最初の調査

Maltegoは次の手順で使い始めます。

1. 新しいグラフを開きます。
2. キャンバスに**Domain**エンティティをドラッグし、ドメインを入力します。自分のドメイン、または調査の許可を得ているドメインにしてください。
3. 右クリックすると、ドメインに使えるTransformの一覧が表示されます。
4. まずDNSに関するものを実行します。ネームサーバー、メールサーバー、IPアドレスが見つかります。
5. 興味のある結果を選び、そこを起点にさらに調べます。これがPivotです。

一度に1つのTransformを実行してください。すべてをまとめて実行すると、クレジットを消費し、頼んでいないデータでグラフがいっぱいになります。

### Machine：あらかじめ用意された調査

Machineは複数の手順を自動で実行します。**Run Machine**を押し、1つ選び、ドメインを入力して**Finish**を押します。次のものは最初から含まれていて無料です：

| Machine | 使うタイミング |
| --- | --- |
| Footprint L1 | ドメインの最初の確認 |
| Footprint L2とL3 | より広い調査。整理すべき結果が増える |
| Footprint XXL | ドメインを多く持つ企業 |
| Company Stalker | ドメインに関連するメールアドレス |
| Person - Email Address | 人物のメールアドレス |

L1から始めてください。他のMachineは調査を広げ、その分、間違いも増えます。

## Maltego OSINT：ペネトレーションテストで役立つ3つの調査

例では`example.com`を使っています。同じ手順は、契約書に書かれた範囲でのみ使ってください。

### ドメインから忘れられたサーバーへ

これが最も効果のある調査です。ドメインからサブドメインを探し、名前を見てください。`old`、`dev`、`staging`、`vpn`は、誰も更新していないマシンを示すことが多いです。

優れた情報源はHTTPS証明書です。公開されている証明書はすべて、サイト名とともに誰でも見られる公開ログに記録されます。Maltegoがなくても読めます：

```bash
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u > subdomains.txt
```

見つかったIPアドレスからは[Shodan](/ja/articles/shodan/)に進めます。Shodanを使えば、サーバーに触れなくても、他者がすでに確認したポートやサービスが分かります。

### メールアドレスから人物へ

企業のアドレスから、名前、公開プロフィール、メールの形式（例：名.姓）を割り出せることがあります。この形式は、許可を得たパスワード監査でユーザー一覧を作るのに使います。

メールアドレスが情報流出に含まれていた場合、見つけたのは**手がかりであり、パスワードではありません**。流出内容を確認する必要があります。ハッシュがあれば、オフラインで[Hashcat](/ja/articles/hashcat/)にかけて試せます。メールアドレスしかなければ、そのアカウントが存在していたことが分かるだけです。

### IPアドレスから同じサーバーの他のサイトへ

IPアドレスからは、ネットワークや同じサーバー上の他のサイトに進めます。注意すべきは**共有ホスティング**です。同じアドレスに、他人の数百のサイトが置かれていることがあります。近くにあるからといって、同じ会社のものとは限りません。

## 結果を信じる前に確認する

グラフ上の線は、「あるソースが2つのデータを結びつけた」という意味にすぎません。それが今も正しいことを示すわけではありません。レポートに書く前に、3つ確認してください。どのソースか、いつのデータか、別のソースで裏付けられるか。

ドメインなら3つのコマンドで足ります。最初の2つは公開サービスに問い合わせます。3つ目は**実際にサーバーへ接続する**ため、許可が必要です：

```bash
dig +short example.com A
whois example.com
nmap -Pn -sV -p 80,443 example.com
```

## theHarvesterのデータをMaltegoに取り込む

theHarvesterはメールとサブドメインの収集が速く、Maltegoはそれを見せるのが得意です。両方を組み合わせて使ってください。まず収集し、JSONで保存します：

```bash
theHarvester -d example.com -b crtsh -f harvest
```

次に、このスクリプトを`harvest_to_csv.py`として保存します。ドメインを1列目、見つかったものを2列目に入れた表を作ります：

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

テストファイルでの結果は次のとおりです：

```text
domain,found
example.com,info@example.com
example.com,mail.example.com
example.com,www.example.com
```

Maltegoで**Import | Export**タブを開き、**Import a 3rd Party Table**を選んで、各列の内容を指定します。線はプログラムが自動で描きます。

## PythonでTransformを作る

社内の資産一覧など、独自のソースがある場合は、Maltegoに接続できます。古いガイドでは`maltego-trx`がまだ使われていますが、そのプロジェクトは2026年7月にアーカイブされました。現在のものは**maltego-transforms**で、Python 3.11以降が必要です。

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install maltego-transforms maltego-transforms-std-entities
```

この`project.py`は、ドメインを受け取り、そのIPアドレスを返します：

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

起動し、別のターミナルから、Transformがあるか確認します：

```bash
python project.py
curl -s http://127.0.0.1:3000/transforms
```

テスト環境では、ドメイン`localhost`に対して関数が`127.0.0.1`を返しました。プログラムで使うには、Maltegoにローカルサーバーのアドレスを追加します。そのアドレスは`/seed`で終わります。サーバーは自分のPCだけで動かしてください。そこに届く人は、あなたのソースを使えてしまいます。

## Maltegoは痕跡を残しますか？

通常、対象は何も気づきません。Maltegoは外部のソースに問い合わせるからです。ただし例外が2つあります：

- **一部のTransformは、サイトに接続します**。例えばサイトのコピーやスクリーンショットを取るものです。
- **データ提供元は、何を検索したか、どのアカウントで、いつ行ったかを知っています**。

顧客の仕事では、アカウントとキーを分けてください。Transformを実行する前に説明を読み、作業の終わりにグラフとキーを削除してください。また、公開情報であっても、実在の人の情報を集めていることを忘れないでください。ヨーロッパではGDPRが適用されます。

## 防御：Maltegoで見つかる情報を減らす

- **自分のドメインで年に数回検索し**、結果を比べてください。
- **古いサブドメインを止め**、DNSレコードも削除してください。
- **証明書に機密の名前を入れないでください**。公開ログに残ります。
- **会社のメールアドレスが情報流出に含まれていないか確認し**、関係するパスワードを変更してください。
- **求人票、プロフィール、公開する文書から技術的な詳細を削除してください**。ファイル内に隠れた作成者やソフトウェアの情報は、FOCAで見つけられます。

## Maltegoの代替ツール

| プログラム | 適している場合 |
| --- | --- |
| theHarvester | 素早くメールとサブドメインを集めたいとき |
| [SpiderFoot](/ja/articles/spiderfoot/) | 多くのチェックを自動で実行したいとき |
| Recon-ng | ターミナルで作業し、同じ手順を繰り返したいとき |
| Maltego | つながりを理解して見せる必要があるとき |

どれも少なくとも1つのバージョンは無料で使えます。便利な進め方は、最初の3つのどれかで収集し、Maltegoで整理して、手作業で確認することです。

## よくある問題

| 問題 | 考えられる原因 | 対処法 |
| --- | --- | --- |
| Maltegoが起動しない | Javaがない、またはバージョンが違う | 64ビット版のJava 17をインストールするか、Java同梱のWindowsパッケージを使う |
| 結果がゼロ | キーがない、またはクレジットが切れている | Transformの設定とアカウントを確認する |
| 常に24件 | 無料版の上限 | もっと具体的なデータから始める |
| グラフが読めない | 点が多すぎる | つながりのない点を削除し、複数のファイルに分ける |

## よくある質問

**Maltegoは安全で信頼できますか？** 公式サイトからダウンロードしたプログラムなら安全です。ただし結果はソースに依存するため、必ず確認が必要です。

**Maltegoは合法ですか？** はい。ただし、使い方が重要です。正当な理由なく個人のデータを集めるとプライバシー侵害になることがあり、許可なく見つけたシステムにアクセスしようとすれば犯罪です。

**Maltegoはオンラインで使えますか？** はい、ブラウザ用のMaltego Graphがあります。アカウントで、お使いのプランに含まれているかを確認できます。

**Maltegoはポートスキャンをしますか？** いいえ、それは役割ではありません。Shodanのように他人が集めたデータを表示することはできます。スキャンにはNmapを使ってください。

## 出典

- [Maltego Docs: Community Editionの制限](https://docs.maltego.com/support/solutions/articles/15000018947-what-is-maltego-graph-community-edition-ce-)
- [Maltego Docs: インストール、要件、有効化](https://docs.maltego.com/support/solutions/articles/15000008704-installing-maltego-graph-desktop-)
- [Maltego Docs: Machineとテーブルのインポート](https://docs.maltego.com/support/solutions/articles/15000047415-introduction-to-maltego-machines)
