---
title: SpiderFootとは？インストールとOSINTでの使い方
description: SpiderFootは公開情報からドメイン・メール・IPを集めるOSINTツール。導入手順、公式サイト、コマンド、パッシブ調査、結果の読み方を解説します。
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
SpiderFootは無料のオープンソースツールで、OSINT（公開情報の収集）を自動化します。ドメイン、メールアドレス、IPアドレスのいずれかを渡すと、数十のソースに問い合わせて、見つかった情報を結びつけます。自分のコンピューター上で動き、ローカルのWebページからでも、ターミナルからでも使えます。以下のコマンドはバージョン4.0向けで、Kali、またはPython 3を使ったソースコードからの導入を前提にしています。使うのは検証環境か、書面で許可を得た対象だけにしてください。

## SpiderFootでできるOSINT：何が見つかり、どう動くのか

SpiderFootは1つのデータから出発して、ほかのデータを次々に導き出すツールです。**モジュールの結果は、そのまま次のモジュールの出発点になります**。モジュールとは、ソースに問い合わせたり処理を行ったりする部品のことです。そこで得られるデータを「イベント」と呼びます。

![ドメインからポートまで](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvoh6rliIYgfCBTcGlkZXJGb290IHwg5YWs6ZaL5oOF5aCx5rqQJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOODieODoeOCpOODsyBleGFtcGxlLmNvbSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCDoqLzmmI7mm7jjgahETlMmcXVvdDssICZxdW90OzMgJmd0OyAyIHwg44K144OW44OJ44Oh44Kk44OzIGRldi5leGFtcGxlLmNvbSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCDjgrXjg5bjg4njg6HjgqTjg7Pjga5JUOOCouODieODrOOCuSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCBTaG9kYW7jgafnn6Xjgonjgozjgovjg53jg7zjg4gmcXVvdDssICZxdW90OzIgJmd0OyAxIHwg57WQ5p6c44Go55u46ZaiJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU2MiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iNTUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iNTUwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSI1NTAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2NS45OTU3IiB5PSI4OSIgd2lkdGg9IjI0OS4zNDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDjg4njg6HjgqTjg7MgZXhhbXBsZS5jb208L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMzgiIHgyPSIyNzYiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI4Ni44NDIiIHk9IjE2MiIgd2lkdGg9IjE2NC45ODMiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiDoqLzmmI7mm7jjgahETlM8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIxMSIgeDI9IjQ1NC42NjciIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI3OC4xNzUiIHk9IjIzNSIgd2lkdGg9IjE4Mi4zMTciIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiDjgrXjg5bjg4njg6HjgqTjg7M8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj5kZXYuZXhhbXBsZS5jb208L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMDciIHgyPSIyODQiIHkyPSIzMDciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzMC40MSIgeT0iMzMxIiB3aWR0aD0iMjc3Ljg0NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIzNTMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIOOCteODluODieODoeOCpOODs+OBrklQ44Ki44OJ44Os44K5PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIzODAiIHgyPSI0NTQuNjY3IiB5Mj0iMzgwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzUuMjI1IiB5PSI0MDQiIHdpZHRoPSIyNjguMjE3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQyNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gU2hvZGFu44Gn55+l44KJ44KM44KL44Od44O844OIPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDUzIiB4Mj0iMjg0IiB5Mj0iNDUzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxMTkuMzQ2IiB5PSI0NzciIHdpZHRoPSIxNDIuNjQyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQ5OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Ni4g57WQ5p6c44Go55u46ZaiPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSI1MjYiIHgyPSIxMDUuMzMzIiB5Mj0iNTI2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7oh6rliIY8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPlNwaWRlckZvb3Q8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7lhazplovmg4XloLHmupA8L3RleHQ+Cjwvc3ZnPgo=)

- **検索できるもの：** ドメインまたはサブドメイン、ホスト名、IPアドレス、CIDR形式のネットワーク（アドレスのブロック）、ASN（ネットワーク運用者を識別する番号）、メール、電話番号、ユーザー名、人名、Bitcoinアドレス。
- **見つけられるもの：** サブドメイン、メール、SNSのプロフィール、クラウドのバケット（オンラインのストレージ領域）、情報漏えい、ポート、文書のメタデータ、Tor経由で得られる[ダークウェブ](/ja/articles/dark-web/)上の結果。
- **役立つ人：** ペネトレーションテスト（許可を得て行う模擬攻撃）で標的の情報を集める人と、自社の防御を担当し、外部に何が公開されているかを把握したい人。

検証環境では、バージョン4.0.0で232モジュールが表示されました。そのうち85個はAPIキー（外部サービスを使うための個人用のコード）を必要とします。キーがなくても始められます。多くのモジュールはキーなしで動き、キーを求めるサービスの多くには無料プランがあります。

SpiderFootは脆弱性を悪用するツールではありません。確認すべき手がかりの一覧を作るツールです。

## SpiderFootのダウンロードとインストール方法

Kaliではパッケージを使うのが最短です。Python 3が動く別のシステムではソースコードを使います。コマンド名は、Kaliでは`spiderfoot`、ソースコードからの場合は`python3 ./sf.py`と変わりますが、オプションは同じです。

### Kali Linux

```bash
# Kaliへのインストール
sudo apt install spiderfoot

# Webページ。自分のコンピューターからのみアクセス可能
spiderfoot -l 127.0.0.1:5001
```

ターミナルは開いたままにして、ブラウザで`http://127.0.0.1:5001`を開きます。パッケージには`spiderfoot-cli`も入っています。これは起動済みのSpiderFootに接続するもので、ターミナルからスキャンを実行するだけなら`spiderfoot`コマンドで十分です。

### ソースコードから

```bash
wget https://github.com/smicallef/spiderfoot/archive/v4.0.tar.gz
tar zxvf v4.0.tar.gz
cd spiderfoot-4.0
pip3 install -r requirements.txt
python3 ./sf.py -l 127.0.0.1:5001
```

`pip3`で必要なライブラリがインストールされます。起動時にモジュールが読み込まれない場合は、まずこの手順がエラーなしで終わったかを確認してください。

### Docker

Docker Hubにはプロジェクト公式のイメージはありません。`docker pull spiderfoot/spiderfoot`を書いているガイドは、今は存在しない名前を指しています。イメージ（コンテナの元になるパッケージ）は、フォルダにある準備済みのファイルを使ってソースコードから作成します。

```bash
# フォルダspiderfoot-4.0の中
docker build -t spiderfoot .

# ポートは自分のコンピューターにだけ公開し、結果はボリュームに保存
docker run -p 127.0.0.1:5001:5001 -v spiderfoot-data:/var/lib/spiderfoot spiderfoot
```

`-p`の`127.0.0.1`は外さないでください。`5001:5001`だけだと、Dockerはすべてのインターフェースでポートを開くため、同じネットワーク上の人が、パスワードなしで起動するページにアクセスできてしまいます。

### WindowsとAndroidでのSpiderFootの使い方

Windowsでは、仮想マシン上のKali、またはDockerコンテナを使うのが簡単です。スマートフォン向けには、プロジェクトがアプリもAPKファイルも配布していません。同じ名前のものを見つけても、プロジェクトからのものではありません。ただし、パスワードを設定したうえで、自分のコンピューターで起動しているSpiderFootをスマートフォンのブラウザから開くことはできます。

## 公式サイト、オンライン版、SpiderFoot HX

公式のプロジェクトは[smicallefのGitHubページ](https://github.com/smicallef/spiderfoot)にあります。安全で手軽なのはKaliのパッケージです。Googleでは最初に別のサイトが出ることが多いので、今どのサイトにいるか確認してください。

| アドレス | 内容 |
| --- | --- |
| github.com/smicallef/spiderfoot | 元のコード。ダウンロード元 |
| spiderfoot.net | 旧サイト。現在はIntel 471（SpiderFootを買収した会社）に転送される |
| spiderfoot.tools | オンラインサービス。プロジェクトとの関係はないと明記している |
| spiderfoot.xyz | 独立系のガイド |

**SpiderFoot HX**は、会社が運営していたオンライン版でした。今はそのページはありません。無料の元のバージョンは、サイトを通して使うものではなく、インストールして使うものです。同じ名前のオンラインサービスに顧客のドメインやメールアドレスを入力する前に、検索内容がそのサービスのシステムに残ることを覚えておいてください。

## SpiderFootの使い方：最初のスキャンでどのモードを選ぶか

最初のスキャンでは**Passive**を選びます。対象も、その関連先にも接触せずにデータを集めるモードです。

1. GUIで`New Scan`を開き、スキャンに名前を付けます。
2. 対象を入力します。例：`example.com`
3. モードを選ぶか、個別のモジュールを選択します。
4. `Run Scan Now`を押します。
5. `Browse`を開くと、データの種類ごとに結果を確認できます。

| モード | 内容 | 対象に接触するか | 使う場面 |
| --- | --- | --- | --- |
| Passive | 対象に接触しないモジュールだけを有効にする | いいえ | 最初の調査や、直接の接触が禁止されている場合 |
| Footprint | 対象がインターネット上に見せている情報を探す | はい。対象のWebページに頻繁にアクセスする | 接触の許可がある企業の全体像を把握する |
| Investigate | 少し情報を集め、ブラックリストや悪性サイトの情報源に問い合わせる | 可能性あり。モジュールを確認すること | 不審なドメインやIP |
| All | すべてのモジュールを有効にする | はい | 待てる場合の網羅的な収集 |

Footprintは無害そうな名前ですが、対象がログで確認できるアクセスを発生させます。Passiveでも、外部のサービスにはあなたのリクエストが届き、APIキーと関連付けられることがあります。案件では、その顧客専用のキーを使い、終わったら失効させてください。

所要時間は、有効にしたモジュール、対象の規模、APIの制限によって変わります。

## SpiderFootのログイン：パスワードを設定する方法

SpiderFootには初期設定のログイン情報がありません。**基本のWebページはパスワードなしで開きます**。ログインを有効にするには、SpiderFootのデータフォルダに`passwd`という名前のファイルを作り、次の形式で1行書きます。

`user:password`

このファイルがあると、SpiderFootはユーザー名とパスワードを求めます。パスワードはファイル内に平文で保存されるため、ほかで使っていないものを選んでください。一人で作業するなら、`127.0.0.1`でのみ待ち受けるように設定してください。パスワードのないページに届く人は、結果を読めてしまいます。

## SpiderFootをターミナルから使い、結果を保存する

スキャン結果を保存するには、`>`の後にファイル名を付けます。**`-f`オプションはファイルを指定するものではありません**。`-t`で指定したデータの種類だけを表示するものです。

```bash
# ターミナルからのパッシブスキャン。結果はCSV
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# 選んだモジュールだけ：証明書、WHOIS、メール
spiderfoot -s example.com -m sfp_crt,sfp_whois,sfp_email -o json -q > results.json

# モジュールとデータ種類の一覧
spiderfoot -M
spiderfoot -T
```

| オプション | 効果 |
| --- | --- |
| `-s` | 対象 |
| `-u` | 用途に応じてモジュールを選ぶ：`all`、`footprint`、`investigate`、`passive` |
| `-m` | 列挙したモジュールだけを使う |
| `-t` | 指定したデータの種類を求める。モジュールは自動で選ばれる |
| `-f` | `-t`で指定した種類だけを表示する |
| `-x` | 対象を直接受け付けるモジュールだけを使う |
| `-o` | 形式：`tab`、`csv`、`json`のいずれか |
| `-q` | **エラーを含め**、メッセージを表示しない |
| `-max-threads` | 同時に動かすモジュールの数 |

中身が空のファイルは、対象が安全であることを示すわけではありません。`-q`を付けずにコマンドを再実行してください。エラーがあった場合、それが表示されます。

## サブドメインを探す：パッシブな収集からDNSへの試行まで

サブドメインは、攻撃者に対してどのシステムが存在するかを示してしまいます。`dev`、`staging`、`admin`、`vpn`のような名前は、テスト環境や入口を示すことがあるので、最初に確認する価値があります。

以下の3つのコマンドのうち、**パッシブなのは最初の1つだけです**。2つ目は対象に接触するモジュールも有効にすることがあり、3つ目は確実に接触します。

```bash
# 最初の調査：対象に触れないモジュールだけ
spiderfoot -s example.com -u passive -o csv -q > passive.csv

# サブドメインだけ。ドメインから直接動くモジュールのみ。対象に触れる可能性あり
spiderfoot -s example.com -t INTERNET_NAME -f -x -q

# よくある名前を試す。このモジュールは対象に触れる
spiderfoot -s example.com -m sfp_dnsbrute -o csv > active.csv
```

1つ目のコマンドは、すべての種類のデータを保存します。2つ目では、名前だけを表示するのは`-f`で、`-t`はデータの種類に応じてモジュールを選びます。対象に接触するかどうかは考慮しません。`-x`オプションはノイズを減らしますが、連鎖も止まります。途中で見つかったデータだけを扱うモジュールは使われなくなります。接触が禁止されているなら、1つ目で止めてください。

CSVの各行は4つの部分からなります。モジュール、データの種類、出発点のデータ、見つかったデータです。次のコマンドで、サブドメインだけを重複なしで残します。

```bash
# CSVから重複のないサブドメイン一覧を作成
grep ',Internet Name,' passive.csv | cut -d, -f4 | sort -u > subdomains.txt
```

| モジュール | 得られるもの | 対象に接触するか |
| --- | --- | --- |
| `sfp_crt` | crt.shの古い証明書に含まれる名前 | いいえ |
| `sfp_certspotter` | CertSpotterの証明書から得られる名前 | いいえ |
| `sfp_dnsbrute` | よくある名前のサブドメイン | はい |
| `sfp_dnszonexfer` | サーバーがゾーン転送を許可している場合の完全なDNSリスト | はい |
| `sfp_spider` | Webページに含まれるデータ | はい |
| `sfp_subdomain_takeover` | ほかの誰かに取得される可能性のあるサブドメイン | はい |
| `sfp_s3bucket` | 対象の名前を含むAmazon S3バケット。中身の一覧取得も試みる | いいえ。Amazonに接触する |
| `sfp_archiveorg` | Wayback Machineの古いファイルバージョンと興味深いページ | いいえ |

古い証明書で見つかった名前は、もう存在しないことがあります。検索範囲を広げるには、サブドメイン列挙に特化したAmassの結果と照らし合わせてください。

## メール、ユーザー名、情報漏えいの調査

SpiderFootでメールアドレスを調べるには、Webページ上で、または`-s`の後に、対象としてそのアドレスを入力します。ドメインから始める場合は、その企業のアドレスを探すことになります。

- `sfp_email`はメールアドレスを収集します。
- `sfp_hunter`はhunter.ioにドメインのメールアドレスを問い合わせます。
- `sfp_accounts`は、同じユーザー名を約200サイトで検索します。
- `sfp_github`は、関連する公開リポジトリを検索します。
- [Have I Been Pwned](/ja/articles/have-i-been-pwned/)へのリンクは、そのメールアドレスが既知の情報漏えいに含まれていることを示します。

攻撃者はこうしたデータから、社内アドレスの形式を推測し、狙う相手を選びます。攻撃手法の公開カタログであるMITRE ATT&CKは、この種のアイデンティティ情報の収集をT1589と呼んでいます。

情報漏えいに含まれるメールアドレスがあっても、**そのパスワードがまだ使えるとは限りません**。日付を確認し、データが平文かハッシュ（パスワードの指紋のようなもの）かを見てください。ハッシュは復号できません。パスワードは、同じハッシュになる候補を試し続けるクラックによって得ることになります。パスワードの使い回しを確かめるのは、案件でそれが許されている場合だけです。2つのサイトで同じユーザー名でも、別人のものかもしれません。

## 結果の読み方：相関は証拠ではない

まず相関結果から見て、それを生んだデータに戻ってください。バージョン4.0からは、37個の組み込みルールが結果を読み取り、注意すべきものを知らせます。どの通知も、手作業で確認すべき手がかりです。

| ルール | 示唆すること | 確認すること |
| --- | --- | --- |
| `database_exposed` | インターネットに公開されたデータベース | まだ応答するか、誰の持ち物か |
| `remote_desktop_exposed` | 到達可能なリモートデスクトップ | 今日そのポートが開いているか |
| `cloud_bucket_open` | 公開されたクラウドストレージ | 本当に対象のものか |
| `dns_zone_transfer_possible` | DNSが名前のリストを返す | サーバーがその要求を受け付けるか |
| `dev_or_test_system` | テスト用のシステム | 稼働中で、実データを含むか |
| `outlier_webserver` | ほかと違うサーバー | 忘れられたシステムでないか |
| `open_port_version` | ポートがバージョンを明かしている | 表示されたバージョンが本当か |
| `email_in_multiple_breaches` | 複数の情報漏えいに含まれるメール | 日付と流出したデータの種類 |

リスクレベルはルールに書かれたもので、対象を測定した結果ではありません。INFOは脆弱性を示すものではありません。

誤解されやすいデータが2種類あります。

- `WEBSERVER_BANNER`はサーバーが名乗るテキストです。「Apache 2.4」と表示されていても、それは確認すべき箇所を示すだけで、サーバーが脆弱であることを意味しません。
- `CO_HOSTED_SITE`は、同じIP上の別のサイトを示します。同じホスティングの顧客かもしれません。確認が取れないなら、テストの対象からは外してください。

## ペンテストでのSpiderFoot：ホストとポートの確認

SpiderFootの後は、どのサブドメインが応答するか、次にどのポートとサービスが開いているかを確認します。ここからは対象に直接接触します。これはアクティブスキャン（T1595）であり、対象のログに残る可能性があります。

上で作成した`subdomains.txt`から始めて、許可の範囲外の名前は除外してください。

```bash
# 応答するサブドメインと、タイトル・使用技術
httpx -l subdomains.txt -title -tech-detect -status-code -o live.txt

# 許可されたホストでのポートとバージョン
nmap -sV -Pn 192.168.56.20 -oA host
```

`live.txt`には、Web経由で応答するホストが、ステータスコード、タイトル、使用技術とともに表示されます。名前が見つからなくても、ほかのサービスが稼働している可能性はあります。長いリストを絞り込むには、HTTPプロービングのためのhttpxのガイドが役立ちます。

Nmapの結果では、`open`のポートとバージョンの列を確認してください。`-Pn`を付けると、ホストが停止しているように見えてもスキャンが始まるため、時間がかかることがあります。そのほかのオプションは、[ポートスキャンのNmapコマンド](/ja/articles/nmap/)のページにあります。

## 毎日スキャンを繰り返す

定期的なスキャンは、新しいサブドメインや公開状態の変化を見つけます。次のスクリプトは、日ごとのフォルダを作成し、そこにCSVを保存します。

```bash
#!/bin/bash
DOMAIN="$1"
OUTPUT_DIR="/var/scans/$(date +%Y%m%d)"
mkdir -p "$OUTPUT_DIR"
spiderfoot -s "$DOMAIN" -u passive -o csv -q > "$OUTPUT_DIR/results.csv"
```

`/opt/scripts/daily_osint_scan.sh`という名前で保存して実行権限を与え、`crontab -e`で次の行を追加すると、毎晩2時に起動します:

```bash
0 2 * * * /opt/scripts/daily_osint_scan.sh example.com
```

実行するユーザーは`/var/scans`に書き込めなければなりません。2日分のファイルを比べてください。新しく現れた名前は確認が必要です。消えた名前は、応答しなかった情報源が原因かもしれません。

## 独自のモジュールと相関ルールを作る

SpiderFootが知らない情報源に問い合わせるモジュールを書けます。すでに集めたデータの組み合わせを知らせるルールも書けます。

### Pythonでのカスタムモジュール

このコードを、SpiderFootのフォルダ`modules`に保存します。ファイルはクラス名と同じ名前のPythonファイル（`sfp_custom_example`）にしてください。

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

- `watchedEvents`は、どのデータがモジュールを起動するかを示します。
- `producedEvents`は、モジュールが返せるデータを示します。
- `handleEvent`が実際の処理を行い、すでに処理した値はスキップします。
- `notifyListeners`は、結果をほかのモジュールへ渡します。

このコードは雛形です。情報源が応答すると、いつも`subdomain`とドメインを組み合わせた名前を作ってしまいます。その部分は実際の応答を読み取る処理に置き換えてください。そのままでは、ほかのモジュールが使ってしまう偽のデータを生むことになります。その後SpiderFootを再起動し、`-M`の一覧で`sfp_custom_example`を探してください。見つからなければ、フォルダとファイル名をもう一度確認してください。

### YAMLの相関ルール

ルールは、結果のデータベースへの問い合わせであり、YAML（項目を並べたテキスト形式）で書きます。主な要素は4つのセクションです。

| セクション | 役割 | 例（言葉での説明） |
| --- | --- | --- |
| `collections` | データを選ぶ | 開いているポートを取得する |
| `aggregation` | データをまとめる | ホストごとに結合する |
| `analysis` | 判断する | 関心のあるグループだけを残す |
| `headline` | 表示する文を書く | このホストで確認すべきサービス |

最も安全な始め方は、似た組み込みルールをコピーして、一度に1か所ずつ変えることです。出回っている例の中には、キー`trigger`と`action`を使うものがあります。これらはこの構造に従っておらず動きません。そこから始めないでください。

`-C`を使うと、データを集め直さずに、すでに終わったスキャンへルールを適用できます。ルールが何かを見つけたら、`headline`の文を読み、それを引き起こしたデータをたどってください。制約は収集の範囲です。どのモジュールもポートを調べていなければ、ポートに関するルールは、ポートが開いていても何も知らせません。

## SpiderFootの代替ツール：どのツールを選ぶか

設定を少なくして多くの情報源を対象にしたいときはSpiderFootを選びます。より細かい制御や、絞り込んだ調査が必要なときは、ほかのツールが適しています。

| ツール | 動作 | 選びたい場合 |
| --- | --- | --- |
| SpiderFoot | 収集と相関を自動で行う | 広い全体像と、繰り返しのチェック |
| Maltego | 手作業で操作するグラフ | 人物、ドメイン、企業の関係をたどる |
| Recon-ng | ターミナルのモジュール。スクリプトに向く | 一つひとつの手順を管理する |
| theHarvester | 素早く、的を絞った収集 | メールとサブドメインの最初の確認 |

組み合わせて使うこともできます。SpiderFootで集めてから、特定の関係を[Maltegoのグラフ](/ja/articles/maltego/)でたどります。ターミナルで繰り返し実行できる流れが必要ならRecon-ngを、アドレスの一覧を素早く得たいだけならtheHarvesterで十分です。

## よくある問題

- **スキャンが0%のまま：** 選んだモジュールがその種類の対象を受け付けないことがあります。ドメイン向けのモジュールはIPからは始まりません。
- **結果がない：** ドメインの綴りを確認し、`-q`を外して、エラーを読んでください。
- **リクエスト上限を超えた：** 情報源が問い合わせをブロックしました。設定でAPIキーを追加するか、プランを確認してください。
- **モジュールが読み込まれない：** Pythonライブラリが足りないことがあります。`requirements.txt`のインストールをやり直してください。
- **結果が保存されない：** ディスクの空き容量と、データフォルダの権限を確認してください。

## SpiderFootのスキャンを検知し、見つかる情報を減らすには

パッシブなスキャンは、自社のネットワークの外で行われるため検知が困難です。最も効果的な防御は、公開されているデータを減らすことです。自社のドメインに対してSpiderFootを実行し、見つかったものを次の順番で直してください。

1. **公開しているサービスを閉じる。** データベースや[リモートデスクトップ](/ja/articles/remote-desktop-rdp-port-3389/)をインターネットから外し、リモートアクセスはVPNの内側に置きます。クラウドのバケットは非公開にします。
2. **忘れられたシステムを停止する。** テスト環境を廃止し、そのDNSレコードを削除します。放棄されたサービスを指すレコードは、サブドメインテイクオーバー（ほかの誰かがそのサブドメインを乗っ取ること）を許すことがあります。
3. **ゾーン転送をブロックする。** 許可するのは自社のセカンダリDNSサーバーだけにします。
4. **漏えいしたパスワードを使えなくする。** 多要素認証を有効にし、情報漏えいで見つかったパスワードを変更して、使い回しを防ぎます。
5. **新しい証明書を確認する。** 証明書の記録は公開されています。社内名が証明書に書かれると、誰からも見えるようになります。
6. **文書を整える。** 公開する前にメタデータを消し、求人情報に載せる技術的な詳細を制限します。

一方、アクティブなモジュールは痕跡を残します。DNSのログでは、短時間に存在しない名前への多数のリクエストや、ゾーン転送の試みを探してください。Webのログでは、多数のページを順番に訪れる単一のアドレスを探してください。リクエストの頻度を制限し、これらのサインでアラートを出すようにしてください。これらは、スキャンが行われたことを示すものであって、どのプログラムが行ったかまでは示しません。

一部のデータは取り消せません。過去のWHOIS、古い証明書、すでに公開された情報漏えいなどです。攻撃者はそれらを知っているものとして扱ってください。

SpiderFoot自体も守ってください。そのデータベースにはメール、弱点、顧客データが集まります。Webページはローカルのままにし、パスワードを設定し、もう必要のないスキャン結果は削除してください。

## SpiderFootに関するよくある質問

### SpiderFootは無料ですか？

はい、SpiderFoot 4.0はMITライセンスのフリーソフトウェアです。問い合わせる外部サービスには料金がかかることがあります。多くは無料プランがあり、リクエスト数に制限があります。

### SpiderFootを使うのは合法ですか？

何を、誰について、どのモジュールで調べるかによります。公開情報を参照することと、他人のシステムに接触することは別のことです。公開されている個人データにも固有のルールがあります。テストには、対象と許可された行為を明記した書面による許可が必要です。日本では、不正アクセス禁止法により、権限のないアクセスが禁止されています。

### SpiderFootのインストールは安全ですか？

安全に入れられますが、設定に注意が必要です。コードは公開されており、Kaliもパッケージとして配布しています。入手先はそのパッケージか公式プロジェクトにしてください。現実的なリスクは、Webページがパスワードなしで起動することです。自分のコンピューターからしかアクセスできないようにしてください。

### SpiderFootをオンラインで使う方法はありますか？

いいえ、元のバージョンはオンラインでは使えません。ブラウザから操作しますが、プログラムは自分のマシン上で動きます。SpiderFootをオンラインで提供しているサイトは、プロジェクトの一部ではありません。家の外から使いたい場合は、パスワードを設定した自分のサーバーに置き、アクセスできる人を制限してください。

## 出典

- [Kali LinuxのSpiderFoot：パッケージとオプション](https://www.kali.org/tools/spiderfoot/)
- [MITRE ATT&CK：対象に関する情報収集](https://attack.mitre.org/tactics/TA0043/)
