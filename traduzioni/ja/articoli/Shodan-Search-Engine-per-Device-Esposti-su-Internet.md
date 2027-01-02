---
title: Shodanとは？使い方・検索例・無料で使う方法を解説
description: Shodanでネット上に公開された機器やサーバーを検索する方法を解説。無料アカウント、検索フィルター、ドーク、API、情報の削除方法まで実践的に紹介します。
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
**Shodanは、インターネットに接続された機器を検索できるサービスです。どのポートが開いていて、何が応答しているかを確認できます。** ここでは、アカウント登録からフィルター、すぐ使えるドーク、コマンドラインでの使い方まで、ゼロから学びます。そのあと、ペネトレーションテストでの使い方と、自分の機器を検索結果から外す方法も紹介します。

## Shodanとは何ですか？何に使えますか

GoogleがWebページを探すのに対し、Shodanは**機器とサービス**を探します。対象は、サーバー、ルーター、カメラ、プリンター、データベース、工業用制御システムなどです。インターネット上のあらゆるアドレスに接続し、よく使われるポートを試して、その応答を保存します。この応答を**バナー**と呼びます。通常、プログラム名、バージョン、いくつかの設定が含まれています。

攻撃する側は、相手にパケットを一つも送らずに、守りの弱い標的を探すために使います。防御する側は、他の人より先に、自分たちが何を開けたままにしているかを確認するために使います。

## Shodanの仕組み

![Shodanが先に応答を収集し、利用者はアーカイブを検索する](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvmqZ/lmaggfCBTaG9kYW4gfCDjgYLjgarjgZ8mcXVvdDssICZxdW90OzIgJmd0OyAxIHwg44KI44GP5L2/44KP44KM44KL44Od44O844OI44KS6Kmm44GZJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOODkOODiuODvOOBp+W/nOetlOOBmeOCiyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCDjg5XjgqPjg6vjgr/jg7zjgafmpJzntKLjgZnjgosmcXVvdDssICZxdW90OzIgJmd0OyAzIHwg5Y+O6ZuG5riI44G/44Gu44OH44O844K/44KS5Y+X44GR5Y+W44KLJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM5MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI1MS45MzU5IiB5PSI4OSIgd2lkdGg9IjI3Ny40NjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDjgojjgY/kvb/jgo/jgozjgovjg53jg7zjg4jjgpLoqabjgZk8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEzOCIgeDI9IjEwNS4zMzMiIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjkwLjQ1NTkiIHk9IjE2MiIgd2lkdGg9IjIwMC40MjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4yLiDjg5Djg4rjg7zjgaflv5znrZTjgZnjgos8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIyMTEiIHgyPSIyNzYiIHkyPSIyMTEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI0OS44NjMiIHk9IjIzNSIgd2lkdGg9IjIzOC45NDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiDjg5XjgqPjg6vjgr/jg7zjgafmpJzntKLjgZnjgos8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIyODQiIHgyPSIyODQiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIyMC45NzMiIHk9IjMwOCIgd2lkdGg9IjI5Ni43MjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiDlj47pm4bmuIjjgb/jga7jg4fjg7zjgr/jgpLlj5fjgZHlj5bjgos8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjM1NyIgeDI9IjQ1NC42NjciIHkyPSIzNTciIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuapn+WZqDwvdGV4dD4KICA8cmVjdCB4PSIxOTguNjY3IiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+U2hvZGFuPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44GC44Gq44GfPC90ZXh0Pgo8L3N2Zz4K)

つまり検索するときは、アーカイブを読んでいることになります。検索する側のアドレスが機器に知られることはありません。ただし、アーカイブには日付があります。Shodanは少なくとも週に1回インターネットを再スキャンしており、検索結果には直近の**30日分**が表示されます。そのため、ポートがすでに閉じられている場合もあります。

## Shodanは無料で使えますか？料金とクレジットの仕組み

はい、始めるだけなら無料アカウントで十分です。制限は**検索クレジット**によってかかります。フィルターを使うか、2ページ目を開くと1クレジットを消費します。1クレジットは100件の結果に相当し、毎月初めに更新されます。

| 利用内容 | 必要なもの |
| --- | --- |
| 単語での検索（1ページ目） | 無料アカウント、クレジットは不要 |
| InternetDB（IPのポートとCVE） | 何も不要、アカウントも不要 |
| フィルター、次のページ、ダウンロード | 検索クレジット |
| IPの再スキャン | スキャンクレジット（IP 1件につき1つ） |
| フィルター`vuln` | このフィルターを含むプラン、または大学アカウント |

**Membership**は一度だけ支払う49ドルのプランで、毎月100クレジットが付きます。勉強目的ならこれが最も現実的な選択です。過去には数ドルで何度か販売されたこともあり、ブラックフライデーにもその価格で出ていました。大学のメールアドレスがあれば、アカデミックアップグレードを無料で申請できます。料金は変わることがあるので、支払う前に公式ページを確認してください。

## Shodanの使い方：最初の検索方法

最初の検索は、次の手順で行います。

1. **shodan.io**で登録してログインします。
2. 製品名を入力します。例えば`nginx`と入力して結果を確認します。
3. フィルターを追加します。`nginx country:JP`で日本だけを表示できます。
4. IPを開くと、ポート、バナー、証明書、最後に読み取った日付が分かります。
5. 左側のカラムを使うと、多く見られる国、ポート、組織を確認できます。

基本的なルールは次の4つで、ほとんどの検索はこれで足ります。

- フィルターは`filter:value`の形で書きます。コロンの後に**スペースを入れない**のがポイントです。
- 値にスペースが含まれる場合は引用符で囲みます：`org:"Acme Corporation"`。
- 複数のフィルターを組み合わせると、すべての条件が適用されます。
- 前にマイナス記号を付けると除外されます：`-country:US`。

フィルター`country:JP`は日本、`city:`は都市を検索します。位置情報はIPアドレスから推定されるため、間違っている場合もあります。

### 地図、画像、ブラウザー拡張機能

shodan.ioでの検索のほかにも、次の3つの方法があります。

- **Shodan Maps**（`maps.shodan.io`）は結果を地図上に表示します。問題がどこに集中しているかを把握するのに便利です。
- **Shodan Images**（`images.shodan.io`）は収集されたスクリーンショットだけを表示します。
- ChromeとFirefox向けの**公式拡張機能**を使うと、今見ているサイトのIP、国、開いているポートが表示されます。

始めるためにダウンロードするプログラムは必要ありません。Webサイトかコマンドラインのクライアントがあれば十分です。APIキーを求めてくるアプリには注意してください。

## Shodanのフィルター一覧：開いておきたい表

| フィルター | 例 | 見つけられるもの |
| --- | --- | --- |
| `net` | `net:203.0.113.0/24` | 自分のネットワークで応答するすべてのもの |
| `org` と `asn` | `org:"Acme Corporation"` | 企業や通信事業者のアドレス |
| `hostname` | `hostname:example.com` | 該当するDNS名を持つマシン |
| `port` | `port:3389` | 特定のポート |
| `product` と `version` | `product:nginx version:1.18.0` | プログラムとバージョン |
| `http.title` | `http.title:"Index of /"` | ページのタイトル |
| `http.html` | `http.html:"admin login"` | ページ内のテキスト |
| `http.favicon.hash` | `http.favicon.hash:988833170` | 同じアイコンを持つサイト |
| `ssl.cert.subject.cn` | `ssl.cert.subject.cn:example.com` | その名前で発行された証明書 |
| `has_screenshot` | `has_screenshot:true` | 画像が存在するサービス |
| `after` と `before` | `after:01/12/2026` | 読み取った日付（日/月/年） |
| `hash` | `port:23 -hash:0` | マイナスを付けると、空の応答を除外 |

## Shodanのドーク：公開されたサービスを見つける検索式

**ドーク**とは、特定のケースのために用意された検索式のことです。ここでは、パスワードなしで応答するサービスや、必要以上の情報を見せているサービスを探します。ペネトレーションテストの偵察では、必ず`net:`または`org:`を付けて、許可書に記載された範囲を指定してください。

| 公開されているもの | ドーク | 危険な理由 |
| --- | --- | --- |
| パスワードなしのVNCリモートデスクトップ | `"authentication disabled" "RFB 003.008"` | 誰でも画面を見て操作できる |
| パスワードなしのMongoDB | `"MongoDB Server Information" port:27017 -authentication` | データを読まれたり消されたりする |
| Docker API | `"Docker Containers:" port:2375` | サーバーを操作できてしまう |
| Windowsの共有フォルダー | `"Authentication: disabled" port:445` | ファイルが誰にでも開かれている |
| 匿名FTP | `"220" "230 Login successful." port:21` | ダウンロードできるファイルがあり、変更されることもある |
| Androidのデバッグ | `"Android Debug Bridge" "Device" port:5555` | スマートフォンやテレビでコマンドを実行される |
| ログインなしのJenkins | `"X-Jenkins" "Set-Cookie: JSESSIONID" http.title:"Dashboard"` | プロジェクトのコードや認証情報が漏れる |
| Siemensの制御機器 | `"Siemens, SIMATIC" port:161` | 工業用制御機器がインターネットに出ている |

検索結果があっても、脆弱性があることの証明にはなりません。中には**ハニーポット**、つまり攻撃者を観察するために意図的に置かれたおとりもあれば、すでに修正済みのものもあります。個別のサービスについては、[RDP](/ja/articles/remote-desktop-rdp-port-3389/)、MongoDB、Elasticsearchのガイドから確認してください。

## Shodanでwebカメラを探す方法

カメラがShodanに載るのは、ルーターによって外部からアクセスできる状態になっていることが多く、しかも工場出荷時のパスワードのままになっているためです。次の検索では、バナーからモデルを判別します。

| 探すもの | 検索 |
| --- | --- |
| 保存された画像付きのRTSP映像ストリーム | `port:554 has_screenshot:true` |
| カメラとして使われているスマートフォン | `"Server: IP Webcam Server" "200 OK"` |
| PC向けのYawcamプログラム | `"Server: yawcam" "Mime-Type: text/html"` |

**カメラが見つかっても、開く権限があるわけではありません。** 他人の設備でパスワードを試すことは、パスワードが「admin」であっても犯罪になる可能性があります。自宅のカメラを確認するには、自分のグローバルIPアドレスを調べ、ポート554やログイン画面が見えるかを確認してください。このプロトコルの仕組みは、ポート554のRTSPで解説しています。

## ShodanでIPアドレスを無料で検索するには

InternetDBを使えば、アカウントもAPIキーもなしに無料で調べられます。InternetDBは、すぐに結果が欲しい人向けのShodanのサービスです。次のように問い合わせます：

```bash
curl -s https://internetdb.shodan.io/8.8.8.8
```

```text
{"cpes":[],"hostnames":["newyorkbreakfast.emarketer.com","dns.google"],"ip":"8.8.8.8","ports":[53,443],"tags":["http3","pqc"],"vulns":[]}
```

`ports`は開いていると確認されたポート、`vulns`は見つかったバージョンに紐づくCVEです。本格的なテストの前に、長いIPのリストを整理するのに便利です。

## コマンドラインからShodanを使う

**APIキー**（プログラムからShodanを使うための個人用の鍵）は、アカウントのページにあります。`SHODAN_API_KEY`という変数に設定し、公開リポジトリには絶対に保存しないでください。

```bash
# 分離した環境と公式クライアント
python3 -m venv shodan-env
source shodan-env/bin/activate
pip install shodan "setuptools<81"
# キーをパソコンに保存
shodan init "$SHODAN_API_KEY"
# 残りのクレジット
shodan info
```

> `No module named 'pkg_resources'`が表示された場合は、setuptoolsが不足しています。クライアント1.31.0はこれを必要としますが、最近のPythonでは自動ではインストールされなくなりました。そのため、上のコマンドにすでに含めています。

最初に使うコマンドは次のとおりです：

```bash
# ダウンロードせずに結果の件数を確認
shodan count port:3389 country:JP
# ShodanがそのIPについて知っていることすべて
shodan host 203.0.113.10
# 過去の読み取りも含む
shodan host --history 203.0.113.10
```

`count`はクレジットを消費しません。まずこれで件数を確認し、件数が扱える量になるまで検索条件を絞り込んでください。`--history`は90日前までさかのぼって検索できます。

### 無駄なくクレジットを使って結果をダウンロードする

ダウンロードは一度だけにして、あとはファイルを使って作業します。`parse`と`convert`はローカルのディスクから読み込むので、費用はかかりません。

```bash
# ダウンロードは一度だけ（100件 = 1クレジット）
shodan download --limit 500 acme net:203.0.113.0/24
# そのあとはファイルを何度でも無料で絞り込める
shodan parse --fields ip_str,port,product acme.json.gz
shodan parse --fields ip_str,port -f port:443 acme.json.gz
# レポート用の表計算ファイル
shodan convert acme.json.gz xlsx
```

## Shodanをペネトレーションテストで使う：企業名から標的まで

ドメイン名と署名済みの許可書しかない状況を想定してみます。手順は次のとおりです：

1. **マシンを見つけます。** ドメイン、証明書、企業のネットワークから始めます。
2. **全体を見ます。** 統計から、珍しいポートや製品が浮かび上がります。
3. **忘れられているものを探します**：テストサーバー、管理画面、古いVPNなどです。
4. **自分でスキャンして確認します。** Shodanのデータは数日遅れていることがあるためです。
5. **脆弱性の検証は、確認済みで業務範囲に含まれる標的だけに行います。**

```bash
# サブドメインとDNSレコード、IPの詳細付き
shodan domain --details example.com
# ネットワークで多いポート、製品、CVE
shodan stats --facets port,product,vuln.verified net:203.0.113.0/24
```

`stats`の結果が少ない場合は、Amassで範囲を広げてください。Amassは多くの別のソースからサブドメインを探します。

### CDNの背後にあるサーバーを見つける

CDN（例：Cloudflare）は、サイトの本当のアドレスを隠します。ただし、サーバーが同じ証明書や同じアイコンで、今も誰に対しても応答していることがよくあります。前者なら`ssl.cert.subject.cn:example.com`で足ります。後者の場合は、Shodanがアイコンから計算した数値が必要になります：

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

スクリプトを`favicon_hash.py`という名前で保存し、その数値をフィルター`http.favicon.hash`で使います。CDNに属さないIPは候補になります。本当に応答するなら、攻撃者はWebアプリケーションファイアウォール（WAF）を迂回できてしまいます。防御策は、CDNのアドレスからのトラフィックだけを受け入れることです。

### NmapとNucleiで確認する

```bash
# 見つけたアドレスをNmapで確認
shodan parse --fields ip_str acme.json.gz | sort -u > targets.txt
nmap -Pn -sV -iL targets.txt -oA confirm
```

ここから先は、パケットは自分の側から送られ、ログに記録されます。[Nmap](/ja/articles/nmap/)でポートがまだ開いているかを確認し、Nucleiで既知の脆弱性をチェックします。Nmapは、標的に触れずにShodanのアーカイブだけに問い合わせることもできます：

```bash
# 標的にパケットを送らずShodanのデータを確認
nmap -sn -Pn -n --script shodan-api --script-args 'shodan-api.apikey=YOUR_KEY' 203.0.113.10
```

**CVE**（脆弱性を識別する番号）には注意してください。Shodanはほとんどの場合、バージョンからCVEを推測し、未検証として表示します。Linuxディストリビューションは、バージョン番号を変えずに不具合を修正していることがあります。レポートには、自分で確認できた内容だけを書いてください。

## Shodan APIをPythonで使う

次のスクリプトは、自分のネットワークのサービスを一覧表示し、最初の200件で止まります：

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

`search_cursor`は自動的に次のページへ進み、100件ごとに1クレジットを消費します。コード内の上限があるため、誤ってクレジットを使い切ることを防げます。個別のアドレスを多数調べる場合は、InternetDBが向いています。

## Shodanの代替サービス

| サービス | 選ぶ場面 |
| --- | --- |
| Censys | 証明書やホストを詳しく調べたいとき |
| ZoomEye | セカンドオピニオンとして。アジアのカバー率が高い |
| FOFA | 管理画面やWebアプリケーションを探すとき |
| InternetDB | 多数のIPを無料ですばやく確認するとき |

それぞれのサービスは、インターネットを異なるタイミングでスキャンしています。重要な業務では、少なくとも2つを併用してください。一方に欠けている情報が、もう一方にあることがよくあります。

### CensysとShodanの違いは何ですか？

Shodanは機器やサービスを探すのに向き、Censysは証明書やドメインに紐づくホストを洗い出すのに向いています。機器、カメラ、工業用設備を探す場合や、出来合いの**ドーク**を使いたい場合も**Shodan**から始めてください。公開されている例が多く、クライアントも簡単です。証明書を扱う場合や、ドメインに関連するすべてのマシンを洗い出したい場合は**Censys**から始めてください。

## Shodanから自分の機器を削除する方法

Shodanのアドレスをブロックするだけでは不十分です。他のスキャナーからは引き続き見えてしまいます。重要なのは、必要のないものを閉じることです。

| 見つかったもの | 対処 |
| --- | --- |
| リモートデスクトップ、SSH、管理画面 | VPN経由のみのアクセスにし、二要素認証を使う |
| データベースとDockerのAPI | ローカルまたは内部ネットワークでのみ待ち受け、パスワードでアクセスを制限する |
| カメラ、NAS、プリンター | ルーターでポート開放を解除し、UPnP（自動ポート開放）をオフにする |
| CDNの背後にあるサイト | ファイアウォールはCDNのアドレスだけを受け入れるようにする |
| 古いバージョン | アップデートする。バナーで隠しても脆弱性は解消されない |

修正したら、新しい読み取りを依頼してください。これにはIP 1件につきスキャンクレジットが1つ必要です：

```bash
# ポートを閉じたあとに再読み取りを依頼
shodan scan submit 203.0.113.10
```

クレジットがない場合は、次回の読み取りを待ってください。閉じたサービスは、遅くとも30日以内に検索結果から消えます。

### Shodan Monitor：ポートが開いたら通知を受け取る

Shodan Monitorは自分のネットワークを監視し、何か変化があると通知を送ります。**Membership**なら16個のIPアドレスをカバーできます。

```bash
# 自分のネットワークの通知を作成し、そのIDを表示
shodan alert create "acme-perimeter" 203.0.113.0/24
shodan alert list
# 役立つ通知：新しいサービス、開いたデータベース、脆弱性、期限切れの証明書
shodan alert enable ALERT_ID new_service,open_database,vulnerable,ssl_expired
# ドメインから同じことを行う
shodan alert domain example.com
```

`ALERT_ID`の代わりに、`alert list`に表示されたコードを入れます。`new_service`が最も重要な通知で、これまでになかったポートを知らせてくれます。クラウドで起動しているマシンは自分のネットワークの外にあることがあるため、ドメインも追加してください。

## Shodanは違法ですか？

**いいえ、Shodanでの検索は合法です。** すでに収集されたデータを読んでいるだけだからです。機器に接続した時点で状況が変わります。

| 行うこと | 許されるか |
| --- | --- |
| 検索して結果を読む | はい |
| 自分のIPや顧客のIPを、顧客の許可を得て確認する | はい |
| パスワードなしで他人のサービスに入る | いいえ：許可がなければ、法的責任を問われるおそれがあります |
| 工場出荷時のパスワードを試す | いいえ。同じルールが適用されます |

公開されていて危険なサービスを偶然見つけた場合は、開かないでください。IP、ポート、日付を添えて、所有者またはJPCERT/CCに連絡してください。

## Shodanに関するよくある質問

### Shodanで自宅の位置やパソコンは見つかりますか？

正確な位置は分かりません。IPアドレスからは国と都市が分かりますが、これは推定です。自宅のパソコンについては、見えるのはルーター、つまりグローバルIPアドレスだけです。ルーターの内側にあるパソコンは、誰かがそのパソコンに向けてポートを開けた場合にだけ表示されます。

### Shodanはどのくらいの頻度で更新されますか？

少なくとも週に1回は更新されます。Shodan Monitorで監視しているネットワークは、1日に何度も読み直されます。

### フィルターで結果が出ないのはなぜですか？

たいていは、コロンの後にスペースがある、引用符がない、または`vuln`のように使っているプランに含まれないフィルターを使っている、のいずれかが原因です。

### Shodanという名前の由来は何ですか？

ビデオゲーム「System Shock」に登場する敵対的な人工知能SHODANにちなんだ名前です。日本の武道では、shodanは黒帯の初段のことですが、検索エンジンとは関係ありません。

### ShodanとGoogleは同じものですか？

いいえ。Googleはページの内容を読み取り、Shodanはサービスの応答を読み取ります。サイトを持たないサービスも含まれます。

## 出典

- [Shodan Help Center：検索構文、クレジット、クロール](https://help.shodan.io/the-basics/search-query-fundamentals)
- [Shodan Help Center：ネットワーク監視、期間、脆弱性](https://help.shodan.io/command-line-interface/4-network-monitoring)
- [Shodan Help Center：プロパティハッシュとファビコン](https://help.shodan.io/mastery/property-hashes)
