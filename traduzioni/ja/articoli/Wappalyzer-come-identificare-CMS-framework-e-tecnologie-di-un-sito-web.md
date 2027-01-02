---
title: Wappalyzerとは？インストールから使い方まで
description: Wappalyzerでサイトに使われている技術を調べる方法を解説。Chrome・Firefoxへの導入、ターミナルでの使い方、次に試す検査までわかります。
image: /wappalyzer.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - enum
tags:
  - tech-fingerprinting
  - web-stack-enumeration
slug: wappalyzer
keyword: wappalyzer
ai_label: translated
---
Wappalyzerは無料のブラウザ拡張機能で、サイトのCMSやサーバー、ライブラリを教えてくれます。ブラウザとターミナルでの使い方、誤った結果の見分け方、次に試す検査の選び方まで解説します。

## Wappalyzerとは何ですか?

**Wappalyzer**は、サイトを開いてアイコンを押すだけで、**そのサイトが何で作られているか**がわかる拡張機能です。CMS（コンテンツを管理するプログラム。WordPressなど）、Webサーバー、JavaScriptライブラリ、アクセス解析ツールが表示されます。

開発者、制作会社、セキュリティ担当者がよく使います。ペネトレーションテストでは最初の手順の一つです。どんな技術があるか分かれば、探すべき脆弱性も絞れます。この段階は**フィンガープリンティング**、つまりサイトの指紋を採ることと呼ばれます。

## WappalyzerをChrome、Firefox、スマホに入れる方法

| 使う環境 | インストール方法 |
| --- | --- |
| Chrome、Brave、Opera | Chrome ウェブストアから |
| Firefox | Mozillaのアドオンから |
| Edge | Edgeのストアから |
| Android | Firefoxのアドオンから。Chrome for Androidは拡張機能に対応していません |
| Safari、iPhone、iPad | App StoreのWappalyzerアプリを使う |

[公式のアプリページ](https://www.wappalyzer.com/apps/)から始めると、正しいストアに行けて、偽物も避けられます。登録は不要です。

### Wappalyzerの使い方

1. 調べたいサイトを開き、読み込みが終わるまで待ちます。
2. Wappalyzerのアイコンを押します。見当たらない場合は、パズルのアイコンのメニューから探してツールバーに固定します。
3. カテゴリごとに技術が表示されます。一部にはバージョンも出ます。
4. ログイン、カート、会員ページなど他のページも開いてみてください。トップページとは別のプログラムが使われていることがあります。

最後の手順は、ほとんどの人が飛ばしてしまいます。同じドメインの下に、WordPressのブログと別のプログラムで動く店舗が同居していることもあるからです。

## Wappalyzerは無料ですか？プランと料金

はい、拡張機能は無料で、期限もありません。有料になるのは、企業情報や大量のサイトのデータが必要な場合だけです。

| プラン | 料金 | 追加される内容 |
| --- | --- | --- |
| 無料 | 0ドル | 拡張機能と単発の検索。無料アカウントでは12か月分の履歴も見られます |
| Plus | 月15ドル（年払い） | 連絡先と企業情報 |
| Pro | 月200ドル | 営業向けのサイト一覧 |
| Business | 月375ドル | 利用量と利用人数の拡大 |
| API | 500クレジットで49ドルから | プログラムからの検索 |

ペネトレーションテストなら、無料版と、下で紹介するターミナル用のツールで十分です。

## Wappalyzerは安全ですか? 送信されるデータ

基本的に安全です。分析はブラウザの中で行われます。ただし共有機能が有効になっていると、拡張機能は時々、**サイト名**と**見つかった技術**をWappalyzerに送ります。ページの内容や完全なアドレスは送りません。詳細は[公式のプライバシーポリシー](https://www.wappalyzer.com/privacy/)にあり、そこにはこのデータを販売する場合があることも書かれています。

> 顧客の社内向けサイトを扱っていますか? その場合は、まず拡張機能の設定で共有を止めてください。そうしないと、社内サーバーの名前が外部に出てしまうことがあります。

## Wappalyzerはどのように技術を判別するのか

どのプログラムも痕跡を残します。Wappalyzerは、サーバーのヘッダー、Cookie、ファイル名、ページのコードの文字列を、指紋のカタログと照合します。

![ページの痕跡から次の検査へ](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvliKnnlKjogIUgfCBXYXBwYWx5emVyIHwg44K144Kk44OIJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IOODmuODvOOCuOOCkumWi+OBjyZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCDjg5jjg4Pjg4Djg7zjgIFDb29raWXjgIHjg5XjgqHjgqTjg6smcXVvdDssICZxdW90OzIgJmd0OyAxIHwgV29yZFByZXNzLCBuZ2lueCwgUEhQJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IOe1nuOBo+OBn+aknOafuyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzOTMiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjM4MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMTk5LjA0OSIgeT0iODkiIHdpZHRoPSIxNjEuOTAyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDjg5rjg7zjgrjjgpLplovjgY88L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMzgiIHgyPSI0NTQuNjY3IiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMTguNDY5IiB5PSIxNjIiIHdpZHRoPSIzMDEuNzI5IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjE4NCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4g44OY44OD44OA44O844CBQ29va2ll44CB44OV44Kh44Kk44OrPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMjExIiB4Mj0iMjg0IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1Ny43MTM5IiB5PSIyMzUiIHdpZHRoPSIyNjUuOTA2IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4gV29yZFByZXNzLCBuZ2lueCwgUEhQPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODQiIHgyPSIxMDUuMzMzIiB5Mj0iMjg0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMDguNjc5IiB5PSIzMDgiIHdpZHRoPSIxNDIuNjQyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzMwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiDntZ7jgaPjgZ/mpJzmn7s8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzNTciIHgyPSI0NTQuNjY3IiB5Mj0iMzU3IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7liKnnlKjogIU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPldhcHBhbHl6ZXI8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7jgrXjgqTjg4g8L3RleHQ+Cjwvc3ZnPgo=)

自分でも見分けられるものが多くあります:

| 痕跡 | 示すもの |
| --- | --- |
| Cookie `PHPSESSID` | PHP |
| Cookie `JSESSIONID` | Java |
| Cookie `ASP.NET_SessionId` | ASP.NET |
| Cookie `laravel_session` | Laravel |
| Cookie `csrftoken` | Django |
| Cookie `connect.sid` | Express、つまりNode.js |
| パス `/wp-json/` | WordPress |
| パス `/_next/static/` | Next.js |
| パス `/administrator/` | Joomla |

### curlで手動確認する

拡張機能が読み取るのと同じ痕跡は、2つのコマンドで確認できます:

```bash
# ヘッダーとCookie
curl -sI http://192.168.56.20
```

```bash
# ページのコードにあるWordPressの痕跡
curl -s http://192.168.56.20 | grep -ioE 'content="wordpress[^"]*"|wp-(content|includes)[^"]*'
```

テスト用のサイトでは次のように返ってきます:

```text
Server: nginx/1.18.0
X-Powered-By: PHP/7.4.33
Set-Cookie: PHPSESSID=abc; path=/

content="WordPress 6.2.1"
wp-content/themes/storefront/style.css?ver=4.3.0
wp-includes/js/jquery/jquery.min.js?ver=3.6.4
```

## 信頼性はどれくらいか: 4つのツールによる検証

WordPress 6.2.1、nginx 1.18.0、PHP 7.4.33、jQuery 3.6.4を名乗る、**データベースを持たない**ページを用意しました。それを4つのツールで調べました。

| ツール | PHP | jQuery | MySQL |
| --- | --- | --- | --- |
| ターミナルのwappalyzer | バージョンなし | バージョンなし | 表示されたが、実際にはなし |
| httpx | 7.4.33 | バージョンなし | 表示されたが、実際にはなし |
| WhatWeb | 7.4.33 | 3.6.4 | 表示なし |
| curlで手動 | 7.4.33 | 3.6.4 | 表示なし |

プログラムは**MySQLを信頼度100**と判定しましたが、誰もそれを確認できませんでした。WordPressは通常MySQLを使うので、そこから推測したものです。レポートには、実際に確認したことだけを書いてください。

バージョンも慎重に扱う必要があります。サーバーが偽のバージョンを名乗ることもありますし、一部のLinuxディストリビューションは番号を変えずにセキュリティ修正を入れます。

## ターミナルからWappalyzerを使う

多くのガイドでは、npmから`wappalyzer`パッケージを入れるよう書かれていますが、**そのパッケージはもうサポートされていません**。現在は、拡張機能と同じ指紋を使うオープンソースプロジェクトの[wappalyzer-next](https://github.com/s0md3v/wappalyzer-next)を使ってください:

```bash
# Kaliへのインストール
sudo apt install pipx
pipx install wappalyzer
```

```bash
# ブラウザを開かない高速な分析
wappalyzer -i http://192.168.56.20 --scan-type fast
```

```text
http://192.168.56.20 jQuery, Nginx v1.18.0, PHP, WordPress v6.2.1, MySQL
```

`--scan-type`を付けないと、`full`モードが使われます。画面に表示されないブラウザを起動するので遅くなりますが、JavaScriptで作られたページも見られます。多くのサイトを調べる場合は、ファイルを使います:

```bash
# 多数のサイト: 1行に1アドレス、結果はCSV
wappalyzer -i urls.txt --scan-type balanced -w 5 -oC results.csv
```

多くのアプリケーションは、ログインした後でないと肝心な部分が見えません。自分のセッションのCookieを使えば、そうしたページも調べられます:

```bash
# ログイン後のページ: 自分のセッションのCookieを使う
wappalyzer -i http://192.168.56.20/dashboard -c "PHPSESSID=abc123"
```

## Wappalyzerをペネトレーションテストで使う

拡張機能は1サイトずつ調べるのに向いています。サブドメインが100個あるなら、httpxを使います。これはWappalyzerと同じカタログを使い、オプション`-td`を付けます:

```bash
echo http://192.168.56.20 | httpx -silent -sc -title -server -td
```

```text
http://192.168.56.20 [200] [Test shop] [nginx/1.18.0] [MySQL,Nginx:1.18.0,PHP:7.4.33,WordPress:6.2.1,jQuery]
```

Subfinderと組み合わせると、ドメイン名から稼働中の全サイトを洗い出せます:

```bash
# ドメインから稼働中のサイトへ、それぞれの技術つき
subfinder -d example.com -silent | httpx -silent -sc -title -td -rl 20 -json -o hosts.json
```

次に、このファイルから情報を抽出します。1つ目のコマンドはWordPressのサイトを絞り込み、2つ目は技術の数を数えます:

```bash
# WordPressで作られたサイトだけ
jq -r 'select((.tech // []) | any(startswith("WordPress"))) | .url' hosts.json > wordpress.txt
```

```bash
# 使用数の多い順に技術の一覧
jq -r '.tech[]?' hosts.json | sort | uniq -c | sort -rn
```

特に**1件しかないもの**に注目してください。90のサイトが同じプログラムを使っていて、1つだけ違うなら、それは忘れられたサーバーであることが多く、最も更新されていない可能性があります。

### 技術から脆弱性へ: 何を試すか

技術名だけでは、検査につながらなければ役に立ちません。この表が最初の一手になります:

| 見つけたもの | まず試すこと | 得られる可能性 |
| --- | --- | --- |
| WordPress | プラグインとユーザーに対するWPScan | 既知の脆弱性があるプラグイン、ログインに使えるユーザー名 |
| Joomla 4.0.0-4.2.7 | CVE-2023-23752 | データベースのユーザーとパスワード |
| Drupal 7.58より前、または8.5.1より前 | CVE-2018-7600 | コマンドの実行 |
| Spring Boot | `/actuator/env`と`/actuator/heapdump` | 設定情報とメモリのダンプ |
| Laravel | `/.env` | パスワードとアプリケーションキー |
| Next.js | CVE-2025-29927 | ログインなしで見られる保護されたページ |
| GraphQL | イントロスペクション | 型とフィールドの一覧 |
| Twig、Jinja2など | SSTI | テンプレートを通したコード実行 |
| `.map`ファイルのあるJavaScript | `.map`ファイルを開く | 元のコード、隠れたアドレス |

Nucleiを使うと、見つけた技術に合わせて検査を選ばせることも、自分で範囲を絞ることもできます:

```bash
# 見つかった技術に応じて、Nucleiが検査を選ぶ
nuclei -u http://192.168.56.20 -as -rl 10
```

```bash
# 先ほどの一覧から、WordPress向けの検査だけ
nuclei -l wordpress.txt -tags wordpress -rl 10
```

`-rl 10`は1秒あたりのリクエスト数を抑えます。サイトの動作を遅くするリスクが減ります。

### 技術ごとのすぐ使えるコマンド

**WordPress。** 脆弱なプラグイン（`vp`）とユーザー名（`u`）を探します:

```bash
# WordPress: 脆弱なプラグインとユーザー名
wpscan --url http://192.168.56.20 --enumerate vp,u
```

**Joomla。** レスポンスに`password`が含まれていれば、脆弱性があります:

```bash
# Joomla: パスワードなしで読める設定 (CVE-2023-23752)
curl -s "http://192.168.56.20/api/index.php/v1/config/application?public=true"
```

**Spring Boot。** 1つ目のレスポンスは公開されているページの一覧、2つ目は設定を示します:

```bash
# Spring Boot: 環境変数と管理ページ
curl -s http://192.168.56.20/actuator
curl -s http://192.168.56.20/actuator/env
```

**Laravel。** `200`の応答にデータベースのパスワードが含まれていれば、それだけで重大な結果です:

```bash
# Laravel: パスワードとキーを含むファイル
curl -s http://192.168.56.20/.env
```

**Next.js。** 1つ目のレスポンスでログインページにリダイレクトされ、2つ目で`200`が返ってくれば、アクセス制御を回避できます。古いバージョンでは別の値が使われるので、1回失敗しても結論は出せません:

```bash
# Next.js: 2つのレスポンスを比べる (CVE-2025-29927)
curl -sI http://192.168.56.20/admin
curl -sI http://192.168.56.20/admin -H "x-middleware-subrequest: middleware:middleware:middleware:middleware:middleware"
```

**GraphQL。** 型の一覧が返ってくれば、APIの全体像が把握できます:

```bash
# GraphQL: 型の一覧を要求する
curl -s http://192.168.56.20/graphql -H "Content-Type: application/json" -d '{"query":"{__schema{types{name}}}"}'
```

> これらのコマンドは、自分のシステム、または書面で許可されたシステムでのみ使ってください。本物のパスワードが見つかったら、そこで止めて、最小限の証拠だけを取り、顧客に知らせてください。

## Wappalyzerの代替: BuiltWith、WhatRuns、WhatWeb

| ツール | 仕組み | 選ぶべき場合 |
| --- | --- | --- |
| **BuiltWith** | 検索機能と履歴を備えたWebサイト | 過去にサイトが何を使っていたか見たいとき |
| **WhatRuns** | ブラウザ拡張機能 | ブラウズしながら別の視点で確認したいとき |
| WhatWeb | ターミナル、検査の強度を調整できる | バージョンを正確に読みたいとき |
| **httpx** | ターミナル、Wappalyzerのカタログを使う | 何百ものサイトを確認したいとき |

最も良い組み合わせは、**ブラウズ中はWappalyzer、確認にはWhatWeb**です。両者は異なる痕跡を読むので、互いの誤りを補えます。

## Wappalyzerで何も見つからないのはなぜか

| 見えるもの | 考えられる原因 | 対処 |
| --- | --- | --- |
| CloudflareなどCDNだけ | サーバーの前にサービスがある | サブドメインを確認してください。直接応答するものがよくあります |
| バージョンが出ない | サイトが隠している | ページのコードで`ver=`を探すか、公開ファイルを比べます |
| ブラウザより結果が少ない | ページがJavaScriptで生成されている | `full`モードに切り替えます |
| アイコンが空のまま | ページがすでに開かれていた | 再読み込みします |

## 自分のサイトの技術を隠す方法

まず、攻撃者にとって最も便利な情報であるバージョン番号を隠します:

```bash
# nginx、httpブロックの中
server_tokens off;
```

```bash
# PHP、php.iniファイル内
expose_php = Off
```

```bash
# WordPress、子テーマのfunctions.php内
remove_action('wp_head', 'wp_generator');
```

そのあと、`curl`の2つのコマンドで結果を確認してください。ただし、**隠すことは修正にはなりません**。古いプラグインは番号がなくても攻撃される可能性があります。

- **更新**: プログラム、プラグイン、ライブラリを更新し、使っていないものは削除します。
- **アクセス遮断**: Webサーバーで`/actuator`、`/.env`、および`.map`ファイルへのアクセスを拒否します。
- **ロボットを止める**: robots.txtに`WappalyzerBot`のルールを書けば、Wappalyzerのクローラーを止められます。ただし、拡張機能を入れて訪問した人には、技術が見えたままです。
- **リストを作る**: 使っているものの一覧を持ちましょう。脆弱性が公表されたとき、自分に関係するかすぐ分かります。

### 誰がサイトを調べているか見分ける

拡張機能だけを使う人は普通の訪問者に見えるので、**ログでは見分けられません**。見えてくるのは次の段階、つまり多数のURLを試し始めたときです。次のコマンドは、IPごとに存在しないページへのリクエスト数を数えます:

```bash
# 存在しないページを大量に要求するアドレス
awk '$9 == 404 {print $1}' access.log | sort | uniq -c | sort -rn | head
```

数分の間に404エラーが何百回も出るIPは、何かを探しています。リクエストの中に`/.env`、`/actuator/env`、`/wp-json/`が、それらを使っていないサイトに対して出ていれば、自動スキャンです。

## よくある質問

**Wappalyzerを使うのは合法ですか?** はい。サイトが通常の訪問者に送るものを読んでいるだけです。その後のWPScanやNucleiなどの検査には、許可が必要です。

**サイトはWappalyzerの使用に気づきますか?** 拡張機能を使うだけなら気づかれません。ブラウザの中で動くからです。一方、ターミナルのツールはログに残るリクエストを送ります。

**Wappalyzerは脆弱性を見つけますか?** いいえ。使われているプログラムを示すだけです。そのバージョンに既知の脆弱性があるかどうかは、ご自身で確認する必要があります。

**サイトのWordPressテーマを確認できますか?** 多くの場合できます。ページのコードでは、`wp-content/themes/`の後にテーマ名があることが多いです。

## 出典

- [httpx, ProjectDiscovery](https://github.com/projectdiscovery/httpx)
- [NucleiとWPScan: 技術から検査へ](https://github.com/projectdiscovery/nuclei)
- [NVD: 見つかった技術に関連する脆弱性](https://nvd.nist.gov/vuln/detail/CVE-2023-23752)
