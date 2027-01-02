---
title: ディープウェブとは？入り方・見方とダークウェブとの違い
description: ディープウェブとは何か、入り方、検索エンジン、ダークウェブとの違いを解説。隠れたページの探し方と守り方、ブラウザの選び方まで、実例とともに紹介します。
image: /dark-web-cose-come-funziona-rete-tor.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Dark Web
  - Tor
  - Deep Web
  - Privacy
  - Cybersecurity
slug: deep-web
keyword: ディープウェブ
ai_label: translated
---
**ディープウェブ**とは、インターネット上にあるものの、Googleには表示されないすべてのものです。メールやホームバンキング、病院の診療記録、サイト内検索で調べるデータベースなどがそうです。多くの人がほぼ毎日、通常のブラウザで、たいていはログインして利用しています。**ダークウェブ**はまた別もので、わざと隠された小さな部分です。Torのようなソフトでしか開けません。この記事では、違いや入り方、使える検索エンジン、そしてホワイトハッカーが企業が「見えないはず」と思っていたページをどう見つけるかを解説します。

## ディープウェブとは？仕組みと代表的な例

いちばん身近な例は、ログインが必要な会員専用エリアです。検索エンジンは三つの段階で仕事をします。ページを見つけ、内容を読み、インデックス（検索結果の元になる一覧）に登録します。どれか一つでも欠けると、ページは存在しても検索結果には出てきません。それがディープウェブです。

ディープウェブに残る理由はごく普通のものです。

| 除外される理由 | 例 |
| --- | --- |
| ログインが必要 | メール、ホームバンキング、会員エリア、非公開のチャット |
| 検索してから初めて表示されるページ | 列車の時刻表、図書館の蔵書検索 |
| 有料会員が必要 | 有料記事、学術誌 |
| サイトが表示しないよう求めている | `noindex`が指定されたページ |
| 誰もリンクしていない | サーバーにアップロードされて忘れられたファイル |

最初の四つは意図的なものです。最後の一つは多くの場合ミスで、[OSINT](/ja/articles/maltego/)（公開情報からの情報収集）やペネトレーションテストを行う人が注目する部分です。

> 「Googleに出てこない」は「保護されている」という意味ではありません。ログインなしで開けるページなら、アドレスを知っている人は誰でも読めます。

## ディープウェブとダークウェブの違い

| 項目 | サーフェスウェブ | ディープウェブ | ダークウェブ |
| --- | --- | --- | --- |
| 何か | Googleで見つかるページ | インデックス外のページ | 意図的に隠された小さな部分 |
| 開き方 | 通常のブラウザ | 通常のブラウザ（多くはログイン付き） | Tor Browserなど専用のソフト |
| アドレス | `.it`, `.com` | `.it`, `.com` | `.onion` |
| 例 | オンライン新聞 | 自分のメールボックス | Torでしか開けないフォーラム |
| 合法か | はい | はい | 入るだけなら可、薬物や盗まれたデータの購入は不可 |

ダークウェブは全体がGoogleの外にあるので、ディープウェブの一部です。逆は成り立ちません。メールはディープウェブですが、ダークウェブとは無関係です。隠れた側の詳しい内容は[ダークウェブ](/ja/articles/dark-web/)のガイドをご覧ください。

### ディープウェブはインターネットの90%というのは本当ですか？

誰も正確には分かりません。この数字は氷山の写真とともに出回っていますが、ほとんどの推定は、Michael Bergmanが2001年に発表した研究にさかのぼります。当時のWebは今とはまったく別の世界でした。インデックスされていない部分がずっと大きいこと自体は、もっともらしい話です。しかし、正確で最新の数字はありません。

## ディープウェブの入り方

決まった入り口はありません。何を探すかで変わります。

1. 自分のデータなら、サイトを開いてログインします。メール、銀行、診療記録の閲覧サイトなどです。
2. 文書や研究なら、次のセクションの専門の検索エンジンを使います。
3. 削除されたページなら、Wayback Machineでコピーを探します。
4. 公開アーカイブなら、サイトに入って内部の検索窓を使います。Googleに見えるのは検索窓までで、その先の結果はすべて見えるわけではありません。

どの手順にも特別なソフトは必要ありません。

### Torは必要ですか？

いいえ。Tor Browserは`.onion`のサイト、つまりダークウェブを見るためのものです。Firefoxをベースに、通信を複数のボランティアのコンピュータ経由で流すソフトです。メールを読むためにTorを使っても、新しい場所に行けるわけではありません。

### スマートフォンからのディープウェブの入り方

同じ要領です。ブラウザかアプリを使い、ログインします。ストアには「Deep Web」の名前で秘密のアクセスを約束するアプリがあります。その正体は、目を引く名前を付けただけのブラウザです。インストールする前に、誰が公開しているか、どんな権限を求めているかを確認してください。Androidで`.onion`のサイトを見るには、公式のTor Browserがあります。

### ディープウェブに入るためのサイトはありますか？

いいえ。そうしたものを売る人は信用しないでください。「ディープウェブのリンク集」に載っているのは、ほとんどが`.onion`のアドレス、つまりダークウェブです。しかも多くは、すでに使えなくなっているか、ほかのサイトを装った詐欺用の偽サイトです。

## ディープウェブの検索エンジン

これらのツールは、Googleが苦手な場所を探します。合法で、無料で利用でき、今お使いのブラウザで開けます。

| ツール | 見つかるもの |
| --- | --- |
| Wayback Machine | 消えたサイトを含む過去のバージョン |
| Google ScholarとBASE | 学術論文と学位論文 |
| PubMed | 医学研究 |
| WorldCatとCiNii Books | 世界と日本の図書館の蔵書目録 |
| crt.sh | サイトの証明書と、そこから分かるサブドメイン |
| [Shodan](/ja/articles/shodan/) | インターネットに接続された機器とサービス |
| Ahmia | `.onion`のサイト、つまりダークウェブ |

## ハッカーが隠れたページを見つける方法

攻撃者が関心を持つのは、ミスで生まれたディープウェブです。バックアップ、古い管理画面、社内文書などです。ペネトレーションテストではこの段階を偵察（攻撃の前の情報収集）と呼びます。例の`example.com`はプレースホルダーです。自分のドメイン、または書面で許可を得たドメインだけを入れてください。

![忘れられたページからデータまで](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvmlLvmkoPogIUgfCDlhazplovmg4XloLHmupAgfCDkvIHmpa3jgrXjgqTjg4gmcXVvdDssICZxdW90OzEgJmd0OyAyIHwg5Y+k44GE44Ki44OJ44Os44K544Go44K144OW44OJ44Oh44Kk44Oz44KS5o6i44GZJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IEdvb2dsZeOBjOihqOekuuOBl+OBquOBhOe1jOi3ryZxdW90OywgJnF1b3Q7MSAmZ3Q7IDMgfCDjg63jgrDjgqTjg7PjgZvjgZrjgavjg5rjg7zjgrjjgpLplovjgY8mcXVvdDssICZxdW90OyEgMyAmZ3Q7IDEgfCDjgrXjg7zjg5Djg7zjgYzjg4fjg7zjgr/jgpLov5TjgZkmcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDE2IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjQwNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjMyLjY3NTkiIHk9Ijg5IiB3aWR0aD0iMzE1Ljk4MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIOWPpOOBhOOCouODieODrOOCueOBqOOCteODluODieODoeOCpOODs+OCkjwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPuaOouOBmTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MSIgeDI9IjI3NiIgeTI9IjE2MSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTkuMDYyMSIgeT0iMTg1IiB3aWR0aD0iMjYzLjIwOSIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIEdvb2dsZeOBjOihqOekuuOBl+OBquOBhOe1jOi3rzwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjM0IiB4Mj0iMTA1LjMzMyIgeTI9IjIzNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTMxLjYzOSIgeT0iMjU4IiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4g44Ot44Kw44Kk44Oz44Gb44Ga44Gr44Oa44O844K444KS6ZaL44GPPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzA3IiB4Mj0iNDU0LjY2NyIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTUwLjg5OSIgeT0iMzMxIiB3aWR0aD0iMjU4LjIwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4g44K144O844OQ44O844GM44OH44O844K/44KS6L+U44GZPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMzgwIiB4Mj0iMTA1LjMzMyIgeTI9IjM4MCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+5pS75pKD6ICFPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7lhazplovmg4XloLHmupA8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj7kvIHmpa3jgrXjgqTjg4g8L3RleHQ+Cjwvc3ZnPgo=)

### Google dork：インデックスがすでに拾ったもの

dorkは、演算子を使って結果を絞り込む検索クエリです。誤ってインデックスに入ったファイルを見つけます。

```text
site:example.com filetype:pdf
site:example.com intitle:"index of"
site:example.com inurl:admin
site:example.com filetype:sql OR filetype:log OR filetype:bak
site:example.com -site:www.example.com
```

最後の行は、メインのドメイン以外のサブドメインを表示します。すぐに使える検索式は数千件あり、OffSecが管理する[Google Hacking Database](https://www.exploit-db.com/google-hacking-database)にあります。見つかった文書からは、さらに別の情報も分かります。FOCAを使うと、メタデータ（ファイルの中に隠れた情報）に残っているユーザー名やソフト名を読めます。

### robots.txtとサイトマップ：サイトが自分で公開するリスト

ファイル`robots.txt`は、検索エンジンに巡回させないフォルダを伝えます。誰でも読めるので、隠したかったものをそのまま示していることがあります。

```bash
# サイトが巡回しないよう求めるフォルダ
curl -s https://example.com/robots.txt | grep -i disallow
# サイトマップに記載されたアドレス
curl -s https://example.com/sitemap.xml | grep -o '<loc>[^<]*'
```

### Wayback Machine：過去のアドレス

メニューから外された管理画面が、まだ動いていることがあります。アーカイブには、何年にもわたって確認されたアドレスが残っています。

```bash
# ドメインの保存済みアドレスをすべて、重複なしで
curl -s 'https://web.archive.org/cdx/search/cdx?url=example.com&matchType=domain&fl=original&collapse=urlkey' > urls.txt
# 通常は公開されないはずのファイルだけ
grep -Ei '\.(sql|bak|zip|env|log|old|xlsx)([?]|$)' urls.txt
```

### 証明書：公表されていないサブドメイン

HTTPSの証明書は、ほぼすべて公開の記録に載ります。そこには`dev`、`vpn`、`staging`のような名前が見つかります。

```bash
# ドメインの証明書に含まれる名前
curl -s 'https://crt.sh/?q=%25.example.com&output=json' | jq -r '.[].name_value' | sort -u
```

ほかの情報源まで広げるなら、SubfinderとAmassがあります。

### JavaScriptファイル：コードに書かれたアドレス

ブラウザで動くコードには、APIのパス（アプリ同士がデータをやり取りする入口）がよく含まれています。

```bash
# JavaScriptファイル内の引用符で囲まれたパス
curl -s https://example.com/js/app.js | grep -oE '"/[A-Za-z0-9_/?=.-]+"' | sort -u
```

### ffuf：名前を一つずつ試す

どの情報源も役に立たなければ、よくある名前のリストを試し、サーバーの応答を見ます。

```bash
# リストの名前を試し、有用な応答だけ表示
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt -mc 200,301,302,401,403 -rate 20
# バックアップファイルも同様
ffuf -u https://example.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt -e .bak,.old,.zip,.sql -mc 200 -rate 20
```

`-mc`では表示する応答コードを選び、`-rate`では、サーバーに負荷をかけないよう毎秒のリクエスト数を制限します。フィルター、サブドメイン、パラメーターはffufのガイドにあります。別の方法としてGobusterもあります。

### 見つけたページからデータへのアクセスまで

アドレスを見つけるのは作業の半分です。大事なのは、本当に保護されているかを確かめることです。

| 見つけたもの | 試すこと | 成功した場合 |
| --- | --- | --- |
| 内部ページ | ログインせずに開く | アクセス制御がない |
| `/api/invoices?id=10` | テスト用の自分のユーザーで、10を11に変える | IDORであり、ほかの人のデータが見える |
| フォルダ`/.git/` | `/.git/HEAD`を読む | ソースコードを再構築できることがある |
| クラウドストレージ | 認証情報なしでファイルを一覧表示 | バケット（クラウド上のフォルダ）が公開されている |
| 古い管理画面 | バージョンと初期設定の認証情報を調べる | ネットワークへの入口になる |

```bash
# 見つかった各アドレスの応答コード：ログインなしで200なら要注意
while read -r u; do printf '%s %s\n' "$(curl -s -o /dev/null -w '%{http_code}' "$u")" "$u"; done < urls.txt
# 公開されたGitリポジトリ：応答に「ref:」があれば問題あり
curl -s https://example.com/.git/HEAD
# 誰でも読めるS3バケット
aws s3 ls s3://example-bucket --no-sign-request
```

許可を得たテストでは、必要最小限の確認で止めます。文書は1件だけにし、大量のコピーは取りません。クラウドのアーカイブにはS3Scannerがあります。

## 実験：ページを隠して見つけ直す

必要なのは5分と自分のパソコンだけです。このテスト用サイトには、`robots.txt`でだけ触れられている「秘密」のフォルダがあります。

```bash
# テスト用サイトを作る
mkdir -p site/old-backup site/js && cd site
printf 'User-agent: *\nDisallow: /old-backup/\n' > robots.txt
printf 'customer list, draft\n' > old-backup/customers.txt
printf 'fetch("/api/v1/invoices?id=10")\n' > js/app.js
# 起動する。自分のパソコンからのみアクセス可能
python3 -m http.server 8080 --bind 127.0.0.1
```

もう一つのターミナルから、攻撃者の役をやってみてください。

```bash
# サイト自身がフォルダを示している
curl -s http://127.0.0.1:8080/robots.txt
# 応答は200：ログインなしでファイルが開く
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/old-backup/customers.txt
# 四つの名前のリストだけで、robots.txtがなくても見つけられる
printf 'admin\nold-backup\njs\ntest\n' > words.txt
ffuf -s -u http://127.0.0.1:8080/FUZZ -w words.txt
```

最初のコマンドは`Disallow: /old-backup/`、二つ目は`200`、最後は`old-backup`と`js`を表示します。これらのページはどれもGoogleには出てきませんが、すべて開けてしまいます。

## 見つけられてはいけないページの守り方

ルールは一つです。**隠すことは守ることではありません**。非公開のページは、アドレスを知る人がいなくても、アクセスしてくる人が誰かを必ず確認する必要があります。

| 対策 | 効果 | それだけで十分か |
| --- | --- | --- |
| サーバー側で制御するログインと権限 | 権限のない人を止める | はい、基本です |
| `noindex` | Googleの検索結果からページを外す | いいえ、ページは開いたままです |
| `robots.txt` | 検索エンジンに巡回しないよう求める | いいえ、しかも公開されています |
| 長くランダムなアドレス | 推測を難しくする | いいえ、チャットやログに残ることがあります |

多くの人が間違えるポイントがあります。`robots.txt`でページをブロックすると、Googleはその`noindex`を読めなくなり、それでもアドレスが表示されることがあります。[Googleのドキュメント](https://developers.google.com/search/docs/crawling-indexing/block-indexing)にもあるとおり、インデックスから外すには、ブロックなしの`noindex`か、パスワードが必要です。

Nginxでフォルダを閉じるには、次のようにします。

```nginx
# パスワード必須で、検索エンジンにも出ない
location /reports/ {
    auth_basic "Restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    add_header X-Robots-Tag "noindex" always;
}
# .gitや.envのような隠しファイルは、一切配信しない
location ~ /\.(?!well-known) {
    deny all;
}
```

隠れたページを探す人は痕跡を残します。同じIPアドレスから数分のうちに404エラーが何百回も出るのです。確認するには、次のコマンドを使います。

```bash
# 存在しないページへのリクエストが多いIPアドレス
awk '$9 == 404 {print $1}' /var/log/nginx/access.log | sort | uniq -c | sort -rn | head
```

そのうえで、dork、証明書、アーカイブを使ったこのガイドの調査を、毎月自分のサイトに対して繰り返してください。自分で見つけられるものは、ほかの人も見つけられます。

## ディープウェブは違法ですか？危険ですか？

違法ではありません。メールを読むときにも、ディープウェブを使っています。許可なく保護されたエリアに入ると犯罪になり、日本では不正アクセス禁止法が適用されます。URLを推測できたからといって、入ってよいわけではありません。他人のデータが公開されていたら、作業を止めて、サイトの運営者に知らせてください。

Googleに表示されるかどうかは、ウイルスとは関係ありません。本当のリスクは二つです。パスワードを盗む偽のログインページ、つまりフィッシングと、不正侵入されたサービスから自分のデータが流出することです。後者の場合は、情報漏えいのあとにすべきことを読んでください。

## ディープウェブの階層とMariana's Webの伝説

ネット上には、5層、7層、8層などに分けた階層図が出回っています。その最深部が**Mariana's Web**で、量子コンピュータでしか到達できない秘密の領域だとされています。しかし、この名前で記録されたネットワークは存在せず、技術的な階層の分類もありません。実際の区別は三つです：インデックスされているもの、されていないもの、Torのようなネットワークでしか開けないものです。

### 不気味な動画とレッドルーム

YouTubeにある「ディープウェブの動画」は、YouTubeで公開されている以上、ディープウェブのものではありません。たいていは創作の映像か、派手なタイトルの謎解きゲームです。有料で暴力を生中継する**レッドルーム**は作り話とされ、実際に確認された例はありません。チケットを売るサイトは、お金を狙っています。

「人体実験」や「人間人形」も同じです。本当の話のように書かれた怪談で、確かめられる出典もないまま、サイトからサイトへコピーされています。

### 偽札などの広告

偽札の広告は、ダークウェブやTelegram、さらに一般のSNSにもあります。多くは買い手を狙った詐欺です。また、偽札を使うために買うことは、いずれにせよ犯罪です。

## ディープウェブとTelegram

Telegramはディープウェブではありません。ただ、非公開のチャットはGoogleに出てこないので、技術的な定義では含まれます。「ディープウェブ」を名乗るチャンネルやグループは、盗まれたパスワードをまとめたファイルやリンクを提供していることが多く、中にはマルウェア、詐欺、実在する人のデータがあります。防御側の人は、買ったりダウンロードしたりせず、自社の名前が出ていないかを確かめるために見ています。

## 「Deep Web」のドキュメンタリーとアルバム

「Deep Web」は、Alex Winterによる2015年のドキュメンタリーの題名でもあります。隠れた市場であるSilk Roadと、ロス・ウルブリヒトの裁判を扱っています。タイトルに反して、内容はダークウェブです。一方、「No Love Deep Web」はバンドDeath Gripsのアルバムで、2012年に発表されました。

## ディープウェブのよくある質問

### ディープウェブとダークウェブの違いは何ですか？

ディープウェブは、検索エンジンに表示されないページ全体のことです。メールもここに入ります。ダークウェブは、Torのようなネットワークでしか開けない小さな部分です。

### ディープウェブにはどうやってアクセスしますか？

通常のブラウザで開くだけです。サイトを開いてログインするか、サイト内の検索窓を使います。Torが必要なのは`.onion`のアドレスだけです。

### Googleでディープウェブを見つけられますか？

定義上は見つけられません。しかし、Googleから目的のサイトにたどり着くことはできます。そのあとは、ログインかサイト内の検索窓を使います。dorkが見つけるのは、逆にインデックスに入っているはずのないページです。

### ディープウェブの検索エンジンでおすすめはどれですか？

探すものによって変わります。論文や研究ならGoogle ScholarかBASE、本ならWorldCat、消えたサイトならWayback Machine、`.onion`のサイトならAhmiaです。

### 警察はディープウェブでの行動を見られますか？

メールや銀行を使うのは普通の行為です。ただし捜査では、ほかのサイトと同じように、サービス事業者が保存しているデータの提出を求められることがあります。

## 出典

- [Google Hacking Database (OffSec)](https://www.exploit-db.com/google-hacking-database)
- [OWASP WSTG：偵察、メタファイル、ffuf](https://wstg.owasp.org/latest/05-Information_Gathering/03-Review_Webserver_Metafiles_for_Information_Leakage)
- [ローカル環境での検証（2027年1月1日）：python http.server、curl、ffuf](https://github.com/ffuf/ffuf)
