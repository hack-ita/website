---
title: Burp Suiteの使い方｜ダウンロードと初めての操作
description: Burp Suiteの使い方を解説。無料版との違い、ダウンロード、証明書の設定、最初のリクエスト、RepeaterとIntruderによる脆弱性の探し方まで順に紹介します。
image: /burp-suite-web-application-penetration-testing.webp
draft: false
date: 2027-01-01
categories:
  - web-hacking
subcategories:
  - recon
tags:
  - burp suite
  - web fuzzing
  - web hacking
  - Web Application Security
  - Web Penetration Testing
featured: true
slug: burp-suite
keyword: burp suite
ai_label: translated
---
**Burp Suite（バープスイート）は、ブラウザがサイトに送るリクエストを見て、書き換えられるプログラムです。** Webアプリケーションの脆弱性を探すための基本ツールです。ここではインストールから、最初のリクエストを止めて、動作を確認したリクエストを使って、SQLインジェクションやIDORなどの不備を見つける方法まで説明します。

## Burp Suiteとは何ですか？何ができるのか

Burp Suiteは、Webサイト、Webアプリケーション、APIのセキュリティを確認するためのプログラムです。ブラウザとサイトの**間に入り**、送られるリクエストを一つずつ見て、止めて、書き換えて、サーバーの応答を確認できます。この種のプログラムは**[プロキシ](/ja/articles/proxy-guide/)**と呼ばれます。開発元はPortSwiggerです。

![Burp Suiteはブラウザとサイトの間に入る](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDM5MyIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvjg5bjg6njgqbjgrYgfCBCdXJwIFN1aXRlIHwg44K144Kk44OIJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOS+oeagvDogMTAwJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IOWkieabtOW+jOOBruS+oeagvDogMSZxdW90OywgJnF1b3Q7MyAmZ3Q7IDIgfCDjgrXjg7zjg5Djg7zjga7lv5znrZQmcXVvdDssICZxdW90OzIgJmd0OyAxIHwg6Kqt44KT44Gg44KK5aSJ5pu044GX44Gf44KK44GZ44KL5b+c562UJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjM5MyIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNzUiIHgyPSIxMDEuMzMzIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9Ijc1IiB4Mj0iMjgwIiB5Mj0iMzgxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSI3NSIgeDI9IjQ1OC42NjciIHkyPSIzODEiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxMjYuMjc5IiB5PSI4OSIgd2lkdGg9IjEyOC43NzQiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTExIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDkvqHmoLw6IDEwMDwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEzOCIgeDI9IjI3NiIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjc3LjIxMiIgeT0iMTYyIiB3aWR0aD0iMTg0LjI0MyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIOWkieabtOW+jOOBruS+oeagvDogMTwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjExIiB4Mj0iNDU0LjY2NyIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjc4Ljc1MyIgeT0iMjM1IiB3aWR0aD0iMTgxLjE2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIOOCteODvOODkOODvOOBruW/nOetlDwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDIuMzA1OSIgeT0iMzA4IiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIOiqreOCk+OBoOOCiuWkieabtOOBl+OBn+OCiuOBmeOCi+W/nOetlDwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzU3IiB4Mj0iMTA1LjMzMyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44OW44Op44Km44K2PC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5CdXJwIFN1aXRlPC90ZXh0PgogIDxyZWN0IHg9IjM3Ny4zMzMiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44K144Kk44OIPC90ZXh0Pgo8L3N2Zz4K)

これが重要なのは、サイトがブラウザから届いた値をそのまま信用していることが多いからです。ページ上でロックされている入力欄も、リクエストの中では変更できます。Burpで値を変えれば、サーバーが本当に検査しているかどうかがわかります。

| ツール | 役割 |
| --- | --- |
| **Proxy** | リクエストを止める、表示する、記録する |
| **Repeater** | 手で変更したリクエストを再送する |
| **Intruder** | 値のリストを自動で試す |
| **Decoder** | Base64、URLなどの形式を変換する |
| **Comparer** | 二つの応答の違いを表示する |
| **Sequencer** | トークンが予測可能かどうかを確認する |
| **Scanner** | 脆弱性を自動で探す（有料版のみ） |

## Burp Suiteの料金はいくらですか？Community版とProfessional版

Burp Suite Community Editionは無料で、Professionalは499ドルです。Community Editionは、学習や手作業のテストには十分です。Professionalの価格は、2027年1月1日に公式サイトで確認したものです。サブスクリプションは利用者個人に紐づき、無料の試用期間もあります。

| 機能 | Community | Professional |
| --- | --- | --- |
| Proxy、Repeater、Decoder、Comparer | はい | はい |
| Intruder | デモ版 | 完全版 |
| プロジェクトの保存 | いいえ | はい |
| 自動スキャナー | いいえ | はい |
| ブラインド型脆弱性向けのCollaborator | いいえ | はい |
| プロジェクト全体の検索 | いいえ | はい |
| 拡張機能 | ほぼすべて | すべて |

顧客の案件で使うならProfessionalがおすすめです。プロジェクトを保存でき、Collaboratorを使えば数時間の作業を節約できます。大量のサイトを自動で点検する企業向けには、**Burp Suite DAST**もあります。

### Burp Suite Professionalのライセンスキーとクラック版

ライセンスキーは、サブスクリプションまたは無料試用で入手します。GitHubやフォーラムにある「クラック版」は避けてください。Burpの中にはパスワード、Cookie、顧客データが流れます。改変されたプログラムは、それらを簡単にコピーできてしまいます。

## Burp Suiteをインストールするにはどうすればいいですか？

Burp Suiteは**portswigger.net**からダウンロードします。64ビットのシステムと、最低4GBのRAMが必要です。大きなプロジェクトでは16GBあると安心です。

| OS | 手順 |
| --- | --- |
| Windows | インストーラーをダウンロードして起動し、手順に従う |
| Mac | IntelかApple Siliconを選ぶ。Apple SiliconではJARファイルは動きません |
| Linux | 使っているCPU（IntelまたはARM）用のインストーラーをダウンロードする |
| Kali Linux | パッケージ`burpsuite`をインストールする |

Kaliでは次のコマンドを実行します。

```bash
sudo apt update
sudo apt install burpsuite
burpsuite
```

初回起動時は一時プロジェクトを選び、提示された設定のままにして、**Start Burp**を押します。

## Burp Suiteはどうやって起動しますか？最初のリクエスト

設定は不要で、すぐに使えます。Burpには最初から使えるブラウザが入っています。

1. **Proxy → Intercept**を開き、**Open Browser**を押します。
2. テストを許可されたサイトを開きます。
3. **Intercept on**にしてページを再読み込みすると、リクエストがBurpで止まります。
4. 値を変更してから**Forward**で送信するか、**Drop**で破棄します。
5. **Intercept off**に戻して、通常どおりサイトを操作します。

普段はインターセプトをオフにして作業することが多いでしょう。すべての通信は**Proxy → HTTP history**に残るので、一般ユーザーとして機能を使い、後で落ち着いてリクエストを見直せます。

### テスト前にスコープを設定する

**スコープ**とは、テストしてよいサイトの一覧です。リクエストを右クリックして**Add to scope**を選び、履歴を絞り込んで対象だけを表示します。こうすると、決済サービスのような外部サービスに誤って攻撃を送ってしまうのを防げます。

## FirefoxとAndroidでBurp Suiteの証明書を使う

Burpの内蔵ブラウザを使う場合、この手順は不要です。別のブラウザやスマートフォンを使う場合だけ必要です。Burpの証明書がなければ、HTTPSのサイトでエラーになります。

**Firefox:**

1. ネットワーク設定でプロキシ`127.0.0.1:8080`を指定し、HTTPSにも適用します。
2. Burpを起動した状態で`http://burpsuite`にアクセスし、**CA Certificate**をダウンロードします。
3. 設定で「**証明書**」を検索し、**証明書を表示 → 認証局証明書**を開いて**インポート**を押します。
4. 「この認証局によるウェブサイトの識別を信頼する」にチェックを入れ、Firefoxを再起動します。

**Android:** Burpで、ネットワークから接続できるリスナーを作成します。次に、スマートフォンのWi-FiでプロキシとしてPCのIPアドレスを設定します。証明書を拡張子`.der`のDER形式でエクスポートし、インストールします。**Android 7**以降では、多くのアプリがユーザーが追加した証明書を受け入れないため、一部の手順ではroot権限のあるテスト用端末が必要になります。

> 専用のブラウザプロファイルを使い、作業が終わったら証明書を削除してください。Burpの秘密鍵を持つ人は、あなたの通信を読めてしまいます。

## Repeater：手作業で脆弱性を見つける

Repeaterは最もよく使うツールです。履歴からリクエストを選んで**Ctrl+R**を押し、一か所だけ変更して**Send**を押し、応答を比べます。例は、意図的に脆弱にしたローカルのテストアプリケーションから取っています。

### SQLインジェクション

数字の後ろに引用符を一つ入れると、サイトがデータベースに送るクエリ（問い合わせ文）が壊れます。

```http
GET /product?id=1' HTTP/1.1
Host: 127.0.0.1:8099
```

```text
HTTP/1.0 500 Internal Server Error

OperationalError: unrecognized token: "'"
```

エラーは、入力した文字列が検証されずにデータベースへ届いていることを示しています。`1 ORDER BY 4--`を送ると別のエラーが出るので、列は3つだとわかります。次に、別のテーブルのデータを取得します。

```http
GET /product?id=0%20UNION%20SELECT%20NULL,username,password%20FROM%20users-- HTTP/1.1
Host: 127.0.0.1:8099
```

```text
HTTP/1.0 200 OK

admin: 5f4dcc3b5aa765d61d8327deb882cf99
```

adminユーザーのパスワードのハッシュが返ってきました。実際のテストでは、証拠が取れた時点で止めてください。全ユーザーをダウンロードする必要はありません。

### IDOR：別の人のデータを見る

Aliceの注文番号は101です。番号を102に変え、Aliceのセッションのまま送ります。

```http
GET /api/orders/102 HTTP/1.1
Host: 127.0.0.1:8099
```

```text
{"id": 102, "owner": "bob", "total": 9}
```

サーバーはBobの注文を表示しました。この脆弱性はIDORと呼ばれます。サイトはログインしているユーザーを確認していますが、そのオブジェクトが本当にその人のものかは確認していません。必ず自分のアカウントを2つ使ってテストしてください。

### マスアサインメント：余分なフィールドで管理者になる

ページでは名前しか変更できません。ロールのフィールドを手で追加します。

```http
POST /api/me HTTP/1.1
Host: 127.0.0.1:8099
Content-Type: application/json

{"name":"alice","role":"admin"}
```

```text
{"name": "alice", "role": "admin"}
```

サーバーは受け取ったものをすべて保存してしまいました。フィールド名は、APIの他のレスポンスを見ればわかることが多いです。

### Repeaterで試すその他のペイロード

| 脆弱性 | 送るもの | 確認できる反応 |
| --- | --- | --- |
| XSS | `<img src=x onerror=alert(1)>` | ページにそのまま出力され、ブラウザで実行される |
| パストラバーサル | `../../../../etc/hostname` | ファイルの内容が見える |
| コマンドインジェクション | `127.0.0.1;id` | サーバーのユーザー名が表示される |
| CSRF | トークンを入れずに同じリクエスト | それでも受け付けられる |
| アクセス制御 | Cookieを入れずに同じリクエスト | それでもデータを受け取る |

URLに入れる際は、スペースや記号をエンコードすることを忘れないでください。テキストを選択して**Ctrl+U**を押します。

## Burp Suite Intruderで値のリストを試す

Intruderは、同じリクエストを繰り返し、`§`で印を付けた一か所だけ値を変えます。リクエストは**Ctrl+I**でIntruderに送ります。

| 攻撃の種類 | 動き方 | 使う場面 |
| --- | --- | --- |
| **Sniper** | 一つのリストを、一か所ずつ | IDやファイル、パラメーターを探すとき |
| **Battering ram** | すべての位置に同じ値 | 同じユーザー名を二か所に入れるとき |
| **Pitchfork** | 複数のリストを同時に進める | ユーザー名とパスワードの組み合わせがわかっているとき |
| **Cluster bomb** | すべての組み合わせ | 各リストの項目が少ないとき（多いと組み合わせ数が爆発的に増えます） |

例として、存在するユーザーを調べます。変更する位置はユーザー名です。

```http
POST /login HTTP/1.1
Host: 127.0.0.1:8099
Content-Type: application/x-www-form-urlencoded

username=§admin§&password=x
```

ラボでは、実在するユーザーは`Wrong password`を返し、架空のユーザーは`User not found`を返します。注意してください。ここではステータスも長さも**同じ**で、どちらも200と14です。長さだけで並べ替えると何も見えないので、エラーメッセージのテキストに対して**Grep - Match**を使います。

Community版のIntruderは速度が制限されています。長いリストにはffufを使ってください。そしてパスワードを試す前に、アカウントのロック設定を確認してください。数回の試行で本当のユーザーがログインできなくなることがあります。

## Burp Suiteとsqlmapを一緒に使う

Repeaterで疑わしい箇所が見つかったら、**Copy to file**でリクエストをファイルに保存し、sqlmapに渡します。Cookieやヘッダーも一緒に渡せます。

```bash
sqlmap -r request.txt -p id --batch --dump -T users
```

ラボでは、テーブル`users`を抽出できましたが、同時にサーバー上で39件のエラーも発生させてしまいました。本番サイトでは事前に許可を取り、疑わしいパラメーターだけにテストを限定してください。

## Collaborator：応答に現れない脆弱性を探す

サーバーがペイロードを実行しても、何も表示されないことがあります。**Collaborator**はProfessional版でのみ使えます。一意のアドレスを提供してくれるので、**Insert Collaborator payload**でリクエストに入れます。サーバーがそのアドレスにアクセスしてきたら、脆弱性の証拠になります。

これはSSRF（サーバーが指定されたアドレスにアクセスする脆弱性）、XXE、ブラインドのコマンドインジェクションに役立ちます。ただし、DNSの問い合わせがあっただけでは不十分です。アンチウイルスやフィルターから来ている可能性があります。誰が、どのプロトコルで呼び出したかを確認してください。

## Burp Suiteのおすすめ拡張機能

**Extensions → BApp Store**から入れられます。以下はCommunity版でも動きます。

| 拡張機能 | 用途 |
| --- | --- |
| **Autorize** | 権限の低いユーザーで、すべてのリクエストを繰り返す |
| **Param Miner** | 隠しパラメーターを探す |
| **JWT Editor** | JWTトークンを読み取り、編集する |
| **Turbo Intruder** | 大量のリクエストを送る。レースコンディションに便利 |
| **Logger++** | すべてのツールのリクエストを記録し、絞り込む |

まずAutorizeから始めてください。権限の不備は多く、どのスキャナーもうまく見つけられません。

## Burp Suite Professionalのスキャナー

**Dashboard → New scan**でURLを入力し、モードを選びます。**Lightweight**は最長15分で、最初に試すのに向いています。スキャナーはフォームに実際のデータを送るため、注文の作成、メール送信、コンテンツ削除が起こる可能性があります。そうしたページは除外し、すべての結果を手で確認してください。

## これらの攻撃を防ぐ方法

Burpをブロックしても意味がありません。攻撃者は別の道具を使うだけです。重要なのはサーバーの動きです。

- **すべてをサーバー側で検査してください**: ブラウザから送られる価格、ロール、所有者を信用してはいけません。
- **パラメーター付きのクエリを使い**、SQLインジェクションを防いでください。エラーは一般的なメッセージにしてください。
- **想定されたフィールドだけを受け付けてください**。余分なフィールドは拒否します。
- **存在しないユーザーとパスワード違いで、同じ応答を返してください**。
- **ログイン試行回数を制限し**、二要素認証を有効にしてください。

ログでは、同じIPアドレスからの500エラーの多発、連番で要求される注文番号、パラメーター内のクォートやHTMLタグに注意してください。一方、プログラム名は簡単に偽装できます。判断材料にはなりません。

## Burp Suiteでよくある問題

| 問題 | 原因 | 解決策 |
| --- | --- | --- |
| サイトが表示されない | インターセプトがオンになっている | **Forward**を押すか、オフにする |
| 証明書のエラー | Burpの証明書がない | **インポート**で認証局証明書に追加する |
| 履歴にリクエストがない | ブラウザがプロキシを使っていない | アドレスとポートを確認するか、Burpの内蔵ブラウザを使う |
| ポート8080が使用中 | 別のプログラムが使っている | Proxyの設定でポートを変更する |
| スマートフォンのアプリが動かない | アプリ指定の証明書しか受け付けない | アプリのテスト版か、検証用の端末を使う |
| Burpが遅い | メモリ不足または通信量が多い | スコープを設定し、不要なタブを閉じる |

## Burp SuiteとOWASP ZAP：どちらを選ぶか

| ツール | 選ぶ場合 |
| --- | --- |
| Burp Suite Community | 手作業のテストを学びたい。ガイドが多い |
| Burp Suite Professional | 仕事でテストする |
| ZAP | 無料のオープンソーススキャナーがほしい |
| Caido | より新しく軽量なプロキシを探している |

初心者には、Burp Communityがおすすめです。ラボやガイドのほぼすべてがこれを前提にしています。お金をかけずにスキャナーが必要なら、ZAPが適しています。

## Burp Suiteの学び方：Academyと認定資格

PortSwiggerの[Web Security Academy](https://portswigger.net/web-security)は無料で、ブラウザ上で実践的なラボを受けられます。SQLインジェクション、アクセス制御、XSSから始めてください。必要なのはProxyとRepeaterだけです。

認定資格は**Burp Suite Certified Practitioner (BSCP)** です。有効期間は5年で、受験には有効なProfessionalのサブスクリプションが必要です。

## Burp Suiteに関するよくある質問

**Burp Suiteの使用は合法ですか？** はい、合法です。ただし、他人のサイトを書面による許可なく使うのは違法です。練習には無料のラボを選んでください。

**Burp Suiteは脆弱性スキャナーですか？** はい、ただしProfessional版だけです。Community版では手作業で脆弱性を見つけます。

**Burp Suiteは今も使われていますか？** はい。Webアプリケーションのテストで最もよく使われるツールの一つで、頻繁に更新されています。

**Burp Suiteの限界は何ですか？** Community版はプロジェクトを保存できず、Professional版は有料です。どちらも、サイトのロジックを自動では理解できません。

**Burp Suiteはオンラインで動きますか？** いいえ、コンピューターにインストールするプログラムです。

## 出典

- [PortSwigger：Burp Suiteのエディションと価格](https://portswigger.net/burp/pro)
- [PortSwigger Docs：Burp Suiteのインストール](https://portswigger.net/burp/documentation/desktop/getting-started/system-requirements)
- [PortSwigger Docs：プロキシ証明書](https://portswigger.net/burp/documentation/desktop/external-browser-config/certificate)
