---
title: パスキーとは？仕組み・作成・削除方法と偽サイトによる突破
description: パスキーとは何か、Google・Amazon・iPhoneでの作成と削除方法、偽サイトに誘導される手口まで、ローカル環境で再現できる形で具体的に解説します。
image: /passkey.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - phishing
  - social engineering
  - account takeover
  - session hijacking
  - mfa bypass
slug: passkey
keyword: パスキーとは
ai_label: translated
---


**パスキー**とは、パスワードに代わるデジタルの鍵です。スマートフォンやパソコン、またはパスワード管理ツールに保存され、端末のロック解除と同じ操作（指紋、顔、PIN）で使います。覚えるものも入力するものもないため、偽のサイトに入力させられることもありません。本記事では、Google、Amazon、Microsoft、Apple、WhatsAppでの作成・確認・削除方法と、紛失時の対処を説明します。ヘッドホンや車で求められる「Bluetoothのパスキー」は別物なので注意してください。そのうえで攻撃側の視点も扱います。パスキーは強いため、攻撃者はその周辺を狙います。パスワードへ戻らせる、開いたセッションを盗む、アカウント回復を悪用する、といった手口です。それぞれの仕組みと、許可されたテストでの確認方法を見ていきましょう。

## パスキーとは何ですか？

パスキーを作ると、端末が互いに関連した2つの鍵を生成します。**秘密鍵**は端末かパスワード管理ツールに残ります。**公開鍵**はサイトに渡します。サイトが受け取るのは秘密の情報ではありません。データベースが盗まれても、公開鍵だけでは誰もログインできません。

例をあげます。ネットショップを開き、ユーザー名の欄に触れると自分のアカウントが表示されます。指を置けばログイン完了です。パスワードも、たいていSMSのコードも要りません。

指紋や顔のデータは**サイトに送られません**。端末に「本人です。この鍵を使ってください」と伝えるためだけに使われます。

### パスワードとパスキーの違い

| 項目 | パスワード | パスキー |
| --- | --- | --- |
| 知っているのは誰か | 本人と、保護された形でサイト | 誰も知りません。秘密鍵は見えません |
| 偽サイトに入力できるか | できる | できません。本物のドメインに結び付いています |
| 他サイトで使い回せるか | 可能。最もよくある問題です | できません。サイトごとに別の鍵です |
| サイトが侵害された場合 | 変更が必要 | 公開鍵だけではログインできません |
| スマホをなくした場合 | 何も変わりません | 保存場所によります |
| 弱点 | 盗難と使い回し | 端末のロック解除とアカウント回復 |

### 同期型パスキーと端末固定型パスキー

- **同期型**: Appleのパスワード、Googleパスワードマネージャー、Microsoft Password ManagerやBitwardenなどの管理ツールに保存されます。同じアカウントでつないだ他の端末でも使えます。
- **端末固定型**: 例えばUSBのセキュリティキーやWindows Helloなど、1か所にだけ保存されます。コピーされにくい一方で、その物をなくせばパスキーもなくなります。

ほとんどの人には前者で十分です。重要なシステムを管理する人は、予備のキーを用意したうえで後者を選ぶことが多いです。

## パスキーの仕組み

基盤にあるのは**WebAuthn**です。サイトがブラウザに署名を求めるための標準仕様です。WebAuthnと、スマートフォンや物理キーと通信するプロトコルを合わせてFIDO2と呼びます。ログインのたびにサイトは**チャレンジ**（一度だけ使う乱数）を送ります。端末がそれに署名し、サイトは公開鍵で署名を検証します。

![ログイン時にパスキーを使う流れ](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDYxMiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvjgYLjgarjgZ8gfCDjg5bjg6njgqbjgrYgfCDnq6/mnKsgfCDjgrXjgqTjg4gmcXVvdDssICZxdW90OzEgJmd0OyA0IHwg44Ot44Kw44Kk44Oz44Oa44O844K444KS6ZaL44GPJnF1b3Q7LCAmcXVvdDs0ICZndDsgMiB8IOODgeODo+ODrOODs+OCuOOBqOODieODoeOCpOODs+WQjSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDMgfCDjgZ3jga7jg4njg6HjgqTjg7Pjga7pjbXjgpLopoHmsYImcXVvdDssICZxdW90OzEgJmd0OyAzIHwg5oyH57SL44CB6aGU44CBUElOJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IOe9suWQjeOBleOCjOOBn+ODgeODo+ODrOODs+OCuCZxdW90OywgJnF1b3Q7MiAmZ3Q7IDQgfCDnvbLlkI3jgajlrp/pmpvjga7jg5rjg7zjgrjjga7jgqLjg4njg6zjgrkmcXVvdDssICZxdW90OzQgJmd0OyAxIHwg572y5ZCN44GM5pyJ5Yq577ya44Ot44Kw44Kk44Oz5a6M5LqGJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNzIwIiBoZWlnaHQ9IjYxMiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSI5OSIgeTE9Ijc1IiB4Mj0iOTkiIHkyPSI2MDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjczIiB5MT0iNzUiIHgyPSIyNzMiIHkyPSI2MDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNzUiIHgyPSI0NDciIHkyPSI2MDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNjIxIiB5MT0iNzUiIHgyPSI2MjEiIHkyPSI2MDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIyNDAuNTI5IiB5PSI4OSIgd2lkdGg9IjIzOC45NDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIOODreOCsOOCpOODs+ODmuODvOOCuOOCkumWi+OBjzwvdGV4dD4KICA8bGluZSB4MT0iOTkiIHkxPSIxMzgiIHgyPSI2MTciIHkyPSIxMzgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjMxNy44OTkiIHk9IjE2MiIgd2lkdGg9IjI1OC4yMDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIOODgeODo+ODrOODs+OCuOOBqOODieODoeOCpOODs+WQjTwvdGV4dD4KICA8bGluZSB4MT0iNjIxIiB5MT0iMjExIiB4Mj0iMjc3IiB5Mj0iMjExIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzAuODk5IiB5PSIyMzUiIHdpZHRoPSIyNTguMjAyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjU3IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiDjgZ3jga7jg4njg6HjgqTjg7Pjga7pjbXjgpLopoHmsYI8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjI4NCIgeDI9IjQ0MyIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTg0LjkyMyIgeT0iMzA4IiB3aWR0aD0iMTc2LjE1NCIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjMzMCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NC4g5oyH57SL44CB6aGU44CBUElOPC90ZXh0PgogIDxsaW5lIHgxPSI5OSIgeTE9IjM1NyIgeDI9IjQ0MyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQwLjUyOSIgeT0iMzgxIiB3aWR0aD0iMjM4Ljk0MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjAiIHk9IjQwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4g572y5ZCN44GV44KM44Gf44OB44Oj44Os44Oz44K4PC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSI0MzAiIHgyPSIyNzciIHkyPSI0MzAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjI4OS4wMDkiIHk9IjQ1NCIgd2lkdGg9IjMxNS45ODIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNDQ3IiB5PSI0NzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjYuIOe9suWQjeOBqOWun+mam+OBruODmuODvOOCuOOBruOCouODieODrOOCuTwvdGV4dD4KICA8bGluZSB4MT0iMjczIiB5MT0iNTAzIiB4Mj0iNjE3IiB5Mj0iNTAzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMjEuMjY5IiB5PSI1MjciIHdpZHRoPSIyNzcuNDYyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iNTQ5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj43LiDnvbLlkI3jgYzmnInlirnvvJrjg63jgrDjgqTjg7PlrozkuoY8L3RleHQ+CiAgPGxpbmUgeDE9IjYyMSIgeTE9IjU3NiIgeDI9IjEwMyIgeTI9IjU3NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI5OSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44GC44Gq44GfPC90ZXh0PgogIDxyZWN0IHg9IjE5NCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjI3MyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44OW44Op44Km44K2PC90ZXh0PgogIDxyZWN0IHg9IjM2OCIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ0NyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+56uv5pyrPC90ZXh0PgogIDxyZWN0IHg9IjU0MiIgeT0iMjQiIHdpZHRoPSIxNTgiIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjYyMSIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44K144Kk44OIPC90ZXh0Pgo8L3N2Zz4K)

重要な点が2つあります。ブラウザは署名するデータに、ページの**実際のアドレス**を含めます。さらに、一度使ったチャレンジは二度と有効になりません。通信を記録して再送しても意味がありません。

## パスキージェネレーターはありますか？

いいえ、パスキーを生成するツールは必要ありません。パスキーを作るのは、サイトから提案されたタイミングで**使っている端末そのもの**です。アカウントごとにランダムで異なる値になります。見ることも、コピーすることも、選ぶこともできません。

「パスキーを生成」して別の場所に貼り付けると書かれたサイトは、別のものを指しています。

- **ランダムなパスワード**の場合は、[パスワード管理ツール](/ja/articles/password-manager/)の生成機能を使います。
- **Bluetooth**やWi-Fiのコード。
- 開発者向けのテストページで、その人たちにしか役立ちません。

ページにパスキーを入力するよう求められたら、閉じてください。本物のパスキーは入力するものではありません。

## Googleのパスキー：作成、確認、削除

必要なのは、Windows 10、macOS Ventura、Android 9、iOS 16のいずれか以上、最新のブラウザ、そして画面ロックの設定です。パスキーは**自分の端末でのみ**作成してください。その端末のロックを解除できる人は、あなたがサインアウトしていてもGoogleアカウントに入れてしまいます。

### パスキーはどうやって設定するの？（Google）

Googleアカウントのセキュリティ画面で「パスキーを作成」をタップすると設定できます。

1. `myaccount.google.com/signinoptions/passkeys` を開いてログインします。
2. **パスキーを作成**をタップします。物理キーに保存したい場合は**別のデバイスを使用**を選びます。
3. 指紋、顔、PINでデバイスのロックを解除します。
4. 予備として、2台目の端末でも同じ操作をします。

すぐに動かなくても故障とは限りません。Googleは、新しいパスキーがログインに使えるまで最大7日かかる場合があると案内しています。シークレットモードでは作成できないこともあります。

### Googleのパスキーはどこで確認できますか？

ふたつの一覧があり、ここで混乱しがちです。

- **Googleアカウント自体のパスキー**は、上で挙げたページにあります。Googleアカウント、**セキュリティとログイン**、**パスキーとセキュリティキー**。
- **Googleに保存された他サイトのパスキー**は**Googleパスワードマネージャー**にあります。Chromeでメニューを開き、**パスワードと自動入力**を選びます。

ページに表示されるのはパスキーの名前だけで、鍵そのものは表示されません。それで正しいです。

### Googleのパスキーを削除する

1. Googleアカウントを開き、**セキュリティとログイン**をタップします。
2. 「Googleへのログイン方法」のセクションで**パスキーとセキュリティキー**をタップします。
3. パスキーを選び、**削除**をタップします。

削除はせずにまずパスワードでログインしたい場合は、同じセクションで**可能な場合はパスワードをスキップ**をオフにします。公式の案内は、Googleの[アカウントのパスキーのページ](https://support.google.com/accounts/answer/13548313?hl=ja)です。

Chromeは、パスワードが保存されたサイトにログインするときに、パスキーを自動で作成することもあります。それを止めるには、パスワードマネージャーの設定で**パスキーを自動作成してすばやくログイン**をオフにします。

### パソコンからスマホのパスキーでログインする

ユーザー名を入力し、**別の方法を試す**を選んでからパスキーを選びます。パソコンにQRコードが表示されるので、スマートフォンで読み取り、指紋かPINで確認します。両方で**Bluetoothをオン**にしておく必要があります。近くにあることを確かめるために使われるからです。パスキーがパソコンにコピーされることはありません。

## Bluetoothのパスキー：コードはどこにあるか

Bluetoothのパスキーは、2台の機器（例えばスマートフォンと車）の**ペアリングコード**です。サイトのパスキーとは無関係で、アカウントを開くことはありません。

- **画面に表示されるコード**: 6桁の数字で、000000から999999までの間です。その時点で作られます。もう一方の機器に入力するか、両方の画面で同じかどうか確認して承認します。
- **画面がない機器**（ヘッドホン、スピーカー、古いアクセサリーなど）: コードを求められたら、取扱説明書で探します。見つからない場合は、[Googleが案内している](https://support.google.com/android/answer/9075925?hl=ja)ように、よく使われる0000と1234を試します。
- **車**: 車のメニューからペアリングを開始し、画面を見ます。コードは車の画面か、スマートフォンに表示されます。

Bluetoothのコードを求められて、**何もペアリングしていない**場合は拒否してください。その要求は他人の機器から来ている可能性があります。

## Amazon、Microsoft、iPhone、WhatsAppでパスキーを作成・削除

基本ルールはどこでも同じです。パスキーは**2か所で**削除します。サイト側から削除すると、そのパスキーは使えなくなります。保存先の管理ツールからも削除すると、端末がそれを提案しなくなります。スマホからだけ削除した場合、サイトは同期された別の端末からのそのパスキーを引き続き受け付けます。

### Amazonのパスキー

- **作成**: アカウントサービス、**ログインとセキュリティ**の順に進み、パスキーの横の**設定**をタップします。
- **削除**: 同じ画面で**パスキー**を開き、ゴミ箱アイコンをタップして確定します。その後、管理ツールからも削除します。
- **注意点**: Amazonは管理ツールごとに1つまでしか作れません。別の国のAmazonでは別のパスキーが必要になることもあります。パスワードはそのまま使えます。

### Microsoft、Outlook、Windowsのパスキー

- **作成**: `account.live.com/proofs/manage` を開き、新しいサインイン方法の追加を選び、顔、指紋、PIN、またはセキュリティキーを選びます。アカウントは同じなので、Outlookでも使えます。
- **保存場所の選択**: パスワードマネージャー、スマートフォン、物理キー、Windows Helloから選べます。**Windows Helloはそのパソコンにのみ残り**、紛失したり再インストールしたりすると復元できません。
- **Windows 11のパスキーを確認**: 設定、**アカウント**、**パスキー**の順に進みます。
- **職場や学校のアカウント**: 組織で許可されていれば、`mysignins.microsoft.com/security-info` から設定します。

### iPhoneのパスキー設定（Apple）

- **有効化**: iCloudキーチェーンと二要素認証が必要です。「パスキー」のスイッチはありません。
- **作成**: サイトまたはアプリに入り、アカウントの設定を開きます。パスキーの保存を提案されたら**続ける**をタップします。
- **確認**: 「パスワード」アプリの**パスキー**の項目です。
- **削除**: 「パスワード」アプリで**パスキー**を開き、アカウントを選んで**編集**、**削除**、**パスキーを削除**の順にタップします。

### WhatsAppのパスキー

WhatsAppではパスキーを2つの用途で使います。

- **アカウントへのログイン**: アプリの設定で「パスキー」を検索します。項目があれば、そこで作成・管理できます。名称や場所はバージョンによって変わることがあります。
- **チャットのバックアップの保護**: 設定、**チャット**、**チャットのバックアップ**、**エンドツーエンド暗号化バックアップ**の順に進みます。2025年10月30日に発表され、パスワードや64桁のキーの代わりになるものです。

パスキーは、QRコードを使って自分のアカウントに相手の機器を接続させようとする人を**止めることはできません**。すでにそうなっている場合は、[WhatsAppが乗っ取られた場合](/ja/articles/whatsapp-hijacked/)のガイドに従ってください。

### Androidのパスキーはどこにありますか？

Androidでは通常、パスキーはGoogleパスワードマネージャーに保存されます。Facebookでは、パスキーはアカウントセンターから作成・管理でき、Messengerでも使えます。Samsungの端末では、管理ツールがSamsung Passになることもあります。保存時に表示される名前を見てください。そこが後で見つける場所です。

### 証券口座のパスキー

日本では、証券口座で最初にパスキーを設定する人が多いです。アカウントの乗っ取りが多いからです。金融庁は、偽サイトで盗まれたIDとパスワードを使い、犯人が被害者の株式を売って別の株を買う例があると[説明しています](https://www.fsa.go.jp/ordinary/chuui/chuui_phishing.html)。そのため各社は、パスキーのようなフィッシングに強い認証への移行を進めており、業界団体も[すぐに移行するよう求めています](https://www.jsda.or.jp/anshin/inv_alerts/alearts04/index.html)。

手順は会社ごとに違います。今回読んだのは楽天証券のガイドだけです。SBI、マネックス、野村などの他社では、**必ず各社の公式サイトの手順に従ってください**。どこでも共通する注意点は次のとおりです。

1. 公式サイトのブックマークや公式アプリから開きます。**メールやSMSのリンクからは絶対に開かないでください**。
2. ログインし、セキュリティやログインの設定を探します。
3. パスキーを作成し、画面ロックで確認します。
4. ログアウトし、すべて閉じる前にもう一度ログインできるか確認します。
5. 許可されていれば、別の端末にも2つ目のパスキーを追加します。

例として[楽天証券](https://www.rakuten-sec.co.jp/web/security/passkey/)は、1つのアカウントに最大10個のパスキーを登録でき、指紋や顔のデータは送信されず、追加のアプリも必要ありません。

## パスキーを新しいスマホに移す

ファイルのようにコピーするわけではありません。方法は3つあります。

1. **同じエコシステム**: 新しいスマートフォンに同じAppleまたはGoogleアカウントでログインします。同期されたパスキーは自動で届きます。Googleでは、古いAndroidのパスワードマネージャーのPINや画面ロックを求められることがあります。
2. **iPhoneからAndroid、またはその逆**: 古いパスキーを使い、QRコードでサイトにログインしてから、新しい端末で**新しく作成し直します**。メーカーが違っても使えます。
3. **管理ツール間の移行**: 安全にパスキーとパスワードを別の管理ツールへ移す方法が、FIDO Allianceの標準として存在します。両方の管理ツールが対応している場合にだけ使えます。

新しい端末からログインできることを確かめてから、古い端末を**初期化してください**。

## パスキーを入れたスマホをなくしたら

端末を拾った人はまずロックを解除しなければなりません。そのため、長いPINがより重要になります。次の手順で対応します。

1. 別の端末から、Appleの「探す」かGoogleの「デバイスを探す」で、**端末のロックや消去**をします。
2. まだ使える端末から、メインアカウントに入ります。パスワードと二要素認証を使ってください。
3. Google、Microsoft、Amazonなど重要なサイトで、**紛失した端末のパスキーを削除**します。
4. 新しい端末を同じ管理ツールに接続して、**残りのパスキーを復元**します。

iCloudキーチェーンの復元には、Appleアカウントとパスワード、自分の電話番号へのSMS、端末のコードが必要です。試行は最大10回までで、超えるとコピーは破棄されます。

パスキーがその端末にしかなかった場合は復元できません。別の方法でログインして、新しく作成し直します。だから、大事なアカウントには**別々の2か所に2つ**用意しておくべきです。

## フィッシングがパスキーに効かない理由

各パスキーは**RP ID**（サイトを識別するドメイン名）に結び付いています。開いているページと照合するのはあなたではなくブラウザです。本物に似たアドレスは人を騙せても、ブラウザにとっては別の名前であり、それで十分です。

![パスキーを偽ページで使おうとする様子](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNzIwIDQxNiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvooqvlrrPogIUgfCDjg5bjg6njgqbjgrYgfCDlgb3jgrXjgqTjg4ggfCDmnKznianjga7jgrXjgqTjg4gmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDQgfCDjg63jgrDjgqTjg7PjgpLplovlp4vjgZfjgIHmnKznianjga7jg4Hjg6Pjg6zjg7PjgrjjgpLlj5fjgZHlj5bjgosmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCDmnKznianjga7jgrXjgqTjg4jjga7nvbLlkI3jgpLopoHmsYImcXVvdDssICZxdW90OzIgJmd0OyAzIHwg5ouS5ZCm77ya44OJ44Oh44Kk44Oz44GM5LiA6Ie044GX44Gq44GEJnF1b3Q7LCAmcXVvdDshIDMgJmd0OyAxIHwg44Ko44Op44O844KS6KGo56S644GX44Gm44OR44K544Ov44O844OJ44KS5o+Q5qGIJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNzIwIiBoZWlnaHQ9IjQxNiIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSI5OSIgeTE9Ijc1IiB4Mj0iOTkiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjczIiB5MT0iNzUiIHgyPSIyNzMiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDQ3IiB5MT0iNzUiIHgyPSI0NDciIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNjIxIiB5MT0iNzUiIHgyPSI2MjEiIHkyPSI0MDQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzOTUuMjY5IiB5PSI4OSIgd2lkdGg9IjI3Ny40NjIiIGhlaWdodD0iNTgiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iNTM0IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIOODreOCsOOCpOODs+OCkumWi+Wni+OBl+OAgeacrOeJqeOBrjwvdGV4dD4KICA8dGV4dCB4PSI1MzQiIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+44OB44Oj44Os44Oz44K444KS5Y+X44GR5Y+W44KLPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSIxNjEiIHgyPSI2MTciIHkyPSIxNjEiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIyMS4yNjkiIHk9IjE4NSIgd2lkdGg9IjI3Ny40NjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMzYwIiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjIuIOacrOeJqeOBruOCteOCpOODiOOBrue9suWQjeOCkuimgeaxgjwvdGV4dD4KICA8bGluZSB4MT0iNDQ3IiB5MT0iMjM0IiB4Mj0iMjc3IiB5Mj0iMjM0IiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSIyMTEuNjM5IiB5PSIyNTgiIHdpZHRoPSIyOTYuNzIyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2MCIgeT0iMjgwIiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4zLiDmi5LlkKbvvJrjg4njg6HjgqTjg7PjgYzkuIDoh7TjgZfjgarjgYQ8L3RleHQ+CiAgPGxpbmUgeDE9IjI3MyIgeTE9IjMwNyIgeDI9IjQ0MyIgeTI9IjMwNyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iOTUuNzQ5MiIgeT0iMzMxIiB3aWR0aD0iMzU0LjUwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjM1MyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4g44Ko44Op44O844KS6KGo56S644GX44Gm44OR44K544Ov44O844OJ44KS5o+Q5qGIPC90ZXh0PgogIDxsaW5lIHgxPSI0NDciIHkxPSIzODAiIHgyPSIxMDMiIHkyPSIzODAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE1OCIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iOTkiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuiiq+Wus+iAhTwvdGV4dD4KICA8cmVjdCB4PSIxOTQiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyNzMiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuODluODqeOCpuOCtjwvdGV4dD4KICA8cmVjdCB4PSIzNjgiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NDciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPuWBveOCteOCpOODiDwvdGV4dD4KICA8cmVjdCB4PSI1NDIiIHk9IjI0IiB3aWR0aD0iMTU4IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI2MjEiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuacrOeJqeOBruOCteOCpOODiDwvdGV4dD4KPC9zdmc+Cg==)

だから、Evilginxのようなプロキシを間に入れて本物のサイトへ中継するリアルタイムのフィッシングも防げます。パスワードやコードは通過しても、署名は通りません。ただし図の最後の行を見てください。攻撃はそこで終わらず、別の入口に切り替えます。

## パスキーを破られたら：アカウントに入る別の方法

暗号そのものを攻撃することはほとんどありません。周辺を攻撃します。ここで挙げるのは知っておくべき経路で、アカウント乗っ取りのテストに組み込むべきものです。

| 経路 | 攻撃者に必要なもの | 防ぐもの |
| --- | --- | --- |
| パスワードやSMSへの戻し | まだ有効な弱い方式 | その方式を外す |
| セッションのCookie | マルウェアやサイトの脆弱性 | 短いセッションと端末との紐付け |
| 悪意ある拡張機能 | ページにアクセスできる拡張機能 | 許可された拡張機能のリスト |
| デバイスコード | 本物のページでコードを入力させること | そのフローを遮断する |
| アカウントの回復 | メール、SIM、カスタマーサポート | 回復もアクセスと同じくらい強くする |
| 不正なパスキーの追加 | 既に開いているセッション | 追加前に再認証する |

### ダウングレード：パスワードやSMSに戻す

最も直接的な方法です。偽ページはパスキーが「利用できない」と表示し、別の方法を提示します。パスワードとコードを選ぶと、プロキシがそれらをCookieと一緒に取得します。

Proofpointは2025年8月、Microsoft Entra IDを対象にこれを示しました。プロキシは、そのサービスがFIDOに対応していないブラウザ（Windows上のSafariなど）を名乗り、ログインページは弱い方式を提示しました。研究者は、その時点では実際の攻撃で使われたのを確認していないと明記していました。

パスキーとアプリのコードが両方有効なテストアカウントで、次のように確認します。

1. 通常のブラウザでログイン画面を開き、提示された方法を書き留めます。
2. [Burp Suite](/ja/articles/burp-suite/)で、ヘッダー`User-Agent`を対応していないブラウザのものに置き換えるルールを追加します。
3. 同じ操作を繰り返して比較します。パスキーが消えてコードが現れたら、その代替経路は存在します。
4. 弱い方式でログインを完了させます。証拠になるのは画面ではなく、**パスキーを使わずに得たセッション**です。
5. パスキーの要求をキャンセルして、サイトが何を提案するか確認します。多くの場合、それだけで十分です。

### セッションのCookieを盗む

パスキーが守るのはログインの瞬間だけです。その後、サイトはあなたを**Cookie**（「このブラウザはログイン済み」と示す小さなファイル）で識別します。それをコピーされると、指紋もパスキーもなしで入られてしまいます。

盗むのは、ブラウザの情報を吸い出すプログラムや、ページの脆弱性です。テストでは、パスキーでセッションを開き、Cookieを2つ目のブラウザにコピーして動くか確認します。次に最初のブラウザからログアウトしてから、もう一度試します。2つ目がまだログインできるなら、ログアウトはサーバー側のセッションを閉じていません。手法とペイロードはセッションハイジャックにまとめてあります。

### 悪意あるブラウザ拡張機能

ページを読み取り、変更できる拡張機能は、**本物のサイトの内部で**動きます。ドメインは正しいので、パスキーの要求を置き換えたり、偽のエラーを表示してパスワードへ誘導したり、すでに開いているセッションで動いたりできます。

Chromeには専用の権限があり、`webAuthenticationProxy`といいます。リモートデスクトップのプログラム向けに作られたもので、その権限を使う拡張機能はブラウザの代わりにWebAuthnの要求を受け取ります。会社で調査する場合、最初に探すべき項目の一つです。

```bash
# Linuxで、パスキーの許可を求めるChrome拡張機能を探す
grep -rl --include=manifest.json webAuthenticationProxy ~/.config/google-chrome/
```

結果が出ても、それがマルウェアの証拠とは限りません。リモートサポートのツールかもしれません。承認済みの一覧と照合してください。

### デバイスコードのフィッシング

ここではパスキーは**実際に機能し、使われています**が、攻撃者のために使われています。攻撃者はテレビや端末向けのログインを開始してコードを受け取り、会議の案内や書類などの口実であなたに送ります。あなたは本物のMicrosoftのページを開いてそのコードを入力し、パスキーで承認します。トークン（セッションの一時的な鍵）は攻撃者に渡ります。

Microsoftは、2024年8月から続き、Storm-2372というグループに帰属されるこの種のキャンペーンについて、偽のTeams会議への招待を挙げて説明しました。ドメインは本物なので、ブラウザのチェックでは防げません。簡単なルールは、**他人から届いたコードを絶対に入力しない**ことです。その他のおとりはフィッシングのガイドにまとめてあります。

### アカウント回復とサポート窓口

アカウントの強さは、最も弱い回復手段と同じです。「パスキーがもうない」と言った先がSMSなら、SIMを入れ替えて番号を奪う者がそこから入ります。メールなら、そのメールが狙われます。会社では、端末を替えた社員になりすましてサポートに電話をかけるケースがあります。

テストでは、「ログインできない」場合の手順をすべて追い、どの証明が求められるかを書き出します。典型的なケースはパスワードリセット攻撃にまとめています。

### 攻撃者のパスキーを追加する

セッションが開いている攻撃者は、**自分の**パスキーを登録しようとします。そうなると、パスワードを変更しても追い出されません。確認すべき点は、サイトが追加前に再認証を求めるか、通知を送るか、一覧に日付と名前付きで表示するか、です。

### QRコードと近接性

QRコードによるログインは、Bluetoothで電話とパソコンが近くにあることを確認します。そのため、遠くからメールで送られたQRは役に立ちません。脆弱性CVE-2024-9956では、攻撃者の端末がBluetoothの範囲内にあれば、スマホで開いたページが一回のタップでこの要求を開始できてしまいました。モバイル版のChrome、Safari、Firefoxは修正済みです。QRを使った他の詐欺はクイッシングのガイドにあります。

## 仮想認証器でパスキーをテストする

指紋センサーもUSBキーも必要ありません。Chromeには**仮想認証器**、つまりテスト用のパスキーを作成・署名する偽の端末があります。自分のサイト、または書面で許可された対象にだけ使ってください。

### ブラウザのDevToolsから

1. 開発者ツールを開き、メニューの**More tools**から**WebAuthn**を選びます。
2. **Enable virtual authenticator environment**にチェックを入れます。
3. 認証器を追加します。プロトコル`ctap2`、トランスポート`internal`、検出可能な鍵とユーザー検証をオンにします。
4. サイトでパスキーを登録します。表の中に署名カウンターと一緒に表示されます。

ここからクレデンシャルをエクスポートして削除すると、「端末をなくした」場合の流れを試すこともできます。

### サイトが実際に何を求めているか確認する

ログイン前にこれをコンソールに貼り付けます。サイトが求めたオプションと、応答のビットが表示されます。

```javascript
// 元の関数をラップし、要求と応答を記録する
const original = navigator.credentials.get.bind(navigator.credentials);
navigator.credentials.get = async (options) => {
  const o = options.publicKey;
  console.log('rpId:', o.rpId, '| userVerification:', o.userVerification, '| allowCredentials:', (o.allowCredentials || []).length);
  const c = await original(options);
  const flags = new Uint8Array(c.response.authenticatorData)[32];
  console.log('UP:', flags & 1, '| UV:', (flags >> 2) & 1, '| BE:', (flags >> 3) & 1, '| BS:', (flags >> 4) & 1);
  return c;
};
```

- **UP**は誰かが存在していれば1です。**UV**は指紋またはPINが確認されていれば1です。**BE**と**BS**は、パスキーが同期可能かどうか、そして実際に同期されているかどうかを示します。
- ユーザー検証のない認証器では、私たちのテストで`preferred`が`UP: 1 | UV: 0`と応答し、`required`はブラウザに拒否されました。
- サイトがパスキーを二要素認証として提示しながらUVが0でも受け入れるなら、問題を見つけたことになります。端末を持っているだけでログインできてしまいます。

同じ検証から、拡張機能のリスクも見えます。ページ内のわずかなコードでも、すべての要求を見たり変更したりできます。

### 偽サイトをローカルで試す

このスクリプトは、テスト用サイトでパスキーを作成し、その後別の名前のサイトからそれを要求します。必要なもの：

- **Node.js**と**Python 3**
- **Google Chrome**: スクリプトは`/usr/bin/google-chrome`を探します。別の場所にある場合はパスを変えてください。
- **通常のユーザー**: rootで実行しないでください。

空のフォルダを用意します。

```bash
# Chromeを操作するライブラリをインストールする
npm install playwright-core
# 現在のフォルダをポート8000で配信する（このコンピューターのみ）
python3 -m http.server 8000 --bind 127.0.0.1
```

コードを`passkey-lab.js`に保存し、別のターミナルから`node passkey-lab.js`で起動します。`.localhost`で終わる名前は、あなたのパソコンを指します。

```javascript
const { chromium } = require('playwright-core');

(async () => {
  const browser = await chromium.launch({ executablePath: '/usr/bin/google-chrome' });
  const context = await browser.newContext();
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);

  // 仮想認証器を起動：実際の指紋も物理キーも使わない
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
    },
  });

  // 指定されたドメインの署名をブラウザに要求する
  const signIn = (rpId) => page.evaluate(async (rpId) => {
    try {
      const c = await navigator.credentials.get({ publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId, userVerification: 'required', timeout: 5000,
      } });
      return new TextDecoder().decode(c.response.clientDataJSON);
    } catch (e) { return `${e.name}: ${e.message}`; }
  }, rpId);

  // 本物のサイト：パスキーを作成し、ML-DSA-44を優先、P-384を予備とする
  await page.goto('http://login.localhost:8000/');
  await page.evaluate(() => navigator.credentials.create({ publicKey: {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: 'login.localhost', name: 'Lab' },
    user: { id: new Uint8Array([1]), name: 'alice', displayName: 'Alice' },
    pubKeyCredParams: [{ type: 'public-key', alg: -48 }, { type: 'public-key', alg: -35 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  } }).then(() => true));
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  console.log('saved for:', credentials.map((c) => c.rpId).join());
  console.log('real site:', await signIn('login.localhost'));

  // 偽サイト：まず本物のサイトのパスキーを要求し、次に自分の名前のものを要求する
  await page.goto('http://evil.localhost:8000/');
  console.log('fake site, real name:', await signIn('login.localhost'));
  console.log('fake site, own name:', await signIn('evil.localhost'));
  await browser.close();
})();
```

Chrome 158とplaywright-core 1.66.1での結果は次のとおりです。チャレンジは起動のたびに変わります。

```text
saved for: login.localhost
real site: {"type":"webauthn.get","challenge":"Gc6fBNBy6p1etF4Lx3McUUtntBJqSbpIWc5BJfrcWUU","origin":"http://login.localhost:8000","crossOrigin":false}
fake site, real name: SecurityError: The relying party ID is not a registrable domain suffix of, nor equal to the current domain. Subsequently, an attempt to fetch the .well-known/webauthn resource of the claimed RP ID failed.
fake site, own name: NotAllowedError: The operation either timed out or was not allowed. See: https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.
```

- **本物のサイト**: 署名には、ブラウザが書き込んだアドレス`origin`が含まれます。
- **本物の名前を求める偽サイト**: 鍵を探す前に即座に拒否されます。
- **自分の名前を求める偽サイト**: 一致するパスキーはありません。

エラーは`.well-known/webauthn`にも言及します。これは、企業が同じパスキーを使うことを他のドメインに許可するファイルです。テストでは対象側で読み取ってください。このリストに、忘れられた、または期限切れのドメインがあると、**保護が無効になります**。

### サーバーが確認すべきこと

ブラウザが担当するのは半分です。残りの半分はサーバーの仕事で、誤りはそこで見つかります。Burpでログインのリクエストを再送し、一度に一つずつ変更します。

| 試すこと | 正しい応答 | 受け入れられた場合 |
| --- | --- | --- |
| 同じ応答を二度送る | 拒否。チャレンジはすでに使用済み | 記録したリクエストの再送でログインできる |
| 別セッションのチャレンジを使う | 拒否 | チャレンジがログインする人に紐付いていない |
| 別のオリジンで得た応答 | 拒否 | フィッシング対策が崩れる |
| ユーザー検証がない | 要求されていれば拒否 | 二つ目の要素がない |
| 別アカウントのパスキーのID | 拒否 | 誤ったアカウントに入れる可能性がある |
| 古いセッションでパスキーを追加する | 再認証 | 盗んだCookieが安定したアクセスになる |
| 削除直後のパスキーを使う | 拒否 | 削除が見かけだけです |

`origin` をテキストで変えると署名が壊れるため、その場合の拒否からは、どのチェックが働いたのか分かりません。オリジンを本当に確かめるには、別のアドレスで署名された応答を、ラボ環境で用意する必要があります。

## パスキーとP-256：2027年に何が変わるか

今日の多くのパスキーは、楕円曲線署名の**P-256**（コードではES256、番号-7）を使っています。2026年12月30日、米国の標準機関NISTは、P-256をEd25519とともに**非推奨**のアルゴリズムに分類しました。できるだけ早く移行するよう勧め、既存の署名を検証する場合を除き、2027年12月31日より後は認めないとしています。これらの期限は米国の標準に従う必要がある組織のためのものです。それ以外の人には強い指針であり、強制ではありません。[NISTの表](https://csrc.nist.gov/projects/crypto-transitions/timelines)は、承認されたアルゴリズムと並べた二重署名の中ではP-256をまだ認めています。新しい期限は、量子コンピューターの進歩と最近の暗号研究が背景にあります。

**パスキーを使っているなら**、そのまま続けてください。パスワードより格段に強いままです。アルゴリズムは作成時に決まるため、古いパスキーが自動で更新されることはありません。サイトが新しいパスキーを作るよう勧めたら受け入れ、ログインを確認してから古いものを削除してください。

**サイトを運営しているなら**:

1. 保存されている各パスキーのアルゴリズムを、`getPublicKeyAlgorithm()`で記録します。
2. 量子コンピューターに耐えるML-DSA（-48、-49、-50）を最優先にし、その次にES384（-35）を置きます。
3. ユーザーが代替を試せた時点で、P-256とEd25519を新規登録から外します。OWASPは2027年6月30日を目安に挙げています。
4. 古いものを無効にする前に、置き換えのパスキーを登録させます。

互換性には注意してください。ES256しか知らない物理キーがあり、その値を外したリストでは登録できません。私たちの検証では、Chrome 158の仮想認証器はML-DSA-44を受け入れ、ES384だけを指定した場合は拒否しました。

## 誰かがパスキーを迂回していると気づくには

役に立つのは署名の誤りではなく、行動の変化です。

- いつもパスキーでログインするアカウントが、パスワードとSMSでログインしている。
- 珍しい場所や端末からのログインの直後に、**新しいパスキー**が追加されている。
- デバイスコードでのログインが、テレビ、端末、会議室を使わない人から行われている。
- 同じセッションが、異なる2つのネットワークまたは2つのブラウザから使われている。
- アカウント回復の後に、既存のパスキーが削除されている。
- 署名カウンターが戻っている。コピーの可能性がありますが、同期されたパスキーでは攻撃がなくても起こります。

## パスキーでアカウントを守る方法

### 個人の場合

1. メール、銀行、パスワード管理ツールのために、**別々の2か所に2つのパスキーを作成**してください。
2. サイトが外させてくれる**弱い方式を外します**。特にSMSから。弱いパスワードがある状態でパスキーを追加しても、そのパスワードは消えません。
3. 同期を担う**アカウント**（Apple、Google、Microsoft、または管理ツール）を保護し、長いロック解除コードを使ってください。
4. **パスキーが表示されないなら、いったん止まってください。** パスワードを選ぶ前にアドレスを確認します。偽のページかもしれません。
5. 拡張機能は少なく保ち、他人から受け取ったコードは入力しないでください。
6. 時々、パスキーとアクティブなセッションの一覧を確認してください。

### 会社やサイトの場合

- **黙ってのフォールバックはしない**: パスキーが失敗した場合、自動的に弱い方式を提示しないでください。
- **Microsoft Entra IDでは**、条件付きアクセスで管理者と機密データに「フィッシング耐性のあるMFA」の認証強度を求めてください。そうすれば、非対応ブラウザの仕掛けは遮断されます。
- **デバイスコードを遮断**: ポリシーの条件で**認証フロー**を開き、**デバイスコードフロー**を選んでから**アクセスをブロック**します。まずはレポート専用モードで、誰が使っているかを確認します。
- パスキーの追加や削除の前に**再認証**を求め、既知のチャネルでユーザーに通知してください。
- **セッションを短くし**、回復の後は開いているセッションを取り消します。Chromeのデバイスバウンド・セッション・クレデンシャルは、セッションを端末の鍵に結び付けるので、コピーされたCookieはすぐ期限切れになります。
- WebAuthnには、保守されているライブラリを使い、RP IDは狭く設定してください。侵害されたサブドメインがその名前の下にあると、同じパスキーを要求されてしまいます。

## パスキーのよくある質問

### パスキーは設定した方がいいですか？

はい。ほとんどの人にとって、SMSのコードと組み合わせたパスワードより安全です。パスキーは偽サイトに渡せないからです。ただし、感染した端末、盗まれたセッション、弱い回復手段からは守れません。

### パスキーと二段階認証、どちらが良いですか？

多くの場合、パスキーが二段階認証の代わりになります。持っているもの（端末）と、本人であること・知っていること（指紋やPIN）を一度に確認します。Googleでは、パスキーでログインすると二段階目が省略されます。一方、パスキーを二要素目としてのみ提供しているサイトでは、パスワードは残ります。

### パスキーを共有できますか？

Appleでは、パスワードアプリの共有パスワードグループを使えば共有できます。グループの人はあなたのアカウントに入れるため、信頼できる人だけに限ってください。気が変わったら、グループから外し、新しいパスキーを作成します。

### なぜサイトはパスキーを提案しないのか、または「利用可能なパスキーがありません」と出るのか？

そのメッセージは、**この端末**がそのサイトのパスキーを見つけられないという意味です。次の順に確認してください。

1. **アカウント**: スマートフォンは、パスキーを作成したときと同じGoogleまたはAppleのアカウントを使っていますか？
2. **管理ツール**: 別のパスワード管理ツールに保存されている可能性があります。その場合は自動入力で有効にしておく必要があります。
3. **画面ロックとシークレットモード**: 前者はオン、後者はオフにしてください。
4. **Bluetooth**: QRでログインする場合は、両方で必要です。
5. **システムとブラウザ**: 更新してください。Googleは少なくともAndroid 9かiOS 16を求めています。

見つからない場合は、別の方法でログインして新しく作成し直してください。以前は表示されていたのに今は出ないなら、**アドレスを確認してください**。偽サイトの可能性があります。

### パスキーのデメリットは？

- **管理ツールに依存します**: 同期されたパスキーはAppleまたはGoogleのアカウントに従います。それを失えば、パスキーも失います。
- **端末のロックを解除できる人は入れてしまいます**: スマートフォンのPINを知っている人は、あなたのパスキーを使えます。共有の端末では作成しないでください。
- **サービスごとに仕様が違います**: 例えばAmazonでは、管理ツールごとに1つしか作れず、パスワードは引き続き使えます。

### パスキーを設定しないとどうなる？

設定しなくても、パスワードと二要素認証で引き続き使えます。ただし、フィッシングには弱いままです。パスキーを作るのに費用はかかりません。端末かパソコンが対応していれば、画面ロックがあれば十分です。物理キーは任意で、別に購入します。一部のサービスでは、パスキーが必須になりつつあります。

### パソコンからパスキーを盗まれることはありますか？

あなたの権限で動く悪意あるプログラムは、パスキーにとっても深刻な問題です。ロック解除を待ったり、開いているセッションを使ったりできるからです。チップや物理キーに保管された鍵はコピーがずっと難しくなります。感染した後は、パソコンを清掃し、すべてのセッションを閉じて、パスキーを作り直してください。

## 出典

- [Microsoft: パスキーの作成と保存](https://support.microsoft.com/en-us/account-billing/signing-in-with-a-passkey-09a49a86-ca47-406c-8acc-ed0e3c852c6d)
- [OWASP: Passkey Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Passkey_Security_Cheat_Sheet.html)
- [NIST: アルゴリズムの移行の加速](https://csrc.nist.gov/projects/crypto-transitions/timelines)
