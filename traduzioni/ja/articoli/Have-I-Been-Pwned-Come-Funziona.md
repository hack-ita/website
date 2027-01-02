---
title: Have I Been Pwnedとは？安全性・使い方と漏れていた時の対処
description: Have I Been Pwnedで、メールアドレスが情報漏えいに含まれていないか確認できます。公式サイトの見分け方、結果の読み方、漏れていた時の対処を解説します。
image: /have-i-been-pwned.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - credential-stuffing
  - osint
slug: have-i-been-pwned
keyword: have i been pwned
ai_label: translated
---
**Have I Been Pwned**は、メールアドレスが既知の情報漏えいに含まれているかを無料で確認できるサイトです。`haveibeenpwned.com`を開き、アドレスを入力すると、漏えいしたサービスの一覧が表示されます。登録は不要で、メールボックスのパスワードを求められることもありません。この記事では、結果の読み方、漏れていた場合の対処、そして同じアーカイブをペネトレーションテストでどう使うかを解説します。

## Have I Been Pwnedとは

2013年に、オーストラリアのセキュリティ研究者Troy Huntが作った情報漏えいのアーカイブです。今も彼が運営しています。サイトが侵害されてデータが出回ると、Have I Been Pwned（HIBPと略されることも多い）は、そこに含まれていたメールアドレスを記録します。2027年1月1日の時点で、漏えいは1,068件、アドレスは180億件以上でした。同じ人のアドレスが何度も出てくることもあります。

名前は「自分は侵害されたのか？」という意味です。*Pwned*はゲーマーのスラングで、*owned*（負かされた、所有された）の打ち間違いが定着した言葉です。日本語ではハブ・アイ・ビーン・ポウンドと読みます。

## Have I Been Pwnedは安全ですか？

はい、正規のサイトを使っていれば安全です。調べるのはメールアドレスで、秘密の情報ではありません。サイトは、漏えいが起きたサービスの名前を返すだけです。盗まれたパスワードは表示せず、送ってくることもありません。

使う前に知っておきたいことが二つあります。

- 誰でもアドレスを検索できます。そのため、出会い系サイトのようなセンシティブな漏えいは公開検索に表示されず、そのメールボックスの持ち主だと証明できた人だけが見られます。
- **Opt-out**のページでメールアドレスの本人確認をすると、公開検索から削除してもらえます。

サイト自体が侵害された形跡はありません。ただ2025年3月、Troy Hunt本人がフィッシング詐欺に引っかかりました。ブログの購読者約16,000人分のメールアドレスのリストを奪われたのです。本人は[当日に](https://www.troyhunt.com/a-sneaky-phish-just-grabbed-my-mailchimp-mailing-list/)明かし、そのアドレスもアーカイブに追加しています。誰にでも起こりうることです。

### Have I Been Pwnedの公式サイトと偽サイトの見分け方

公式のアドレスは`https://haveibeenpwned.com`で、末尾は`.com`です。2022年にESETは、同じ名前で末尾の違う偽サイトを報告しました。そのサイトは、パスワードまで盗もうとしていました。ルールは単純です。メールアドレスを検索するときに、メールボックスのパスワードを求められることは絶対にありません。アドレスは自分で手入力し、メールで届いたリンクは疑ってください。

### 東京都はどう評価しているか

東京都は、中小企業向けの[セキュリティガイド](https://www.cybersecurity.metro.tokyo.lg.jp/security/guidebook/269/index.html)でHave I Been Pwnedを紹介しています。これまでの実績と、Mozillaなどが利用していることから、信頼できるものとして扱っています。ただし、利用は各自の責任で行うよう注意しています。

### Have I Been Pwnedは日本語で使えますか？

いいえ、サイトは英語です。日本からは制限なく使えます。必要な語は数語だけで、下の表に日本語訳があります。ブラウザの翻訳機能も使えますが、サービス名まで訳されることがあります。名前がおかしく見えたら、原文を確認してください。

## Have I Been Pwnedの使い方とメールアドレスの調べ方

1. ブラウザで`haveibeenpwned.com`を開き、メールアドレスを入力します。
2. 検索ボタンを押します。
3. 一覧を確認します。漏えいごとに、サービス名、日付、漏れたデータの種類が表示されます。
4. 古いアドレスも含め、持っているすべてのアドレスで繰り返します。
5. **Notify me**を有効にすると、将来そのアドレスが漏えいに含まれたときに通知が届きます。

### 検索結果の読み方

| 表示 | 意味 | 対処 |
| --- | --- | --- |
| 漏えいなし | 調べた範囲の記録に載っていない | 通知は有効のままにしてください。安全の保証ではありません |
| Breach | 漏えいしたサービスにあなたのアドレスがあった | そのサービスのパスワードを変更 |
| Compromised data | 漏れたデータの種類：パスワード、電話番号、住所 | 種類に応じて判断 |
| Stealer logs | PCに感染したマルウェアで盗まれたデータに、アドレスが含まれていた | PCを点検してマルウェアを駆除し、そのうえですべて変更 |
| Unverified | データは一部本物らしいが、出所は確認されていない | 慎重に、慌てずに |
| Paste | アドレスが公開されたテキストに載っていた | 漏えいとは限らない |
| Spam list | アドレスがスパムに使われるリストにあった | 詐欺メールが増えることを想定 |

### 「Oh no, pwned」：ハッキングされたのか？

必ずしもそうとは限りません。アカウントを持っていたサービスからデータが漏れた、という意味です。誰かがあなたのメールに侵入したわけではありません。危険になるのは、同じパスワードを他でも使っていた場合です。攻撃者は、メールアドレスとパスワードの組を多くのサイトで自動的に試します。これはcredential stuffingと呼ばれます。

例外は*stealer logs*です。この場合のデータは、パスワードやCookieをPCからコピーするマルウェア、インフォスティーラーから来ています。そのアドレスがあなたのものなら、感染しているのはあなたの端末かもしれません。

### Have I Been Pwnedで電話番号は検索できますか？

いいえ、サイトからはもう検索できません。電話番号とユーザー名による検索は、2025年5月のバージョン2.0で削除されました。対象だったのは、2021年にFacebookから漏れた電話番号と、Snapchatのユーザー名だけです。APIには残っていますが（APIはプログラム向けの窓口です）、Troy Huntは、この種の新しいデータは期待しないよう注意しています。APIでは、番号を国際形式で書きます。国番号に続けて、先頭のゼロを除いた番号です。

電話番号が心配なら、メールアドレスが含まれる漏えいのデータにある**Phone numbers**の項目を確認してください。

## Have I Been Pwnedで漏れていた場合の対処法

漏えいの件数ではなく、漏れたデータの種類から考えます。

1. **パスワード**：そのサービスと、同じパスワードを使い回していたすべての場所で変更してください。まずメールのパスワードから始めてください。メールで他のパスワードがすべて再設定できるからです。
2. **メールアドレス**：そのサービスを名乗るフィッシングに注意してください。リンクは押さず、サイトは自分で開いてください。
3. **電話番号**：SMSや、銀行を装った偽のオペレーターからの電話に注意してください。
4. **書類やマイナンバー**：証拠を保存し、あなた名義の契約が勝手に結ばれていないか確認してください。
5. **支払いカード**：銀行に連絡して、カードを再発行してもらってください。

そのあと、まずメールから二段階認証を有効にし、パスワードマネージャーを使ってください。サイトごとに違うパスワードにしておけば、漏えいは面倒なだけで済みます。データ侵害のガイドには、あなたの権利と、データを失った企業がすべきことが載っています。

> 古いパスワードを示して脅迫するメールが届いたら、ほぼ確実にこうした漏えいのどれかから来ています。誰かがあなたを監視している証拠ではありません。支払わないでください。

### メールアドレスを漏えいの記録から削除できますか？

はい、Have I Been Pwnedのアーカイブからなら、opt-outで削除できます。犯罪者の間で出回っているファイルは無理です。どのサービスも回収できないからです。有料で「ダークウェブからあなたを消します」と言う業者は、できないことを売っています。

## Pwned Passwords：パスワードを明かさずに確認する

**Passwords**のページでは、パスワードが漏えいの中で何回現れたかがわかります。サイトにパスワードを入力するのは危険に思えますが、ここではサイトはパスワードを受け取りません。ブラウザがそのハッシュ（SHA-1）を計算し、先頭の**5文字**だけを送ります。サーバーは同じ先頭で始まるハッシュをすべて返し、照合は自分のPCで行われます。この方式は*k-anonymity*と呼ばれます。

![パスワードを送らずに確認する方法](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ0MSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvoh6rliIYgfCDjg5bjg6njgqbjgrYgfCBQd25lZCBQYXNzd29yZHMmcXVvdDssICZxdW90OzEgJmd0OyAyIHwg44OR44K544Ov44O844OJ44KS5YWl5YqbJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IOODj+ODg+OCt+ODpeOBruWFiOmgrTXmloflrZfjgaDjgZEmcXVvdDssICZxdW90OzMgJmd0OyAyIHwg5ZCM44GY5YWI6aCtNeaWh+Wtl+OBruODj+ODg+OCt+ODpeOCkuOBmeOBueOBpiZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCDjg63jg7zjgqvjg6vjgafnhaflkIjjgZfjgIHntZDmnpzjgpLooajnpLomcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNDQxIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxMDAiIHgyPSIxMDEuMzMzIiB5Mj0iNDI5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjEwMCIgeDI9IjI4MCIgeTI9IjQyOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iMTAwIiB4Mj0iNDU4LjY2NyIgeTI9IjQyOSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjkwLjQ1NTkiIHk9IjExNCIgd2lkdGg9IjIwMC40MjIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMTM2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj4xLiDjg5Hjgrnjg6/jg7zjg4njgpLlhaXlips8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIxNjMiIHgyPSIyNzYiIHkyPSIxNjMiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIzNC44NCIgeT0iMTg3IiB3aWR0aD0iMjY4Ljk4NyIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyMDkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIOODj+ODg+OCt+ODpeOBruWFiOmgrTXmloflrZfjgaDjgZE8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjIzNiIgeDI9IjQ1NC42NjciIHkyPSIyMzYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIxNS41OCIgeT0iMjYwIiB3aWR0aD0iMzA3LjUwNyIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyODIiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIOWQjOOBmOWFiOmgrTXmloflrZfjga7jg4/jg4Pjgrfjg6XjgpLjgZk8L3RleHQ+CiAgPHRleHQgeD0iMzY5LjMzMyIgeT0iMzA1IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj7jgbnjgaY8L3RleHQ+CiAgPGxpbmUgeDE9IjQ1OC42NjciIHkxPSIzMzIiIHgyPSIyODQiIHkyPSIzMzIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjMyLjY3NTkiIHk9IjM1NiIgd2lkdGg9IjMxNS45ODIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMTkwLjY2NyIgeT0iMzc4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiDjg63jg7zjgqvjg6vjgafnhaflkIjjgZfjgIHntZDmnpzjgpLooajnpLo8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQwNSIgeDI9IjEwNS4zMzMiIHkyPSI0MDUiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7oh6rliIY8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7jg5bjg6njgqbjgrY8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5Qd25lZDwvdGV4dD4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5QYXNzd29yZHM8L3RleHQ+Cjwvc3ZnPgo=)

アカウントもキーも要らず、ターミナルからも確認できます。次のスクリプトは、パスワードを表示せずに入力を求めます。

```bash
#!/usr/bin/env bash
read -rsp 'Password: ' password; echo
# SHA-1ハッシュを大文字にして、自分のPCで計算
hash=$(printf '%s' "$password" | sha1sum | awk '{print toupper($1)}')
# 先頭5文字のプレフィックスだけを送る
count=$(curl -s -H 'Add-Padding: true' "https://api.pwnedpasswords.com/range/${hash:0:5}" |
  tr -d '\r' | awk -F: -v s="${hash:5}" '$1 == s {print $2}')
echo "Found in breaches: ${count:-0}"
```

パスワード`Password1`では、2027年1月1日に次の結果が返ってきました。

```text
Password:
Found in breaches: 3462096
```

ヘッダー`Add-Padding: true`を付けると、件数0のダミー行が追加されます。これにより、ネットワークを監視している第三者は、応答の長さから先頭の文字列を推測できません。

### 最も盗まれたパスワード

2027年1月1日時点で、いくつかのパスワードが現れた回数です。攻撃者が最初に試すものなので、絶対に使わないでください。

| パスワード | 漏えいでの回数 |
| --- | --- |
| `123456` | 2億1,000万以上 |
| `12345678` | 7,000万以上 |
| `password` | 5,200万以上 |
| `qwerty` | 3,000万以上 |
| `sakura` | 683,000 |

**0件**だからといって強いパスワードとは限りません。まだ漏れていないというだけです。名前や西暦、都市名は、[Hashcat](/ja/articles/hashcat/)のルールを使えば推測できてしまいます。

## Have I Been Pwnedをペネトレーションテストで使う

攻撃者が企業を狙うとき、最初に確認するものの一つが、公開されている漏えい情報です。許可を得たテストでは、同じアーカイブを3つの目的に使います。露出しているアドレスの把握、有望なユーザー名の選定、そして既に知られている社内パスワードの数の把握です。

> 他人のアドレスを調べるのは、書面の契約範囲に含まれる場合だけにしてください。公開されている情報でも、個人データであることに変わりはありません。

### 企業に関係する漏えいを調べる

漏えいの一覧は公開されており、キーは不要です。

```bash
# すべての漏えいの一覧をダウンロード
curl -s https://haveibeenpwned.com/api/v3/breaches -o breaches.json
# 日本のサイトの違反：日付、ドメイン、アカウント
jq -r '.[] | select(.Domain | endswith(".jp")) | [.BreachDate, .Domain, .PwnCount] | @tsv' breaches.json | sort
# 最後に追加された5件の漏えい
jq -r 'sort_by(.AddedDate) | reverse | .[:5][] | [.AddedDate[:10], .Name, .PwnCount] | @tsv' breaches.json
# infostealerから来たアーカイブのみ
jq -r '.[] | select(.IsStealerLog) | [.BreachDate, .Name, .PwnCount] | @tsv' breaches.json
```

2027年1月1日に2つ目のコマンドを実行すると、ドメイン`.jp`のサイトとして次の結果が返りました。

```text
2023-01-08	zurich.co.jp	756737
2023-10-18	toumei.co.jp	76682
```

件数が少ないのは、アーカイブにはTroy Huntのもとに届いた漏えいだけが集められているからです。一覧に企業がないことは、その企業が一度も侵害されていないことを意味しません。

### APIでアドレスを検索する

APIでのメール検索は有料です。キーが必要で、年払いで月額4.39ドルから（1分あたり10リクエストまで）です。スクリプトを試すには、架空のアドレスを使ったテスト用キーがあります。

```bash
# 公式のテストキー：テスト用アドレスでのみ動作
key=00000000000000000000000000000000
curl -s -H "hibp-api-key: $key" -H 'user-agent: lab-check' \
  'https://haveibeenpwned.com/api/v3/breachedaccount/account-exists@hibp-integration-tests.com?truncateResponse=false' |
  jq -r '.[] | [.Name, .BreachDate, (.DataClasses | join(", "))] | @tsv'
```

```text
Adobe	2013-10-04	Email addresses, Password hints, Passwords, Usernames
```

| コード | 意味 |
| --- | --- |
| 200 | 見つかりました：レスポンスに漏えいの一覧が含まれます |
| 401 | キーがない、または無効です |
| 403 | ヘッダー`user-agent`がありません |
| 404 | 公開結果はありません |
| 429 | リクエストが多すぎます：`Retry-After`に示された秒数を待ってください |

`404`は、アドレスが安全だという証明にはなりません。センシティブな漏えいは隠れたままだからです。

実際には、theHarvesterでアドレスを集め、漏えいを確認して、*stealer logs*に含まれる人を優先します。パスワードはHave I Been Pwnedからは得られません。そもそも提供していないからです。ただし一覧からは、誰に対して、合意のうえでゆっくりとしたパスワードスプレーや、フィッシングのシミュレーションを行う意味があるかが判断できます。

### 自社ドメイン全体を確認する

ドメインを管理しているなら、関係する社内アドレスをすべて確認できます。ダッシュボードに入り、ドメインを追加して、それが自分のものだと証明します。方法はDNSレコード、サイト上のファイル、メタタグ、または`security@`のようなアドレスへのメールのいずれかです。漏えいしたアドレスが10件までなら、確認は無料です。

### NTLMハッシュで既知のパスワードを探す

許可を得てsecretsdumpでダンプを取ったあとは、ドメインのパスワードのうち、すでに出回っているものがどれくらいあるかを、一つも解読せずにクライアントへ伝えられます。Pwned PasswordsはWindowsが使うNTLMハッシュも受け付けます。

```bash
# hashes.txt: secretsdumpが作る user:rid:lm:nt::: 形式の行
while IFS=: read -r user _ _ nt _; do
  nt=${nt^^}
  count=$(curl -s "https://api.pwnedpasswords.com/range/${nt:0:5}?mode=ntlm" |
    tr -d '\r' | awk -F: -v s="${nt:5}" '$1 == s {print $2}')
  echo "$user ${count:-0}"
done < hashes.txt
```

検証用の2つのアカウントで、1つ目のパスワードが`password`の場合、結果は次のとおりです。

```text
LAB\alice 52373976
LAB\bob 0
```

ここでも一度に送られるのは5文字だけです。とはいえ、クライアントの案件では、ネットワークを使わずに作業するほうが望ましいです。公式ツールは、NTLMのハッシュ範囲をPCにダウンロードします。.NET SDK 10以上が必要です。

```bash
dotnet tool install --global HaveIBeenPwned.Cli --prerelease
hibp password download ntlm-ranges --mode ntlm
```

レポートには数字だけを書き、平文のパスワードは決して書かないでください。アカウント数、管理者数、サービスアカウント数です。これなら経営層にも伝わる根拠になります。

## このデータで企業を守る方法

- **すでに漏えいしたパスワードは、設定時に受け付けないようにしてください。** 同じAPIや、ID管理システムの機能を使います。[NISTのガイドライン](https://pages.nist.gov/800-63-4/sp800-63b.html)も、まさにこの照合を求めています。
- **ドメインの通知を有効にする**と、フィッシングが届く前に漏えいを知ることができます。
- **stealer logsには感染したPCと同じ対応**をしてください。マシンを隔離し、セッションを終了し、その後でパスワードを変更します。先に感染したマシンで変更すると、また盗まれてしまいます。
- **重要なアカウントは[パスキー](/ja/articles/passkey/)か物理キーを使ってください。** 盗まれたパスワードだけでは、もう不十分です。
- **ログイン試行を制限**し、同じIPアドレスから多数のアカウントへの失敗したログインを確認してください。

## Have I Been Pwnedの代替サービス

| サービス | 追加で何をするか | 知っておくこと |
| --- | --- | --- |
| [Mozilla Monitor](https://support.mozilla.org/en-US/kb/firefox-monitor-faq) | シンプルな画面と通知 | Have I Been Pwnedのデータを使っています |
| Identity Leak Checker (HPI) | ドイツの大学機関が集めたアーカイブ | ドイツ語の読み手向けのサイトです |
| Chrome、Apple、Firefoxのパスワード確認 | 保存済みのすべてのパスワードを照合 | 保存されている場所のパスワードだけが対象です |
| パスワードを表示する有料サービス | より生のデータ | 盗まれたデータを扱うことは犯罪になる場合があります。依頼と法的助言がある場合だけにしてください |

個人であれば、Have I Been Pwnedと、自分のパスワードマネージャーの確認で十分です。盗まれたデータがその後どうなるかを知りたいなら、[ダークウェブ](/ja/articles/dark-web/)のガイドを読んでください。

## Have I Been Pwnedについてよくある質問

### Have I Been Pwnedは無料で使えますか？

はい、サイトでの検索、通知、パスワードの確認、小さいドメインの確認は無料です。有料なのはAPIでの検索と、漏えいしたアドレスが多いドメインです。

### 登録したことのないサイトに、なぜ自分のアドレスがあるのですか？

複数の漏えいをまとめたもの、スパムのリスト、名前を変えたサービス、データを買った企業などの可能性があります。誰かが間違えてアドレスを入力したこともあります。

### パスワードを変えたのに、まだ漏えいが表示されるのはなぜですか？

一覧は過去の記録だからです。対処したあとも漏えいの記録は残り、チェックを付けて消す機能はありません。

### 公式のアプリはありますか？

アプリではなく、ブラウザから使います。スマホでも同じです。名前をまねて、パスワードや支払いを求めるアプリはダウンロードしないでください。

### どれくらいの頻度で確認すればいいですか？

通知を有効にしているなら一度で十分です。通知がなければ、3〜4か月ごとです。

## 出典

- [NIST SP 800-63B：パスワード](https://pages.nist.gov/800-63-4/sp800-63b.html)
