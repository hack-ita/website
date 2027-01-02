---
title: WhatsApp乗っ取りの対処法と見分け方・確認手順
description: WhatsAppが乗っ取られたときにまず行う具体的な対処法を整理しました。乗っ取りの見分け方、アカウントの復旧手順、盗まれる手口と防止策まで解説します。
image: /whatsapp-hackerato.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - social-engineering
  - phishing
slug: whatsapp-hijacked
keyword: whatsapp 乗っ取り
ai_label: translated
---
**WhatsAppの乗っ取りに遭ったら？** WhatsAppを端末にインストールし、番号を入力して、SMSで届く6桁のコードを入力してください。その時点で、侵入していた人は切断されます。そのコードは誰にも教えないでください。アプリは使えるけれどチャットを読まれていないか心配なら、**設定**から**リンク済みデバイス**を開き、覚えのない端末を解除してください。

## WhatsAppの乗っ取り：まずやること

1. WhatsAppを開き直し、番号とSMSまたは電話で受け取ったコードを使って再度ログインします。
2. **設定**、**リンク済みデバイス**の順に開き、自分のものではない端末をすべて解除します。
3. **2段階認証**を有効にします。自分で決めたPINを、SMSコードと一緒に求められる仕組みです。
4. 連絡先とグループに電話かSMSで知らせてください。アカウントを盗んだ人は、たいていそこからお金を要求します。
5. 何かを削除する前に、スクリーンショット、番号、日付、送金の要求を保存してください。
6. 誰かがお金を払ってしまった場合は、すぐに銀行に連絡するよう伝えてください。

連絡先に送れる文面は次のとおりです：

```text
私のWhatsAppが乗っ取られました。このアカウントから届いたメッセージには返信せず、
お金を送らず、コードを誰にも渡さないでください。取り戻せたら、こちらから連絡します。
```

> WhatsAppのサポート窓口が6桁のコードを聞いてくることはありません。そのコードを求めてくる人は、友人の番号から書いてきても、アカウントに入ろうとしています。

## WhatsAppが乗っ取られたかどうかの見分け方

| 症状 | 考えられる原因 | 対処 |
| --- | --- | --- |
| 切断されていて、番号が別の端末で登録されている | 誰かがコードを使った | 番号を再登録する |
| 覚えのないリンク済みの端末がある | 別のパソコンや別の電話でチャットを読まれている | 解除して、画面ロックのコードも変更する |
| 送信していないメッセージが送られている | セッションを他の人に使われている | すべて解除し、連絡先に知らせる |
| 頼んでいないSMSコード | 誰かが番号を入力したが、まだ中には入っていない | 誰にも渡さず、PINを設定する |
| 身に覚えのないPINを求められる | 侵入した人が2段階認証を有効にした | 下記を参照：7日間待つ必要があります |
| 電池の減りが早い、端末が熱い | ほとんどは別の原因 | これだけでは何もわかりません |

### リンク済みデバイスを確認する方法

Androidでは3点メニュー（⋮）を開き、**リンク済みデバイス**を選びます。iPhoneでは**設定**の中にあります。端末の種類と最後に使われた日時が表示されます。リンクできるのは、メインの端末に加えて最大**4台**までです。メインの端末を14日を超えて使わないと、リンクされた端末は自動的に切断されます。

オフィスで開きっぱなしにしていた古いWhatsApp Webがここに表示され、侵入のように見えることがあります。迷ったら解除してください。パソコンを再リンクするのは数秒で済みます。

### 侵入した人は特定できますか？

いいえ、WhatsAppは教えてくれません。見えるのは端末の種類であって、使っている人の名前ではありません。被害届を出せば、警察が情報の開示を求めることができます。「誰が監視しているか」「誰がプロフィールを見ているか」を教えるというアプリは、それ自体がリスクです。

## WhatsAppで端末が監視されているかの見分け方

監視の方法は大きく三つあり、確認する場所もそれぞれ違います：

1. **アカウントにリンクされた端末**。よくあるケースで、上のリストで確認できます。
2. **端末に入ったスパイアプリ**（stalkerware）。端末を手にした人が入れたものです。
3. **標的型のスパイウェア**。高価で珍しく、ジャーナリスト、活動家、政治家に対して使われます。

### 21と62のコードで盗聴されているかわかりますか？

いいえ、このコードでは盗聴の有無はわかりません。`*#21#`で、**通話**が別の番号に転送されているかどうかがわかります。盗聴とは別ですが、身に覚えのない転送があると、WhatsAppのコードを含む通話が他人に届いてしまうことがあるので、確認する価値はあります。`##002#`で転送をすべて解除できることが多いですが、操作は契約している通信会社によって異なります。

`*#62#`で、圏外や電源オフでつながらないときに通話がどこへ行くかを確認できます。留守番電話への転送なら正常ですが、知らない携帯電話の番号が表示されたら異常です。

### スパイアプリ：確認すべき兆候

バッテリーの減りなどの症状より、具体的な事実に注目してください。チャットの中でしか話していないことを相手が知っている、端末のロックを解除された覚えがある、コードを知られている、といった場合です。次に、覚えのないアプリを確認します。特に通知やユーザー補助機能へのアクセス権があるもの、デバイス管理アプリです。Androidでは**Google Play Protect**が有効になっているかも確認してください。

> 身近な人が疑わしい場合は、すぐにアプリを削除しないでください。監視している側が気づき、証拠を失うおそれがあります。別の端末で、信頼できる人や暴力被害の相談窓口に助けを求めてください。

こうしたプログラムの仕組みは、スパイウェアの解説ガイドで説明しています。

## 乗っ取られたWhatsAppアカウントを取り戻す方法

### 締め出された場合

WhatsAppを開き、再度ログインを選び、国番号を付けて番号を入力して、6桁のコードを入力します。これを行うと、リンクされていた端末はすべて切断されます。アカウントを盗んだ人の端末も含まれます。SMSのコードが届かない場合は、カウントダウンが終わるまで待ってから電話（音声通話）で受け取る方法を選んでください。

### 知らないPINを求められる場合

PINは侵入した人が設定したものです。**7日間**待つと、PINなしでログインできるようになります。ただ、SMSコードを入力した時点で、相手はすでに締め出されています。自分がまだ入れていなくても、です。

### 端末またはSIMをなくした場合

通信会社にSIMを止めてもらい、同じ番号の新しいSIMを発行してもらいます。注意：SIMを止めても、すでにリンクされている端末は切断されません。新しい端末で番号を登録し直す必要があります。

何もしていないのにSIMが突然使えなくなったら、すぐに通信会社に電話してください。**SIMスワップ**の可能性があります。誰かが同じ番号のSIMを不正に発行させたということです。

### どうしてもログインできない場合

ログイン前にアプリからサポートに連絡するか、`whatsapp.com/contact`のページから連絡してください。復旧を試す前に友人に通報してもらうのはやめてください。通報が増えると、アカウント、つまりご自分の番号がブロックされることがあります。

### 侵入した人にチャットを読まれましたか？

侵入の仕方によって変わります。

- **別の端末で番号を登録した場合**：古いチャットは見られません。チャットは、ご自分の端末とバックアップに残っているからです。ただし相手には新しいメッセージが届き、グループも見えます。
- **端末をリンクした場合**：相手は直近の履歴のコピーも受け取ります。WhatsAppが普通に動くので、気づかないことがあります。

### WhatsAppの乗っ取りを警察に報告する

他人のアカウントに入るのは犯罪で、WhatsAppの乗っ取りも報告の対象になります。日本では不正アクセス禁止法が適用されます。都道府県警察のサイバー犯罪相談窓口か、#9110（警察相談専用電話）に相談してください。スクリーンショット、使われた番号、日付と時刻、誰かが支払った場合はその支払いの記録も用意してください。

## WhatsAppアカウントが盗まれる手口

メッセージの暗号化が破られることはほとんどありません。狙われるのはアカウントか端末のどちらかです。

| 手口 | 攻撃者に必要なもの | 防ぐもの |
| --- | --- | --- |
| チャットで頼まれるSMSコード | 被害者の電話番号と信用 | 2段階認証のPIN |
| だまされてリンクされた端末 | コードやQRコードを本人が承認すること | リンク済みデバイスの確認 |
| 通話転送 | 本人に端末でコードを入力させること | PIN、他人に言われたコードは入力しない |
| SIMスワップ | 通信会社をだますこと | 2段階認証のPIN |
| ロックを解除された端末を触られる | 短時間でも端末を自由に触れること | 画面ロックのコード、アプリのロック |
| スパイウェア | インストールされたアプリ、またはセキュリティの穴 | アップデート、保護モード |

### 「間違ってコードを送ってしまった」詐欺と偽の投票コンテスト

乗っ取られた実在の知人のアカウントからメッセージが届きます。誤ってコードを送ってしまったと言われたり、友人の娘への投票を頼まれたりします。2026年10月10日、イタリアの国家警察（Polizia di Stato）が[この一連の詐欺](https://www.commissariatodips.it/notizie/articolo/nuova-ondata-di-furti-di-account-whatsapp-attenzione-ai-falsi-concorsi-online/index.html)について注意を呼びかけました。投票のリンク先は、番号とコードを入力させるページです。そのコードは、被害者の番号を攻撃者側で登録するために使われます。

連鎖型の詐欺です。被害者の名前と信用が、次の被害者をだますのに使われます。

### GhostPairing：何も盗まずにデバイスをリンクさせる手口

パスワードもSIMも必要ありません。[Genによる分析](https://www.gendigital.com/blog/insights/research/ghostpairing-whatsapp-attack)では、「あなたの写真を見つけた」といったメッセージが届き、リンク先はSNSに似せたページです。ページは「確認のため」と番号を求めます。そして入力された番号を、WhatsAppの本物のデバイスリンク機能に渡してしまいます。

![GhostPairing：接続するのは自分のデバイス](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvooqvlrrPogIUgfCDlgb3jga7jg5rjg7zjgrggfCBXaGF0c0FwcCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCDlhpnnnJ/jgpLopovjgovjgZ/jgoHjgavnlarlj7fjgpLlhaXlipsmcXVvdDssICZxdW90OzIgJmd0OyAzIHwg44OH44OQ44Kk44K544Gu5o6l57aa44KS5rGC44KB44KLJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IOaOpee2muOCs+ODvOODiSZxdW90OywgJnF1b3Q7MiAmZ3Q7IDEgfCDnorroqo3nlKjjgajjgZfjgabjgrPjg7zjg4njgpLooajnpLomcXVvdDssICZxdW90OyEgMSAmZ3Q7IDMgfCDoh6rliIbjga7jgqLjg5fjg6rjgavjgrPjg7zjg4njgpLlhaXlipsmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDIgfCDmlLvmkoPogIXjga7jg4fjg5DjgqTjgrnjgYzmjqXntprjgZXjgozjgZ8mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNTYyIiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1NTAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1NTAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjU1MCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQyLjMwNTkiIHk9Ijg5IiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIOWGmeecn+OCkuimi+OCi+OBn+OCgeOBq+eVquWPt+OCkuWFpeWKmzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjEzOCIgeDI9IjI3NiIgeTI9IjEzOCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjQwLjIzMyIgeT0iMTYyIiB3aWR0aD0iMjU4LjIwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIxODQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIOODh+ODkOOCpOOCueOBruaOpee2muOCkuaxguOCgeOCizwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjExIiB4Mj0iNDU0LjY2NyIgeTI9IjIxMSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMjk4LjAxMyIgeT0iMjM1IiB3aWR0aD0iMTQyLjY0MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSIyNTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIOaOpee2muOCs+ODvOODiTwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjI4NCIgeDI9IjI4NCIgeTI9IjI4NCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNTEuOTM1OSIgeT0iMzA4IiB3aWR0aD0iMjc3LjQ2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMzAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjQuIOeiuuiqjeeUqOOBqOOBl+OBpuOCs+ODvOODieOCkuihqOekujwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMzU3IiB4Mj0iMTA1LjMzMyIgeTI9IjM1NyIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTMxLjYzOSIgeT0iMzgxIiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjQwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NS4g6Ieq5YiG44Gu44Ki44OX44Oq44Gr44Kz44O844OJ44KS5YWl5YqbPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iNDMwIiB4Mj0iNDU0LjY2NyIgeTI9IjQzMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjIwLjk3MyIgeT0iNDU0IiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0NzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjYuIOaUu+aSg+iAheOBruODh+ODkOOCpOOCueOBjOaOpee2muOBleOCjDwvdGV4dD4KICA8dGV4dCB4PSIzNjkuMzMzIiB5PSI0OTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPuOBnzwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjUyNiIgeDI9IjI4NCIgeTI9IjUyNiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+6KKr5a6z6ICFPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7lgb3jga7jg5rjg7zjgrg8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5XaGF0c0FwcDwvdGV4dD4KPC9zdmc+Cg==)

被害者は普段どおりWhatsAppを使い続けるので、数週間続くこともあります。ペネトレーションテストを行う人なら、この手口の型にすぐ気づくでしょう。*device code phishing*と同じ原理です。偽のログインページは使わず、本物の機能を悪用して、本人に承認させます。

### 偽のQRコード

グループに参加するためのQRと、デバイスをリンクするためのQRは、見た目がほぼ同じです。Googleは、メッセージングアカウントを奪うためにこの2つをすり替える攻撃者グループを報告しています。ルールは一つです。**リンク済みデバイス**の画面の中で読み取るQRは、アカウントへのアクセスを与えます。グループ、割引、懸賞のどれも、それを必要とすることはありません。

### 電話をかけさせて通話を転送させる手口

誰かにだまされて、`**67*`または`*405*`で始まる番号に電話をかけてしまいます。これは通信会社のコードで、話し中のときに転送を有効にします。攻撃者は回線を塞ぎ、WhatsAppに**電話で**のコード通知を要求するので、その通話は攻撃者のもとに届きます。これは[Malwarebytes](https://www.malwarebytes.com/blog/news/2022/06/whatsapp-accounts-hijacked-by-call-forwarding)が2022年に紹介しています。

### 何も操作しなくてもWhatsAppは乗っ取られますか？

はい、ただし稀で、費用もかかります。2019年には通話の脆弱性が、NSOのスパイウェアPegasusを仕込むために約1,400人に対して使われました。着信音が鳴るだけで十分でした。2025年にはWhatsAppが別の脆弱性`CVE-2025-55177`を修正しました。これは、Apple製品の欠陥と組み合わせて、選ばれた少数の標的に対して使われたものです。

標的ではない人にとって、防御は単純で効果的です。アプリとOSを更新することです。

### 「遠隔でWhatsAppを盗み見る」方法の正体

番号だけで遠隔から見られると謳うページは、存在しないものを売っています。多くは、契約、アンケート、またはダウンロードした人の端末に感染するマルウェアに誘導します。本物のスパイアプリは、端末を手元に持つことが前提です。また、他の成人のチャットを許可なく読むことは、パートナーの間でも犯罪です。

## 疑わしい端末やメッセージを分析する

これらの確認は、自分の端末、または許可をくれた人の端末に対して行ってください。裁判のために証拠を集めるなら、フォレンジックの専門家に相談してください。電源を入れる、更新する、初期化するといった操作で、痕跡が消えることがあります。

### QRコードを開かずに読み取る

画像を保存し、WhatsAppで読み取らずに、パソコンでデコードしてください：

```bash
# QRコードリーダーをインストールする
sudo apt install zbar-tools
# リンクを開かずに内容を表示
zbarimg -q --raw invite.png
```

こちらで作成したテスト用QRコードの結果は次のとおりです：

```text
https://web.whatsapp-login.example/pair?id=7
```

本物のドメインは、アドレスの先頭部分の後にある最初のスラッシュの直前を右から読むと分かります。ここでは`whatsapp-login.example`であり、WhatsAppではありません。本物のグループ招待は`https://chat.whatsapp.com/`で始まります。

### adbでAndroidのスパイアプリを探す

`adb`は、パソコンからAndroid端末と通信するためのGoogleの公式ツールです。USBデバッグを有効にして、ケーブルを接続し、パソコンを許可してください：

```bash
# 自分でインストールしたアプリ（入手元のストア付き）
adb shell pm list packages -3 -i
# ユーザー補助機能で画面を読み取れるアプリ
adb shell settings get secure enabled_accessibility_services
# 通知を読めるアプリ（受信メッセージも読めます）
adb shell settings get secure enabled_notification_listeners
# デバイス管理アプリ
adb shell dumpsys device_policy
```

最初の一覧で、`installer=com.android.vending`はGoogle Playストアを示します。`installer=null`は、入手元が不明であることを示します。たいてい、手動でインストールされたアプリに表示されます。ストア以外から入り、ほかの一覧にも載っている不明なアプリには注意が必要です。最後に、USBデバッグをオフにしてください。

### MVTでスパイウェアの痕跡を探す

**MVT**（Mobile Verification Toolkit）はAmnesty Internationalのセキュリティラボで開発されたツールで、端末のデータを既知のスパイウェアの公開指標と照合します。iPhoneの場合はバックアップに対して実行します：

```bash
python3 -m venv mvt && . mvt/bin/activate
pip install mvt
# 公開されている指標をダウンロードする
mvt-ios download-iocs
# 暗号化バックアップを開く：バックアップのパスワードを求められる
mvt-ios decrypt-backup -d decrypted/ backup/
# バックアップを指標と照合する
mvt-ios check-backup --output results/ decrypted/
```

AndroidではAndroidQFでデータを収集し、その後に分析します：

```bash
mvt-android download-iocs
mvt-android check-androidqf androidqf-output/
```

一致したものは、名前に`_detected`が付いたファイルに保存されます。一致がないからといって、端末に問題がないという意味では**ありません**。既知のものしか見つからず、AndroidにはiOSほど痕跡が残りません。

## ペネトレーションテストでのWhatsApp

WhatsAppは企業の管理外にありますが、パスワード、書類、緊急の依頼がしばしばやり取りされています。許可を得たソーシャルエンジニアリングの演習では、実在のアカウントに触れずにこれを測定します：

- **誰がコードを渡すか。** テスト用に作った*偽の*コードを頼みます。WhatsAppのコードを渡させると、個人のアカウントに入ることになり、業務の範囲外です。
- **誰が送金の依頼に応じるか。** 役員の名前と写真を使った新しい番号は、チャット版のCEO詐欺です。
- **どの番号が露出しているか。** サイト、署名、書類、過去の漏えいなど。[Have I Been Pwned](/ja/articles/have-i-been-pwned/)で見つかるのと同じデータから始めます。

報告書で重要なのは、欠けていた手順です。例えば、既知の番号で役員に折り返すことを、誰も知らなかった、といった点です。

## WhatsAppを守る方法

1. **2段階認証**を有効にし、PINと復旧用のメールアドレスを登録します。
2. **[パスキー](/ja/articles/passkey/)**（passkey）：指紋か顔でログインするので、盗まれるコードがありません。
3. **アプリロック**と、通知でのプレビューの非表示。画面ロック中に読まれたコードは盗まれたも同然です。
4. **暗号化バックアップ**：これがないと、クラウドのアカウントに侵入した人が、チャットまで見られるおそれがあります。
5. **リンク済みデバイス**：月に一度確認してください。
6. **アプリとOSの更新**。
7. **家族内の合言葉**：お金の依頼には合言葉を使い、合言葉がなければ電話で確認します。

狙われやすい人は、アカウントの厳格な設定（*Strict account settings*）をオンにできます。知らない相手からの添付ファイルや通話がブロックされます。iPhoneには、ロックダウンモードもあります。

同じ連鎖型の乗っ取りはSNSでも起きます。そちらも被害に遭った場合は、[Instagramの乗っ取り](/ja/articles/instagram-account-hijacked/)をご覧ください。

## WhatsAppの乗っ取りに関するよくある質問

### WhatsAppが乗っ取られたらどうなりますか？

乗っ取った人は、本人になりすまして連絡先にメッセージを送り、たいていの場合はお金や別のコードを求めてきます。グループから抜けたり、写真を変えたり、PINを設定して本人を締め出したりすることもあります。

### WhatsAppを削除すれば乗っ取りは解決しますか？

いいえ。リンクされた端末はそのまま残ります。一覧から解除するか、番号を登録し直す必要があります。

### 番号を変えれば解決しますか？

たいていは解決しません。連絡先も失ってしまいます。アカウントを復旧し、PINを設定して、番号はそのまま使うのがおすすめです。

### メッセージに返信しただけで乗っ取られますか？

返信しただけでは乗っ取られません。被害が出るのは、コードを渡したとき、QRを読み取ったとき、ページに個人情報を入力したとき、またはアプリをインストールしたときです。

### 「クローン」と「乗っ取り」は同じものですか？

同じ意味で使われることが多いです。「クローン」は、たいていは端末が密かにリンクされた場合、または、本人の写真と**別の**番号を使った偽のプロフィールを指します。後者の場合、アカウントは無事です。プロフィールを通報し、連絡先に知らせてください。

### リンク済みデバイスはどのくらいの頻度で確認すればいいですか？

月に一度と、端末を人に貸したあとや、怪しいリンクをクリックしたらすぐに確認してください。

## 出典

- [MVTとadb：ドキュメントと検証（2027年1月1日）](https://docs.mvt.re/en/latest/)
