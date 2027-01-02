---
title: Flipper Zeroとは？何ができて日本で合法か
description: Flipper Zeroとは何か、何ができるのかを解説。車や改札についての誤解、価格と購入方法、使い方、日本の技適と法律、代わりになる製品まで紹介します。
image: /flipper-zero-hacking-radio-rfid-nfc.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - Flipper Zero
  - NFC
  - RFID
  - Sub-GHz
  - BadUSB
slug: flipper-zero
keyword: flipper zero
ai_label: translated
---
**Flipper Zeroは、近くの無線信号を読み取り、保存し、場合によってはバッジやリモコンなどの信号をコピーできる小型機器です。** 日本では購入は違法ではありませんが、電波を使うには技適マークが必要です。大事なのは、何に使うかです。ここでは価格、類似品、ファームウェアを紹介し、実践的なテストを手順どおりに解説したうえで、身を守る方法も取り上げます。

## Flipper Zeroとは何ですか？

Flipper Zeroは、Flipper Devicesが作る、画面・ボタン・電池を備えた小型機器です。内部にはアンテナとチップが入っていて、通常は別々の道具に分かれている機能を一台にまとめています。信号を読み取って保存し、技術が対応していれば元の信号の代わりに送り直すこともできます。

魔法の杖ではありません。古い技術や暗号化されていない技術にはよく効きますが、最新の技術にはほとんど効きません。バイラル動画の多くは古い設備か、演出されたシーンです。

## Flipper Zeroで何ができますか？

近距離で通信する機器を調べて試すために使います。セキュリティの専門家は、バッジがコピーできることや、USBポートが何でも受け入れてしまうことを、顧客に見せるために使います。

| 部品 | 通信相手 | できること |
| --- | --- | --- |
| Sub-GHz | 門扉やガレージのリモコン、無線センサー | 受信、保存、許可された場所での再送信 |
| NFC (13.56 MHz) | 新しめのバッジ、交通系ICカード、タグ | 読み取り、保存、エミュレート |
| RFID (125 kHz) | 古いバッジやキーホルダー | 読み取り、エミュレート、空のカードへのコピー |
| 赤外線 | テレビ、エアコン、プロジェクター | ユニバーサルリモコン |
| iButton | 門扉の接触式の鍵 | 読み取り、保存、エミュレート |
| USBとBluetooth | コンピューター | キーボードとして振る舞い、コマンドを入力（BadUSB） |
| GPIO | 電子基板や外付けモジュール | Wi-Fi、GPSや調べたい回路を接続 |

U2F（セキュリティキー）としても使えます。つまり、ウェブサービスにログインする際の二段階目の認証に使えます。

## Flipper Zeroは日本で違法ですか？

いいえ、購入して持ち歩くことは違法ではありません。機器そのものを禁止する規則はありません。違法になりうるのは使い方です。

| やること | 可能か |
| --- | --- |
| 自分のバッジ、ゲート、リモコンを読み取る | はい |
| 書面で許可された顧客のシステムを試す | はい、書面に書かれた範囲で |
| 会社の許可なくオフィスのバッジをコピーする | いいえ。バッジを自分が持っていても |
| 自分のものでない門扉やドアを開ける | いいえ。犯罪になることがあります |
| 許可されていない周波数で送信する、または通信を妨害する | いいえ |

どの周波数を使えるかは国ごとに決まっています。公式ファームウェアは、お住まいの地域で禁止されている周波数を自動的に遮断します。その制限を外すファームウェアを使っても法律が変わるわけではなく、電波を出した人が責任を負います。旅行前には渡航先の規則を確認してください。たとえばブラジルでは、税関でこの機器が没収された例があります。

#### 日本：技適マーク

日本で注意したいのは電波です。電波を出す機器には、**技適**（技術基準適合を示す日本の認証マーク）が必要です。マークのない機器を使うと、電波法に違反するおそれがあります。罰則は1年以下の拘禁刑または100万円以下の罰金です。[総務省](https://www.soumu.go.jp/main_content/000487047.pdf)が示している内容です。

購入前や電源を入れる前に、次の2点を確認してください。手元の機器に技適マークがあるか、そして使う周波数が何か。最長180日間の試験を行う特別な手続きもありますが、Wi-FiやBluetoothなど一部の技術に限られ、事前に届け出が必要です。

ほとんどの国と同じく、他人のシステムに許可なく侵入することは犯罪です。日本では不正アクセス禁止法が適用されます。

## Flipper Zeroの定価はいくらですか？

公式ストアでの価格は169ドルで、送料は別です。国や時期によって変わることがあります。ヨーロッパではLab401などの販売店でも売られています。箱にはmicroSDカードが入っていないので、別途買い足してください。

- **Amazon**: ここでは多くの場合、Flipper Devices以外の販売者が出品しています。送料込みの価格と発送元を確認してください。
- **AliExpressとTemu**: 極端に安いFlipper Zeroはほぼ必ず**偽物（クローン）** か、ケースやアクセサリーです。
- **中古品**: 中古なら安く買えますが、タグの読み取りと、最初から最後までのアップデートをその場で見せてもらってください。そのうえで公式ファームウェアを入れ直しましょう。中に何が入っているか分からないからです。

## Flipper Zeroと類似した商品は？

いくつかあります。選ぶ基準は安さではなく、何をしたいかです。

| 機器 | Flipperより優れている点 | 劣る点 |
| --- | --- | --- |
| LilyGO T-Embed CC1101（Bruceファームウェア） | Sub-GHzとNFCに加え、Wi-Fiも最初から使える | すぐ使える手軽さは劣る。ファームウェアは自分でインストールと更新が必要 |
| Proxmark3 | バッジ：RFIDやNFCをより深く調べられる | ほかの用途はなく、学習が必要 |
| HackRF One | 無線：1 MHzから6 GHzまで送受信し、スペクトラムを表示 | 価格、大きさ、必要な知識 |
| NFC対応スマートフォン | よく使われるタグを無料で読める | 125 kHzとSub-GHzには対応しない |

いろいろ試すなら、Flipperが最も手軽です。バッジだけに興味があるなら、Proxmark3から始めましょう。

### Flipper ZeroとFlipper Oneの違いは何ですか？

別の製品です。Flipper Zero 2は発表されていません。Flipper Oneは、2026年5月21日に発表され、11月にKickstarterで支援を集めたLinuxのポケットコンピューターです。ネットワーク、Wi-Fi、5Gを扱うもので、バッジやリモコンは対象外です。後継機ではありません。NFC、RFID、Sub-GHzが必要なら、それを待つ意味はありません。

### 自作のFlipper Zeroは割に合うか？

完全なクローンを作るには大変な手間がかかります。アンテナ、電池、画面は一緒に設計する必要があるからです。おすすめは**機能を1つずつ**作ることです。ESP32ボードとCC1101無線モジュールがあればリモコンを調べられ、PN532モジュールでNFCタグを読めます。自由なファームウェアの**Bruce**が両方に対応しており、良い出発点になります。自作機器でも、お住まいの国で許可された周波数を守る必要があります。

## 初回起動：microSDとアップデート

1. **microSDを入れます。** ないと、多くのアプリは何も保存できません。
2. **Flipperを接続します。** スマートフォンならFlipper Mobile App、パソコンならqFlipperで。
3. **安定版のRelease版をインストールします。** DevとRelease Candidateは試験用です。
4. **地域を確認します。** アップデートで国を判定し、その国で許可された周波数を有効にします。
5. **自分の持ち物で試します。** 例：NFCアプリでバスの交通系ICカードを読み取る。

Sub-GHzアプリに「アップデートが必要」と表示されたら、3番の手順を飛ばしています。

## Flipper Zeroの使い方：実践テスト

以下のテストは、自分の持ち物か、許可を得たペネトレーションテストでのみ行ってください。メニュー名は画面どおり英語のままにしています。

### 125 kHz RFIDバッジをコピーする

固定の番号を送るだけで、パスワードもなく、近づけばどんなリーダーにも応答するため、最も扱いやすいバッジです。今も多くのオフィスやジムで使われています。

1. **125 kHz RFID**を開き、**Read**を選び、バッジを背面に当てます。
2. **More**を押し、**Save**を選んで名前を付けます。
3. **Saved**から**Emulate**を選ぶと、Flipperがバッジとして動きます。
4. 実物のコピーを作るには**Write**を選び、空の**T5577**カードを当てます。

読み取れない場合は、NFCバッジの可能性が高いです。`Successfully written`と表示されてもドアが開かない場合は、カードを確認してください。読み取り専用で同じデータがすでに入っているカードでも、同じメッセージが出ることがあります。

### NFCバッジを読み取り、MIFARE Classicの鍵を見つける

**MIFARE Classic**は、セクターに分かれていて、それぞれ2つの鍵で保護されています。Flipperはまず既知の鍵の一覧を試します。それでも開かないセクターがあれば、Crypto-1暗号の弱点を利用します。バッジになりすまし、リーダーの応答を集めて鍵を割り出します。この攻撃は**MFKey32**と呼ばれます。

![MIFARE Classicのバッジの鍵を取り出す方法](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDMyMCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtGbGlwcGVyIFplcm8gfCDjg4njgqLjga7jg6rjg7zjg4Djg7wmcXVvdDssICZxdW90OzEgJmd0OyAyIHwg44OQ44OD44K444Go44GX44Gm5oyv44KL6Iie44GGJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwg6Y2144Gr6Zai6YCj44GZ44KL5pWw5YCk44KS6L+U44GZJnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOioiOeul+OBl+OBn+mNteOBqOODkOODg+OCuOOBruOCs+ODlOODvOOCkui/lOOBmSZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSIzMjAiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTQ2IiB5MT0iNzUiIHgyPSIxNDYiIHkyPSIzMDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDE0IiB5MT0iNzUiIHgyPSI0MTQiIHkyPSIzMDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIxNjAuNTI5IiB5PSI4OSIgd2lkdGg9IjIzOC45NDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjEuIOODkOODg+OCuOOBqOOBl+OBpuaMr+OCi+iInuOBhjwvdGV4dD4KICA8bGluZSB4MT0iMTQ2IiB5MT0iMTM4IiB4Mj0iNDEwIiB5Mj0iMTM4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNTAuODk5IiB5PSIxNjIiIHdpZHRoPSIyNTguMjAyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMTg0IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj4yLiDpjbXjgavplqLpgKPjgZnjgovmlbDlgKTjgpLov5TjgZk8L3RleHQ+CiAgPGxpbmUgeDE9IjQxNCIgeTE9IjIxMSIgeDI9IjE1MCIgeTI9IjIxMSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMTAyLjc0OSIgeT0iMjM1IiB3aWR0aD0iMzU0LjUwMiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjI1NyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4g6KiI566X44GX44Gf6Y2144Go44OQ44OD44K444Gu44Kz44OU44O844KS6L+U44GZPC90ZXh0PgogIDxsaW5lIHgxPSIxNDYiIHkxPSIyODQiIHgyPSI0MTAiIHkyPSIyODQiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTQ2IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5GbGlwcGVyIFplcm88L3RleHQ+CiAgPHJlY3QgeD0iMjg4IiB5PSIyNCIgd2lkdGg9IjI1MiIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iNDE0IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj7jg4njgqLjga7jg6rjg7zjg4Djg7w8L3RleHQ+Cjwvc3ZnPgo=)

1. **NFC**、次に**Read**でバッジを読み取り、保存します。
2. 保存したバッジを開き、**Extract MF Keys**を選びます。
3. 10件の応答を集めるまで、Flipperをリーダーに何度も近づけます。
4. スマートフォンのアプリで**Mfkey32**により鍵を計算するか、Flipper上のMFKeyアプリで計算します。後者は数分かかります。
5. バッジを読み直します。新しい鍵で、ほかのセクターが開きます。

リーダーにアクセスできない場合でも、カードによってはカード単体への攻撃も使えます。**Read**の後に**More**を選び、**Crack nonces in MFKey32**を選びます。実物のコピーには**magic card**が必要です。シリアル番号を変更できる特殊なカードで、NFC Magicアプリで書き込みます。

**限界。** MIFARE DESFireのように適切に設定された最新の暗号方式のバッジは、この方法では開きません。クレジットカードについては、Flipperが一部のデータを読めますが、支払いに使えるカードは作れません。

### ゲートとリモコン：Sub-GHz

まず確認するのは、コードが固定かどうかです。固定コードならコピーした信号が使えます。押すたびに変わる**ローリングコード**なら、コピーした信号は使えません。

1. **Sub-GHz**を開き、**Frequency Analyzer**を選んで、リモコンをFlipperの近くで押し続け、周波数を読み取ります。
2. 戻って**Read**を選び、もう一度リモコンを押します。
3. プロトコルを確認します。保存できるなら固定コードです。**Save**の後、ゲートの前で**Send**します。
4. プロトコルが不明なら**Read RAW**を使います。レコーダーのように、信号をそのまま記録します。

ヨーロッパでは、Flipperが送信できるのは`433.05 - 434.79` MHzと`868.15 - 868.55` MHzの範囲だけです。`Transmission is blocked`と表示された場合は故障ではなく、その地域ではその周波数が禁止されています。

> 自分の車のリモコンを**Read RAW**で記録しないでください。リモコンが同期を失い、動かなくなることがあります。公式ドキュメントに対処法があり、ディーラーに頼まなければならない場合もあります。

### BadUSB：Flipperがパソコンに勝手に入力する

USBで接続すると、Flipperはキーボードとして認識されます。パソコンはキーボードを信頼するので、入力されたものは何でも受け入れてしまいます。コマンドは**DuckyScript**で書かれたテキストファイルに記述します。以下は無害な例で、顧客に問題を示すために使えます。

```text
REM 無害なテスト：メモ帳を開いて1行入力する
DELAY 1000
GUI r
DELAY 500
STRINGLN notepad
DELAY 1000
STRINGLN USB test: this port accepts any keyboard
```

`GUI r`はWindowsとRを同時に押し、`DELAY`はミリ秒単位で待ち、`STRINGLN`は入力してEnterを押します。許可されたテストでは、次にユーザーと権限などの証拠を取ります。

```text
REM PCに、ユーザーと権限を保存する
DELAY 1000
GUI r
DELAY 500
STRINGLN powershell -NoProfile
DELAY 1500
STRINGLN whoami /all > $env:TEMP\usb-test.txt
STRINGLN exit
```

1. ファイルを拡張子`.txt`で保存し、qFlipperを使ってmicroSDの`badusb`フォルダーにコピーします。
2. qFlipperを閉じます。閉じないとポートが使用中になります。
3. Flipperで**Bad USB**を開き、ファイルを選びます。左のボタンで、対象パソコンのキーボード配列（レイアウト）を選びます。間違った配列だと、記号が違う文字になります。
4. ケーブルを接続し、**Run**を押します。

画面のロックが解除されている時だけ動作します。パソコンの前にいる人には、ウィンドウが次々に開くのが見えます。これはキーロガーのハードウェア版に近い手法です。防御の第一歩は、コンピューターに触れられる人を限ることです。

### ESP32ボードとMarauderでWi-Fiを調べる

Flipperには**Wi-Fiがありません**。ESP32チップを載せた外付けボードを上のピンに接続し、**Marauder**ファームウェアを入れます。自分のネットワーク内でアクセスポイントを見つけ、1つを選んで、強制切断に耐えられるか試せます。

```text
scanall
stopscan
list -a
select -a 0
attack -t deauth
stopscan
```

`scanall`はネットワークを検索し、`list -a`は番号付きで一覧表示し、`select -a 0`は最初のものを選びます。`attack -t deauth`は機器を切断し、そのネットワークを使っている人の邪魔をします。他人のネットワークでは絶対に行わないでください。パスワードを調べるなら、適切なWi-Fiアダプターを載せた[Kali Linux](/ja/articles/kali-linux/)のパソコンを使うのがおすすめです。

### Flipper Zeroはジャマーとして使えますか？

いいえ。公式ファームウェアにはその機能がありません。ジャマーは雑音で通信をかき消す機器です。サードパーティ製のモジュールやアプリは存在しますが、Bluetooth、警報装置、電話への妨害は、冗談でも禁止されています。無線式の警報装置を使っている場合は、電波妨害を自動で検知するモデルで身を守れます。

### パソコンからFlipperを操作する

コマンドラインもあります。いちばん簡単なのは、Chromeで`lab.flipper.net`のサイトを開き、CLIの項目を選ぶ方法です。Linuxなら次のとおりです。

```bash
# シリアルポートの中からFlipperを見つける
ls /dev/serial/by-id/

# 接続する
screen /dev/ttyACM0
```

`help`と入力すると、コマンドの一覧が表示されます。ピンは電子基板と通信するためにも使えます。次のステップはJTAG（チップのデバッグ用ポート）です。

## Flipper Zeroのファームウェア：公式、Momentum、Unleashed、RogueMaster

**ファームウェア**はFlipperのOSです。初めは公式版を使いましょう。その他は公式版をベースに機能を追加したものです。

| ファームウェア | 追加される内容 | 向いている人 |
| --- | --- | --- |
| 公式 | 安定性と、お住まいの国の電波の制限 | 初心者と顧客先で作業する人 |
| Momentum | 見た目とメニューのカスタマイズ、多数のアプリ。古いXtremeの流れを引き継ぐ | 毎日使う人 |
| Unleashed | 地域ごとの制限を解除、プロトコル追加、多くのローリングコードの保存 | 使える周波数を把握している人 |
| RogueMaster | アプリとアニメーションの収録数が最も多い | すべて試したい人 |

Unleashedでは、周波数の範囲を広げるとハードウェアを壊すおそれがあると注意されています。元に戻すには、FlipperをqFlipperに接続し、公式版を入れ直します。microSDのデータは残ります。

### Flipper Zero用のアプリと既成ファイル

アプリは、Flipper Mobile App内のカタログからインストールするか、Flipperを接続した状態で`lab.flipper.net`からインストールします。赤外線のリモコン、BadUSBのスクリプト、アニメーションは、GitHubの公開プロジェクトにまとめられています。他人のスクリプトは、実行する前に開いて中身を読んでください。テキストファイルですが、書かれた内容は何でもパソコンに入力されます。

### アクセサリーとモジュール：本当に必要なもの

必須なのはmicroSDだけです。ほかは、はっきり理由があるときに追加します。モジュールは上部のピン（GPIO）に差し込みます。

| アクセサリー | 用途 | 必要なとき |
| --- | --- | --- |
| 公式Wi-Fi開発ボード（Wi-Fi Developer Board） | ESP32-S2チップを搭載。Wi-FiやUSB経由で電子基板を解析・書き換えるためのもの | 開発をする、または自分のネットワークでMarauderを試したい |
| Video Game Module | 画面をテレビに出力し、動きセンサーを追加 | ゲームをしたい、教室で画面を見せたい |
| T5577カードとmagic card | バッジの実物コピー | 顧客にバッジがコピーできる証拠を示す必要がある |
| シリコンケース | 衝撃から守る | ポケットに入れて持ち歩く |

## Flipper Zeroにできないこと

- **最新の自動車のドアを開けること。** ローリングコードのため、一度使われた信号のコピーは役に立ちません。
- **店舗で使えるクレジットカードを複製すること。**
- **スマートフォンに侵入すること。** Bluetoothで通知を連続送信して迷惑をかけることはできますが、電話を開けるわけではなく、iOSとAndroidはその多くを遮断しています。
- **Wi-Fiのパスワードを単体で見つけること。**
- **どんなドアでも開けること。** バッジによって異なり、最新の暗号方式のバッジには通用しません。

## Flipper Zeroから身を守る方法

Flipperが問題を作るわけではありません。すでにある問題を見せるだけです。まず、実際に使っているものから確認しましょう。

| 使っているもの | リスク | すべきこと |
| --- | --- | --- |
| 125 kHzバッジ | 数秒でコピーされる | 交換してください。修正する方法はありません |
| MIFARE Classic | 鍵を割り出せる | 最新の暗号方式のバッジに替え、工場出荷時の鍵ではなく独自の鍵を使う |
| 番号だけを確認するリーダー | 番号をコピーするだけで突破される | リーダーで暗号による認証を有効にする。バッジが対応しているだけでは不十分です |
| 固定コードのゲート | 記録して再送信される | ローリングコード対応の受信機とリモコンにする |
| USBポートを自由に使えるパソコン | 偽のキーボードから入力される | 離席時に画面をロックし、既知の周辺機器だけ許可する |

企業では、費用のかからない対策を1つ加えられます。入退室の記録で、同じバッジが離れすぎた2か所で、または不自然な時間に使われていないか調べてください。コピーの典型的な兆候です。

## Flipper Zeroのよくある質問

### Flipper Zeroでゲートを開けますか？

はい。リモコンが固定コードで、周波数が許可されている場合です。ローリングコードの場合、単純にコピーしただけでは開きません。

### Flipper Zeroでクレジットカードをコピーできますか？

いいえ。非接触決済で公開されるデータを一部読めますが、コピーでは支払いはできません。

### Flipper Zeroを買う価値はありますか？

あります。バッジ、リモコン、無線の仕組みを1台で学びたい人や、物理的なセキュリティテストをする人には向いています。一方、どんなドアでも開けたいと思っている人や、Wi-Fiが主な目的の人には向きません。1週間後には引き出しにしまわれてしまいます。

### Flipper Zeroを飛行機に持ち込めますか？

通常は可能で、リチウム電池を使っているため機内持ち込み手荷物に入れます。米国運輸保安庁（TSA）の規則には、この機器への言及はありません。ただし最終判断は係員が行います。2023年9月にはガトウィック空港で、乗客が機器を取り上げられ警察に引き渡された例があります。電源を切って携帯し、到着国で持ち込みが認められているか確認してください。

### Flipper Zeroは追跡されますか？

単体では持ち主を特定しません。SIMがなく、コピーした信号に名前は含まれません。ただし痕跡は残ります。入退室の記録にはバッジと時刻が残り、カメラには誰がいたかが映り、無線の送信は送信中に位置を特定できます。

### プログラミングの知識は必要ですか？

バッジ、リモコン、赤外線を読むだけなら必要ありません。BadUSB、コマンドライン、外付けボードには、ある程度の実践が必要です。

### Flipper Zeroに最適なファームウェアは？

始めるなら公式版、より多くのアプリやカスタマイズを求めるならMomentumです。

### どのmicroSDが必要ですか？

クラス10の一般的なブランド品を選んでください。パッケージには入っていないので、別に買ってください。

## 出典

- [Recovering MIFARE Classic keys - Flipper Zero Documentation](https://docs.flipper.net/zero/nfc/mfkey32)
- [Writing data to T5577 cards - Flipper Zero Documentation](https://docs.flipper.net/zero/rfid/write-data)
- [Reading signals and RAW - Flipper Zero Documentation](https://docs.flipper.net/zero/sub-ghz/read)
