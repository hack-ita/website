---
title: WhatsAppのメッセージを復元する方法｜削除後の対処
description: 削除されたWhatsAppのメッセージを、バックアップ、ローカルコピー、通知履歴から復元する方法を解説。相手が削除した場合や、避けるべきアプリについても紹介します。
image: /recuperare-messaggi-whatsapp-cancellati.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags: []
slug: whatsapp-message-restore
keyword: whatsapp メッセージ 復元
ai_label: translated
---
WhatsAppのメッセージを復元するには、**削除される前に**作られたバックアップが必要です。Googleのバックアップ、iCloud、Androidの端末内に残ったローカルコピー、通知履歴、相手のチャットなどが該当します。どれも残っていなければ、WhatsAppも復元できず、どのアプリも存在しないデータを作り出すことはできません。まず押さえておきたいのは一つだけです。**新しくバックアップを取らないでください。** 新しいバックアップは古いものを上書きし、消えたチャットが残っていたかもしれないコピーが失われてしまいます。

## WhatsAppのメッセージが消えてしまいました。復元する方法はありますか？

はい、ただし条件があります。削除前のバックアップなどが残っているかどうかで決まります。また、誰が削除したかによっても変わります。次の表で当てはまる行を探してください:

| 何が起きたか | 復元できるか | どこから始めるか |
| --- | --- | --- |
| 自分でメッセージやチャットを削除した（誤ってでも） | はい、バックアップが削除より古ければ | GoogleまたはiCloudのバックアップ |
| 相手がメッセージを削除した | 場合による。ただしテキストのみ | Androidの通知履歴 |
| WhatsAppをアンインストールした | はい、バックアップがあれば | 再インストールして「復元」をタップ |
| クラウドにバックアップがない | 場合による | ローカルコピー、古い端末、相手 |
| 消えるメッセージが消えた | ほぼ無理 | 通知、そのメッセージを引用した返信 |

後半では技術的な内容も扱います。暗号化されたバックアップをコンピューターで開く方法、データベースに残るもの、攻撃者が同じコピーをどう悪用するかです。

## まずは今あるバックアップを保存する

1. 「今すぐバックアップ」をタップせず、端末を初期状態に戻さないでください。
2. 「**設定**」、「**チャット**」、「**チャットのバックアップ**」を開き、最後のバックアップの日時を確認してください。
3. 日時が削除**より前**なら、メッセージはそのバックアップに残っているかもしれません。自動バックアップを一時停止してください。Androidでは毎日のバックアップが夜間に実行されます。
4. 日時が削除**より後**なら、そのバックアップは役に立ちません。バックアップがない場合の方法に進んでください。
5. 「自分だけ削除」で数秒前に消したばかりですか？ それなら「**取り消し**」をタップしてください。猶予は5秒です。

アーカイブ済みのチャットも確認してください。リストの一番上にあります。アーカイブされたチャットは一覧から消えるだけで、削除されてはいないので、名前で検索して戻してください。

## バックアップを使って削除したWhatsAppのチャットを復元する

復元は設定画面からは始まりません。アプリをアンインストールして再インストールする必要があります。メッセージ1件でもチャット全体でも同じで、バックアップはその時点の状態をそのまま戻します。

ただし代償があります。**バックアップの後に届いたメッセージは失われます。** 手順に入る前に、必要な最近のチャットを「**その他**」、「**チャットを書き出す**」から書き出してください。読むためのテキストファイルになり、WhatsAppに再度取り込むことはできません。

### Androidで Google のバックアップを使う

1. バックアップが完全であり、削除より前に作られたものか確認してください。
2. バックアップ作成時と同じ電話番号、同じGoogleアカウントを使っているか確認してください。
3. 充電器とWi-Fiに接続してください。
4. WhatsAppをアンインストールし、Playストアから再インストールして電話番号を認証してください。
5. 「**復元**」をタップしてください。「**スキップ**」をタップすると、次のバックアップが古いものを置き換えます。
6. チャットが表示されるまでアプリを開いたままにしてください。写真と動画は後から、バックグラウンドで届きます。

### iPhoneでiCloudを使う

1. 「**設定**」、「**自分の名前**」、「**iCloud**」、「**iCloud Drive**」と進み、同期がオンでWhatsAppが有効か確認してください。
2. WhatsAppをアンインストールし、App Storeから再インストールしてください。
3. 電話番号を認証し、Appleアカウントを確認してください。
4. 「**チャット履歴を復元**」をタップし、会話が見えるまでアプリを閉じないでください。

AndroidのバックアップはiPhoneに復元できず、その逆もできません。システムを乗り換えるには、チャット移行機能を使います。

### 復元がうまくいかないとき

- **バックアップが見つからない**: ほとんどの場合、電話番号かアカウントが違います。
- **パスワードや鍵を求められる**: バックアップはエンドツーエンドで暗号化されており、本人しか読めません。パスワード、[パスキー](/ja/articles/passkey/)（端末に保存されるアクセス用の鍵）、または64桁の鍵がなければ開けません。WhatsAppから代わりに送ってもらうこともできません。
- **バックアップが古い**: 120日を超えると復元に失敗することがあります。Googleは5か月以上更新されていないバックアップを削除する場合があります。
- **容量不足で止まる**: バックアップを消さずに空き容量を増やしてから、もう一度試してください。

最新の手順とエラーメッセージは、[WhatsApp公式ガイド](https://faq.whatsapp.com/618575946635920)にあります。

## バックアップがない状態でWhatsAppのメッセージを復元する

「バックアップがない」とは、たいていクラウドにコピーがないという意味です。ただしAndroidでは端末内にコピーが残っていることが多く、メッセージが別の場所に残っている可能性もあります。

### Androidに残る過去数日分のローカルコピー

WhatsAppのAndroid版は毎日、データベースのコピーを端末のメモリに保存します。ファイルマネージャーで次の場所を開いてください:

```text
Android/media/com.whatsapp/WhatsApp/Databases/
```

ファイル `msgstore.db.crypt14` または `msgstore.db.crypt15` が最新のコピーです。名前に日付が入ったファイル、例えば `msgstore-yyyy-mm-dd` のようなものは、それより前の日のコピーです。これがGoogleのバックアップとの大きな違いです。Googleは最新のバックアップしか保持しませんが、こちらは複数の日のコピーが残ります。

使い方は次のとおりです:

1. **フォルダ `WhatsApp` をまるごとコンピューターにコピーしてください。** これが安全策になります。
2. 削除より前の日付のファイルを選んでください。
3. **64桁の鍵**があれば、端末には触れずにコンピューターで開けます。方法は後述します。
4. 鍵がなければ、アプリからの復元が残っています。選んだファイルを `msgstore.db.crypt14` のように、拡張子はそのままで、メインのファイルと同じ名前に変えてください。その後、端末からGoogleアカウントを外し、WhatsAppを再インストールし、フォルダを元の場所に戻して「**復元**」を探してください。

手順4は試してみる価値がありますが、確実ではありません。長年知られている方法ではあるものの、WhatsAppの現在のガイドにはクラウドのバックアップしか書かれておらず、私たちは実際の端末で試したわけではありません。一部のガイドにあるように、これを成功させるためにGoogleのバックアップを削除しないでください。唯一の有効なコピーを失うおそれがあります。

### iPhoneでiCloudのバックアップがない場合

iPhoneには、日次コピーを見ることのできるフォルダがありません。残る方法は3つです。FinderやiTunesでコンピューターに取った端末のバックアップ、まだ復元していない古いiPhone、または相手のチャットです。

### 古い端末、コンピューター、相手

- **古い端末**: WhatsAppがまだインストールされているなら、更新も復元もしないでください。まずチャットを見てください。
- **WhatsApp Web と デスクトップ版**: バックアップを取らず、復元もできません。削除はオンラインのリンク済みデバイスにも反映されます。電源が切れていたコンピューターには、メッセージが残っているかもしれません。接続する前に、ネットワークを切った状態で起動して確認してください。
- **相手**: あなたが「自分だけ削除」を選んだのであれば、相手のチャットは何も変わっていません。メッセージを転送してもらうか、チャットを書き出してもらってください。いちばん簡単な方法ですが、ほとんどの人が思いつきません。

## 相手が削除したWhatsAppのメッセージを読む方法

相手が「全員に対して削除」を選ぶと、メッセージの代わりに「このメッセージは削除されました」と表示されます。これは送信から**2日以内**に可能です。Androidでは現実的な方法が一つあります。テキストが通知としてすでに届いていることがあるからです。

### Androidの通知履歴

1. 「**設定**」、「**通知**」、「**通知履歴**」を開いてください。Samsungでは通常「**詳細設定**」の中にあります。
2. 「**通知履歴を使用**」をオンにしてください。
3. そこからは、最近無視した通知と過去24時間の通知を確認できます。

限界はコツよりも重要です:

- メッセージが届く**前に**オンになっている必要があります。後からオンにすると、履歴は空です。
- チャットを開いていた場合や、通知なしでミュートされていた場合は、読めるものがありません。
- 残るのは短いテキストだけです。写真、動画、ボイスメッセージは含まれません。
- 一部の端末にはこの項目がありません。

### iPhoneで削除されたメッセージを読む

iPhoneには同等の履歴がありません。残る方法は3つです:

- 通知センターにまだ残っている通知の**プレビュー**。
- メッセージを引用した**返信**。
- 届いた後、削除される前に取られた**バックアップ**。ただし復元すると、その後に届いたものはすべて失われます。

後からインストールしたアプリは4つ目の方法にはなりません。iPhoneでは、WhatsAppのデータは他のアプリから遮断されています。

### 引用された返信

削除前に誰かがそのメッセージに返信していた場合、引用の枠に元のテキストが残っていることがあります。チャットをスクロールして返信を見てください。これはiPhoneでも、グループでも、「消えるメッセージ」でも有効です。

### 消えるメッセージは復元できる？

ほぼ無理です。「消えるメッセージ」は、全員に対して24時間、7日、または90日で消えます。期限が切れる前に作られたバックアップには含まれていますが、復元するとWhatsAppがそれを削除します。通知、引用、または転送された先のチャットに残っている可能性はあります。

## WhatsAppを誤ってアンインストールした場合の戻し方

アプリをアンインストールしてもアカウントは消えません。公式ストアからWhatsAppを再インストールし、**同じ電話番号**を認証して、提案されたら「**復元**」をタップしてください。最後のバックアップまでのチャットが戻ります。

バックアップがなかった場合、グループと連絡先は戻りますが、会話は戻りません。あきらめる前に、Androidの端末にローカルコピーのフォルダが残っていないか、チャットの入った古い端末がないか確認してください。

では、設定の「**アカウントを削除**」を使った場合はどうでしょうか。それは別の操作です。アイコンだけでなく、プロフィールとバックアップも削除されます。

## WhatsAppで削除された写真、動画、ボイスメッセージ

ファイルはメッセージとは別に存在します。チャットが消えても、写真は端末に残っていることがあります。

1. **Android**: ファイルマネージャーで `Android/media/com.whatsapp/WhatsApp/Media` を開いてください。画像、動画、ドキュメント、ボイスメッセージのフォルダがあります。ファイルは暗号化されていません。
2. **ギャラリー**: WhatsAppのアルバムと、ギャラリーのゴミ箱を探してください。
3. **iPhone**: 「写真」アプリを確認してください。保存設定がオンだった場合、「全員に対して削除」の後もファイルが残っていることがあります。
4. **バックアップ**: 復元によりメディアファイルも戻ります。動画は「**動画を含める**」をオンにしていた場合のみ戻ります。

「自分だけ削除」で自分のチャットから写真を消しても、相手はまだそれを持っています。

## コンピューターでWhatsAppのバックアップを開く

ここからはフォレンジックの話になります。アプリを再インストールせずにコピーを読み、端末に触る前にメッセージが本当にあるか確認し、依頼を受けた案件で作業するためのものです。

これは**自分の端末**か、所有者から書面で依頼を受けた場合だけにしてください。パートナーや家族を含め、他人のチャットを開くことは犯罪になりえます。日本の不正アクセス禁止法が罰するのは、他人のIDやパスワードを使い、ネットワーク経由でサービスに入る行為です。手元の端末を見ただけでも、プライバシーの侵害として責任を問われることがあります。

Androidで重要なファイル:

| ファイル | 中身 | ルート化が必要か |
| --- | --- | --- |
| `msgstore.db.crypt15` | 64桁の鍵で暗号化されたバックアップ | いいえ |
| `msgstore.db.crypt14` | アプリが保持する鍵で暗号化されたバックアップ | コピーだけならいいえ、鍵の取り出しにははい |
| `/data/data/com.whatsapp/databases/msgstore.db` | 稼働中のデータベース、平文 | はい |
| `/data/data/com.whatsapp/files/encrypted_backup.key` | crypt15ファイルの鍵 | はい |

ルート化は端末を完全に制御する権限です。ルート化するとデータが消えることがあるため、保存したいメッセージが入った端末では最初にやることではありません。

### adbでファイルをコピーする

`adb` は、コンピューターからAndroidと通信するためのGoogleのツールです。開発者向けオプションで**USBデバッグ**をオンにし、ケーブルを接続して、画面に出る確認を許可してください。

```bash
# 端末が接続され、許可されているか確認
adb devices
# ローカルコピーを日付とサイズ付きで一覧表示
adb shell ls -l /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/
# フォルダをコンピューターにコピーし、日付は保持
adb pull -a /sdcard/Android/media/com.whatsapp/WhatsApp/Databases/ evidence/
# 各ファイルのハッシュ値を計算し、変わっていないことを示す
find evidence -type f -exec sha256sum {} + > evidence.sha256
```

日付を確認してください。必要なのは、削除**より前**の中で最新のコピーです。`adb devices` が `unauthorized` と表示した場合は、端末のロックを解除して、コンピューターを許可してください。WhatsApp Businessを使っている場合、パッケージ名は `com.whatsapp.w4b` で、パスが変わります。

### 64桁の鍵でcrypt15ファイルを復号する

`crypt15` は、エンドツーエンドで暗号化されたバックアップの形式です。端末に保存されたものも含みます。64桁の鍵は保護を有効にしたときに表示されます。**パスワード**を選んでいると、ファイルは開けません。パスワードはWhatsAppのサーバーから鍵を取り出すためだけに使われます。

ツールは [wa-crypt-tools](https://github.com/ElDavoo/wa-crypt-tools) で、無料でPythonで書かれています:

```bash
# 隔離された環境を作り、ツールをインストール
python3 -m venv venv
source venv/bin/activate
pip install wa-crypt-tools
# WhatsAppのバージョンと電話番号の下2桁を表示
wainfo msgstore.db.crypt15
# 復号: KEY_64_DIGITS の部分に、スペースなしで鍵を入力
wadecrypt KEY_64_DIGITS msgstore.db.crypt15 msgstore.db
```

テスト用の鍵で暗号化した、架空のデータベースで試しました。正しい鍵を使うと:

```text
keyfactory.py:46 	: [I] The keyfile could not be opened.
key15.py:54 	: [I] Crypt15 / Raw key loaded
wadecrypt.py:271 	: [I] Done
```

最初の行はエラーではありません。プログラムは同名のファイルを探し、見つからないためにその数字を使います。得られたデータベースは元のものと同一でした。誤った鍵では:

```text
db15.py:155 	: [E] Authentication tag mismatch: MAC check failed.
    This probably means your backup is corrupted.
wadecrypt.py:261 	: [E] I can't recognize decrypted data. Decryption not successful.
    The key probably does not match with the encrypted file.
```

「corrupted」という表示を信じないでください。私たちの試験では、ファイルは正常で、鍵が違っていただけです。まず数字を確認してください。

`crypt14` ファイルの場合も、コマンドは同じですが、数字の代わりに、アプリのプライベートフォルダから取り出した `key` ファイルを使います。そのためルート化が必要です。鍵がなければ何も復号できず、逆のことを言う人は別のものを売ろうとしているのです。

### msgstore.dbのメッセージを読む

`msgstore.db` はSQLiteデータベースです。1つのファイルに格納されたデータベースで、テキストのコマンドで問い合わせます。メッセージはテーブル `message` にあります。

```bash
# 時刻順のメッセージ、日付はUTCで読めるように表示
sqlite3 -header -column msgstore.db "SELECT _id, datetime(timestamp/1000, 'unixepoch') AS sent_at, from_me, message_type, text_data FROM message ORDER BY timestamp;"
# すべてのチャットから単語を検索
sqlite3 -header -column msgstore.db "SELECT _id, text_data FROM message WHERE text_data LIKE '%invoice%';"
```

`from_me` は、メッセージが自分のものなら1になります。`message_type` はタイプを示します: 0はテキスト、1は画像、2は音声、3は動画、**15は削除されたメッセージ**です。私たちの試験では、タイプ15の行が時刻と送信者とともに存在していましたが、テキストはありませんでした:

```text
8    2027-01-01 08:08:00  0        0             See you later
9    2027-01-01 08:09:00  0        15
```

## 削除されたメッセージがデータベースに残るもの

SQLiteの行を削除しても、バイトが必ず消えるわけではありません。アプリの設定や経過時間によって変わります。**コピーの上で**探すべき痕跡が4つあります。

### 返信で引用されたテキスト

テーブル `message_quoted` には、誰かが返信した元のメッセージのテキストが保存されています。この検索では、もう存在しないメッセージへの引用が表示されます:

```bash
# 元のメッセージが消えた引用
sqlite3 -header -column msgstore.db "SELECT q.message_row_id AS reply_id, q.text_data AS quoted_text FROM message_quoted q LEFT JOIN message m ON m.key_id = q.key_id WHERE m._id IS NULL;"
```

```text
reply_id  quoted_text
--------  ---------------------
5         The gate code is 0000
```

メッセージ4は削除されていましたが、返信5がそれを示しています。これは最も長く残る痕跡です。生きているメッセージに属しているからです。

### 欠番

各メッセージには連番が振られています。飛びがあれば、行が削除されたことを示します。テキストが残っていなくても同じです:

```bash
# メッセージテーブルで欠けている番号の範囲
sqlite3 -header -column msgstore.db "SELECT prev + 1 AS first_missing, _id - 1 AS last_missing FROM (SELECT _id, LAG(_id) OVER (ORDER BY _id) AS prev FROM message) WHERE _id - prev > 1;"
```

欠番からわかるのは**何か**が消されたことだけで、何が、誰によってかはわかりません。期限切れの「消えるメッセージ」でも欠番が生じることがあります。iPhoneでも同じ考え方が、`ChatStorage.sqlite` の中にあるテーブル `ZWAMESSAGE` の列 `Z_PK` に当てはまります。

### WALファイル

生きているデータベースの横には `msgstore.db-wal` があります。これは、SQLiteが変更をメインファイルに統合する前に書き込むログです。統合されるまでは、すでに削除されたメッセージが含まれていることがあります。Belkasoft（フォレンジックツールを開発している会社）が公開した試験では、Androidではまさにこのログから削除済みメッセージの大部分が復元されました。iPhoneでは1件も戻りませんでした。

```bash
# データベースを開かずにログ内の読めるテキストを検索
strings -n 8 msgstore.db-wal | less
```

順序に注意してください。`msgstore.db` と `msgstore.db-wal` を一緒にコピーし、データベースを開く**前に**ログを読んでください。私たちの試験では、`sqlite3` で単に読み取っただけでWALファイルが消え、そのメッセージも一緒に消えました。WALはアプリのプライベートフォルダにあるため、ルート化が必要です。

### 空き領域

削除された行は、他のデータで上書きされるまで、ファイルの空き領域に残ることがあります。同じメッセージを3通りの方法で削除し、`strings` でテキストを検索しました:

| 削除の方法 | ファイルにテキストが残っているか |
| --- | --- |
| `DELETE` で `secure_delete` がオフ | はい |
| `DELETE` で `secure_delete` がオン | いいえ |
| `DELETE` のあとに `VACUUM` | いいえ |

`secure_delete` はゼロで上書きするオプション、`VACUUM` はファイルを作り直します。この試験はSQLite全般についてのものであり、お使いの端末でWhatsAppがどう設定されているかを示すものではありません。暗号化されたバックアップはデータベースのスナップショットです。開いて検索してください。ただし空き領域に奇跡を期待しないでください。

## 攻撃者が削除されたチャットを読む方法

自分を守るためのコピーそのものが狙われます。チャットを削除しても、バックアップを放置していれば、見える部分しか消していません。

![ロック解除された端末から削除済みチャットまで](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDU2MCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvmlLvmkoPogIUgfCDmkLrluK8gfCDjgrPjg7Pjg5Tjg6Xjg7zjgr/jg7wmcXVvdDssICZxdW90OzEgJmd0OyAyIHwg6Ieq5YiG44Gu44Kz44Oz44OU44Ol44O844K/44O844GuVVNC44OH44OQ44OD44Kw44KS6Kix5Y+vJnF1b3Q7LCAmcXVvdDshIDIgJmd0OyAxIHwg5pWw5pel5YmN44Gu44OQ44OD44Kv44Ki44OD44OX44KS44Kz44OU44O8JnF1b3Q7LCAmcXVvdDsxICZndDsgMiB8IOWGmeecn+OBruS4reOBi+OCiemNteOBruOCueOCr+ODquODvOODs+OCt+ODp+ODg+ODiOOCkuaOouOBmSZxdW90OywgJnF1b3Q7ISAyICZndDsgMSB8IDY05qGB44Gu6Y2144KS5Y+W5b6XJnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAzIHwg5YmK6Zmk5YmN44Gu44Kz44OU44O844KS5b6p5Y+3JnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjU2MCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjU0OCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI1NDgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSIzMS4xMzUxIiB5PSIxMTQiIHdpZHRoPSIzMTkuMDYzIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4g6Ieq5YiG44Gu44Kz44Oz44OU44Ol44O844K/44O844GuVVNC44OHPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjE1OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+44OQ44OD44Kw44KS6Kix5Y+vPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTg2IiB4Mj0iMjc2IiB5Mj0iMTg2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI1MS45MzU5IiB5PSIyMTAiIHdpZHRoPSIyNzcuNDYyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Mi4g5pWw5pel5YmN44Gu44OQ44OD44Kv44Ki44OD44OX44KS44KzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI1NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+44OU44O8PC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyODIiIHgyPSIxMDUuMzMzIiB5Mj0iMjgyIiBzdHJva2U9IiNmZjAxMDMiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvd1JlZCkiLz4KICA8cmVjdCB4PSI0Mi4zMDU5IiB5PSIzMDYiIHdpZHRoPSIyOTYuNzIyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMyOCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4g5YaZ55yf44Gu5Lit44GL44KJ6Y2144Gu44K544Kv44Oq44O844OzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjM1MSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+44K344On44OD44OI44KS5o6i44GZPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzc4IiB4Mj0iMjc2IiB5Mj0iMzc4IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI5OC45MzAzIiB5PSI0MDIiIHdpZHRoPSIxODMuNDczIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjQyNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+NC4gNjTmoYHjga7pjbXjgpLlj5blvpc8L3RleHQ+CiAgPGxpbmUgeDE9IjI4MCIgeTE9IjQ1MSIgeDI9IjEwNS4zMzMiIHkyPSI0NTEiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjE2MC41MjkiIHk9IjQ3NSIgd2lkdGg9IjIzOC45NDIiIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI0OTciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjUuIOWJiumZpOWJjeOBruOCs+ODlOODvOOCkuW+qeWPtzwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjUyNCIgeDI9IjQ1NC42NjciIHkyPSI1MjQiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93UmVkKSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7mlLvmkoPogIU8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj7mkLrluK88L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7jgrPjg7Pjg5Tjg6Xjg7w8L3RleHQ+CiAgPHRleHQgeD0iNDU4LjY2NyIgeT0iODEuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+44K/44O8PC90ZXh0Pgo8L3N2Zz4K)

試験として承認された範囲で検討すべき経路は次のとおりです:

| 経路 | 必要なもの | 得られるもの |
| --- | --- | --- |
| ローカルコピー | ロック解除された端末と鍵 | 数日前のチャットの状態 |
| 鍵のスクリーンショット | ギャラリーまたは写真のクラウドへのアクセス | 鍵。wa-crypt-toolsは画像からも読み取れます |
| GoogleまたはAppleのアカウント | パスワードと二段階認証 | バックアップ。エンドツーエンドでなければ読みやすい |
| 通知へのアクセス | その権限を持つアプリ | 受信するテキスト。後で削除されても |
| リンク済みデバイス | QRコードまたは承認されたコード | 現在のチャット、新しいメッセージ |

通知へのアクセスが最も見落とされがちです。その権限を得たアプリは、WhatsAppだけでなく、メールやコードを含むすべての新しい通知をシステムから受け取ります。一部のスパイウェアはこの方法で動作し、暗号化を破る必要がありません。いま誰かがあなたのアカウントに入り込んでいると思うなら、[WhatsAppがハッキングされた場合](/ja/articles/whatsapp-hijacked/)のガイドに従ってください。

### 気づく方法

- **リンク済みデバイス**: WhatsAppでリストを開き、心当たりのないものは接続を解除してください。
- **通知へのアクセス**: Androidの設定でその権限を持つアプリを探し、必要のないアプリからは権限を外してください。
- **USBデバッグ**: オンになっていて使っていないなら、承認を取り消してオフにしてください。

```bash
# 通知を読むアプリ
adb shell settings get secure enabled_notification_listeners
# 自分でインストールしたアプリと、その入手元ストア
adb shell pm list packages -3 -i
```

最初の結果では、時計、車、ランチャーといった名前がわかるはずです。知らない名前は調べてください。2番目の結果では、提供元がストア以外のアプリに注目してください。

## 削除されたWhatsAppのメッセージを復元するアプリ：避けるべきもの

削除**後**にインストールしたアプリは、通常の端末でWhatsAppの個人データを読むことはできません。Androidではアプリ同士が分離されているからです。世の中で見かけるものがどんなことをしているかは次のとおりです:

- **通知を保存するアプリ**: インストール後のメッセージにしか機能せず、すべての通知を読みます。Androidの通知履歴は、チャットを見知らぬ人に渡すことなく、ほぼ同じことができます。
- **有料のコンピューター用プログラム**: 多くはプレビューだけを見せ、残りを見るには料金を請求します。支払う前に、削除したと分かっている**自分の**メッセージが表示されるかを確かめてください。
- **改造版のWhatsApp**: メッセージが消えないと約束しますが、アカウントとチャットを見知らぬ相手に預けることになります。
- **電話番号だけを求めるサービス**: 詐欺です。2026年、ESETはCallPhantomを報告しました。Playストアの28のアプリで、730万件以上のダウンロードがありました。任意の番号の通話履歴、SMS、WhatsApp通話を見せると約束していましたが、データは作り物で、支払い後に表示されるだけでした。

ルールは簡単です。認証コード、64桁の鍵、またはGoogleアカウントへのアクセスを求める人は、メッセージを復元しているのではありません。あなたから奪っているのです。

もう支払いましたか？ Playストアで定期購読を解約し、返金を依頼してください。ストア外でカードを渡した場合は銀行に連絡してください。その後、アプリの権限を取り消してアンインストールしてください。

### 削除されたWhatsAppのメッセージは無料で復元できますか？

はい、有効な方法はすべて無料です。バックアップの復元、通知履歴、ローカルコピー、相手のチャットです。コンピューターでバックアップを開くツールも無料です。

有料のプログラムに秘密の入り口はありません。同じコピーを読むだけで、コピーがなければ何も見つけられません。無料でスキャンすると言い、結果を見るのに料金を求める人は疑ってください。

## チャットを失わず、安全に保つ方法

1. **自動バックアップをオンにしてください**（毎日または毎週）。時々日付を確認してください。
2. **エンドツーエンド暗号化のバックアップをオンにしてください**。「**設定**」、「**チャット**」、「**チャットのバックアップ**」で設定します。端末内のコピーにも適用されます。
3. **64桁の鍵を選んでください**。コンピューターでコピーを開きたい場合に必要です。[パスワードマネージャー](/ja/articles/password-manager/)に保管し、スクリーンショットには残さないでください。
4. **iPhoneでは**、暗号化されたバックアップをオンにしたら、iCloudの全体バックアップからWhatsAppをオフにしてください。全体バックアップにはWhatsAppの保護がかかっていないからです。
5. **通知履歴をオン**にしてください。ただし、ロックを解除した人がそれを読めることを受け入れられる場合に限ります。
6. **大切なチャットを書き出してください**: 仕事、契約、証拠になるものです。端末を替えてもファイルは残ります。
7. **本当に削除するには**、チャットを削除してから新しいバックアップを取り、数日分のローカルコピーも忘れずに消してください。相手は自分のコピーを持ったままです。

## よくある質問

### WhatsAppで削除したメッセージは、いつでも復元できますか？

いいえ。削除前に作られたコピーが必要です。WhatsAppは、あなたの代わりに削除されたメッセージを復元できないと明言しており、新しいバックアップは古いものを置き換えます。

### WhatsAppにはごみ箱がありますか？

いいえ、メッセージにはありません。「自分だけ削除」のあとに5秒間の「取り消し」があるだけです。一部のガイドで挙げられるごみ箱はギャラリーのもので、写真と動画のためのものです。

### ずっと前に削除したメッセージも復元できますか？

当時のコピーがあるときだけです。古い端末、コンピューターのバックアップ、または書き出したチャットのファイルです。Googleは最新のバックアップしか保持しないため、自動バックアップを何か月も続けていると、役に立つものはすでに置き換わっています。

### 別の端末から削除したメッセージを復元できますか？

新しい端末なら、バックアップと同じ電話番号とアカウントを使っていれば可能です。他人の端末からは無理です。本人の同意と認証情報が必要で、電話番号だけでは何も得られません。

## 出典
