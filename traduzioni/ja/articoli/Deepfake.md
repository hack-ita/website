---
title: ディープフェイクとは？事例と見分け方、犯罪になるケース
description: ディープフェイクの意味と実際の事例、本物と偽物の見分け方、犯罪になる場合、被害を受けたときの対処と、怪しいファイルの確認方法を具体的に解説します。
image: /deepfake.webp
draft: false
date: 2027-01-01
categories:
  - guides-resources
subcategories:
  - concetti
tags:
  - deepfake
  - social engineering
  - vishing
  - intelligenza artificiale
  - truffe online
slug: deepfake
keyword: ディープフェイク
ai_label: translated
---
ディープフェイクとは、AIで作られた、または加工された画像・動画・音声のことです。実在する人物が言ったり、したりしていないことを、そうしているように見せかけます。**通話に少しでも疑問があれば、いったん切って、以前から知っている番号にかけ直してください。** 自分が被害に遭った場合は、削除を頼む前に証拠を保存し、それから通報してください。日本では、警察の相談窓口（#9110）に連絡できます。

## ディープフェイクとは何ですか？

「ディープフェイク」は、多層のニューラルネットワークを使う機械学習（deep learning）と、偽物を意味するfakeを組み合わせた言葉です。日本語では「AIで生成された偽物」と言い換えられます。2017年に広まり、名称は、有名な女優の顔をはめ込んだ動画を投稿していたRedditユーザーの名前に由来します。

ディープフェイクは、合成コンテンツの一種と考えられます。AIで作られた画像がすべてディープフェイクになるわけではありません。人物、場所、出来事を模倣して、人々が本物だと信じてしまうものになったときに、ディープフェイクになります。単なる偽物は、本物の写真に間違ったキャプションを付けただけのこともあります。ディープフェイクでは、コンテンツそのものが作り物です。さらに、AIのハルシネーションとも違います。ハルシネーションではモデルが自分で間違えますが、ディープフェイクでは、誰かが何を見せるかを選んでいます。

| 種類 | 何が変わるか | どこで見かけるか |
| --- | --- | --- |
| 顔の入れ替え | ある人の顔を別の人の体に重ねる | 偽の動画、ビデオ通話 |
| 表情の操作 | 口元、表情、頭の動きを別の俳優に合わせる | 政治家やジャーナリストの偽の発言 |
| テキストからの音声 | 書かれた文章を、模倣した声で読み上げる | 音声メッセージ、詐欺の広告 |
| 声の変換 | 話している人の声を別の声に変える | 電話 |
| 架空の人物 | 実在しない人物の顔 | 偽のプロフィール、偽のコンサルタント |

### ディープフェイクの基になる技術

基本となるのは深層ニューラルネットワークです。よく見かける構成は次の3つです。

- **オートエンコーダー**：ネットワークの一方は、顔をわずかなデータ（表情、光、視線）に要約し、もう一方は別の人物の特徴でそれを再構成します。顔の入れ替えに使われる古典的な方法です。
- **GAN（敵対的生成ネットワーク）**：一方のネットワークが偽物を作り、もう一方がそれを見破ろうとします。誤りを重ねるたびに、作る側の精度が上がります。
- **拡散モデル**：ノイズから出発し、段階を踏んで画像に変えていきます。文章による説明に沿って作られることが多いです。

必要な素材はどれくらいでしょうか。ドイツの連邦情報セキュリティ庁（BSI）は、自身の当時の長官を題材にした動画で示しました。公開されている映像から取った、音質が中程度の音声が約10分あれば、声をまねるには十分だったそうです。人前で話すことが多い人は、詐欺師に必要な素材をすでにネット上に公開しています。

## ディープフェイクの事例：実際のケース

| ケース | 何が起きたか | 結末 |
| --- | --- | --- |
| 香港、2024年1月 | 従業員が、英国拠点の偽の財務責任者（CFO）とのビデオ会議に参加する | 5つの口座に送金し、約2億香港ドルを失う |
| 香港、2024年5月 | WhatsAppで接触があり、その後「上司」とほぼ30分のビデオ通話をする | ほぼ400万香港ドルの送金を要求 |
| 香港、2023年8月 | 盗まれた身元を使ってオンライン融資を申し込むため、顔を入れ替える | 9人の逮捕 |
| 米国、2025年4月から | 高官をまねたAI音声メッセージ | FBIによる公開警告 |
| イタリア、2026年8月 | ジャーナリストのEnrico Mentanaの風刺的なディープフェイクがテレビで放送される | イタリアの個人情報保護当局（Garante della privacy）による警告 |

最初のケースには、ほとんど語られない細部があります。警察によると、**ビデオ会議の映像は事前に録画されたものでした**。偽の財務責任者は誰の質問にも答えず、指示を出し、適当な理由で会議を抜けたそうです。その後のやり取りはチャットで行われました。予想外の質問が一つあれば、すべてが崩れていたはずです。

### イタリア首相ジョルジャ・メローニのディープフェイク

2024年、イタリアのサッサリの裁判所で、ジョルジャ・メローニの顔を使ったポルノの偽動画の件が争われました。検察側によると、父と息子が2020年にそれを公開していました。メローニ氏がまだ首相になる前のことです。彼女は10万ユーロの損害賠償を求めました。容疑者は、動画のアップロードに使われたスマートフォンをたどって特定されました。匿名のプロフィールだけでは、身元を隠しきれないということです。

### 風刺であれば常に許されますか？

いいえ。Mentanaの件では、Garanteが、風刺であってもディープフェイクは人の尊厳を守り、適法性、公正さ、プライバシーの透明性に関するルールを守る必要があると述べています。

## ディープフェイクかどうか、どうやって判断できますか？

まずは画素ではなく、文脈から見てください。最初に投稿したのは誰でしょうか。完全な版はありますか。確認できる情報源で報じられていますか。お金、認証コード、沈黙を求められていませんか。完璧な偽物でも、無理な要求があれば詐欺です。

### 動画や写真で見るポイント

- **顔の輪郭**：線が途切れる、肌の色や質感が変わる、数フレームだけ眉毛が二重に見える。
- **歯と目**：輪郭がぼやけ、はっきりしない。
- **横顔**：頭が大きく動くと、顔がぼやけたり、ゆがんだりする。
- **光と影**：部屋と合わない、メガネや宝飾品が不自然。
- **唇**：声より遅れたり、先に動いたりする。

動画は全画面表示にして、スロー再生で確認してください。チャットで転送されたような、強く圧縮されたファイルは、本物の動画にも似た乱れを生じさせます。ひとつの兆候だけでは証拠になりません。

### 複製された声の見分け方

ヘッドホンで聴いてください。金属的な音、抑揚のない話し方、外国語の単語や名前の誤った発音、不自然な雑音、どの返答の前にも長い間があるかどうか。**何を言っているか**にも注意してください。声は本人に似ていても、その人が使わない言葉を選んでいるなら、音声の乱れよりも重大な手がかりになります。

### リアルタイムのディープフェイク：ビデオ通話中に見抜く

リアルタイムのディープフェイクは、こちらに届く前に修正できないため、ミスが残ります。次のように試してください。

1. 頭をゆっくり横に向けてもらい、左右両方を確認してください。
2. 手やものを顔の前で動かしてもらってください。
3. 本人しか知らない最近の出来事について質問してください。
4. それでも疑わしいなら、いったん切り、電話帳の番号にかけ直してください。

最初の3つは見抜く可能性を高めますが、確実ではありません。4つ目は、相手が操作できない別の経路で確かめるものであり、これが決め手になります。

リアルタイムのディープフェイクによって起こりがちな結果は次のとおりです。被害者は、本人の姿を「見た」ので確認したと思い込み、送金したり、アクセス権を渡したりしてしまいます。

## ディープフェイクの被害に遭ったら、まずやること

1. **証拠を保存する。** ページの完全なURL、プロフィール名、日時、画面全体のスクリーンショット、可能なら元のファイル。削除の前に行ってください。
2. **脅されても支払いや交渉はしない。** メッセージ、番号、指定された口座を保存してください。
3. **プラットフォームに通報する。** 「同意のない性的画像」または「なりすまし」を選びます。友人や家族には、「注意を促すため」であっても拡散せず、通報してくれるよう頼んでください。
4. **Googleに検索結果の削除を依頼する。** 偽の性的コンテンツ用のフォームがあります。本人と特定できること、コンテンツが偽であること、同意なく拡散されたことが必要です。正確なURLが必要です。Googleは検索結果から削除しますが、掲載しているサイトからは削除しません。それはサイトの運営者に別途連絡してください。
5. **警察に相談する。** お住まいの都道府県警察のサイバー犯罪相談窓口、または#9110に、証拠を持って相談してください。
6. **サイトの運営者に削除を求める。** 方法がわからない、または返信がない場合は、法務局が手続きを説明し、場合によっては削除を代わりに求めてくれることもあります。

振り込みをしたばかりなら、まず銀行に電話してください。一分一秒が重要です。アカウントも乗っ取られた場合は、次のガイドを参考にしてください：[ハッキングされたInstagramアカウント](/ja/articles/instagram-account-hijacked/)、[ハッキングされたWhatsAppアカウント](/ja/articles/whatsapp-hijacked/)。

### 被害者が未成年の場合

素材をダウンロードしたり転送したりしないでください。学校に見せるためでも同様です。アカウントやURLを控えて、すべて警察に持っていってください。未成年に関する性的な素材は、捜査にあたる人だけが扱うべきものです。保護者も、法務局に相談できます。

### 証拠を確実に残す方法

元のファイルをコピーしてください。チャットで転送された版ではありません。そしてすぐにハッシュ値を計算します。ハッシュ値は、1ビットでも変われば全く違う値になるコードです。

```bash
# ファイルのハッシュ値を計算し、証拠と一緒に保存する
sha256sum suspect.mp4 | tee suspect.sha256
# あとで、ファイルが変更されていないことを確認する
sha256sum -c suspect.sha256
```

誰がファイルを入手したか、どこから、いつかを書き留めてください。作業は必ずコピーで行ってください。

## ディープフェイクの法律：いつ犯罪になるのか

使い方によります。日本では、詐欺、恐喝、人の評判を傷つける目的で使われた場合に、捜査の対象になることがあります。判断するのは警察です。相談は#9110でも受け付けています。

## ディープフェイクアプリとサイト：何が合法か

ディープフェイクの生成ツールそのものは違法ではありません。吹き替え、特殊効果、企業のアバター、歴史の再現にも同じ技術が使われています。プロの現場で増えているのは、動画を別の言語に翻訳する用途です。本人の同意を得て、その人の声と唇の動きを新しい言語に合わせます。確認すべきポイントは3つです。本人の同意、目的、分かりやすい表示です。

ここでは、アプリの一覧や、実在する人物を模倣する手順は紹介しません。顔や声を扱う仕事なら、どこで、どのくらいの期間、どんな目的で使うかを書いた同意書を取ってください。また、アップロードしたファイルがサービス側でどう扱われるかも読んでください。顔や声は、パスワードのように変更できるものではありません。

### Telegramのディープフェイク：ボット、グループ、リスク

写真から裸の画像を作ると謳うボットがあります。遊びではありません。そうした画像を広めた人は違法行為をしており、裁判にかけられる可能性があります。試す人は、他人の写真、自分のアカウント、場合によっては支払いを見知らぬ相手に渡すことになります。

画像がグループで見つかった場合は、メッセージのリンク、グループ名、投稿者の名前を保存してください。アプリの通報機能を使い、それらをすべて持って警察に相談してください。削除を有料で請け負うという相手と交渉しないでください。

## 詐欺師が音声と動画を使う手口

偽物は攻撃そのものではなく、話を信じさせるための部品です。まず情報を集め、連絡を取り、音声や動画を使い、最後に緊急の要求をします。顔を付けたフィッシングと言えます。

### ビデオ通話の偽の上司

これは、CEO詐欺の進化版です。以下は、警察が伝えた香港のケースの流れです。

![動画で偽の上司をよそおう詐欺](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDYwOCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDvoqZDmrLrluKsgfCDlvpPmpa3lk6EgfCDpioDooYwmcXVvdDssICZxdW90OyEgMSAmZ3Q7IDIgfCDlgb3jga7pg6jplbfjgYvjgonjga7jg6Hjg7zjg6vvvJrmpbXnp5jjga7miYvntprjgY0mcXVvdDssICZxdW90OzIgJmd0OyAxIHwg44OT44OH44Kq5Lya6K2w44Gr5Y+C5Yqg44GZ44KLJnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAyIHwg6Yyy55S75riI44G/44Gu5YuV55S744GM5pSv5omV44GE44KS5oyH56S6JnF1b3Q7LCAmcXVvdDshIDEgJmd0OyAyIHwg6YGp5b2T44Gq55CG55Sx44Gn5Lya6K2w44KS5oqc44GR44CB44OB44Oj44OD44OI44Gn57aa44GR44KLJnF1b3Q7LCAmcXVvdDsyICZndDsgMyB8IDXjgaTjga7lj6Pluqfjgbjjga7pgIHph5HjgpLmib/oqo3jgZnjgosmcXVvdDssICZxdW90OyEgMyAmZ3Q7IDEgfCDos4fph5HjgYzlhbHniq/ogIXjga7lj6PluqfjgavlsYrjgY8mcXVvdDtdXSI+CiAgPGRlZnM+CiAgICA8bWFya2VyIGlkPSJhcnJvdyIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmZmZmZiIvPgogICAgPC9tYXJrZXI+CiAgICA8bWFya2VyIGlkPSJhcnJvd1JlZCIgdmlld0JveD0iMCAwIDEwIDEwIiByZWZYPSI5IiByZWZZPSI1IiBtYXJrZXJXaWR0aD0iOCIgbWFya2VySGVpZ2h0PSI4IiBvcmllbnQ9ImF1dG8tc3RhcnQtcmV2ZXJzZSI+CiAgICAgIDxwYXRoIGQ9Ik0wLDAgTDEwLDUgTDAsMTAgeiIgZmlsbD0iI2ZmMDEwMyIvPgogICAgPC9tYXJrZXI+CiAgPC9kZWZzPgogIDxyZWN0IHdpZHRoPSI1NjAiIGhlaWdodD0iNjA4IiBmaWxsPSIjNmIwMDAxIi8+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI3NSIgeDI9IjEwMS4zMzMiIHkyPSI1OTYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iMjgwIiB5MT0iNzUiIHgyPSIyODAiIHkyPSI1OTYiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9Ijc1IiB4Mj0iNDU4LjY2NyIgeTI9IjU5NiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxyZWN0IHg9IjQyLjMwNTkiIHk9Ijg5IiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMTEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjEuIOWBveOBrumDqOmVt+OBi+OCieOBruODoeODvOODq++8mualteenmDwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIxMzQiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPuOBruaJi+e2muOBjTwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjE2MSIgeDI9IjI3NiIgeTI9IjE2MSIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNzEuMTk1OSIgeT0iMTg1IiB3aWR0aD0iMjM4Ljk0MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyMDciIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjIuIOODk+ODh+OCquS8muitsOOBq+WPguWKoOOBmeOCizwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iMjM0IiB4Mj0iMTA1LjMzMyIgeTI9IjIzNCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iNDIuMzA1OSIgeT0iMjU4IiB3aWR0aD0iMjk2LjcyMiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIyODAiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjMuIOmMsueUu+a4iOOBv+OBruWLleeUu+OBjOaUr+aJleOBhOOCkuaMhzwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzMDMiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPuekujwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjMzMCIgeDI9IjI3NiIgeTI9IjMzMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iNTEuOTM1OSIgeT0iMzU0IiB3aWR0aD0iMjc3LjQ2MiIgaGVpZ2h0PSI1OCIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzNzYiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPjQuIOmBqeW9k+OBqueQhueUseOBp+S8muitsOOCkuaKnOOBkeOAgTwvdGV4dD4KICA8dGV4dCB4PSIxOTAuNjY3IiB5PSIzOTkiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZjAxMDMiPuODgeODo+ODg+ODiOOBp+e2muOBkeOCizwvdGV4dD4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9IjQyNiIgeDI9IjI3NiIgeTI9IjQyNiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjE1LjU4IiB5PSI0NTAiIHdpZHRoPSIzMDcuNTA3IiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ3MiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4gNeOBpOOBruWPo+W6p+OBuOOBrumAgemHkeOCkuaJv+iqjeOBmeOCizwvdGV4dD4KICA8bGluZSB4MT0iMjgwIiB5MT0iNDk5IiB4Mj0iNDU0LjY2NyIgeTI9IjQ5OSIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3cpIi8+CiAgPHJlY3QgeD0iMTQxLjI2OSIgeT0iNTIzIiB3aWR0aD0iMjc3LjQ2MiIgaGVpZ2h0PSIzNSIgcng9IjYiIGZpbGw9IiMwMDAwMDAiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU0NSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+Ni4g6LOH6YeR44GM5YWx54qv6ICF44Gu5Y+j5bqn44Gr5bGK44GPPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNTcyIiB4Mj0iMTA1LjMzMyIgeTI9IjU3MiIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjMiIG1hcmtlci1lbmQ9InVybCgjYXJyb3dSZWQpIi8+CiAgPHJlY3QgeD0iMjAiIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmMDEwMyIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMTAxLjMzMyIgeT0iNTYuNSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmMDEwMyI+6KmQ5qy65birPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI1MSIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7lvpPmpa3lk6E8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmYwMTAzIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmYwMTAzIj7pioDooYw8L3RleHQ+Cjwvc3ZnPgo=)

各段階で注意すべき点は、通常と違う連絡手段、従業員への口止め、新しい口座、質問する時間がないこと、動画からチャットへの移行です。全てを止めるチェックは、4番目と5番目のメッセージの間にあります。**別の人が、社内の番号で財務責任者に折り返し電話をかけること**です。

### 電話をかけてくる偽の家族

息子や孫の声で助けを求めてきます。事故、逮捕、電話が壊れた、などです。数秒分の音声さえあれば、あとは相手をパニックに陥らせるだけです。そのまま、偽の弁護士や警察官に電話が代わることも多いです。

1. 相手が食い下がっても、電話を切ってください。
2. いつもの番号で本人にかけ直し、別の親族にも確認してください。
3. 家族で前もって決め、チャットには書いていない**合言葉**を尋ねてください。
4. 受け取りに来た人に、現金や宝飾品を渡さないでください。

発信者番号は何も証明しません。偽装される可能性があるからです。電話による詐欺の手口は、ヴィッシングの解説で説明しています。

### 有名人の顔、偽の恋人、顔認証

- **投資**：政治家やジャーナリストが広告動画で特定のプラットフォームを勧めます。同じ発言が公式チャンネルにあるか確認してください。
- **オンラインの関係**：短いビデオ通話で相手が実在すると「証明」されることがあります。今ではそれだけでは不十分です。
- **遠隔での本人確認**：口座やローンを開くために、詐欺師は顔認証の突破を試みます。偽物をカメラに見せることもあれば、カメラの代わりに映像ストリームへ偽の映像を注入すること（*injection attack*）もあります。
- **ITサポート**：聞き覚えのある声が、パスワードや多要素認証の解除を頼んできます。対応する人は声ではなく、手順に従わなければなりません。

### ディープフェイクが攻撃の効果を高める理由

無意識にやっている確認、つまり顔や声を認識することを狙うからです。権威、感情、緊急性を加え、「メールを信用しない」という警戒もすり抜けてしまいます。偽物が本当の事実と矛盾せず、複数の経路から届き、画質が低い場合は効果が高まります。「回線が遅いから」と荒い動画にすれば、欠点は隠れてしまいます。

## 疑わしいファイルをコマンドラインで確認する

これらの確認でわかるのは、**ファイルがどこから来たか**と、加工されたかどうかだけです。「これはディープフェイクだ」とは言えません。以下の検証は、exiftool 12.76、c2patool 0.29.1、ffmpeg 6.1.1を使い、人物が写っていない、検証用に作成した動画と画像で行いました。

```bash
# DebianやUbuntu、Kaliにexiftoolとffmpegをインストールする
sudo apt install libimage-exiftool-perl ffmpeg
# Rustでc2patoolをインストールする。macOSなら: brew install c2patool
cargo install c2patool
```

### メタデータ：exiftoolの出力

```bash
# すべてのメタデータを、そのグループ名とともに表示する
exiftool -a -G1 -s suspect.mp4
# 日付、ファイルを書き出したプログラム、タイトルだけを表示する
exiftool -a -G1 -s suspect.mp4 | grep -iE "date|encoder|compressor|title"
```

`Encoder`と`CompressorName`を見てください。どのプログラムがファイルを最後に書き出したかがわかります。今回の検証では、ffmpegで出力された動画は次のように表示されました。

```text
[Track1]        CompressorName                  : Lavc60.31.102 libx264
[ItemList]      Encoder                         : Lavf60.16.100
```

「携帯電話で撮ったそのまま」と紹介されている動画に、このような痕跡があるのは不自然です。ただし注意が必要です。通常の編集ソフトや、動画を再圧縮するサイトでも同じ痕跡が残ります。メタデータなしで再エンコードすると、タイトルと作成日時は消え、日付は`0000:00:00 00:00:00`になっていました。

日付は一秒で偽造できます。

```bash
# コピーに、作成日時として架空の日付を書き込む
exiftool -overwrite_original "-CreateDate=2020:01:01 10:00:00" copy.mp4
# 日付を読み直す。今度は本物らしく見える
exiftool -s -CreateDate copy.mp4
```

そのため、メタデータは矛盾を見つけるためのものであり、ファイルが本物であることを証明するものではありません。

### Content Credentials：C2PA署名を確認する

C2PAは、ファイルに署名付きの来歴情報を付けるための規格です。誰が作ったか、どのツールで、どのような変更を加えたかが記録されます。アプリでは**Content Credentials**（コンテンツクレデンシャル）という名称で表示されます。これに対応したカメラや画像生成ツールは出所を宣言できます。署名後にファイルが変わると、検証でそれがわかります。

```bash
# 要約：署名があるかどうか、どんな問題があるかを表示する
c2patool suspect.jpg --info
# 完全なレポート。操作、署名者、検証結果を含む
c2patool suspect.jpg
# 「AIモデルによって作成」という宣言を探す
c2patool suspect.jpg | grep digitalSourceType
```

| 表示される内容 | 意味 |
| --- | --- |
| `trainedAlgorithmicMedia` | ファイルは、AIモデルによって作成されたと宣言している |
| `signingCredential.untrusted` | 署名はあるが、証明書が信頼できるものに含まれていない |
| `assertion.dataHash.mismatch` | 署名後に内容が変更された |
| `Error: No claim found` | 証明情報なし：本物とも偽物とも言えない |

検証から、3つの落とし穴がわかりました。

1. **「Valid」は「信頼できる」と同じではありません。** テスト用の証明書で署名した画像は`Valid`と表示されましたが、エラーとして`signingCredential.untrusted`も出ていました。必ず署名者を確認してください。
2. **署名は簡単に消えます。** ffmpegを通した後、同じ画像は`No claim found`となりました。規格自体もこれを認めており、そのため電子透かしやフィンガープリントでオンライン上から見つけられるように定めています。
3. **署名されている＝本物、ではありません。** 証明情報はファイルの来歴を語るものであり、その場面が実際に起きたことを保証するものではありません。

署名済み画像のビットを1つ変えた場合は、検証が機能しました。ステータスは`Invalid`で、エラーは`assertion.dataHash.mismatch`でした。

公式のリストと証明書を照合するには、一度ダウンロードしてください。次回からは、プログラムがそれを自動的に使います。

```bash
# C2PAツールが信頼する証明書の一覧をダウンロードする
c2patool init trust
# その一覧を使って検証を繰り返す
c2patool suspect.jpg
```

### フレーム、音声、コピーをffmpegで扱う

```bash
# フォルダーを作成し、1秒目から2秒間、毎秒5フレームを抽出する
mkdir -p frames
ffmpeg -ss 1 -t 2 -i suspect.mp4 -vf fps=5 frames/f_%03d.png
# 音声をWAVファイルに取り出し、ヘッドホンで聴けるようにする
ffmpeg -i suspect.mp4 -vn -ac 1 -ar 16000 voice.wav
# スペクトルを描く：時間ごとの周波数のグラフ
ffmpeg -i suspect.mp4 -lavfi showspectrumpic=s=1024x512 spectrum.png
# メタデータを除いた画像だけのハッシュ値
ffmpeg -v error -i suspect.mp4 -map 0:v -f md5 -
```

- **フレーム**では、顔の輪郭、歯、頭が回る瞬間を1枚ずつ確認してください。そのうえで、画像検索でフレームを調べると、元になった動画が見つかることがあります。
- **スペクトル**では、文と文の間の急な切れ目や、完全な無音を探してください。編集された音声の典型です。電話やチャットの音声は高域がカットされているため、同じ種類の別のメッセージと比べてください。
- **画像のハッシュ値**は、二つのファイルが同じ動画かどうかを判断するのに役立ちます。検証では、タイトルだけを変えた場合に`sha256sum`が2つの異なる値を出しましたが、ffmpegの値は変わりませんでした。再圧縮すると、それも変わります。

## ディープフェイク検出ツールはどのくらい信頼できるか

検出ツールが返すのは判定ではなく確率です。米国の標準機関であるNIST（米国国立標準技術研究所）は、公開された研究をまとめています。

| 対象 | 研究で報告された正確さ | 正確さを下げるもの |
| --- | --- | --- |
| 画像 | 2023年の研究で61〜70%。見たことのない生成器を使った場合 | 圧縮とリサイズ |
| 動画 | 62%から99% | 新しい生成器、わざと加えられたノイズ |
| 音声 | 50%から90%超 | 背景の雑音、英語以外の言語 |

検出ツールは両方向に間違えます。新しい偽物を見逃し、本物だけど圧縮された動画を偽物と判定することがあります。さらに、音声に関する研究の大半は英語が対象であるため、日本語の通話の結果は、いっそう慎重に扱う必要があります。

次のように使ってください。異なる2種類のツールを使い、転送されたものではなく元のファイルで検証し、結果は出典、文脈、メタデータと並べて手がかりとして扱います。素性のわからないサイトに、性的な画像や機密の会議の録画をアップロードしないでください。支払いの判断に検出ツールは不要です。必要なのは、折り返しの電話です。

## 書面の許可を得て、従業員をテストする方法

テストは、応対する人を辱めるためではなく、**手順**を確認するためのものです。開始前に、どのペネトレーションテストでも同じく、必要な承認を得てください。

- 会社の承認。日付、電話をかける番号、許される想定、すべてを止められる担当者を明記する。
- **模倣される本人の書面による同意**。実在する人の声や顔を使う場合は、ファイルを消去する予定日も書く。
- 人事、プライバシー、法務との合意。記録と収集されるデータの扱いについて。
- 明確な禁止事項：病気、危険にさらされた親族、解雇、本物の金銭を扱うことは含めない。

ほとんどの場合、誰かを模倣する必要はありません。台本を読む同僚や、中立的な合成音声でも、同じ点を確かめられます。緊急の依頼が来たとき、応対する人は公式の番号にかけ直すかどうか、という点です。

### 一つのシナリオを段階的に試す

1. 一つの手続きだけを選ぶ：銀行口座情報の変更、緊急の送金、またはMFA（多要素認証）のリセット。
2. 台本を書く：誰が電話するか、何を求めるか、異論にどう答えるか、いつ止めるか。
3. 担当者に知らせ、電話をかけ、**本当の**操作の前に止める。
4. テストの後、落ち着いて種明かしをし、正しい確認がどこにあったかを示す。
5. 手順を修正し、数週間後に別の部署で繰り返す。

```text
Caller:   This is the finance office. I need a supplier's bank details changed today.
Expected: I will call you back on the number in the company directory.
Caller:   I'm in a meeting, you can't call me.
Expected: Then the change waits. I am opening a ticket now.
Stop:     End the call if the employee is distressed or is about to act.
```

どのくらいの人がかけ直したか、何人が通報したか、最初の通報までに何分かかったかを測ってください。名前は公表しないでください。次回罰せられるのではないかと恐れる人は黙ってしまいます。メールの部分にはGophishを使えます。

## ディープフェイクから身を守る方法

### 会社で

- **二重承認**：支払い、銀行口座情報の変更、アクセス権のリセットは、二人の承認と、社内名簿の番号への折り返しで行う。メッセージ内に書かれた番号は使わない。
- **上司にも例外を設けない。** 経営陣は、緊急の指示を遅らせたことで誰も罰せられないと、書面で明言すべきです。
- **声に頼らないアクセス制御**：声紋認証の代わりに[パスキー](/ja/articles/passkey/)や物理キーを使う。
- **遠隔での本人確認**：実在の人物であることの確認、仮想カメラやエミュレーターの検出、顔の前でものを動かすなどのランダムな要求。
- **すぐに通報できる窓口**：夜間でも数分で応答する窓口。

ログでは、通話の前後の流れを確認してください。自社に似たドメイン、社外のアカウントからの会議招待、支払いの直前に作られた新しい受取人、見慣れないデバイスからのアクセスの直前のMFAリセットなどです。

### 家庭で

合言葉を決め、公開された動画や音声を見られる人を制限してください。祖父母には、ルールを一つだけ説明してください。電話を切って、かけ直すことです。アカウントには、サイトごとに違うパスワードを使い、[パスワードマネージャー](/ja/articles/password-manager/)を使ってください。

## よくある質問

### ディープフェイクの主な目的は何ですか？

本物ではないコンテンツを本物に見せることです。目的によって意味がまったく変わります。楽しませる、翻訳する、風刺するといった目的もあれば、詐欺、恐喝、世論操作のための目的もあります。

### ディープフェイクが人を操る力を高めるものは何ですか？

技術的な品質より、文脈です。もっともらしい事実、信頼している人物、強い感情、急かされること、短時間での大量の拡散などです。粗悪な偽物でも、自分がすでに思っていることを裏付けるなら、完璧な偽物より人をだましやすくなります。

### ディープフェイクのどんな特徴が効果を高めますか？

顔と声の両方がリアルであることに加え、リアルタイムで応答できることです。偽物が正しいトーンで話し、本当の事実に言及すれば、聞いている人は確認をやめてしまいます。

### 完璧と見なせるディープフェイク動画は存在しますか？

肉眼では見分けられないものもあります。特に短いもの、圧縮されたもの、スマートフォンで見るものはそうです。あらゆる条件で完璧なものは存在しませんが、欠点を当てにしてはいけません。BSIは、目視による見分けがますます難しくなると見込んでいます。

### ディープフェイクはなぜ大きな懸念を呼ぶのですか？

特定の人を狙う詐欺やデジタル性暴力の被害を生み、証拠への信頼を損なうからです。本当に撮影された本人でも、「それはディープフェイクだ」と言い逃れできてしまうのです。

## 出典

- [イタリアの個人情報保護当局（Garante）：リベンジポルノと通報](https://www.garanteprivacy.it/temi/revengeporn)
- [欧州委員会：AI法（AI Act）](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai)
- [FBI IC3：詐欺における生成AI](https://www.ic3.gov/PSA/2024/PSA241203)
