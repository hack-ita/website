---
title: hashcatの使い方：GPUでハッシュを解読する実践ガイド
description: Kali・WindowsでのHashcatの使い方を解説。辞書攻撃・ルール・マスク攻撃を、NTLM、Kerberos、Wi-Fi、ZIP、Officeの例と試行結果、防御策とともに紹介します。
image: /hashcat-gpu-password-cracking-linux-windows.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - post-exploit
tags:
  - bcrypt
  - ntlm
  - hash
slug: hashcat
keyword: hashcat
ai_label: translated
---
Hashcatとは、ハッシュから元のパスワードを取り出すツールです。ハッシュは、パスワードを保存する際に使う元に戻せない指紋のようなものです。Hashcatはそれを逆算するのではなく、候補のパスワードを何百万個も用意して指紋を計算し、入手したハッシュと一致するものを探します。LinuxとWindows、macOSで動き、GPUがあればそれを使い、なければCPUだけでも動きます。許可されたペネトレーションテストでは、データベース、Windows、Wi-Fiから得たハッシュを平文のパスワードに変えるために使います。使う前に、解読対象のハッシュと、rockyouのような単語リストを用意します。

## HashcatのWindowsへのインストールとGPUの確認

Kali、Debian、Ubuntuならパッケージからインストールします。Windowsでは、公式ページからバイナリのアーカイブをダウンロードして展開し、そのフォルダーでコマンドプロンプトを開いて`hashcat.exe`を実行します。macOSでは追加の作業は不要です。

```bash
# Kali、Debian、Ubuntuへのインストール
sudo apt install hashcat
```

GPUで高速に動かすには、お使いのグラフィックスカードに合ったドライバーが必要です。NVIDIAならNVIDIAのドライバーとCUDA Toolkit、AMDならLinuxではROCm、WindowsではAdrenalin EditionとHIP SDK、Intelの場合はCompute Runtimeを使います。CPUだけならIntel CPU RuntimeかPoCLを入れます。ドライバーがないと、Hashcatはプロセッサーだけで動き、ずっと遅くなります。

```bash
# バージョンと認識されたカード
hashcat --version
hashcat -I
```

`hashcat -I`を実行すると、Hashcatが認識しているデバイスが一覧表示されます。ここにご自分のGPUが出ていれば準備完了です。`No devices found`と表示された場合はドライバーが入っていないので、再インストールして再起動してください。現在の最新版は8.1.0（2026年11月30日）です。

```bash
# 1種類のハッシュ（ここではNTLM）の速度
hashcat -b -m 1000
```

ベンチマーク（`-b`）は、お使いのカードが特定のハッシュ種別を1秒あたり何個試せるかを測定します。これは最良のケースで、実際の速度はハッシュの数や攻撃の種類によって変わります。カードが熱くなると速度が落ち、90度に達するとHashcatは自動的に停止します。

## Hashcat 使い方の基本、コマンドの書き方： -m と -a

どのコマンドも同じ順番で組み立てます。`-m`でハッシュの種類を、`-a`で攻撃の種類を指定し、次にハッシュを含むファイルを示し、最後に単語リストかマスクを置きます。最もよくある失敗は、`-m`の指定を誤ることです。その場合、Hashcatはハッシュを読み込めないか、パスワードを見つけられません。

- `-a 0`辞書攻撃：単語リストを1つずつ試します
- `-a 1`組み合わせ攻撃：2つのリストの単語を組み合わせます
- `-a 3` マスク攻撃またはブルートフォース：パターンに合うすべての組み合わせを試します
- `-a 6`単語＋マスク：各単語の末尾に文字を追加します
- `-a 7`マスク＋単語：各単語の先頭に文字を追加します

便利なオプションもいくつかあります。`--show`は既に見つかったパスワードを表示し、`--left`はまだ見つかっていないハッシュを表示します。`-o`で結果をファイルに保存し、`-O`では最適化されたカーネルを使います。速いものの、短いパスワードにしか対応しません。`-w`でカードにかける負荷を調整できます。`--session`で作業に名前を付けておくと、あとで中断・再開できます。

```bash
# 長時間の作業を名前を付けて、後で再開
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt --session audit
hashcat --session audit --restore
```

`q`を押すと停止して状態を保存し、`--restore`を実行すると中断した地点から正確に再開します。時間のかかる解析で役立ちます。

## hashcat modeの番号：よく出会う-m

ハッシュを見ただけで種類を確実に見分ける方法はありません。種類は、そのハッシュがどこから来たかで判断します。MD5とNTLMはどちらも32文字の16進数で、よく似ています。以下は、テストでよく出会う種類と、それぞれの`-m`の表です。

| 種類 | -m | 見つかる場所 |
| --- | --- | --- |
| MD5 | 0 | 古いWebデータベース |
| SHA1 | 100 | Git、古いシステム |
| SHA2-256 | 1400 | ダウンロードしたファイル、Webアプリ |
| NTLM | 1000 | Windows、Active Directory |
| NetNTLMv2 | 5600 | ネットワーク上の取得データ、Responder |
| sha512crypt ($6$) | 1800 | Linuxのshadowファイル |
| yescrypt ($y$) | 36100 | Debian、Ubuntu、新しいKaliのshadowファイル。Hashcat 8から |
| bcrypt ($2) | 3200 | 新しいWebアプリ |
| Kerberos TGS-REP RC4 | 13100 | Kerberoasting |
| Kerberos AS-REP RC4 | 18200 | AS-REP Roasting |
| WPAおよびWPA2 | 22000 | Wi-Fiのハンドシェイク |
| 7-Zip | 11600 | 7zアーカイブ |
| Office 2013 | 9600 | 保護されたドキュメント |
| ZIP (WinZip AES) | 13600 | 保護されたZIPアーカイブ |
| PDF 1.4-1.6 | 10500 | パスワード付きPDF |
| KeePass | 13400 | パスワード管理ファイル |
| DCC2 | 2100 | Windowsに保存されたドメインのログイン情報 |

種類を間違えると、Hashcatは`Token length exception` や `No hashes loaded`のエラーになります。たとえばNTLMハッシュは、スペースや接頭辞のない32文字の16進数でなければなりません。

> 当方の試行（Hashcat 6.2.6）では、32文字のハッシュに対して`hashcat --identify hash.txt`を実行したところ、MD4、MD5、NTLMを含む11種類の候補が表示されました。`--identify`で範囲を絞れますが、最終的にどれを選ぶかは、ハッシュの出どころをもとに自分で判断します。

## hashcatの使い方：まずは辞書攻撃から

辞書攻撃（`-a 0`）は、単語リストの単語を1つずつ試します。速く、弱いパスワードや使い回しのパスワードを見つけやすいので、ブルートフォースの前にまずここから始めます。定番の単語リストはrockyouで、過去に流出した実際のパスワードを約1,430万件含みます。

```bash
# Kaliではrockyouが圧縮されているため、一度展開が必要
sudo gunzip /usr/share/wordlists/rockyou.txt.gz
```

```bash
# rockyouでMD5ハッシュのパスワードを検索
hashcat -m 0 -a 0 hash.txt /usr/share/wordlists/rockyou.txt
```

見つかると、Hashcatはそのハッシュを解読済みと表示し、ハッシュの後にコロンを挟んでパスワードを出します。リストを使い切っても見つからなかった場合は、より大きなリスト、マスク、またはルールが必要です。rockyouのほかに、SecListsやCrackStationの単語リストも利用できます。

当方の試行（Hashcat 6.2.6、プロセッサーのみ）では、8語のリストで`password`がすぐに見つかりました。残りはルールやハイブリッドが必要でした（後述）。CPUを使いたい場合や珍しい形式を扱う場合は、昔からの定番として、形式を自動判別するJohn the Ripperもあります。

```bash
# 既に見つかったパスワードと、未解読のハッシュ
hashcat -m 1000 ntlm.txt --show
hashcat -m 1000 ntlm.txt --left
```

Hashcatは、既に見つかったパスワードをpotfileというファイルに記録します。同じコマンドを再度実行すると、既知のハッシュは飛ばされます。`--show`で確認できます。

## ルール：1つの単語から数十通りの候補へ

ルールは、リストの各単語をその場で変換します。`password` は `Password`、`PASSWORD`、`password123`、`Password!`になります。リストを大きくせずに、人が実際に作る変形をカバーできます。プレーンな辞書攻撃が失敗したときに使う適切な手段です。

- `c`は先頭を大文字にし、`u`は全体を大文字に変換します
- `$1`は単語の末尾に1を付け、`^1`は先頭に付けます
- `r`は単語を逆順にし、`d`は複製し、`:`は変更しません

```bash
# 単語リストと既製のルール
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

既製のルールは`/usr/share/hashcat/rules`にあります。短い方のルールセットは現在`best66.rule`という名前で、6.2.6では`best64.rule`でした。小さなルールセットは単語リストを数十倍に増やします。大きなルールセット（`dive.rule`）は数千倍に増やしますが、速度は落ちます。

```bash
# 自分のルール：先頭の大文字、年号、感嘆符
echo 'c $2 $0 $2 $6 $!' > year.rule
hashcat -m 1000 -a 0 ntlm.txt words.txt -r year.rule
```

```bash
# 攻撃せずにルールの出力を確認
hashcat --stdout -r year.rule words.txt
```

`--stdout`は攻撃せずに変換後の単語を表示します。本格的に実行する前に、ルールが意図どおりに動くか確認するのに役立ちます。

> 当方の試行では、best64（77の変換）で`admin123`が見つかりました。自作のルール（先頭の大文字、年号、`!`）では、`Summer2026!` と `Juventus1` が見つかりました。元の単語はわずか8語で、6つ中5つのパスワードが破れたことになります。残る`k9$Tz!q7Lw2`（11文字のランダムなパスワード）は解読されませんでした。どのリストもルールも、このようなパスワードは生成できないからです。

## マスク攻撃とブルートフォース：パターンを試す

リストで失敗した場合、マスク攻撃（`-a 3`）は、指定したパターンのすべての組み合わせを試します。各位置にはプレースホルダーを置きます。`?l`は小文字、`?u`は大文字、`?d`は数字、`?s`は記号、`?a`は全文字、`?h`は16進数の数字です。通常の文字をそのまま書くと、その位置は固定されます。

```bash
# 大文字1つ、小文字5つ、数字2つ
hashcat -m 1000 -a 3 ntlm.txt '?u?l?l?l?l?l?d?d'
```

パターンを正しく書くと時間が大幅に短縮されます。公式の例では、パスワード`Julia1984`について、大文字、小文字、数字を使う9文字の純粋なブルートフォースは62の9乗通りになり、毎秒1億回で4年以上かかります。正しいマスク（1文字の英字、4文字の小文字、4桁の数字）なら、40分になります。

```bash
# 6〜8文字、小文字と数字
hashcat -m 1000 -a 3 -1 '?l?d' --increment --increment-min 6 ntlm.txt '?1?1?1?1?1?1?1?1'
```

`-1`を使うと自分専用の文字グループ（ここでは小文字と数字）を定義でき、`?1`で呼び出せます。`--increment`は短い長さから試し、徐々に長くしていきます。パスワードの長さが分からないときに便利です。文字数や記号の種類が増えるほど時間は急激に伸び、長いランダムなパスワードの解読は現実的ではありません。

## hashcatのハイブリッド攻撃：単語と数字の組み合わせ

多くの企業のパスワードは、ポリシーを満たすために、よく使う単語に数字や記号を少し付けたものです。ハイブリッド攻撃は、リストとマスクを組み合わせます。`-a 6`は単語の後ろに文字を追加し、`-a 7`は前に追加します。

```bash
# リストの各単語の後に2桁の数字
hashcat -m 1000 -a 6 ntlm.txt words.txt '?d?d'
```

このコマンドは、各単語の末尾に2桁の数字のすべての組み合わせを付けて試します。範囲は`00`から`99`までです。`-a 7` と `?s?d` を前に付けると、単語の前に記号と数字を1つ付けたものを試せます。当方の試行では、2桁の数字を付けたハイブリッド`-a 6`で、どのリストにも含まれていなかった`azienda26` が見つかりました。

## WindowsのNTLMとNetNTLMv2を解読する

Active Directoryでのテストでは、名前が似ていても別物の2種類のハッシュに出会います。NTLM（`-m 1000`）はWindowsにおけるパスワードの固定された指紋で、非常に高速に試せます。NetNTLMv2（`-m 5600`）はチャレンジとレスポンス（認証のたびに変わるやり取り）で、解読はより遅くなります。

```bash
# リストを使うNTLMハッシュ
hashcat -m 1000 -a 0 ntlm.txt rockyou.txt
```

```bash
# ネットワークで取得したNetNTLMv2ハッシュ
hashcat -m 5600 -a 0 netntlmv2.txt rockyou.txt
```

後の段階でも違いが重要です。NTLMハッシュがあれば、パスワードが分からなくてもログインできます（Pass-the-Hash、ハッシュをパスワードの代わりに使う手法）。NetNTLMv2ではそれができません。解読するか、リレーで転送するかのどちらかです。NetNTLMv2は、Linux上でNTLMハッシュを収集するResponderを使ってネットワークから取得できます。手法の全体は、Active DirectoryにおけるNTLM、Pass-the-Hash、リレーのページで解説しています。

## Kerberosのハッシュ：KerberoastingとAS-REP Roasting

Active Directoryの2つの攻撃では、オフラインで解読するKerberosハッシュが得られます。Kerberoastingはサービスのチケットを要求して、ハッシュ`-m 13100`（RC4）を作ります。AS-REP Roastingは事前認証を行わないユーザーを狙い、ハッシュ`-m 18200`を作ります。抽出には、[SMB、Kerberos、ADに対応したPythonツールキットのImpacket](https://github.com/fortra/impacket)を使います。

![Kerberoasting：チケットからパスワードまで](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDQ2NCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtLYWxpIHwg44OJ44Oh44Kk44Oz44Kz44Oz44OI44Ot44O844Op44O8IHwgSGFzaGNhdCZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCDjgrXjg7zjg5Pjgrnjga7jg4HjgrHjg4Pjg4jopoHmsYImcXVvdDssICZxdW90OzIgJmd0OyAxIHwg44K144O844OT44K544Gu44OR44K544Ov44O844OJ44Gn5pqX5Y+35YyW44GV44KM44Gf44OB44Kx44OD44OIJnF1b3Q7LCAmcXVvdDsxICZndDsgMyB8IHRncy50eHTlhoXjga7jg4/jg4Pjgrfjg6UmcXVvdDssICZxdW90OzMgJmd0OyAxIHwg44OR44K544Ov44O844OJ44GM6KaL44Gk44GL44KK44CB44ON44OD44OI44Ov44O844Kv44G444Gu6L+95Yqg44Gu5o6l6Kem44Gq44GXJnF1b3Q7XV0iPgogIDxkZWZzPgogICAgPG1hcmtlciBpZD0iYXJyb3ciIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZmZmZmYiLz4KICAgIDwvbWFya2VyPgogICAgPG1hcmtlciBpZD0iYXJyb3dSZWQiIHZpZXdCb3g9IjAgMCAxMCAxMCIgcmVmWD0iOSIgcmVmWT0iNSIgbWFya2VyV2lkdGg9IjgiIG1hcmtlckhlaWdodD0iOCIgb3JpZW50PSJhdXRvLXN0YXJ0LXJldmVyc2UiPgogICAgICA8cGF0aCBkPSJNMCwwIEwxMCw1IEwwLDEwIHoiIGZpbGw9IiNmZjAxMDMiLz4KICAgIDwvbWFya2VyPgogIDwvZGVmcz4KICA8cmVjdCB3aWR0aD0iNTYwIiBoZWlnaHQ9IjQ2NCIgZmlsbD0iIzZiMDAwMSIvPgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTAwIiB4Mj0iMTAxLjMzMyIgeTI9IjQ1MiIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSIxMDAiIHgyPSIyODAiIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjEwMCIgeDI9IjQ1OC42NjciIHkyPSI0NTIiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIxIiBzdHJva2UtZGFzaGFycmF5PSI2LDQiLz4KICA8cmVjdCB4PSI2MS41NjU5IiB5PSIxMTQiIHdpZHRoPSIyNTguMjAyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4g44K144O844OT44K544Gu44OB44Kx44OD44OI6KaB5rGCPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYzIiB4Mj0iMjc2IiB5Mj0iMTYzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzMi42NzU5IiB5PSIxODciIHdpZHRoPSIzMTUuOTgyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwOSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4g44K144O844OT44K544Gu44OR44K544Ov44O844OJ44Gn5pqX5Y+35YyWPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIzMiIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+44GV44KM44Gf44OB44Kx44OD44OIPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyNTkiIHgyPSIxMDUuMzMzIiB5Mj0iMjU5IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNzEuMzE1IiB5PSIyODMiIHdpZHRoPSIyMTcuMzciIGhlaWdodD0iMzUiIHJ4PSI2IiBmaWxsPSIjMDAwMDAwIi8+CiAgPHRleHQgeD0iMjgwIiB5PSIzMDUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPjMuIHRncy50eHTlhoXjga7jg4/jg4Pjgrfjg6U8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSIzMzIiIHgyPSI0NTQuNjY3IiB5Mj0iMzMyIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSI0NC45NjkyIiB5PSIzNTYiIHdpZHRoPSI0NzAuMDYyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzc4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiDjg5Hjgrnjg6/jg7zjg4njgYzopovjgaTjgYvjgorjgIHjg43jg4Pjg4jjg6/jg7zjgq/jgbjjga7ov73liqDjga48L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI0MDEiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMTgiIGZvbnQtd2VpZ2h0PSI2MDAiIGZpbGw9IiNmZmZmZmYiPuaOpeinpuOBquOBlzwvdGV4dD4KICA8bGluZSB4MT0iNDU4LjY2NyIgeTE9IjQyOCIgeDI9IjEwNS4zMzMiIHkyPSI0MjgiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIzIiBtYXJrZXItZW5kPSJ1cmwoI2Fycm93KSIvPgogIDxyZWN0IHg9IjIwIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNzYiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjEwMS4zMzMiIHk9IjY5IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5LYWxpPC90ZXh0PgogIDxyZWN0IHg9IjE5OC42NjciIHk9IjI0IiB3aWR0aD0iMTYyLjY2NyIgaGVpZ2h0PSI3NiIgcng9IjgiIGZpbGw9IiMwMDAwMDAiIHN0cm9rZT0iI2ZmZmZmZiIgc3Ryb2tlLXdpZHRoPSIyIi8+CiAgPHRleHQgeD0iMjgwIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7jg4njg6HjgqTjg7PjgrPjg7M8L3RleHQ+CiAgPHRleHQgeD0iMjgwIiB5PSI4MS41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj7jg4jjg63jg7zjg6njg7w8L3RleHQ+CiAgPHJlY3QgeD0iMzc3LjMzMyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9Ijc2IiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSI0NTguNjY3IiB5PSI2OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIyMCIgZm9udC13ZWlnaHQ9IjcwMCIgZmlsbD0iI2ZmZmZmZiI+SGFzaGNhdDwvdGV4dD4KPC9zdmc+Cg==)

```bash
# Kerberoasting：サービスのチケットから、パスワードの検索へ
impacket-GetUserSPNs lab.local/user -dc-ip 192.168.56.10 -request -outputfile tgs.txt
hashcat -m 13100 -a 0 tgs.txt rockyou.txt -r /usr/share/hashcat/rules/best66.rule
```

```bash
# AS-REP Roasting：事前認証のないユーザー
impacket-GetNPUsers lab.local/ -usersfile users.txt -format hashcat -outputfile asrep.txt -dc-ip 192.168.56.10
hashcat -m 18200 -a 0 asrep.txt rockyou.txt
```

暗号化タイプに注意してください。ドメインでRC4が無効になり、AESが使われている場合、`-m`が変わります。TGS-REP AES256では`19700`、AS-REP AES256では`32200`を使います（Hashcat 7から）。実行前に、ハッシュの接頭辞（`$krb5tgs` または `$krb5asrep`）とetypeを必ず確認してください。そうしないと、Hashcatは一致するものを見つけられません。詳しい手順は、Kerberoasting：SPNからDomain Adminまでと資格情報なしのAS-REP Roastingのページにあります。

## Linuxのハッシュと、Wi-Fiのハンドシェイク

Linuxのハッシュはshadowファイルから取得され、前にユーザー名が付いています。`--username`はそれを読み飛ばします。sha512crypt（`$6$`で始まる）は`-m 1800`で、設計上遅くなっています。新しいシステムでは、ハッシュは`$y$`で始まります。これはyescryptで、さらに遅く、Hashcat 8と`-m 36100`が必要です。

```bash
# shadowファイルからのハッシュ（前にユーザー名付き）
hashcat -m 1800 --username shadow.txt rockyou.txt
```

WPAとWPA2のWi-Fiでは、種類は`-m 22000`です。キャプチャは、hcxtoolsパッケージの`hcxpcapngtool`でハッシュに変換してから使います。WPAのパスワードは8文字から63文字なので、純粋なブルートフォースはほぼ現実的ではなく、対象を絞ったリストが重要です。

```bash
# キャプチャからハッシュへ、そしてパスワードの検索
hcxpcapngtool -o wifi.hc22000 capture.pcapng
hashcat -m 22000 -a 0 wifi.hc22000 rockyou.txt
```

## ZIP、PDF、Office、KeePassを解読する

保護されたファイルは、そのままHashcatに渡せません。まずハッシュを抽出し、それからパスワードを探します。抽出するツールはJohn the Ripperに付属しており、Kaliには最初から入っています。

```bash
# 保護されたファイルからハッシュを抽出
zip2john archive.zip > zip.txt
office2john report.docx > office.txt
keepass2john vault.kdbx > keepass.txt
```

```bash
# Office 2013のドキュメント、ハッシュの前にファイル名
hashcat -m 9600 --username office.txt rockyou.txt
```

結果はファイル名とコロンで始まります。`--username`でその部分を読み飛ばせます。`-m`の番号は形式のバージョンによって変わるため、ハッシュの先頭を公式の例と比べてください。古いZIPの形式はPKZIP（`-m 17200`など）、AESを使うものは`-m 13600`です。

## 見つけたパスワードを使う：パスワードスプレー

解読したパスワードは次の段階で使えます。ドメインのアカウントに対して試します（パスワードスプレー）。potfileからパスワードを取り出し、サービスに対して再利用します。

```bash
# 解読されたハッシュからパスワードだけを抽出
hashcat -m 1000 hashes.txt rockyou.txt --show > cracked.txt
cut -d: -f2- cracked.txt > passwords.txt
```

アカウントは数回失敗するとロックされるため、**一度に1つのパスワードだけ**を全ユーザーに試し、次のパスワードの前には待ってください。NetExecでは次のコマンドで実行できます。

```bash
# 解読したパスワードを各ユーザーに一度ずつ試す
nxc smb 192.168.56.10 -u users.txt -p 'Summer2026!' --continue-on-success
```

`[+]`が表示されたら、そのユーザーとパスワードの組み合わせは有効です。隣に`Pwn3d!`があれば、そのユーザーはそのマシンの管理者でもあります。見つけたアカウントで共有フォルダーを開くには、Smbclientを使います。必ず書面による許可を取ってください。他人のアカウントにパスワードを試すことは犯罪です。

## Hashcatのエラー：Token length exceptionほか

Hashcatのメッセージの中には、何かが壊れたのではなく、今どの段階にいるかを示すものがあります。次のように読んでください。

- `Exhausted`：すべての組み合わせを試しましたが、すべては見つかりませんでした。リスト、マスク、ルールを変えてください。
- `Approaching final keyspace`：残りの単語が少なくなり、速度が落ちます。これは正常で、終わりに近づいています。
- `No hashes loaded` または `Token length exception`：`-m`が間違っているか、ハッシュが途中で切れているか、余分なスペースや接頭辞が付いています。
- `Separator unmatched`：ハッシュの部分を区切る文字、通常はハッシュとソルトの間のコロンが足りないか、間違っています。行を公式の例と比べてください。
- `Temperature abort trigger`：カードが90度に達して停止しました。`-w 2`で負荷を下げてください。

Hashcatは推測するもので、逆算はしません。これが根本的な限界です。長くて本当にランダムなパスワードで、どのリストにもどのパターンにも含まれないものは解読されません。当方の試行でも、`k9$Tz!q7Lw2`はリスト、ルール、ハイブリッドのどれにも破られずに残りました。これは防御の出発点でもあります。

## パスワードクラックから身を守る方法

Hashcatは攻撃者のコンピューター上で動きます。パスワードの探索は、ネットワークのログには残りません。防御の要は、ハッシュが盗まれる段階で手を打つことと、ハッシュを解読しにくくすることです。

Webサイトを運営しているなら、パスワードをMD5やSHA-256で保存しないでください。GPUは毎秒膨大な数を試せます。Webセキュリティの代表的なプロジェクトであるOWASPは、意図的に遅い関数を推奨しており、第一候補はArgon2id、次にscrypt、bcrypt、PBKDF2です。各ユーザーにはソルト（パスワードに加えるランダムな値）も必要です。そうすれば、同じパスワードでも同じハッシュにはなりません。攻撃者の性能は向上するので、定期的に設定の強度を上げてください。

Windowsドメインでは、まずこのページで扱った攻撃対象を守ってください。サービスアカウントには非常に長いパスワードが必要で、可能ならWindowsに管理させてください（gMSA、自動的にパスワードを変更するアカウント）。RC4は無効にし、AESだけを残します。事前認証を無効にしているユーザーがいないか確認し、よくあるパスワードは禁止してください。一方、ハッシュの盗難は検知できます。ドメインコントローラーでは、暗号化方式`0x17`のイベント4769が、RC4でチケットが要求されたことを示します。これはKerberoastingの典型的な痕跡です。

まとめると、防御は解読を不可能にするのではなく、割に合わないほど遅くすることです。長くて一意なパスワードと、遅いハッシュ保存関数の両方が必要です。当方の試行では、ハッシュが高速に試せるNTLMだったため、耐えたのはランダムなパスワードだけでした。

## よくある質問

### HashcatとJohn the Ripper、どちらを選ぶべきですか？

GPUがあり、よく使われるハッシュを扱うならHashcatが向いています。John the Ripperは、CPUだけで作業する場合、珍しい形式を扱う場合、またはファイルからハッシュを取り出す必要がある場合に適しています。両方を併用する人も多く、Johnで抽出してHashcatで探します。

### Hashcatは合法ですか？

プログラム自体はオープンソースで、誰でもインストールできます。ご自分のパスワードや、ラボ、または書面による許可を得たテストで使うのは問題ありません。日本では、不正アクセス禁止法により不正アクセスが禁止されています。他人から取得したハッシュを解読することは許されません。

### HashcatはオンラインやAndroid、GUIで使えますか？

公式に提供されているのは、コンピューター用のターミナルプログラムです。ハッシュを解読すると約束するサイトは避けてください。見ず知らずの相手に、顧客のものかもしれない本物のパスワードを預けることになります。スマートフォンでは性能やドライバーが足りないため、コンピューターで使うのがよいでしょう。

### GPUがなくてもHashcatは使えますか？

はい。Intel CPU RuntimeかPoCLを使えばプロセッサーだけで動きますが、ずっと遅くなります。当方の試行もまさにCPUで行いました。少数のハッシュや弱いパスワードには有効ですが、本格的な解析ではGPUの有無が大きな差になります。

### ハッシュの種類はどうやって調べますか？

見ただけで確実に分かる方法はありません。MD5とNTLMは同じ形をしています。`hashcat --identify`は可能な種類を一覧表示しますが、最終的な判断は、ハッシュの出どころ（データベースのダンプ、Windows、Wi-Fiのキャプチャ）を踏まえて自分で行います。

### Windows版のHashcatはダウンロードできますか？

はい。公式ページからバイナリのアーカイブをダウンロードし、展開して、そのフォルダーでコマンドプロンプトから`hashcat.exe`を実行します。Windowsで速く動かすには、お使いのカードのドライバー（NVIDIAならCUDA、AMDならHIP SDK）も必要です。

### ランダムな8文字のパスワードは、解読にどれくらいかかりますか？

ハッシュの種類によります。キーボードの全95文字を使うと、組み合わせは95の8乗、約6.6千兆通りです。NTLMのような速いハッシュで、複数のグラフィックスカードを使い毎秒1,000億回試せると仮定すると、約18時間で済みます。bcryptのように意図的に遅いハッシュでは、同じ探索は現実的ではありません。`hashcat -b -m 1000`で速度を測って計算してみてください。

## 出典

- [Hashcat: 公式ページ](https://hashcat.net/hashcat/)
- [Hashcat: オプションとハッシュ種別](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [Hashcat: マスク攻撃](https://hashcat.net/wiki/doku.php?id=mask_attack)
