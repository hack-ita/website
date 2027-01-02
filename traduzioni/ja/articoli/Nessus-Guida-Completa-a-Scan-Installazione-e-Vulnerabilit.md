---
title: Nessusの使い方｜インストールから初回スキャンまで
description: Nessusの使い方を解説。ダウンロードとインストール、無料版Essentialsの制限、認証情報付きスキャン、初回スキャンの手順と結果の確認方法までを紹介します。
image: /nessus-vulnerability-scanning-tenable.webp
draft: false
date: 2027-01-01
categories:
  - tools
subcategories:
  - easy
tags:
  - Nessus
  - Vulnerability Scanning
  - Tenable
  - Nessus Essentials
  - Vulnerability Assessment
slug: nessus
keyword: nessus
ai_label: translated
---
**Nessusは、Tenableが開発した、コンピューター、サーバー、ネットワーク機器の既知の脆弱性を探すプログラムです。** 無料版のNessus Essentialsは、現在5つのIPアドレスまでが対象です。本記事では、インストールから初回スキャンまでを行い、重要な結果の見分け方、その確認方法、スキャンに使うアカウントを盗まれないための対策を説明します。

## Nessusとは？何に使うツールか

Nessusは、**Tenable**が開発した**脆弱性スキャナー**（既知の脆弱性を探すプログラム）です。指定したマシンに接続し、開いているポート、サービス、バージョンを読み取ってから、**プラグイン**と呼ばれる膨大な数の検査項目と照合します。最後に、深刻度順に並んだ一覧が、説明と修正方法とともに出力されます。

防御側は、どれから更新すべきかを知るためにNessusを使います。脆弱性評価やペネトレーションテストを行う人は、大規模なネットワークで見落としを防ぐために使います。Nessusが見つけるのは脆弱性までで、悪用はしません。侵入は、その先の作業です。

## Nessusのスキャンの仕組み

![Nessusのスキャンから最終確認まで](data:image/svg+xml;base64,PHN2ZyB2aWV3Qm94PSIwIDAgNTYwIDUxMiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiBmb250LWZhbWlseT0iQXJpYWwsIEhlbHZldGljYSwgc2Fucy1zZXJpZiIgZGF0YS1zcGVjPSJbJnF1b3Q7c2VxdWVuY2UmcXVvdDssIFsmcXVvdDtOZXNzdXMgfCDjg57jgrfjg7MgfCDoh6rliIYmcXVvdDssICZxdW90OzEgJmd0OyAyIHwg6ZaL44GE44Gm44GE44KL44Od44O844OI44Go44K144O844OT44K544KS5o6i44GZJnF1b3Q7LCAmcXVvdDsyICZndDsgMSB8IOOCteODvOODk+OCueWQjeOBqOODkOODvOOCuOODp+ODs+OCkui/lOOBmSZxdW90OywgJnF1b3Q7MSAmZ3Q7IDIgfCDjgZ3jga7jgrXjg7zjg5PjgrnjgavlkIjjgYbjg5fjg6njgrDjgqTjg7PjgpLoqabjgZkmcXVvdDssICZxdW90OzEgJmd0OyAzIHwg5rex5Yi75bqm6aCG44Gu44Os44Od44O844OIJnF1b3Q7LCAmcXVvdDszICZndDsgMiB8IOiEhuW8seaAp+OCkuaJi+S9nOalreOBp+eiuuiqjeOBmeOCiyZxdW90O11dIj4KICA8ZGVmcz4KICAgIDxtYXJrZXIgaWQ9ImFycm93IiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmZmZmZmIi8+CiAgICA8L21hcmtlcj4KICAgIDxtYXJrZXIgaWQ9ImFycm93UmVkIiB2aWV3Qm94PSIwIDAgMTAgMTAiIHJlZlg9IjkiIHJlZlk9IjUiIG1hcmtlcldpZHRoPSI4IiBtYXJrZXJIZWlnaHQ9IjgiIG9yaWVudD0iYXV0by1zdGFydC1yZXZlcnNlIj4KICAgICAgPHBhdGggZD0iTTAsMCBMMTAsNSBMMCwxMCB6IiBmaWxsPSIjZmYwMTAzIi8+CiAgICA8L21hcmtlcj4KICA8L2RlZnM+CiAgPHJlY3Qgd2lkdGg9IjU2MCIgaGVpZ2h0PSI1MTIiIGZpbGw9IiM2YjAwMDEiLz4KICA8bGluZSB4MT0iMTAxLjMzMyIgeTE9Ijc1IiB4Mj0iMTAxLjMzMyIgeTI9IjUwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSIyODAiIHkxPSI3NSIgeDI9IjI4MCIgeTI9IjUwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjEiIHN0cm9rZS1kYXNoYXJyYXk9IjYsNCIvPgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNzUiIHgyPSI0NTguNjY3IiB5Mj0iNTAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMSIgc3Ryb2tlLWRhc2hhcnJheT0iNiw0Ii8+CiAgPHJlY3QgeD0iMzIuNjc1OSIgeT0iODkiIHdpZHRoPSIzMTUuOTgyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjExMSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+MS4g6ZaL44GE44Gm44GE44KL44Od44O844OI44Go44K144O844OT44K544KSPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjEzNCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+5o6i44GZPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMTYxIiB4Mj0iMjc2IiB5Mj0iMTYxIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzMi42NzU5IiB5PSIxODUiIHdpZHRoPSIzMTUuOTgyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjIwNyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+Mi4g44K144O844OT44K55ZCN44Go44OQ44O844K444On44Oz44KS6L+U44GZPC90ZXh0PgogIDxsaW5lIHgxPSIyODAiIHkxPSIyMzQiIHgyPSIxMDUuMzMzIiB5Mj0iMjM0IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIzMi42NzU5IiB5PSIyNTgiIHdpZHRoPSIzMTUuOTgyIiBoZWlnaHQ9IjU4IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjI4MCIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+My4g44Gd44Gu44K144O844OT44K544Gr5ZCI44GG44OX44Op44Kw44Kk44OzPC90ZXh0PgogIDx0ZXh0IHg9IjE5MC42NjciIHk9IjMwMyIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+44KS6Kmm44GZPC90ZXh0PgogIDxsaW5lIHgxPSIxMDEuMzMzIiB5MT0iMzMwIiB4Mj0iMjc2IiB5Mj0iMzMwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIxNzAuMTU5IiB5PSIzNTQiIHdpZHRoPSIyMTkuNjgyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjI4MCIgeT0iMzc2IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjE4IiBmb250LXdlaWdodD0iNjAwIiBmaWxsPSIjZmZmZmZmIj40LiDmt7HliLvluqbpoIbjga7jg6zjg53jg7zjg4g8L3RleHQ+CiAgPGxpbmUgeDE9IjEwMS4zMzMiIHkxPSI0MDMiIHgyPSI0NTQuNjY3IiB5Mj0iNDAzIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMzAuNjAzIiB5PSI0MjciIHdpZHRoPSIyNzcuNDYyIiBoZWlnaHQ9IjM1IiByeD0iNiIgZmlsbD0iIzAwMDAwMCIvPgogIDx0ZXh0IHg9IjM2OS4zMzMiIHk9IjQ0OSIgdGV4dC1hbmNob3I9Im1pZGRsZSIgZm9udC1zaXplPSIxOCIgZm9udC13ZWlnaHQ9IjYwMCIgZmlsbD0iI2ZmZmZmZiI+NS4g6ISG5byx5oCn44KS5omL5L2c5qWt44Gn56K66KqN44GZ44KLPC90ZXh0PgogIDxsaW5lIHgxPSI0NTguNjY3IiB5MT0iNDc2IiB4Mj0iMjg0IiB5Mj0iNDc2IiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMyIgbWFya2VyLWVuZD0idXJsKCNhcnJvdykiLz4KICA8cmVjdCB4PSIyMCIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIxMDEuMzMzIiB5PSI1Ni41IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmb250LXNpemU9IjIwIiBmb250LXdlaWdodD0iNzAwIiBmaWxsPSIjZmZmZmZmIj5OZXNzdXM8L3RleHQ+CiAgPHJlY3QgeD0iMTk4LjY2NyIgeT0iMjQiIHdpZHRoPSIxNjIuNjY3IiBoZWlnaHQ9IjUxIiByeD0iOCIgZmlsbD0iIzAwMDAwMCIgc3Ryb2tlPSIjZmZmZmZmIiBzdHJva2Utd2lkdGg9IjIiLz4KICA8dGV4dCB4PSIyODAiIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuODnuOCt+ODszwvdGV4dD4KICA8cmVjdCB4PSIzNzcuMzMzIiB5PSIyNCIgd2lkdGg9IjE2Mi42NjciIGhlaWdodD0iNTEiIHJ4PSI4IiBmaWxsPSIjMDAwMDAwIiBzdHJva2U9IiNmZmZmZmYiIHN0cm9rZS13aWR0aD0iMiIvPgogIDx0ZXh0IHg9IjQ1OC42NjciIHk9IjU2LjUiIHRleHQtYW5jaG9yPSJtaWRkbGUiIGZvbnQtc2l6ZT0iMjAiIGZvbnQtd2VpZ2h0PSI3MDAiIGZpbGw9IiNmZmZmZmYiPuiHquWIhjwvdGV4dD4KPC9zdmc+Cg==)

プラグインは**NASL**（Nessus独自のスクリプト言語）で書かれています。各結果にはプラグイン番号が表示されます。その番号は控えておいてください。公式の解説ページを探すときや、その検査だけを再実行するときに必要になります。

## Nessusの料金はいくらですか？Essentials、Professional、Expertの価格

**Nessus Essentialsは無料**で使えますが、対象は**5つのIPアドレス**だけです。古いガイドには今も16と書かれていますが、それは以前の上限です。プラグインは30日遅れて届くため、発表されたばかりの脆弱性は検出できません。

| 版 | IPアドレス数 | 価格 | 対象 |
| --- | --- | --- | --- |
| Essentials | 5 | 無料 | 学習と自宅のネットワーク |
| Essentials Plus | 20 | 年199ドル、認証された学生と教員は無料 | 検証環境、リアルタイムのプラグイン |
| Professional | 無制限 | 年4,790ドル | コンサルタントとペネトレーションテスター |
| Expert | 無制限 | Tenableの公式サイトを参照 | Webサイト、クラウド、公開ドメインも調べる人 |

5つのIPアドレスは、スキャンごとではなく合計で数えられます。90日間スキャンしなかったアドレスは、その数から外れます。ホストが起動しているかだけを調べるスキャンはライセンスを消費しないので、重要な5台を選ぶために使ってください。

## Nessusのダウンロード先

必ず公式ページ`tenable.com/downloads/nessus`からダウンロードしてください。適したパッケージはシステムによって異なります：

| システム | 選ぶファイル |
| --- | --- |
| Kali、Debian | `debian10_amd64.deb` |
| Ubuntu | `ubuntu1604_amd64.deb` |
| Red Hat、Rocky、AlmaLinux 9 | `el9.x86_64.rpm` |
| Windows | `x64.msi` |
| macOS | `.dmg` |

クラック版や、Nessus Professionalを無料で配布すると謳うサイトは避けてください。Nessusは管理者権限で動き、お使いの環境の脆弱性をすべて把握しているプログラムだからです。

## Nessusのインストール方法：Kali Linux、Debian、Ubuntu

以下の例はバージョン10.12.7を使っています。番号は、ダウンロードしたものに置き換えてください。インストールの前に、SHA256ハッシュ値をダウンロードページの値と比較してください。

```bash
# ダウンロードしたパッケージをインストールする
sha256sum Nessus-10.12.7-debian10_amd64.deb
sudo dpkg -i Nessus-10.12.7-debian10_amd64.deb

# Nessusを起動し、動作していることを確認する
sudo systemctl start nessusd
systemctl status nessusd

# 起動のたびに自動で立ち上がるようにする
sudo systemctl enable nessusd
```

1. ブラウザーで`localhost:8834`を開きます。httpsで始まるアドレスを使います。**8834**はNessusの既定ポートです。
2. 証明書の警告は受け入れてください。警告は、プログラム自身が作成した証明書によるものです。
3. Nessus Essentialsを選び、登録して**アクティベーションコード**をメールで受け取ります。
4. ユーザーとパスワードを作成し、プラグインの準備が終わるまで待ちます。それまではスキャンを実行できません。

ターミナルからアクティベーションコードを入力したい場合や、ライセンスの状態を確認したい場合は、次のコマンドを使います：

```bash
# アクティベーションコードとライセンス状態
sudo /opt/nessus/sbin/nessuscli fetch --register ACTIVATION_CODE
sudo /opt/nessus/sbin/nessuscli fetch --check
```

### WindowsとmacOSでのNessus

インストーラーを開き、ライセンスに同意して、提案されたフォルダーのままにします。完了すると、ブラウザーでNessusのページが開きます。Windowsではサービス名が**Tenable Nessus**です。ページが表示されない場合は、「サービス」から再起動してください。

### DockerでのNessus

公式イメージは、Nessus Professionalや、他のTenableプラットフォームに接続するスキャナー向けに作られています：

```bash
# Docker用の公式イメージ
docker pull tenable/nessus:latest-ubuntu
docker run -d --name nessus -p 127.0.0.1:8834:8834 tenable/nessus:latest-ubuntu
```

コンテナーはデータを保持しません。作り直すとスキャン結果と設定が失われます。学習目的なら、通常のインストールのほうが扱いやすいです。

## Nessusの使い方：初回スキャンの手順

1. **ホストの起動状況を調べる。** **New Scan**をクリックし、**Host Discovery**を選んで、ネットワーク範囲を入力します。例：`192.168.56.0/24`。
2. **対象を選ぶ。** 結果を開き、調べたいアドレスにチェックを入れます。
3. **本番のスキャンを作る。** **Basic Network Scan**を選び、そのアドレスを入力します。
4. **ポートを確認する。** Discoveryでは、よく使うポートだけか、全ポートかを選べます。
5. **実行して結果を読む。** **Launch**を押し、Vulnerabilitiesタブを開きます。

約4,790個の一般的なTCPポートが、標準で検査されます。UDPポートのスキャンは無効になっています。SNMPやDNSを探すなら有効にしてください。開始前に、[Nmap](/ja/articles/nmap/)でネットワークを確認することもできます。

### どのスキャンテンプレートを選ぶか

| テンプレート | 使うタイミング |
| --- | --- |
| Host Discovery | 起動しているマシンを把握する |
| Basic Network Scan | どのマシンでも最初の一回 |
| Advanced Scan | ポート、速度、プラグインを自分で決める |
| Advanced Dynamic Scan | CVEで絞り込み、特定の脆弱性を探す |
| Credential Validation | 長いスキャンの前に認証情報を確認する |
| Credentialed Patch Audit | 不足しているアップデートを一覧にする |
| Active Directory Starter Scan | Kerberoasting、空のパスワード、危険な委任を探す |

公開されたばかりの脆弱性には、**Advanced Dynamic Scan**を作成してCVE番号で絞り込みます。その1つの問題について、ネットワーク全体を確認できます。

## 認証情報付きスキャンで検出が増える理由

認証情報なしのNessusは、部外者に見えるものだけを確認します。つまり、ポートとバージョンです。アカウントを使うと、マシンの中に入り、実際にインストールされているアップデートを読み取れます。検出は増え、見落としや誤検知は減ります。

| スキャン | 見えるもの | 必要なとき |
| --- | --- | --- |
| 認証情報なし | ネットワークから届くサービス | 攻撃者に見えるものを把握するとき |
| 認証情報あり | アップデート、プログラム、設定 | 何を修正すべきかを知るとき |

内部ネットワークの診断では両方を実行します。その差は、すぐに外部から見えるものと、侵入済みの攻撃者の助けになるものを示します。

### Linux：SSH鍵でのアクセス

Nessus専用のユーザーを作成し、使用可能なパスワードは設定せず、鍵でログインできるようにします。後半の手順は、サーバーごとに繰り返してください：

```bash
# Nessus専用の鍵
ssh-keygen -t ed25519 -f nessus_key

# 検査対象のLinuxサーバーで実行
sudo useradd -m -s /bin/bash nessus
sudo passwd -l nessus
sudo mkdir -p /home/nessus/.ssh
sudo cp nessus_key.pub /home/nessus/.ssh/authorized_keys
sudo chown -R nessus:nessus /home/nessus/.ssh
sudo chmod 700 /home/nessus/.ssh
sudo chmod 600 /home/nessus/.ssh/authorized_keys
```

Nessusで**Credentials**を開き、**SSH**を選んで秘密鍵`nessus_key`を読み込みます。完全なチェックにはroot権限が必要です。権限昇格の方法として`sudo`を選んで設定します。鍵の扱いに不慣れな場合は、[SSH](/ja/articles/ssh/)のガイドから始めてください。

### Windows：開けておく必要があるもの

- マシンの管理者アカウント。ドメインアカウントが望ましく、スキャン専用に使うのがよいです。
- Nessusから**139**番と**445**番ポートに到達できること。
- **Remote Registry**サービスが有効であること。Nessusはスキャン中に自動で起動できます。

アカウントがローカルの場合、Windowsは外部から接続したユーザーの管理者権限を取り除きます。Tenableは次のレジストリキーを推奨しています：

```bash
:: ローカルアカウントのみ。ドメインアカウントには使わない
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f

:: 作業が終わったら元に戻す
reg delete HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\system /v LocalAccountTokenFilterPolicy /f
```

ただし、有効なままだと攻撃者にも役立ちます。盗まれたハッシュを使い、SMB経由でローカルアカウントを利用されるおそれがあります。作業が終わったらすぐに削除するか、ドメインアカウントを使ってください。

### 認証情報が機能したかを確認する方法

これは最も多いミスです。スキャンは終わり、レポートはきれいに見えるのに、Nessusは一度もログインできていないという状態です。結果の中から次のプラグインを探してください：

| プラグイン | 意味 |
| --- | --- |
| 19506 | スキャンの概要。試したポートと、認証情報付きの検査が行われたかどうか |
| 141118 | 認証情報が有効 |
| 110095 | ログイン成功、権限の問題なし |
| 104410 | ログイン失敗 |
| 117887 | システムのアップデートを読み取れた |

## 結果の読み方と誤検知の除外

赤い行の数から判断しないでください。次の4つの質問で、ほぼすべてを整理できます：

- **公開されたエクスプロイトはあるか？** レポートには脆弱性ごとに表示されます。
- **どのくらい悪用されそうか？** Tenableの**VPR**を確認してください。これは実際の攻撃を考慮した評価で、CVSSが示すのは深刻度だけです。
- **どこから到達できるか？** インターネットから使えるサービスは、社内のものより先に対処します。
- **その機器に何があるか？** ドメインコントローラーはプリンターより重要です。

誤検知は、バナーから読み取ったバージョンが原因になることがよくあります。Linuxのディストリビューションが、バージョン番号を変えずに脆弱性を修正している場合です。**Plugin Output**（収集された証拠）を読んでから、確認してください。誤った結果を非表示にしたい場合は**Plugin Rules**を使います。変わるのはレポートだけで、検査そのものは実行されます。

### よく出るプラグインID：51192、57608、41028、15901

Nessusの各検査には番号があり、これをプラグインIDと呼びます。次のIDは、ほぼすべての社内ネットワークで見つかります：

| プラグインID | 検出内容 | 対処 |
| --- | --- | --- |
| 51192 | 信頼されていないSSL証明書。多くは自己署名 | 社内のPCが信頼する認証局の証明書に替える |
| 15901 | SSL証明書の期限切れ | 更新する |
| 57608 | SMB署名が必須になっていない | 必須にする。そうしないと、他人の認証が中継されるおそれがある |
| 41028 | SNMPが既定のコミュニティ`public`に応答する | 不要ならSNMPを停止。必要ならコミュニティを変更し、利用できる相手を制限する |

## Nessusのレポートからペネトレーションテストの対象へ

**Export**で`.nessus`形式を選びます。すべての詳細を含むXMLファイルです。次のスクリプトは、深刻度が「高」と「重大」のものだけを残し、公開エクスプロイトのあるものを先頭に並べます：

```python
import csv
import sys
import xml.etree.ElementTree as ET

rows = []
for host in ET.parse(sys.argv[1]).getroot().iter("ReportHost"):
    for item in host.iter("ReportItem"):
        # 3 = 高、4 = 重大
        if int(item.get("severity")) < 3:
            continue
        rows.append([
            item.findtext("exploit_available", "false"),
            item.findtext("vpr_score", ""),
            host.get("name"),
            item.get("port"),
            item.get("pluginID"),
            item.get("pluginName"),
        ])

# 公開されたエクスプロイトがある脆弱性を先に
rows.sort(reverse=True)
writer = csv.writer(sys.stdout)
writer.writerow(["exploit", "vpr", "host", "port", "plugin", "name"])
writer.writerows(rows)
```

```bash
# レポートから並べ替えた表を作る
python3 report.py scan.nessus > findings.csv
```

`report.py`として保存します。`.nessus`ファイルを他の人から受け取った場合は、信頼しないでください。他人が書いたXMLを開くことになるからです。

### 脆弱性を手作業で確認する

最終レポートには、確認できたものだけを書いてください。よくある結果は、数秒で確認できます：

```bash
# SMBの脆弱性を確認する
nmap -Pn -p 445 --script smb-vuln-ms17-010,smb2-security-mode 192.168.56.20

# 弱い暗号方式を確認する
nmap -Pn -p 443 --script ssl-enum-ciphers 192.168.56.20
```

| Nessusの結果 | 可能になること |
| --- | --- |
| MS17-010（プラグイン97833） | 認証情報なしでのWindows上のコマンド実行（EternalBlueの脆弱性） |
| SMB Signing not required（57608） | 他人の認証をそのマシンへ中継すること、つまりNTLMリレー |
| SWEET32（42873） | 弱い暗号化。悪用は難しく、通常はリストの下のほうにある |

2つ目は「中」としか表示されませんが、Windowsのネットワークでは管理者権限への道を開くことがよくあります。色だけでは判断できません。どの攻撃につなげられるかが重要です。手順の全体はSMBのガイドにあります。

### 結果をMetasploitに取り込む

```bash
# レポートをMetasploitに取り込む
msfconsole -q
db_import /home/kali/scan.nessus
hosts
vulns
services -p 445 -R
```

`msfconsole`を実行したら、Metasploit内でコマンドを入力します。データベースが有効になっている必要があります。`vulns`は取り込んだ脆弱性を一覧表示し、`services -p 445 -R`はそのポートが開いているホストを、次のモジュールの対象に設定します。

## 標的になるNessus：スキャンの認証情報を盗む攻撃

Nessusは強力なアカウントを使って全マシンに入ります。攻撃者にとっては好都合で、経路は2つあります。

**侵害されたマシンがスキャンを待ち構えています。** NessusがパスワードでSSHログインすると、攻撃者に支配されたサーバーがそのパスワードを記録できます。Windowsなら、Responderと同じ手口で認証の試みを捕捉されることもあります。同じアカウントで、ほかのすべてのマシンにも入れてしまいます。

**Nessusのサーバー。** 認証情報、レポート、未修正の脆弱性の一覧を保存しています。ポート8834の弱いパスワードは、ネットワーク図を渡すのと同じことです。

| リスク | 対策 |
| --- | --- |
| 侵害されたサーバーに記録されたSSHパスワード | パスワードではなく、パスフレーズで保護されたSSH鍵を使う |
| 別の場所で再利用されたWindowsアカウント | スキャン中だけ有効な専用アカウントを使い、NTLMの代わりにKerberosを使う |
| すべてに同じアカウントを使う | サーバー、PC、ドメインコントローラーごとにアカウントを分ける |
| 誰でもアクセスできるインターフェース | ローカルだけで待ち受け、SSHトンネル経由でアクセスする |
| 共有フォルダーにコピーされたレポート | ファイルを暗号化し、修正する人だけにアクセスを許可する |

```bash
# Nessusはローカルでのみ応答する
sudo /opt/nessus/sbin/nessuscli fix --set listen_address=127.0.0.1
sudo systemctl restart nessusd

# 自分のPCからサーバーへのトンネルを開く
ssh -L 8834:127.0.0.1:8834 USERNAME@SERVER_IP
```

最後の2つの手順で、ページはサーバーからだけ到達できるようになります。自分のPCからは、トンネル経由で`localhost:8834`を開いてください。

### 自分のネットワークでNessusのスキャンに気づく方法

スキャンは目立ちます。1つのアドレスが多くのマシンで何千ものポートを試し、連続してログインを試みた痕跡が残ります。スキャナーのアドレスと実行時刻を記録してください。別のアドレスから、または時間外に同じ動きが見えたら、攻撃として扱ってください。

## Nessus Agentとは？使いどころ

**Nessus Agent**（現在はTenable Agent）は、検査対象のコンピューターにインストールする小さなプログラムです。内部から検査を行い、ネットワークに再接続したときに結果を管理サーバーへ送ります。

| 状況 | 使うもの |
| --- | --- |
| よくネットワーク外に出るノートPC | Nessus Agent |
| 常時稼働のサーバーで、アカウントを用意できる | 認証情報付きスキャン |
| ルーター、プリンター、カメラ | ネットワークスキャン。エージェントはインストールできない |
| 外部の攻撃者に見えるものを確認したい | 認証情報なしのスキャン |

エージェントは単独では動きません。**Nessus Manager**またはTenable Vulnerability Managementに接続するため、Nessus Essentialsには接続できません。接続キーは管理サーバーから取得します：

```bash
# エージェントを管理サーバーに接続する
sudo /opt/nessus_agent/sbin/nessuscli agent link --key=LINKING_KEY --host=manager.example.com --port=8834
# 接続されていることを確認する
sudo /opt/nessus_agent/sbin/nessuscli agent status
```

Windowsでは、同じコマンドが`C:\Program Files\Tenable\Nessus Agent\nessuscli.exe`にあります。接続キーはパスワードと同じように秘密にしてください。

## Nessus、Nmap、OpenVAS、Nucleiのどれを使うか

| ツール | 強み | 限界 |
| --- | --- | --- |
| Nessus | 多くの既知の脆弱性、認証情報付きの検査、すぐ使えるレポート | 無料版は5IPまで |
| Nmap | ポート、サービス、的を絞った確認 | 脆弱性の完全なデータベースではない |
| OpenVAS（Greenbone） | Nessus 2のコードから生まれたオープンソースの代替ツール | インストールと保守に手間がかかる |
| Nuclei | Webの脆弱性と最近の公開情報。非常に高速 | システム内部はほとんど見えない |

学習にはNessus EssentialsとNmapで十分です。Webサイトを調べるならNucleiを加えてください。予算がなく大規模なネットワークを扱うなら、OpenVASを試してみてください。Nessusは2005年までオープンソースでした。OpenVASはその版から続いています。

## Nessusでよくある問題

| 問題 | 解決策 |
| --- | --- |
| ポート8834のページが開かない | サービス`nessusd`を確認し、`https`を使う（`http`は使わない） |
| New Scanが使えない | プラグインの準備中です。待ちましょう |
| 起動中のホストが停止と表示される | Host Discoveryで**Ping the remote host**をオフにする |
| ホスト数の上限に達した | 5つのアドレスをすでにスキャン済み。90日待つかライセンスを変更する |
| Linuxのスキャンが非常に遅い | ユーザーのプロンプト`PS1`は4文字以上必要 |

パスワードを忘れましたか？再インストールせずに、ターミナルから変更できます：

```bash
# 自分のユーザーを探し、パスワードを変更する
sudo /opt/nessus/sbin/nessuscli lsuser
sudo /opt/nessus/sbin/nessuscli chpasswd USERNAME
```

Nessusはプラグインを毎日自動で更新します。すぐに更新するには：

```bash
# プラグインだけを更新する
sudo /opt/nessus/sbin/nessuscli update --plugins-only
```

## Nessusについてのよくある質問

### NessusとTenableの違いは何ですか？

Tenableは会社名、Nessusはそのスキャナーです。一方、Tenable Vulnerability Managementは、多くのスキャナーの結果を集めるクラウドプラットフォームです。

### Nessusでサーバーが停止することはありますか？

まれですが、古い機器や産業用機器では起こることがあります。安全な検査（safe checks）は有効のままにし、速度を上げず、実行時刻を事前に決めてください。

### Nessusはインターネットなしで動きますか？

はい、ProfessionalとExpertならオフラインで登録できます。Nessus Essentialsは対応していません。

### どのアドレスでもスキャンしてよいですか？

いいえ。スキャンしてよいのは、自分のマシン、または書面で許可を受けたマシンだけです。許可のないスキャンは、サービスを止めてしまうことがあり、法的な問題につながるおそれもあります。

### Nessusとはどういう意味ですか？

ギリシャ神話に登場する、ヘラクレスに倒されたケンタウロス、ネッソスの英語名です。

## 出典

- [Tenable Nessus：エディション、制限、スキャンの種類](https://docs.tenable.com/nessus/Content/GettingStarted.htm)
- [Tenable Nessusのインストール：Linux、Windows、Docker、オフライン](https://docs.tenable.com/nessus/Content/InstallNessus.htm)
- [Tenable Nessus：スキャンの作成、ディスカバリー、プラグイン、深刻度](https://docs.tenable.com/nessus/Content/CreateAScan.htm)
