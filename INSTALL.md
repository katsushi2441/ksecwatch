# 設置手順

**AIエージェント（Claude Code / Codex など）に、このファイルを渡してください。**手順を読んで設置まで進めます。

置く場所は2つです。

- **見張られる側**：レンタルサーバー（PHP 8.0 以上・PDO SQLite が使える・FTPS（FTP over TLS）でファイルを置ける・管理者の権限は不要）。`scripts/deploy.py` は FTPS だけに対応し、SFTP・暗号なしの FTP では置けません
  - PHP は**ファイルの持ち主のユーザーで動く設定**にしてください。PHP が別のユーザー（apache など）で動くと、権限 700 の `data/` に台帳を書けず、見張り役がエラーになります
- **見張る側**：御社の Linux サーバー（Python 3.10 以上・外へ HTTPS とメールを出せる）。サイトの中身や記録は、ここにだけ残ります

## 1. 見張る側を用意する

```
git clone https://github.com/katsushi2441/ksecwatch.git
cd ksecwatch
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
mkdir -p rules && curl -sL https://github.com/jvoisin/php-malware-finder/archive/refs/heads/master.tar.gz | tar xz -C rules
```

**確認**：`ls rules/php-malware-finder-master/data/php.yar` があること。

## 2. 設定を書く

1. `config.example.json` を `config.json` に写して書き換える
   - `server.fs_home` と各サイトの `root` は、**サーバーの中から見たパス**です。FTP で見えるパスとは違います。分からなければ、`<?php echo __DIR__;` だけの PHP を1本置いて開き、表示されたパスから組み立て、確かめたらその PHP を消してください
   - `server.ftp_home` は**公開フォルダの外**にします（公開フォルダの中に置くと、台帳が外から読めるおそれがあります）
   - `local_dirs` には、サイトに上げる前のファイルが置いてある手元のフォルダを書きます。ここと中身が同じファイルは「自社の更新」として知らせません
2. `.env.example` を `.env` に写し、合言葉（`openssl rand -hex 32`）・FTP・メールの値を書く。`.env` と `config.json` は人に渡さない
   - メールは **SMTP over SSL（465番）だけ**に対応します（STARTTLS の 587番は不可）。`SMTP_USER` が空なら `SMTP_FROM` でログインします
   - メールの設定（SMTP_HOST・SMTP_FROM・SMTP_PASSWORD）が無いまま `--no-mail` を付けずに動かすと、最初に止まって足りない項目を表示します。送信に失敗した知らせは捨てずに残し、次の回の最初に「（送り直し）」として送ります。それでも、メールが届くことを手順5で必ず確かめてください

## 3. 見張り役を置く

```
.venv/bin/python scripts/deploy.py
```

**確認**：
- `curl -s -o /dev/null -w '%{http_code}' -X POST <agent_url>` が **404** になること（署名の無い呼び出しは断る）
- `.venv/bin/python scripts/agent_call.py scan` が `"ok": true` を返し、初回は `baseline: true`（台帳を作っただけ）になること

出力の例（初回）：

```
{
 "ok": true,
 "action": "scan",
 "sites": {
  "www.example.co.jp": {"files": 4, "hashed": 4, "baseline": true, "sec": 0}
 },
 "events": [],
 "events_total": 0
}
```

## 4. いま置いてあるものを全部検査する（初回だけ）

```
.venv/bin/python scripts/watch.py --sweep --no-mail
```

見つかったものは1件ずつ中身を確かめてください。正規のライブラリが反応しただけなら、`config.json` の `policy_local.yara_allow` に場所と理由を書くか、`--accept "理由"` で確認済みにします。**中身を見ずに確認済みにしないでください。**

## 5. 毎時・毎日動かす

cron の例：

```
5 * * * *  cd /path/to/ksecwatch && .venv/bin/python scripts/watch.py >> outputs/watch.log 2>&1
35 4 * * * cd /path/to/ksecwatch && .venv/bin/python scripts/watch.py --full >> outputs/watch.log 2>&1
```

**確認**：試しに公開フォルダへ中身の無害な PHP（`<?php echo 1;`）を1本置き、次の見張りで `alert` として出ること。

```
$ .venv/bin/python scripts/watch.py --no-mail
scan: 5件・変化 1件（知らせる 1件）・見つかった 0件・サーバー 0.01秒・全体 0.1秒
  alert 増えた www.example.co.jp/test.php
```

行の先頭は扱いの種類です。`alert`＝知らせる、`ours`＝手元（`local_dirs`）と同じ中身なので自社の更新、`note`＝HTML・SVG の変化や消えたファイル（記録だけ）、`data`・`quiet`＝policy.json の決まりで知らせないもの。不正なプログラムの疑い（YARA）は「見つかった」の件数と `--report` に出ます。
`--no-mail` を外した実行で、`alert_to` の受信箱に**メールが届いたこと**まで確かめてから、その PHP を消してください。

## 6. 記録を見る

```
.venv/bin/python scripts/watch.py --report        # 直近の実行と、まだ確かめていない疑い
.venv/bin/python scripts/make_report.py           # outputs/report.html（社内で見る報告ページ）
```

報告ページにはサイトのファイルの場所が出るので、公開のサーバーには置かないでください。

見張り役を呼べなかった回は「見張れなかった」と記録に残り、続けて2回になると `alert_to` に1度だけ「見張りが止まっています」と知らせます（1回だけの通信の途切れでは知らせません）。また動いたときに「見張りが戻りました」と1度知らせます。報告ページには「いま見張れていません」と出ます。見張る側のサーバーそのものが止まると、この知らせも出ません。`--report` で最後に動いた時刻を時々見てください。

変わったファイルの中身を取り寄せられなかったときも、変化があったことは知らせます。そのファイルには「中身を確かめられませんでした」と付きます。不正なプログラムかどうかをまだ見ていないという意味です。次の回から自動で調べ直し、疑いがあれば知らせます。調べ直しても取れないあいだは `--report` と報告ページに残ります。5MB を超えるファイルは調べ直さないので、サーバーで確かめてください。

サイトの作り直しなどで変化が多いときも、続けて全部受け取り、知らせは1通にまとめます（1回の実行で2万件まで。越えた分は次の回）。知らせに次の文が出たら、まだ見ていないものがあります。

- 「変化の残りがあります」… 次の回に続きから調べます。待てば消えます
- 「受け取れなかった変化があります」… サーバーに残しておける上限（5万件）を越えたか、サーバーの見張り役が前の版です。`watch.py --sweep` で、いま置いてあるものを全部調べてください。サーバーの見張り役が前の版だと出たら、先に次の入れ替えをします

## 7. 新しい版に入れ替える

1. `.venv/bin/python scripts/deploy.py` で、サーバーの見張り役を先に入れ替える（台帳はそのまま使います）
2. 見張る側のファイル（`scripts/` など）を新しくする。`config.json`・`.env`・`data/` は残す
3. `.venv/bin/python scripts/watch.py` を1回動かし、正常に終わることを確かめる

片方だけが新しい間も動きます。ただし、サーバーの見張り役が前の版のままだと、1回に受け取れる変化は500件までです。
