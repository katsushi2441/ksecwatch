#!/usr/bin/env python3
"""Kurage Security Watch（ksecwatch）：共有レンタルサーバーのサイトが、壊されていないか・何か置かれていないかを見張る。

  .venv/bin/python scripts/watch.py            毎時：変わったファイルを調べる（増えた・変わった PHP などは中身を取って YARA にかける）
  .venv/bin/python scripts/watch.py --full     毎日：中身の指紋を全部取り直して比べる（更新日時を戻す手口への保険）
  .venv/bin/python scripts/watch.py --sweep    いま置いてある PHP などを全部 YARA にかける（初回と、ルールを変えたとき）
  .venv/bin/python scripts/watch.py --report   直近の結果と、まだ確かめていない疑いを表示する
  .venv/bin/python scripts/watch.py --accept 理由   まだ確かめていない疑いを、全部「確認済み」にする（中身が変わればまた知らせる）
  --no-mail を付けると、メールを送らない

しくみ
- サーバーの中の見張り役（server/agent_main.php）が、全部のファイルの大きさ・日時・ctime・権限を見て、台帳との違いだけを返す（当社の4サイト17万件で約2秒）
- 増えた・変わった PHP などは、中身をもらって当社側で YARA（php-malware-finder のルール）にかける
- 同じ中身のファイルが手元（config.json の local_dirs）にあれば「当社のデプロイ」として分け、それだけならメールしない
- 決まり（policy.json）：サーバー自身が書くデータ入れの PHP は、先頭の止めの1行が崩れていないかを見る。HTML・SVG の変化は記録だけ
- 見つけたものは data/ksecwatch.sqlite に残し、config.json の alert_to に知らせる（同じものは2回知らせない）"""
import base64, fnmatch, gzip, hashlib, json, os, pathlib, re, smtplib, sqlite3, ssl, sys, time
from email.mime.text import MIMEText

import yara

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from agent_call import call  # noqa: E402
from ksw_config import CFG  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
DB = ROOT / 'data' / 'ksecwatch.sqlite'
RULES = ROOT / 'rules/php-malware-finder-master/data/php.yar'
ALERT_TO = CFG['alert_to']
LOCALS = [pathlib.Path(d) for d in CFG.get('local_dirs', [])] + [ROOT / 'data/deployed']
LOCAL_PRUNE = {'node_modules', '.git', '.venv', 'venv', '__pycache__', 'site-packages', 'storage'}
CODE_EXT = ('.php', '.php5', '.php7', '.php8', '.phtml', '.phar', '.inc', '.js', '.mjs', '.html', '.htm', '.svg', '.ini')
# 当社の書き方に反応するだけのもの（2026-10-27 実測）。日本語の文字（NonPrintableChars）と、@include（simpletrack の読み込み）
IGNORE = {('NonPrintableChars', '*'), ('DodgyPhp', '$silenced_include')}
POLICY = json.loads((ROOT / 'policy.json').read_text(encoding='utf-8'))
for _k, _v in (CFG.get('policy_local') or {}).items():   # この会社だけの決まりを足す
    if _k == 'yara_allow':
        POLICY['yara_allow']['items'] += _v
    elif _k in POLICY:
        POLICY[_k]['paths'] += _v
NOTE_EXT = ('.html', '.htm', '.svg')   # 中身の変化は記録だけ（当社のビルドが手元に残さず置くものが多い）
# データ入れの PHP の先頭の止め（<?php exit; ?> や Bludit の defined('BLUDIT') or die('...'); ?>）
GUARD = re.compile(rb"\A(\xef\xbb\xbf)?<\?php\s+(exit|die)\s*(\(\s*\))?\s*;\s*\?>|\A(\xef\xbb\xbf)?<\?php\s+defined\(\s*'BLUDIT'\s*\)\s+or\s+die\(\s*'[^']*'\s*\)\s*;\s*\?>", re.I)


def match(path, pats):
    return any(fnmatch.fnmatchcase(path, p) for p in pats)


def guarded(data):
    """先頭に止めの1行があり、そのあとに PHP の始まりが無いか"""
    m = GUARD.match(data)
    return bool(m) and b'<?' not in data[m.end():]


def allowed(path, hit):
    return any(fnmatch.fnmatchcase(path, a['path']) and a.get('rule') in (None, hit) for a in POLICY['yara_allow']['items'])


def db():
    DB.parent.mkdir(exist_ok=True)
    c = sqlite3.connect(DB)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, action TEXT, sec REAL, files INTEGER,
      events INTEGER, theirs INTEGER, findings INTEGER, note TEXT);
    CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, site TEXT, path TEXT, kind TEXT,
      sha TEXT, size INTEGER, mtime TEXT, mode TEXT, old_mode TEXT, level TEXT);
    CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, site TEXT, path TEXT, sha TEXT,
      rules TEXT, ours INTEGER, at TEXT, accepted TEXT, UNIQUE(site, path, sha));
    CREATE TABLE IF NOT EXISTS localidx(path TEXT PRIMARY KEY, size INTEGER, mtime REAL, sha TEXT);
    CREATE TABLE IF NOT EXISTS pending_mail(id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, subject TEXT, body TEXT, error TEXT);
    CREATE TABLE IF NOT EXISTS unread(site TEXT, path TEXT, reason TEXT, at TEXT, tries INTEGER, size INTEGER, PRIMARY KEY(site, path));
    """)
    return c


def local_shas(c):
    """手元の PHP などの指紋の一覧。大きさと更新日時が前と同じなら取り直さない"""
    old = {r[0]: r[1:] for r in c.execute('SELECT path, size, mtime, sha FROM localidx')}
    seen = set()
    for dirpath, dirs, files in (w for d in LOCALS for w in os.walk(d)):
        dirs[:] = [d for d in dirs if d not in LOCAL_PRUNE and not d.startswith('.venv')]
        for n in files:
            ln = n.lower()
            if not (ln.endswith(CODE_EXT) or ln in ('.htaccess', '.user.ini')):
                continue
            p = os.path.join(dirpath, n)
            try:
                st = os.stat(p)
            except OSError:
                continue
            if st.st_size > 5 * 1024 * 1024 or not os.path.isfile(p):
                continue
            seen.add(p)
            o = old.get(p)
            if o and o[0] == st.st_size and o[1] == st.st_mtime:
                continue
            try:
                h = hashlib.sha256(open(p, 'rb').read()).hexdigest()
            except OSError:
                continue
            c.execute('INSERT OR REPLACE INTO localidx VALUES (?,?,?,?)', (p, st.st_size, st.st_mtime, h))
    gone = set(old) - seen
    c.executemany('DELETE FROM localidx WHERE path = ?', [(p,) for p in gone])
    c.commit()
    return {r[0] for r in c.execute('SELECT sha FROM localidx')}


_rules = None


def check(data):
    """YARA にかけて、当社の書き方に反応しただけのものを除いた「規則名:文字列名」を返す"""
    global _rules
    if _rules is None:
        _rules = yara.compile(filepath=str(RULES), includes=True)
    out = []
    for m in _rules.match(data=data, timeout=20):
        ids = [s.identifier for s in m.strings] or ['(条件)']
        keep = [i for i in ids if (m.rule, '*') not in IGNORE and (m.rule, i) not in IGNORE]
        if keep:
            out.append(m.rule + ':' + ','.join(sorted(set(keep))))
    return out


EMPTY_SHA = hashlib.sha256(b'').hexdigest()
FETCH_FAIL_MAX = 40        # 1回の実行で、取り寄せの失敗がこの回数か、失敗にかかった秒数の合計が FETCH_FAIL_SEC を超えたら、残りは次の回に回す
FETCH_FAIL_SEC = 300
RETRY_MAX = 400            # 前の回に中身を確かめられなかったものを、1回に調べ直す数
GONE = ('gone', 'not_in_manifest')   # 調べる前に消えていた
_fail = {'n': 0, 'sec': 0.0}


def why(ex):
    return f'{type(ex).__name__}: {ex}'[:160]


def fetch(items):
    """中身をもらう。1回 8MB までなので、残り（more）は続けて頼む。
    失敗したら半分ずつに分けて頼み直し、取れないファイルだけ {'failed': 理由} で返す（ほかのファイルは続ける）"""
    todo = [items] if items else []
    while todo:
        part = todo.pop()
        if _fail['n'] >= FETCH_FAIL_MAX or _fail['sec'] >= FETCH_FAIL_SEC:
            for site, path in part:
                yield {'site': site, 'path': path, 'failed': 'サーバーから中身を取り寄せられない'}
            continue
        t = time.time()
        try:
            r = call('fetch', files=part)
            got, more = r['files'], r.get('more') or []
            if not got:
                raise ValueError('中身が返ってこない')
            back = {(x['site'], x['path']) for x in got} | {tuple(x) for x in more}
        except Exception as ex:  # noqa: BLE001
            _fail['n'] += 1
            _fail['sec'] += time.time() - t
            if len(part) == 1:
                yield {'site': part[0][0], 'path': part[0][1], 'failed': why(ex)}
            else:
                todo += [part[len(part) // 2:], part[:len(part) // 2]]
                time.sleep(min(_fail['n'], 5) * 0.2)
            continue
        yield from got
        for site, path in part:
            if (site, path) not in back:
                yield {'site': site, 'path': path, 'failed': '中身が返ってこない'}
        if more:
            todo.append([list(x) for x in more])


def inspect(c, run_id, items, ours_shas, sizes):
    """中身を取って調べ、（新しく見つかったもの, 中身を確かめられなかったもの, 確かめが済んだもの）を返す。
    データ入れの PHP は止めの1行を、ほかは YARA で見る。1つのファイルで失敗しても、残りは続ける"""
    new, unread, done = [], [], []
    for x in fetch(items):
        key = (x['site'], x['path'])
        is_data = match(x['path'], POLICY['data_php']['paths'])
        if 'failed' in x:
            unread.append({'site': key[0], 'path': key[1], 'reason': x['failed']})
            continue
        if x.get('error') in GONE:
            unread.append({'site': key[0], 'path': key[1], 'reason': '調べる前に消えていた', 'gone': True})
            continue
        if x.get('error') == 'too_large' and is_data:
            hits = ['データ入れの PHP が大きすぎて中身を確かめられない（%s バイト）' % x.get('size')]
            x['sha'] = ''
        elif 'gz' not in x:
            reason = '5MB を超えるので中身を見ていない' if x.get('error') == 'too_large' else str(x.get('error') or '中身が返ってこない')
            unread.append({'site': key[0], 'path': key[1], 'reason': reason, 'final': x.get('error') == 'too_large'})
            continue
        else:
            try:
                data = gzip.decompress(base64.b64decode(x['gz']))
                if x['sha'] == EMPTY_SHA and sizes.get(key):
                    raise ValueError('サーバーの中でファイルを読めない')
                if is_data:
                    hits = [] if guarded(data) else ['データ入れの PHP の先頭の止めが崩れている／止めのあとに PHP がある']
                else:
                    hits = [h for h in check(data) if not allowed(x['path'], h)]
            except Exception as ex:  # noqa: BLE001
                unread.append({'site': key[0], 'path': key[1], 'reason': why(ex)})
                continue
        done.append(key)
        if not hits:
            continue
        ours = int(x['sha'] in ours_shas)
        cur = c.execute('INSERT OR IGNORE INTO findings(run_id, site, path, sha, rules, ours, at) VALUES (?,?,?,?,?,?,?)',
                        (run_id, x['site'], x['path'], x['sha'], ' '.join(hits), ours, time.strftime('%Y-%m-%d %H:%M:%S')))
        if cur.rowcount:
            new.append({'site': x['site'], 'path': x['path'], 'rules': hits, 'ours': ours})
    c.commit()
    return new, unread, done


def keep_unread(c, unread, done, sizes):
    """中身を確かめられなかったものを残し（次の回に調べ直す）、確かめが済んだものを外す。初めて残したものだけを返す"""
    c.executemany('DELETE FROM unread WHERE site = ? AND path = ?', done)
    first = []
    for x in unread:
        if x.get('final') or x.get('gone'):      # 大きすぎるもの・もう無いものは、調べ直しても同じなので残さない
            c.execute('DELETE FROM unread WHERE site = ? AND path = ?', (x['site'], x['path']))
            if x.get('final'):
                first.append(x)
        elif c.execute('UPDATE unread SET reason = ?, tries = tries + 1 WHERE site = ? AND path = ?', (x['reason'], x['site'], x['path'])).rowcount == 0:
            c.execute('INSERT INTO unread(site, path, reason, at, tries, size) VALUES (?,?,?,?,1,?)',
                      (x['site'], x['path'], x['reason'], time.strftime('%Y-%m-%d %H:%M:%S'), sizes.get((x['site'], x['path']))))
            first.append(x)
    c.commit()
    return first


def level(e, ours_shas):
    """変化の重さ：ours（当社のデプロイと同じ中身）・data・quiet・note（記録だけ）・alert（知らせる）"""
    p = e['path']
    if e['kind'] in ('added', 'modified') and e.get('sha') in ours_shas:
        return 'ours'
    if match(p, POLICY['data_php']['paths']) and e['kind'] in ('added', 'modified'):
        return 'data'   # 中身は inspect で確かめる
    if match(p, POLICY['quiet']['paths']):
        return 'quiet'
    if e['kind'] == 'removed' or p.lower().endswith(NOTE_EXT) and e['kind'] in ('added', 'modified'):
        return 'note'
    return 'alert'


KIND_JA = {'added': '増えた', 'modified': '変わった', 'removed': '消えた', 'perm': '権限が変わった', 'mtime_rollback': '中身が変わったのに更新日時が古いまま'}


def mail(subject, body):
    E = os.environ
    msg = MIMEText(body, 'plain', 'utf-8')
    msg['Subject'] = subject
    msg['From'] = E.get('SMTP_FROM')
    msg['To'] = ALERT_TO
    with smtplib.SMTP_SSL(E.get('SMTP_HOST'), int(E.get('SMTP_PORT', '465')), context=ssl.create_default_context(), timeout=30) as s:
        s.login(E.get('SMTP_USER') or E.get('SMTP_FROM'), E['SMTP_PASSWORD'])
        s.send_message(msg)


def main():
    c = db()
    if '--report' in sys.argv:
        for r in c.execute('SELECT id, at, action, sec, files, events, theirs, findings, note FROM runs ORDER BY id DESC LIMIT 15'):
            print(r)
        n = c.execute('SELECT COUNT(*) FROM findings WHERE accepted IS NULL').fetchone()[0]
        print(f'まだ確かめていない疑い {n}件')
        for r in c.execute('SELECT site, path, rules, at FROM findings WHERE accepted IS NULL ORDER BY id DESC LIMIT 50'):
            print(' ', r)
        n = c.execute('SELECT COUNT(*) FROM unread').fetchone()[0]
        if n:
            print(f'中身を確かめられていないファイル {n}件（次の回に調べ直す）')
            for r in c.execute('SELECT site, path, reason, at, tries FROM unread ORDER BY at DESC LIMIT 50'):
                print(' ', r)
        return
    if '--accept' in sys.argv:
        i = sys.argv.index('--accept')
        why = sys.argv[i + 1] if len(sys.argv) > i + 1 else ''
        if not why:
            sys.exit('理由を書いてください（例：--accept "EspoCRM の正規ライブラリ"）')
        n = c.execute('UPDATE findings SET accepted = ? WHERE accepted IS NULL', (time.strftime('%Y-%m-%d %H:%M ') + why,)).rowcount
        c.commit()
        print(f'{n}件を確認済みにした')
        return
    if '--no-mail' not in sys.argv:
        # メールの設定が無いまま見張ると、見つけた変化を知らせられずに台帳だけ進んでしまう（2026-12-20）
        miss = [k for k in ('SMTP_HOST', 'SMTP_FROM', 'SMTP_PASSWORD') if not os.environ.get(k)]
        if miss:
            sys.exit(f'メールの設定が足りません（{", ".join(miss)}）。.env に書くか、試すだけなら --no-mail を付けてください')
        resend_pending(c)
    t0 = time.time()
    now = time.strftime('%Y-%m-%d %H:%M:%S')
    action = 'sweep' if '--sweep' in sys.argv else 'full' if '--full' in sys.argv else 'scan'
    run_id = c.execute('INSERT INTO runs(at, action) VALUES (?, ?)', (now, action)).lastrowid
    c.commit()
    ours_shas = local_shas(c)

    if action == 'sweep':
        cursor, sized, nfiles = '', [], 0
        while True:
            r = call('list', cursor=cursor)
            sized += [[s, p, size] for s, p, size, sha, *_ in r['rows'] if size and size <= 5 * 1024 * 1024 and sha not in ours_shas]
            nfiles += len(r['rows'])
            if not r['cursor']:
                break
            cursor = r['cursor']
        found, unread = [], []
        sizes = {(s, p): size for s, p, size in sized}
        items = [[s, p] for s, p, _ in sized]
        for k in range(0, len(items), 400):
            f, u, done = inspect(c, run_id, items[k:k + 400], ours_shas, sizes)
            found += f
            unread += keep_unread(c, u, done, sizes)
            print(f'  {min(k + 400, len(items))} / {len(items)}（見つかった {len(found)}）', flush=True)
        c.execute('UPDATE runs SET sec=?, files=?, events=0, theirs=?, findings=?, note=? WHERE id=?',
                  (round(time.time() - t0, 1), nfiles, len(items), len(found), '手元と同じ中身のものは除いて調べた' + (f'・中身を確かめられなかった {len(unread)}件' if unread else ''), run_id))
        c.commit()
        print(f'台帳の PHP など {nfiles}件のうち、手元に同じ中身が無い {len(items)}件を調べた。見つかった {len(found)}件')
        for x in found:
            print(' ', x)
        report(found, [], action, unread=unread)
        return

    try:
        r = call(action)
    except Exception as ex:  # noqa: BLE001
        unreachable(c, run_id, action, ex, t0)
        sys.exit(1)
    recovered(c, run_id)
    evs = r['events']
    nfiles = sum(v['files'] for v in r['sites'].values())
    theirs = []
    for e in evs:
        e['level'] = level(e, ours_shas)
        c.execute('INSERT INTO events(run_id, site, path, kind, sha, size, mtime, mode, old_mode, level) VALUES (?,?,?,?,?,?,?,?,?,?)',
                  (run_id, e['site'], e['path'], e['kind'], e.get('sha'), e.get('size'), e.get('mtime'), e.get('mode'), e.get('old_mode'), e['level']))
        if e['level'] == 'alert':
            theirs.append(e)
    c.commit()
    items = [[e['site'], e['path']] for e in evs if e['kind'] in ('added', 'modified')]
    seen = {tuple(x) for x in items}
    # 前の回に中身を確かめられなかったものも、一緒に調べ直す
    sizes = {(s, p): size for s, p, size in c.execute('SELECT site, path, size FROM unread ORDER BY tries, at LIMIT ?', (RETRY_MAX,))}
    items += [list(k) for k in sizes if k not in seen]
    sizes.update({(e['site'], e['path']): e.get('size') for e in evs if e['kind'] in ('added', 'modified')})
    found, unread, done = inspect(c, run_id, items, ours_shas, sizes)
    # 手元と同じ中身だと指紋で分かっているものは、取り寄せられなくても構わない
    same = {(e['site'], e['path']) for e in evs if e['level'] == 'ours'}
    done += [(x['site'], x['path']) for x in unread if (x['site'], x['path']) in same]
    unread = [x for x in unread if (x['site'], x['path']) not in same]
    reasons = {(x['site'], x['path']): x['reason'] for x in unread}
    for e in theirs:
        if e['kind'] != 'removed' and (e['site'], e['path']) in reasons:
            e['unread'] = reasons[(e['site'], e['path'])]
    told = {(e['site'], e['path']) for e in theirs}   # 上の「当社のデプロイではない変化」に書くもの
    told |= {(e['site'], e['path']) for e in evs if e['level'] == 'quiet' and reasons.get((e['site'], e['path']), '').startswith('5MB')}   # 作り直されるのがふつうの大きなファイルは記録だけ
    unread_new = [x for x in keep_unread(c, unread, done, sizes) if (x['site'], x['path']) not in told]
    base = [k for k, v in r['sites'].items() if v.get('baseline')]
    note = ('台帳を作成: ' + ','.join(base)) if base else ''
    if r['events_total'] > len(evs):
        note += f" 変化 {r['events_total']}件のうち {len(evs)}件だけ受け取った"
    n_unread = sum(1 for x in unread if not x.get('gone'))
    if n_unread:
        note += f' 中身を確かめられなかった {n_unread}件'
    c.execute('UPDATE runs SET sec=?, files=?, events=?, theirs=?, findings=?, note=? WHERE id=?',
              (round(time.time() - t0, 1), nfiles, r['events_total'], len(theirs), len(found), note.strip(), run_id))
    c.commit()
    print(f"{action}: {nfiles}件・変化 {r['events_total']}件（知らせる {len(theirs)}件）・見つかった {len(found)}件・サーバー {r['sec']}秒・全体 {time.time() - t0:.1f}秒 {note}")
    for e in evs[:40]:
        print(' ', e['level'], KIND_JA.get(e['kind'], e['kind']), e['site'] + e['path'])
    report(found, theirs, action, evs, unread_new)


FAIL_NOTE = '見張れなかった'
FAIL_MAIL_AT = 2   # 続けて何回見張れなかったら知らせるか（1回だけの通信の途切れでは知らせない）


def fail_streak(c, before_id):
    """この回より前に、続けて何回見張れていないか"""
    n = 0
    for (note,) in c.execute("SELECT note FROM runs WHERE action IN ('scan','full') AND id < ? ORDER BY id DESC LIMIT 1000", (before_id,)):
        if not (note or '').startswith(FAIL_NOTE):
            break
        n += 1
    return n


def send_or_keep(subject, body):
    """知らせを送る。送れなければ残して、次の回に送り直す"""
    if '--no-mail' in sys.argv:
        return
    try:
        mail(subject, body)
    except Exception as ex:  # noqa: BLE001
        c = db()
        c.execute('INSERT INTO pending_mail(at, subject, body, error) VALUES (?,?,?,?)',
                  (time.strftime('%Y-%m-%d %H:%M:%S'), subject, body, f'{type(ex).__name__}: {ex}'))
        c.commit()
        print(f'メールを送れませんでした（{type(ex).__name__}: {ex}）。次の回に送り直します', file=sys.stderr)
        return
    print('mailed:', ALERT_TO)


def unreachable(c, run_id, action, ex, t0):
    """見張り役を呼べなかった回を記録し、続けて FAIL_MAIL_AT 回になったときに1度だけ知らせる"""
    why = f'{type(ex).__name__}: {ex}'
    c.execute('UPDATE runs SET sec=?, note=? WHERE id=?', (round(time.time() - t0, 1), f'{FAIL_NOTE}（{why}）'[:300], run_id))
    c.commit()
    n = fail_streak(c, run_id) + 1
    print(f'{action}: {FAIL_NOTE}（{why}）・続けて {n}回', file=sys.stderr)
    if n == FAIL_MAIL_AT:
        send_or_keep(f'【Kurage Security Watch】見張りが止まっています（{time.strftime("%m/%d %H:%M")}）',
                     f'見張り役を続けて {n}回 呼べませんでした。このあいだの変化は見ていません。\n\n理由: {why}\n\n'
                     'サイトが開くか、見張り役と呼び出し口がサーバーに残っているかを確かめてください。直るまで、この知らせは繰り返しません。')


def recovered(c, run_id):
    n = fail_streak(c, run_id)
    if n >= FAIL_MAIL_AT:
        send_or_keep(f'【Kurage Security Watch】見張りが戻りました（{time.strftime("%m/%d %H:%M")}）',
                     f'続けて {n}回 呼べなかった見張り役が、また動いています。止まっていたあいだの変化は、この回でまとめて比べます。')


def report(found, theirs, action, evs=(), unread=()):
    if '--no-mail' in sys.argv or not (found or theirs or unread):
        return
    lines = []
    if found:
        lines.append(f'■ 不正なプログラムの疑い {len(found)}件（YARA: php-malware-finder）')
        for x in found[:50]:
            lines.append(f"  https://{x['site']}{x['path']}  {' '.join(x['rules'])}{'（手元にも同じ中身あり）' if x['ours'] else ''}")
        lines.append('')
    if theirs:
        lines.append(f'■ 当社のデプロイではない変化 {len(theirs)}件（PHP・JavaScript・.htaccess など。手元に同じ中身のファイルが無い）')
        for e in theirs[:80]:
            lines.append(f"  {KIND_JA.get(e['kind'], e['kind'])}  {e['site']}{e['path']}  {e.get('mtime', '')} 権限{e.get('mode', '')}"
                         + (f"（前 {e['old_mode']}）" if e.get('old_mode') else '')
                         + (f"  ※中身を確かめられませんでした（{e['unread']}）" if e.get('unread') else ''))
        n = sum(1 for e in theirs if e.get('unread'))
        if n:
            lines.append(f'  ※の付いた変化 {n}件は、不正なプログラムかどうかをまだ見ていません。')
        lines.append('')
    if unread:
        lines.append(f'■ 中身を確かめられませんでした {len(unread)}件（変化はありましたが、不正なプログラムかどうかをまだ見ていません）')
        for x in unread[:50]:
            lines.append(f"  {x['site']}{x['path']}  {x['reason']}")
        lines.append('')
    if any(not x.get('final') for x in unread) or any(e.get('unread') for e in theirs):
        lines.append('取り寄せられなかったものは、次の回から自動で調べ直します。疑いがあれば知らせます。調べ直しても取れないあいだは、記録（--report）に残ります。5MB を超えるものは調べ直さないので、サーバーで確かめてください。')
        lines.append('')
    rest = {}
    for e in evs:
        if e['level'] != 'alert':
            rest[e['level']] = rest.get(e['level'], 0) + 1
    if rest:
        ja = {'ours': '当社のデプロイと同じ中身', 'data': 'データ入れの PHP（止めの1行を確認済み）', 'quiet': '作り直されるのがふつうのもの', 'note': 'HTML などの変化・消えたもの'}
        lines.append('（ほかに記録だけしたもの：' + '・'.join(f'{ja[k]} {n}件' for k, n in rest.items()) + '）')
    lines.append('')
    lines.append(f'確認: cd {ROOT} && .venv/bin/python scripts/watch.py --report')
    head = '不正なプログラムの疑い' if found else '見慣れない変化' if theirs else '中身を確かめられない変化'
    subject = f'【Kurage Security Watch】{head}（{action}・{time.strftime("%m/%d %H:%M")}）'
    body = '\n'.join(lines)
    try:
        mail(subject, body)
    except Exception as ex:  # noqa: BLE001
        # 送れなかった知らせは捨てずに残し、次の回の最初に送り直す（台帳はもう進んでいるので、ここで失うと二度と知らせられない）
        c = db()
        c.execute('INSERT INTO pending_mail(at, subject, body, error) VALUES (?,?,?,?)',
                  (time.strftime('%Y-%m-%d %H:%M:%S'), subject, body, f'{type(ex).__name__}: {ex}'))
        c.commit()
        print(f'メールを送れませんでした（{type(ex).__name__}: {ex}）。次の回に送り直します', file=sys.stderr)
        sys.exit(1)
    print('mailed:', ALERT_TO)


def resend_pending(c):
    """前の回に送れなかった知らせを送り直す。送れたものから消す"""
    for i, at, subject, body in c.execute('SELECT id, at, subject, body FROM pending_mail ORDER BY id').fetchall():
        try:
            mail(subject + '（送り直し）', f'※ {at} に送れなかった知らせです。\n\n' + body)
        except Exception as ex:  # noqa: BLE001
            print(f'前の回の知らせをまだ送れません（{type(ex).__name__}: {ex}）', file=sys.stderr)
            return
        c.execute('DELETE FROM pending_mail WHERE id = ?', (i,))
        c.commit()
        print('mailed (resend):', ALERT_TO)


if __name__ == '__main__':
    main()
