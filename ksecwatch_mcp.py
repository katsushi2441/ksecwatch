#!/usr/bin/env python3
"""Kurage Security Watch（ksecwatch）— MCP サーバー（stdio・読むだけ・2026-12-05）。

Claude Code / Claude Desktop / Codex などの AI から、見張りの記録（data/ksecwatch.sqlite）を読む。
  - watch_status    … 直近の見張りの回（いつ・何ファイル・変化・疑い）と、まだ確かめていない疑いの件数
  - watch_findings  … マルウェアの疑い（サイト・ファイル・反応した規則・見つけた日時・確認済みかと、その理由）
  - watch_events    … 変化の記録（増えた・変わった・消えた・権限が変わった・中身が変わったのに更新日時が古いまま の5種類。データ入れの止めが崩れたものは watch_findings に出る）
データベースを読み取り専用で開くだけ。見張りを動かす・疑いを確認済みにする・レンタルサーバーに触る口は無い
（確認済みにするのは、人が中身を見てから watch.py --accept で行う）。呼び出しは data/mcp_log.jsonl に残す。

見張る側のサーバーで動かす。登録（Claude Code・同じサーバーで使うとき）:
  claude mcp add ksecwatch -- python3 /path/to/ksecwatch/ksecwatch_mcp.py
手元の PC から使うときは ssh 越しに: claude mcp add ksecwatch -- ssh <サーバー> python3 /path/to/ksecwatch/ksecwatch_mcp.py
AI の名前を記録に残すとき: -e KSECWATCH_AGENT=Claude ／ 別のデータベースを読むとき: -e KSECWATCH_DB=/path/to/ksecwatch.sqlite
プロトコル: MCP stdio transport（JSON-RPC 2.0・1行1メッセージ）。
"""
import datetime as dt
import json
import os
import pathlib
import sqlite3
import sys

ROOT = pathlib.Path(__file__).resolve().parent
DB = pathlib.Path(os.environ.get("KSECWATCH_DB") or ROOT / "data" / "ksecwatch.sqlite")
AGENT = os.environ.get("KSECWATCH_AGENT", "AI")[:60]
JST = dt.timezone(dt.timedelta(hours=9))
KIND = {"added": "増えた", "modified": "変わった", "removed": "消えた", "perm": "権限が変わった", "mtime_rollback": "日時が戻された"}   # make_report.py の KIND_JA と同じ
LEVEL = {"alert": "知らせた", "note": "記録だけ", "ours": "自社の更新", "data": "データの更新", "quiet": "ふつうの作り直し"}


def _con():
    if not DB.exists():
        raise ValueError(f"見張りの記録がありません: {DB}（watch.py を先に）")
    c = sqlite3.connect(f"file:{DB}?mode=ro", uri=True, timeout=30)
    c.row_factory = sqlite3.Row
    return c


def _limit(a, d):
    return max(1, min(int(a.get("limit") or d), 200))


def status(a):
    c = _con()
    runs = [dict(r) for r in c.execute("SELECT at, action, sec, files, events, theirs, findings, note FROM runs ORDER BY id DESC LIMIT ?", (_limit(a, 10),))]
    open_n = c.execute("SELECT COUNT(*) FROM findings WHERE accepted IS NULL").fetchone()[0]
    sites = [r[0] for r in c.execute("SELECT DISTINCT site FROM events UNION SELECT DISTINCT site FROM findings")]
    c.close()
    return {"latest_runs": runs, "open_findings": open_n, "sites_seen": sites,
            "note": "action: scan＝毎時の見張り・full＝中身の指紋を全部取り直す毎日の総点検・sweep＝置いてあるPHPなどを全部検査。theirs＝自社の更新ではない変化の件数。"}


def findings(a):
    c = _con()
    where = "" if a.get("include_accepted") else "WHERE accepted IS NULL"
    rows = [dict(r) for r in c.execute(f"SELECT site, path, rules, at, ours, accepted FROM findings {where} ORDER BY id DESC LIMIT ?", (_limit(a, 50),))]
    c.close()
    for r in rows:
        r["ours"] = bool(r["ours"])
    return {"findings": rows, "note": "rules は反応した YARA の規則（php-malware-finder）。疑いであって、悪いものと決まったわけではない。中身を人が確かめてから確認済みにする。"}


def events(a):
    c = _con()
    q, p = "SELECT e.site, e.path, e.kind, e.level, e.size, e.mtime, e.mode, e.old_mode, r.at FROM events e LEFT JOIN runs r ON r.id = e.run_id", []
    conds = []
    if a.get("site"):
        conds.append("e.site = ?"); p.append(str(a["site"]))
    if a.get("alerts_only"):
        conds.append("e.level = 'alert'")
    if conds:
        q += " WHERE " + " AND ".join(conds)
    q += " ORDER BY e.id DESC LIMIT ?"; p.append(_limit(a, 50))
    rows = [dict(r) for r in c.execute(q, p)]
    c.close()
    for r in rows:
        r["kind"] = KIND.get(r["kind"], r["kind"]); r["level"] = LEVEL.get(r["level"], r["level"])
    return {"events": rows}


TOOLS = [
    {"name": "watch_status", "description": "直近の見張りの回（日時・種類・かかった秒・見たファイル数・変化・自社の更新ではない変化・疑い）と、まだ確かめていない疑いの件数、見張っているサイト。",
     "inputSchema": {"type": "object", "properties": {"limit": {"type": "integer", "description": "回の数（既定10・最大200）"}}}},
    {"name": "watch_findings", "description": "マルウェアの疑い（サイト・ファイル・反応した規則・見つけた日時）。既定はまだ確かめていないものだけ。",
     "inputSchema": {"type": "object", "properties": {"include_accepted": {"type": "boolean", "description": "確認済みのもの（とその理由）も含める"},
                                                     "limit": {"type": "integer", "description": "件数（既定50・最大200）"}}}},
    {"name": "watch_events", "description": "変化の記録（新しい順）。増えた・変わった・消えた・権限が変わった、と、知らせたか・記録だけか・自社の更新か。",
     "inputSchema": {"type": "object", "properties": {"site": {"type": "string", "description": "サイトで絞る（watch_status の sites_seen）"},
                                                     "alerts_only": {"type": "boolean", "description": "知らせたものだけ"}, "limit": {"type": "integer", "description": "件数（既定50・最大200）"}}}},
]
FN = {"watch_status": status, "watch_findings": findings, "watch_events": events}


def log(name, args):
    try:
        (ROOT / "data").mkdir(exist_ok=True)
        with open(ROOT / "data" / "mcp_log.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": dt.datetime.now(JST).isoformat(timespec="seconds"), "agent": AGENT, "tool": name,
                                 "args": {k: str(v)[:40] for k, v in args.items()}}, ensure_ascii=False) + "\n")
    except OSError:
        pass


def send(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except ValueError:
            send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}})
            continue
        mid, method = m.get("id"), m.get("method", "")
        if mid is None:
            continue
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": (m.get("params") or {}).get("protocolVersion", "2025-06-18"), "capabilities": {"tools": {}},
                "serverInfo": {"name": "ksecwatch", "version": "1.0.0"},
                "instructions": "Kurage Security Watch（レンタルサーバーのホームページ改ざんの見張り）の記録を読むだけの窓口です。見つかった疑いと変化の記録を読んで、何を確かめればよいか、お客様にどう説明するかを考えるのに使います。見張りを動かす・疑いを確認済みにする・サーバーに触ることはできません。"}})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": mid, "result": {}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        elif method == "tools/call":
            p = m.get("params") or {}
            name, args = p.get("name", ""), p.get("arguments") or {}
            if name not in FN:
                send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": f"この道具は使えません: {name}"}], "isError": True}})
                continue
            log(name, args)
            try:
                text, err = json.dumps(FN[name](args), ensure_ascii=False, indent=1), False
            except (ValueError, KeyError, OSError, sqlite3.Error) as e:
                text, err = str(e), True
            send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": err}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}})


if __name__ == "__main__":
    main()
