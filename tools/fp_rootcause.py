#!/usr/bin/env python3
"""FP root-cause aggregation for the Kunlun-M findings DB (read-only).

Buckets active fp findings by the engine's own result_type prefix (the
mechanism that produced them), then cross-tabs with rule and with the
verification notes, so the dominant FP factories are visible without
sampling 12k rows by hand.

Usage:
    python3 tools/fp_rootcause.py                # markdown to stdout
    python3 tools/fp_rootcause.py --rule 1000    # drill into one rule
    python3 tools/fp_rootcause.py --json         # machine readable
"""
import argparse
import collections
import json
import os
import re
import sqlite3

DB = os.environ.get("KUNLUN_DB", os.path.join(os.path.dirname(__file__), "..", "db", "kunlun.db"))

# result_type prefixes -> engine mechanism.  Order matters: longest first.
MECHANISMS = [
    ("unresolved call passthrough", "未解析调用透传", "graph_analyzer.py:8280"),
    ("receiver passthrough", "接收者透传", "graph_analyzer.py (receiver walk)"),
    ("cross-file property store", "跨文件属性存储", "scanner.py:3221 / graph_analyzer.py:4975"),
    ("presence-of-sink", "仅汇点存在即报", "scanner.py:3410"),
    ("source function", "源函数（DB/框架）", "source_discovery.py"),
    ("superglobal", "超全局下标/成员链", "source_discovery.py"),
    ("framework", "框架依赖", "source_discovery.py"),
]


def classify(result_type):
    t = (result_type or "").strip().lower()
    if not t:
        return ("(空)", "无 result_type", "")
    for key, label, anchor in MECHANISMS:
        if t.startswith(key):
            return (key, label, anchor)
    return (re.split(r"[:：(]", t)[0][:40], "其它", "")


def fetch(conn, rule=None):
    q = ("select cvi_id, result_type, coalesce(verification_notes,''), coalesce(verified_by,'') "
         "from index_scanresulttask where is_active=1 and verification_status='fp'")
    args = ()
    if rule:
        q += " and cvi_id=?"
        args = (rule,)
    return conn.execute(q, args).fetchall()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rule")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--top", type=int, default=12)
    a = ap.parse_args()

    conn = sqlite3.connect(f"file:{os.path.abspath(DB)}?mode=ro", uri=True)
    rows = fetch(conn, a.rule)
    total = len(rows)

    by_mech = collections.Counter()
    by_rule_mech = collections.defaultdict(collections.Counter)
    rule_total = collections.Counter()
    for rule, rt, notes, vb in rows:
        key, label, anchor = classify(rt)
        by_mech[(label, anchor)] += 1
        by_rule_mech[rule][label] += 1
        rule_total[rule] += 1

    if a.json:
        print(json.dumps({
            "total": total,
            "mechanisms": [{"mechanism": k[0], "anchor": k[1], "count": v}
                           for k, v in by_mech.most_common()],
            "by_rule": {r: dict(c.most_common(3)) for r, c in
                        sorted(by_rule_mech.items(), key=lambda kv: -rule_total[kv[0]])[:a.top]},
        }, ensure_ascii=False, indent=1))
        return

    print(f"# active fp = {total}{'  (rule ' + a.rule + ')' if a.rule else ''}\n")
    print("| 机制 | 条数 | 占比 | 生成点 |")
    print("|---|---|---|---|")
    for (label, anchor), n in by_mech.most_common(10):
        print(f"| {label} | {n} | {n / total:.1%} | `{anchor}` |")

    print("\n| 规则 | fp | 主导机制 | 次导 |")
    print("|---|---|---|---|")
    for rule, cnt in sorted(rule_total.items(), key=lambda kv: -kv[1])[:a.top]:
        top2 = by_rule_mech[rule].most_common(2)
        first = f"{top2[0][0]} ({top2[0][1]})" if top2 else "-"
        second = f"{top2[1][0]} ({top2[1][1]})" if len(top2) > 1 else "-"
        print(f"| {rule} | {cnt} | {first} | {second} |")


if __name__ == "__main__":
    main()
