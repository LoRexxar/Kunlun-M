#!/usr/bin/env python3
"""Findings audit tool: cluster inspection + verdict write-back (Kunlun-M DB).

Read-only by default; `apply` is the only writer and supports --dry-run.

Usage:
  audit_findings.py clusters --rule 1004 [--min-count 1] [--limit 40] [--top-ids 3]
  audit_findings.py row --id 7192                # full chain for one finding
  audit_findings.py apply --file verdicts.json [--dry-run]

verdicts.json format:
  [{"rule":"1004","signature":"cross-file property store ...","status":"fp",
    "notes":"...", "ids":[7192,7193]}]
  - status: tp | fp | stale
  - ids: explicit row ids; or "all_in_signature": true to apply to every active
    row with that (cvi_id, result_type) signature.
"""
import argparse
import json
import os
import re
import sqlite3
import sys
import uuid
from datetime import datetime

DB = os.environ.get(
    "KUNLUN_DB", "/home/ubuntu/.hermes/hermes-agent/Kunlun-M/db/kunlun.db"
)
ACTOR = "audit-20261211"


def _pattern(code):
    import hashlib
    code = re.sub(r"'[^']*'|\"[^\"]*\"", "STR", code)
    code = re.sub(r"\$\w+", "$V", code)
    code = re.sub(r"\b\d+\b", "N", code)
    return hashlib.md5(" ".join(code.split()).encode()).hexdigest()


def connect(ro=True):
    uri = f"file:{DB}?mode=ro" if ro else f"file:{DB}"
    return sqlite3.connect(uri, uri=True, timeout=30)


def cmd_clusters(args):
    c = connect()
    q = """select cvi_id, result_type, count(*) n,
                  sum(case when verification_status='' then 1 else 0 end) unv,
                  sum(case when verification_status='stale' then 1 else 0 end) st,
                  sum(case when verification_status in ('tp','TP') then 1 else 0 end) tp,
                  sum(case when verification_status='fp' then 1 else 0 end) fp,
                  min(id), max(id)
           from index_scanresulttask
           where is_active=1 and cvi_id=? group by 1,2"""
    rows = c.execute(q, (args.rule,)).fetchall()
    rows.sort(key=lambda r: -r[2])
    out = []
    for cvi, sig, n, unv, st, tp, fp, lo, hi in rows[: args.limit]:
        if n < args.min_count:
            continue
        ids = [
            r[0]
            for r in c.execute(
                "select id from index_scanresulttask where is_active=1 and cvi_id=? and result_type=? limit ?",
                (cvi, sig, args.top_ids),
            )
        ]
        samples = []
        for vid in ids:
            chain = c.execute(
                """select node_label, node_name, file_path, lineno, source_code
                   from taint_chain where vul_result=? order by chain_index, step_order limit 3""",
                (vid,),
            ).fetchall()
            samples.append(
                [
                    {
                        "label": lab,
                        "name": name,
                        "file": fp_,
                        "line": ln,
                        "code": (sc or "")[:300],
                    }
                    for lab, name, fp_, ln, sc in chain
                ]
            )
        out.append(
            {
                "rule": cvi,
                "signature": sig,
                "count": n,
                "unverified": unv,
                "stale": st,
                "tp": tp,
                "fp": fp,
                "id_range": [lo, hi],
                "sample_ids": ids,
                "chains": samples,
            }
        )
    json.dump(out, sys.stdout, ensure_ascii=False, indent=1)
    print()


def cmd_row(args):
    c = connect()
    row = c.execute(
        """select id, cvi_id, result_type, vulfile_path, verification_status,
                  verification_notes, scan_task_id from index_scanresulttask where id=?""",
        (args.id,),
    ).fetchone()
    if not row:
        print("not found")
        return
    keys = ["id", "cvi", "result_type", "vulfile", "status", "notes", "task"]
    out = {"finding": dict(zip(keys, row))}
    out["chain"] = [
        {"label": l, "name": n, "file": f, "line": ln, "code": (sc or "")[:400]}
        for l, n, f, ln, sc in c.execute(
            """select node_label, node_name, file_path, lineno, source_code
               from taint_chain where vul_result=? order by chain_index, step_order limit 12""",
            (args.id,),
        )
    ]
    print(json.dumps(out, ensure_ascii=False, indent=1))


def cmd_apply(args):
    with open(args.file) as fh:
        spec = json.load(fh)
    c = connect(ro=False)
    now = datetime.utcnow().isoformat(" ")
    total = 0
    event_columns = {row[1].lower() for row in c.execute("PRAGMA table_info(verdict_event)")}
    has_origin = "origin_key" in event_columns
    result_columns = {row[1].lower() for row in c.execute("PRAGMA table_info(index_scanresulttask)")}
    has_unconfirm = "is_unconfirm" in result_columns
    c.execute("BEGIN" if args.dry_run else "BEGIN IMMEDIATE")
    try:
        for item in spec:
            rule, sig, status, notes = (
                item["rule"],
                item["signature"],
                item["status"],
                item.get("notes", ""),
            )
            assert status in ("tp", "fp", "stale"), status
            if item.get("all_in_signature"):
                ids = [
                    r[0]
                    for r in c.execute(
                        "select id from index_scanresulttask where is_active=1 and cvi_id=? and result_type=?",
                        (rule, sig),
                    )
                ]
            else:
                ids = item["ids"]
            for vid in ids:
                old = c.execute(
                    "select verification_status, cvi_id, scan_project_id, source_code from index_scanresulttask where id=?",
                    (vid,),
                ).fetchone()
                if not old:
                    continue
                already = c.execute(
                    """select 1 from verdict_event
                       where vul_id=? and source='audit' and actor=? and new_status=? and notes=?
                       limit 1""",
                    (vid, ACTOR, status, notes),
                ).fetchone()
                if already and old[0] == status:
                    continue
                unconfirm = status not in ("tp", "fp")
                if has_unconfirm:
                    c.execute(
                        """update index_scanresulttask
                           set verification_status=?, verified_by=?, verified_at=?,
                               verification_notes=?, is_unconfirm=?
                           where id=?""",
                        (status, ACTOR, now, notes, 1 if unconfirm else 0, vid),
                    )
                else:
                    c.execute(
                        """update index_scanresulttask
                           set verification_status=?, verified_by=?, verified_at=?, verification_notes=?
                           where id=?""",
                        (status, ACTOR, now, notes, vid),
                    )
                pattern_hash = _pattern(old[3] or "")
                values = [
                    vid, old[0], status, "audit", ACTOR, notes,
                    old[1], old[2], pattern_hash, now,
                ]
                if has_origin:
                    c.execute(
                        """insert into verdict_event
                           (vul_id, old_status, new_status, source, actor, notes, cvi_id,
                            scan_project_id, pattern_hash, created_at, origin_key)
                           values (?,?,?,?,?,?,?,?,?,?,?)""",
                        values + [uuid.uuid4().hex],
                    )
                else:
                    c.execute(
                        """insert into verdict_event
                           (vul_id, old_status, new_status, source, actor, notes, cvi_id,
                            scan_project_id, pattern_hash, created_at)
                           values (?,?,?,?,?,?,?,?,?,?)""", values)
                total += 1
    except Exception:
        c.rollback()
        raise
    if args.dry_run:
        c.rollback()
        print(f"DRY-RUN would update {total} rows")
    else:
        c.commit()
        print(f"updated {total} rows")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p1 = sub.add_parser("clusters")
    p1.add_argument("--rule", required=True)
    p1.add_argument("--min-count", type=int, default=1)
    p1.add_argument("--limit", type=int, default=40)
    p1.add_argument("--top-ids", type=int, default=3)
    p1.set_defaults(fn=cmd_clusters)
    p2 = sub.add_parser("row")
    p2.add_argument("--id", type=int, required=True)
    p2.set_defaults(fn=cmd_row)
    p3 = sub.add_parser("apply")
    p3.add_argument("--file", required=True)
    p3.add_argument("--dry-run", action="store_true")
    p3.set_defaults(fn=cmd_apply)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
