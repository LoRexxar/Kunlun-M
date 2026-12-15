#!/usr/bin/env python3
"""Migrate verification verdicts onto superseded/rescanned rows.

anchor_baseline.py (and any re-scan) creates a NEW task for the same
target and deactivates the old rows (vul_hash dedup).  The verdict lives
on the old row — the fresh rows come back with verification_status='' —
so a re-scan silently discards every judgment made against that target
(observed 2026-12-14: osticket re-scan reset 716 fp rows to blank).

This tool copies the verdict (status/notes/verified_by/verified_at) from
the most recent judged row with the same (target_path, cvi_id,
vulfile_path) onto unjudged active rows of the latest task, and records
the copy in verdict_event (source='migration').

Usage: python3 tools/verdict_migrate.py [--dry-run] [--target-like %t-osticket%]
"""
import argparse
import sqlite3
from collections import Counter
from datetime import datetime

DB = "db/kunlun.db"
ACTOR = "verdict-migrate"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--target-like", default=None)
    a = ap.parse_args()

    c = sqlite3.connect(DB, timeout=60)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    like = (" and t.target_path like ?") if a.target_like else ""
    args = (a.target_like,) if a.target_like else ()

    unjudged = c.execute(
        f"""select r.id, r.cvi_id, r.vulfile_path, t.target_path, r.scan_project_id
            from index_scanresulttask r join index_scantask t on t.id=r.scan_task_id
            where r.is_active=1 and (
                r.verification_status='' or r.verification_status is null
                or exists (
                    select 1 from verdict_event e
                     where e.vul_id=r.id
                       and e.new_status in ('fp','tp','verified','confirmed')
                       and e.id=(select max(e2.id) from verdict_event e2 where e2.vul_id=r.id)
                       and coalesce(r.verification_status,'') <> e.new_status))
            {like}""", args).fetchall()
    print(f"unjudged active rows: {len(unjudged)}")

    moved = Counter()
    for rid, rule, vp, target, proj in unjudged:
        # 优先自愈：行自身的最新事件就是权威判定（扫描迁移会把 status
        # 重置为 stale/空，但 verdict_event 不受影响——三次实测：task
        # 10282/10284/10288 重扫后 716/717 行被改写）。
        src = c.execute(
            """select new_status, notes, actor, created_at
               from verdict_event
               where vul_id=? and new_status in ('fp','tp','verified','confirmed')
               order by id desc limit 1""",
            (rid,)).fetchone()
        if not src or not src[0]:
            src = c.execute(
                """select verification_status, verification_notes, verified_by, verified_at
                   from index_scanresulttask r join index_scantask t on t.id=r.scan_task_id
                   where t.target_path=? and r.cvi_id=? and r.vulfile_path=?
                     and r.verification_status<>'' and coalesce(r.verified_by,'')<>''
                   order by r.id desc limit 1""",
                (target, rule, vp)).fetchone()
        if not src or not src[0]:
            # 回退：同 target 的已判行常被重扫取代（状态被清空），从
            # verdict_event 事件流重放（审计判定逐条留痕，source 按行匹配）。
            ev = c.execute(
                """select e.new_status, e.notes, e.actor
                   from verdict_event e
                   join index_scanresulttask r0 on r0.id=e.vul_id
                   join index_scantask t0 on t0.id=r0.scan_task_id
                   where e.cvi_id=? and r0.vulfile_path=?
                     and e.new_status in ('fp','tp','verified','confirmed')
                     and (t0.target_path=? or r0.scan_project_id=?)
                   order by e.id desc limit 1""",
                (rule, vp, target, proj)).fetchone()
            if ev and ev[0]:
                src = (ev[0], ev[1], ev[2], None)
        if not src or not src[0]:
            continue
        status, notes, by, at = src
        if a.dry_run:
            moved[status] += 1
            continue
        c.execute(
            """update index_scanresulttask
               set verification_status=?, verification_notes=?, verified_by=?,
                   verified_at=? where id=?""",
            (status, notes, by, at or now, rid))
        c.execute(
            """insert into verdict_event
               (vul_id, old_status, new_status, source, actor, notes, cvi_id,
                scan_project_id, pattern_hash, created_at)
               values (?,?,?,?,?,?,?,?,?,?)""",
            (rid, '', status, 'migration', ACTOR,
             f"verdict carried over from superseded row ({target})", rule, 0, '', now))
        moved[status] += 1

    if not a.dry_run:
        c.commit()
    print(("DRY-RUN would migrate: " if a.dry_run else "migrated: ") + str(dict(moved)))
    print("active by status:", c.execute(
        "select verification_status,count(*) from index_scanresulttask "
        "where is_active=1 group by 1 order by 2 desc").fetchall())


if __name__ == "__main__":
    main()
