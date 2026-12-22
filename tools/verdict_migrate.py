#!/usr/bin/env python3
"""按显式任务清单回迁判定，使用方法见 FP核账.md。"""
import argparse
import hashlib
import json
import re
import sqlite3
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

if __package__:
    from .fp_compare import identity, valid_id
else:
    from fp_compare import identity, valid_id

DB = "db/kunlun.db"
ACTOR = "verdict-migrate"
FINAL = {"fp", "tp", "verified", "confirmed"}


def pattern(code):
    # 与 web.pattern_suggest._norm_pattern 一致，仅校验事件，不作为身份键。
    code = re.sub(r"'[^']*'|\"[^\"]*\"", "STR", code)
    code = re.sub(r"\$\w+", "$V", code)
    code = re.sub(r"\b\d+\b", "N", code)
    return hashlib.md5(" ".join(code.split()).encode()).hexdigest()


def timestamp(value):
    # Django USE_TZ 下 SQLite 保存无时区的 UTC 日期时间。
    try:
        dt = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def successful(row):
    start, end = timestamp(row["task_created"]), timestamp(row["finished_at"])
    return (row["is_finished"] == 1 and row["exit_code"] == 0
            and row["project_id"] == row["scan_project_id"]
            and start and end and start <= end)


def valid_event(row, cutoff):
    when = timestamp(row["created_at"])
    return (row["event_source"] and row["event_source"].strip()
            and row["event_source"] not in ("undo", "migration", "inherit-rescan")
            and when and when < cutoff
            and row["new_status"] in FINAL and row["event_rule"] == row["cvi_id"]
            and row["event_project"] == row["scan_project_id"]
            and row["pattern_hash"] == pattern(row["source_code"])
            and row["actor"] and row["actor"].strip())


def full_identity(row):
    language, value = row.get("language"), row.get("vul_hash")
    if (isinstance(language, str) and language.strip() and isinstance(value, str)
            and re.fullmatch("[0-9a-f]{32}", value)):
        return language, value


def matches_snapshot(snapshot, row, key):
    if identity(snapshot) != key:
        return False
    # 显式冻结的字段必须可核对，旧快照没有这些字段时维持原有同 ID 语义。
    if "language" in snapshot:
        language = snapshot["language"]
        if not isinstance(language, str) or not language.strip() or language != row.get("language"):
            return False
    if "vul_hash" in snapshot:
        if not full_identity(row) or snapshot["vul_hash"] != row["vul_hash"]:
            return False
    return True


def plan(c, tasks, sources, snapshot, target_like):
    if not tasks or tasks & sources or not all(map(valid_id, tasks | sources)):
        raise ValueError("请指定有效且不重叠的任务")
    frozen = {}
    for row in snapshot:
        if not valid_id(row["id"]) or row["id"] in frozen:
            raise ValueError("快照 ID 无效或重复")
        frozen[row["id"]] = row

    history, active = defaultdict(list), defaultdict(list)
    ids = sorted(tasks | sources)
    params = ",".join("?" for _ in ids)
    columns = {column[1].lower() for column in c.execute("PRAGMA table_info(index_scanresulttask)")}
    event_columns = {column[1].lower() for column in c.execute("PRAGMA table_info(verdict_event)")}
    # 只允许两列都不存在的历史库沿用旧规则。残缺结构或空值不降级。
    modern = bool(columns & {"language", "vul_hash"})
    extra = ", r.language, r.vul_hash" if {"language", "vul_hash"} <= columns else ""
    event_origin = (", e.origin_key event_origin_key"
                    if "origin_key" in event_columns else ", '' event_origin_key")
    rows = c.execute(f"""
        SELECT r.id, r.scan_task_id, r.scan_project_id, r.cvi_id, r.vulfile_path,
               r.source_code, r.verification_status, r.is_active, t.target_path,
               t.project_id, t.is_finished, t.exit_code, t.finished_at, t.created_at task_created,
               e.id event_id, e.new_status, e.actor, e.notes, e.created_at, e.source event_source,
               e.scan_project_id event_project, e.cvi_id event_rule,
               e.pattern_hash{event_origin}{extra}
        FROM index_scanresulttask r JOIN index_scantask t ON t.id=r.scan_task_id
        LEFT JOIN verdict_event e ON e.id=(
            SELECT MAX(id) FROM verdict_event WHERE vul_id=r.id)
        WHERE r.scan_task_id IN ({params}) AND (? IS NULL OR t.target_path LIKE ?)
        """, [*ids, target_like, target_like])
    names = [col[0] for col in rows.description]
    for values in rows:
        row = dict(zip(names, values))
        key = identity(row)
        target = row["target_path"]
        if not key or not target or not target.strip():
            continue
        if row["scan_task_id"] in sources:
            history[target, key].append(row)
        elif row["is_active"]:
            active[target, key].append(row)

    for (target, key), candidates in active.items():
        if len(candidates) != 1:
            continue
        row = candidates[0]
        if not successful(row):
            continue
        cutoff = timestamp(row["task_created"])
        old = row["verification_status"] or ""
        if old not in ("", "stale"):
            continue
        previous = history[target, key]
        if len(previous) > 1:
            continue
        src = previous[0] if previous else None
        if src:
            if (not successful(src) or src["scan_task_id"] >= row["scan_task_id"]
                    or timestamp(src["finished_at"]) > cutoff or not valid_event(src, cutoff)
                    or timestamp(src["created_at"]) < timestamp(src["task_created"])
                    or (src["id"] in frozen and not matches_snapshot(frozen[src["id"]], src, key))
                    or src["verification_status"] not in (None, "", src["new_status"])):
                continue
        if row["event_id"] is not None:
            # 任何末事件都阻断跨行回退。旧事件没有完整位置与代码，另核冻结身份。
            if not matches_snapshot(frozen.get(row["id"]), row, key) or not valid_event(row, cutoff):
                continue
            if src and src["new_status"] != row["new_status"]:
                continue
            src = row
        elif not src or old or row["id"] in frozen:
            continue
        elif modern and (not full_identity(src) or full_identity(src) != full_identity(row)):
            continue
        yield row, src


def migrate(c, tasks, sources=(), snapshot=(), target_like=None, dry_run=False):
    moved = Counter()
    event_columns = {row[1].lower() for row in c.execute("PRAGMA table_info(verdict_event)")}
    has_origin = "origin_key" in event_columns
    result_columns = {row[1].lower() for row in c.execute("PRAGMA table_info(index_scanresulttask)")}
    has_unconfirm = "is_unconfirm" in result_columns
    with c:
        c.execute("BEGIN" if dry_run else "BEGIN IMMEDIATE")
        now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat(" ")
        for row, src in plan(c, set(tasks), set(sources), snapshot, target_like):
            status = src["new_status"]
            moved[status] += 1
            if dry_run:
                continue
            if has_unconfirm:
                c.execute("""UPDATE index_scanresulttask SET verification_status=?,
                             verification_notes=?, verified_by=?, verified_at=?,
                             is_unconfirm=? WHERE id=?""",
                          (status, src["notes"] or "", src["actor"], src["created_at"],
                           0 if status in ("fp", "tp") else 1, row["id"]))
            else:
                c.execute("""UPDATE index_scanresulttask SET verification_status=?,
                             verification_notes=?, verified_by=?, verified_at=? WHERE id=?""",
                          (status, src["notes"] or "", src["actor"], src["created_at"], row["id"]))
            origin = "同 ID 历史回放" if row is src else f"来源任务 {src['scan_task_id']}"
            values = [
                row["id"], row["verification_status"] or "", status, "migration", ACTOR,
                f"{origin}，行 {src['id']}，事件 {src['event_id']}，目标任务 {row['scan_task_id']}",
                row["cvi_id"], row["scan_project_id"], src["pattern_hash"], now,
            ]
            if has_origin:
                source_origin = (src.get("event_origin_key") or "").strip()
                if source_origin:
                    origin_key = source_origin[:64]
                else:
                    seed = "{}:{}:{}:{}:{}".format(
                        src.get("id"), src.get("event_id"), status,
                        src.get("pattern_hash") or "", src.get("created_at") or "")
                    origin_key = "m:" + hashlib.sha256(
                        seed.encode("utf-8")).hexdigest()[:62]
                c.execute("""INSERT INTO verdict_event
                             (vul_id, old_status, new_status, source, actor, notes, cvi_id,
                              scan_project_id, pattern_hash, created_at, origin_key)
                             VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                          values + [origin_key])
            else:
                c.execute("""INSERT INTO verdict_event
                             (vul_id, old_status, new_status, source, actor, notes, cvi_id,
                              scan_project_id, pattern_hash, created_at)
                             VALUES (?,?,?,?,?,?,?,?,?,?)""", values)
        if dry_run:
            c.rollback()
    return moved


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", type=Path, default=Path(DB))
    ap.add_argument("--task-id", type=int, action="append", required=True)
    ap.add_argument("--source-task-id", type=int, action="append", default=[])
    ap.add_argument("--snapshot", type=Path)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--target-like")
    a = ap.parse_args()
    snapshot = json.loads(a.snapshot.read_bytes()) if a.snapshot else []
    uri = a.db.resolve().as_uri() + ("?mode=ro" if a.dry_run else "?mode=rw")
    c = sqlite3.connect(uri, uri=True, timeout=60)
    try:
        moved = migrate(c, a.task_id, a.source_task_id, snapshot, a.target_like, a.dry_run)
        print("预计迁移" if a.dry_run else "已迁移", dict(moved))
    finally:
        c.close()


if __name__ == "__main__":
    main()
