"""按冻结身份和显式任务清单核账。输入约定见同目录 FP核账.md。"""
import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path


def valid_id(value):
    return type(value) is int and value > 0


def digest(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{64}", value))


def identity(row):
    code = row.get("source_code")
    sha = row.get("sha256")
    if code is not None:
        if not isinstance(code, str) or not code.strip():
            return None
        actual = hashlib.sha256(code.encode()).hexdigest()
        if sha is not None and sha != actual:
            return None
        sha = actual
    rule, path = row.get("cvi_id"), row.get("vulfile_path")
    if not isinstance(path, str):
        return None
    filename, _, line = path.rpartition(":")
    if (filename.strip() and re.fullmatch(r"[1-9][0-9]*", line)
            and valid_id(row.get("scan_project_id")) and digest(sha)
            and all(isinstance(s, str) and s.strip() for s in (rule, path))):
        return row["scan_project_id"], rule, path, sha


def export_state(task):
    data = task.get("export")
    if data is None:
        return "无导出"
    fields = ("raw_rows", "unique", "in_db", "only_export", "only_db")
    if not digest(data.get("file_sha256")) or any(
            type(data.get(k)) is not int or data[k] < 0 for k in fields):
        return "缺证"
    if (data["raw_rows"] < data["unique"] or data["unique"] != data["in_db"]
            or data["only_export"] or data["only_db"]):
        return "不一致"
    return "核验一致"


def compare(snapshot, tasks):
    old = {}
    by_key = defaultdict(set)
    for row in snapshot:
        rid = row["id"]
        if not valid_id(rid) or rid in old:
            raise ValueError("快照 ID 无效或重复")
        old[rid] = row
        by_key[identity(row)].add(rid)

    states, totals = {}, Counter()
    hits, seen, coverage = defaultdict(set), defaultdict(set), defaultdict(set)
    for task in tasks:
        tid, status = task["id"], task["status"]
        if not valid_id(tid) or tid in states or status not in (
                "success", "timeout", "failed", "incomplete"):
            raise ValueError("任务 ID 重复或任务信息无效")
        export = export_state(task)
        states[tid] = {"状态": status, "导出": export, "有效覆盖条目": 0}
        if status != "success" or export != "核验一致":
            continue
        for field in ("raw_rows", "unique"):
            totals[field] += task["export"][field]
        if "rows" not in task:
            states[tid]["明细"] = "仅汇总"
            continue
        rows = task["rows"]
        keys = [(r["id"], identity(r)) for r in rows]
        if (any(not valid_id(i) or not k for i, k in keys)
                or len(keys) > task["export"]["raw_rows"]
                or len({k for i, k in keys}) != task["export"]["unique"]):
            states[tid]["明细"] = "缺证或数量不符"
            continue
        states[tid]["明细"] = "已提供"
        for i, key in keys:
            hits[key].add((tid, i))
            seen[i].add(key)
        for entry in task.get("coverage", []):
            key = identity(entry)
            version = entry.get("version")
            if key and digest(version) and entry.get("processed") is True:
                coverage[key, version].add(tid)
                states[tid]["有效覆盖条目"] += 1

    results = []
    for rid, row in old.items():
        key, version = identity(row), row.get("version")
        matches = hits[key]
        covered = coverage[key, version] if key and digest(version) else set()
        if not key:
            state = "旧身份缺证"
        elif (len(by_key[key]) > 1 or len(matches) > 1 or seen[rid] - {key}
              or any(len(seen[i]) > 1 or (i in old and i not in by_key[key])
                     for _, i in matches)):
            state = "身份冲突"
        elif matches:
            state = "仍见"
        elif covered:
            state = "覆盖内未见"
        else:
            state = "缺覆盖证据"
        results.append({"原ID": rid, "结果": state, "匹配任务及ID": sorted(matches),
                        "覆盖任务": sorted(covered), "原处置": row.get("disposition")})
    return {"任务": states, "任务统计": Counter(t["状态"] for t in states.values()),
            "导出统计": Counter(t["导出"] for t in states.values()), "核验行数": totals,
            "覆盖统计": Counter("有处理证据" if t["有效覆盖条目"] else "缺证" for t in states.values()),
            "身份统计": Counter(r["结果"] for r in results), "逐项": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("batch", type=Path)
    args = parser.parse_args()
    inputs = [p.read_bytes() for p in (args.snapshot, args.batch)]
    result = compare(*(json.loads(b) for b in inputs))
    result["快照与批次摘要"] = [hashlib.sha256(b).hexdigest() for b in inputs]
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
