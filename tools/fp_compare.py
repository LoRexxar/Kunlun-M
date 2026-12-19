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
    if not isinstance(row, dict):
        return None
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
    if not isinstance(data, dict):
        return "缺证"
    if "task_id" in data and (not valid_id(data["task_id"]) or data["task_id"] != task["id"]):
        return "归属不符"
    fields = ("raw_rows", "unique", "in_db", "only_export", "only_db")
    if not digest(data.get("file_sha256")) or any(
            type(data.get(k)) is not int or data[k] < 0 for k in fields):
        return "缺证"
    if (data["raw_rows"] < data["unique"] or (data["raw_rows"] and not data["unique"])
            or data["unique"] != data["in_db"]
            or data["only_export"] or data["only_db"]):
        return "不一致"
    return "核验一致"


def label(value):
    return isinstance(value, str) and bool(value.strip())


def compare(snapshot, tasks):
    fields = ("batch", "project", "unit", "expected_units")
    if not any(k in t for t in tasks for k in fields):
        return compare_project(snapshot, tasks)

    groups = defaultdict(list)
    task_ids = set()
    for task in tasks:
        if not valid_id(task.get("id")) or task["id"] in task_ids:
            raise ValueError("任务 ID 重复或无效")
        task_ids.add(task["id"])
        expected = task.get("expected_units")
        if (not all(label(task.get(k)) for k in fields[:3])
                or not isinstance(expected, list) or not expected
                or not all(map(label, expected)) or len(set(expected)) != len(expected)):
            raise ValueError("分组字段不全或预期分片清单无效")
        groups[task["batch"], task["project"]].append(task)

    frozen = defaultdict(list)
    ids = set()
    for row in snapshot:
        project = row.get("project", str(row.get("scan_project_id")))
        if not label(project) or not valid_id(row.get("id")) or row["id"] in ids:
            raise ValueError("快照项目或 ID 无效或重复")
        ids.add(row["id"])
        frozen[project].append(row)

    batches = {}
    for (batch, project), members in groups.items():
        units = Counter(t["unit"] for t in members)
        plans = {frozenset(t["expected_units"]) for t in members}
        expected = set().union(*plans)
        issues = []
        if len(plans) > 1:
            issues.append("预期清单不一致")
        for reason, names in (("缺分片", expected - units.keys()),
                              ("清单外分片", units.keys() - expected),
                              ("重复分片", {u for u in units if units[u] > 1})):
            if names:
                issues.append(reason + "：" + "、".join(sorted(names)))
        report = compare_project(frozen[project], members, issues)
        batches.setdefault(batch, {"项目": {}})["项目"][project] = report
    for batch in batches.values():
        batch["完整"] = all(p["完整"] for p in batch["项目"].values())
    return {"批次": batches}


def compare_project(snapshot, tasks, issues=None):
    old = {}
    by_key = defaultdict(set)
    for row in snapshot:
        rid = row["id"]
        if not valid_id(rid) or rid in old:
            raise ValueError("快照 ID 无效或重复")
        old[rid] = row
        by_key[identity(row)].add(rid)

    states, totals = {}, Counter()
    ambiguous_keys, ambiguous_ids = set(), set()
    hits, seen, coverage = defaultdict(set), defaultdict(set), defaultdict(set)
    for task in tasks:
        tid, status = task["id"], task["status"]
        if not valid_id(tid) or tid in states or status not in (
                "success", "timeout", "failed", "incomplete"):
            raise ValueError("任务 ID 重复或任务信息无效")
        export = export_state(task)
        if issues is not None and export == "核验一致" and "task_id" not in task["export"]:
            export = "归属缺证"
        states[tid] = {"状态": status, "导出": export, "有效覆盖条目": 0}
        if issues is not None:
            states[tid]["分片"] = task["unit"]
        if status != "success" or export != "核验一致":
            continue
        if "rows" not in task:
            states[tid]["明细"] = "仅汇总"
            continue
        rows = task["rows"]
        if not isinstance(rows, (list, tuple)) or not all(isinstance(r, dict) for r in rows):
            states[tid]["明细"] = "明细无效"
            states[tid]["导出"] = "明细缺证"
            continue
        keys = [(r.get("id"), identity(r)) for r in rows]
        unique = task["export"]["unique"]
        if (any(not valid_id(i) or not k for i, k in keys)
                or len(keys) not in (unique, task["export"]["raw_rows"])
                or len({k for i, k in keys}) != unique):
            states[tid]["明细"] = "缺证或数量不符"
            states[tid]["导出"] = "明细不一致"
            continue
        # 原始重复行可复用同一库行，但库行 ID 与完整身份必须一一对应。
        pairs = set(keys)
        if len(pairs) != unique or len({i for i, _ in pairs}) != unique:
            ids = Counter(i for i, _ in pairs)
            identities = Counter(k for _, k in pairs)
            for i, key in pairs:
                if ids[i] > 1 or identities[key] > 1:
                    ambiguous_ids.add(i)
                    ambiguous_keys.add(key)
            states[tid]["明细"] = states[tid]["导出"] = "身份冲突"
            continue
        states[tid]["明细"] = "已提供"
        for field in ("raw_rows", "unique"):
            totals[field] += task["export"][field]
        for i, key in pairs:
            hits[key].add((tid, i))
            seen[i].add(key)
        entries = task.get("coverage")
        if not isinstance(entries, (list, tuple)):
            continue
        for entry in entries:
            key = identity(entry)
            if not key:
                continue
            version = entry.get("version")
            if digest(version) and entry.get("processed") is True:
                coverage[key, version].add(tid)
                states[tid]["有效覆盖条目"] += 1

    results = []
    for rid, row in old.items():
        key, version = identity(row), row.get("version")
        matches = hits[key]
        covered = coverage[key, version] if key and digest(version) else set()
        if not key:
            state = "旧身份缺证"
        elif (key in ambiguous_keys or rid in ambiguous_ids
              or len(by_key[key]) > 1 or len(matches) > 1 or seen[rid] - {key}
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
    extra = {}
    incomplete = any(t.get("明细") != "已提供" for t in states.values())
    if issues is not None:
        if any(t["导出"] == "归属缺证" for t in states.values()):
            issues.append("导出归属缺证")
        if incomplete:
            issues.append("分片未成功或缺有效导出明细")
        if not results or any(not r["覆盖任务"] for r in results):
            issues.append("缺完整逐条处理证明")
        if any(r["结果"] == "身份冲突" for r in results):
            issues.append("身份冲突")
        extra = {"完整": not issues, "问题": issues}
    if incomplete or issues:
        for result in results:
            if result["结果"] == "覆盖内未见":
                result["结果"] = "缺覆盖证据"
    return {**extra, "任务": states, "任务统计": Counter(t["状态"] for t in states.values()),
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
