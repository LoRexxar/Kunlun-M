"""按冻结身份和显式任务清单核账。输入约定见同目录 FP核账.md。"""
import argparse

if __package__:
    from .receipt_evidence import prepare
else:
    from receipt_evidence import prepare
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
        position = row.get("occurrence")
        if isinstance(position, (list, tuple)):
            if (len(position) not in (3, 4) or position[0] != "line"
                    or len(position) == 4 and not label(position[1])
                    or not valid_id(position[-2]) or type(position[-1]) is not int
                    or not 0 <= position[-1] < position[-2]):
                return None
            position = tuple(position)
        elif position is not None and not (label(position) or type(position) is int and position >= 0):
            return None
        return row["scan_project_id"], rule, path, sha, position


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


def _complete(data, *, partial=False):
    if (not isinstance(data, dict) or data.get("complete") is not (not partial)
            or data.get("execution_complete") is False
            or data.get("status", "success") != "success"
            or any(data.get(k) for k in ("error", "timeout", "timed_out", "pb_budget_tripped", "analysis_warnings"))
            or data.get("analysis_state") in ("failed", "limited", "timeout")):
        return False
    scope = data.get('scope')
    if isinstance(scope, dict) and (scope.get('failed') or scope.get('state') == 'failed'):
        return False
    if partial:
        if data.get('execution_complete') is not True:
            return False
        if 'shards' not in data and (not isinstance(scope, dict)
                                    or scope.get('state') not in ('partial','skipped')):
            return False
    if not partial and data.get("graph_required") is False and data.get("analysis_state") == "not_required":
        return True
    return not (data.get("graph_issue") or data.get("incomplete_files")
                or data.get("php_incomplete_files") or data.get("edges_complete") is False)


def verdict(row):
    if (row.get("verification_status") in ("tp", "fp") or label(row.get("manual_verdict"))
            or label(row.get("verified_by")) or row.get("verified_at")):
        return "已有判定记录"
    if row.get("verification_status") in ("", "pending"):
        return "未判"
    return "判定缺证"


def execution(task):
    """旧格式无分片回执时沿用原核验规则。新格式逐一核对计划和执行。"""
    if "result" not in task:
        if "expected_shards" in task or task.get("code", 1001) != 1001:
            return False, set()
        return task["status"] == "success", None
    result = task["result"]
    if not isinstance(result, dict):
        return False, set()
    evidence = result.get("coverage")
    if not isinstance(evidence, dict) or not isinstance(evidence.get("shards"), list):
        return False, set()
    parts = evidence["shards"]
    if not parts or any(not isinstance(p, dict) or not label(p.get("language")) for p in parts):
        return False, set()
    counts = Counter(p["language"] for p in parts)
    good = {p["language"] for p in parts
            if counts[p["language"]] == 1 and _complete(p)
            and ("coverage" not in p or _complete(p["coverage"]) or
                 (p.get("coverage_state") == "partial" and _complete(p["coverage"], partial=True)))}
    declared = result.get("language")
    if not label(declared):
        return False, set()
    languages = declared.split(",")
    plan = task.get("expected_shards", languages)
    if not isinstance(plan, list) or not plan or not all(map(label, plan)):
        return False, set()
    good.intersection_update(languages, plan)
    complete = (task["status"] == "success" and task.get("code", 1001) == 1001
                and _complete(evidence) and len(good) == len(parts) == len(plan) == len(languages))
    return complete, good


def compare(snapshot, tasks, *, external=False):
    # 旧的进程内接口由调用方提供已经核验的行。外部文件必须重核交付物。
    if external or any('manifest' in t or 'proof' in t for t in tasks):
        snapshot, tasks = prepare(snapshot, tasks)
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
        projects = batch["项目"]
        for project in sorted(frozen.keys() - projects.keys()):
            projects[project] = compare_project(frozen[project], [], ["缺整个项目"])
        batch["完整"] = all(p["完整"] for p in projects.values())
        totals = Counter()
        for report in projects.values():
            totals.update(report["核账汇总"])
        batch["核账汇总"] = totals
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

    def language_matches(key, row, good):
        if good is None:
            return True
        language = row.get("language")
        return (label(language) and language in good
                and all(old[i].get("language", language) == language for i in by_key.get(key, ())))

    states, totals = {}, Counter()
    ambiguous_keys, ambiguous_ids = set(), set()
    hits, seen, coverage = defaultdict(set), defaultdict(set), defaultdict(set)
    fresh = defaultdict(set)
    partial_tasks = set()
    for task in tasks:
        tid, status = task["id"], task["status"]
        if not valid_id(tid) or tid in states or status not in (
                "success", "timeout", "failed", "incomplete", "cancelled", "unknown"):
            raise ValueError("任务 ID 重复或任务信息无效")
        export = export_state(task)
        if '_delivery' in task and not task.get('_disputed'):
            export = task['_delivery']
        complete, good = execution(task)
        if (issues is not None or good is not None) and export == "核验一致" and "task_id" not in task["export"]:
            export = "归属缺证"
        states[tid] = {"状态": status, "导出": task.get("_delivery", export), "有效覆盖条目": 0}
        if issues is not None:
            states[tid]["分片"] = task["unit"]
        reasons = task.get('_problems', [])
        states[tid]['证据问题'] = reasons
        states[tid]['证据等级'] = task.get('_level', '调用方核验')
        states[tid]['执行号'] = task.get('attempt')
        states[tid]['逐文件覆盖'] = task.get('_scope', 'unknown')
        if task.get('_level') == '旧摘要' and export == '核验一致':
            states[tid]['导出'] = '仅声明摘要'
        states[tid]['实际执行完成'] = task.get('_executed', complete)
        states[tid]["执行完整"] = complete and not reasons
        complete = complete and not reasons
        if export != "核验一致" or not (complete or good):
            continue
        if "rows" not in task:
            states[tid]["明细"] = "仅汇总"
            continue
        rows = task["rows"]
        if not isinstance(rows, (list, tuple)) or not all(isinstance(r, dict) for r in rows):
            states[tid]["明细"] = "明细无效"
            states[tid]["导出"] = "明细缺证"
            continue
        if any("scan_task_id" in r and (not valid_id(r["scan_task_id"]) or r["scan_task_id"] != tid)
               for r in rows):
            states[tid]["导出"] = "归属不符"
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
        invalid = {pair for pair, row in zip(keys, rows) if not language_matches(pair[1], row, good)
                   or row.get('language') in task.get('_disputed', ())}
        if invalid:
            complete = states[tid]["执行完整"] = False
        if complete:
            for field in ("raw_rows", "unique"):
                totals[field] += task["export"][field]
        else:
            pairs -= invalid
            states[tid]["成功分片仍可核验行数"] = len(pairs)
        for i, key in pairs:
            hits[key].add((tid, i))
            seen[i].add(key)
        for (i, key), row in zip(keys, rows):
            if (i, key) in pairs and key not in by_key and i not in old:
                fresh[tid, i, key].add(verdict(row))
        parts = task.get("result", {}).get("coverage", {}).get("shards", [])
        partial = {part["language"]: part.get("scope_files") for part in parts
                   if part.get("coverage_state") == "partial" and part.get("language") in good}
        if not reasons and partial and task["status"] == "success" and task.get("code", 1001) == 1001:
            result = task["result"]
            plan = task.get("expected_shards", result["language"].split(","))
            declared = result['language'].split(',')
            if (_complete(result["coverage"], partial=True)
                    and result['coverage'].get('coverage_state') == 'partial'
                    and len(good) == len(parts) == len(plan) == len(declared)
                    and good == set(plan) == set(declared)):
                partial_tasks.add(tid)
        if not complete and tid not in partial_tasks:
            continue
        verified = {part["language"]: part.get("scope_files") for part in parts
                    if "scope" in part.get("coverage", {}) or part.get("coverage_state") == "partial"}
        entries = task.get("coverage")
        if not isinstance(entries, (list, tuple)):
            continue
        for entry in entries:
            key = identity(entry)
            if not key:
                continue
            version = entry.get("version")
            if not language_matches(key, entry, good):
                continue
            if "scan_task_id" in entry and (not valid_id(entry["scan_task_id"]) or entry["scan_task_id"] != tid):
                continue
            if not complete or entry.get("language") in verified:
                files = verified.get(entry.get("language"))
                if not isinstance(files, dict):
                    continue
                fact = files.get(key[2].rpartition(":")[0], {})
                if not isinstance(fact, dict) or fact.get("status") != "success" or fact.get("digest") != version:
                    continue
            if digest(version) and entry.get("processed") is True:
                coverage[key, version].add(tid)
                states[tid]["有效覆盖条目"] += 1

    positions = defaultdict(set)
    for key in set(hits) | set(by_key):
        if key:
            positions[key[:4]].add(key[4])

    def incompatible(key):
        variants = positions[key[:4]]
        if len(variants) <= 1:
            return False
        return len({v[:-1] if isinstance(v, tuple) else type(v) for v in variants}) > 1

    results = []
    for rid, row in old.items():
        key, version = identity(row), row.get("version")
        matches = hits[key]
        covered = coverage[key, version] if key and digest(version) else set()
        if not key:
            state = "旧身份缺证"
        elif (incompatible(key)
              or key in ambiguous_keys or rid in ambiguous_ids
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
    plan_blocked = bool(issues)
    extra = {}
    if issues is not None:
        if any(t["导出"] == "归属缺证" for t in states.values()):
            issues.append("导出归属缺证")
        for tid, state in states.items():
            if tid in partial_tasks:
                issues.append(f"任务 {tid} 策略跳过，项目部分覆盖")
            elif not state["实际执行完成"]:
                failed = (state['状态'] in ('failed', 'timeout', 'cancelled')
                          or state['证据等级'] in ('实际交付', '部分行冲突'))
                reason = "执行失败" if failed else "未证实执行完成"
                issues.append(f"任务 {tid} {reason}（{state['状态']}）")
            elif not state["执行完整"] and state["导出"] == "核验一致":
                issues.append(f"任务 {tid} 覆盖证据不完整")
            if state["导出"] != "核验一致":
                issues.append(f"任务 {tid} 导出{state['导出']}")
            elif state.get("明细") != "已提供" and state["实际执行完成"]:
                issues.append(f"任务 {tid} 缺有效导出明细")
        if not results or any(not r["覆盖任务"] for r in results):
            issues.append("缺完整逐条处理证明")
        if any(r["结果"] == "身份冲突" for r in results):
            issues.append("身份冲突")
        extra = {"完整": not issues, "问题": issues}
    # 策略跳过不抹去同一任务中有完整文件凭据的项。缺少计划、失败等仍整批阻断。
    blocked = any(t.get("明细") != "已提供" or (not t["执行完整"] and tid not in partial_tasks)
                  for tid, t in states.items())
    if blocked or plan_blocked or (issues and not any('_level' in t for t in tasks)):
        for result in results:
            if result["结果"] == "覆盖内未见":
                result["结果"] = "缺覆盖证据"
                result['覆盖任务'] = []
    for item in results:
        item['理由'] = sorted({r for t in states.values() for r in t['证据问题']})
        if item['结果'] == '缺覆盖证据' and not item['理由']:
            item['理由'] = ['计划不全' if plan_blocked else '缺同版处理位置']
        if partial_tasks:
            item['理由'].append('策略跳过，项目部分覆盖')
        if item['结果'] == '仍见':
            item['理由'].append('匹配库行')
        elif item['结果'] == '覆盖内未见':
            item['理由'].append('同版处理位置已核验')
    additions = defaultdict(list)
    for (tid, i, key), decisions in sorted(fresh.items()):
        if len(seen[i]) != 1 or key in ambiguous_keys or i in ambiguous_ids or incompatible(key):
            continue
        decision = next(iter(decisions)) if len(decisions) == 1 else "判定缺证"
        additions[decision].append((tid, i))
    retained = [r["原ID"] for r in results if r["结果"] == "覆盖内未见"
                and old[r["原ID"]].get("expected_present") is True]
    counts = Counter(r["结果"] for r in results)
    summary = {"有证据仍见": counts["仍见"], "完整覆盖未见": counts["覆盖内未见"],
               "不可比": counts["旧身份缺证"] + counts["身份冲突"] + counts["缺覆盖证据"],
               "新增未判": len(additions["未判"]), "新增已有判定记录": len(additions["已有判定记录"]),
               "新增判定缺证": len(additions["判定缺证"]), "应保留对照消失": len(retained),
               "缺覆盖证据": sum(not r["覆盖任务"] for r in results)}
    return {**extra, "核账汇总": summary, "新增任务及ID": dict(additions), "应保留对照消失ID": retained,
            "任务": states, "任务统计": Counter(t["状态"] for t in states.values()),
            "导出统计": Counter(t["导出"] for t in states.values()), "核验行数": totals,
            "覆盖统计": Counter("有处理证据" if t["有效覆盖条目"] else "缺证" for t in states.values()),
            "身份统计": Counter(r["结果"] for r in results), "逐项": results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("batch", type=Path)
    args = parser.parse_args()
    inputs = [p.read_bytes() for p in (args.snapshot, args.batch)]
    result = compare(*(json.loads(b) for b in inputs), external=True)
    result["快照与批次摘要"] = [hashlib.sha256(b).hexdigest() for b in inputs]
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
