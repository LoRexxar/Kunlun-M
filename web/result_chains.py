"""已生成结果的关联记录写入与页面批量读取。"""
from collections import defaultdict
from itertools import groupby
import json

from django.db.models import Max, Q
from django.db import transaction

from web.index.models import TaintChain, TaskResultStage
from web.index.models import (ScanTask, current_execution_attempt,
                              task_write_eligibility)


def append_stage_chain(task_id, stage_id, rows):
    TaskResultStage.objects.filter(
        pk=int(stage_id), task_id=int(task_id)
    ).update(chain_json=json.dumps(rows, ensure_ascii=False))


class ChainWriter:
    """一个任务的串行写入批次，续写时从各结果已有的最大组号之后开始。"""

    def __init__(self, task_id, context):
        self.task_id = task_id
        self.context = context
        self.next_group = None
        self.staged = False

    def append(self, result_id, chain):
        nodes = [c for c in chain if type(c) is tuple]
        if not nodes:
            return
        with transaction.atomic():
            task = ScanTask.objects.select_for_update().filter(
                pk=int(self.task_id)).only(
                'is_finished', 'execution_attempt').first()
            if task is not None:
                allowed, _decision = task_write_eligibility(task, 'stage')
                if not allowed:
                    raise RuntimeError('task is not writable for chain')
                owner = task.execution_attempt or ''
                context_attempt = current_execution_attempt(self.task_id)
                if owner and context_attempt != owner:
                    raise RuntimeError(
                        'stale execution attempt cannot write chain')
                if not owner and context_attempt:
                    raise RuntimeError('execution no longer owns task')
            if self.staged:
                rows = [{
                    'node_label': node[0], 'node_name': node[1],
                    'file_path': node[2],
                    'lineno': int(float(node[3])) if node[3] else 0,
                    'vid': node[4] if len(node) >= 5 else None,
                    'source_code': (
                        self.context(node[2], node[3])
                        if self.context else ''),
                } for node in nodes]
                append_stage_chain(self.task_id, result_id, rows)
                return
            if self.next_group is None:
                existing = (
                    TaintChain.objects.filter(scan_task=int(self.task_id))
                    .order_by().values('vul_result').annotate(
                        last=Max('chain_index')))
                self.next_group = {
                    r['vul_result']: r['last'] + 1 for r in existing}

            index = self.next_group.get(result_id, 0)
            TaintChain.objects.bulk_create([
                TaintChain(
                    scan_task=int(self.task_id), vul_result=result_id,
                    chain_index=index, step_order=step,
                    node_label=node[0], node_name=node[1],
                    file_path=node[2],
                    lineno=int(float(node[3])) if node[3] else 0,
                    vid=node[4] if len(node) >= 5 else None,
                    source_code=self.context(node[2], node[3]))
                for step, node in enumerate(nodes)
            ])
            self.next_group[result_id] = index + 1


def chain_map(rows, *, list_view=False):
    """按任务和结果成对查询，保留页面使用的扁平节点数组和组内显示方向。"""
    pairs = [(r.scan_task_id, r.id) for r in rows]
    result = defaultdict(list)
    # 即使每行来自不同任务，每批也在 SQLite 的参数与表达式深度限制内。
    for start in range(0, len(pairs), 400):
        tasks = defaultdict(list)
        for task, rid in pairs[start:start + 400]:
            tasks[task].append(rid)
        condition = Q()
        for task, ids in tasks.items():
            condition |= Q(scan_task=task, vul_result__in=ids)
        nodes = TaintChain.objects.filter(condition).order_by(
            'scan_task', 'vul_result', 'chain_index', 'step_order', 'id')
        for (task, rid, index), group in groupby(
                nodes, key=lambda n: (n.scan_task, n.vul_result, n.chain_index)):
            items = list(group)
            conflict = len({n.step_order for n in items}) != len(items)
            if conflict:
                # 历史重复步号无法还原分组，按记录编号列出，不推断先后。
                items.sort(key=lambda n: n.id)
            elif list_view:
                items.reverse()
            for pos, n in enumerate(items):
                result[task, rid].append({
                    'chain_index': index, 'step_order': n.step_order, 'conflict': conflict,
                    'position': pos, 'size': len(items),
                    'type': n.node_label, 'content': n.node_name or '', 'path': n.file_path or '',
                    'lineno': (n.lineno or 0) if list_view else str(n.lineno or ''),
                    'vid': n.vid, ('source_code' if list_view else 'source'): n.source_code or '',
                })
    return result


def chain_summary(nodes):
    parts = []
    for index, group in groupby(nodes, key=lambda n: n['chain_index']):
        items = list(group)
        if items[0]['conflict']:
            parts.append(f'组 {index} 步号冲突，顺序未知（{len(items)} 项）')
            continue
        labels = []
        for n in items[:8]:
            name = n['content'] or n['type']
            if n['type'] == 'branch':
                name = f'分支（{name}）'
            file = n['path'].split('/')[-1]
            labels.append(f'{file}:{n["lineno"]} {name}' if file else name)
        if len(items) > 8:
            labels.append('...')
        parts.append(' → '.join(labels))
    return ' ｜ '.join(parts)
