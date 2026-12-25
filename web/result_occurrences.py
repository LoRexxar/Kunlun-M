"""给同一批回执定位。历史回放不读取回执中声明的文件。"""

import os
from collections import defaultdict

from utils.log import logger
from web.index.models import ScanTask, check_update_or_new_scanresult


def _source_lines(vertices, target, source_files, sources=None):
    if not vertices:
        return
    from core.parse_context import active_source, SourceIndex
    context = active_source()
    if sources is None and context is not None:
        sources = context.active_index(target, source_files)
    if not isinstance(sources, SourceIndex) or not sources.matches(target, source_files):
        return

    wanted = defaultdict(set)
    for row in vertices:
        if row.file_path and row.line_number:
            wanted[row.file_path].add(row.line_number)
    for key, numbers in wanted.items():
        source = sources.entries.get(key)
        if source is None:
            continue
        try:
            text = source.source
            if '\ufffd' in text and not source.file_id.endswith('.py'):
                source.raw.decode('utf8')
        except (UnicodeError, SyntaxError, LookupError):
            continue
        for number, line in enumerate(text.split('\n'), 1):
            if number in numbers:
                yield (key, number), line


def persist_results(
    task_id,
    target,
    findings,
    chain_writer,
    *,
    vertices=None,
    source_files=None,
    sources=None,
    save_result=check_update_or_new_scanresult,
    producer="ordinary",
    batch_key=None,
):
    """同一节点的不同说明共用结果。图编号只用于在本行内部排序。"""

    def locate():
        groups = defaultdict(list)
        for row in findings:
            groups[str(row.id), row.language, row.file_path, row.line_number, row.code_content].append(
                row
            )

        lines = dict(_source_lines(vertices, target, source_files, sources))
        positions = {}
        for group in groups.values():
            if vertices and all(row in vertices for row in group):
                ordered = sorted({vertices[row] for row in group})
                # 编号仅用于同行内的相对顺序。行内容或同名操作数量变化时不复用。
                ranks = {vid: rank for rank, vid in enumerate(ordered)}
                first = group[0]
                text = lines.get((first.file_path, first.line_number))
                name = str(first.code_content or "")
                if text and name and text.casefold().count(name.casefold()) == len(ordered):
                    scope = ("line", text)
                else:
                    scope = ("unresolved", task_id)
                for row in group:
                    positions[row] = (*scope, len(ordered), ranks[vertices[row]])
            elif len(group) > 1:
                # 旧回执没有列号。不同传播证据只在本次任务内分开，不推测源码位置。
                evidence = {
                    row: tuple(tuple(step[:4]) for step in row.chain if isinstance(step, (tuple, list)))
                    for row in group
                }
                if len(set(evidence.values())) > 1:
                    logger.warning("任务 %s 同行记录缺少位置，仅在本次任务区分", task_id)
                    for row in group:
                        positions[row] = ("unresolved", task_id, evidence[row])

        return positions

    if task_id is None:
        positions = locate()
        for row in findings:
            params = row.to_db_params(target_directory=target)
            if row in positions:
                params["occurrence"] = positions[row]
            result = save_result(scan_task_id=task_id, is_active=True, **params)
            if result and chain_writer is not None:
                chain_writer.append(result.id, row.chain)
        return
    if not ScanTask.objects.filter(pk=task_id, is_finished__in=(1, 2)).exists():
        return []
    from web.write_batches import write_batch

    if producer == 'ordinary' and batch_key and batch_key.startswith('graph:'):
        from web.index.models import TaskInputManifest, current_execution_attempt
        from web.write_batches import BatchConflict
        attempt = current_execution_attempt(task_id)
        if attempt:
            registered = TaskInputManifest.objects.filter(
                task_id=task_id, execution_attempt=attempt).first()
            if registered:
                import json
                from tools.input_manifest import alias_index, applicable, language_key
                from web.write_batches import graph_batch_key
                doc = json.loads(registered.document)
                lang = next((name for name in doc['plan'] if graph_batch_key(name) == batch_key), None)
                if (not lang or getattr(sources, 'manifest_id', None) != registered.manifest_id
                        or not sources.matches(target, source_files)):
                    raise BatchConflict('暂存结果来源与执行清单不符')
                index = alias_index(doc)
                members = applicable(doc, lang)
                for row in findings:
                    key = index.get(row.file_path)
                    source = sources.entries.get(row.file_path)
                    if (key not in members or not source or language_key(row.language) != language_key(lang)
                            or doc['files'][key]['version'] != source.raw_digest
                            or doc['files'][key]['reason']):
                        raise BatchConflict('结果文件或版本不属于冻结分片')

    def prepare():
        positions = locate()
        if chain_writer is not None:
            chain_writer.buffer = {}
        try:
            for n, row in enumerate(findings):
                params = row.to_db_params(target_directory=target)
                if row in positions:
                    params["occurrence"] = positions[row]
                nodes = []
                if row.chain and chain_writer is not None:
                    chain_writer.append(n, row.chain)
                    nodes = chain_writer.buffer.pop(n)
                yield params, nodes
        finally:
            if chain_writer is not None:
                chain_writer.buffer = None

    return write_batch(task_id, producer, batch_key, len(findings), prepare)
