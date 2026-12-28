"""真实暂存、交付、重试与独立核账。只使用临时书目和 Django 测试库。"""
import csv
import json
import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

from django.test import TestCase

from Kunlun_M.const import VulnerabilityResult
from core.graph import graph_pipeline, workspace
from core.parse_context import ParseContext
from core.scan_receipts import aggregate_receipts
from tools.fp_compare import compare
from tools.receipt_evidence import seal
from utils.export import _export_csv, retry_task_export, stage_task_export
from web.index.models import (Project, ScanTask, TaskResultStage, clear_execution_attempt,
                              set_execution_attempt)
from web.index.task_lifecycle import start_task, settle_success
from web.input_evidence import comparison_task, record_receipt, register_input
from web.result_occurrences import persist_results
from web.write_batches import (BatchConflict, begin_batch, commit_batch, freeze_roster,
                               graph_batch_key)


class DeliveryTests(TestCase):
    def setUp(self):
        self.base = getattr(self, 'output', None) or Path(mkdtemp())
        self.store = patch.object(workspace, 'WORKSPACE_ROOT', str(self.base/'store'))
        self.store.start()
        self.addCleanup(self.store.stop)
        self.project = Project.objects.create(project_name='书目', project_hash='book')

    def produce(self, folder, mode='none', partial=False, path_kind='absolute',
                language='python', skipped=False, delayed=False, destination=None, export=True, graph_protocol=False):
        root = self.base/folder
        root.mkdir()
        ext = '.py' if language == 'python' else '.js'
        primary = root/('book'+ext)
        extra = root/(('jquery' if partial else 'shelf')+ext)
        content = 'title(5)\ntitle(6)\n\n\n\n'
        for path in (primary, extra):
            path.write_bytes(content.encode())
        target = str(root) + (os.sep if path_kind == 'trailing' else '')
        if path_kind == 'single':
            target = str(primary)
        items = [str(primary)] if path_kind == 'single' else [str(primary), str(extra)]
        files = [(ext, dict(list=items))]
        task = ScanTask.objects.create(task_name='价格', project_id=self.project.pk,
                                       target_path=target, parameter_config='[]', is_finished=3)
        pk = task.pk
        attempt = start_task(pk).execution_attempt
        set_execution_attempt(pk, attempt)
        self.addCleanup(clear_execution_attempt, pk)
        start = begin_batch(pk, 'start', 'all', 0, marker=True)
        freeze_roster(pk, [language])
        key = graph_batch_key(language)
        scan = begin_batch(pk, 'scan', key, 0, marker=True)
        with ParseContext(target) as context:
            digest = graph_pipeline.scan_input_digest(target, files, context)
            manifest = register_input(pk, self.project.pk, context, files, graph_protocol=graph_protocol)
            graph = graph_pipeline.build_ast_graph(
                files=files, language=[language], target_directory=target, scan_id=pk,
                input_digest=digest, parse_context=context)
            scope = deepcopy(graph['scope_evidence'])
            facts = scope.pop('files')
            scope.update(state='partial' if partial else 'full')
            self.assertEqual(scope['skipped'], int(partial))
            sources = context.source_index(files, facts)

        def finding(line, explanation):
            obj = VulnerabilityResult.from_match((str(extra if skipped else primary), line, 'title'), '42', language)
            obj.analysis = explanation
            return obj

        item = finding(1, '书目')
        objects = [] if mode == 'none' else [item]
        if mode == 'duplicate':
            objects.extend([finding(1, '价格'), finding(2, '版本')])
        stages = persist_results(pk, target, objects, None, batch_key=key,
                                 source_files=files, sources=sources)
        self.assertEqual(len(stages), len(objects))
        commit_batch(scan, [])
        cov = dict(scope=scope, analysis_state='finished', complete=not partial, execution_complete=True)
        result = dict(vulnerabilities=[v.__dict__ for v in objects], coverage=cov, scope_files=facts)
        receipt = aggregate_receipts([(language, dict(code=1001, result=result), None)], len(items), 1, target)
        source = next(v for v in json.loads(manifest.document)['files'].values()
                      if item.file_path in v['aliases'])
        old = dict(item.to_db_params('' if path_kind == 'absolute' else target),
                   id=990, scan_project_id=self.project.pk, version=source['version'])
        positions = [] if skipped else [dict(old, processed=True, scan_task_id=pk)]
        record_receipt(manifest, receipt, target, positions)
        commit_batch(start, [])

        def writer(**kwargs):
            data = deepcopy(receipt)
            if mode == 'missing':
                data['result']['vulnerabilities'] = []
            if mode == 'substitution':
                data['result']['vulnerabilities'][0]['line_number'] = 2
            _export_csv(data, target, kwargs['filename'])
            return True

        if export:
            self.assertTrue(stage_task_export(target, 'sample', 'csv', str(destination or root/'sheet.csv'),
                                              None, pk, attempt, writer))
        with self.captureOnCommitCallbacks(execute=not delayed):
            self.assertTrue(settle_success(pk, attempt).ok)
        self.assertEqual(TaskResultStage.objects.filter(task_id=pk, published=True).count(), len(objects))
        return old, comparison_task(pk)

    def test_formal_delivery(self):
        from web.index.models import TaskPublication
        from web.task_results import task_rows
        from web.backend.views import exportresult
        from django.test import RequestFactory
        from types import SimpleNamespace
        old, before = self.produce('出版', 'duplicate', delayed=True, graph_protocol=True)
        task = ScanTask.objects.get(pk=before['id'])
        self.assertEqual(task.current_publication_id,before['publication_id'])
        self.assertEqual(before['export']['status'],'pending')
        self.assertTrue(retry_task_export(task.pk))
        after = comparison_task(task.pk)
        self.assertEqual(before['proof'],after['proof'])
        self.assertEqual(len(after['proof']),3)
        self.assertEqual(after['export']['status'],'delivered')
        self.assertEqual(len(task_rows(task)),2)
        self.assertEqual(compare([old],[after])['逐项'][0]['结果'],'仍见')
        self.assertEqual(TaskPublication.objects.count(),1)
        request = RequestFactory().get('/books/',{'format':'csv'})
        request.user = SimpleNamespace(is_authenticated=True)
        response = exportresult(request,task.pk)
        self.assertIn(task.current_publication_id,response.content.decode())
        old, partial = self.produce('部分', partial=True, graph_protocol=True)
        self.assertEqual(compare([old],[partial])['逐项'][0]['结果'],'覆盖内未见')

    def test_delivery(self):
        for mode, expected in [('none', '覆盖内未见'), ('positive', '仍见'),
                               ('duplicate', '仍见'), ('missing', '缺覆盖证据'),
                               ('substitution', '缺覆盖证据')]:
            with self.subTest(mode=mode):
                old, task = self.produce(mode, mode)
                result = compare([old], [task])
                self.assertEqual(result['逐项'][0]['结果'], expected, result)
                with open(task['export']['path'], encoding='utf8', newline='') as f:
                    self.assertEqual(len(next(csv.reader(f))), 15)
                if mode == 'duplicate':
                    self.assertEqual([x['ordinal'] for x in task['proof']], [0, 1, 2])
                    self.assertEqual(task['export']['in_db'], 2)
                    self.assertEqual(task['proof'][1]['disposition'], 'same_identity')

    def test_retry_and_overwrite(self):
        destination = self.base/'output.csv'
        old, task = self.produce('first', delayed=True, destination=destination)
        self.assertEqual(compare([old], [task])['逐项'][0]['结果'], '缺覆盖证据')
        self.assertTrue(retry_task_export(task['id']))
        task = comparison_task(task['id'])
        self.assertEqual(compare([old], [task])['逐项'][0]['结果'], '覆盖内未见')
        self.produce('second', 'positive', destination=destination)
        self.assertEqual(compare([old], [task])['逐项'][0]['结果'], '缺覆盖证据')
        self.assertEqual(comparison_task(task['id'])['export']['status'], 'superseded')

    def test_identity(self):
        old, task = self.produce('one', path_kind='single')
        for fault in ('timeout', 'cancelled', 'version', 'position', 'plan', 'attempt', 'hash'):
            with self.subTest(fault=fault):
                current = deepcopy(task)
                if fault in ('timeout', 'cancelled'):
                    current['status'] = fault
                elif fault == 'version':
                    current['coverage'][0]['version'] = '0'*64
                elif fault == 'position':
                    current['coverage'][0]['vulfile_path'] = 'book.py:2'
                elif fault == 'plan':
                    current['expected_shards'].append('php')
                elif fault == 'attempt':
                    current['export']['attempt'] = 'older'
                else:
                    current['export']['file_sha256'] = '0'*64
                current['evidence_digest'] = seal(current)
                self.assertEqual(compare([old], [current])['逐项'][0]['结果'], '缺覆盖证据')

    def test_plan(self):
        pk = ScanTask.objects.create(task_name='价格', project_id=self.project.pk, target_path='books',
                                     parameter_config='[]', is_finished=3).pk
        set_execution_attempt(pk, start_task(pk).execution_attempt)
        self.addCleanup(clear_execution_attempt, pk)
        begin_batch(pk, 'start', 'all', 0, marker=True)
        freeze_roster(pk, ['python'])
        for plan in (['python', 'php'], ['Python', 'python']):
            with self.assertRaises(BatchConflict):
                freeze_roster(pk, plan)


    def test_book_matrix(self):
        """手写期望，实际比较结果不参与生成输入。"""
        absent, hit, unknown = '覆盖内未见', '仍见', '缺覆盖证据'
        cases = [
            ('absolute', 'none', False, '', absent, True),
            ('directory', 'none', False, '', absent, True),
            ('trailing', 'none', False, '', absent, True),
            ('directory', 'positive', False, '', hit, True),
            ('absolute', 'none', False, 'digest', unknown, False),
            ('absolute', 'none', False, 'summary', unknown, False),
            ('absolute', 'none', False, 'count', unknown, False),
            ('absolute', 'none', False, 'failed', unknown, False),
            ('absolute', 'missing', False, '', unknown, False),
            ('absolute', 'none', False, 'unknown', unknown, False),
            ('absolute', 'none', False, 'timeout', unknown, False),
            ('absolute', 'none', True, '', absent, False),
            ('absolute', 'positive', True, '', hit, False),
        ]
        for partial in (False, True):
            for kind in ('absolute', 'directory'):
                for mode, expected in [('none', absent), ('missing', unknown), ('positive', hit)]:
                    cases.append((kind, mode, partial, '', expected, not partial and mode != 'missing'))
        cases.extend((kind, 'none', True, 'skipped', unknown, False)
                     for kind in ('absolute', 'directory'))
        for i, (kind, mode, partial, fault, expected, complete) in enumerate(cases):
            folder = 'case%02d' % (i+1)
            language = 'python' if i < 13 else 'javascript'
            old, task = self.produce(folder, mode, partial, kind, language, fault == 'skipped')
            top = task['result']['coverage']
            part = top['shards'][0]
            facts = part['scope_files']
            if fault == 'digest':
                next(iter(facts.values()))['digest'] = '1'*64
            elif fault == 'summary':
                part['coverage']['scope'].update(selected=0, success=0, skipped=2, state='skipped')
            elif fault == 'count':
                part['coverage']['scope']['success'] = 0
            elif fault == 'failed':
                facts[next(k for k in facts if 'shelf' in Path(k).name)]['status'] = 'failed'
            elif fault == 'unknown':
                top['coverage_state'] = 'unknown'
            elif fault == 'timeout':
                part['timeout'] = True
            task['evidence_digest'] = seal(task)
            results = []
            for grouped in (False, True):
                with self.subTest(folder=folder, group=grouped):
                    dst = self.base/folder/('分组' if grouped else '平铺')
                    dst.mkdir()
                    batch = dict(task, batch='甲', project=str(self.project.pk), unit='volume',
                                 expected_units=['volume']) if grouped else task
                    inputs = [dst/'快照.json', dst/'任务.json']
                    for path, record in zip(inputs, (old, batch)):
                        path.write_text(json.dumps([record], ensure_ascii=False, indent=2), encoding='utf8')
                    proc = subprocess.run([sys.executable, '-B', '-X', 'utf8', 'tools/fp_compare.py',
                                           *map(str, inputs)], capture_output=True, check=True)
                    (dst/'输出.json').write_bytes(proc.stdout)
                    report = json.loads(proc.stdout)
                    if grouped:
                        report = report['批次']['甲']['项目'][str(self.project.pk)]
                        self.assertIs(report['完整'], complete, report)
                    item = report['逐项'][0]
                    results.append(item)
                    self.assertEqual(item['结果'], expected, report)
                    self.assertTrue(item['理由'])
                    self.assertEqual(item['覆盖任务'], [] if expected == unknown else [task['id']])
                    if expected == hit:
                        self.assertEqual(item['匹配任务及ID'], [[task['id'],task['rows'][0]['id']]])
            self.assertEqual(results[:1], results[1:])


    def test_evidence_boundaries(self):
        old, task = self.produce('editions')
        for name in ('missing_scope', 'scope_unknown', 'bool_count', 'missing_detail', 'unknown',
                     'execution', 'mixed', 'duplicate', 'empty_position', 'wrong_version'):
            with self.subTest(name=name):
                other = deepcopy(task)
                top = other['result']['coverage']
                part = top['shards'][0]
                if name == 'missing_scope':
                    part['coverage'].pop('scope')
                elif name == 'scope_unknown':
                    part['coverage']['scope']['state'] = 'unknown'
                elif name == 'bool_count':
                    part['count'] = False
                elif name == 'missing_detail':
                    part.pop('scope_files')
                elif name == 'unknown':
                    top['coverage_state'] = 'unknown'
                elif name == 'execution':
                    top['execution_complete'] = 1
                elif name == 'mixed':
                    other['result']['language'] += ',php'
                elif name == 'duplicate':
                    top['shards'].append(part)
                elif name == 'empty_position':
                    other['coverage'] = []
                else:
                    other['coverage'][0]['version'] = 'c'*64
                other['evidence_digest'] = seal(other)
                self.assertEqual(compare([old], [other])['逐项'][0]['结果'], '缺覆盖证据')

    def test_independent_hit_and_manifest_reference(self):
        old, task = self.produce('editions', 'positive')
        task['expected_shards'] = ['php','python']
        report = compare([old], [task])
        self.assertEqual(report['逐项'][0]['结果'], '仍见')
        self.assertFalse(report['任务'][task['id']]['执行完整'])

    def test_changed_roots(self):
        from tools.input_manifest import file_key
        left, _ = self.produce('booksA')
        right, task = self.produce('booksB')
        self.assertEqual(compare([left], [task])['逐项'][0]['结果'], '缺覆盖证据')
        left.update(logical_path='book.py', file_id=file_key(self.project.pk, 'book.py'))
        self.assertEqual(compare([left], [task])['逐项'][0]['结果'], '覆盖内未见')
        self.assertEqual(compare([dict(left, scan_project_id=self.project.pk+1)], [task])['逐项'][0]['结果'],
                         '缺覆盖证据')
        self.assertEqual(compare([dict(right, truncated=True)], [task])['逐项'][0]['结果'], '旧身份缺证')


    def test_full_source_and_positions(self):
        """相同展示前缀不能合并长正文，同节点多说明不增加位置。"""
        target = self.base
        for i in range(4):
            target = target/('books'+str(i)*50)
        target.mkdir(parents=True)
        path = target/'price.py'
        first, second = 'n'*220+'A', 'n'*220+'B'
        path.write_text(first+';'+first+';'+second+'\n', encoding='utf8')
        project = self.project
        pk = ScanTask.objects.create(task_name='价格', project_id=project.pk, target_path=str(self.base),
                                     parameter_config='[]', is_finished=3).pk
        attempt = start_task(pk).execution_attempt
        set_execution_attempt(pk, attempt)
        self.addCleanup(clear_execution_attempt, pk)
        start = begin_batch(pk, 'start', 'all', 0, marker=True)
        freeze_roster(pk, ['python'])
        key = graph_batch_key('python')
        scan = begin_batch(pk, 'scan', key, 0, marker=True)
        files = [('.py', {'list':[str(path)]})]
        with ParseContext(str(self.base)) as ctx:
            register_input(pk, project.pk, ctx, files)
            sources = ctx.source_index(files)
        rows = [VulnerabilityResult.from_match((str(path),1,code),'42','python')
                for code in (first,first,first,second)]
        for idx, row in enumerate(rows):
            row.analysis = '说明'+str(idx)
        path.write_text('changed')
        persist_results(pk, str(self.base), rows, None, vertices=dict(zip(rows,[29,10,29,31])),
                        source_files=files, sources=sources, batch_key=key)
        commit_batch(scan, [])
        commit_batch(start, [])
        self.assertTrue(settle_success(pk, attempt).ok)
        stages = list(TaskResultStage.objects.filter(task_id=pk).order_by('ordinal'))
        params = [json.loads(s.params_json) for s in stages]
        self.assertGreater(len(params[0]['vulfile_path']), 200)
        self.assertEqual([p['source_code'] for p in params], [first,first,first,second])
        self.assertEqual([p['occurrence'][-1] for p in params], [1,0,1,0])
        self.assertEqual([p['occurrence'][0] for p in params], ['line']*4)
        self.assertEqual(stages[0].published_result_id, stages[2].published_result_id)
        self.assertEqual(len({s.published_result_id for s in stages}), 3)


    def test_single_digest(self):
        with patch.object(graph_pipeline, '_manifest_digest', wraps=graph_pipeline._manifest_digest) as calls:
            self.test_cli_staging()
        self.assertEqual(calls.call_count, 2)

    def test_empty_digest(self):
        from web.input_evidence import register_graph_input
        pk = ScanTask.objects.create(project_id=self.project.pk, target_path=str(self.base),
                                     parameter_config='[]', is_finished=3).pk
        set_execution_attempt(pk, start_task(pk).execution_attempt)
        self.addCleanup(clear_execution_attempt, pk)
        begin_batch(pk, 'start', 'all', 0, marker=True)
        freeze_roster(pk, ['python'])
        with ParseContext(str(self.base)) as context:
            row, digest = register_graph_input(pk, self.project.pk, context, [])
            self.assertEqual(digest.catalog, {})
            self.assertEqual(json.loads(row.graph_plan)['digest'], digest)
            self.assertEqual(register_input(pk, self.project.pk, context, [], graph_protocol=True), row)
            path = self.base/'new.py'
            path.write_bytes(b'book(1)')
            with self.assertRaises(BatchConflict):
                register_graph_input(pk, self.project.pk, context, [('.py', dict(list=[path.name]))])

    def test_registration_paths(self):
        from web.input_evidence import register_graph_input
        for size in (100, 1000):
            root = self.base/str(size)
            root.mkdir()
            names = [str(root/f'title{i}.py') for i in range(size)]
            for name in names:
                Path(name).write_bytes(b'book(1)')
            files = [('.py', dict(list=names))]
            pk = ScanTask.objects.create(project_id=self.project.pk, target_path=str(root),
                                         parameter_config='[]', is_finished=3).pk
            set_execution_attempt(pk, start_task(pk).execution_attempt)
            self.addCleanup(clear_execution_attempt, pk)
            begin_batch(pk, 'start', 'all', 0, marker=True)
            freeze_roster(pk, ['python'])
            with self.subTest(size=size), ParseContext(str(root)) as ctx, patch.object(
                    os.path, 'realpath', wraps=os.path.realpath) as paths, patch(
                    'core.parse_context.open', wraps=open) as reads:
                row, digest = register_graph_input(pk, self.project.pk, ctx, files)
                self.assertEqual(len(json.loads(row.document)['files']), size)
                self.assertEqual(set(digest.catalog), set(names))
                self.assertEqual(reads.call_count, size)
                self.assertLessEqual(paths.call_count, 2)

    def test_two_shard_digest(self):
        self._two_shard_digest(100)

    def test_thousand_paths(self):
        self._two_shard_digest(1000)

    def _two_shard_digest(self, size):
        from contextlib import ExitStack
        from unittest.mock import Mock
        from core import cli
        from web import graph_publication as pub
        from web.write_batches import producing

        names = [f'book{i}.py' for i in range(size - 1)]
        files = [('.py', dict(list=names)), ('.php', dict(list=['card.php']))]
        for name in names:
            (self.base/name).write_bytes(b'title(7)')
        (self.base/'card.php').write_bytes(b'<?php price(5);')
        target = str(self.base)
        pk = ScanTask.objects.create(project_id=self.project.pk, target_path=target,
                                     parameter_config='[]', is_finished=3).pk
        attempt = start_task(pk).execution_attempt
        set_execution_attempt(pk, attempt)
        self.addCleanup(clear_execution_attempt, pk)
        receipts, digests, actual = {}, [], []

        def running(sid):
            handler = Mock()
            handler.status.return_value = {}
            handler.data.side_effect = lambda *a: receipts.setdefault(sid, a[0]) if a else receipts[sid]
            return handler

        @producing
        def scan(target_directory, a_sid, s_sid, language, files, parse_context, input_digest, **kwargs):
            digests.append(input_digest)
            graph = graph_pipeline.build_ast_graph(files=files, language=language, target_directory=target_directory,
                                                   scan_id=a_sid, parse_context=parse_context, input_digest=input_digest)
            scope = dict(graph['scope_evidence'])
            members = scope.pop('files')
            scope.update(state='full')
            persist_results(a_sid, target_directory, [], None, source_files=files,
                            sources=parse_context.source_index(files), batch_key=graph_batch_key(language))
            receipts[s_sid] = dict(code=1001, result=dict(vulnerabilities=[], scope_files=members,
                                    coverage=dict(complete=True, scope=scope, analysis_state='finished')))
            return True

        original = graph_pipeline._manifest_digest

        def measure(*args, **kwargs):
            result = original(*args, **kwargs)
            actual.append(result)
            return result

        with ExitStack() as stack:
            for name in ('load_kunlunmignore', 'Vendors', 'Directory', 'Detection', 'stage_task_export'):
                stack.enter_context(patch.object(cli, name))
            cli.Directory.return_value.collect_files.return_value = (files, size, 0)
            cli.Detection.return_value.language = ['python', 'php']
            cli.Detection.return_value.framework = []
            stack.enter_context(patch.object(cli, 'scan', scan))
            stack.enter_context(patch.object(cli, 'Running', running))
            stack.enter_context(patch.object(graph_pipeline, '_manifest_digest', measure))
            reads = stack.enter_context(patch('core.parse_context.open', wraps=open))
            paths = stack.enter_context(patch.object(os.path, 'realpath', wraps=os.path.realpath))
            cli.start(target, 'csv', str(self.base/'books.csv'), None, a_sid=str(pk),
                      language='all', no_cache=True, skip_display=True)
        self.assertEqual(reads.call_count, size)
        members = {str(self.base/name) for name in names + ['card.php']}
        self.assertEqual(sum(str(c.args[0]) in members for c in paths.call_args_list), 0)
        self.assertTrue(settle_success(pk, attempt).ok)
        self.assertEqual(len(digests), 2)
        self.assertIs(digests[0], digests[1])
        with ParseContext(target) as context, patch.object(ParseContext, 'parse', side_effect=AssertionError):
            context.publication = (pk, attempt, None, self.project.pk)
            for lang in ('python', 'php'):
                self.assertIsNotNone(pub.cached(context, lang, digests[0])[0])
        self.assertEqual(actual, [digests[0]] * 3)
        self.assertIs(digests[0], actual[0])

    def test_cli_staging(self):
        from contextlib import ExitStack
        from unittest.mock import Mock
        from core import cli
        from web.write_batches import producing
        from web.index.models import TaskInputManifest

        path = self.base/'book.py'
        path.write_text('title(7)\n', encoding='utf8')
        target = str(self.base)
        pk = ScanTask.objects.create(task_name='书目', project_id=self.project.pk, target_path=target,
                                     parameter_config='[]', is_finished=3).pk
        attempt = start_task(pk).execution_attempt
        set_execution_attempt(pk, attempt)
        self.addCleanup(clear_execution_attempt, pk)
        receipts = {}

        def running(sid):
            handler = Mock()
            handler.status.return_value = {}
            handler.data.side_effect = lambda *a: receipts.setdefault(sid, a[0]) if a else receipts[sid]
            return handler

        @producing
        def scan(target_directory, a_sid, s_sid, language, files, parse_context, **kwargs):
            item = VulnerabilityResult.from_match((str(path), 1, 'title'), '42', 'python')
            sources = parse_context.source_index(files)
            graph_pipeline.build_ast_graph(files=files, language=language, target_directory=target_directory,
                                           scan_id=a_sid, parse_context=parse_context)
            path.write_text('another(8)')
            persist_results(a_sid, target_directory, [item], None, source_files=files, sources=sources,
                            batch_key=graph_batch_key(language), vertices={item: 4})
            facts = {str(path):dict(status='success', digest=sources.entries[str(path)].raw_digest)}
            scope = dict(candidate=1, selected=1, success=1, skipped=0, failed=0, state='full')
            receipts[s_sid] = dict(code=1001, result=dict(vulnerabilities=[item.__dict__], scope_files=facts,
                                    coverage=dict(complete=True, scope=scope, analysis_state='finished')))
            return True

        def writer(**kwargs):
            _export_csv(receipts[kwargs['sid']], target, kwargs['filename'])
            return True

        with ExitStack() as stack:
            for name in ('load_kunlunmignore', 'Vendors', 'Directory', 'Detection'):
                stack.enter_context(patch.object(cli, name))
            cli.Directory.return_value.collect_files.return_value = ([('.py',dict(list=[path.name]))],1,0)
            cli.Detection.return_value.framework = []
            stack.enter_context(patch.object(cli, 'scan', scan))
            stack.enter_context(patch.object(cli, 'Running', running))
            stack.enter_context(patch.object(cli, 'write_to_file', writer))
            cli.start(target, 'csv', str(self.base/'books.csv'), None,
                      a_sid=str(pk), language='python', skip_display=True)
        with self.captureOnCommitCallbacks(execute=True):
            self.assertTrue(settle_success(pk, attempt).ok)
        task = comparison_task(pk)
        self.assertEqual(TaskInputManifest.objects.get(task_id=pk).manifest_id, task['manifest']['manifest_id'])
        self.assertEqual(task['rows'][0]['occurrence'], ['line','title(7)',1,0])
        self.assertEqual(compare(task['rows'], [task])['逐项'][0]['结果'], '仍见')

    def test_frozen_members(self):
        root = self.base
        a, b, late = [root/(x+'.py') for x in ('book', 'price', 'late')]
        for path in a, b:
            path.write_bytes(b'title(1)')
        pk = ScanTask.objects.create(project_id=self.project.pk, target_path=str(root),
                                     parameter_config='[]', is_finished=3).pk
        set_execution_attempt(pk, start_task(pk).execution_attempt)
        self.addCleanup(clear_execution_attempt, pk)
        begin_batch(pk, 'start', 'all', 0, marker=True)
        freeze_roster(pk, ['python'])
        key = graph_batch_key('python')
        begin_batch(pk, 'scan', key, 0, marker=True)

        def files(*paths):
            return [('.py', dict(list=list(map(str, paths))))]

        with ParseContext(str(root)) as context:
            register_input(pk, self.project.pk, context, files(a,b))
            late.write_bytes(a.read_bytes())
            context.snapshot(str(late))

            def stage(inputs, path):
                row = VulnerabilityResult.from_match((str(path), 1, 'title'), '42', 'python')
                return persist_results(pk, str(root), [row], None, batch_key=key,
                                       source_files=inputs, sources=context.source_index(inputs))

            for inputs in (files(a,b,late), files(a,b), files(a)):
                with self.subTest(inputs=inputs):
                    with self.assertRaises(BatchConflict):
                        stage(inputs, b if inputs == files(a) else late)
                    self.assertFalse(TaskResultStage.objects.filter(task_id=pk).exists())
            self.assertEqual(len(stage(files(a.name), a)), 1)

    def test_incomplete_members(self):
        old, task = self.produce('members')
        part = task['result']['coverage']['shards'][0]
        facts = part['scope_files']
        facts.pop(next(k for k in facts if k.endswith('shelf.py')))
        for cov in (part['coverage'], task['result']['coverage']):
            cov['scope'].update(candidate=1, selected=1, success=1)
        task['evidence_digest'] = seal(task)
        report = compare([old], [task])
        self.assertEqual(report['逐项'][0]['结果'], '缺覆盖证据')
        self.assertIn('scope_members', report['任务'][task['id']]['证据问题'])

    def test_signal_layers(self):
        for level in ('shard', 'result', 'coverage'):
            for field in ('timeout', 'cancelled', 'timed_out'):
                with self.subTest(level=level, field=field):
                    cov = dict(complete=True, analysis_state='finished')
                    data = dict(coverage=cov, vulnerabilities=[])
                    item = dict(code=1001, result=data)
                    dict(shard=item, result=data, coverage=cov)[level][field] = True
                    report = aggregate_receipts([('python', item, None)], 1, 1, '')
                    self.assertEqual(report['code'], 1002)
                    self.assertIn(level+'.'+field, report['msg'])
                    self.assertFalse(report['result']['coverage']['execution_complete'])
        for state, required, count, expected in [
                ('finished', True, 1, True), ('unknown', True, 1, False),
                ('skipped', True, 1, False), ('skipped', True, 0, True),
                ('not_required', False, 1, True), ('not_required', True, 1, False)]:
            with self.subTest(state=state, required=required, count=count):
                cov = dict(complete=True, analysis_state=state,
                           graph_required=required, applicable_files=count)
                item = dict(code=1001, result=dict(coverage=cov, vulnerabilities=[]))
                report = aggregate_receipts([('python', item, None)], count, 1, '')
                self.assertIs(report['result']['coverage']['complete'], expected)

    def test_shard_provenance(self):
        def part(lang, declared, rows):
            data = dict(vulnerabilities=rows, coverage=dict(complete=True))
            if declared is not None:
                data['language'] = declared
            return lang, dict(code=1001, result=data), None
        row = dict(id=42, language='python')
        for declared, here, there, code in [
                ('py', [row], [], 1001), (None, [row], [], 1001),
                ('php', [], [], 1002), ('python', [], [row], 1002),
                ('python', [], [row]*3, 1002)]:
            with self.subTest(declared=declared, count=len(there)):
                answer = aggregate_receipts([part('python', declared, here),
                                             part('javascript', 'js', there)], 2, 2, '')
                self.assertEqual(answer['code'], code)
                self.assertIs(answer['result']['coverage']['complete'], code == 1001)

    def test_shard_order(self):
        old, task = self.produce('shards', 'duplicate')
        part = task['result']['coverage']['shards'][0]
        part['raw_digests'].reverse()
        task['evidence_digest'] = seal(task)
        report = compare([old], [task])
        self.assertFalse(report['任务'][task['id']]['执行完整'])
        self.assertIn('raw_order', report['任务'][task['id']]['证据问题'])

    def test_position_binding(self):
        original = record_receipt
        for field in ('execution_attempt', 'manifest_id', 'attempt'):
            def stale(row, receipt, target, positions):
                original(row, receipt, target, [dict(p, **{field:'older'}) for p in positions])
            with self.subTest(field=field), patch(__name__+'.record_receipt', side_effect=stale):
                with self.assertRaisesRegex(BatchConflict, field):
                    self.produce(field)

    def test_offline_position(self):
        old, task = self.produce('current')
        for field in ('execution_attempt', 'manifest_id', 'attempt'):
            with self.subTest(field=field):
                other = deepcopy(task)
                other['coverage'][0][field] = 'older'
                other['evidence_digest'] = seal(other)
                item = compare([old], [other])['逐项'][0]
                self.assertEqual(item['结果'], '缺覆盖证据')
                self.assertIn('position.'+field, item['理由'])
        position, = task['coverage']
        self.assertEqual(position.get('execution_attempt'), task['attempt'])
        self.assertEqual(position.get('manifest_id'), task['manifest']['manifest_id'])
        self.assertEqual(compare([old], [task])['逐项'][0]['结果'], '覆盖内未见')

    def test_delivery_states(self):
        for mode, expected in [('none', '核验一致'), ('substitution', '已写错行'),
                               ('missing', '交付行数不符'), ('lost', '实物缺失'),
                               ('pending', '待重试'), ('foreign', '归属冲突'), ('absent', '无导出')]:
            with self.subTest(mode=mode):
                old, task = self.produce(mode, mode, delayed=mode == 'pending')
                if mode == 'lost':
                    task['export']['path'] = str(self.base/'absent.csv')
                elif mode == 'foreign':
                    task['export']['attempt'] = 'prior'
                elif mode == 'absent':
                    task['export'] = None
                task['evidence_digest'] = seal(task)
                result = compare([old], [task])
                state = result['任务'][task['id']]
                self.assertTrue(state['实际执行完成'])
                self.assertEqual(state['逐文件覆盖'], 'complete')
                self.assertEqual(state['导出'], expected)
                self.assertEqual(result['逐项'][0]['结果'], '覆盖内未见' if mode == 'none' else '缺覆盖证据')
        old, good = self.produce('unaffected', 'positive')
        self.assertEqual(compare([old], [task, good])['逐项'][0]['结果'], '仍见')

    def test_frozen_receipt_members(self):
        original = record_receipt

        def omit(row, receipt, target, positions):
            top = receipt['result']['coverage']
            part, = top['shards']
            part['scope_files'].popitem()
            for cov in (part['coverage'], top):
                cov['scope'].update(candidate=1, selected=1, success=1)
            original(row, receipt, target, positions)

        with patch(__name__+'.record_receipt', side_effect=omit):
            with self.assertRaisesRegex(BatchConflict, 'scope_members'):
                self.produce('missing-member')
        old, intact = self.produce('full-roster')
        self.assertEqual(compare([old], [intact])['逐项'][0]['结果'], '覆盖内未见')

    def test_coverage_declarations(self):
        def aggregate(level, fields, partial=False):
            scope = dict(candidate=2, selected=2, skipped=0, success=2, failed=0, state='full')
            facts = {'a': dict(status='success'), 'b': dict(status='success')}
            if partial:
                scope.update(selected=1, success=1, skipped=1, state='partial')
                facts['b']['status'] = 'skipped'
            cov = dict(complete=not partial, scope=scope, execution_complete=True)
            result = dict(coverage=cov, scope_files=facts, vulnerabilities=[])
            payload = dict(code=1001, result=result)
            dict(shard=payload, result=result, coverage=cov)[level].update(fields)
            before = deepcopy(payload)
            answer = aggregate_receipts([('python', payload, None)], 2, 1, '')
            self.assertEqual(payload, before)
            return answer['result']['coverage']

        for level in ('shard', 'result', 'coverage'):
            for field, value in [('coverage_state', 'unknown'), ('coverage_state', 'conflict'),
                                 ('coverage_state', None), ('complete', 1),
                                 ('applicable_files', 0), ('applicable_files', -1),
                                 ('incomplete_files', False), ('incomplete_files', 1),
                                 ('incomplete_files', -1), ('complete', False)]:
                if field == 'complete' and value is False and level == 'coverage':
                    continue  # 旧协议的显式失败另由原回归验证。
                with self.subTest(level=level, field=field, value=value):
                    top = aggregate(level, {field:value})
                    self.assertTrue(top['execution_complete'])
                    self.assertFalse(top['complete'])
                    self.assertIn(level+'.'+field, str(top['shards'][0]['coverage_reasons']))
            self.assertTrue(aggregate(level, {})['complete'])
            self.assertTrue(aggregate(level, dict(complete=True, coverage_state='complete',
                                                  applicable_files=2, incomplete_files=0))['complete'])
            limited = aggregate(level, dict(coverage_state='partial', complete=False), partial=True)
            self.assertEqual(limited['coverage_state'], 'partial')
            self.assertTrue(limited['shards'][0]['complete'])

    def test_offline_declarations(self):
        old, task = self.produce('layers')
        for name in ('task', 'result', 'top', 'part', 'coverage'):
            for field, value in [('coverage_state','unknown'), ('applicable_files',0),
                                 ('incomplete_files',True)]:
                with self.subTest(name=name, field=field):
                    other = deepcopy(task)
                    result = other['result']
                    top = result['coverage']
                    part, = top['shards']
                    dict(task=other, result=result, top=top, part=part,
                         coverage=part['coverage'])[name][field] = value
                    other['evidence_digest'] = seal(other)
                    report = compare([old], [other])
                    self.assertEqual(report['逐项'][0]['结果'], '缺覆盖证据')
                    self.assertTrue(report['任务'][task['id']]['实际执行完成'])
                    self.assertIn(field, str(report['逐项'][0]['理由']))
        old, partial = self.produce('partial', partial=True)
        self.assertEqual(compare([old], [partial])['逐项'][0]['结果'], '覆盖内未见')

    def test_actual_no_export(self):
        old, task = self.produce('no-export', export=False)
        saved = ScanTask.objects.get(pk=task['id'])
        self.assertEqual(saved.export_status, '')
        self.assertEqual(saved.export_attempt, '')
        self.assertFalse((self.base/'no-export'/'sheet.csv').exists())
        for change, expected in [({}, '无导出'), ({'attempt':'older'}, '归属冲突'),
                                 ({'path':'other.csv'}, '归属冲突'), ({'status':'superseded'}, '归属冲突')]:
            with self.subTest(change=change):
                sample = deepcopy(task)
                sample['export'].update(change)
                sample['evidence_digest'] = seal(sample)
                report = compare([old], [sample])
                state = report['任务'][task['id']]
                self.assertEqual(state['导出'], expected)
                self.assertTrue(state['实际执行完成'])
                self.assertEqual(state['逐文件覆盖'], 'complete')
                self.assertEqual(report['逐项'][0]['结果'], '缺覆盖证据')

    def test_delivery_without_file_detail(self):
        aggregate = aggregate_receipts

        def missing(parts, *args):
            parts[0][1]['result'].pop('scope_files')
            return aggregate(parts, *args)

        with patch(__name__+'.aggregate_receipts', side_effect=missing):
            old, task = self.produce('no-detail')
        for evidence in (None, [], 'damaged', {'bad': None}):
            for lost in (False, True):
                with self.subTest(evidence=evidence, lost=lost):
                    other = deepcopy(task)
                    other['result']['coverage']['shards'][0]['scope_files'] = evidence
                    if lost:
                        other['export']['path'] = str(self.base/'missing.csv')
                    other['evidence_digest'] = seal(other)
                    report = compare([old], [other])
                    state = report['任务'][task['id']]
                    self.assertEqual(state['导出'], '实物缺失' if lost else '核验一致')
                    self.assertTrue(state['实际执行完成'])
                    self.assertEqual(state['逐文件覆盖'], 'unknown')
                    item, = report['逐项']
                    self.assertEqual(item['结果'], '缺覆盖证据')
                    self.assertIn('scope_files', str(item['理由']))
                    self.assertNotIn('attribute', str(item['理由']))
                    if lost:
                        self.assertIn('missing_csv', item['理由'])

    def test_missing_and_null_coverage(self):
        for fields, code, state in [({}, 1001, 'unknown'), ({'coverage':None}, 1002, 'incomplete'),
                                    ({'coverage':[]}, 1002, 'incomplete')]:
            with self.subTest(fields=fields):
                data = dict(code=1001, result=dict(vulnerabilities=[], **fields))
                receipt = aggregate_receipts([('python', data, None)], 0, 0, '')
                self.assertEqual(receipt['code'], code)
                self.assertEqual(receipt['result']['coverage']['coverage_state'], state)

    def test_processing_units(self):
        from tools.receipt_evidence import audit

        def receipt(lang, skipped):
            files = {'book': dict(status='success')}
            if skipped:
                files['index'] = dict(status='skipped')
            scope = dict(candidate=1 + skipped, selected=1, success=1, failed=0,
                         skipped=int(skipped), state='partial' if skipped else 'full')
            cov = dict(scope=scope, execution_complete=True, complete=not skipped)
            return lang, dict(code=1001, result=dict(coverage=cov, scope_files=files,
                                                     vulnerabilities=[])), None

        # 同一文件每个语种各处理一次。独立文件数保持不变。
        for n in (1, 2, 3):
            for partial in (False, True):
                plan = ['java', 'javascript', 'python'][:n]
                units = [receipt(lang, partial and i == 0) for i, lang in enumerate(plan)]
                total = dict(candidate=n + partial, selected=n, success=n, skipped=int(partial),
                             failed=0, state='partial' if partial else 'full')
                task = aggregate_receipts(units[::-1], 1 + partial, 1, '')
                self.assertEqual(task, aggregate_receipts(units, 1 + partial, 1, ''))
                task.update(status='success', expected_shards=plan, proof=[])
                self.assertEqual(audit(task), [])
                top = task['result']['coverage']
                with self.subTest(n=n, partial=partial, check='线上汇总'):
                    self.assertEqual(top.get('scope'), total)
                    self.assertEqual(task['result']['file'], 1 + partial)
                if n > 1:
                    for field in ('scope', 'applicable_files', 'incomplete_files'):
                        top.pop(field, None)
                    self.assertEqual(audit(task), [])
                for layer in ('task', 'result', 'top'):
                    for field, value in [('applicable_files', n - 1), ('incomplete_files', False),
                                         ('scope', dict(total, state='unknown')),
                                         ('scope', dict(total, success=True)),
                                         ('scope', dict(total, skipped=2)), ('scope', None),
                                         ('scope', dict(total, candidate=n-1, selected=n-1, success=n-1))]:
                        with self.subTest(n=n, partial=partial, layer=layer, field=field, value=value):
                            changed = deepcopy(task)
                            result = changed['result']
                            obj = dict(task=changed, result=result, top=result['coverage'])[layer]
                            obj.update(scope=total, applicable_files=n, incomplete_files=0)
                            self.assertEqual(audit(changed), [])
                            obj[field] = value
                            if isinstance(value, dict):
                                obj['applicable_files'] = value['selected']
                            self.assertIn(layer+'.'+field, str(audit(changed)))

        for bad in (units + units[:1], [receipt('python', False), ('java', dict(
                code=1001, result=dict(coverage=dict(complete=True), vulnerabilities=[])), None)]):
            self.assertNotIn('scope', aggregate_receipts(bad, 1, 1, '')['result']['coverage'])

    def test_policy_reasons(self):
        old, task = self.produce('poems', language='javascript', partial=True)
        project = str(self.project.pk)

        def grouped(*tasks):
            units = [str(t['id']) for t in tasks]
            data = [dict(t, batch='甲', unit=str(t['id']), project=project,
                         expected_units=units) for t in tasks]
            return compare([old], data, external=True)['批次']['甲']['项目'][project]

        alone = grouped(task)
        self.assertEqual(alone['逐项'][0]['结果'], '覆盖内未见')
        self.assertFalse(alone['完整'])
        self.assertIn('策略跳过', str(alone['问题']))
        self.assertNotIn('分片未成功', str(alone['问题']))
        self.assertNotIn('缺有效导出明细', str(alone['问题']))
        _, other = self.produce('novels')
        for fault, reason in [('timeout', '执行失败'), ('missing', '实物缺失'), ('owner', '归属冲突')]:
            with self.subTest(fault=fault):
                damaged = deepcopy(other)
                if fault == 'timeout':
                    damaged['timeout'] = True
                elif fault == 'missing':
                    damaged['export']['path'] = str(self.base/'lost.csv')
                else:
                    damaged['export']['attempt'] = 'another'
                damaged['evidence_digest'] = seal(damaged)
                report = grouped(task, damaged)
                self.assertIn(reason, str(report['问题']))
                self.assertIn('策略跳过', str(report['问题']))
                self.assertFalse(report['完整'])

    def test_old_optional_conflict(self):
        old, task = self.produce('notes', 'single', language='javascript', partial=True)
        top = task['result']['coverage']
        part, = top['shards']
        part.update(coverage_state='complete')
        for layer in (top, part['coverage']):
            layer.update(complete=True, graph_required=False, analysis_state='not_required')
        top['coverage_state'] = 'complete'
        part['coverage'].pop('execution_complete')
        task['evidence_digest'] = seal(task)
        original = deepcopy(task)
        report = compare([old], [task], external=True)
        self.assertEqual(task, original)
        self.assertEqual(report['逐项'][0]['结果'], '仍见')
        state = report['任务'][task['id']]
        self.assertTrue(state['实际执行完成'])
        self.assertEqual(state['逐文件覆盖'], 'unknown')
        self.assertTrue(state['证据问题'])

    def test_entire_plan_skipped(self):
        for n in (1, 2, 3):
            for required in (False, True):
                scope = dict(state='skipped', candidate=1, skipped=1, selected=0, success=0, failed=0)
                cov = dict(complete=False, execution_complete=True, scope=scope, applicable_files=0,
                           graph_required=required, analysis_state='skipped' if required else 'not_required')
                data = dict(coverage=cov, scope_files={'book': dict(status='skipped')}, vulnerabilities=[])
                parts = [(lang, dict(code=1001, result=data), None) for lang in ('java','php','python')[:n]]
                answer = aggregate_receipts(parts, 1, 1, '')
                top = answer['result']['coverage']
                self.assertEqual(answer['code'], 1001)
                self.assertEqual(top['scope']['skipped'], n)
                self.assertEqual(top['coverage_state'], 'partial')
                self.assertTrue(top['execution_complete'])
                self.assertFalse(top['complete'])
"""合成输入的身份、归档交付、脚本映射及解析覆盖。"""
import hashlib
import os
from pathlib import Path
import subprocess
import zipfile

import django
import pytest

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'Kunlun_M.settings_ci')
django.setup()

from core.parse_context import ParseContext
from core.pretreatment import Pretreatment
from tools.input_manifest import freeze
from utils.file import Directory


@pytest.mark.parametrize('style', ['dir', 'slash', 'file'])
def test_A01_path(tmp_path, style, monkeypatch):
    root = tmp_path/'目录 空格'
    root.mkdir()
    for package in ('a','b'):
        (root/package).mkdir()
        (root/package/'Book.class').write_bytes(package.encode())
    path = str(root/'a'/'Book.class') if style=='file' else str(root)
    if style=='slash':
        path = root.as_posix()+'/'
    names = Directory(path).collect_files()[0][0][1]['list']
    monkeypatch.setattr(os, 'chdir', lambda *_: pytest.fail('改变工作目录'))
    pre = Pretreatment()
    pre.init_pre(path, [])
    assert all(not os.path.isabs(n) for n in names)
    assert sorted(pre.parse_context.snapshot(pre.get_path(n)).raw for n in names) == (
        [b'a'] if style=='file' else [b'a',b'b'])


def test_A01_boundary(tmp_path):
    ctx = ParseContext(tmp_path)
    for path in (tmp_path.parent/'other', tmp_path/'.kunlun-derived'/'unknown.js'):
        with pytest.raises(ValueError):
            ctx.canonical(ctx.target, str(path))


def test_A01_units(tmp_path):
    keys = []
    for folder in ['left','right']:
        root = tmp_path/folder
        root.mkdir()
        src = root/'Book.vue'
        src.write_text('book', encoding='utf8')
        with ParseContext(root) as ctx:
            units = [ctx.derive(str(src), 'inline', '1', [], f'{i}.js', b'f()', 3) for i in range(2)]
            files = [('.vue', dict(list=[str(src)])), ('.js', dict(list=units))]
            doc = freeze(ctx, files, 1, 1, 'attempt', ['javascript'])
            keys.append(sorted(doc['files']))
            assert len(keys[-1])==3 and not doc['rejected']
            for unit in units:
                assert ctx.source_index(files).entries[unit].raw == b'f()'
    assert keys[0] == keys[1]
