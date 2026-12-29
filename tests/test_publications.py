"""隔离书目发布，测试使用真实图文件。"""
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

from django.test import TestCase

from core.graph import workspace, graph_pipeline as pipeline
from core.graph.graph_io import AstGraphIO
from core.parse_context import ParseContext
from core.scan_receipts import aggregate_receipts
from web.index.models import Project, ScanTask, set_execution_attempt, clear_execution_attempt
from web.index.task_lifecycle import start_task, settle_success
from web.input_evidence import register_input, record_receipt
from web.write_batches import begin_batch, commit_batch, freeze_roster, graph_batch_key, BatchConflict


class PublicationTests(TestCase):
    def setUp(self):
        self.root = Path(mkdtemp())
        self.target = str(self.root)
        m = patch.object(workspace, 'WORKSPACE_ROOT', str(self.root/'store'))
        m.start()
        self.addCleanup(m.stop)
        project = Project.objects.create(project_name='书库', project_hash='newbooks')
        self.task = ScanTask.objects.create(project_id=project.pk, target_path=self.target,
                                            task_name='目录', parameter_config='[]', is_finished=3)
        self.pk = self.task.pk
        self.addCleanup(clear_execution_attempt, self.pk)
        self.files = [(ext, {'list': [str(self.root/name)]}) for ext, name in
                      [('.py','book.py'),('.php','card.php'),('.txt','intro.txt')]]
        (self.root/'book.py').write_text('def title():return 1')
        (self.root/'card.php').write_text('<?php function price(){return 5;}')
        (self.root/'intro.txt').write_text('books')
        self.start()

    def start(self):
        self.attempt = start_task(self.pk).execution_attempt
        set_execution_attempt(self.pk, self.attempt)
        self.master = begin_batch(self.pk, 'start', 'all', 0, marker=True)
        freeze_roster(self.pk, ['python', 'php'])
        self.ctx = ParseContext(self.target)
        self.addCleanup(self.ctx.close)
        self.digest = pipeline.scan_input_digest(self.target, self.files, self.ctx)
        self.doc = register_input(self.pk, self.task.project_id, self.ctx, self.files, graph_protocol=True)
        self.parts = []

    def part(self, lang, result=False):
        batch = begin_batch(self.pk, 'scan', graph_batch_key(lang), 0, marker=True)
        graph = pipeline.build_ast_graph(files=self.files, language=[lang], target_directory=self.target,
                                         scan_id=self.pk, input_digest=self.digest, parse_context=self.ctx)
        scope = dict(graph['scope_evidence'])
        files = scope.pop('files')
        scope.update(state='full')
        from Kunlun_M.const import VulnerabilityResult
        from web.result_occurrences import persist_results
        objects = []
        if result:
            item = VulnerabilityResult.from_match((next(iter(files)), 1, 'book'), '42', lang)
            item.analysis = '书目' + self.attempt
            objects.append(item)
        data = dict(coverage=dict(complete=True, graph_required=True, scope=scope),
                    scope_files=files, vulnerabilities=[x.__dict__ for x in objects], language=lang)
        self.parts.append((lang, dict(code=1001, result=data), None))
        persist_results(self.pk, self.target, objects, None, batch_key=graph_batch_key(lang),
                        source_files=self.files, sources=self.ctx.source_index(self.files, files))
        commit_batch(batch, [])
        return graph

    def finish(self):
        record_receipt(self.doc, aggregate_receipts(self.parts, len(self.files), len(self.files), self.target), self.target)
        commit_batch(self.master, [])

    def restart(self):
        ScanTask.objects.filter(pk=self.pk).update(is_finished=3, started_at=None)
        self.start()

    def issue(self, label=None, lang='php', vid=None):
        from web import result_occurrences, graph_publication
        from web.result_chains import ChainWriter
        persist = result_occurrences.persist_results

        def write(pk, target, objects, writer, **kwargs):
            for item in objects:
                if label:
                    item.chain = [('book', label, item.file_path, 1, vid),
                                  ('end', '', item.file_path, 0)]
            return persist(pk, target, objects, ChainWriter(pk, None), **kwargs)

        with patch.object(result_occurrences, 'persist_results', write):
            self.part(lang, result=True)
            self.part('python' if lang == 'php' else 'php')
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        return graph_publication.current(self.pk)

    def test_r1(self):
        from web.graph_publication import snapshot
        from web.index.models import TaintChain
        versions = []
        for label in ('甲', '乙', None):
            if versions:
                self.restart()
            versions.append(self.issue(label))
        rows = [snapshot(v) for v in versions]
        self.assertEqual(len({r['rows'][0]['id'] for r in rows}), 1)
        self.assertEqual([[c['node_name'] for c in r['chains']] for r in rows],
                         [['甲', ''], ['乙', ''], []])
        self.assertEqual(TaintChain.objects.count(), 4)
        for v, data in zip(versions, rows):
            for i, c in enumerate(data['chains']):
                self.assertEqual((c['execution_attempt'], c['ordinal'], c['step_order'], c['vid']),
                                 (v.execution_attempt, 0, i, None))

    def test_chain_retry(self):
        from web import graph_publication as pub
        from web.index.models import TaintChain
        from web.result_chains import ChainWriter
        from tests import test_input_delivery as delivery
        fixture = delivery.DeliveryTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        persist = delivery.persist_results

        def duplicate(pk, target, rows, writer, **kwargs):
            for row in rows:
                row.chain = [('book', row.analysis, row.file_path, row.line_number)]
            return persist(pk, target, rows, ChainWriter(pk, None),
                           vertices={row: 1 for row in rows}, **kwargs)

        with patch.object(delivery, 'persist_results', duplicate):
            _, data = fixture.produce('同名', 'duplicate', graph_protocol=True)
        chains = data['chains']
        self.assertEqual([(c['ordinal'], c['node_name']) for c in chains],
                         [(0, '书目'), (1, '价格'), (2, '版本')])
        self.assertEqual(chains[0]['vul_result'], chains[1]['vul_result'])
        self.assertEqual(len({c['stage_id'] for c in chains}), 3)
        self.assertEqual([c['chain_index'] for c in chains], [0, 1, 0])
        commit = pub.commit

        def fail(*args):
            commit(*args)
            raise RuntimeError('受控回滚')

        with patch.object(pub, 'commit', fail), self.assertRaises(RuntimeError):
            self.issue('重试')
        self.assertFalse(TaintChain.objects.filter(scan_task=self.pk).exists())
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.assertEqual([c['node_name'] for c in pub.snapshot(pub.current(self.pk))['chains']], ['重试', ''])

    def test_r5(self):
        from web.graph_publication import snapshot
        graph = pipeline.build_ast_graph(files=self.files, language=['python'],
                                         target_directory=self.target)
        local = graph.vs.find(name='title').index
        version = self.issue('书目', 'python', local)
        merged = AstGraphIO(version.directory).load()
        first, end = snapshot(version)['chains']
        import tarfile
        import json
        from core.import_export import export_project
        with tarfile.open(export_project(self.task.project_id, self.target)) as archive:
            data = json.load(archive.extractfile('db/publications.json'))[str(self.pk)]
            self.assertEqual(data['chains'], [first, end])
        self.assertEqual(first['vid'], merged.vs.find(name='title').index)
        self.assertEqual((first['local_vid'], first['shard']), (local, 'python'))
        self.assertIsNone(end['vid'])
        self.restart()
        with self.assertRaises(BatchConflict):
            self.issue('越界', 'python', graph.vcount())

    def request(self, **query):
        from django.test import RequestFactory
        from django.contrib.auth.models import User
        r = RequestFactory().get('/books/', dict(apitoken='books', **query))
        r.user = User(username='reader')
        return r

    def test_r2(self):
        import json
        from web.api import views
        from web.index import controller
        from web.backend.views import exportresult
        from web.dashboard.controller.tasks import TaskDetailView
        from web.index.models import ScanResultTask
        from web.graph_publication import snapshot
        first = self.issue('甲册')
        rid = snapshot(first)['rows'][0]['id']
        self.restart()
        self.issue('乙册')
        ScanResultTask.objects.filter(pk=rid).update(scan_task_id=900)
        r = self.request(publication_id=first.pk)
        with patch.object(controller, 'API_TOKEN', 'books'):
            for view, kw in [(views.TaskTaintChainApiView, dict(task_id=self.pk)),
                             (views.TaskTaintChainDetailApiView, dict(result_id=rid, vul_id=rid))]:
                out = json.loads(view.as_view()(r, **kw).content)
                self.assertEqual([n['node_content'] for n in out['message']], ['甲册', ''])
                self.assertEqual(out['publication_id'], first.pk)
                bad = view.as_view()(self.request(publication_id='wrong'), **kw)
                self.assertNotEqual(json.loads(bad.content)['code'], 200)
        self.restart()
        html = TaskDetailView.as_view()(r, task_id=self.pk)
        self.assertContains(html, '甲册')
        self.assertContains(html, first.pk)
        self.assertContains(exportresult(r, self.pk), first.pk)
        for fmt in ('csv', 'md', 'html', 'json'):
            response = exportresult(self.request(publication_id=first.pk, format=fmt), self.pk)
            self.assertEqual(response['X-Publication-Id'], first.pk)
        self.assertEqual(TaskDetailView.as_view()(r, task_id=self.pk+1).status_code, 404)

    def test_r3(self):
        import json
        from copy import deepcopy
        from utils.export import stage_task_export, _export_csv, deliver_task_export
        from web.graph_publication import current, snapshot
        from web.index.models import TaskInputManifest
        versions = []
        for name in ('甲', '乙', '甲'):
            if versions:
                self.restart()
            self.part('php', result=True)
            self.part('python')
            self.finish()
            receipt = json.loads(TaskInputManifest.objects.get(pk=self.doc.pk).receipt)['receipt']

            def writer(**kw):
                _export_csv(deepcopy(receipt), self.target, kw['filename'])
                return True

            self.assertTrue(stage_task_export(self.target, 'sample', 'csv', str(self.root/(name+'.csv')),
                                             None, self.pk, self.attempt, writer))
            with self.captureOnCommitCallbacks(execute=True):
                self.assertTrue(settle_success(self.pk, self.attempt).ok)
            versions.append(current(self.pk))
            if len(versions) == 2:
                self.assertEqual(snapshot(versions[0])['export']['status'], 'delivered')
        self.assertEqual([snapshot(v)['export']['status'] for v in versions],
                         ['superseded', 'delivered', 'delivered'])
        self.assertFalse(deliver_task_export(self.pk, versions[0].execution_attempt))
        self.assertTrue(deliver_task_export(self.pk, self.attempt))
        (self.root/'乙.csv').write_bytes(b'changed')
        old = snapshot(versions[1])['export']
        self.assertEqual((old['delivery_status'], old['status']), ('delivered', 'mismatch'))
        self.assertEqual(current(self.pk), versions[-1])

    def test_r4(self):
        import json
        from web.api.views import GraphScansApiView
        from web import graph_publication as pub
        version = self.issue('甲')
        io = AstGraphIO(version.directory)
        original = pub.checksum
        for path in (io.meta_path, io.graph_path, io.index_path):
            with self.subTest(path=path):
                if path == io.index_path:
                    Path(path).write_bytes(b'unexpected')
                with patch.object(pub, 'checksum', lambda p: 'bad' if p == path else original(p)):
                    response = GraphScansApiView.as_view()(self.request())
                    self.assertEqual(response.status_code, 200)
                    body = json.loads(response.content)
                    self.assertEqual(body['code'], 200)
                    row = next(r for r in body['scans'] if r['id'] == self.pk)
                    self.assertFalse(row['graph_exists'])
                    self.assertTrue(row['reason'])
                    with self.assertRaises(BatchConflict):
                        pub.resolve(self.pk)
                    self.assertEqual(pub.snapshot(version)['chains'][0]['node_name'], '甲')

    def test_current_review(self):
        import json
        from django.core.serializers.json import DjangoJSONEncoder
        from web.api import views
        from web.backend.views import exportresult
        from web.dashboard.controller.tasks import TaskDetailView
        from web.graph_publication import snapshot
        from web.index import controller
        from web.index.models import ScanResultTask, TaskPublication
        from web.review_service import review_results

        first = self.issue('旧册')
        rid = snapshot(first)['details'][0]['id']
        qs = ScanResultTask.objects.filter(pk=rid)
        review_results(qs, 'fp', actor='甲审', notes='甲批注', mode='page')
        self.restart()
        second = self.issue('新册')
        fields = ('verification_status', 'verified_at', 'verified_by', 'verification_notes')
        for verdict, who in [('tp', '乙审'), ('', ''), ('fp', '丙审'), (None, '')]:
            if verdict is None:
                qs.update(scan_project_id=self.task.project_id + 100)
            else:
                from datetime import timedelta
                at = second.created_at + timedelta(microseconds=int(who != '丙审'))
                with patch('web.review_service.timezone.now', return_value=at):
                    self.assertEqual(len(review_results(qs, verdict, actor=who or '乙审',
                                                        notes=who+'注', mode='page')), 1)
                if who == '丙审':
                    qs.update(scan_task_id=999)
            for version in (first, second):
                with self.subTest(verdict=verdict, version=version.pk):
                    req = self.request(publication_id=version.pk)
                    expected = qs.values(*fields).get() if who else dict(zip(fields, ('', None, '', '')))
                    expected['reviewed_after_publication'] = (
                        expected['verified_at'] > version.created_at if who else None)
                    expected = json.loads(json.dumps(expected, cls=DjangoJSONEncoder))
                    with patch.object(controller, 'API_TOKEN', 'books'):
                        responses = [views.TaskResultApiView.as_view()(req, task_id=self.pk),
                                     views.TaskResultDetailApiView.as_view()(req, task_id=self.pk, result_id=rid),
                                     exportresult(req, self.pk)]
                    for response in responses:
                        row = json.loads(response.content)['message'][0]
                        self.assertEqual({k: row[k] for k in expected}, expected)
                        self.assertEqual(row['result_type'], '书目'+version.execution_attempt)
                    for fmt in ('html', 'md', 'csv'):
                        content = exportresult(self.request(publication_id=version.pk, format=fmt),
                                               self.pk).content.decode()
                        self.assertNotIn('甲批注', content)
                        if who:
                            self.assertIn(who+'注', content)
                    html = TaskDetailView.as_view()(req, task_id=self.pk)
                    self.assertNotContains(html, '甲批注')
                    if who:
                        self.assertContains(html, who+'注')
                        self.assertContains(html, '晚于本次发布' if expected['reviewed_after_publication']
                                            else '早于或等于本次发布')
                    else:
                        self.assertNotContains(html, '晚于本次发布')
                    self.assertEqual(TaskPublication.objects.get(pk=version.pk).evidence, version.evidence)

    def test_graph_selection(self):
        import json
        from django.test import RequestFactory
        from web.api import graph_session_manager as manager, views
        self.addCleanup(manager._release_all)
        first = self.issue('旧册')
        (self.root/'book.py').write_text('def revised():return 7')
        self.restart()
        latest = self.issue('新册')

        def post(view, data, suffix=''):
            req = RequestFactory().post('/books/'+suffix, data)
            req.user = self.request().user
            return json.loads(view.as_view()(req).content)

        load, release = views.GraphLoadApiView, views.GraphReleaseApiView
        base = dict(scan_id=self.pk)
        self.assertEqual(post(load, base)['generation'], latest.pk)
        for bad in (first.pk, '', '0'*32):
            with self.subTest(bad=bad):
                self.assertNotEqual(post(load, dict(base, publication_id=bad))['code'], 200)
            with self.subTest(release=bad):
                self.assertNotEqual(post(release, dict(base, publication_id=bad))['code'], 200)
                self.assertEqual(manager.session_info()['loaded'][0]['generation'], latest.pk)
        self.assertNotEqual(post(release, dict(publication_id=latest.pk))['code'], 200)
        self.assertNotEqual(post(release, dict(base, publication_id=latest.pk),
                                 '?publication_id='+first.pk)['code'], 200)
        self.assertNotEqual(post(load, base, '?scan_id=999')['code'], 200)
        self.assertNotEqual(post(load, dict(scan_id=self.pk+1, publication_id=latest.pk))['code'], 200)
        for view in (views.GraphQueryApiView, views.GraphNodeSourceApiView, views.GraphSubgraphApiView,
                     views.GraphChainSubgraphApiView, views.GraphNodeVulnsApiView, views.GraphStatusApiView):
            for key in (latest.pk, 'unknown', ''):
                req = self.request(scan_id=self.pk, publication_id=key, vid=1, vids='1,2',
                                   query_type='search', label='function')
                response = json.loads(view.as_view()(req).content)
                if key == latest.pk:
                    self.assertEqual(response['code'], 200, response)
                    self.assertEqual(response['generation'], latest.pk)
                    if view == views.GraphQueryApiView:
                        self.assertIn('revised', [r['name'] for r in response['data']])
                else:
                    self.assertNotEqual(response['code'], 200)
        self.assertEqual(post(release, dict(base, publication_id=latest.pk))['code'], 200)
        self.assertFalse(manager.session_info()['loaded'])

    def test_selection_then_publish(self):
        import json
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from web.api import graph_session_manager as m, views
        self.addCleanup(m._release_all)
        first = self.issue('甲')
        m.load_session(self.pk)
        request = self.request(scan_id=self.pk, publication_id=first.pk,
                               query_type='search', label='function')
        barrier = Barrier(2, timeout=15)
        borrow = m.borrow

        def switch(*args, **kwargs):
            # 请求参数已解析，先完成换版，再允许真实借用。
            barrier.wait()
            self.restart()
            self.issue('乙')
            barrier.wait()
            return borrow(*args, **kwargs)

        def holder():
            (self.root/'book.py').write_text('def nextbook():return 42')
            barrier.wait()
            barrier.wait()
            self.assertEqual(m.loaded_info(self.pk)['generation'], first.pk)

        with ThreadPoolExecutor(1) as pool, patch.object(m, 'borrow', switch):
            waiting = pool.submit(holder)
            response = views.GraphQueryApiView.as_view()(request)
            waiting.result()
        self.assertEqual(json.loads(response.content)['code'], 412)
        self.assertEqual(m.loaded_info(self.pk)['generation'], first.pk)
        with m.borrow(self.pk) as latest:
            self.assertNotEqual(latest.generation, first.pk)
            self.assertIn('nextbook', latest.graph.vs['name'])

    def test_generation_barrier(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from web.api import graph_session_manager as m
        from core.graph.session import AstGraphSession
        self.addCleanup(m._release_all)
        first = self.issue('旧册')
        with m.borrow(self.pk, load=True) as old:
            monitor = patch.object(old, 'close', wraps=old.close)
            closed = monitor.start()
            self.addCleanup(monitor.stop)
            (self.root/'book.py').write_text('def changed():return 8')
            self.restart()
            latest = self.issue('新册')
            ready, proceed = Event(), Event()
            original = AstGraphSession.load

            def paused(obj):
                original(obj)
                ready.set()
                assert proceed.wait(15)

            with patch('web.graph_publication.resolve', return_value=(latest.directory, latest.pk, 'php,python')), \
                    patch.object(AstGraphSession, 'load', paused), ThreadPoolExecutor(1) as pool:
                with self.assertRaises(RuntimeError):
                    with m.borrow(self.pk, expected=first.pk):
                        self.fail('过期借用')
                future = pool.submit(m.load_session, self.pk, expected=latest.pk)
                try:
                    self.assertTrue(ready.wait(10))
                    m.release_session(self.pk, expected=first.pk)
                    self.assertIn('title', old.graph.vs['name'])
                    closed.assert_not_called()
                finally:
                    proceed.set()
                fresh, error = future.result(timeout=15)
                self.assertIsNone(error)
                self.assertEqual(fresh.generation, latest.pk)
                self.assertIn('changed', fresh.graph.vs['name'])
                self.assertFalse(m.release_session(self.pk, expected=first.pk))
                self.assertTrue(m.release_session(self.pk, expected=latest.pk))
                self.assertFalse(m.release_session(self.pk, expected=latest.pk))
        closed.assert_called_once()

    def book_archive(self, graph=True):
        from core import import_export as ie
        if graph:
            version = self.issue('书目')
        else:
            from web.graph_publication import current
            for lang in ('python', 'php'):
                self.part(lang)
                self.parts[-1][1]['result']['coverage'].update(graph_required=False, analysis_state='not_required')
            self.finish()
            self.assertTrue(settle_success(self.pk, self.attempt).ok)
            version = current(self.pk)
        root = patch.object(ie, 'WORKSPACE_ROOT', workspace.WORKSPACE_ROOT)
        root.start()
        self.addCleanup(root.stop)
        return ie.export_project(self.task.project_id, self.target), version

    def test_book_roundtrip(self):
        from core import import_export as ie
        source, version = self.book_archive()
        report = ie.import_project(source)
        self.assertTrue(report['complete'])
        new = ScanTask.objects.get(project_id=report['new_project_id'])
        self.assertNotEqual(self.pk, new.pk)
        graph = AstGraphIO(str(Path(workspace.WORKSPACE_ROOT)/str(new.pk))).load()
        self.assertEqual(graph['applicable_files'], 2)
        self.assertEqual(graph.get_edgelist(), AstGraphIO(version.directory).load().get_edgelist())

    def test_book_damaged(self):
        import io
        import json
        import tarfile
        from core import import_export as ie
        source, version = self.book_archive()
        for leaf in ['graph.pkz', 'meta.json', 'publication.json', '错配', '冲突', '越界']:
            with self.subTest(leaf=leaf):
                path = self.root/(leaf+'.tar.gz')
                with tarfile.open(source) as src, tarfile.open(path, 'w:gz') as out:
                    for member in src:
                        if member.name == f'workspace/{self.pk}/{leaf}':
                            continue
                        payload = src.extractfile(member).read()
                        if leaf == '错配' and member.name == 'db/publications.json':
                            data = json.loads(payload)
                            data[str(self.pk)]['id'] += 1
                            payload = json.dumps(data).encode()
                        if leaf == '冲突' and member.name.endswith('graph.pkz'):
                            payload += b'x'
                        member.size = len(payload)
                        out.addfile(member, io.BytesIO(payload))
                    if leaf == '越界':
                        out.addfile(tarfile.TarInfo(f'workspace/{self.pk}/graphs.sqlite3'))
                count = ScanTask.objects.count()
                if leaf.endswith(('.pkz', '.json')):
                    self.assertFalse(ie.preview_import_project(str(path)).get('complete', True))
                    self.assertFalse(ie.import_project(str(path))['complete'])
                else:
                    for action in (ie.preview_import_project, ie.import_project):
                        with self.assertRaises(ValueError):
                            action(str(path))
                    self.assertEqual(ScanTask.objects.count(), count)

    def check_book_history(self, graph):
        import json
        import tarfile
        from core import import_export as ie
        from web.graph_publication import resolve
        from web.task_results import read_task, task_rows, task_chains
        source, version = self.book_archive(graph)
        with tarfile.open(source) as tar:
            original = json.load(tar.extractfile('db/publications.json'))[str(self.pk)]
        for _ in range(2):
            report = ie.import_project(source)
            self.assertTrue(report['complete'], report)
            project = report['new_project_id']
            local = ScanTask.objects.get(project_id=project)
            self.assertIsNone(local.current_publication_id)
            self.assertFalse(local.execution_attempt)
            selected = read_task(self.request(publication_id=version.pk), local.pk)
            self.assertIsNotNone(selected)
            self.assertIsNone(read_task(self.request(publication_id='0'*32), local.pk))
            details = task_rows(selected)
            self.assertEqual(len(details), len(original['details']))
            self.assertTrue(all(row['scan_task_id'] == local.pk for row in details))
            self.assertEqual(len(task_chains(selected, [r['id'] for r in details])), len(original['chains']))
            if graph:
                path, key, languages = resolve(local.pk)
                self.assertEqual(key, version.pk)
                self.assertEqual(languages, 'php,python')
                self.assertEqual(AstGraphIO(path).load()['applicable_files'], 2)
            else:
                with self.assertRaisesRegex(BatchConflict, '未要求图'):
                    resolve(local.pk)
            source = ie.export_project(project, self.target)
            with tarfile.open(source) as tar:
                self.assertEqual(json.load(tar.extractfile('db/publications.json'))[str(local.pk)], original)

    def test_book_history(self):
        self.check_book_history(True)

    def test_book_without_graph(self):
        self.check_book_history(False)

    def test_book_mixed_import(self):
        from core import import_export as ie
        from web.index.models import ArchivedPublication
        legacy = ScanTask.objects.create(project_id=self.task.project_id, task_name='旧书',
                                         target_path=self.target, parameter_config='[]', is_finished=1)
        pipeline.build_ast_graph(files=self.files, language=['python'],
                                 target_directory=self.target, scan_id=legacy.pk)
        source, version = self.book_archive()
        before = ScanTask.objects.count()
        with patch('core.archive_graph.record', side_effect=RuntimeError('落盘故障')):
            with self.assertRaisesRegex(RuntimeError, '落盘故障'):
                ie.import_project(source)
        self.assertEqual(ScanTask.objects.count(), before)
        report = ie.import_project(source)
        self.assertTrue(report['complete'])
        tasks = ScanTask.objects.filter(project_id=report['new_project_id'])
        self.assertEqual(tasks.count(), 2)
        self.assertEqual(ArchivedPublication.objects.get(task__in=tasks).source_id, version.pk)
        for task in tasks:
            self.assertIsNotNone(AstGraphIO(workspace.get_scan_dir(task.pk)).load())

    def test_logical_root(self):
        import os
        from tools.input_manifest import freeze, alias_index
        # 模拟两个根的实体对应，不创建系统映射。
        physical = self.root.resolve()
        logical = physical.parent / (physical.name + '-目录别名')
        book = physical/'book.py'
        files = [('.py', {'list':['./book.py']})]
        realpath = os.path.realpath

        def redirect(path, **kwargs):
            path = Path(path)
            if logical in (path, *path.parents):
                return str(physical/path.relative_to(logical))
            return realpath(path, **kwargs)

        for single in (False, True):
            target = str(logical/'book.py' if single else logical)
            with self.subTest(single=single), patch('os.path.isfile', return_value=single), ParseContext(target) as ctx:
                with patch.object(ctx, 'resolve', return_value=os.path.join(str(logical), './book.py')), \
                        patch('os.path.realpath', side_effect=redirect):
                    ctx.canonical(target, './book.py')
                    doc = freeze(ctx, files, 1, 2, 'books', ['python'])
                    ctx.bind_input(doc)
                    with patch('builtins.open', side_effect=AssertionError):
                        sources = ctx.source_index(files)
                aliases = alias_index(doc)
                self.assertEqual(aliases[str(logical/'book.py')], aliases[str(book)])
                self.assertIs(sources.entries[str(logical/'book.py')], sources.entries[str(book)])
                self.assertEqual(len(doc['files']), 1)

    def test_scope_alias(self):
        for lang in ('php', 'python'):
            self.part(lang)
            rows = self.parts[-1][1]['result']['scope_files']
            path, status = rows.popitem()
            rows[Path(path).name] = status
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)

    def test_scope_alias_conflicts(self):
        import json
        from web.graph_publication import scope_members
        from tools.input_manifest import alias_index
        doc = json.loads(self.doc.document)
        key = alias_index(doc)['book.py']
        rec = doc['files'][key]
        item = dict(status='success', digest=rec['version'])
        expected = {rec['physical']:dict(item, reason=None)}
        self.assertEqual(scope_members(doc, {'book.py':item}), expected)
        for bad in [{'book.py':dict(item, digest='0'*64)}, {'card.php':item},
                    {'book.py':item, rec['physical']:item}, {'other/book.py':item}]:
            with self.subTest(bad=bad), self.assertRaises(BatchConflict):
                scope_members(doc, bad)

    def test_same_publication_import(self):
        from core import import_export as ie
        from web.index.models import ArchivedPublication
        source, version = self.book_archive()
        for _ in range(2):
            report = ie.import_project(source, force=True)
            self.assertTrue(report['complete'])
            self.assertEqual(ScanTask.objects.get(pk=self.pk).current_publication_id, version.pk)
            self.assertFalse(ArchivedPublication.objects.filter(task_id=self.pk).exists())
            self.assertFalse(Path(workspace.get_scan_dir(self.pk)).exists())

    def test_missing_exact(self):
        import tarfile
        from core import import_export as ie
        source, _ = self.book_archive()
        path = self.root/'缺图.tar.gz'
        missing = f'workspace/{self.pk}/graph.pkz'
        with tarfile.open(source) as src, tarfile.open(path, 'w:gz') as out:
            for member in src:
                if member.name != missing:
                    out.addfile(member, src.extractfile(member))
        self.assertEqual(ie.import_project(str(path))['missing_files'], [missing])

    def test_archive_repeated_in_fresh_project(self):
        from core import import_export as ie
        from web.index.models import ArchivedPublication, ScanResultTask
        source, version = self.book_archive()
        Project.objects.filter(pk=self.task.project_id).update(project_hash='different')
        first = ie.import_project(source)
        pid = first['new_project_id']
        local = ScanTask.objects.get(project_id=pid)
        self.assertNotEqual(self.pk, local.pk)
        self.assertTrue(first['complete'])
        before = list(ScanResultTask.objects.filter(scan_project_id=pid).values_list('pk', flat=True))
        self.assertTrue(ie.import_project(source, force=True)['complete'])
        self.assertEqual(ScanTask.objects.get(project_id=pid).pk, local.pk)
        self.assertEqual(ArchivedPublication.objects.get(task=local).source_id, version.pk)
        self.assertEqual(list(ScanResultTask.objects.filter(scan_project_id=pid).values_list('pk', flat=True)), before)

    def test_missing_history(self):
        import tarfile
        from core import import_export as ie
        source, version = self.book_archive()
        Project.objects.filter(pk=self.task.project_id).update(project_hash='另一个项目')
        for i, leaf in enumerate(('graph.pkz', 'meta.json', 'publication.json', 'db/publications.json')):
            with self.subTest(leaf=leaf):
                name = leaf if leaf.startswith('db/') else f'workspace/{self.pk}/{leaf}'
                path = self.root/f'缺件{i}.tar.gz'
                with tarfile.open(source) as src, tarfile.open(path, 'w:gz') as out:
                    for m in src:
                        if m.name != name:
                            out.addfile(m, src.extractfile(m))
                report = ie.import_project(str(path))
                pid = report['new_project_id']
                local = ScanTask.objects.get(project_id=pid)
                self.assertFalse(report['complete'])
                self.assertFalse(ie.import_project(str(path), force=True)['complete'])
                again = ie.export_project(pid, self.target)
                self.assertEqual(ie.preview_import_project(again)['missing_graph_files'],
                                 [f'workspace/{local.pk}/{leaf}'])
                from web.index.models import ArchivedGraphGap, ArchivedPublication
                gap = ArchivedGraphGap.objects.get(task=local)
                self.assertFalse(gap.repaired_by)
                with patch('core.archive_graph.retain_gaps', side_effect=ValueError('补证中止')):
                    with self.assertRaises(ValueError):
                        ie.import_project(source, force=True)
                self.assertFalse(ArchivedPublication.objects.filter(task=local).exists())
                self.assertTrue(ie.import_project(source, force=True)['complete'])
                gap.refresh_from_db()
                self.assertTrue(gap.repaired_by)
                self.assertEqual(ScanTask.objects.get(project_id=pid).pk, local.pk)
                self.assertEqual(ie.preview_import_project(ie.export_project(pid, self.target))['missing_graph_files'], [])
                Project.objects.filter(pk=pid).update(project_hash=f'独立书架{i}')
                second = ie.import_project(again)
                self.assertFalse(second['complete'])
                Project.objects.filter(pk=second['new_project_id']).update(
                    project_hash=f'归档{i}')

    def check_skipped(self, names):
        from core import import_export as ie
        from tools.receipt_evidence import scope_state
        self.issue()
        (self.root/'node_modules').mkdir()
        (self.root/'node_modules/shelf.py').write_bytes(b'title=2')
        self.files = [('.py', {'list': names})]
        self.restart()
        for lang in ('php', 'python'):
            graph = self.part(lang)
            coverage = self.parts[-1][1]['result']['coverage']
            scope = coverage['scope']
            scope.update(state=scope_state(scope))
            if scope['skipped']:
                coverage.update(execution_complete=True, complete=False)
        self.assertEqual(graph['applicable_files'], len(names)-1)
        self.assertEqual(scope['skipped'], 1)
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        with patch.object(ie, 'WORKSPACE_ROOT', workspace.WORKSPACE_ROOT):
            path = ie.export_project(self.task.project_id, self.target)
            report = ie.import_project(path)
            self.assertTrue(report['complete'])
            row = ScanTask.objects.get(project_id=report['new_project_id'])
            saved = AstGraphIO(str(Path(workspace.WORKSPACE_ROOT)/str(row.pk))).load()
            self.assertEqual(saved['scope_evidence']['files']['python'], graph['scope_evidence']['files'])
            self.assertEqual(saved['applicable_files'], len(names)-1)
            again = ie.export_project(row.project_id, self.target)
            self.assertEqual(ie.preview_import_project(again)['missing_graph_files'], [])

    def test_only_skipped(self):
        self.check_skipped(['node_modules/shelf.py'])

    def test_partly_skipped(self):
        self.check_skipped(['node_modules/shelf.py', 'book.py'])

    def test_imported_reviews(self):
        from core import import_export as ie
        from web.index.models import ScanResultTask, ArchivedPublication
        from web.review_service import review_results
        from web.task_results import read_task, task_rows, task_row
        for lang in ('php', 'python'):
            self.part(lang, result=True)
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        original = ScanResultTask.objects.filter(scan_project_id=self.task.project_id)
        self.assertEqual(len(review_results(original, 'fp', actor='源审', notes='源批注', mode='page')), 2)
        with patch.object(ie, 'WORKSPACE_ROOT', workspace.WORKSPACE_ROOT):
            path = ie.export_project(self.task.project_id, self.target)
            pid = ie.import_project(path)['new_project_id']
        task = ScanTask.objects.get(project_id=pid)
        history = ArchivedPublication.objects.get(task=task)
        before = history.payload, history.checksum
        local = ScanResultTask.objects.filter(scan_project_id=pid)
        fields = ('verification_status', 'verified_at', 'verified_by', 'verification_notes')
        for verdict in ('tp', 'fp', ''):
            self.assertEqual(len(review_results(local, verdict, actor='本地审', notes='本地批注', mode='page')), 2)
            for args in ({}, dict(publication_id=history.source_id)):
                selected = read_task(self.request(**args), task.pk)
                rows = task_rows(selected)
                self.assertEqual(len(rows), 2)
                for row in rows:
                    self.assertEqual(row, task_row(selected, row['id']))
                    expected = local.values(*fields).get(pk=row['id']) if verdict else dict(zip(fields, ('', None, '', '')))
                    self.assertEqual({k:row[k] for k in fields}, expected)
                    self.assertIsNone(row['reviewed_after_publication'])
                with self.assertNumQueries(1):
                    self.assertEqual(task_rows(selected), rows)
            history.refresh_from_db()
            self.assertEqual((history.payload, history.checksum), before)
            self.assertEqual(original.filter(verification_notes='源批注').count(), 2)
        task.refresh_from_db()
        self.assertIsNone(task.current_publication_id)

    def editions(self):
        import tarfile
        from core import import_export as ie
        first, a = self.book_archive()
        self.restart()
        (self.root/'book.py').write_text('title = 7')
        b = self.issue('修订')
        second = ie.export_project(self.task.project_id, self.target)
        Project.objects.filter(pk=self.task.project_id).update(project_hash='另存书库')

        def omit(path, leaf='graph.pkz'):
            target = self.root/(Path(path).name+leaf+'.tar.gz')
            with tarfile.open(path) as src, tarfile.open(target, 'w:gz') as out:
                for m in src:
                    if m.name != f'workspace/{self.pk}/{leaf}':
                        out.addfile(m, src.extractfile(m))
            return str(target)
        return [(first, omit(first), a.pk), (second, omit(second), b.pk)], omit(first, 'meta.json')

    def test_cross_source(self):
        import hashlib
        from core import import_export as ie
        from web.index.models import ArchivedPublication, ArchivedGraphGap, ScanResultTask
        from web.review_service import review_results
        books, _ = self.editions()
        for a, b in (books, books[::-1]):
            for initial in a[:2]:
                pid = ie.import_project(initial)['new_project_id']
                task = ScanTask.objects.get(project_id=pid)
                qs = ScanResultTask.objects.filter(scan_project_id=pid)
                self.assertTrue(review_results(qs, 'fp', actor='编校', notes='保留', mode='page'))

                def state():
                    return (list(ScanTask.objects.filter(project_id=pid).values()), list(qs.values()),
                            list(ArchivedGraphGap.objects.filter(task=task).values()),
                            list(ArchivedPublication.objects.filter(task=task).values()),
                            {p:hashlib.sha256(p.read_bytes()).digest() for p in
                             Path(workspace.WORKSPACE_ROOT).rglob('*') if p.is_file()})
                for path in b[:2]:
                    for action in (ie.preview_import_project, ie.import_project):
                        with self.subTest(initial=initial, path=path, action=action.__name__):
                            before = state()
                            digest = hashlib.sha256(Path(path).read_bytes()).digest()
                            with self.assertRaisesRegex(ValueError, '来源冲突'):
                                action(path, force=True)
                            self.assertEqual(before, state())
                            self.assertEqual(digest, hashlib.sha256(Path(path).read_bytes()).digest())
                with self.subTest(repair=initial):
                    self.assertTrue(ie.import_project(a[0], force=True)['complete'])
                    self.assertEqual(ArchivedPublication.objects.get(task=task).source_id, a[2])
                Project.objects.filter(pk=pid).update(project_hash=f'独立书架{pid}')

    def test_partial_replay(self):
        from core import import_export as ie
        from web.index.models import ArchivedGraphGap
        books, other = self.editions()
        full, partial, _ = books[0]
        pid = ie.import_project(partial)['new_project_id']
        pending = ArchivedGraphGap.objects.filter(project_id=pid)
        self.assertFalse(ie.import_project(other, force=True)['complete'])
        self.assertEqual(pending.filter(repaired_by='').count(), 2)
        for _ in range(2):
            self.assertTrue(ie.import_project(full, force=True)['complete'])
            self.assertFalse(ie.import_project(partial, force=True)['complete'])
            self.assertFalse(pending.filter(repaired_by='').exists())
            self.assertEqual(pending.count(), 2)
        Project.objects.filter(pk=pid).update(project_hash='另一书架')
        fresh = ie.import_project(full)['new_project_id']
        self.assertFalse(ie.import_project(partial, force=True)['complete'])
        self.assertFalse(ArchivedGraphGap.objects.filter(project_id=fresh, repaired_by='').exists())

    def test_existing_conflict(self):
        import json
        from core import import_export as ie
        from web.index.models import ArchivedGraphGap
        from web.task_results import read_task
        books, _ = self.editions()
        for path in books[0][:2]:
            pid = ie.import_project(path)['new_project_id']
            task = ScanTask.objects.get(project_id=pid)
            ArchivedGraphGap.objects.create(task=task, project_id=pid, identity='旧矛盾',
                origin=json.dumps(dict(task=self.pk, project=self.task.project_id,
                    publication=books[1][2], snapshot='其他快照', missing=['meta.json'],
                    archive='另一包', reason='缺件')))
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, f'任务 {task.pk}'):
                ie.export_project(pid, self.target)
            if path == books[0][0]:
                self.assertIsNotNone(read_task(self.request(publication_id=books[0][2]), task.pk))
            Project.objects.filter(pk=pid).update(project_hash=f'已隔离{pid}')

    def test_archive(self):
        import json
        import tarfile
        from core.import_export import export_project
        from web.graph_publication import current
        from web.task_results import task_rows
        from web.index.models import ScanResultTask
        from web.api.views import GraphLoadApiView
        from django.test import RequestFactory
        from types import SimpleNamespace
        from web.api import graph_session_manager as manager
        self.part('php', result=True)
        self.part('python')
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.task.refresh_from_db()
        version = current(self.pk)
        request = RequestFactory().post('/books/', {'scan_id': self.pk})
        request.user = SimpleNamespace(is_authenticated=True)
        self.addCleanup(manager._release_all)
        for _ in range(2):
            response = GraphLoadApiView.as_view()(request)
            self.assertEqual(json.loads(response.content)['generation'], version.pk)
        archive = export_project(self.task.project_id, str(self.root))
        with tarfile.open(archive) as tar:
            data = json.load(tar.extractfile('db/publications.json'))[str(self.pk)]
            self.assertEqual(data['publication_id'], version.pk)
            folder = self.root/'read'
            folder.mkdir()
            for name in ('graph.pkz','meta.json'):
                (folder/name).write_bytes(tar.extractfile(f'workspace/{self.pk}/{name}').read())
            graph = AstGraphIO(str(folder)).load()
            self.assertEqual(graph['applicable_files'], 2)
            with manager.borrow(self.pk) as session:
                self.assertEqual(graph.get_edgelist(), session.graph.get_edgelist())
                self.assertEqual(graph['shard_attributes'], session.graph['shard_attributes'])
        ScanResultTask.objects.filter(pk=data['proof'][0]['result_id']).update(result_type='后来',scan_task_id=654)
        self.assertEqual(task_rows(self.task)[0]['result_type'], '书目'+self.attempt)
        Path(version.directory,'graph.pkz').write_bytes(b'bad')
        self.assertIsNone(manager.get_session(self.pk))
        self.assertIn(self.pk, manager.session_info()['errors'])

    def test_rollback(self):
        from web import graph_publication as pub
        from web.index.models import ScanResultTask
        self.part('php', result=True)
        self.part('python')
        self.finish()
        call = pub.commit
        def fail(*args):
            call(*args)
            raise RuntimeError('故障')
        with patch.object(pub,'commit',fail), self.assertRaises(RuntimeError):
            settle_success(self.pk,self.attempt)
        self.assertIsNone(pub.current(self.pk))
        self.assertFalse(ScanResultTask.objects.exists())
        with self.captureOnCommitCallbacks(execute=True), patch.object(pub,'register_index',side_effect=OSError):
            self.assertTrue(settle_success(self.pk,self.attempt).ok)
        version = pub.current(self.pk)
        self.assertEqual(pub.resolve(self.pk)[1],version.pk)
        self.assertFalse(settle_success(self.pk,self.attempt).ok)
        self.assertEqual(ScanResultTask.objects.count(),1)
        pub.register_index(version)
        pub.register_index(version)

    def test_private(self):
        self.assertIsNone(pipeline.graph_build_issue(self.part('python')))
        self.assertIsNone(AstGraphIO(workspace.get_scan_dir(self.pk)).load())

    def scan_book(self, lang, mode='', **options):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from core import scanner
        rule = SimpleNamespace(status=True, language=lang, svid=1, match_mode=mode)
        rules = {'Book': SimpleNamespace(Book=lambda: rule)}
        with patch('rules.tamper._loader.detect_frameworks', return_value=[]), \
                patch.object(scanner, 'Rule', return_value=Mock(rules=lambda *a, **k: rules)), \
                patch.object(scanner, '_get_rule_sink_names', return_value=['book']), \
                patch('core.graph.graph_analyzer.GraphAnalyzer') as analyzer, \
                patch.object(scanner, 'Running') as capture:
            analyzer.return_value.find_sinks.return_value = []
            ok = scanner.scan(self.target, a_sid=self.pk, s_sid='books', files=self.files,
                              file_count=3, language=[lang], input_digest=self.digest,
                              parse_context=self.ctx, **options)
            receipt = capture.return_value.data.call_args.args[0]
            self.parts.append((lang, receipt, None))
            return ok, receipt

    def test_registration_failure(self):
        from web import graph_publication as pub
        from web.index.models import TaskWriteBatch
        prior = self.issue('书目')
        self.restart()
        with patch.object(pub, 'stage', side_effect=OSError('临时故障')):
            ok, receipt = self.scan_book('php', auto_yes=True)
        self.assertFalse(ok)
        self.assertEqual(receipt['code'], 1002)
        self.assertFalse(receipt['result']['coverage']['complete'])
        self.assertEqual(TaskWriteBatch.objects.get(task_id=self.pk, execution_attempt=self.attempt,
                         producer='scan', batch_key=graph_batch_key('php')).state, 'FAILED')
        with patch.object(pub, 'stage', side_effect=BatchConflict('变更')), self.assertRaises(BatchConflict):
            self.scan_book('python', auto_yes=True)
        self.assertEqual(pub.current(self.pk), prior)

    def test_seal_once(self):
        from web import graph_publication as pub
        self.part('python')
        self.part('php')
        record_receipt(self.doc, aggregate_receipts(self.parts, 3, 3, self.target), self.target)
        root = self.root/'store'/'sealed'
        with patch.object(AstGraphIO, 'save', autospec=True, side_effect=AstGraphIO.save) as save:
            for _ in range(2):
                self.assertEqual(settle_success(self.pk, self.attempt).outcome, 'batch_pending')
            self.assertFalse(root.exists())
            commit_batch(self.master, [])
            for _ in range(2):
                with patch.object(pub, 'commit', side_effect=RuntimeError), self.assertRaises(RuntimeError):
                    settle_success(self.pk, self.attempt)
            self.assertTrue(settle_success(self.pk, self.attempt).ok)
            self.assertFalse(settle_success(self.pk, self.attempt).ok)
            self.assertEqual(save.call_count, 1)
            self.assertEqual(len(list(root.rglob('graph.pkz'))), 1)
            self.assertIsNotNone(pub.verified_graph(pub.current(self.pk)))

    def test_bad_candidates(self):
        import json
        from web import graph_publication as pub
        old = self.issue()
        self.restart()
        new = self.issue()
        self.restart()
        path = Path(pub.index(new)['parts']['php']['path'])/'meta.json'
        valid = json.loads(path.read_bytes())
        for bad in ('{', '{}', '[]', '"书"', '1', 'null', json.dumps(dict(valid, node_count=True))):
            with self.subTest(bad=bad):
                path.write_text(bad, encoding='utf8')
                graph, info = pub.cached(self.ctx, 'php', self.digest)
                self.assertEqual(info['publication'], old.pk)
                self.assertGreater(graph.vcount(), 0)
        with self.assertRaisesRegex(ValueError, '确认异常'):
            pub.cached(self.ctx, 'php', self.digest, approve=lambda _: self.fail_prompt())
        self.assertNotIn('php', self.ctx.verified_parts)

    def fail_prompt(self):
        raise ValueError('确认异常')

    def test_skip_private(self):
        from web import graph_publication as pub
        with patch.object(pub, 'cached', wraps=pub.cached) as lookup, patch.object(pub, 'stage', wraps=pub.stage) as stage:
            for lang in ('php', 'python'):
                ok, receipt = self.scan_book(lang, 'only-keyword', auto_yes=True)
                self.assertTrue(ok)
                self.assertFalse(receipt['result']['coverage']['graph_required'])
            lookup.assert_not_called()
            stage.assert_not_called()
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.assertEqual(pub.index(pub.current(self.pk))['parts'], {})
        self.assertFalse(list(self.root.rglob('graph.pkz')))

    def test_list_isolation(self):
        from web.dashboard.controller.tasks import TaskListView, TaskDetailView
        from web.backend.views import exportresult
        version = self.issue('书目')
        type(version).objects.filter(pk=version.pk).update(evidence_digest='损坏')
        request = self.request()
        response = TaskListView.as_view()(request)
        response.render()
        self.assertContains(response, '证据不可用')
        self.assertIsNone(response.context_data['tasks'][0].result_count)
        import json
        from web.api.views import TaskResultApiView
        from web.index import controller
        with patch.object(controller, 'API_TOKEN', 'books'):
            data = TaskResultApiView.as_view()(request, task_id=self.pk)
            self.assertNotEqual(json.loads(data.content)['code'], 200)
        self.assertNotEqual(TaskDetailView.as_view()(request, task_id=self.pk).status_code, 200)
        self.assertNotEqual(exportresult(request, self.pk).status_code, 200)

    def test_count_projection(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from web.task_results import task_result_counts, task_rows
        version = self.issue('书目')
        with CaptureQueriesContext(connection) as queries:
            self.assertEqual(task_result_counts([self.pk])[self.pk], (1, 0))
        self.assertFalse(any('"index_taskpublication"."evidence"' in q['sql'] for q in queries))
        from web.index.models import PublicationMembers
        task = ScanTask.objects.get(pk=self.pk)
        type(version).objects.filter(pk=version.pk).update(evidence='{}')
        self.assertEqual(task_result_counts([self.pk])[self.pk], (1, 0))
        with self.assertRaises(BatchConflict):
            task_rows(task)
        PublicationMembers.objects.filter(pk=version.pk).update(members=[])
        self.assertEqual(task_result_counts([self.pk])[self.pk], (None, None))

    def test_count_rollback(self):
        from web.index.models import PublicationMembers, TaskPublication
        self.part('php')
        self.part('python')
        self.finish()
        with patch.object(PublicationMembers.objects, 'create', side_effect=RuntimeError), self.assertRaises(RuntimeError):
            settle_success(self.pk, self.attempt)
        self.assertFalse(TaskPublication.objects.filter(task_id=self.pk).exists())
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.assertEqual(PublicationMembers.objects.get(task_id=self.pk).members, [])

    def test_pinned_reader(self):
        from web.task_results import task_rows, task_chains, read_task
        first = self.issue('甲册')
        task = ScanTask.objects.get(pk=self.pk)
        request_task = read_task(self.request(publication_id=first.pk), self.pk)
        ids = [r['id'] for r in task_rows(task)]
        self.assertEqual(len(task_chains(task, ids)), 2)
        self.assertEqual(task_chains(task, []), [])
        self.restart()
        self.issue('乙册')
        task.refresh_from_db()
        self.assertEqual(task_chains(request_task, ids)[0].node_name, '甲册')
        self.assertEqual(task_chains(task, [r['id'] for r in task_rows(task)])[0].node_name, '乙册')

    def test_activity_times(self):
        import json
        from web.task_results import read_task, task_rows, task_result_counts
        from web.review_service import deactivate_result
        from web.backend.views import exportresult
        from web.dashboard.controller.tasks import TaskDetailView
        from web.index.models import ScanResultTask
        version = self.issue('甲册')
        request = self.request(publication_id=version.pk)
        task = read_task(request, self.pk)
        rid = task_rows(task)[0]['id']
        self.assertEqual(deactivate_result(rid, self.pk, self.task.project_id), 'ok')
        row = task_rows(task)[0]
        self.assertIs(row['active_at_publication'], True)
        self.assertIs(row['current_is_active'], False)
        self.assertIs(row['is_active'], True)
        self.assertEqual(task_result_counts([self.pk])[self.pk][0], 1)
        self.assertContains(TaskDetailView.as_view()(request, task_id=self.pk), '已停用')
        for fmt in ('json', 'csv', 'html', 'md'):
            response = exportresult(self.request(publication_id=version.pk, format=fmt), self.pk)
            self.assertContains(response, 'active_at_publication')
            self.assertContains(response, 'current_is_active')
            if fmt == 'json':
                self.assertIs(json.loads(response.content)['message'][0]['current_is_active'], False)
        ScanResultTask.objects.filter(pk=rid).update(scan_project_id=99999)
        self.assertIsNone(task_rows(task)[0]['current_is_active'])
        self.assertEqual(type(version).objects.get(pk=version.pk).evidence, version.evidence)

    def test_cli_retry_registration(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        from unittest.mock import Mock
        from core import cli, scanner
        from web import graph_publication as pub
        from web.index.task_lifecycle import settle_failure
        from web.index.models import TaskPublication
        old = self.issue('旧书')
        stage = pub.stage
        receipts = {}

        def running(sid):
            obj = Mock()
            obj.status.return_value = {}
            obj.data.side_effect = lambda *a: receipts.setdefault(sid, a[0]) if a else receipts[sid]
            return obj

        def interrupted(ctx, pk, lang, *args):
            if lang == 'php':
                raise OSError('登记失败')
            return stage(ctx, pk, lang, *args)

        def launch():
            attempt = start_task(self.pk).execution_attempt
            set_execution_attempt(self.pk, attempt)
            receipts.clear()
            cli.start(self.target, 'json', None, None, a_sid=str(self.pk), language='all',
                      auto_yes=True, skip_display=True)
            return attempt

        with ExitStack() as stack:
            for name in ('load_kunlunmignore', 'Vendors', 'Directory', 'Detection', 'stage_task_export'):
                stack.enter_context(patch.object(cli, name))
            cli.Directory.return_value.collect_files.return_value = (self.files, 3, 0)
            cli.Detection.return_value.framework = []
            cli.Detection.return_value.language = ['python', 'php']
            for module in (cli, scanner):
                stack.enter_context(patch.object(module, 'Running', running))
            rules = {}
            for lang in ('python', 'php'):
                rule = SimpleNamespace(status=True, language=lang, svid=1, match_mode='')
                rules[lang] = SimpleNamespace(**{lang: lambda r=rule: r})
            stack.enter_context(patch.object(scanner, 'Rule', return_value=Mock(rules=lambda *a, **k: rules)))
            stack.enter_context(patch('rules.tamper._loader.detect_frameworks', return_value=[]))
            stack.enter_context(patch.object(scanner, '_get_rule_sink_names', return_value=['book']))
            stack.enter_context(patch('core.graph.graph_analyzer.GraphAnalyzer')).return_value.find_sinks.return_value = []
            ScanTask.objects.filter(pk=self.pk).update(is_finished=3, started_at=None)
            with patch.object(pub, 'stage', interrupted), self.assertRaises(RuntimeError):
                launch()
            self.assertEqual(pub.current(self.pk), old)
            failed = ScanTask.objects.get(pk=self.pk).execution_attempt
            self.assertTrue(settle_failure(self.pk, failed).ok)
            ScanTask.objects.filter(pk=self.pk).update(is_finished=3, started_at=None)
            new = launch()
            self.assertFalse(settle_success(self.pk, failed).ok)
            self.assertTrue(settle_success(self.pk, new).ok)
            self.assertEqual(TaskPublication.objects.filter(task_id=self.pk).count(), 2)
            self.assertEqual(set(pub.index(pub.current(self.pk))['parts']), {'php', 'python'})

    def test_mixed_modes(self):
        from web import graph_publication as pub
        self.issue()
        for lang, other, accept in [('python', 'php', 'Y'), ('php', 'python', 'n')]:
            self.restart()
            with patch('builtins.input', return_value=accept) as prompt:
                self.assertTrue(self.scan_book(other, 'only-keyword')[0])
                ok, receipt = self.scan_book(lang)
                self.assertTrue(ok)
                prompt.assert_called_once()
            self.assertEqual(receipt['result']['coverage']['graph_source'], 'cache' if accept == 'Y' else 'build')
            self.finish()
            self.assertTrue(settle_success(self.pk, self.attempt).ok)
            self.assertEqual(list(pub.verified_graph(pub.current(self.pk))['parts']), [lang])

    def test_seal_tamper(self):
        from web import graph_publication as pub
        self.part('php')
        self.part('python')
        self.finish()
        root = self.root/'store'
        first = pub.prepare(self.pk, self.attempt)

        def inventory():
            return {str(p): (p.stat().st_mtime_ns, p.stat().st_size, pub.checksum(p))
                    for p in root.rglob('*') if p.is_file()}

        before = inventory()
        second = pub.prepare(self.pk, self.attempt)
        self.assertEqual(first.path, second.path)
        self.assertEqual(before, inventory())
        with (Path(first.path)/'graph.pkz').open('ab') as stream:
            stream.write(b'book')
        with self.assertRaises(BatchConflict):
            settle_success(self.pk, self.attempt)
        self.assertIsNone(pub.current(self.pk))

    def test_cache_exhausted(self):
        from web import graph_publication as pub
        versions = []
        for _ in range(3):
            versions.append(self.issue())
            self.restart()
        for version in reversed(versions[1:]):
            (Path(pub.index(version)['parts']['php']['path'])/'meta.json').write_text('[]')
        graph, info = pub.cached(self.ctx, 'php', self.digest)
        self.assertEqual(info['publication'], versions[0].pk)
        pub.stage(self.ctx, self.pk, 'php', graph, self.digest, info)
        from web.index.task_lifecycle import settle_failure
        self.assertTrue(settle_failure(self.pk, self.attempt).ok)
        self.restart()
        (Path(info['ref']['path'])/'meta.json').write_text('null')
        with patch.object(pipeline, 'build_ast_graph', wraps=pipeline.build_ast_graph) as build:
            self.assertTrue(self.scan_book('php', auto_yes=True)[0])
            self.assertEqual(build.call_count, 1)

    def test_coverage_failure(self):
        (self.root/'book.py').write_text('def')
        self.pk = ScanTask.objects.create(project_id=self.task.project_id, task_name='书目',
            target_path=self.target, parameter_config='[]', is_finished=3).pk
        self.addCleanup(clear_execution_attempt, self.pk)
        self.start()
        ok, receipt = self.scan_book('python', 'only-keyword')
        self.assertFalse(ok)
        self.assertEqual(receipt['code'], 1002)
        cov = receipt['result']['coverage']
        self.assertFalse(cov['complete'])
        self.assertEqual(cov['scope']['failed'], 1)
        self.assertFalse(list(self.root.rglob('graph.pkz')))

    def check_part_window(self, hot, leaf):
        from web import graph_publication as pub
        from web.index.models import ScanResultTask, TaskPublication
        old = self.issue('原书')
        ScanResultTask.objects.filter(scan_task_id=self.pk).update(verified_by='甲')
        self.restart()
        if hot:
            self.assertTrue(self.scan_book('php', auto_yes=True)[0])
        else:
            self.part('php', result=True)
        self.part('python')
        self.finish()
        prepare = pub.prepare
        first = prepare(self.pk, self.attempt)
        io = AstGraphIO(first.plan['parts']['php']['path'])
        target = Path(getattr(io, leaf))
        before = target.read_bytes() if target.exists() else None

        def changed(*args):
            sealed = prepare(*args)
            self.assertEqual(sealed.path, first.path)
            target.write_bytes(b'[]')
            return sealed

        with patch.object(pub, 'prepare', changed), self.assertRaises(BatchConflict):
            settle_success(self.pk, self.attempt)
        self.assertEqual(pub.current(self.pk), old)
        pub.verified_graph(old)
        self.assertEqual(TaskPublication.objects.filter(task_id=self.pk).count(), 1)
        self.assertTrue(ScanResultTask.objects.filter(scan_task_id=self.pk, verified_by='甲').exists())
        if before is not None:
            target.write_bytes(before)
            with patch.object(AstGraphIO, 'save', side_effect=AssertionError):
                self.assertTrue(settle_success(self.pk, self.attempt).ok)
                self.assertFalse(settle_success(self.pk, self.attempt).ok)

    def test_source_window(self):
        self.check_part_window(False, 'meta_path')

    def test_cached_window(self):
        self.check_part_window(True, 'graph_path')

    def test_unexpected_index(self):
        self.check_part_window(False, 'index_path')

    def test_publication_owner(self):
        from web import graph_publication as pub
        from web.index.models import PublicationMembers
        original = self.task.project_id
        old = self.issue('甲')
        project = Project.objects.create(project_name='乙', project_hash='other-book')
        ScanTask.objects.filter(pk=self.pk).update(project_id=project.pk)
        self.task.refresh_from_db()
        self.restart()
        before = self.private_state()
        self.assertIsNone(pub.cached(self.ctx, 'php', self.digest)[0])
        self.assertEqual(self.private_state(), before)
        self.assertEqual(pub.snapshot(old)['manifest']['project'], original)
        with patch.object(PublicationMembers.objects, 'create'):
            valid = self.issue('乙')
        self.restart()
        self.assertEqual(pub.cached(self.ctx, 'php', self.digest)[1]['publication'], valid.pk)

    def test_owner_before_commit(self):
        from web import graph_publication as pub
        first = self.issue('甲')
        self.task = ScanTask.objects.create(project_id=self.task.project_id, task_name='另一书',
            target_path=self.target, parameter_config='[]', is_finished=3)
        self.pk = self.task.pk
        self.addCleanup(clear_execution_attempt, self.pk)
        self.start()
        self.assertTrue(self.scan_book('php', auto_yes=True)[0])
        self.part('python')
        self.finish()
        prepare = pub.prepare

        def moved(*args):
            result = prepare(*args)
            ScanTask.objects.filter(pk=first.task_id).update(project_id=999)
            return result

        with patch.object(pub, 'prepare', moved), self.assertRaises(BatchConflict):
            settle_success(self.pk, self.attempt)
        self.assertIsNone(pub.current(self.pk))

    def test_owner_during_selection(self):
        from web import graph_publication as pub
        from web.index.models import TaskInputManifest
        first = self.issue('甲')
        self.restart()
        second = self.issue('乙')
        self.restart()
        rows = TaskInputManifest.objects.filter(manifest_id=second.manifest_id)
        graph, info = pub.cached(self.ctx, 'php', self.digest)
        rows.update(document='{}')
        with self.assertRaises(BatchConflict):
            pub.stage(self.ctx, self.pk, 'php', graph, self.digest, info)
        self.assertEqual(pub.cached(self.ctx, 'php', self.digest)[1]['publication'], first.pk)

    def test_archive_links(self):
        import html
        import re
        from urllib.parse import parse_qsl, urlsplit
        from core import import_export as ie
        from web.backend.views import exportresult
        from web.dashboard.controller.tasks import TaskDetailView
        from web.task_results import read_task, task_chains, task_rows

        source, old = self.book_archive(True)
        report = ie.import_project(source)
        self.assertTrue(report['complete'])
        self.task = ScanTask.objects.get(project_id=report['new_project_id'])
        self.pk = self.task.pk
        self.addCleanup(clear_execution_attempt, self.pk)

        def check(version, **query):
            req = self.request(**query)
            selected = read_task(req, self.pk)
            self.assertEqual(selected.current_publication_id,
                             ScanTask.objects.get(pk=self.pk).current_publication_id)
            rows = task_rows(selected)
            self.assertEqual(len(rows), 1)
            self.assertEqual(len(task_chains(selected, [rows[0]['id']])), 2)
            page = TaskDetailView.as_view()(req, task_id=self.pk)
            body = page.content.decode()
            self.assertEqual(body.count('<td>发布时状态'), 1)
            links = re.findall(r'href="([^"]*format=[^"]*)"', body)
            self.assertEqual(len(links), 4)
            for link in links:
                params = dict(parse_qsl(urlsplit(html.unescape(link)).query))
                self.assertEqual(params.get('publication_id'), version.pk)
                response = exportresult(self.request(**params), self.pk)
                self.assertEqual(response['X-Publication-Id'], version.pk)
                self.assertContains(response, version.pk)

        with self.subTest('导入'):
            check(old, publication_id=old.pk)
        ScanTask.objects.filter(pk=self.pk).update(is_finished=3, started_at=None)
        self.start()
        with self.subTest('新执行'):
            check(old, publication_id=old.pk)
        new = self.issue('新书')
        with self.subTest('再次发布'):
            check(old, publication_id=old.pk)
        check(new)
        check(new, publication_id=new.pk)
        self.assertIsNone(read_task(self.request(publication_id='不存在'), self.pk))

    def test_mixed_cells(self):
        import csv
        import html
        import io
        import json
        import re
        from tests.test_input_delivery import DeliveryTests
        from web.backend.views import exportresult
        from web.task_results import read_task, task_rows

        delivery = DeliveryTests()
        delivery.setUp()
        self.addCleanup(delivery.doCleanups)
        delivery.produce('书价', 'duplicate', graph_protocol=True)
        task = ScanTask.objects.get(project_id=delivery.project.pk)
        key = task.current_publication_id
        rows = task_rows(read_task(self.request(publication_id=key), task.pk))
        self.assertEqual(sorted(len(r.get('analyses', [])) for r in rows), [0, 2])
        rows[0]['current_is_active'] = False
        rows[1]['current_is_active'] = None

        def render(fmt):
            res = exportresult(self.request(publication_id=key, format=fmt), task.pk)
            self.assertEqual(res['X-Publication-Id'], key)
            return res.content.decode()

        for sample in (rows, rows[::-1], []):
            with patch('web.backend.views.task_rows', return_value=sample):
                data = json.loads(render('json'))['message']
                table = list(csv.reader(io.StringIO(render('csv'))))
                heads = table[0]
                self.assertIn('publication_id', heads)
                expected = [heads]
                for row in data:
                    if 'analyses' in row:
                        row['analyses'] = json.dumps(row['analyses'], ensure_ascii=False)
                    expected.append(['' if row.get(k) is None else str(row[k]) for k in heads])
                cells = [[html.unescape(v) for v in re.findall(r'<t[hd]>(.*?)</t[hd]>', s, re.S)]
                         for s in re.findall(r'<tr>(.*?)</tr>', render('html'), re.S)]
                md = [s[2:-2].split(' | ') for s in render('md').splitlines() if s.startswith('| ')]
                for fmt, grid in [('csv', table), ('html', cells), ('md', md[:1] + md[2:])]:
                    with self.subTest(fmt=fmt, count=len(sample)):
                        self.assertEqual(grid, expected)
        self.assertEqual(sorted(len(r.get('analyses', [])) for r in rows), [0, 2])

    def indirect_books(self):
        from web import graph_publication as pub
        from web.index.models import PublicationMembers
        first = self.issue('旧书')

        def begin():
            self.task = ScanTask.objects.create(project_id=self.task.project_id, task_name='再版',
                target_path=self.target, parameter_config='[]', is_finished=3)
            self.pk = self.task.pk
            self.addCleanup(clear_execution_attempt, self.pk)
            self.start()

        begin()
        with patch.object(PublicationMembers.objects, 'create'):
            original = self.issue('底本')
        begin()
        self.assertTrue(self.scan_book('php', auto_yes=True)[0])
        self.part('python')
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        middle = pub.current(self.pk)
        self.assertEqual(pub.index(middle)['parts']['php']['parent'], original.pk)
        begin()
        return first, original, middle

    def test_indirect_origin(self):
        from web import graph_publication as pub
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        first, original, middle = self.indirect_books()
        for lang, expected in [('php', middle), ('php', first), ('python', middle)]:
            with CaptureQueriesContext(connection) as queries:
                _, info = pub.cached(self.ctx, lang, self.digest)
            self.assertEqual(len(queries), 1)
            self.assertNotIn('"evidence"', queries[0]['sql'])
            self.assertEqual(info['publication'], expected.pk)
            ScanTask.objects.filter(pk=original.task_id).update(project_id=999)

    def test_indirect_confirm(self):
        from web import graph_publication as pub
        _, original, middle = self.indirect_books()

        def move(info):
            self.assertEqual(info['scan_id'], middle.task_id)
            ScanTask.objects.filter(pk=original.task_id).update(project_id=999)
            return True

        graph, info = pub.cached(self.ctx, 'php', self.digest, approve=move)
        with self.assertRaises(BatchConflict):
            pub.stage(self.ctx, self.pk, 'php', graph, self.digest, info)

    def test_indirect_commit(self):
        from web import graph_publication as pub
        _, original, middle = self.indirect_books()
        for lang in ['php', 'python']:
            self.assertTrue(self.scan_book(lang, auto_yes=True)[0])
        self.finish()
        prepare = pub.prepare

        def moved(*args):
            sealed = prepare(*args)
            ScanTask.objects.filter(pk=original.task_id).update(project_id=999)
            return sealed

        with patch.object(pub, 'prepare', moved), self.assertRaises(BatchConflict):
            settle_success(self.pk, self.attempt)
        self.assertIsNone(pub.current(self.pk))

    def test_markdown_cells(self):
        import html
        import json
        from web.backend.views import exportresult
        from web.review_service import review_results
        from web.index.models import ScanResultTask
        from web.task_results import task_rows, read_task

        version = self.issue('书目')
        req = self.request(publication_id=version.pk, format='md')
        result = ScanResultTask.objects.filter(pk=task_rows(read_task(req, self.pk))[0]['id'])
        note = '精装\\|平装 &amp; <br>\r\n再版\r附录\n尾'
        review_results(result, 'tp', actor='编辑', mode='page', notes=note)
        rows = task_rows(read_task(req, self.pk))
        self.assertEqual(rows[0]['verification_notes'], note)

        def check(expected):
            response = exportresult(req, self.pk)
            self.assertEqual(response['X-Publication-Id'], version.pk)
            lines = [line for line in response.content.decode().splitlines() if line.startswith('| ')]
            self.assertEqual(len(lines), len(expected) + 2)
            keys = lines[0][2:-2].split(' | ')
            for line, row in zip(lines[2:], expected):
                self.assertEqual(line.count('|'), len(keys) + 1)
                cells = [html.unescape(cell.replace('<br>', '\n')) for cell in line[2:-2].split(' | ')]
                for key, cell in zip(keys, cells, strict=True):
                    value = row.get(key)
                    if key == 'analyses' and value is not None:
                        value = json.dumps(value, ensure_ascii=False)
                    text = '' if value is None else str(value)
                    self.assertEqual(cell, text.replace('\r\n', '\n').replace('\r', '\n'), key)

        with self.subTest('真实复核'):
            check(rows)
        mixed = [dict(rows[0], analyses=[note, '原文 | &#124;'], current_is_active=False),
                 dict(rows[0], verification_notes=None, id=0)]
        with patch('web.backend.views.task_rows', return_value=mixed):
            check(mixed)
        with patch('web.backend.views.task_rows', return_value=[]):
            check([])

    def test_missing(self):
        self.part('php')
        self.finish()
        with self.assertRaises(BatchConflict):
            settle_success(self.pk, self.attempt)

    def test_publish(self):
        self.part('php')
        self.part('python')
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.task.refresh_from_db()
        self.assertTrue(getattr(self.task, 'current_publication_id', None))

    def test_plan(self):
        alias = self.root/'more.py'
        alias.write_text('def other():return 3')
        files = self.files+[('.py', {'list':[str(alias),'more.py']})]
        for order in (['python','php'],['php','python']):
            graph = pipeline.build_graph_set(867,self.target,files,order)
            self.assertEqual(graph['applicable_files'],3)
            self.assertEqual(graph['directory_files'],4)
            reread = AstGraphIO(workspace.get_scan_dir(867)).load()
            self.assertEqual(graph.get_edgelist(),reread.get_edgelist())
            self.assertEqual(graph['scope_evidence'],reread['scope_evidence'])

    def private_state(self):
        import hashlib
        self.doc.refresh_from_db()
        root = self.root/'store'/'private'
        return self.doc.graph_plan, {
            str(p.relative_to(root)): (p.stat().st_size, p.stat().st_mtime_ns,
                                      hashlib.sha256(p.read_bytes()).hexdigest())
            for p in root.rglob('*') if p.is_file()}

    def test_private_replay(self):
        import json
        from web import graph_publication as pub
        book, card = self.part('python'), self.part('php')
        before = self.private_state()
        changed = book.copy()
        changed['edition'] = 2
        with patch.object(AstGraphIO, 'save', autospec=True, side_effect=AstGraphIO.save) as save:
            for graph in (book, card):
                pub.stage(self.ctx, self.pk, 'python' if graph is book else 'php', graph, self.digest)
            for lang, graph in [('python', changed), ('php', book)]:
                with self.assertRaises(BatchConflict):
                    pub.stage(self.ctx, self.pk, lang, graph, self.digest)
            pub.stage(self.ctx, self.pk, 'python', book, self.digest)
            save.assert_not_called()
        self.assertEqual(before, self.private_state())
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        parts = pub.index(pub.current(self.pk))['parts']
        planned = json.loads(before[0])['parts']
        self.assertEqual(set(parts), {'python', 'php'})
        for lang, ref in planned.items():
            self.assertEqual({key: parts[lang][key] for key in ref}, ref)
            pub.read_part(parts[lang], lang)
        self.assertEqual({Path(r['path']) for r in parts.values()},
                         {p.parent for p in (self.root/'store'/'private').rglob('graph.pkz')})
        self.restart()
        for lang in parts:
            graph, source = pub.cached(self.ctx, lang, self.digest)
            pub.stage(self.ctx, self.pk, lang, graph, self.digest, source)
        self.assertEqual(before[1], self.private_state()[1])

    def test_verified_cache(self):
        from web import graph_publication as pub
        version = self.issue()
        self.restart()
        before = self.private_state()[1]
        with patch.object(pub, 'read_part', wraps=pub.read_part) as reads, patch.object(
                AstGraphIO, 'save', side_effect=AssertionError), patch.object(
                ParseContext, 'parse', side_effect=AssertionError):
            for lang in ('python', 'php'):
                graph, info = pub.cached(self.ctx, lang, self.digest)
                self.assertEqual(info['publication'], version.pk)
                pub.stage(self.ctx, self.pk, lang, graph, self.digest, info)
            self.assertEqual(reads.call_count, 2)
        self.assertEqual(before, self.private_state()[1])

    def test_source_changes(self):
        from web import graph_publication as pub
        version = self.issue()
        self.restart()
        graph, info = pub.cached(self.ctx, 'python', self.digest)
        before = self.private_state()
        def reject(value, source):
            with self.assertRaises(BatchConflict):
                pub.stage(self.ctx, self.pk, 'python', value, self.digest, source)

        changed = graph.copy()
        changed['note'] = '改动'
        reject(changed, info)
        changed = graph.copy()
        changed.vs[0]['note'] = '改动'
        reject(changed, info)
        reject(graph, dict(info, ref=dict(info['ref'], payload='bad')))
        with self.subTest(case='来源版本失效'):
            reject(graph, dict(info, publication='expired'))
        with self.subTest(case='项目不同'), patch.object(
                self.ctx, 'publication', (*self.ctx.publication[:3], -1)):
            reject(graph, info)
        io = AstGraphIO(info['ref']['path'])
        for path in (Path(version.directory)/'publication.json', Path(io.graph_path), Path(io.meta_path)):
            with self.subTest(file=path.name):
                original = path.read_bytes()
                try:
                    path.write_bytes(original + b' ')
                    reject(graph, info)
                finally:
                    path.write_bytes(original)
        self.assertEqual(before[0], self.private_state()[0])
        pub.stage(self.ctx, self.pk, 'python', graph, self.digest, info)

    def test_legacy_submission(self):
        import json
        from web import graph_publication as pub
        self.issue()
        (self.root/'intro.txt').write_bytes(b'catalog')
        self.restart()
        graph, info = pub.cached(self.ctx, 'python', self.digest)
        pub.stage(self.ctx, self.pk, 'python', graph, self.digest, info)
        self.doc.refresh_from_db()
        plan = json.loads(self.doc.graph_plan)
        plan.pop('submissions')
        self.doc.graph_plan = pub.encode(plan)
        self.doc.save(update_fields=['graph_plan'])
        before = self.private_state()
        with patch.object(pub, 'read_part', wraps=pub.read_part) as reads:
            pub.stage(self.ctx, self.pk, 'python', graph, self.digest)
            self.assertEqual(reads.call_count, 1)
        self.assertEqual(before, self.private_state())

    def test_before_acceptance(self):
        from core import scanner
        from web import graph_publication as pub
        self.issue()
        self.restart()
        before = self.private_state()
        with patch.object(pub, '_payload', wraps=pub._payload) as payload:
            def decline(prompt):
                self.assertEqual(payload.call_count, 0)
                return 'n'

            with patch('builtins.input', decline):
                graph, info = scanner._managed_cache(self.ctx, 'python', self.digest, False)
            self.assertIsNone(graph)
            self.assertEqual(info, {'reason': 'user_declined'})
            self.assertFalse(self.ctx.verified_parts)
            self.assertEqual(payload.call_count, 0)
            self.assertEqual(self.private_state(), before)
            with patch('builtins.input', return_value='y') as answer:
                graph, info = scanner._managed_cache(self.ctx, 'python', self.digest, False)
            answer.assert_called_once()
            self.assertEqual(payload.call_count, 1)
            graph['note'] = 'changed'
            with self.assertRaises(BatchConflict):
                pub.stage(self.ctx, self.pk, 'python', graph, self.digest, info)
            self.assertEqual(self.private_state(), before)
            with patch('builtins.input', side_effect=AssertionError):
                graph, info = scanner._managed_cache(self.ctx, 'python', self.digest, True)
            pub.stage(self.ctx, self.pk, 'python', graph, self.digest, info)

    def test_real_replay(self):
        from web import graph_publication as pub
        self.issue()
        (self.root/'intro.txt').write_bytes(b'edition')
        self.restart()
        for lang in ('python', 'php'):
            with self.subTest(language=lang):
                if lang == 'python':
                    self.part(lang)
                graph, info = pub.cached(self.ctx, lang, self.digest)
                if lang == 'php':
                    pub.stage(self.ctx, self.pk, lang, graph, self.digest, info)
                before = self.private_state()
                if lang == 'python':
                    pub.stage(self.ctx, self.pk, lang, graph, self.digest, info)
                else:
                    self.part(lang)
                self.assertEqual(before, self.private_state())
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        for lang, ref in pub.index(pub.current(self.pk))['parts'].items():
            pub.read_part(ref, lang)

    def test_value_recovery(self):
        import json
        from web import graph_publication as pub
        with patch.object(pub, 'stage'):
            graph = self.part('python')
        title = 'catalogue'
        graph['books'] = [title, title, 1]
        args = self.ctx, self.pk, 'python'
        with patch.object(type(self.doc), 'save', side_effect=RuntimeError), self.assertRaises(RuntimeError):
            pub.stage(*args, graph, self.digest)
        claim, = (self.root/'store'/'private').rglob('claim')
        claim.write_text(claim.read_text('ascii').splitlines()[-1], encoding='ascii')
        other = graph.copy()
        for value in (True, 1.0, None):
            other['books'] = [title, title, value]
            with self.assertRaises(BatchConflict):
                pub.stage(*args, other, self.digest)
        other['books'] = [title, title.encode().decode(), 1]
        before = self.private_state()[1]
        with patch.object(AstGraphIO, 'save', side_effect=AssertionError):
            pub.stage(*args, other, self.digest)
        self.assertEqual(before, self.private_state()[1])
        plan = json.loads(self.private_state()[0])
        plan.pop('submissions')
        self.doc.graph_plan = pub.encode(plan)
        self.doc.save(update_fields=['graph_plan'])
        pub.stage(*args, other, self.digest)
        other['books'][-1] = True
        with self.assertRaises(BatchConflict):
            pub.stage(*args, other, self.digest)

    def test_value_identity(self):
        from web import graph_publication as pub
        graph = self.part('python')
        graph['books'] = ['same title'] * 2 + [1]
        # 用新执行保存含共享字符串的图。
        self.part('php')
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.restart()
        args = self.ctx, self.pk, 'python'
        pub.stage(*args, graph, self.digest)
        other = graph.copy()
        before = self.private_state()
        for value in (True, 1.0, None):
            other['books'] = ['same title'] * 2 + [value]
            with self.assertRaises(BatchConflict):
                pub.stage(*args, other, self.digest)
        other['books'] = ['same title', 'same title'.encode().decode(), 1]
        pub.stage(*args, other, self.digest)
        self.assertEqual(before, self.private_state())

    def test_column_order_retry(self):
        import igraph
        from web import graph_publication as pub
        with patch.object(pub, 'stage'):
            graph = self.part('python')
        graph['input_catalog'] = self.digest.catalog
        # 两个进程根据不同哈希顺序建立同一组列，行序和有向边必须保持。
        other = igraph.Graph(graph.vcount(), graph.get_edgelist(), graph.is_directed(),
                             {k: graph[k] for k in graph.attributes()},
                             {k: graph.vs[k] for k in reversed(graph.vs.attributes())},
                             {k: graph.es[k] for k in reversed(graph.es.attributes())})
        self.assertNotEqual(graph.vs.attributes(), other.vs.attributes())
        args = self.ctx, self.pk, 'python'
        with patch.object(type(self.doc), 'save', side_effect=RuntimeError), self.assertRaises(RuntimeError):
            pub.stage(*args, graph, self.digest)
        before = self.private_state()[1]
        with patch.object(AstGraphIO, 'save', side_effect=AssertionError):
            pub.stage(*args, other, self.digest)
            pub.stage(*args, graph, self.digest)
            other.es[0]['label'] = 'changed'
            with self.assertRaises(BatchConflict):
                pub.stage(*args, other, self.digest)
        self.assertEqual(before, self.private_state()[1])

    def test_switch_origin(self):
        import json
        from web import graph_publication as pub
        previous = self.issue()
        for turn in range(4):
            if turn % 2:
                (self.root/'intro.txt').write_text(f'edition {turn}')
            self.restart()
            for lang in ('python', 'php'):
                graph, info = pub.cached(self.ctx, lang, self.digest)
                self.assertEqual(info['publication'], previous.pk)
                sources = [info, None] if (turn < 2) == (lang == 'php') else [None, info]
                args = self.ctx, self.pk, lang
                pub.stage(*args, graph, self.digest, sources[0])
                before = self.private_state()
                ref = json.loads(before[0])['parts'][lang]
                self.assertEqual(ref.get('parent'), previous.pk if sources[0] else None)
                for source in sources:
                    with self.subTest(turn=turn, language=lang, cache=bool(source)):
                        pub.stage(*args, graph, self.digest, source)
                        changed = graph.copy()
                        changed['edition'] = 42
                        with self.assertRaises(BatchConflict):
                            pub.stage(*args, changed, self.digest, source)
                        self.assertEqual(before, self.private_state())
            with patch.object(pub, 'stage'):
                self.part('php')
                self.part('python')
            self.finish()
            self.assertTrue(settle_success(self.pk, self.attempt).ok)
            previous = pub.current(self.pk)
            for lang, ref in pub.index(previous)['parts'].items():
                pub.read_part(ref, lang)

    def test_private_recovery(self):
        from web import graph_publication as pub
        with patch.object(pub, 'stage'):
            book = self.part('python')

        def stage():
            pub.stage(self.ctx, self.pk, 'python', book, self.digest)

        with patch.object(AstGraphIO, 'save', side_effect=OSError):
            with self.assertRaises(OSError):
                stage()
        with patch.object(type(self.doc), 'save', side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                stage()
        before = self.private_state()
        self.assertIsNone(pub.current(self.pk))
        with patch.object(AstGraphIO, 'save', side_effect=AssertionError):
            stage()
        self.assertEqual(before[1], self.private_state()[1])

    def test_private_stale(self):
        from web import graph_publication as pub
        with patch.object(pub, 'stage'):
            book = self.part('python')
        before = self.private_state()
        def stage():
            pub.stage(self.ctx, self.pk, 'python', book, self.digest)
        type(self.doc).objects.filter(pk=self.doc.pk).update(receipt='{}')
        with self.assertRaises(BatchConflict):
            stage()
        self.assertEqual(before, self.private_state())
        type(self.doc).objects.filter(pk=self.doc.pk).update(receipt=None)
        save = AstGraphIO.save
        def cancel(io, graph):
            save(io, graph)
            ScanTask.objects.filter(pk=self.pk).update(execution_attempt='expired')
        with patch.object(AstGraphIO, 'save', cancel), self.assertRaises(BatchConflict):
            stage()
        after = self.private_state()
        self.assertEqual(before[0], after[0])
        with self.assertRaises(BatchConflict):
            stage()
        self.assertEqual(after, self.private_state())

    def test_private_competition(self):
        import subprocess
        import sys
        subprocess.run([sys.executable, '-B', '-m', 'tests.publication_race'], check=True, timeout=120)

    def test_attempt(self):
        from web import graph_publication as pub
        from web.index.task_lifecycle import cancel_task
        graph = self.part('php')
        graph['applicable_files'] += 1
        with self.assertRaises(BatchConflict):
            pub.stage(self.ctx,self.pk,'php',graph,self.digest)
        import json
        self.task.refresh_from_db()
        ScanTask.objects.filter(pk=self.pk).update(options_json=json.dumps(
            {'_dispatch_claim': self.task.started_at.timestamp()}))
        self.assertTrue(cancel_task(self.pk, signal_pid=False).ok)
        with self.assertRaises(BatchConflict):
            pub.stage(self.ctx,self.pk,'php',graph,self.digest)
        self.assertFalse(settle_success(self.pk,self.attempt).ok)
        self.assertIsNone(pub.current(self.pk))

    def test_no_graph(self):
        from web import graph_publication as pub
        for lang in ['php','python']:
            self.part(lang)
            cov = self.parts[-1][1]['result']['coverage']
            cov.update(graph_required=False, analysis_state='not_required')
        self.finish()
        self.assertTrue(settle_success(self.pk,self.attempt).ok)
        plan = pub.index(pub.current(self.pk))
        self.assertEqual(plan['states'], dict(php='not_required', python='not_required'))
        self.assertEqual(plan['parts'],{})
        with self.assertRaisesRegex(BatchConflict, '未要求'):
            pub.resolve(self.pk)

    def test_zero(self):
        from web import graph_publication as pub
        from tools.receipt_evidence import scope_state
        self.files = [('.py', {'list':['node_modules/shelf.py']})]
        (self.root/'node_modules').mkdir()
        (self.root/'node_modules/shelf.py').write_text('title=2')
        self.task = ScanTask.objects.create(project_id=self.task.project_id, target_path=self.target,
                                           task_name='空', parameter_config='[]', is_finished=3)
        self.pk = self.task.pk
        self.addCleanup(clear_execution_attempt, self.pk)
        self.start()
        for lang in ['php','python']:
            self.part(lang)
            cov = self.parts[-1][1]['result']['coverage']
            scope = cov['scope']
            scope.update(state=scope_state(scope))
            if scope['skipped']:
                cov.update(execution_complete=True, complete=False)
        self.finish()
        self.assertTrue(settle_success(self.pk,self.attempt).ok)
        plan = pub.index(pub.current(self.pk))
        self.assertEqual(plan['states'],dict(php='empty',python='skipped'))
        self.assertEqual(plan['size'],dict(node_count=0,edge_count=0))

    def test_missing_after_stage(self):
        from web import graph_publication as pub
        import json
        self.part('php')
        self.part('python')
        self.finish()
        self.doc.refresh_from_db()
        path = json.loads(self.doc.graph_plan)['parts']['php']['path']
        Path(path,'graph.pkz').write_bytes(b'incomplete')
        with self.assertRaisesRegex(BatchConflict,'摘要'):
            settle_success(self.pk,self.attempt)
        self.assertIsNone(pub.current(self.pk))

    def test_bad_manifest(self):
        from web import graph_publication as pub
        graph = self.part('php')
        with self.assertRaises(BatchConflict):
            pub.stage(self.ctx,self.pk,'php',graph,pipeline.InputDigest('bad',self.digest.catalog))

    def test_register_digest_boundaries(self):
        from web.input_evidence import register_graph_input
        again, digest = register_graph_input(self.pk, self.task.project_id, self.ctx, self.files[::-1])
        self.assertEqual((again.pk, digest.catalog), (self.doc.pk, self.digest.catalog))
        self.assertIsNot(digest, self.digest)
        book = self.root/'book.py'
        changed = [
            self.files[:-1],
            [('.py', dict(list=[str(book)], shared=True)), *self.files[1:]],
            [('.py', dict(list=[str(book), book.name])), *self.files[1:]],
        ]
        for files in changed:
            with self.subTest(files=files), self.assertRaises(BatchConflict):
                register_graph_input(self.pk, self.task.project_id, self.ctx, files)
        other = self.root/'shelf'
        other.mkdir()
        (other/book.name).write_bytes(book.read_bytes())
        with ParseContext(str(other)) as context, self.assertRaises(BatchConflict):
            register_graph_input(self.pk, self.task.project_id, context, [('.py', dict(list=[book.name]))])
        book.write_bytes(b'book(7)')
        with ParseContext(self.target) as context, self.assertRaises(BatchConflict):
            register_graph_input(self.pk, self.task.project_id, context, self.files)
        self.assertEqual(register_graph_input(self.pk, self.task.project_id, self.ctx, self.files)[1], digest)

    def test_manifest_text_selection(self):
        import json
        from web import graph_publication as pub
        from web.index.models import TaskInputManifest

        old = self.issue('初版')
        self.restart()
        new = self.issue('再版')
        self.restart()
        row = TaskInputManifest.objects.filter(manifest_id=new.manifest_id)
        raw = row.get().document
        for prefix, expected in [('', new), ('\t\n ', new), ('[', old), ('\ufeff', old)]:
            row.update(document=prefix + raw)
            with self.subTest(prefix=prefix):
                _, info = pub.cached(self.ctx, 'php', self.digest)
                self.assertEqual(info['publication'], expected.pk)
        ok, receipt = self.scan_book('php', auto_yes=True)
        self.assertTrue(ok)
        self.assertEqual(receipt['code'], 1001)
        self.doc.refresh_from_db()
        self.assertEqual(json.loads(self.doc.graph_plan)['parts']['php']['parent'], old.pk)
        self.assertEqual(pub.current(self.pk).pk, new.pk)

    def test_manifest_text_origin(self):
        from web import graph_publication as pub
        from web.index.models import TaskInputManifest

        first, original, middle = self.indirect_books()
        rows = TaskInputManifest.objects
        latest = rows.get(manifest_id=middle.manifest_id)
        latest.document = ' ' * 16384 + latest.document
        latest.save(update_fields=['document'])
        source = rows.filter(manifest_id=original.manifest_id)
        raw = source.get().document
        # 空格段与最新清单共享整块，制表符段走压缩路径。
        for pad in (' ', '\t'):
            for marker in ('', '\ufeff'):
                source.update(document=marker + pad * 16384 + raw)
                with self.subTest(pad=pad, marker=marker):
                    for lang in ('python', 'php'):
                        _, info = pub.cached(self.ctx, lang, self.digest)
                        expected = first if marker and lang == 'php' else middle
                        self.assertEqual(info['publication'], expected.pk)
        for lang in ('php', 'python'):
            ok, receipt = self.scan_book(lang, auto_yes=True)
            self.assertTrue(ok)
            self.assertEqual(receipt['code'], 1001)
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        current = pub.current(self.pk)
        self.task.refresh_from_db()
        self.assertEqual(self.task.current_publication_id, current.pk)
        self.assertEqual(current.execution_attempt, self.attempt)
        parts = pub.index(current)['parts']
        self.assertEqual(parts['php']['parent'], first.pk)
        self.assertEqual(parts['python']['parent'], middle.pk)

    def test_stream_history(self):
        from django.db import connection
        from django.db.backends.utils import CursorWrapper
        from django.test.utils import CaptureQueriesContext
        from web import graph_publication as pub

        first = latest = self.issue()
        for _ in range(9):
            self.restart()
            for lang in ('php', 'python'):
                self.assertTrue(self.scan_book(lang, auto_yes=True)[0])
            self.finish()
            self.assertTrue(settle_success(self.pk, self.attempt).ok)
            latest = pub.current(self.pk)

        batches = []
        live = peak = 0

        class Document:
            def __init__(self, value):
                nonlocal live, peak
                live += 1
                peak = max(peak, live)

            def __del__(self):
                nonlocal live
                live -= 1

        class Text(Document, str):
            pass

        class Binary(Document, bytes):
            pass

        def fetch(cursor, size):
            rows = cursor.cursor.fetchmany(size)
            batches.append(len(rows))
            return [tuple((Text if isinstance(v, str) else Binary)(v)
                          if isinstance(v, (str, bytes)) and len(v) > 1024 else v
                          for v in row) for row in rows]

        with patch.object(CursorWrapper, 'fetchmany', fetch, create=True), CaptureQueriesContext(connection) as sql:
            graph, info = pub.cached(self.ctx, 'php', self.digest)
        self.assertEqual(len(sql), 1)
        self.assertEqual(info['publication'], latest.pk)
        self.assertEqual(info['ref']['source_manifest'], first.manifest_id)
        self.assertTrue(peak and batches)
        self.assertLessEqual(max(batches), 3)
        self.assertLessEqual(peak, 7)

    def test_intermediate_fallback(self):
        from web import graph_publication as pub
        from web.index.models import TaskPublication
        original = self.issue()
        self.restart()
        middle = self.issue()
        self.restart()
        # 用实际发布构造时间交错的历史，最新版本引用最早的原件。
        TaskPublication.objects.filter(pk=middle.pk).update(created_at=original.created_at)
        TaskPublication.objects.filter(pk=original.pk).update(created_at=middle.created_at)
        for lang in ('php', 'python'):
            self.assertTrue(self.scan_book(lang, auto_yes=True)[0])
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        latest = pub.current(self.pk)
        for item in (middle, original):
            TaskPublication.objects.filter(pk=item.pk).update(created_at=item.created_at)
        ref = pub.index(latest)['parts']['php']
        self.assertEqual(ref['parent'], original.pk)
        Path(AstGraphIO(ref['path']).meta_path).write_text('[]')
        self.assertEqual(pub.cached(self.ctx, 'php', self.digest)[1]['publication'], middle.pk)
        self.assertEqual(pub.cached(self.ctx, 'python', self.digest)[1]['publication'], latest.pk)

    def test_history_query(self):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from web import graph_publication as pub
        versions = []
        original = pipeline.InputDigest.dependency

        def lookup(lang, digest, expected, count):
            with self.subTest(language=lang, size=len(versions), version=expected and expected.pk):
                with CaptureQueriesContext(connection) as queries, patch.object(
                        pipeline.InputDigest, 'dependency', autospec=True, side_effect=original) as calls:
                    graph, info = pub.cached(self.ctx, lang, digest)
                if expected:
                    self.assertEqual((info['publication'], info['scan_id']), (expected.pk, self.pk))
                    ref = pub.index(expected)['parts'][info['language']]
                    self.assertEqual(info['ref'], ref)
                    stored = pub.read_part(ref, info['language'])
                    self.assertEqual(graph.get_edgelist(), stored.get_edgelist())
                    self.assertEqual([v.attributes() for v in graph.vs], [v.attributes() for v in stored.vs])
                else:
                    self.assertIsNone(graph)
                    self.assertEqual(info['reason'], 'no_record')
                self.assertEqual(len(queries), 1)
                self.assertEqual((calls.call_count, '"evidence"' in queries[0]['sql']), (count, False))

        for i in range(12):
            if i:
                (self.root/'book.py').write_text(f'def title():return {i+1}')
                self.restart()
            versions.append((self.issue(), self.digest))
            if not i:
                lookup('python', self.digest, versions[0][0], 1)
        for i in (11, 5, 0):
            lookup('Python', versions[i][1], versions[i][0], 1)
        lookup('java', self.digest, None, 0)
        (self.root/'book.py').write_text('def missing():return 42')
        with ParseContext(self.target) as context:
            lookup('python', pipeline.scan_input_digest(self.target, self.files, context), None, 1)
        lookup('php', self.digest, versions[-1][0], 1)
        with patch.object(self.ctx, 'publication', (*self.ctx.publication[:3], -1)):
            lookup('php', self.digest, None, 0)
        pub.TaskPublication.objects.filter(pk=versions[-1][0].pk).update(index_digest='bad')
        lookup('php', self.digest, versions[-2][0], 1)
        lookup('python', self.digest, None, 1)

    def test_dependencies(self):
        from web import graph_publication as pub
        from web.input_evidence import comparison_task
        self.part('python')
        self.part('php')
        self.finish()
        self.assertTrue(settle_success(self.pk,self.attempt).ok)
        old = pub.current(self.pk)
        (self.root/'intro.txt').write_text('edition two')
        ScanTask.objects.filter(pk=self.pk).update(is_finished=3, started_at=None)
        self.start()
        with patch.object(ParseContext,'parse',side_effect=AssertionError):
            for lang in ['php','python']:
                graph, source = pub.cached(self.ctx,lang,self.digest)
                self.assertEqual(source['publication'],old.pk)
                from tools.input_manifest import alias_index
                import json
                doc = json.loads(self.doc.document)
                physical = str((self.root/'intro.txt').resolve())
                key = alias_index(doc)[str(self.root/'intro.txt')]
                self.assertEqual(doc['files'][key]['physical'], physical)
                self.assertEqual(len(graph['input_catalog']), len(doc['files']))
                self.assertEqual(graph['input_catalog'][physical][0], self.digest.catalog[physical][0])
                self.assertEqual(graph.vcount(),source['node_count'])
                pub.stage(self.ctx,self.pk,lang,graph,self.digest,source)
        self.assertEqual(comparison_task(self.pk)['publication_id'],old.pk)
        (self.root/'book.py').write_text('def another():return 4')
        with ParseContext(self.target) as other:
            change = pipeline.scan_input_digest(self.target, self.files, other)
            self.assertIsNone(pub.cached(self.ctx,'python',change)[0])
            self.assertIsNotNone(pub.cached(self.ctx,'php',change)[0])
            short = pipeline.scan_input_digest(self.target,self.files[:-1],other)
            self.assertIsNone(pub.cached(self.ctx,'php',short)[0])

    def test_replacement(self):
        def build(lang):
            pipeline.build_ast_graph(files=self.files, language=[lang], target_directory=self.target, scan_id=852)
        build('python')
        build('php')
        io = AstGraphIO(workspace.get_scan_dir(852))
        old = io.generation()
        (self.root/'book.py').write_text('def revised():return 2')
        (self.root/'card.php').write_text('<?php function changed(){return 4;}')
        new = pipeline.scan_input_digest(self.target,self.files)
        build('php')
        self.assertEqual(old, io.generation())
        self.assertIsNone(pipeline.load_cached_graph(self.target,None,dict(python=self.digest,php=new))[0])
        build('python')
        self.assertNotEqual(old, io.generation())
        self.assertTrue({'changed','revised'} <= set(io.load().vs['name']))

    def test_unowned(self):
        clear_execution_attempt(self.pk)
        with self.assertRaises(BatchConflict):
            pipeline.build_ast_graph(files=self.files, language=['python'], target_directory=self.target,
                                     scan_id=self.pk)

    def test_legacy_merge(self):
        for order in [('python', 'php'), ('php', 'python')]:
            with self.subTest(order=order):
                count = 0
                for lang in order:
                    g = pipeline.build_ast_graph(files=self.files, language=[lang],
                        target_directory=self.target, scan_id=844)
                    count += g.ecount()
                combined = AstGraphIO(workspace.get_scan_dir(844)).load()
                self.assertEqual(combined.ecount(), count)
                self.assertEqual(len(combined['file_nodes']), 3)
                self.assertEqual(combined['applicable_files'], 2)
                self.assertEqual(set(combined['parser_identity']), set(order))
                self.assertIsNone(pipeline.graph_build_issue(combined))

    def test_merge_edges(self):
        import igraph
        from collections import Counter
        from core.graph.workspace import ensure_scan_dir
        from core.graph.sqlite_index import ScanRecord
        for lang in ('php', 'python'):
            part = igraph.Graph(2, [(0, 1), (0, 1), (1, 0), (0, 0)], directed=True)
            part.vs['label'] = ['file', 'function']
            part.vs['name'] = ['shared', 'same']
            part.es['label'] = ['ast']*4
            part.es['slot'] = [1,1,2,3]
            part['file_nodes'] = {0:'shared'}
            directory = mkdtemp(dir=ensure_scan_dir(87))
            meta = AstGraphIO(directory).save(part)
            ScanRecord(workspace.get_workspace_db()).publish_graph(87, self.target, lang, 'old', directory, meta, 1)
        graph = AstGraphIO(workspace.get_scan_dir(87)).load()
        maps = {}
        combined = AstGraphIO.merge({'python': part, 'php': part, 'empty': igraph.Graph(directed=True)},
                                    vertex_maps=maps)
        self.assertEqual(maps, {'empty': [], 'php': [0, 1], 'python': [0, 2]})
        self.assertEqual(graph.get_edgelist(), combined.get_edgelist())
        self.assertEqual(graph.vcount(), 3)
        self.assertEqual(Counter((e.source,e.target,e['slot']) for e in graph.es),
                         Counter({(0,1,1):2,(0,2,1):2,(1,0,2):1,(2,0,2):1,(0,0,3):2}))
        self.assertIsNotNone(pipeline.graph_build_issue(graph))

    def test_current_session(self):
        from web.api import graph_session_manager as m
        self.part('php')
        self.part('python')
        self.finish()
        self.assertTrue(settle_success(self.pk, self.attempt).ok)
        self.task.refresh_from_db()
        self.addCleanup(m._release_all)
        s, err = m.load_session(self.pk)
        self.assertIsNone(err)
        self.assertEqual(s.generation, self.task.current_publication_id)
        self.assertEqual(s.graph['applicable_files'], 2)


class LeaseTests(TestCase):
    def setUp(self):
        from web.api import graph_session_manager as m
        self.m = m
        self.addCleanup(m._release_all)
        root = Path(mkdtemp())
        store = patch.object(workspace, 'WORKSPACE_ROOT', str(root/'store'))
        store.start()
        self.addCleanup(store.stop)
        (root/'books.py').write_text('def title():return 3')
        pipeline.build_ast_graph(files=[('.py', {'list':['books.py']})], target_directory=str(root),
                                 language=['python'], scan_id=809)

    def test_release_during_resolution(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from web.graph_publication import resolve
        m = self.m
        path, first, language = resolve(809)
        for actual in (first, 'next'):
            with self.subTest(actual=actual), ThreadPoolExecutor(3) as pool:
                entered, resume, queued, later = Event(), Event(), Event(), Event()

                def paused(sid):
                    if not entered.is_set():
                        entered.set()
                        self.assertTrue(resume.wait(15))
                    return path, actual, language

                with m.borrow(809, load=True) as old:
                    monitor = patch.object(old, 'close', wraps=old.close)
                    closed = monitor.start()
                    self.addCleanup(monitor.stop)
                    with patch('web.graph_publication.resolve', paused):
                        leader = pool.submit(m.load_session, 809)
                        try:
                            self.assertTrue(entered.wait(10))
                            token = m._loading[809]
                            wait = token.wait

                            def waiting():
                                (later if queued.is_set() else queued).set()
                                return wait(15)

                            with patch.object(token, 'wait', waiting):
                                follower = pool.submit(m.load_session, 809)
                                self.assertTrue(queued.wait(10))
                                self.assertTrue(m.release_session(809, expected=first))
                                self.assertFalse(m.loaded_info(809))
                                self.assertIn('title', old.graph.vs['name'])
                                closed.assert_not_called()
                                # 同一令牌后排队的真正新请求仍能重新装载。
                                after = pool.submit(m.load_session, 809)
                                self.assertTrue(later.wait(10))
                        finally:
                            resume.set()
                        results = [job.result(15) for job in (leader, follower, after)]
                    self.assertEqual(m.loaded_info(809)['generation'], actual)
                    fresh = m._sessions[809]
                    self.assertIsNot(fresh, old)
                    with patch.object(fresh, 'close', wraps=fresh.close) as finished:
                        self.assertTrue(m.release_session(809, expected=actual))
                        finished.assert_called_once()
                    closed.assert_not_called()
                closed.assert_called_once()
                for index, (session, error) in enumerate(results):
                    if actual == first and index < 2:
                        self.assertEqual((session, error), (None, 'released'))
                    else:
                        self.assertIsNone(error)
                        self.assertEqual(session.generation, actual)

    def test_release(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        m = self.m
        with ThreadPoolExecutor(2) as pool:
            for i in range(20):
                session, error = m.load_session(809)
                self.assertIsNone(error)
                ready = Barrier(2)
                def run():
                    ready.wait(4)
                    return m.release_session(809)
                with patch.object(m._sessions[809], 'close', wraps=m._sessions[809].close) as close:
                    with m.borrow(809) as reader:
                        self.assertEqual(sorted(pool.map(lambda _:run(), range(2))), [False,True])
                        self.assertIsNone(m.get_session(809))
                        self.assertIn('title', reader.graph.vs['name'])
                        close.assert_not_called()
                    close.assert_called_once()
                self.assertFalse(m.release_session(809))

    def test_timeout(self):
        m = self.m
        old, _ = m.load_session(809)
        with m.borrow(809) as reader:
            last = m._last_access[809]
            m.session_info()
            self.assertEqual(last, m._last_access[809])
            m._last_access[809] -= m._IDLE_TIMEOUT+1
            self.assertFalse(m.session_info()['loaded'])
            self.assertTrue(reader.is_loaded)
        self.assertFalse(reader.is_loaded)
        self.assertTrue(old.is_loaded)

    def test_slow(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        entered, resume = Event(), Event()
        original = AstGraphIO.load
        def paused(io):
            entered.set()
            assert resume.wait(6)
            return original(io)
        with ThreadPoolExecutor(1) as pool, patch.object(AstGraphIO, 'load', paused):
            future = pool.submit(self.m.load_session, 809)
            try:
                self.assertTrue(entered.wait(4))
                self.assertTrue(self.m.release_session(809))
            finally:
                resume.set()
            self.assertEqual(future.result(), (None, 'released'))
            self.assertIsNone(self.m.get_session(809))

    def test_processes(self):
        import sys
        import subprocess
        result = subprocess.run([sys.executable, '-B', '-X', 'utf8', '-c',
            SETUP + "\nfrom tests.test_publications import publish_books\npublish_books()",
            str(self.root_db())], check=True, timeout=100)

    def root_db(self):
        return Path(mkdtemp())/'books.sqlite3'


SETUP = """
import django, sys, json
from django.conf import settings
settings.DATABASES['default']['NAME'] = sys.argv[1]
django.setup()
"""

OBSERVER = """
from web.graph_publication import current, resolve, snapshot, index
from web.index.models import ScanTask
from core.graph.graph_io import AstGraphIO
from core.graph import workspace
from web.task_results import task_rows, read_task, task_chains
from django.test import RequestFactory
initial = {}
for line in sys.stdin:
    pk, store = json.loads(line)
    workspace.WORKSPACE_ROOT = store
    v = current(pk)
    out = None
    if v:
        plan = index(v)
        path, key, langs = resolve(pk)
        g = AstGraphIO(path).load()
        detail = snapshot(v)
        rows = task_rows(ScanTask.objects.get(pk=pk))
        assert len(rows)==len(detail['proof'])==1
        assert rows[0]['id']==detail['proof'][0]['result_id']
        assert rows[0]['result_type']=='书目'+v.execution_attempt
        first = initial.setdefault(pk, v)
        for selected in (v, first):
            t = read_task(RequestFactory().get('/', {'publication_id': selected.pk}), pk)
            nodes = task_chains(t, [r['id'] for r in task_rows(t)])
            assert [n.node_name for n in nodes] == [selected.execution_attempt]
        out = [key, v.execution_attempt, v.manifest_id, plan['digest'], plan['parts'],
               sorted(n['name'] for n in g.vs if n['label']=='function'),
               sorted((e.source,e.target,e['label']) for e in g.es), g['applicable_files'],
               rows[0]['id'], rows[0]['result_type'], detail['chains'][0]['node_name'], nodes[0].node_name]
    print(json.dumps(out),flush=True)
"""


def publish_books():
    import sys
    import json
    import subprocess
    from django.core.management import call_command
    from web import graph_publication as pub
    call_command('migrate', interactive=False, verbosity=0)
    with subprocess.Popen([sys.executable, '-B','-X','utf8','-c', SETUP+OBSERVER, sys.argv[1]],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding='utf8') as child:
        try:
            for order in [('python','php'),('php','python')]:
                case = PublicationTests()
                case.setUp()
                try:
                    expected = None

                    def check(label, version=None):
                        child.stdin.write(json.dumps([case.pk, workspace.WORKSPACE_ROOT])+'\n')
                        child.stdin.flush()
                        seen = json.loads(child.stdout.readline())
                        print(label, case.attempt, json.dumps(seen, ensure_ascii=False), flush=True)
                        if not version:
                            assert seen == expected
                        else:
                            assert seen[:3]==[version.pk,case.attempt,case.doc.manifest_id]
                            assert seen[5]==sorted(names) and seen[7]==2
                        return seen

                    def barrier(fn, label):
                        def wrapped(*args):
                            value = fn(*args)
                            check(label)
                            return value
                        return wrapped

                    observed = []
                    def registered(v):
                        observed.append(check('提交后登记前', v))
                        pub_index(v)
                    pub_index = pub.register_index
                    for edition in (1,2):
                        if edition==2:
                            ScanTask.objects.filter(pk=case.pk).update(is_finished=3, started_at=None)
                            (case.root/'book.py').write_text('def second():return 2')
                            (case.root/'card.php').write_text('<?php function nextprice(){return 7;}')
                            case.start()
                        names = ['title','price'] if edition==1 else ['second','nextprice']
                        from web import result_occurrences
                        from web.result_chains import ChainWriter
                        persist = result_occurrences.persist_results
                        def write(pk, target, objects, writer, **kwargs):
                            for obj in objects:
                                obj.chain = [('book', case.attempt, obj.file_path, 1)]
                            return persist(pk, target, objects, ChainWriter(pk, None), **kwargs)
                        with patch.object(result_occurrences, 'persist_results', write):
                            case.part(order[0], result=True)
                        check('首片')
                        case.part(order[1])
                        case.finish()
                        with patch.object(pub,'prepare',barrier(pub.prepare,'封存')), \
                             patch.object(pub,'commit',barrier(pub.commit,'事务内')), \
                             patch.object(pub,'register_index',registered):
                            assert settle_success(case.pk,case.attempt).ok
                        expected = observed[-1]
                        check('登记后')
                finally:
                    case.doCleanups()
                    Project.objects.filter(pk=case.task.project_id).update(project_hash='done'+str(case.pk))
        finally:
            child.stdin.close()
            assert child.wait(10)==0
