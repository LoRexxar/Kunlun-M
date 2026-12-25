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

    def part(self, lang):
        batch = begin_batch(self.pk, 'scan', graph_batch_key(lang), 0, marker=True)
        graph = pipeline.build_ast_graph(files=self.files, language=[lang], target_directory=self.target,
                                         scan_id=self.pk, input_digest=self.digest, parse_context=self.ctx)
        scope = dict(graph['scope_evidence'])
        files = scope.pop('files')
        scope.update(state='full')
        data = dict(coverage=dict(complete=True, graph_required=True, scope=scope),
                    scope_files=files, vulnerabilities=[], language=lang)
        self.parts.append((lang, dict(code=1001, result=data), None))
        from web.result_occurrences import persist_results
        persist_results(self.pk, self.target, [], None, batch_key=graph_batch_key(lang),
                        source_files=self.files, sources=self.ctx.source_index(self.files, files))
        commit_batch(batch, [])
        return graph

    def finish(self):
        record_receipt(self.doc, aggregate_receipts(self.parts, 3, 3, self.target), self.target)
        commit_batch(self.master, [])

    def test_private(self):
        self.assertIsNone(pipeline.graph_build_issue(self.part('python')))
        self.assertIsNone(AstGraphIO(workspace.get_scan_dir(self.pk)).load())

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
