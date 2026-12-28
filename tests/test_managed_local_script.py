"""受管缺件按原始读件失败入账，不签署空范围成功。"""
import json
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

from django.test import TestCase

from core import cli, scanner
from core.graph import workspace
from web.graph_publication import current
from web.index.models import (Project, ScanTask, TaskInputManifest, clear_execution_attempt,
                              set_execution_attempt)
from web.index.task_lifecycle import start_task


class LocalReferenceTests(TestCase):
    def check_reference(self, suffix):
        base = Path(mkdtemp())
        root = base / 'books'
        root.mkdir()
        path = root / ('lost' + suffix)
        (root / 'index.html').write_text(f'<script src="{path.name}"></script>')
        project = Project.objects.create(project_name='书目', project_hash='library')
        task = ScanTask.objects.create(project_id=project.pk, target_path=str(root),
                                       task_name='缺件', parameter_config='[]', is_finished=3)
        pk = task.pk
        set_execution_attempt(pk, start_task(pk).execution_attempt)
        self.addCleanup(clear_execution_attempt, pk)
        with patch.object(workspace, 'WORKSPACE_ROOT', str(base / 'store')), \
                patch.object(scanner, 'RUNNING_PATH', str(base)):
            scanner.Running(str(pk)).status({'status': 'running'})
            with self.assertRaises(RuntimeError):
                cli.start(str(root), 'csv', str(base / '结果.csv'), None, a_sid=str(pk),
                          language='all', auto_yes=True, skip_display=True)
        row = TaskInputManifest.objects.get(task_id=pk)
        self.assertFalse(current(pk))
        self.assertFalse(row.graph_plan)
        missing, = [x for x in json.loads(row.document)['files'].values() if x['reason']]
        self.assertEqual((missing['path'], missing['reason'], missing['version']),
                         (path.name, 'unreadable', None))
        receipt = json.loads(row.receipt)['receipt']
        self.assertEqual(receipt['code'], 1002)
        coverage = receipt['result']['coverage']
        self.assertEqual(coverage['coverage_state'], 'incomplete')
        self.assertEqual(coverage['shards'][0]['scope_files'][str(path)]['reason'], 'read_error')

    def test_js(self):
        self.check_reference('.js')

    def test_ts(self):
        self.check_reference('.ts')

    def test_module(self):
        self.check_reference('.mjs')

    def test_extensionless(self):
        self.check_reference('')
