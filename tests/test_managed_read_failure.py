"""读件失败仍留下受管清单和逐件回执，不能产生发布版本。"""
import json
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch

from django.test import TestCase

from core import cli, parse_context, scanner
from core.graph import workspace
from web.graph_publication import current
from web.index.models import (Project, ScanTask, TaskInputManifest, clear_execution_attempt,
                              set_execution_attempt)
from web.index.task_lifecycle import start_task


class ReadFailureTests(TestCase):
    def exercise(self, lang, extension, prefix):
        base = Path(mkdtemp())
        root = base / 'books'
        root.mkdir()
        bad = root / ('book' + extension)
        good = root / ('shelf' + extension)
        good.write_text(prefix + '41;', encoding='utf8')
        bad.write_text(prefix + '91;', encoding='utf8')
        project = Project.objects.create(project_name='书目', project_hash='books')
        task = ScanTask.objects.create(project_id=project.pk, target_path=str(root),
                                       task_name='拒读', parameter_config='[]', is_finished=3)
        pk = task.pk
        reads = []

        def checked(path, *args, **kwargs):
            if Path(path) == bad:
                reads.append(path)
                raise PermissionError(13, '拒绝读取', str(bad))
            return open(path, *args, **kwargs)

        set_execution_attempt(pk, start_task(pk).execution_attempt)
        self.addCleanup(clear_execution_attempt, pk)
        with patch.object(workspace, 'WORKSPACE_ROOT', str(base / 'store')), \
                patch.object(scanner, 'RUNNING_PATH', str(base)), \
                patch.object(parse_context, 'open', checked, create=True):
            scanner.Running(str(pk)).status({'status': 'running'})
            with self.assertRaises(RuntimeError):
                cli.start(str(root), 'csv', str(base / '结果.csv'), None, a_sid=str(pk),
                          language=lang, auto_yes=True, skip_display=True)
        row = TaskInputManifest.objects.get(task_id=pk)
        receipt = json.loads(row.receipt)['receipt']
        self.assertEqual(len(reads), 1)
        self.assertEqual(receipt['code'], 1002)
        self.assertFalse(current(pk))
        self.assertFalse(row.graph_plan)
        files = receipt['result']['coverage']['shards'][0]['scope_files']
        self.assertEqual({Path(k).name: v['reason'] for k, v in files.items()},
                         {bad.name: 'read_error', good.name: None})

    def test_php(self):
        self.exercise('php', '.php', '<?php $title = ')

    def test_python(self):
        self.exercise('python', '.py', 'title = ')
