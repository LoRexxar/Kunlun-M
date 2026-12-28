"""全量入口对其他语种之外的页面引用单独记账。"""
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


class MixedPlanTests(TestCase):
    def exercise(self, lang, ext, text, mode='all'):
        base = Path(mkdtemp())
        root = base / 'books'
        root.mkdir()
        (root / ('count.' + ext)).write_text(text)
        page = root / 'a.html'
        local = root / 'extra.mjs'
        project = Project.objects.create(project_name='书目', project_hash='books')
        for repeats in (1, 2, 3):
            page.write_text('<script src="extra.mjs"></script>' * repeats)
            if repeats == 2:
                local.write_text('let n=9;')
            task = ScanTask.objects.create(project_id=project.pk, target_path=str(root),
                                           task_name='混合', parameter_config='[]', is_finished=3)
            pk = task.pk
            set_execution_attempt(pk, start_task(pk).execution_attempt)
            self.addCleanup(clear_execution_attempt, pk)
            missing = repeats == 1 and mode == 'all'
            with patch.object(workspace, 'WORKSPACE_ROOT', str(base / 'store')), \
                    patch.object(scanner, 'RUNNING_PATH', str(base)):
                scanner.Running(str(pk)).status({'status': 'running'})
                try:
                    cli.start(str(root), 'csv', str(base / f'结果{pk}.csv'), None, a_sid=str(pk),
                              language=mode, auto_yes=True, skip_display=True)
                except RuntimeError:
                    if not missing:
                        raise
            row = TaskInputManifest.objects.get(task_id=pk)
            doc = json.loads(row.document)
            receipt = json.loads(row.receipt)['receipt']
            self.assertEqual(receipt['code'], 1002 if missing else 1001)
            coverage = receipt['result']['coverage']
            parts = {sh['language']: sh['scope_files'] for sh in coverage['shards']}
            self.assertEqual(set(parts[lang]), {str(root / ('count.' + ext))})
            if mode == 'all':
                self.assertEqual(len(doc['script_units'][str(page)]), repeats)
                self.assertEqual(set(parts['javascript']), {str(local)})
                self.assertEqual(parts['javascript'][str(local)]['reason'],
                                 'read_error' if missing else 'unsupported')
                self.assertEqual(coverage['coverage_state'], 'incomplete' if missing else 'partial')
                if missing:
                    self.assertFalse(row.graph_plan)
                    self.assertFalse(current(pk))
            else:
                self.assertEqual(doc['plan'], [lang])
                self.assertEqual(coverage['coverage_state'], 'complete')

    def test_python(self):
        self.exercise('python', 'py', 'count=73')

    def test_php(self):
        self.exercise('php', 'php', '<?php $count=73;')

    def test_auto(self):
        self.exercise('python', 'py', 'count=73', 'auto')

    def test_explicit(self):
        self.exercise('php', 'php', '<?php $count=73;', 'php')
