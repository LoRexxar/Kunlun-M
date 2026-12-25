#!/usr/bin/env python3
"""从干净检出运行架构组合验收的本地入口（不修改配置、不访问外部服务）。"""
import os
import subprocess
import sys
from pathlib import Path

from django.test.runner import DiscoverRunner, iter_test_cases


ROOT = Path(__file__).resolve().parents[1]
MODULES = [
    'tests.test_arch5_root_design',
    'tests.test_arch5_first_rework',
    'tests.test_arch5_cross_entry',
    'tests.test_arch6_twelve_items',
    'tests.test_arch7_four_mechanisms',
    'tests.test_arch4_issue01_cli_settlement',
    'tests.test_arch4_issue03_export_delivery',
    'tests.test_arch4_issue07_import_atomic',
    'tests.test_arch4_issue08_force_replay',
    'tests.test_archived_receipts',
    'tests.test_archive_generations',
    'tests.test_architecture_rework.ArchiveTriageReworkTests',
    'tests.test_arch4_issue09_verdict_projection',
    'tests.test_arch4_issue10_vendor_sources',
    'tests.test_arch3_issue3_execution_lifecycle',
    'tests.test_result_analysis',
    'tests.test_result_chains',
    'tests.test_graph_shard_batches',
    'tests.test_architecture_dispatch_slots',
    'tests.test_architecture_project_archive',
    'tests.test_architecture_readonly_queries',
    'tests.test_arch8_nine_items',
    'tests.test_task_attempts',
    'tests.test_architecture_project_identity',
    'tests.test_arch4_issue02_late_receipts',
    'tests.test_arch4_issue04_export_pairing',
    'tests.test_input_delivery',
    'tests.test_publications',
]


class AcceptanceRunner(DiscoverRunner):
    def build_suite(self, test_labels=None, **kwargs):
        suite = super().build_suite(test_labels, **kwargs)
        ids = [case.id() for case in iter_test_cases(suite)]
        for label in test_labels:
            selected = [name for name in ids if name.startswith(label + '.')]
            if not selected:
                raise RuntimeError(f'架构验收未收集 {label}')
            for name in selected:
                print('收集', name, flush=True)
        return suite

    def run_suite(self, suite, **kwargs):
        expected = suite.countTestCases()
        result = super().run_suite(suite, **kwargs)
        if result.testsRun != expected or result.skipped or result.expectedFailures:
            raise RuntimeError(f'架构验收未完整执行 {result.testsRun}/{expected}，'
                               f'跳过 {result.skipped}，预期失败 {result.expectedFailures}')
        return result


def main():
    if not __debug__:
        raise RuntimeError('必须开启断言')
    env = dict(os.environ)
    env['DJANGO_SETTINGS_MODULE'] = 'Kunlun_M.settings_ci'
    cmd = [sys.executable, '-B', '-X', 'utf8', '-m', 'django', 'test',
           *MODULES, '--verbosity=2', '--testrunner=tools.architecture_acceptance.AcceptanceRunner',
           '--settings=Kunlun_M.settings_ci']
    nine = subprocess.call([sys.executable, '-B', '-X', 'utf8', 'tests/architecture_nine.py'], cwd=str(ROOT))
    if nine:
        print('tests/architecture_nine.py 失败', nine, file=sys.stderr)
    status = subprocess.call(cmd, cwd=str(ROOT), env=env)
    if status:
        print('Django 架构验收失败', status, *MODULES, file=sys.stderr)
    return status or nine


if __name__ == '__main__':
    sys.exit(main())
