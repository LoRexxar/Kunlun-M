#!/usr/bin/env python3
"""从干净检出运行架构组合验收的本地入口（不修改配置、不访问外部服务）。"""
import os
import subprocess
import sys
from pathlib import Path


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
]


def main():
    env = dict(os.environ)
    env['DJANGO_SETTINGS_MODULE'] = 'Kunlun_M.settings_ci'
    cmd = [sys.executable, '-B', '-X', 'utf8', '-m', 'django', 'test',
           *MODULES, '--settings=Kunlun_M.settings_ci']
    nine = subprocess.call([sys.executable, '-B', '-X', 'utf8', 'tests/architecture_nine.py'], cwd=str(ROOT))
    return subprocess.call(cmd, cwd=str(ROOT), env=env) or nine


if __name__ == '__main__':
    sys.exit(main())
