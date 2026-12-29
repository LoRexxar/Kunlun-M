"""隔离图契约验收。前端及新增用例在 3.11 执行，另用 3.12 双向交换。"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SUITE = ('graph_shapes_extra graph_assembly graph_build_cache_versions graph_books graph_registry_compat '
         'php_graph_cache scan_coverage graph_review_regressions python_declarations '
         'graph_collections python_comparisons engine_artifact_contract php_lexer '
         'graph_persistence semantic_readers frontend_review graph_delivery '
         'manifest_contract fp_reconcile csv_export cross_language_values ts_chain').split()


def pytest_sessionfinish(session, exitstatus):
    '''验收进程必须实际执行每一项，拒绝过滤、跳过和预期失败。'''
    if exitstatus:
        return
    from collections import Counter
    stats = session.config.pluginmanager.get_plugin('terminalreporter').stats
    expected = Counter(item.nodeid for item in session.items)
    passed = Counter(r.nodeid for r in stats.get('passed', ()) if r.when == 'call')
    files = {node.split('::', 1)[0] for node in passed}
    missing = set(session.config.args) - files
    if missing or not expected or expected != passed or stats.get('deselected') or stats.get('skipped'):
        print('图验收未完整执行', missing, expected - passed, '被过滤', len(stats.get('deselected', ())))
        session.exitstatus = 1



def run(args):
    print('执行', *args, flush=True)
    subprocess.run(args, check=True, cwd=ROOT)


def exchange(directory, mode):
    sys.path.insert(0, str(ROOT))
    import ast
    import django
    django.setup()
    from core.graph import graph_pipeline as p, workspace
    from core.graph.graph_io import AstGraphIO

    for case in ('普通', '新语法') if directory.name == '312' else ('普通',):
        root = directory / case
        root.mkdir(parents=True, exist_ok=True)
        workspace.WORKSPACE_ROOT = str(root / 'store')
        file = root / 'book.py'
        if mode == 'write':
            file.write_text('type Title = str\n' if case == '新语法' else 'def title():return 3\n')
        files = [('.py', {'list': [file.name]})]
        digest = p.scan_input_digest(str(root), files)
        legal = True
        try:
            ast.parse(file.read_bytes())
        except SyntaxError:
            legal = False
        graph = p.build_ast_graph(files=files, language=['python'], target_directory=str(root),
                                  scan_id=830 if mode == 'write' else None, input_digest=digest)
        assert legal == (p.graph_build_issue(graph) is None)
        io = AstGraphIO(workspace.get_scan_dir(830))
        assert io.load() is not None
        for _ in range(2):
            hit, info = p.load_cached_graph(str(root), 'python', digest)
            print(sys.version, directory, case, mode, legal, info, flush=True)
            assert info['scan_id'] == 830
            if mode == 'write':
                assert hit is not None
            else:
                assert hit is None and info['reason'] == 'parser_changed'


def main():
    os.environ.update(DJANGO_SETTINGS_MODULE='Kunlun_M.settings_ci', PYTHONHASHSEED='0',
                      PYTHONUTF8='1', PYTHONDONTWRITEBYTECODE='1')
    parser = argparse.ArgumentParser()
    parser.add_argument('--other')
    parser.add_argument('--exchange', nargs=2)
    options = parser.parse_args()
    if not __debug__:
        parser.error('必须开启断言')
    if options.exchange:
        exchange(Path(options.exchange[0]), options.exchange[1])
        return
    if not options.other or not Path(options.other).is_file():
        parser.error('缺少第二解释器')
    options.other = str(Path(options.other).absolute())
    run([options.other, '-c', 'import sys; sys.exit(sys.version_info[:2] != (3, 12))'])
    if sys.version_info[:2] != (3, 11):
        parser.error('主解释器须为 Python 3.11')
    files = ['tests/test_' + x + '.py' for x in SUITE]
    command = [sys.executable, '-B', '-m', 'pytest', '-p', 'no:cacheprovider', *files]
    print('收集图验收', *files, flush=True)
    collected = subprocess.check_output(command + ['--collect-only', '-q'], cwd=ROOT)
    names = [x for x in collected.splitlines() if b'::' in x]
    missing = [path for path in files if not any(n.startswith(path.encode() + b'::') for n in names)]
    if missing:
        parser.error(f'未收集测试文件 {missing}')
    print(collected.decode('utf8'), len(names), hashlib.sha256(collected).hexdigest(), flush=True)
    run(command + ['-p', 'tools.graph_acceptance', '-v', '-s', '--tb=short'])
    for name, writer, reader in [('311', sys.executable, options.other), ('312', options.other, sys.executable)]:
        folder = Path(tempfile.mkdtemp(prefix='book-')) / name
        for exe, mode in [(writer, 'write'), (reader, 'read')]:
            run([exe, '-B', '-X', 'utf8', str(Path(__file__).resolve()), '--exchange', str(folder), mode])


if __name__ == '__main__':
    main()
