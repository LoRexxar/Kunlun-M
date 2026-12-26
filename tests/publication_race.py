"""独立文件库，屏障两侧各自打开连接。"""
import json
import os
import pickle
from pathlib import Path
from tempfile import mkdtemp
from unittest.mock import patch


def setup(db):
    import django
    from django.conf import settings
    settings.DATABASES['default']['NAME'] = db
    django.setup()


def submit(db, root, owner, packed, lang, barrier, results):
    setup(db)
    from types import SimpleNamespace
    from core.graph import workspace
    from core.graph.graph_io import AstGraphIO
    from web.graph_publication import stage
    from web.index.models import set_execution_attempt
    from web.write_batches import BatchConflict
    graph, digest = pickle.loads(packed)
    workspace.WORKSPACE_ROOT = root
    pk, attempt, manifest, _ = owner
    set_execution_attempt(pk, attempt)
    ctx = SimpleNamespace(publication=owner, closed=False, manifest_id=manifest)
    save = AstGraphIO.save
    writes = []

    def record(io, value):
        writes.append(io.graph_path)
        meta = save(io, value)
        if results is None:
            os._exit(73)  # 模拟关机前已完成保存但尚未登记
        return meta

    with patch.object(AstGraphIO, 'save', record):
        barrier.wait(timeout=40)
        try:
            stage(ctx, pk, lang, graph, digest)
            status = '登记'
        except BatchConflict:
            status = '冲突'
    results.put((os.getpid(), status, writes))


def settle(db, root, owner, barrier, results, mode=None):
    setup(db)
    from core.graph import workspace
    from core.graph.graph_io import AstGraphIO
    from web.index.task_lifecycle import settle_success
    from web.index.models import set_execution_attempt
    workspace.WORKSPACE_ROOT = root
    pk, attempt = owner[:2]
    set_execution_attempt(pk, attempt)
    save = AstGraphIO.save
    writes = []

    def record(io, graph):
        writes.append(io.graph_path)
        return save(io, graph)

    from web import graph_publication as pub
    from web.index.models import ScanTask
    original = pub.prepare

    def after_prepare(*args):
        result = original(*args)
        if mode == 'exit':
            os._exit(74)
        return result

    if mode == 'stale':
        def record(io, graph):
            writes.append(io.graph_path)
            ScanTask.objects.filter(pk=pk).update(execution_attempt='next')
            return save(io, graph)

    with patch.object(AstGraphIO, 'save', record), patch.object(pub, 'prepare', after_prepare):
        barrier.wait(timeout=40)
        status = settle_success(pk, attempt).outcome
    results.put((os.getpid(), status, writes))


def main():
    from multiprocessing import get_context
    db = str(Path(mkdtemp())/'books.sqlite3')
    setup(db)
    from django.core.management import call_command
    call_command('migrate', verbosity=0)
    from tests.test_publications import PublicationTests
    from web import graph_publication as pub
    from core.graph import workspace
    case = PublicationTests()
    case.setUp()
    mp = get_context('spawn')
    for lang, conflict in [('python', False), ('php', True)]:
        with patch.object(pub, 'stage'):
            graph = case.part(lang)
        other = graph.copy()
        if conflict:
            other['edition'] = 2
        barrier, results = mp.Barrier(2), mp.Queue()
        workers = [mp.Process(target=submit, args=(db, workspace.WORKSPACE_ROOT,
                   case.ctx.publication, pickle.dumps((value, case.digest)), lang, barrier, results))
                   for value in (graph, other)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(50)
            case.assertEqual(worker.exitcode, 0)
        rows = [results.get(timeout=5) for _ in workers]
        print(db, lang, rows, flush=True)
        case.assertEqual(sum(len(r[2]) for r in rows), 1)
        case.assertEqual(sum(r[1] == '冲突' for r in rows), int(conflict))
        case.doc.refresh_from_db()
        ref = json.loads(case.doc.graph_plan)['parts'][lang]
        case.assertEqual([p for r in rows for p in r[2]], [pub.AstGraphIO(ref['path']).graph_path])
        pub.read_part(ref, lang)
    from web.index.task_lifecycle import settle_success
    case.finish()
    barrier = mp.Barrier(2)
    workers = [mp.Process(target=settle, args=(db, workspace.WORKSPACE_ROOT,
               case.ctx.publication, barrier, results)) for _ in range(2)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(50)
        case.assertEqual(worker.exitcode, 0)
    rows = [results.get(timeout=5) for _ in workers]
    print('双进程封存', rows, flush=True)
    case.assertEqual(sum(len(r[2]) for r in rows), 1)
    case.assertEqual(sum(r[1] == 'settled' for r in rows), 1)
    pub.verified_graph(pub.current(case.pk))
    case.restart()
    with patch.object(pub, 'stage'):
        graph = case.part('python')
    args = (db, workspace.WORKSPACE_ROOT, case.ctx.publication,
            pickle.dumps((graph, case.digest)), 'python', mp.Barrier(1))
    interrupted = mp.Process(target=submit, args=(*args, None))
    interrupted.start()
    interrupted.join(50)
    case.assertEqual(interrupted.exitcode, 73)
    plan, files = case.private_state()
    case.assertEqual(json.loads(plan)['parts'], {})
    retry = mp.Process(target=submit, args=(*args, results))
    retry.start()
    retry.join(50)
    case.assertEqual(retry.exitcode, 0)
    row = results.get(timeout=5)
    print('中断与恢复', interrupted.pid, row, flush=True)
    case.assertEqual(row[1:], ('登记', []))
    plan, after = case.private_state()
    case.assertEqual(files, after)
    pub.read_part(json.loads(plan)['parts']['python'], 'python')
    case.part('php')
    case.finish()
    for mode, code in [('exit', 74), (None, 0), ('stale', 0)]:
        if mode == 'stale':
            case.restart()
            case.part('python')
            case.part('php')
            case.finish()
        before = pub.current(case.pk)
        # spawn 启动后进程对象会释放参数，父进程须持有屏障直到回收子进程。
        barrier = mp.Barrier(1)
        worker = mp.Process(target=settle, args=(db, workspace.WORKSPACE_ROOT,
                            case.ctx.publication, barrier, results, mode))
        worker.start()
        worker.join(50)
        case.assertEqual(worker.exitcode, code)
        if code:
            print('封存后退出', worker.pid, code, flush=True)
            case.assertEqual(pub.current(case.pk), before)
        else:
            row = results.get(timeout=5)
            print('失效' if mode else '封存恢复', row, flush=True)
            if mode:
                case.assertEqual(row[1], 'stale_execution')
                case.assertEqual(pub.current(case.pk), before)
            else:
                case.assertEqual(row[1:], ('settled', []))
        pub.verified_graph(pub.current(case.pk))
    case.doCleanups()


if __name__ == '__main__':
    main()
