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
        return save(io, value)

    with patch.object(AstGraphIO, 'save', record):
        barrier.wait(timeout=40)
        try:
            stage(ctx, pk, lang, graph, digest)
            status = '登记'
        except BatchConflict:
            status = '冲突'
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
    case.doCleanups()


if __name__ == '__main__':
    main()
