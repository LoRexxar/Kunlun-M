"""按已提交发布号装载，摘除与最后一次归还分开。"""
import logging
import time
from contextlib import contextmanager
from copy import copy
from threading import Event, RLock
from weakref import WeakValueDictionary

logger = logging.getLogger(__name__)
_lock = RLock()
_sessions = {}
_legacy = WeakValueDictionary()
_loading = {}
_references = {}
_retired = set()
_load_times = {}
_last_access = {}
_IDLE_TIMEOUT = 30 * 60


def _require_session():
    from core.graph.session import AstGraphSession
    return AstGraphSession


def _close(session):
    if session is not None:
        try:
            session.close()
        except Exception:
            logger.exception('关闭图失败')


def _detach(sid):
    old = _sessions.pop(sid, None)
    _last_access.pop(sid, None)
    _load_times.pop(sid, None)
    _legacy.pop(sid, None)
    if old is not None and old in _references:
        _retired.add(old)
        return None
    return old


def _take(sid, session, mode):
    if mode == 'status':
        return dict(scan_id=sid, generation=session.generation, is_loaded=session.is_loaded,
                    loaded_at=_load_times[sid], last_access=_last_access[sid],
                    idle_seconds=int(time.time()-_last_access[sid]),
                    node_count=session.graph.vcount(), edge_count=session.graph.ecount())
    _last_access[sid] = time.time()
    if mode == 'lease':
        _references[session] = _references.get(session, 0)+1
        return session
    # 无归还接口的旧调用取得共享只读图的独立句柄，生命周期跟随调用者。
    view = _legacy.get(sid)
    if view is None or not view.is_loaded:
        view = copy(session)
        _legacy[sid] = view
    return view


def _read(sid, mode, create):
    from web.graph_publication import resolve
    from core.graph.workspace import get_workspace_db
    while True:
        with _lock:
            if not create and sid not in _sessions:
                return None, None
            if not create and time.time()-_last_access[sid] > _IDLE_TIMEOUT:
                old = _detach(sid)
                event = _loading.pop(sid, None)
                if event:
                    event.set()
                break
            waiting = _loading.get(sid)
            if not waiting:
                token = _loading[sid] = Event()
        if waiting:
            waiting.wait()
            if getattr(waiting, 'cancelled', False):
                return None, 'released'
            continue
        old = fresh = None
        try:
            for _ in range(3):
                path, generation, language = resolve(sid)
                with _lock:
                    if _loading.get(sid) is not token:
                        return None, 'released'
                    session = _sessions.get(sid)
                    if session and session.generation == generation and session.graph_dir == path:
                        return _take(sid, session, mode), None
                try:
                    import psutil
                    if psutil.virtual_memory().available < 512 * 1024**2:
                        return None, 'Insufficient memory to load graph'
                except ImportError:
                    logger.warning('未安装内存检查模块')
                fresh = _require_session()(path, db_path=get_workspace_db(), language=language)
                fresh.load()
                if resolve(sid)[:2] != (path, generation):
                    _close(fresh)
                    fresh = None
                    continue
                fresh.generation = generation
                with _lock:
                    if _loading.get(sid) is not token:
                        return None, 'released'
                    last = _last_access.get(sid)
                    old = _detach(sid)
                    _sessions[sid] = fresh
                    fresh = None
                    _load_times[sid] = time.time()
                    _last_access[sid] = last if last is not None else _load_times[sid]
                    return _take(sid, _sessions[sid], mode), None
            return None, 'generation_changed'
        except Exception as exc:
            return None, str(exc)
        finally:
            with _lock:
                if _loading.get(sid) is token:
                    _loading.pop(sid)
                token.set()
            _close(old)
            _close(fresh)
    _close(old)
    return None, None


def load_session(scan_id):
    return _read(scan_id, 'legacy', True)


def get_session(scan_id):
    return _read(scan_id, 'legacy', False)[0]


@contextmanager
def borrow(scan_id, *, load=False):
    session, error = _read(scan_id, 'lease', load)
    if error:
        raise RuntimeError(error)
    try:
        yield session
    finally:
        if session is not None:
            close = None
            with _lock:
                _references[session] -= 1
                if not _references[session]:
                    _references.pop(session)
                    if session in _retired:
                        _retired.remove(session)
                        close = session
            _close(close)


def release_session(scan_id):
    with _lock:
        pending = _loading.pop(scan_id, None)
        if pending:
            pending.cancelled = True
            pending.set()
        elif scan_id not in _sessions:
            return False
        old = _detach(scan_id)
    _close(old)
    return True


def _release_all():
    with _lock:
        ids = set(_sessions).union(_loading)
    for sid in ids:
        release_session(sid)


def session_info():
    with _lock:
        ids = list(_sessions)
    result = dict(loaded=[], idle_timeout_minutes=_IDLE_TIMEOUT // 60)
    for sid in ids:
        data, error = _read(sid, 'status', False)
        if error:
            result.setdefault('errors', {})[sid] = error
        elif data:
            result['loaded'].append(data)
    return result
