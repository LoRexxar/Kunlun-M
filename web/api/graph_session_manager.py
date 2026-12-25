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
_inflight = {}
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


def loaded_info(sid):
    # 只观察现有句柄，不触发装载、切换或续期。
    with _lock:
        session = _sessions.get(sid)
        return _take(sid, session, 'status') if session else {}


def _read(sid, mode, create, expected=None):
    # 等待者也有独立的起点，不能继承排在它前面的请求所经历的释放。
    token = Event()
    token.expected = expected
    token.generation = None
    token.released = set()
    with _lock:
        _inflight.setdefault(sid, set()).add(token)
    try:
        return _acquire(sid, mode, create, token)
    finally:
        with _lock:
            requests = _inflight[sid]
            requests.remove(token)
            if not requests:
                del _inflight[sid]


def _acquire(sid, mode, create, token):
    from web.graph_publication import resolve
    from core.graph.workspace import get_workspace_db
    expected = token.expected
    while True:
        with _lock:
            if None in token.released or expected in token.released:
                return None, 'released'
            if not create and sid not in _sessions:
                return None, None
            waiting = _loading.get(sid)
            if not create and not waiting and time.time()-_last_access[sid] > _IDLE_TIMEOUT:
                if expected is not None and _sessions[sid].generation != expected:
                    return None, 'generation_changed'
                old = _detach(sid)
                break
            if not waiting:
                _loading[sid] = token
        if waiting:
            waiting.wait()
            continue
        old = fresh = None
        try:
            for _ in range(3):
                with _lock:
                    if _loading.get(sid) is not token:
                        return None, 'released'
                    token.generation = None
                path, generation, language = resolve(sid)
                with _lock:
                    if _loading.get(sid) is not token or generation in token.released:
                        return None, 'released'
                    if expected is not None and generation != expected:
                        return None, 'generation_changed'
                    token.generation = generation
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
                    if _loading.get(sid) is not token or generation in token.released:
                        return None, 'released'
                    if expected is not None and fresh.generation != expected:
                        return None, 'generation_changed'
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


def load_session(scan_id, *, expected=None):
    return _read(scan_id, 'legacy', True, expected)


def get_session(scan_id):
    return _read(scan_id, 'legacy', False)[0]


@contextmanager
def borrow(scan_id, *, load=False, expected=None):
    session, error = _read(scan_id, 'lease', load, expected)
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


def release_session(scan_id, *, expected=None):
    # 换版中，当前对象和加载令牌可能属于两个不同的发布。
    with _lock:
        pending = _loading.get(scan_id)
        session = _sessions.get(scan_id)
        # 解析在锁外进行。未知代先记账，实际代返回时再决定是否终止。
        for request in _inflight.get(scan_id, ()):
            request.released.add(expected)
        cancel = pending is not None and (
            expected is None or pending.expected == expected or pending.generation == expected
        )
        detach = session is not None and (expected is None or session.generation == expected)
        if cancel:
            _loading.pop(scan_id)
            pending.set()
        old = _detach(scan_id) if detach else None
    _close(old)
    return cancel or detach


def _release_all():
    with _lock:
        ids = set(_sessions).union(_inflight)
    for sid in ids:
        release_session(sid)


def session_info(scan_id=None, *, expected=None):
    with _lock:
        ids = list(_sessions) if scan_id is None else [scan_id]
    result = dict(loaded=[], idle_timeout_minutes=_IDLE_TIMEOUT // 60)
    for sid in ids:
        data, error = _read(sid, 'status', False, expected)
        if error:
            result.setdefault('errors', {})[sid] = error
        elif data:
            result['loaded'].append(data)
    return result
