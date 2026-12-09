# -*- coding: utf-8 -*-
"""
    Python Source Discovery 预处理模块
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
    
    自动发现 Python 项目中的 source（数据入口）：
    1. 内置 source：sys.argv, os.environ, input(), request 对象 (Flask/Django/FastAPI)
    2. 框架检测：从 requirements.txt / setup.py / pyproject.toml 检测 Web 框架
    3. 用户自定义 source producer：遍历 AST 找函数定义，检查函数体是否直接访问已知 source
    
    :author:    KunLun-M
    :license:   MIT
"""

import ast
import os
import json
from utils.log import logger


class SourceInfo:
    """source 信息"""
    __slots__ = ('source_type', 'origin', 'is_safe', 'passthrough')

    def __init__(self, source_type='builtin', origin='', is_safe=False, passthrough=False):
        self.source_type = source_type  # builtin / framework / user_defined
        self.origin = origin            # 来源描述
        self.is_safe = is_safe
        self.passthrough = passthrough

    def __repr__(self):
        return '<SourceInfo type={} origin={}>'.format(self.source_type, self.origin)


class SourceRegistry:
    """Source 注册表"""

    def __init__(self):
        # 已知 source 成员（变量/属性名），用于 AST 节点匹配
        self.source_members = set()
        # 用户自定义 source producer 函数名 → SourceInfo
        self.user_source_functions = {}
        # Fix 85 (CVE-2026-44566 Open WebUI): 检测到的框架名（None=未检测）。
        # knowledge_bridge._enrich_fastapi_upload_params 以此为语义门：
        # 显式检测到其他框架时不再把 UploadFile 注解参数当 FastAPI 源。
        self.framework: "str | None" = None
        # Fix 192c (CVE-2026-40114 PraisonAI): EVERY framework declared by the
        # project's markers (requirements.txt / setup.py / pyproject.toml),
        # in _FRAMEWORK_CONFIGS order; ``framework`` stays the primary (first)
        # for legacy readers.  PraisonAI ships a Flask app (api.py) AND a
        # FastAPI app (jobs/server.py) — requirements.txt lists flask,
        # pyproject.toml lists fastapi; single-select detection stopped at
        # 'flask' and every FastAPI enrichment (Fix 85/118/156a) was gated
        # off for the FastAPI handlers.  knowledge_bridge gates consult this
        # set via _py_framework_applies().
        self.frameworks: list = []
        # Fix 165a (CVE-2026-44181 Jupyter EG): marker 检测到
        # enterprise_gateway/jupyter_server 时置 True — graph_analyzer 的
        # entry-param 源检查（_is_jupyter_kernel_env_param）以此为门。
        self.jupyter_kernel_env: bool = False
        # Fix 167a (CVE-2026-32871 FastMCP): marker 检测到 fastmcp 时置
        # True — graph_analyzer 的 MCP 工具入口源检查
        # （_is_fastmcp_tool_run_param）以此为门。
        self.fastmcp_openapi_tool: bool = False
        # Fix 194c (CVE-2026-5366 Prefect): marker 检测到 prefect 时置 True —
        # graph_analyzer 的部署 pull-step 入口参数源检查
        # （_is_prefect_pull_step_param）以此为门。
        self.prefect_pull_steps: bool = False
        # Fix 196a (CVE-2026-39305 PraisonAI): marker 检测到 LLM agent 运行时
        # （praisonaiagents / praisonai）时置 True — graph_analyzer 的
        # 「tool 工厂返回的嵌套函数」入口形参源检查
        # （_is_agent_tool_factory_param）以此为门。
        self.agent_tool_factories: bool = False

    def add_source_member(self, name):
        """注册一个 source 变量/属性"""
        self.source_members.add(name)

    def is_source_member(self, expr_str):
        """检查表达式字符串是否包含已知 source 成员
        
        支持前缀匹配：注册了 'request.args' 则 'request.args.get("x")' 也匹配
        """
        # 拒绝包含运算符的表达式名称（如 "request.META.get() || ''"）
        # 这些不是合法的 source member 名称
        if any(op in expr_str for op in ('||', '&&', ' and ', ' or ')):
            return False
        for sm in self.source_members:
            if sm == expr_str or expr_str.startswith(sm + '.') or expr_str.startswith(sm + '['):
                return True
            if '.' in sm:
                # 注册了 'sys.argv'，匹配 'sys.argv[0]'
                parts = sm.split('.')
                if '.' in expr_str:
                    expr_parts = expr_str.split('.')
                    if expr_parts[:len(parts)] == parts:
                        return True
        return False

    def is_source_producer(self, func_name):
        """检查函数是否是用户自定义 source producer"""
        info = self.user_source_functions.get(func_name)
        return info if info else None

    def get_all_source_names(self):
        """获取所有 source 成员名称（用于注入 controlled_params）"""
        return list(self.source_members)


# ---------------------------------------------------------------------------
# 内置 source 定义
# ---------------------------------------------------------------------------

_BUILTIN_SOURCE_MEMBERS = {
    # HTTP 请求对象（通用，不依赖框架检测）
    # Flask-style
    'request.args',
    'request.form',
    'request.data',
    'request.json',
    'request.files',
    'request.cookies',
    'request.values',
    'request.get_json',
    'request.get_data',
    'request.headers',
    'request.query_string',
    # Django-style
    'request.GET',
    'request.POST',
    'request.FILES',
    'request.COOKIES',
    'request.META',
    'request.body',
    'request.get_full_path',
    'request.get_host',
    'request.build_absolute_uri',
    # FastAPI-style
    'request.query_params',
    # NOTE: 'input', 'sys.argv', 'os.environ' removed — CLI-only
    # sources that cause FP in web scans. Environment variables are
    # server-side config, not HTTP-client controllable.
    # Fix 72 (CVE-2026-109830 Siemens meta-iot2050): config-FILE read
    # sources.  Distinct threat model from env vars: the config file is a
    # trusted-boundary artifact (device/app settings); an attacker who can
    # manipulate it (local write, MITM'd provisioning, synced volume) makes
    # the service execute attacker strings.  board-bootup-conf.py:
    # json.load(open(cfg)) → getExternalDB9InitMode() → subprocess.call(
    # "switchserialmode -m " + initMode, shell=True).  Registered as call-form
    # members — matched by _node_contains_source(ast.Call) on the callee
    # string, so only the PARSE call taints, not every file open.
    'json.load',
    'json.loads',
    'yaml.load',
    'yaml.safe_load',
}

# ---------------------------------------------------------------------------
# 框架配置
# ---------------------------------------------------------------------------

_FRAMEWORK_CONFIGS = {
    'flask': {
        'detect_files': ['requirements.txt', 'setup.py', 'pyproject.toml'],
        'detect_packages': ['flask'],
        'source_members': {
            # Flask request 对象
            'request.args',
            'request.form',
            'request.data',
            'request.json',
            'request.files',
            'request.cookies',
            'request.values',
            'request.headers',
            'request.get_json',
            'request.get_data',
            'request.query_string',
            'request.remote_addr',
            # request.url removed: redirect(request.url) is the standard Flask
            # PRG (Post-Redirect-Get) self-redirect pattern, never an open
            # redirect. Query params are already covered by request.args.
            'request.referrer',
            # session removed: server-side data, not user input
            # Flask config
            'flask.request',
        },
    },
    'django': {
        'detect_files': ['requirements.txt', 'setup.py', 'pyproject.toml'],
        'detect_packages': ['django'],
        'source_members': {
            # Django HttpRequest
            'request.GET',
            'request.POST',
            'request.FILES',
            'request.COOKIES',
            'request.META',
            'request.body',
            'request.get_full_path',
            'request.get_host',
            'request.build_absolute_uri',
            # Django 常用 shortcut
            'HttpRequest.GET',
            'HttpRequest.POST',
            'HttpRequest.FILES',
            # Django forms
            'form.cleaned_data',
            'self.cleaned_data',
            # self.kwargs/self.args removed: too generic.
            # They appear in pytest fixtures, celery extensions, and non-view
            # code. Framework detection in setup.py can also false-positive
            # (e.g. celery lists 'django' as an optional extra dependency).
            # If needed, these can be re-added as user_source_functions via
            # _walk_for_functions when Django CBV patterns are detected.
        },
    },
    'fastapi': {
        'detect_files': ['requirements.txt', 'setup.py', 'pyproject.toml'],
        'detect_packages': ['fastapi'],
        'source_members': {
            # FastAPI 依赖注入参数（通常在函数签名中，但 body/params 是通用模式）
            'request.args',
            'request.query_params',
            'request.cookies',
            'request.headers',
            'request.body',
            'request.json',
        },
    },
}

# 框架请求方法参数（函数参数级别的 source）
_FRAMEWORK_REQUEST_PARAMS = {
    'flask': {'request'},
    'django': {'request'},
    'fastapi': {'request'},
}


# ---------------------------------------------------------------------------
# 框架检测
# ---------------------------------------------------------------------------

# Fix 134 (CVE-2026-64849 MLflow): app-level source overlay.  Framework
# detection is SINGLE-select (first detect_packages substring wins) and a
# real app's markers name its web framework first (mlflow's pyproject
# contains 'flask'), so app-scoped second-order sources need their own
# ADDITIVE layer — the python analog of the php tamper framework stack,
# where multiple marker-scoped knowledge packs coexist.
_APP_SOURCE_CONFIGS = {
    'mlflow': {
        'detect_files': ['requirements.txt', 'setup.py', 'pyproject.toml'],
        'detect_packages': ['mlflow'],
        'source_members': {
            # webhook url is STORED user input: handlers._create_webhook
            # persists request_message.url via the ORM store; get_webhook
            # reads the row back and delivery.py session.post(webhook.url)
            # fetches it (SSRF, CVE-2026-64849 / GHSA-7gwp-5pfp-969j).
            # Second-order ORM read source — the Fix 114a (Phreezer ORM
            # Get) doctrine, marker-scoped to mlflow.
            'store.get_webhook',
        },
    },
    # Fix 142a (CVE-2026-104126 JumpServer <=4.10.16): second-order ORM
    # attribute sources for the bastion-host asset/account/gateway models.
    # These fields are STORED user input (org users create/patch assets,
    # accounts and gateways through the REST API); the Ansible automation
    # pipeline reads the rows back (JMSInventory over
    # Asset.objects.filter(...) / gateway relations) and renders them into
    # the task inventory file that ansible/ssh evaluate — unescaped
    # ``{{ }}`` template expressions invoke Ansible lookups and unquoted
    # f-string values break out of the ssh ProxyCommand string
    # (inventory.py make_proxy_command / make_account_vars, fixed by
    # cc57ba0de5f6 with escape_ansible_jinja + shlex.quote).
    # Marker: pyproject name = "jumpserver". Fix 114a doctrine,
    # marker-scoped — a non-JumpServer scan never sees these members.
    'jumpserver': {
        'detect_files': ['requirements.txt', 'setup.py', 'pyproject.toml'],
        'detect_packages': ['jumpserver'],
        'source_members': {
            # Gateway row fields (ProxyCommand injection chain)
            'gateway.username',
            'gateway.address',
            'gateway.password',
            'gateway.port',
            'gateway.private_key',
            # Asset row fields (inventory ansible_host / jms_asset)
            'asset.address',
            # Account row fields (ansible_user / ansible_password /
            # become vars)
            'account.secret',
            'account.username',
            'account.full_username',
        },
    },
}


def _config_files_contain(project_dir, detect_files, detect_packages):
    """Marker check: walk up <=5 levels, substring-match any package name
    inside the given config files (same read semantics as
    detect_framework, factored out for the app overlay)."""
    search_dir = project_dir
    for _ in range(5):
        if not search_dir or search_dir == '/':
            break
        for fname in detect_files:
            fpath = os.path.join(search_dir, fname)
            if not os.path.isfile(fpath):
                continue
            try:
                with open(fpath, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read().lower()
                for pkg in detect_packages:
                    if pkg in content:
                        return True
            except Exception:
                pass
        parent = os.path.dirname(search_dir)
        if parent == search_dir:
            break
        search_dir = parent
    return False


# ---------------------------------------------------------------------------
# Fix 160a (CVE-2026-97677 Langflow <=1.12.2): component-input sources
# ---------------------------------------------------------------------------

def _langflow_component_base(class_node):
    """True when any base class name ends with 'Component' — the langflow
    /lfx component contract (Component, CustomComponent, ...).  Attribute
    bases (a.b.Component) count by their last segment."""
    for base in class_node.bases:
        seg = None
        if isinstance(base, ast.Name):
            seg = base.id
        elif isinstance(base, ast.Attribute):
            seg = base.attr
        if seg and seg.endswith('Component'):
            return True
    return False


def _langflow_input_names(class_node):
    """Extract ``self.<name>`` source members from a component class's
    class-level ``inputs = [XInput(name="...", ...), ...]`` declaration.

    The declaration may be a plain Assign or an AnnAssign; list elements
    are Input-constructor calls whose ``name=`` keyword carries a string
    literal.  Outputs are NOT collected — they bind component methods,
    not flow-author data.
    """
    names = set()
    for stmt in class_node.body:
        value = None
        if (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Name)
                and stmt.targets[0].id == 'inputs'):
            value = stmt.value
        elif (isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name)
                and stmt.target.id == 'inputs'):
            value = stmt.value
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            for el in value.elts:
                if not isinstance(el, ast.Call):
                    continue
                for kw in el.keywords:
                    if kw.arg == 'name' and isinstance(kw.value, ast.Constant) \
                            and isinstance(kw.value.value, str):
                        _nm = kw.value.value.strip()
                        if _nm and _nm.isidentifier():
                            names.add('self.' + _nm)
                        break
    return names


def _langflow_component_input_members(project_dir):
    """Langflow component-input attribute sources (Fix 160a).

    Langflow populates Component instance attributes from the flow JSON
    authored by the authenticated flow author (CVE-2026-97677 threat
    model, IBM bulletin 7290694): every ``inputs = [StrInput(name="x")]
    `` declaration becomes ``self.x`` — flow-author-controlled data at
    every read site.  FileContentRetrieverComponent's ``persistent_dir``
    StrInput wrote attacker-chosen file content into any service-writable
    directory and read arbitrary files through a crafted on-disk index
    (fixed in 1.12.3 via lfx/utils/file_path_security.py
    enforce_local_file_access + index-entry traversal rejection).

    Marker-gated on the langflow package — a non-langflow scan never
    collects these members.  Walks the project's .py files once, finds
    classes whose bases end with 'Component' and unions their input
    names.  Same shape as the Fix 142a jumpserver ORM overlay, but the
    member names are mined from the corpus AST instead of hardcoded —
    any component input is flow-author data by the framework contract.
    """
    members = set()
    for root, _dirs, files in os.walk(project_dir):
        if any(part in ('.git', 'node_modules', '.venv', 'venv')
               for part in root.split(os.sep)):
            continue
        for fn in files:
            if not fn.endswith('.py'):
                continue
            fpath = os.path.join(root, fn)
            try:
                with open(fpath, 'r', encoding='utf-8', errors='replace') as f:
                    tree = ast.parse(f.read())
            except Exception:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.ClassDef):
                    continue
                if not _langflow_component_base(node):
                    continue
                members.update(_langflow_input_names(node))
    return members


def detect_framework(project_dir):
    """从 requirements.txt / setup.py / pyproject.toml 检测 Web 框架
    
    向上遍历最多 5 级目录查找配置文件。
    返回 (framework_name, None) 或 (None, None)
    """
    search_dir = project_dir
    for _ in range(5):
        if not search_dir or search_dir == '/':
            break

        # 检查 requirements.txt
        req_file = os.path.join(search_dir, 'requirements.txt')
        if os.path.isfile(req_file):
            try:
                with open(req_file, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read().lower()
                for fw_name, fw_config in _FRAMEWORK_CONFIGS.items():
                    for pkg in fw_config['detect_packages']:
                        if pkg in content:
                            return fw_name
            except Exception:
                pass

        # 检查 setup.py
        setup_file = os.path.join(search_dir, 'setup.py')
        if os.path.isfile(setup_file):
            try:
                with open(setup_file, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read().lower()
                for fw_name, fw_config in _FRAMEWORK_CONFIGS.items():
                    for pkg in fw_config['detect_packages']:
                        if pkg in content:
                            return fw_name
            except Exception:
                pass

        # 检查 pyproject.toml
        toml_file = os.path.join(search_dir, 'pyproject.toml')
        if os.path.isfile(toml_file):
            try:
                with open(toml_file, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read().lower()
                for fw_name, fw_config in _FRAMEWORK_CONFIGS.items():
                    for pkg in fw_config['detect_packages']:
                        if pkg in content:
                            return fw_name
            except Exception:
                pass

        # 向上一级
        parent = os.path.dirname(search_dir)
        if parent == search_dir:
            break
        search_dir = parent

    return None


def detect_frameworks(project_dir):
    """Fix 192c (CVE-2026-40114 PraisonAI): EVERY web framework the project
    declares, not just the first match.

    ``detect_framework`` is single-select: it returns the first
    ``_FRAMEWORK_CONFIGS`` entry found in requirements.txt and never looks
    at pyproject.toml once requirements.txt matched anything.  A project
    that ships two apps (PraisonAI: Flask ``api.py`` + FastAPI
    ``jobs/server.py``; flask in requirements.txt, fastapi in pyproject.toml)
    was therefore pinned to 'flask', and the FastAPI source enrichments
    (Fix 85/118/156a) were gated off for its FastAPI handlers — the
    ``body: JobSubmitRequest`` param of the jobs router was never a source.

    Same markers and the same 5-level upward walk as ``detect_framework``;
    the result is the ordered, de-duplicated union (``_FRAMEWORK_CONFIGS``
    order first, so ``detect_frameworks(x)[0] == detect_framework(x)``).
    Returns [] when nothing is declared.
    """
    found: list = []
    search_dir = project_dir
    for _ in range(5):
        if not search_dir or search_dir == '/':
            break

        for marker in ('requirements.txt', 'setup.py', 'pyproject.toml'):
            path = os.path.join(search_dir, marker)
            if not os.path.isfile(path):
                continue
            try:
                with open(path, 'r', encoding='utf-8', errors='replace') as f:
                    content = f.read().lower()
            except Exception:
                continue
            for fw_name, fw_config in _FRAMEWORK_CONFIGS.items():
                if fw_name in found:
                    continue
                for pkg in fw_config['detect_packages']:
                    if pkg in content:
                        found.append(fw_name)
                        break

        # 向上一级
        parent = os.path.dirname(search_dir)
        if parent == search_dir:
            break
        search_dir = parent

    return found


# ---------------------------------------------------------------------------
# AST 遍历：source producer 发现
# ---------------------------------------------------------------------------

def _node_contains_source(node, registry):
    """递归检查 AST 节点是否直接访问已知 source
    
    使用 ast.walk() 遍历所有子节点。
    """
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            if child.id in registry.source_members:
                return True
        elif isinstance(child, ast.Attribute):
            attr_str = _expr_to_str_simple(child)
            if attr_str and registry.is_source_member(attr_str):
                return True
        elif isinstance(child, ast.Subscript):
            sub_str = _expr_to_str_simple(child)
            if sub_str and registry.is_source_member(sub_str):
                return True
        elif isinstance(child, ast.Call):
            # 检查函数调用是否是已知 source（如 input()）
            if isinstance(child.func, ast.Name):
                if child.func.id in registry.source_members:
                    return True
            # 检查方法调用（如 request.get_json()）
            elif isinstance(child.func, ast.Attribute):
                call_str = _expr_to_str_simple(child.func)
                if call_str and registry.is_source_member(call_str):
                    return True
    return False


def _expr_to_str_simple(node):
    """将 AST 节点转为简单字符串（仅用于 source 匹配）
    
    支持链式属性：a.b.c → 'a.b.c'
    支持下标：a['b'] → 'a.b'（简化处理）
    """
    if isinstance(node, ast.Name):
        return node.id
    elif isinstance(node, ast.Attribute):
        val = _expr_to_str_simple(node.value)
        if val:
            return val + '.' + node.attr
        return node.attr
    elif isinstance(node, ast.Subscript):
        val = _expr_to_str_simple(node.value)
        if val:
            return val  # 简化：忽略下标索引
        return None
    elif isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            return node.func.id + '()'
        elif isinstance(node.func, ast.Attribute):
            val = _expr_to_str_simple(node.func)
            if val:
                return val + '()'
    return None


def _function_returns_source(func_def, registry):
    """检查函数定义的 return 语句值是否包含已知 source

    只分析 return 语句的表达式，不检查函数体内其他位置的 source 访问。
    """
    for child in ast.walk(func_def):
        if isinstance(child, ast.Return) and child.value:
            if _node_contains_source(child.value, registry):
                return True
    return False


def _walk_for_functions(tree, file_path, registry):
    """遍历 AST 找函数定义，检查 return 语句的值是否直接引用已知 source

    只标记 return 值包含 source 的函数为 source producer，
    而非函数体内任何位置碰过 source 就标记。
    """
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            func_name = node.name

            # 跳过 dunder 方法和私有方法（以下划线开头但不是 __init__）
            if func_name.startswith('_') and func_name != '__init__':
                continue

            # 只检查 return 语句的值是否包含 source
            if not _function_returns_source(node, registry):
                continue

            if func_name not in registry.user_source_functions:
                source_info = SourceInfo(
                    source_type='user_defined',
                    origin='{}:{}'.format(os.path.basename(file_path), getattr(node, 'lineno', '?')),
                    is_safe=False,
                    passthrough=True,
                )
                registry.user_source_functions[func_name] = source_info
                logger.debug('[SourceDiscovery] User source producer: {} in {}'.format(
                    func_name, file_path))


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------

def discover_sources(project_dir, tree, file_path=None, controlled_list=None):
    """发现 Python 项目中的 source

    :param project_dir: 项目目录路径
    :param tree: ast.Module AST 树
    :param file_path: 当前文件路径（用于日志）
    :param controlled_list: Optional list of extra controllable source names from tamper framework
    :return: SourceRegistry 实例
    """
    registry = SourceRegistry()

    # 1. 加载内置 source
    for sm in _BUILTIN_SOURCE_MEMBERS:
        registry.add_source_member(sm)

    # 2. 检测框架
    # Fix 192c (CVE-2026-40114 PraisonAI): collect EVERY declared framework
    # (multi-app projects: Flask + FastAPI), register the source members of
    # all of them, keep ``framework`` = primary (first) for legacy readers.
    frameworks = detect_frameworks(project_dir)
    framework = frameworks[0] if frameworks else None
    registry.framework = framework
    registry.frameworks = list(frameworks)
    for _fw in frameworks:
        if _fw in _FRAMEWORK_CONFIGS:
            fw_config = _FRAMEWORK_CONFIGS[_fw]
            for sm in fw_config['source_members']:
                registry.add_source_member(sm)
    if frameworks:
        logger.debug('[SourceDiscovery] Detected framework(s): {}'.format(', '.join(frameworks)))
    else:
        logger.debug('[SourceDiscovery] No Python framework detected')

    # 2b. Fix 134 (CVE-2026-64849): app-level source overlay (additive,
    #     marker-scoped — independent of the single-select framework above)
    for app_name, app_cfg in _APP_SOURCE_CONFIGS.items():
        if _config_files_contain(project_dir, app_cfg.get('detect_files', ()),
                                 app_cfg.get('detect_packages', ())):
            for sm in app_cfg['source_members']:
                registry.add_source_member(sm)
            logger.debug('[SourceDiscovery] App source overlay: {}'.format(app_name))

    # 2c. Fix 160a (CVE-2026-97677): langflow component-input sources.
    #     Marker-gated AST walk — names are mined from the corpus (any
    #     component input is flow-author data), so this cannot be a static
    #     _APP_SOURCE_CONFIGS entry.
    if _config_files_contain(project_dir,
                             ('requirements.txt', 'setup.py', 'pyproject.toml'),
                             ('langflow',)):
        _lf_members = _langflow_component_input_members(project_dir)
        for sm in sorted(_lf_members):
            registry.add_source_member(sm)
        if _lf_members:
            logger.debug('[SourceDiscovery] Langflow component inputs ({}): {}'.format(
                len(_lf_members), sorted(_lf_members)[:40]))

    # 2d. Fix 165a (CVE-2026-44181 Jupyter Enterprise Gateway): kernel-launch
    #     env passthrough marker.  EG merges the request body's ``env``
    #     (all KERNEL_* keys, handlers.py MainKernelHandler.post) into
    #     ``kernel_manager.start_kernel(env=env)``; jupyter_client forwards
    #     it as ``kwargs['env']`` into RemoteKernelManager._launch_kernel
    #     and the process proxies' launch_process(**kwargs).  The user env
    #     is request data, but it enters the scanned code as a plain
    #     ``**kwargs`` dict — no member-shaped source can ever fire.  The
    #     registry flag arms graph_analyzer's entry-param source check
    #     (_is_jupyter_kernel_env_param); a non-jupyter scan never sees it.
    if _config_files_contain(project_dir,
                             ('requirements.txt', 'setup.py', 'pyproject.toml'),
                             ('enterprise_gateway', 'jupyter_server')):
        registry.jupyter_kernel_env = True
        logger.debug('[SourceDiscovery] Jupyter kernel-env entry params armed '
                     '(enterprise_gateway/jupyter_server marker)')

    # 2e. Fix 167a (CVE-2026-32871 FastMCP): OpenAPI-provider MCP tool-call
    #     arguments are client-controlled request data.  OpenAPITool.run
    #     (server/providers/openapi/components.py) receives ``arguments``
    #     straight from the MCP tool dispatch — the framework boundary, not
    #     a scanned-code call site — so no CG edge can ever bind it.  The
    #     registry flag arms graph_analyzer's entry-param source check
    #     (_is_fastmcp_tool_run_param); a non-fastmcp scan never sees it.
    if _config_files_contain(project_dir,
                             ('requirements.txt', 'setup.py', 'pyproject.toml'),
                             ('fastmcp',)):
        registry.fastmcp_openapi_tool = True
        logger.debug('[SourceDiscovery] FastMCP OpenAPI tool-call entry params '
                     'armed (fastmcp marker)')

    # 2f. Fix 194c (CVE-2026-5366 Prefect 3.1.11-3.6.24): deployment
    #     pull-step entry params.  A deployment's ``pull_steps`` is tenant
    #     configuration (REST DeploymentCreate); the worker dispatches each
    #     step by its dotted NAME (run_step: _get_function_for_step +
    #     Call.new(step_func, **inputs)) — the name is data, so no CG edge
    #     from scanned code can ever bind those kwargs.  The registry flag
    #     arms graph_analyzer's entry-param source check
    #     (_is_prefect_pull_step_param); a non-prefect scan never sees it.
    if _config_files_contain(project_dir,
                             ('requirements.txt', 'setup.py', 'pyproject.toml'),
                             ('prefect',)):
        registry.prefect_pull_steps = True
        logger.debug('[SourceDiscovery] Prefect deployment pull-step entry '
                     'params armed (prefect marker)')

    # 2g. Fix 196a (CVE-2026-39305 PraisonAI <=4.5.112): LLM agent tool
    #     factory entry params.  PraisonAI Interactive registers its
    #     agent-centric tools by returning a list of nested closures from a
    #     factory (cli/features/agent_tools.py create_agent_centric_tools
    #     -> [acp_create_file, acp_edit_file, acp_delete_file, ...];
    #     agents_generator.py:1092-1120 extends every agent's tools_list
    #     with them under approval_mode="auto").  The agent runtime invokes
    #     each tool with the MODEL-generated argument mapping (prompt /
    #     end-user chat / prompt-injected tool output), so no CG edge from
    #     scanned code can ever bind those parameters — the same
    #     framework-dispatch boundary as 165a / 167a / 194c.
    #     acp_create_file(filepath, content) -> "create file {filepath}"
    #     -> ActionOrchestrator.create_plan -> _create_fallback_plan
    #     re.search(...).group(1) -> ActionStep.target -> _apply_step
    #     workspace / step.target -> write_text / unlink / rename
    #     (GHSA-jfxc-v5g9-38xr, fixed in 4.5.113 by resolve()+startswith).
    #     The registry flag arms graph_analyzer's entry-param source check
    #     (_is_agent_tool_factory_param: the nested function must be
    #     handed back in a registry — one return statement listing it with
    #     sibling closures of its enclosing factory); a project without
    #     the agent-runtime marker never sees it.
    if _config_files_contain(project_dir,
                             ('requirements.txt', 'setup.py', 'pyproject.toml'),
                             ('praisonaiagents', 'praisonai')):
        registry.agent_tool_factories = True
        logger.debug('[SourceDiscovery] LLM agent tool-factory entry params '
                     'armed (praisonaiagents marker)')

    # 3. 遍历 AST 发现用户自定义 source producer
    if tree and hasattr(tree, 'body'):
        _walk_for_functions(tree, file_path or project_dir, registry)

    # 日志汇总
    if registry.user_source_functions:
        names = sorted(registry.user_source_functions.keys())
        logger.debug('[SourceDiscovery] User source producers ({}): {}'.format(
            len(names), names))

    # 注入 tamper 框架的 controlled_list 作为额外的 source members
    if controlled_list:
        for src in controlled_list:
            registry.add_source_member(src)

    return registry
