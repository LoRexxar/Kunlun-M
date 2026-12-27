"""Python 声明的原生提取、图上只读视图和显式实参对应关系。"""
from __future__ import annotations

import ast
import json
from collections import Counter, deque
from dataclasses import dataclass



@dataclass(frozen=True)
class Declaration:
    arg: ast.arg
    kind: str
    default: ast.expr | None = None

    @property
    def default_state(self):
        if self.default is None:
            return 'missing'
        if isinstance(self.default, ast.Constant) and self.default.value is None:
            return 'none'
        return 'expression'


def declarations(args: ast.arguments) -> list[Declaration]:
    """位置默认项与两组位置参数合并后的尾部对齐。"""
    positional = args.posonlyargs + args.args
    defaults = [None] * (len(positional) - len(args.defaults)) + args.defaults
    result = [Declaration(arg, 'POSITIONAL_ONLY' if i < len(args.posonlyargs)
                          else 'POSITIONAL_OR_KEYWORD', defaults[i])
              for i, arg in enumerate(positional)]
    if args.vararg:
        result.append(Declaration(args.vararg, 'VAR_POSITIONAL'))
    result.extend(Declaration(arg, 'KEYWORD_ONLY', default)
                  for arg, default in zip(args.kwonlyargs, args.kw_defaults, strict=True))
    if args.kwarg:
        result.append(Declaration(args.kwarg, 'VAR_KEYWORD'))
    return result


def display(params: list[Declaration]) -> str:
    parts = []
    for i, p in enumerate(params):
        previous = params[i - 1].kind if i else None
        if p.kind == 'KEYWORD_ONLY' and previous not in ('KEYWORD_ONLY', 'VAR_POSITIONAL'):
            parts.append('*')
        prefix = {'VAR_POSITIONAL': '*', 'VAR_KEYWORD': '**'}.get(p.kind, '')
        text = prefix + ast.unparse(p.arg)
        if p.default is not None:
            text += (' = ' if p.arg.annotation else '=') + ast.unparse(p.default)
        parts.append(text)
        if p.kind == 'POSITIONAL_ONLY' and (i + 1 == len(params) or params[i + 1].kind != p.kind):
            parts.append('/')
    return ', '.join(parts)


@dataclass(frozen=True)
class ParameterView:
    index: int
    name: str
    kind: str
    default_state: str
    default_id: int | None


def read_parameters(graph, function_id: int) -> tuple[ParameterView, ...]:
    """按声明序号读取，默认表达式编号仅在当前图内有效。"""
    from core.graph.semantic_view import python_parameters
    return python_parameters(graph, function_id).items


class _Writes(ast.NodeVisitor):
    """统计一个词法作用域的写入，不进入内层定义。"""

    def __init__(self, statements):
        self.counts = Counter()
        self.globals = set()
        self.nonlocals = set()
        self.generator = False
        for stmt in statements:
            self.visit(stmt)

    def visit_Yield(self, node):
        self.generator = True
        self.generic_visit(node)

    visit_YieldFrom = visit_Yield

    def visit_Global(self, node):
        self.globals.update(node.names)

    def visit_Nonlocal(self, node):
        self.nonlocals.update(node.names)

    def visit_comprehension(self, node):
        # 迭代目标属于推导式自身，赋值表达式仍可写入外围作用域。
        self.visit(node.iter)
        for cond in node.ifs:
            self.visit(cond)

    def visit_Name(self, node):
        if not isinstance(node.ctx, ast.Load):
            self.counts[node.id] += 1

    def decorated(self, node):
        self.counts[node.name] += 1
        for expr in node.decorator_list:
            self.visit(expr)

    def visit_FunctionDef(self, node):
        self.decorated(node)
        for expr in (*node.args.defaults, *node.args.kw_defaults):
            if expr is not None:
                self.visit(expr)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.decorated(node)
        for expr in (*node.bases, *node.keywords):
            self.visit(expr)

    def visit_Lambda(self, node):
        pass

    def visit_alias(self, node):
        self.counts[node.asname or node.name.split('.')[0]] += 1

    def visit_ExceptHandler(self, node):
        if node.name:
            self.counts[node.name] += 1
        self.generic_visit(node)

    def visit_MatchAs(self, node):
        if node.name:
            self.counts[node.name] += 1
        self.generic_visit(node)


def _unpack_conflict(signature, defaults, minimum, unknown_pos, named, unknown_keys):
    """位置实参数必须是连续前缀。求合法长度区间，不推断未知项的来源。"""
    keys = named.keys()
    lower = minimum
    upper = None if unknown_pos else minimum
    allowed = set()
    varargs = kwargs = missing_keyword = False
    count = 0
    for name, kind in signature:
        if kind == 'VAR_POSITIONAL':
            varargs = True
            continue
        if kind == 'VAR_KEYWORD':
            kwargs = True
            continue
        positional_only = kind == 'POSITIONAL_ONLY'
        if not positional_only:
            allowed.add(name)
        if kind == 'KEYWORD_ONLY':
            if name not in defaults and name not in keys and not unknown_keys:
                missing_keyword = True
            continue
        if not positional_only and name in keys:
            # 给第 i 槽具名传值后，任何位置来源都不能跨过它。
            upper = count if upper is None else min(upper, count)
        elif name not in defaults and (positional_only or not unknown_keys):
            lower = max(lower, count + 1)
        count += 1
    if not varargs:
        upper = count if upper is None else min(upper, count)
    if (not kwargs and keys - allowed) or (upper is not None and minimum > upper):
        return 'explicit_conflict'
    if missing_keyword:
        return 'missing_keyword_only'
    if upper is not None and lower > upper:
        return 'position_interval'
    return None


def _match(signature, args, named, defaults):
    """语法回放和图读取共用的确定参数绑定。值可为抽象对象或来源记录。"""
    options = dict(named or {})
    bound = {}
    cursor = 0
    for name, kind in signature:
        if kind == 'VAR_POSITIONAL':
            bound[name] = ('items', tuple(args[cursor:]))
            cursor = len(args)
        elif kind == 'VAR_KEYWORD':
            bound[name] = ('options', tuple(options.items()))
            options.clear()
        elif kind != 'KEYWORD_ONLY' and cursor < len(args):
            if kind != 'POSITIONAL_ONLY' and name in options:
                return None
            bound[name] = args[cursor]
            cursor += 1
        elif kind != 'POSITIONAL_ONLY' and name in options:
            bound[name] = options.pop(name)
        elif name in defaults:
            bound[name] = defaults[name]
        else:
            return None
    return bound if cursor == len(args) and not options else None


def mapping_key_kind(key: ast.expr):
    """仅分类实际键，展开占位由调用方处理。未知对象的正负号可被重载。"""
    if isinstance(key, ast.Constant):
        if isinstance(key.value, str):
            return 'entry', key.value
        return 'non_string', None
    if isinstance(key, ast.Tuple):
        return 'non_string', None
    if (isinstance(key, ast.UnaryOp) and isinstance(key.op, (ast.UAdd, ast.USub))
            and isinstance(key.operand, ast.Constant)
            and isinstance(key.operand.value, (int, float, complex))):
        return 'non_string', None
    return 'dynamic_key', None


def _overlay_mapping(values, segment, spread, uncertain):
    """按字典书写次序覆盖。未知写入可改值，不会删除旧键或改变其插入顺序。"""
    if spread in segment:
        for name in values:
            if name is not spread:
                values[name] = uncertain(values[name])
    values.update(segment)


def receiver_kinds(module: ast.Module, methods=None, targets=None, bindings=None) -> dict[ast.Call, str]:
    """即时语句按执行顺序处理，延迟执行的函数只继承稳定的外层绑定。"""
    result = {}
    descriptors = {'staticmethod', 'classmethod'}
    effects = {}
    members = {}
    parents = {}
    super_bases = {}
    instance_methods = {}
    receivers = {}
    unbound = set()
    children = {}
    contexts = {}
    by_name = {}
    final_methods = deque()
    pending = deque()
    uncertain = set()
    static_methods = set()
    class_methods = set()
    module_writes = Counter()
    alias_calls = {}
    replay_calls = {}

    def observe_alias(node, callee, scope):
        # 回调实参仅在调用帧中可知。单独分析函数体时缺失的参数
        # 不应覆盖实际调用时已经确定的绑定。
        records = replay_calls if scope.replaying else alias_calls
        values = callee if isinstance(callee, frozenset) else (callee,)
        # 词法遮蔽与值来源独立。多个外部回调可能都只留下一个未知值。
        known, shadowed = records.get(node, (set(), False))
        local = scope.owners.get(node.func.id, scope.module) is not scope.module
        records[node] = known, shadowed or local or module_writes[node.func.id] > 1
        for value in values:
            if isinstance(value, Function):
                # 函数对象已经求值，声明与形参不能再从调用处的变量名猜测。
                mode = ('static' if value.node in static_methods else
                        'unbound' if value.node in class_methods else 'function')
                known.add((value.node, mode))
                continue
            if not (isinstance(value, tuple) and value[0] == 'bound'
                    and isinstance(value[1], Function)):
                known.add(None)
                continue
            fn, receiver = value[1].node, value[2]
            for item in receiver if isinstance(receiver, frozenset) else (receiver,):
                if not isinstance(item, tuple) or item[0] not in ('class', 'instance'):
                    known.add(None)
                    continue
                known.add((fn, item[0]))
                if not emitting and item[0] == 'instance':
                    enter(fn, item[1])

    discovering = False
    emitting = False

    def enter(method, cls):
        if method not in instance_methods:
            return
        if cls is None:
            if method in unbound:
                return
            unbound.add(method)
        else:
            known = receivers.setdefault(method, set())
            if cls in known:
                return
            known.add(cls)
        pending.append((method, cls))

    def observe(name, options, mode):
        # 每对声明和实际接收类只传播一次。super 改变查找起点，不改变实例。
        for option in options:
            if not isinstance(option, tuple) or option[0] not in ('class', 'instance'):
                if name not in uncertain:
                    uncertain.add(name)
                    for fn in by_name.get(name, ()):
                        enter(fn, None)
                continue
            fn = lookup(option[1], name)
            if mode != 'instance':
                enter(fn, None)
                continue
            bound = option[2] if len(option) == 3 else option
            for value in bound if isinstance(bound, frozenset) else (bound,):
                enter(fn, value[1] if isinstance(value, tuple) and value[0] == 'instance' else None)


    def after_anchor(anchor, receiver):
        if not isinstance(anchor, tuple) or anchor[0] != 'class':
            return None
        for option in receiver if isinstance(receiver, frozenset) else (receiver,):
            if not isinstance(option, tuple) or option[0] != 'instance':
                return None
            cls = option[1]
            seen = set()
            while cls is not anchor[1]:
                if cls not in parents or cls in seen:
                    return None
                seen.add(cls)
                cls = parents[cls]
        return parents.get(anchor[1])

    def entering(method):
        if method in unbound:
            return set()
        if method in receivers:
            return receivers[method]
        # 未观察到入口时，保留可继承该方法的本地子类，不能固定到词法宿主。
        pending = [instance_methods[method]]
        possible = set()
        while pending:
            cls = pending.pop()
            if cls not in possible and lookup(cls, method.name) is method:
                possible.add(cls)
                pending.extend(children.get(cls, ()))
        return possible
    builtin_super = object()
    builtin_object = object()
    # 在已知声明上写入属性后，类或实例可能已更换该方法。
    replaced = set()

    def member_value(cls, name):
        seen = set()
        found = None
        while cls is not None:
            if cls in seen or len(seen) >= 64 or cls not in parents or (cls, name) in replaced:
                return None
            seen.add(cls)
            attrs = members[cls]
            if any(k in attrs for k in ('__getattribute__', '__getattr__', '__new__')):
                return None
            if found is None and name in attrs:
                value = attrs[name]
                if isinstance(value, tuple) and value[0] in descriptors:
                    value = value[1]
                if not isinstance(value, Function) or value.node not in cls.body:
                    return None
                found = attrs[name]
            cls = parents[cls]
        return found

    def lookup(cls, name):
        value = member_value(cls, name)
        if isinstance(value, tuple):
            value = value[1]
        return value.node if isinstance(value, Function) else None

    active = set()
    summaries = {}
    cycles = 0
    uncertain_calls = 0
    spread = object()  # 未知数量的位置项或未知键集合，区别于已知空容器。
    ambiguous = object()  # 只有潜在回调实际被调用时才合入其可能写回。

    class Function:
        """每次定义产生独立值。默认值在定义时固定，自由变量在调用时取。"""
        def __init__(self, node, defaults, closure):
            self.node = node
            self.defaults = defaults
            self.closure = closure

    class Pending:
        # 创建时只固定参数。实际迭代时再从当前调用环境读取全局名。
        def __init__(self, replay):
            self.replay = replay

    def identity_function(node):
        # 只承认单个位置参数直接原样返回，不把有副作用的包装器当作恒等函数。
        args = node.args
        params = args.posonlyargs + args.args
        if len(params) != 1 or args.vararg or args.kwarg or args.kwonlyargs:
            return False
        if isinstance(node, ast.Lambda):
            expr = node.body
        elif (isinstance(node, ast.FunctionDef) and len(node.body) == 1
              and isinstance(node.body[0], ast.Return)):
            expr = node.body[0].value
        else:
            return False
        return isinstance(expr, ast.Name) and expr.id == params[0].arg

    def reusable(value):
        # 仅复用不携带本次调用新身份的抽象值。函数、实例、绑定方法
        # 以及包含这些对象的出口必须各自保留捕获环境。
        if isinstance(value, frozenset):
            return all(reusable(option) for option in value)
        return isinstance(value, str) or (isinstance(value, tuple) and value[0] == 'truth')

    def merge(values):
        options = set()
        for value in values:
            options.update(value if isinstance(value, frozenset) else [value])
        return options.pop() if len(options) == 1 else frozenset(options)

    class Scope(ast.NodeVisitor):
        def __init__(self, names, deferred, locals_=frozenset()):
            self.locals = locals_
            self.names = names
            self.deferred = deferred
            self.class_outer = None
            self.super_base = None
            self.first_parameter = None
            self.invalidated = set()
            self.private = set()
            self.results = {}
            self.replaying = False
            self.previewing = False
            self.returned = []
            self.exits = []
            self.external = set()
            # 名字只在所属的词法帧中唯一。分支沿用帧身份，调用创建新帧。
            self.module = self
            self.caller = None
            self.owners = dict.fromkeys(locals_, self)
            self.cells = {}
            self.changed = {}

        def fork(self):
            child = Scope(self.names.copy(), self.deferred, self.locals)
            child.class_outer = self.class_outer
            child.super_base = self.super_base
            child.first_parameter = self.first_parameter
            child.private = self.private.copy()
            child.replaying = self.replaying
            child.previewing = self.previewing
            child.returned = self.returned
            child.exits = self.exits
            child.external = self.external
            child.module = self.module
            child.caller = self.caller
            child.owners = self.owners
            child.cells = self.cells.copy()
            return child

        def read_cell(self, slot):
            owner, name = slot
            return self.cells.get(slot, owner.names.get(name, 'unknown'))

        def write_cell(self, slot, value):
            owner, name = slot
            self.cells[slot] = self.changed[slot] = value
            if name not in self.private and self.owners.get(name, self.module) is owner:
                self.names[name] = value

        def collect(self, branches, *, optional=False):
            # 汇合可能执行的写入。未写入的出口仍保留原来的可调用对象。
            for slot in set().union(*(child.changed for child in branches)):
                previous = self.read_cell(slot)
                values = [child.changed.get(slot, previous) for child in branches]
                if optional:
                    values.append(previous)
                self.write_cell(slot, merge(values))

        def invalidate(self, names):
            # 调用写回的是词法所有者。类属性和迭代变量只遮蔽当前读取。
            self.invalidated.update(names)
            for key in names - self.private:
                self.names.pop(key, None)

        def free(self):
            if self.class_outer is None:
                return self
            scope = self.class_outer.fork()
            scope.invalidate(self.invalidated)
            scope.collect([self])
            return scope

        def kind(self, expr):
            if isinstance(expr, ast.Constant) and type(expr.value) in (bool, int):
                return ('truth', bool(expr.value))
            if isinstance(expr, (ast.List, ast.Tuple, ast.Dict, ast.Subscript, ast.GeneratorExp, ast.Lambda, ast.NamedExpr, ast.IfExp, ast.BoolOp, ast.Call)):
                return self.results.get(expr, 'unknown')
            if isinstance(expr, ast.Name):
                return self.names.get(expr.id, 'unknown')
            if isinstance(expr, ast.Attribute):
                owner = self.kind(expr.value)
                # 先在各分支上完成描述符绑定。调用阶段只求值一次实参，
                # 再由 apply_effects 从同一入口分别计算各绑定的返回和写回。
                if isinstance(owner, frozenset):
                    return merge(self.attribute(option, expr.attr) for option in owner)
                return self.attribute(owner, expr.attr)
            return 'unknown'

        def attribute(self, owner, attr):
            if owner == 'builtins' and attr == 'object':
                return builtin_object
            if owner == 'builtins' and attr in descriptors:
                return attr
            if isinstance(owner, tuple) and owner[0] in ('class', 'instance'):
                member = member_value(owner[1], attr)
                receiver = owner[2] if len(owner) == 3 else owner
                if isinstance(member, tuple) and member[0] == 'staticmethod':
                    # 仅从已解析的静态描述符登记声明，普通函数仍按原规则调用。
                    static_methods.add(member[1].node)
                    return member[1]
                if isinstance(member, tuple) and member[0] == 'classmethod':
                    classes = merge(('class', v[1]) for v in (
                        receiver if isinstance(receiver, frozenset) else (receiver,))
                        if isinstance(v, tuple) and v[0] in ('class', 'instance'))
                    return ('bound', member[1], classes) if classes else 'unknown'
                if isinstance(member, Function) and owner[0] == 'instance':
                    return ('bound', member, receiver)
                return member
            return 'unknown'

        def positional_values(self, items, *, choices=False):
            values = []
            for item in items:
                if isinstance(item, ast.Starred):
                    self.visit(item.value)
                    value = self.kind(item.value)
                    if isinstance(value, tuple) and value[0] == 'items':
                        values.extend(value[1])
                    elif choices and isinstance(value, frozenset) and all(
                            isinstance(v, tuple) and v[0] == 'items' for v in value):
                        values.append(('pos_choices', tuple(v[1] for v in value)))
                    else:
                        self.may_consume(value)
                        values.append(spread)
                else:
                    self.visit(item)
                    values.append(self.kind(item))
            return values

        def visit_List(self, node):
            if isinstance(node.ctx, ast.Load):
                items = tuple(self.positional_values(node.elts))
                immutable = isinstance(node, ast.Tuple) and not any(isinstance(x, ast.Starred) for x in node.elts)
                self.results[node] = ('items', items, immutable)
            else:
                self.generic_visit(node)

        visit_Tuple = visit_List

        def keywords(self, expr, *, choices=False):
            self.visit(expr)
            value = self.kind(expr)
            if isinstance(value, tuple) and value[0] == 'options':
                return dict(value[1])
            if choices and isinstance(value, frozenset) and all(
                    isinstance(v, tuple) and v[0] == 'options' for v in value):
                return {spread: ('kw_choices', tuple(v[1] for v in value))}
            return {spread: ambiguous}

        @staticmethod
        def literal_key(expr):
            if isinstance(expr, ast.Constant):
                return expr.value
            if (isinstance(expr, ast.UnaryOp) and isinstance(expr.op, (ast.USub, ast.UAdd))
                    and isinstance(expr.operand, ast.Constant) and type(expr.operand.value) in (int, float)):
                return -expr.operand.value if isinstance(expr.op, ast.USub) else expr.operand.value
            return spread

        def visit_Dict(self, node):
            values = {}
            literal = {}
            for key, expr in zip(node.keys, node.values):
                if key is None:
                    segment = self.keywords(expr)
                else:
                    self.visit(key)
                    self.visit(expr)
                    literal[self.literal_key(key)] = self.kind(expr)
                    kind, name = mapping_key_kind(key)
                    if kind == 'entry':
                        segment = {name: self.kind(expr)}
                    elif kind == 'non_string':
                        segment = {_NON_STRING: self.kind(expr)}
                    else:
                        segment = {spread: ambiguous}
                _overlay_mapping(values, segment, spread, lambda v: merge([v, ambiguous]))
            self.results[node] = ('options', tuple(values.items()))
            if None not in node.keys and spread not in literal:
                self.results[node, 'literal'] = literal

        def forget_container(self, expr):
            value = self.kind(expr)
            if isinstance(value, tuple) and value[0] in ('items', 'options'):
                for name, current in list(self.names.items()):
                    if current is value:
                        self.write_cell((self.owners.get(name, self.module), name), 'unknown')

        def visit_Subscript(self, node):
            self.visit(node.value)
            value = self.kind(node.value)
            self.visit(node.slice)
            if not isinstance(node.ctx, ast.Load):
                self.forget_container(node.value)
                return
            key = self.literal_key(node.slice)
            if isinstance(node.value, ast.Dict):
                self.results[node] = self.results.get((node.value, 'literal'), {}).get(key, 'unknown')
            elif (type(key) is int and isinstance(value, tuple) and value[0] == 'items'
                  and ((len(value) == 3 and value[2]) or
                       (isinstance(node.value, ast.List) and not any(
                           isinstance(x, ast.Starred) for x in node.value.elts)))
                  and -len(value[1]) <= key < len(value[1])):
                self.results[node] = value[1][key]

        def visit_Call(self, node):
            self.visit(node.func)
            if not self.replaying and isinstance(node.func, ast.Attribute):
                owner = self.kind(node.func.value)
                options = owner if isinstance(owner, frozenset) else (owner,)
                modes = {v[0] if isinstance(v, tuple) and v[0] in ('class', 'instance')
                         else 'unknown' for v in options}
                mode = next(iter(modes)) if len(modes) == 1 else 'unknown'
                if not emitting:
                    observe(node.func.attr, options, mode)
                if not discovering:
                    result[node] = mode
                    if targets is not None and mode != 'unknown':
                        resolved = {lookup(v[1], node.func.attr) for v in options}
                        if None not in resolved:
                            targets[node] = sorted(f"{fn.lineno}:{fn.col_offset}" for fn in resolved)
            callee = self.kind(node.func)
            if not self.previewing and isinstance(node.func, ast.Name):
                observe_alias(node, callee, self)
            # Python 先求值位置序列，再求值关键字序列。同步保存值，避免
            # 后续赋值表达式改变已求值的前项，也不二次访问展开元素。
            args = self.positional_values(node.args, choices=len(node.args) == 1 and not node.keywords)
            named = {}
            duplicate = False
            for kw in node.keywords:
                if kw.arg is None:
                    segment = self.keywords(kw.value, choices=len(node.keywords) == 1)
                else:
                    self.visit(kw.value)
                    segment = {kw.arg: self.kind(kw.value)}
                duplicate |= any(k is not spread and k in named for k in segment)
                named.update(segment)
            if isinstance(node.func, ast.Attribute):
                # 容器方法可能原地修改内容，此后不再沿用原始字面量。
                self.forget_container(node.func.value)
            if duplicate:
                self.results[node] = 'unknown'
                return
            if (callee is builtin_super and self.super_base is not None
                    and isinstance(node.func, ast.Name) and node.func.id == 'super'
                    and not node.args and not node.keywords):
                receiver = self.names.get(self.first_parameter)
                self.results[node] = ('instance', self.super_base, receiver) if receiver else 'unknown'
            elif callee is builtin_super and len(args) == 2 and not node.keywords:
                base = after_anchor(*args)
                self.results[node] = ('instance', base, args[1]) if base else 'unknown'
            else:
                self.results[node] = self.call_variants(callee, args, named)

        def call_variants(self, callee, args, named):
            # 一个展开项的可枚举分支保留整包关联，避免把缺省和显式值
            # 混成一个必传值。多个不确定展开仍走保守路径，不做笛卡尔积。
            variants = []
            if len(args) == 1 and isinstance(args[0], tuple) and args[0][0] == 'pos_choices':
                variants = [(items, named) for items in args[0][1]]
            elif isinstance(named.get(spread), tuple):
                variants = [(args, dict(items)) for items in named[spread][1]]
            if not variants:
                return self.apply_effects(callee, args, named)
            branches = [self.fork() for _ in variants]
            outcomes = [scope.apply_effects(callee, items, options)
                        for scope, (items, options) in zip(branches, variants)]
            for scope in branches:
                self.invalidate(scope.invalidated)
            self.collect(branches)
            return merge(outcomes)

        def arguments(self, callee, args, named):
            # 只用确定的前缀和具名项覆盖默认值。未知长度之后的项可能
            # 位移，关键字展开不能覆盖仅限位置或已显式提供的形参。
            sig = callee.node.args
            signature = [(p.arg.arg, p.kind) for p in declarations(sig)]
            if spread not in args and spread not in (named or {}):
                return _match(signature, args, named, callee.defaults)
            params = sig.posonlyargs + sig.args
            prefix = args.index(spread) if spread in args else len(args)
            options = dict(named or {})
            unknown_keys = options.pop(spread, None) is not None
            if _unpack_conflict(signature, callee.defaults, len(args) - args.count(spread),
                                prefix < len(args), options, unknown_keys):
                return None
            bound = {}
            for i, param in enumerate(params + sig.kwonlyargs):
                name = param.arg
                keyword = i >= len(sig.posonlyargs)
                if i < len(params) and i < prefix:
                    bound[name] = args[i]
                elif keyword and name in options:
                    bound[name] = options.pop(name)
                elif (i < len(params) and prefix < len(args)) or (keyword and unknown_keys):
                    # 即使原名后来被重绑，缺省路径仍须考虑定义时捕获的回调。
                    bound[name] = (merge([ambiguous, callee.defaults[name]])
                                   if name in callee.defaults else ambiguous)
                elif name in callee.defaults:
                    bound[name] = callee.defaults[name]
                else:
                    return None
            if sig.vararg:
                bound[sig.vararg.arg] = ('items', tuple(args[min(prefix, len(params)):]))
            if sig.kwarg:
                if unknown_keys:
                    options[spread] = ambiguous
                bound[sig.kwarg.arg] = ('options', tuple(options.items()))
            return bound

        def visit_Return(self, node):
            if node.value is not None:
                self.visit(node.value)
            self.returned.append(self.kind(node.value))
            self.exits.append(self.cells.copy())

        def may_consume(self, value):
            for candidate in value if isinstance(value, frozenset) else (value,):
                if isinstance(candidate, Pending):
                    pending = self.fork()
                    pending.replaying = True
                    candidate.replay(pending)
                    self.invalidate(pending.invalidated)
                    self.collect([pending], optional=True)

        def apply_effects(self, callee, args=(), named=None, *, consuming=False):
            nonlocal cycles, uncertain_calls
            if named and any(k is not spread and not isinstance(k, str) for k in named):
                return 'unknown'
            if callee is ambiguous:
                # 调用者可把本地闭包交给模块函数。仅追溯可见回调的实际
                # 外写槽位，既不按调用点同名变量猜所有者，也不缓存这种结果。
                uncertain_calls += 1
                scope = self
                while scope:
                    for value in list(scope.names.values()):
                        if not isinstance(value, Function):
                            continue
                        writes = effects[value.node]
                        for name in writes.globals & writes.counts.keys():
                            self.write_cell((self.module, name), 'unknown')
                        for name in writes.nonlocals & writes.counts.keys():
                            if name in value.closure:
                                self.write_cell((value.closure[name], name), 'unknown')
                    scope = scope.caller
                return 'unknown'
            if callee == 'identity' and len(args) == 1 and not named:
                return args[0]
            if callee in descriptors and len(args) == 1:
                return (callee, args[0])
            if isinstance(callee, frozenset):
                # 互斥出口可以给同一个名字留下多个调用目标。
                outcomes, changed, branches = set(), set(), []
                for possible in callee:
                    child = self.fork()
                    branches.append(child)
                    outcomes.add(child.apply_effects(possible, args, named))
                    changed.update(child.invalidated)
                self.invalidate(changed)
                self.collect(branches)
                return merge(outcomes)
            if isinstance(callee, tuple):
                if callee[0] == 'class':
                    return ('instance', callee[1])
                if callee[0] == 'bound':
                    args = [callee[2], *args]
                    callee = callee[1]
            if not isinstance(callee, Function):
                for arg in (*args, *(named or {}).values()):
                    self.may_consume(arg)
                return 'unknown'
            if callee.node in active:
                cycles += 1
                return 'unknown'
            node = callee.node
            writes = effects[node]
            if not consuming and (writes.generator or isinstance(node, ast.AsyncFunctionDef)):
                return Pending(lambda scope: scope.apply_effects(callee, args, named, consuming=True))
            bound = self.arguments(callee, args, named)
            if bound is None:
                return 'unknown'
            local = set(writes.counts) - writes.globals - writes.nonlocals
            local.update(bound)
            # 全局名从模块读取，嵌套函数只继承定义处可见的词法槽位。
            owners = {k: owner for k, owner in callee.closure.items() if k not in writes.globals}
            env = self.module.names.copy()
            for (owner, name), value in self.cells.items():
                if owner is self.module:
                    env[name] = value
            for name, owner in owners.items():
                env[name] = self.read_cell((owner, name))
            for key in local:
                env.pop(key, None)
            env.update(bound)
            # 仅在本次模块分析内复用。env 已合入定义时默认值、闭包、
            # 隐式接收者及显式参数。闭包对象按创建身份区分。
            # 形参可遮住当前调用的全局读取，却不遮住其调用的模块函数。
            # 摘要中的写回也必须指向同一个模块帧。
            hidden = frozenset((name, self.module.names[name]) for name in local | owners.keys()
                               if name in self.module.names)
            key = (callee, self.module, hidden, frozenset(env.items()), frozenset(self.cells.items()))
            if key in summaries:
                value, changed, updates = summaries[key]
                self.invalidate(changed)
                for slot, new in updates.items():
                    self.write_cell(slot, new)
                return value
            before, prior_unknown = cycles, uncertain_calls
            frame = Scope(env, [], local)
            frame.replaying = True
            frame.previewing = self.previewing
            frame.caller = self
            frame.module = self.module
            frame.owners = {**owners, **frame.owners}
            frame.cells = self.cells.copy()
            frame.external = writes.globals | writes.nonlocals
            active.add(node)
            try:
                if frame.body(node.body):
                    frame.returned.append('unknown')
                    frame.exits.append(frame.cells)
                changed = frame.invalidated
                self.invalidate(changed)
                # 显式返回和自然结束均为正常出口。缺写的出口保留调用前值。
                # 仅传播外部槽位及闭包可能捕获的局部槽位。
                updates = {}
                for slot in set().union(*frame.exits):
                    old = self.read_cell(slot)
                    new = merge(exit_.get(slot, old) for exit_ in frame.exits)
                    if new != old:
                        if cycles != before:
                            new = 'unknown'
                        self.write_cell(slot, new)
                        updates[slot] = new
                value = merge(frame.returned) if frame.returned else 'unknown'
                # 遇递归截断时结果依赖活动栈。返回新函数时不能折叠闭包实例。
                if (not self.previewing and cycles == before and prior_unknown == uncertain_calls and reusable(value)
                        and all(owner is not frame and (reusable(new) or
                            # 写回只记录已有类声明及类别，不缓存新实例或其成员。
                            isinstance(new, tuple) and new[0] in ('class', 'instance')
                            and ('class', new[1]) in env.values())
                                for (owner, _), new in updates.items())):
                    summaries[key] = value, changed, updates
                return value
            finally:
                active.remove(node)

        def visit_ListComp(self, node):
            first = node.generators[0]
            self.visit(first.iter)
            free = self.free()
            kinds = self.iter_kinds(first.iter)
            if isinstance(first.iter, (ast.List, ast.Tuple, ast.Set)) and not first.iter.elts:
                return
            if isinstance(node, ast.GeneratorExp):
                # 首个可迭代对象已经求值，其余自由变量要等外围写入收集完毕。
                self.deferred.append((node, free.names.copy(), kinds))
                self.results[node] = Pending(lambda scope: scope.comprehension(node, kinds.copy()))
                return
            else:
                local = free.fork()
                local.comprehension(node, kinds)
                self.invalidate(local.invalidated)
                certain = (len(node.generators) == 1 and not first.ifs and not first.is_async
                           and isinstance(first.iter, (ast.List, ast.Tuple, ast.Set))
                           and any(not isinstance(item, ast.Starred) for item in first.iter.elts))
                self.collect([local], optional=not certain)
            self.invalidate(set(_Writes([node]).counts))

        def visit_Set(self, node):
            # 和列表、元组一样保存每项求值当时的身份，不把集合当有序位置参数。
            self.results[node] = ('set', tuple(self.positional_values(node.elts)))

        def iter_kinds(self, expr):
            if not isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                return set()
            if any(isinstance(item, ast.Starred) for item in expr.elts):
                return set()
            return set(self.results[expr][1])

        def bind_iteration(self, target, kinds):
            # 只在循环体帧中合并可能到达同一调用点的声明，不把它当作循环终值。
            if not isinstance(target, ast.Name) or not kinds:
                return False
            value = merge(kinds)
            if len(kinds) > 1:
                options = value if isinstance(value, frozenset) else (value,)
                if not all(isinstance(v, Function) or
                           (isinstance(v, tuple) and v[0] == 'bound' and isinstance(v[1], Function))
                           for v in options):
                    return False
            self.names[target.id] = value
            return True

        def backedge(self, expressions, *, iteration=None, loop_target=None):
            # 下一轮可见前一轮任一调用的写回。只撤销可能变化的名字，
            # 每轮目标和显式赋值随后仍按执行顺序建立自己的身份。
            writes = _Writes(expressions)
            preview = self.fork()
            # 预演仅用于传播可能的写回。隔离延迟任务，禁止把推测入口
            # 或其嵌套调用写入正式回放记录和摘要缓存。
            preview.previewing = preview.replaying = True
            preview.deferred = []
            preview.exits, preview.returned = [], []
            if loop_target is not None:
                target, kinds = loop_target
                if not preview.bind_iteration(target, kinds):
                    preview.names.pop(target.id, None)
            if iteration is None:
                preview.body(expressions)
            else:
                preview.iteration_body(*iteration)
            self.invalidate(preview.invalidated | set(writes.counts))
            self.collect([preview], optional=True)

        def comprehension(self, node, kinds):
            # 第一项迭代对象在外层已求值，不属于重复执行的部分。
            names = set(_Writes([gen.target for gen in node.generators]).counts)
            self.private.update(names)
            self.owners = {**self.owners, **dict.fromkeys(names, self)}
            for name in names:
                self.names.pop(name, None)
            repeated = [*node.generators[0].ifs, *node.generators[1:]]
            repeated.extend([node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt])
            self.backedge(repeated, iteration=(node, kinds))
            self.iteration_body(node, kinds)

        def iteration_body(self, node, kinds):
            for gen in node.generators:
                if gen is not node.generators[0]:
                    self.visit(gen.iter)
                    kinds = self.iter_kinds(gen.iter)
                if gen.is_async or not self.bind_iteration(gen.target, kinds):
                    self.visit(gen.target)
                for cond in gen.ifs:
                    self.visit(cond)
            if isinstance(node, ast.DictComp):
                self.visit(node.key)
                self.visit(node.value)
            else:
                self.visit(node.elt)

        visit_SetComp = visit_DictComp = visit_GeneratorExp = visit_ListComp

        def decorators(self, node):
            # 表达式按书写顺序求值。显式调用只在这里访问一次，
            # 定义完成后应用的是该表达式返回的对象。
            values = []
            for expr in node.decorator_list:
                self.visit(expr)
                values.append(self.kind(expr))
            return values

        def apply_decorators(self, values, identity):
            for value in reversed(values):
                identity = self.apply_effects(value, [identity])
            return identity

        def visit_ClassDef(self, node):
            # 类体立即执行。方法的自由变量由外围函数或模块提供，跳过类属性。
            values = self.decorators(node)
            for expr in (*node.bases, *node.keywords):
                self.visit(expr)
            base = self.kind(node.bases[0]) if len(node.bases) == 1 else None
            child = self.free().fork()
            child.class_outer = self.free()
            child.private = set()
            # 显式 global/nonlocal 赋值不在类命名空间落地。类体中的自由读取
            # 和类定义后的外围读取都不能沿用旧身份，模块写入不覆盖函数局部。
            writes = _Writes(node.body)
            exported = (writes.globals - self.locals) | writes.nonlocals
            child.invalidated.update(exported.intersection(writes.counts))
            child.body(node.body)
            self.invalidate(child.invalidated)
            self.collect([child])
            members[node] = {k: child.names[k] for k in writes.counts if k in child.names}
            if not values and not node.keywords and (not node.bases or base is builtin_object or
                    (isinstance(base, tuple) and base[0] == 'class')):
                parents[node] = base[1] if isinstance(base, tuple) else None
                children.setdefault(parents[node], set()).add(node)
                # 方法体能在实例上安装替代属性，不能据类字典将其定为唯一实现。
                for method in node.body:
                    if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    params = method.args.posonlyargs + method.args.args
                    if params:
                        for ref in ast.walk(method):
                            if (isinstance(ref, ast.Attribute) and not isinstance(ref.ctx, ast.Load)
                                    and isinstance(ref.value, ast.Name) and ref.value.id == params[0].arg):
                                replaced.add((node, ref.attr))
                    if not method.decorator_list and params:
                        instance_methods[method] = node
                        if parents[node] is not None:
                            super_bases[method] = parents[node]
            self.bind(node.name, self.apply_decorators(values, ('class', node)))

        def visit_FunctionDef(self, node):
            values = self.decorators(node)
            if not self.replaying and methods is not None and values:
                wrappers = [value for value in values if value != 'identity'
                            and not (isinstance(value, Function) and identity_function(value.node))]
                kind = wrappers[0] if len(wrappers) == 1 else None
                methods[node] = ('instance' if not wrappers else
                                 kind if kind in descriptors else 'unknown')
            defaults = self.defaults(node.args)
            if node not in effects:
                effects[node] = _Writes(node.body)
            if self.class_outer is not None:
                class_methods.add(node)
            value = Function(node, defaults, self.owners)
            self.bind(node.name, self.apply_decorators(values, value))
            self.deferred.append(node)

        visit_AsyncFunctionDef = visit_FunctionDef

        def defaults(self, args):
            values = {}
            for param in declarations(args):
                if param.default is not None:
                    self.visit(param.default)
                    values[param.arg.arg] = self.kind(param.default)
            return values

        def visit_Lambda(self, node):
            self.defaults(node.args)
            if identity_function(node):
                self.results[node] = 'identity'
            self.deferred.append(node)

        def bind(self, name, value):
            slot = self.owners.get(name, self.module), name
            if name in self.external:
                self.write_cell(slot, value)
            elif name not in self.private:
                if slot in self.cells or slot[0] is not self:
                    # 分支内赋值要在汇合之前就能被其他词法帧读取。
                    self.write_cell(slot, value)
                elif name in self.locals and name in self.names:
                    # 本地重新赋值也可能改变传给模块函数的回调捕获值。
                    self.cells[slot] = value
            self.names[name] = value

        def bind_name(self, target, value):
            if self.class_outer is not None:
                self.private.add(target.id)
            self.bind(target.id, value)

        def visit_Assign(self, node):
            if node.value is None:
                return
            self.visit(node.value)
            value = self.kind(node.value)
            if isinstance(node, ast.NamedExpr):
                self.results[node] = value
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    self.bind_name(target, value)
                elif (isinstance(target, (ast.Tuple, ast.List))
                      and isinstance(node.value, (ast.Tuple, ast.List))
                      and len(target.elts) == len(node.value.elts)
                      and all(isinstance(name, ast.Name) for name in target.elts)
                      and not any(isinstance(item, ast.Starred) for item in node.value.elts)
                      and isinstance(value, tuple) and value[0] == 'items'):
                    # 右侧已全部求值，交换和重复目标都按左侧顺序写入。
                    for name, item in zip(target.elts, value[1]):
                        self.bind_name(name, item)
                else:
                    self.visit(target)

        visit_AnnAssign = visit_NamedExpr = visit_Assign

        def visit_Name(self, node):
            if not isinstance(node.ctx, ast.Load):
                if node.id in self.external:
                    self.write_cell((self.owners.get(node.id, self.module), node.id), 'unknown')
                self.names.pop(node.id, None)

        def visit_Import(self, node):
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                self.bind(name, 'builtins' if alias.name == 'builtins' else 'unknown')

        def visit_ImportFrom(self, node):
            for alias in node.names:
                if alias.name == '*':
                    self.names.clear()
                else:
                    known = not node.level and node.module == 'builtins' and alias.name in descriptors
                    self.bind(alias.asname or alias.name, alias.name if known else 'unknown')

        def visit_Attribute(self, node):
            if (not isinstance(node.ctx, ast.Load) and self.kind(node.value) == 'builtins'
                    and node.attr in descriptors):
                for name, kind in list(self.names.items()):
                    if kind == 'builtins' or name == node.attr:
                        self.names.pop(name)
            self.generic_visit(node)
            if not isinstance(node.ctx, ast.Load):
                receiver = self.kind(node.value)
                for v in receiver if isinstance(receiver, frozenset) else (receiver,):
                    if isinstance(v, tuple) and v[0] in ('class', 'instance'):
                        replaced.add((v[1], node.attr))

        def visit_IfExp(self, node):
            self.visit(node.test)
            test = self.kind(node.test)
            if isinstance(test, tuple) and test[0] == 'truth':
                expr = node.body if test[1] else node.orelse
                self.visit(expr)
                self.results[node] = self.kind(expr)
                return
            values, changed, branches = [], set(), []
            for expr in (node.body, node.orelse):
                child = self.fork()
                child.visit(expr)
                branches.append(child)
                values.append(child.kind(expr))
                changed.update(child.invalidated | set(_Writes([expr]).counts))
            self.invalidate(changed)
            self.collect(branches)
            self.results[node] = merge(values)

        def visit_BoolOp(self, node):
            continuing = isinstance(node.op, ast.And)
            values = []
            current = self
            for expr in node.values:
                current.visit(expr)
                value = current.kind(expr)
                if expr is node.values[-1]:
                    values.append(value)
                elif isinstance(value, tuple) and value[0] == 'truth':
                    if value[1] != continuing:
                        values.append(value)
                        break
                else:
                    values.append(value)
                    if current is self:
                        current = self.fork()
            if current is not self:
                self.invalidate(current.invalidated | set(_Writes(node.values[1:]).counts))
                self.collect([current], optional=True)
            self.results[node] = merge(values)

        def branch(self, stmt):
            self.visit(stmt.test)
            test = self.kind(stmt.test)
            if isinstance(test, tuple) and test[0] == 'truth':
                return self.body(stmt.body if test[1] else stmt.orelse)
            exits, branches = [], []
            for arm in (stmt.body, stmt.orelse):
                child = self.fork()
                if child.body(arm):
                    branches.append(child)
                    exits.append(child.names)
                self.invalidated.update(child.invalidated)
            self.collect(branches)
            if not exits:
                return False
            self.names = {}
            for key in set().union(*exits):
                self.names[key] = merge(branch.get(key, 'unknown') for branch in exits)
            return True

        def body(self, statements):
            for stmt in statements:
                if isinstance(stmt, ast.If):
                    if not self.branch(stmt):
                        return False
                elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While, ast.Try, ast.TryStar,
                                       ast.Match, ast.With, ast.AsyncWith)):
                    # 不求循环不动点或异常发生位置。各段只继承未被改写的名字，
                    # 并独立保留段内的直接赋值，不传播到其他出口。
                    if isinstance(stmt, (ast.For, ast.AsyncFor)):
                        self.visit(stmt.iter)
                        self.may_consume(self.kind(stmt.iter))
                        if isinstance(stmt.iter, (ast.List, ast.Tuple, ast.Set)) and not stmt.iter.elts:
                            if not self.body(stmt.orelse):
                                return False
                            continue
                        kinds = self.iter_kinds(stmt.iter)
                        binding = ((stmt.target, kinds) if isinstance(stmt, ast.For)
                                   and isinstance(stmt.target, ast.Name) else None)
                        self.backedge(stmt.body, loop_target=binding)
                    elif isinstance(stmt, ast.While):
                        if self.kind(stmt.test) == ('truth', False):
                            if not self.body(stmt.orelse):
                                return False
                            continue
                        self.backedge([stmt.test, *stmt.body])
                        self.visit(stmt.test)
                    elif isinstance(stmt, ast.Match):
                        self.visit(stmt.subject)
                        subject = self.kind(stmt.subject)
                        case = stmt.cases[0]
                        if (len(stmt.cases) == 1 and case.guard is None
                                and isinstance(case.pattern, ast.MatchSequence)
                                and len(case.pattern.patterns) == 2
                                and all(isinstance(x, ast.MatchAs) and x.pattern is None
                                        for x in case.pattern.patterns)
                                and isinstance(stmt.subject, (ast.Tuple, ast.List))
                                and not any(isinstance(x, ast.Starred) for x in stmt.subject.elts)
                                and len(stmt.subject.elts) == 2):
                            for capture, item in zip(case.pattern.patterns, subject[1]):
                                if capture.name:
                                    self.bind(capture.name, item)
                            if not self.body(case.body):
                                return False
                            continue
                    elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                        for item in stmt.items:
                            self.visit(item.context_expr)
                    for name in _Writes([stmt]).counts:
                        self.names.pop(name, None)
                    if isinstance(stmt, ast.Match):
                        arms = [case.body for case in stmt.cases]
                    elif isinstance(stmt, (ast.Try, ast.TryStar)):
                        arms = [stmt.body, *(h.body for h in stmt.handlers), stmt.orelse, stmt.finalbody]
                    else:
                        arms = [stmt.body, getattr(stmt, 'orelse', [])]
                    for arm in arms:
                        if arm:
                            child = self.fork()
                            if isinstance(stmt, ast.For) and arm is stmt.body:
                                child.bind_iteration(stmt.target, kinds)
                            child.body(arm)
                            self.invalidate(child.invalidated)
                            self.collect([child], optional=True)
                else:
                    self.visit(stmt)
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                        return False
            return True

    def analyze(node, outer, module_frame=None, enclosing=None, entry=None):
        statements = [node.body] if isinstance(node, ast.Lambda) else node.body
        assignments = _Writes(statements)
        writes = assignments.counts
        if isinstance(node, ast.Module):
            module_writes.update(writes)
        else:
            writes.update(p.arg.arg for p in declarations(node.args))
        locals_ = set() if isinstance(node, ast.Module) else set(writes) - assignments.globals - assignments.nonlocals
        scope = Scope({k: v for k, v in outer.items() if k not in locals_}, [], locals_)
        if module_frame is not None:
            scope.module = module_frame
            # 延迟分析只从稳定快照取值，但未决的闭包名字仍属于外层函数。
            scope.owners.update({name: owner for name, owner in enclosing.items()
                                 if name not in locals_ and name not in assignments.globals})
        scope.super_base = super_bases.get(node)
        if node in instance_methods:
            options = ({entry} if entry else ()) if discovering else entering(node)
            if options:
                first = (node.args.posonlyargs + node.args.args)[0]
                scope.first_parameter = first.arg
                scope.names[first.arg] = merge(('instance', cls) for cls in options)
        scope.body(statements)
        # 函数调用可能晚于定义，不能把定义时看到的可重绑名字固定下来。
        if scope.deferred:
            stable = {k: v for k, v in scope.names.items() if writes[k] <= 1 and v != 'unknown'}
            if module_frame is None:
                # 模块完成后的外部入口读取最终函数值，初始化期间的调用仍优先采用实际帧。
                stable.update((k, v) for k, v in scope.names.items() if isinstance(v, Function))
                # 延迟函数共享同一份稳定模块环境，写入只进入各自的槽位覆盖表。
                module_frame = Scope(stable, [])
            # 先收集外部入口，再分析实例方法中的首参读取。
            for function in scope.deferred:
                if not isinstance(function, tuple) and function in instance_methods:
                    if function not in contexts:
                        by_name.setdefault(function.name, []).append(function)
                        final_methods.append(function)
                    contexts[function] = (stable, module_frame, scope.owners)
                    if function.name in uncertain:
                        enter(function, None)
                elif isinstance(function, tuple):
                    gen, captured, kinds = function
                    visible = {k: v for k, v in captured.items() if stable.get(k) == v}
                    delayed = Scope(visible, scope.deferred, locals_)
                    delayed.module = module_frame
                    delayed.owners = scope.owners.copy()
                    delayed.comprehension(gen, kinds)
                else:
                    analyze(function, stable, module_frame, scope.owners)

    analyze(module, {**{name: name for name in descriptors}, 'super': builtin_super, 'object': builtin_object})
    # 只从真实入口扩展工作队列。每次从词法快照创建独立帧，不回写调用者。
    discovering = True
    while pending:
        method, cls = pending.popleft()
        if method in contexts:
            analyze(method, *contexts[method], entry=cls)
    discovering = False
    emitting = True
    # 无入口的保守候选仅用于本方法的最终读数，不向其他方法传播。
    while final_methods:
        method = final_methods.popleft()
        analyze(method, *contexts[method])
    for call, (facts, shadowed) in {**alias_calls, **replay_calls}.items():
        if None in facts:
            if shadowed or any(fact is not None for fact in facts):
                # 已遮蔽或混入动态来源，均不可按名字回填。
                result[call] = 'unknown'
                if targets is not None:
                    targets[call] = []
            continue
        if not facts:
            continue
        by_origin = {}
        for fn, mode in facts:
            by_origin.setdefault(f"{fn.lineno}:{fn.col_offset}", set()).add(mode)
        modes = {mode for _, mode in facts}
        result[call] = modes.pop() if len(modes) == 1 else 'bound'
        if targets is not None:
            targets[call] = sorted(by_origin)
        if bindings is not None and result[call] == 'bound':
            bindings[call] = {key: sorted(by_origin[key]) for key in sorted(by_origin)}
    return result


def _implicit_receiver(graph, call, parameter_id):
    """普通方法经类访问时不绑定实例，类方法始终绑定类。"""
    if call['type'] != 'method_call':
        return False
    for edge in graph.vs[parameter_id].in_edges():
        if edge['label'] != 'own':
            continue
        declaration = graph.vs[edge.source].attributes()
        modes = call.attributes().get('callable_bindings')
        if modes:
            choices = json.loads(modes).get(declaration.get('syntax_origin'), [])
            if len(choices) != 1:
                return None
            return choices[0] in ('instance', 'class')
        method = declaration.get('method_kind')
        if method == 'instance':
            kind = call.attributes().get('receiver_kind')
            return {'class': False, 'instance': True, 'bound': True}.get(kind)
        return {'classmethod': True, 'staticmethod': False}.get(method)
    return None


@dataclass(frozen=True)
class Source:
    node: int | None
    argument: int | None
    member: int | str | None
    span: tuple | None
    origin: str = 'argument'


@dataclass(frozen=True)
class Binding:
    status: str
    pairs: tuple = ()
    reason: str | None = None


_SPREAD = object()
_NON_STRING = object()


def _mapping_sources(graph, root, argument, seen=None):
    """按值边读取每一层字典。特殊键代表未知供给及已证的非字符串键。"""
    import json
    if seen is None:
        seen = set()
    if root in seen:
        raise ValueError('字典成员循环或重复归属')
    seen.add(root)
    data = graph.vs[root].attributes()
    current = data.get('raw_type') == 'Dict'
    if not current:
        # 历史图只能采用原有的直接键或必有键凭据。
        if data.get('mapping_invalid') == 'non_string_key':
            return {_NON_STRING: None}
        if data.get('mapping_count') in (None, ''):
            required = json.loads(data.get('mapping_required') or '[]')
            if not isinstance(required, list) or not all(isinstance(k, str) for k in required):
                raise ValueError
            return {_SPREAD: None, **dict.fromkeys(required)}

    count = int(data['mapping_count'])
    members = {}
    for edge in graph.vs[root].out_edges():
        attrs = edge.attributes()
        if edge['label'] != 'ast' or attrs.get('mapping_index') in (None, ''):
            continue
        index = int(attrs['mapping_index'])
        if attrs.get('role') != 'value' or index in members or not 0 <= index < count:
            raise ValueError
        members[index] = (edge.target, attrs)
    if len(members) != count:
        raise ValueError
    values = {}
    for index in range(count):
        target, attrs = members[index]
        kind = attrs.get('mapping_kind') if current else 'entry'
        span = tuple(map(int, (attrs.get('mapping_span') or '').split(',')))
        if len(span) != 4 or span[:2] >= span[2:]:
            raise ValueError
        if kind == 'entry':
            key = json.loads(attrs['mapping_key'])
            if not isinstance(key, str):
                raise ValueError
            segment = {key: Source(target, argument, key, span)}
        elif kind == 'unpack':
            if graph.vs[target].attributes().get('raw_type') != 'Dict':
                raise ValueError
            segment = _mapping_sources(graph, target, argument, seen)
        elif kind in ('spread', 'dynamic_key'):
            segment = {_SPREAD: None}
        elif kind == 'non_string':
            segment = {_NON_STRING: None}
        else:
            raise ValueError
        _overlay_mapping(values, segment, _SPREAD, lambda _: None)
    return values


def binding(graph, call_id, parameter_ids, *, receiver=None):
    """完整关系按形参顺序交付。保留每个来源，兼容投影不挤压多项展开。"""
    from core.graph.semantic_view import python_arguments, python_parameters, python_items
    call = graph.vs[call_id]
    arguments = python_arguments(graph, call_id)
    if not arguments.exact:
        return Binding('unknown', reason=arguments.reason)
    params = ()
    if parameter_ids:
        owners = [e.source for e in graph.vs[parameter_ids[0]].in_edges() if e['label'] == 'own']
        if len(owners) != 1:
            return Binding('unknown', reason='owner')
        declaration = python_parameters(graph, owners[0])
        if not declaration.exact or Counter(declaration.ids) != Counter(parameter_ids):
            return Binding('unknown', reason=declaration.reason or 'parameters')
        params, parameter_ids = declaration.items, declaration.ids
        if receiver is None:
            receiver = _implicit_receiver(graph, call, parameter_ids[0])
            if receiver is None:
                return Binding('unknown', reason='receiver')
    args = [Source(None, None, None, None, 'receiver')] if receiver else []
    named = {}
    unknown_pos = unknown_keys = False
    minimum = len(args)
    for slot in sorted(arguments.items, key=lambda a: a.arg_index):
        source = Source(slot.root_id, slot.arg_index, None, slot.span)
        if slot.kind == 'positional':
            minimum += 1
            if not unknown_pos:
                args.append(source)
            continue
        if slot.kind == 'star':
            # 嵌套星号只展开序列本身。未知项后仍累计可证下界，不猜成员位置。
            pending = [slot]
            seen = set()
            offset = 0
            while pending:
                item = pending.pop()
                if item.kind == 'star':
                    if item.root_id in seen:
                        return Binding('unknown', reason='invalid_member_owner')
                    seen.add(item.root_id)
                    seq = python_items(graph, item.root_id)
                    if not seq.exact:
                        if seq.kind in ('list', 'tuple') or seq.reason == 'invalid_container':
                            return Binding('unknown', reason=seq.reason)
                        unknown_pos = True
                    else:
                        pending.extend(reversed(seq.items))
                else:
                    minimum += 1
                    if not unknown_pos:
                        args.append(Source(item.root_id, slot.arg_index, offset, item.span))
                    offset += 1
            continue
        if slot.kind == 'keyword':
            values = {slot.keyword: source}
        else:
            try:
                values = _mapping_sources(graph, slot.root_id, slot.arg_index)
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
                return Binding('unknown', reason='mapping')
            if _NON_STRING in values:
                return Binding('invalid', reason='non_string_key')
            if _SPREAD in values:
                unknown_keys = True
                del values[_SPREAD]
        if named.keys() & values.keys():
            return Binding('invalid', reason='duplicate_keyword')
        named.update(values)

    signature = [(p.name, p.kind) for p in params]
    defaults = {p.name: Source(p.default_id, None, None, None, 'default')
                for p in params if p.default_state != 'missing'}
    if unknown_pos or unknown_keys:
        conflict = _unpack_conflict(signature, defaults, minimum, unknown_pos, named, unknown_keys)
        if conflict:
            return Binding('invalid', reason=conflict)
        # 仅保留可定位的显式前缀。兼容读者继续不为不确定调用连边。
        fixed = [vid for vid, p in zip(parameter_ids, params)
                 if p.kind in ('POSITIONAL_ONLY', 'POSITIONAL_OR_KEYWORD')]
        return Binding('unknown', tuple(zip(args, fixed)), 'position' if unknown_pos else 'keywords')
    bound = _match(signature, args, named, defaults)
    if bound is None:
        return Binding('invalid', reason='signature')
    pairs = []
    for vid, param in zip(parameter_ids, params):
        value = bound[param.name]
        if param.kind == 'VAR_POSITIONAL':
            sources = value[1]
        elif param.kind == 'VAR_KEYWORD':
            sources = [v for _, v in value[1]]
        else:
            sources = [value]
        pairs.extend((v, vid) for v in sources)
    return Binding('bound', tuple(pairs))


def bind_call(graph, call_id, parameter_ids, *, receiver=None):
    result = binding(graph, call_id, parameter_ids, receiver=receiver)
    if result.status != 'bound':
        return result.status, {}
    counts = Counter(s.argument for s, _ in result.pairs)
    return 'bound', {s.argument: vid for s, vid in result.pairs
                     if s.argument is not None and counts[s.argument] == 1}
