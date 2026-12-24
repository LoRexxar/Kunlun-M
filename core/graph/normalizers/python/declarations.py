"""Python 声明的原生提取、图上只读视图和显式实参对应关系。"""
from __future__ import annotations

import ast
from collections import Counter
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
        self.events = []
        for stmt in statements:
            self.visit(stmt)

    def visit_Call(self, node):
        self.generic_visit(node)
        self.events.append(node)

    def visit_Assign(self, node):
        self.generic_visit(node)
        self.events.append(node)

    def visit_Return(self, node):
        self.generic_visit(node)
        self.events.append(node)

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
        self.events.append(node)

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


def receiver_kinds(module: ast.Module, methods=None) -> dict[ast.Call, str]:
    """即时语句按执行顺序处理，延迟执行的函数只继承稳定的外层绑定。"""
    result = {}
    descriptors = {'staticmethod', 'classmethod'}
    effects = {}
    members = {}
    active = set()
    captures = {}

    class Scope(ast.NodeVisitor):
        def __init__(self, names, deferred, locals_=frozenset()):
            self.locals = locals_
            self.names = names
            self.deferred = deferred
            self.class_outer = None
            self.invalidated = set()
            self.private = set()
            self.results = {}

        def fork(self):
            child = Scope(self.names.copy(), self.deferred, self.locals)
            child.class_outer = self.class_outer
            child.private = self.private.copy()
            return child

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
            return scope

        def kind(self, expr):
            if isinstance(expr, ast.Name):
                return self.names.get(expr.id, 'unknown')
            if isinstance(expr, ast.Attribute):
                owner = self.kind(expr.value)
                if owner == 'builtins' and expr.attr in descriptors:
                    return expr.attr
                if isinstance(owner, tuple):
                    member = members.get(owner[1], {}).get(expr.attr)
                    if member in effects and owner[0] == 'instance':
                        return ('bound', member)
                    return member
            if isinstance(expr, ast.Call):
                return self.results.get(expr, 'unknown')
            return 'unknown'

        def visit_Call(self, node):
            self.visit(node.func)
            if isinstance(node.func, ast.Attribute):
                owner = self.kind(node.func.value)
                result[node] = (owner[0] if isinstance(owner, tuple)
                                and owner[0] in ('class', 'instance') else 'unknown')
            callee = self.kind(node.func)
            for arg in (*node.args, *node.keywords):
                self.visit(arg)
            self.call(node, callee)

        def call(self, node, callee):
            args = [self.kind(arg) for arg in node.args]
            named = {kw.arg: self.kind(kw.value) for kw in node.keywords if kw.arg}
            self.results[node] = self.apply_effects(callee, args, named)

        def replay(self, writes):
            # 只回放身份相关的语法事件，不执行源码。赋给局部名字本身不产生调用。
            returns = []
            for event in writes.events:
                if isinstance(event, ast.Call):
                    self.call(event, self.kind(event.func))
                elif isinstance(event, ast.Assign):
                    for target in event.targets:
                        if isinstance(target, ast.Name):
                            self.names[target.id] = self.kind(event.value)
                elif isinstance(event, ast.Return):
                    returns.append(self.kind(event.value))
                else:
                    value = event
                    for expr in reversed(event.decorator_list):
                        value = self.apply_effects(self.kind(expr), [value])
                    self.names[event.name] = value
            return returns

        def apply_effects(self, callee, args=(), named=None):
            if isinstance(callee, tuple):
                if callee[0] == 'class':
                    return ('instance', callee[1])
                if callee[0] == 'bound':
                    callee = callee[1]
                    args = ['unknown', *args]
            if not isinstance(callee, (ast.FunctionDef, ast.AsyncFunctionDef)) or callee in active:
                return 'unknown'
            if callee not in effects:
                effects[callee] = _Writes(callee.body)
            writes = effects[callee]
            active.add(callee)
            try:
                params = [*callee.args.posonlyargs, *callee.args.args]
                local = set(writes.counts) - writes.globals - writes.nonlocals
                local.update(a.arg for a in (*params, *callee.args.kwonlyargs))
                env = {k: v for k, v in self.free().names.items() if k not in local}
                env.update(captures.get(callee, {}))
                env.update((a.arg, v) for a, v in zip(params, args))
                env.update(named or {})
                frame = Scope(env, [], self.locals)
                returned = frame.replay(writes)
                invalid = (writes.globals - self.locals) | writes.nonlocals
                self.invalidate(invalid.intersection(writes.counts) | frame.invalidated)
                if len(returned) == 1 and isinstance(callee.body[-1], ast.Return):
                    value = returned[0]
                    if isinstance(value, ast.FunctionDef) and value in callee.body:
                        captures[value] = {k: env[k] for k in local if k in env and env[k] is not value}
                    return value
                return 'unknown'
            finally:
                active.remove(callee)

        def visit_ListComp(self, node):
            first = node.generators[0]
            self.visit(first.iter)
            free = self.free()
            kinds = self.iter_kinds(first.iter)
            if isinstance(node, ast.GeneratorExp):
                # 首个可迭代对象已经求值，其余自由变量要等外围写入收集完毕。
                self.deferred.append((node, free.names.copy(), kinds))
                # 消费时点未知。即使生成器交给其他函数，也不能在外围断言旧身份。
                pending = free.fork()
                pending.backedge([node])
                self.invalidate(pending.invalidated)
            else:
                local = free.fork()
                local.comprehension(node, kinds)
                self.invalidate(local.invalidated)
            self.invalidate(set(_Writes([node]).counts))

        def iter_kinds(self, expr):
            if isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
                return {self.kind(item) for item in expr.elts}
            return set()

        def backedge(self, expressions):
            # 下一轮可见前一轮任一调用的写回。只撤销可能变化的名字，
            # 每轮目标和显式赋值随后仍按执行顺序建立自己的身份。
            writes = _Writes(expressions)
            preview = self.fork()
            preview.replay(writes)
            self.invalidate(preview.invalidated | set(writes.counts))

        def comprehension(self, node, kinds):
            # 第一项迭代对象在外层已求值，不属于重复执行的部分。
            repeated = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            repeated.extend(node.generators[0].ifs)
            repeated.extend(node.generators[1:])
            self.backedge(repeated)
            for gen in node.generators:
                if gen is not node.generators[0]:
                    self.visit(gen.iter)
                    kinds = self.iter_kinds(gen.iter)
                self.private.update(_Writes([gen.target]).counts)
                if isinstance(gen.target, ast.Name) and len(kinds) == 1 and not gen.is_async:
                    self.names[gen.target.id] = kinds.pop()
                else:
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
            members[node] = {k: child.names[k] for k in writes.counts if k in child.names}
            self.names[node.name] = self.apply_decorators(values, ('class', node))

        def visit_FunctionDef(self, node):
            values = self.decorators(node)
            if methods is not None and values:
                kind = values[0] if len(values) == 1 else None
                methods[node] = kind if kind in descriptors else 'unknown'
            self.defaults(node.args)
            effects[node] = _Writes(node.body)
            self.names[node.name] = self.apply_decorators(values, node)
            self.deferred.append(node)

        visit_AsyncFunctionDef = visit_FunctionDef

        def defaults(self, args):
            for expr in (*args.defaults, *args.kw_defaults):
                if expr is not None:
                    self.visit(expr)

        def visit_Lambda(self, node):
            self.defaults(node.args)
            self.deferred.append(node)

        def visit_Assign(self, node):
            self.visit(node.value)
            kind = self.kind(node.value)
            for target in node.targets:
                if isinstance(target, ast.Name):
                    if self.class_outer is not None:
                        self.private.add(target.id)
                    self.names[target.id] = kind
                else:
                    self.visit(target)

        def visit_AnnAssign(self, node):
            if node.value:
                self.visit(node.value)
                if isinstance(node.target, ast.Name):
                    self.names[node.target.id] = self.kind(node.value)

        def visit_Name(self, node):
            if not isinstance(node.ctx, ast.Load):
                self.names.pop(node.id, None)

        def visit_Import(self, node):
            for alias in node.names:
                name = alias.asname or alias.name.split('.')[0]
                self.names[name] = 'builtins' if alias.name == 'builtins' else 'unknown'

        def visit_ImportFrom(self, node):
            for alias in node.names:
                if alias.name == '*':
                    self.names.clear()
                else:
                    known = not node.level and node.module == 'builtins' and alias.name in descriptors
                    self.names[alias.asname or alias.name] = alias.name if known else 'unknown'

        def visit_Attribute(self, node):
            if (not isinstance(node.ctx, ast.Load) and self.kind(node.value) == 'builtins'
                    and node.attr in descriptors):
                for name, kind in list(self.names.items()):
                    if kind == 'builtins' or name == node.attr:
                        self.names.pop(name)
            self.generic_visit(node)

        def branch(self, stmt):
            self.visit(stmt.test)
            exits = []
            for arm in (stmt.body, stmt.orelse):
                child = self.fork()
                if child.body(arm):
                    self.invalidated.update(child.invalidated)
                    exits.append(child.names)
            if not exits:
                return False
            self.names = {key: value for key, value in exits[0].items()
                          if all(other.get(key) == value for other in exits[1:])}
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
                        kinds = self.iter_kinds(stmt.iter)
                        self.backedge(stmt.body)
                    elif isinstance(stmt, ast.While):
                        self.backedge([stmt.test, *stmt.body])
                        self.visit(stmt.test)
                    elif isinstance(stmt, ast.Match):
                        self.visit(stmt.subject)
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
                            if (isinstance(stmt, ast.For) and arm is stmt.body
                                    and isinstance(stmt.target, ast.Name) and len(kinds) == 1):
                                child.names[stmt.target.id] = next(iter(kinds))
                            child.body(arm)
                            self.invalidate(child.invalidated)
                else:
                    self.visit(stmt)
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                        return False
            return True

    def analyze(node, outer):
        statements = [node.body] if isinstance(node, ast.Lambda) else node.body
        assignments = _Writes(statements)
        writes = assignments.counts
        if not isinstance(node, ast.Module):
            writes.update(p.arg.arg for p in declarations(node.args))
        locals_ = set() if isinstance(node, ast.Module) else set(writes) - assignments.globals - assignments.nonlocals
        scope = Scope({k: v for k, v in outer.items() if k not in locals_}, [], locals_)
        scope.body(statements)
        # 函数调用可能晚于定义，不能把定义时看到的可重绑名字固定下来。
        if scope.deferred:
            stable = {k: v for k, v in scope.names.items() if writes[k] <= 1 and v != 'unknown'}
            for function in scope.deferred:
                if isinstance(function, tuple):
                    gen, captured, kinds = function
                    visible = {k: v for k, v in captured.items() if stable.get(k) == v}
                    Scope(visible, scope.deferred, locals_).comprehension(gen, kinds)
                else:
                    analyze(function, stable)

    analyze(module, {name: name for name in descriptors})
    return result


def _implicit_receiver(graph, call, parameter_id):
    """普通方法经类访问时不绑定实例，类方法始终绑定类。"""
    if call['type'] != 'method_call':
        return False
    for edge in graph.vs[parameter_id].in_edges():
        if edge['label'] != 'own':
            continue
        method = graph.vs[edge.source].attributes().get('method_kind')
        if method == 'instance':
            kind = call.attributes().get('receiver_kind')
            return {'class': False, 'instance': True}.get(kind)
        return {'classmethod': True, 'staticmethod': False}.get(method)
    return None


def bind_call(graph, call_id: int, parameter_ids: list[int], *,
              receiver: bool | None = None) -> tuple[str, dict[int, int]]:
    """用实参序号代替实参值，仅返回显式传入项。接收者单独占位。"""
    from core.graph.semantic_view import python_arguments, python_parameters

    call = graph.vs[call_id]
    arguments = python_arguments(graph, call_id)
    if not arguments.exact or arguments.runtime_count is None:
        return 'unknown', {}
    params = ()
    if parameter_ids:
        owners = [e.source for e in graph.vs[parameter_ids[0]].in_edges() if e['label'] == 'own']
        if len(owners) != 1:
            return 'unknown', {}
        declaration = python_parameters(graph, owners[0])
        if not declaration.exact or Counter(declaration.ids) != Counter(parameter_ids):
            return 'unknown', {}
        params = declaration.items
        parameter_ids = declaration.ids

    if receiver is None and parameter_ids:
        receiver = _implicit_receiver(graph, call, parameter_ids[0])
        if receiver is None:
            return 'unknown', {}
    positional = [-1] if receiver else []
    keywords = {}
    for slot in arguments.items:
        index, name = slot.arg_index, slot.keyword
        if not name:
            positional.append(index)
        elif name in keywords:
            return 'invalid', {}
        else:
            keywords[name] = index

    mapping = {}
    cursor = 0
    extras = None
    for vid, param in zip(parameter_ids, params):
        kind = param.kind
        name = param.name
        if kind == 'VAR_KEYWORD':
            extras = vid
            continue
        if kind == 'VAR_POSITIONAL':
            mapping.update((i, vid) for i in positional[cursor:] if i >= 0)
            cursor = len(positional)
            continue
        if kind in ('POSITIONAL_ONLY', 'POSITIONAL_OR_KEYWORD') and cursor < len(positional):
            if kind == 'POSITIONAL_OR_KEYWORD' and name in keywords:
                return 'invalid', {}
            index = positional[cursor]
            cursor += 1
            if index >= 0:
                mapping[index] = vid
        elif kind in ('POSITIONAL_OR_KEYWORD', 'KEYWORD_ONLY') and name in keywords:
            mapping[keywords.pop(name)] = vid
        elif param.default_state == 'missing':
            return 'invalid', {}

    # 仅限位置形参不消耗同名关键字，剩余关键字只能交给 **kwargs。
    if cursor != len(positional) or (keywords and extras is None):
        return 'invalid', {}
    mapping.update((index, extras) for index in keywords.values())
    return 'bound', mapping
