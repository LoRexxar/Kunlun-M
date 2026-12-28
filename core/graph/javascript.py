"""从 JavaScript 图读取有序表达式及其求值条件。索引均为当前图的节点编号。"""
from typing import NamedTuple


def _children(g, node, role):
    edges = [e for e in g.es.select(_source=node, label="ast") if e["role"] == role]
    index = "arg_index" if role == "arg" else "index"
    return [e.target for e in sorted(edges, key=lambda e: int(e.attributes().get(index) or 0))]


class ChainStep(NamedTuple):
    node: int
    receiver: int
    key: int | None
    computed: bool
    args: tuple
    guards: tuple


def chain_steps(g, node):
    """按求值顺序返回访问和调用。guards 中每一步的接收者均须非空才求键或实参。"""
    steps = []

    def walk(i):
        attrs = g.vs[i].attributes()
        if attrs["type"] == "chain":
            inner, = _children(g, i, "expression")
            walk(inner)
            return ()  # 链外不再继承内部的短路条件
        optional = attrs.get("optional") in (True, "True")
        if attrs.get("raw_type") == "MemberExpression":
            source, = (e.source for e in g.es.select(_target=i, label="member"))
            key, = _children(g, i, "right")
        elif attrs.get("raw_type") == "CallExpression" and (optional or attrs.get("chain_call") in (True, "True")):
            source, = _children(g, i, "callee")
            key = None
        else:
            return ()
        guards = walk(source)
        if optional:
            guards += (len(steps),)
        steps.append(ChainStep(i, source, key, attrs.get("computed") in (True, "True"),
                               tuple(_children(g, i, "arg")), guards))
        return guards

    walk(node)
    return steps


class Binding(NamedTuple):
    call: int | None
    parameter: int
    mode: str
    sources: tuple


def _argument_kind(g, arg):
    if arg is None:
        return "missing"
    v = g.vs[arg]
    if v["label"] == "const" or v["type"] in ("array", "object"):
        return "present"
    if v.attributes().get("undefined_origin") == "builtin":
        return "missing"
    return "unknown"


def parameter_sources(g, parameter, arguments, call=None):
    """按声明顺序在本次实参中选择默认值，不遍历其他调用通向共享形参的边。"""
    owner, = (e.source for e in g.es.select(_target=parameter, label="own"))
    params = sorted((int(e["index"]), e.target) for e in g.es.select(_source=owner, label="own")
                    if g.vs[e.target]["label"] == "parameter")
    uncertain = None
    if call is not None and g.vs[call]["language"] == "typescript":
        uncertain = min((int(e["index"]) for e in g.es.select(
            _source=call, label="ast", role="spread_tail")), default=None)
    previous = {}
    for index, param in params:
        if isinstance(arguments, dict):
            arg = arguments.get(index)
        else:
            arg = arguments[index] if index < len(arguments) else None
        defaults = _children(g, param, "default")
        sources = () if arg is None else (arg,)
        mode = "missing" if arg is None else "argument"
        if defaults:
            kind = "unknown" if uncertain is not None and index >= uncertain else _argument_kind(g, arg)
            if kind != "present":
                value, = defaults
                name = g.vs[value]["name"]
                default = previous.get(name, (value,)) if g.vs[value]["label"] == "identifier" else (value,)
                if kind == "missing":
                    mode, sources = "default", default
                else:
                    mode, sources = "possible", sources + default
        if param == parameter:
            return Binding(call, param, mode, sources)
        previous[g.vs[param]["name"]] = sources


def call_bindings(g, call):
    """只读取已唯一解析的调用。"""
    targets = [e.target for e in g.es.select(_source=call, label="use")]
    if len(targets) != 1:
        return ()
    args = _children(g, call, "arg")
    if g.vs[call]["language"] == "typescript":
        args = {int(e["arg_index"]): e.target for e in g.es.select(_source=call, label="ast", role="arg")}
    params = sorted((int(e["index"]), e.target) for e in g.es.select(_source=targets[0], label="own")
                    if g.vs[e.target]["label"] == "parameter")
    return tuple(parameter_sources(g, param, args, call) for _, param in params)


class ArrayItem(NamedTuple):
    node: int
    source: int
    index: int | None
    spread: bool


def array_items(g, node, bindings=None):
    """展开已知数组一层。未知展开保留操作数，后续元素只有语法顺序。"""
    return _array_items(g, node, bindings or {}, set())


def _array_items(g, node, bindings, active):
    # 只限制当前展开路径。相邻两次展开同一个数组仍应各自产生元素。
    active.add(node)
    items = []
    index = 0
    for child in _children(g, node, "item"):
        if g.vs[child]["type"] == "spread":
            source, = _children(g, child, "operand")
            array = bindings.get(source, source)
            if array not in active and g.vs[array]["type"] == "array":
                for item in _array_items(g, array, bindings, active):
                    items.append(ArrayItem(child, item.source, index, item.spread))
                    index = None if item.spread or index is None else index + 1
            else:
                items.append(ArrayItem(child, source, index, True))
                index = None
        else:
            items.append(ArrayItem(child, child, index, False))
            if index is not None:
                index += 1
    active.remove(node)
    return items
