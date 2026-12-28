"""C 图上的类型和值关系。"""


def type_tokens(node, omit=None):
    """按语法叶子保留声明说明符和抽象声明符的顺序。"""
    if node is None or node == omit or node.type == "comment":
        return
    if not node.child_count:
        yield node.text.decode("utf8", "replace")
    else:
        for child in node.children:
            yield from type_tokens(child, omit)


def cast_parts(graph, index):
    """返回目标类型、唯一操作数和可证的类型声明。"""
    edges = graph.es.select(_source=index)
    value, = (e.target for e in edges if e["label"] == "ast" and e["role"] == "value")
    decl = next((e.target for e in edges if e["label"] == "use" and e["role"] == "typedef"), None)
    return graph.vs[index]["cast_type"], value, decl


def macro_sources(graph, index):
    """返回确定性及各候选的定义、替换节点。"""
    pairs = []
    for edge in graph.es.select(_source=index, label="use", role="macro"):
        value, = graph.es.select(_source=edge.target, label="ast", role="replacement")
        pairs.append((edge.target, value.target))
    return graph.vs[index]["macro_state"], pairs


def undef_name(node):
    directive = node.child_by_field_name("directive")
    arg = node.child_by_field_name("argument")
    if directive and arg and b"".join(directive.text.split()) == b"#undef":
        return arg.text.strip().split(b"/", 1)[0].strip()
    return None


def object_macros(root):
    """按翻译单元推进对象宏。None 表示一条路径上没有可用对象定义。"""
    uses = {}
    absent = (None,)

    def visit(node, env):
        field = node.child_by_field_name
        kind = node.type
        if kind in ("preproc_def", "preproc_function_def"):
            name = field("name")
            if name is not None:
                env[name.text] = (node,) if kind == "preproc_def" else absent
        elif kind == "preproc_call":
            name = undef_name(node)
            if name:
                env[name] = absent
        elif kind in ("preproc_if", "preproc_ifdef", "preproc_elif", "preproc_elifdef"):
            condition = field("condition") or field("name")
            alt = field("alternative")
            test = condition.text if condition and condition.type == "number_literal" else None
            active, other = env.copy(), env.copy()
            if test != b"0":
                for child in node.named_children:
                    if child not in (condition, alt):
                        visit(child, active)
            if test != b"1" and alt:
                visit(alt, other)
            if test in (b"0", b"1"):
                env.update(active if test == b"1" else other)
            else:
                for key in active.keys() | other.keys():
                    env[key] = tuple(dict.fromkeys(active.get(key, absent) + other.get(key, absent)))
        elif kind == "identifier":
            if env and env.get(node.text, absent) != absent:
                uses[node] = env[node.text]
        elif not kind.startswith("preproc_") or kind == "preproc_else":
            for child in node.named_children:
                visit(child, env)

    if root is not None:
        visit(root, {})
    return uses


def declarator_name(node):
    while node is not None and node.type not in ("type_identifier", "identifier"):
        if node.type == "parenthesized_declarator":
            node = next((c for c in node.named_children if c.type != "comment"), None)
        else:
            node = node.child_by_field_name("declarator")
    return node
