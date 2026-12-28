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


def visible_bindings(root):
    """按翻译单元推进对象宏。None 表示一条路径上没有可用对象定义。"""
    uses = {}
    aliases = {}
    ordinary = {}
    # 每个名字保留可达的（对象宏，词法声明栈）组合，避免合流后拼出不存在的路径。
    absent = ((None, ()),)
    scopes = [root]

    def define(env, name, macro):
        env[name] = tuple(dict.fromkeys((macro, stack) for _, stack in env.get(name, absent)))

    def declare(env, ident):
        def push(stack):
            if stack and stack[-1][0] == scopes[-1]:
                stack = stack[:-1]
            return stack + ((scopes[-1], ident),)
        env[ident.text] = tuple(dict.fromkeys((macro, push(stack))
                                              for macro, stack in env.get(ident.text, absent)))


    def visit(node, env):
        field = node.child_by_field_name
        kind = node.type
        if kind in ("preproc_def", "preproc_function_def"):
            name = field("name")
            if name is not None:
                define(env, name.text, node if kind == "preproc_def" else None)
        elif kind == "preproc_call":
            name = undef_name(node)
            if name:
                define(env, name, None)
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
        elif kind in ("compound_statement", "function_definition", "for_statement"):
            scopes.append(node)
            if kind == "function_definition":
                _, params = function_parts(node)
                for param in params:
                    ident = declarator_name(param.child_by_field_name("declarator"))
                    if ident is not None:
                        declare(env, ident)
            for child in node.named_children:
                visit(child, env)
            scopes.pop()
            for name, paths in list(env.items()):
                env[name] = tuple(dict.fromkeys(
                    (macro, stack[:-1] if stack and stack[-1][0] == node else stack)
                    for macro, stack in paths))
                if env[name] == absent:
                    del env[name]
        elif kind == "declaration" and len(scopes) > 1:
            for part in node.children_by_field_name("declarator"):
                ident = declarator_name(part)
                if ident is not None:
                    declare(env, ident)
                value = part.child_by_field_name("value")
                if value is not None:
                    visit(value, env)
        elif kind == "type_definition":
            for ident, _ in typedef_parts(node):
                declare(env, ident)
        elif kind == "type_identifier":
            targets = {stack[-1][1] if stack else None for _, stack in env.get(node.text, absent)}
            if len(targets) == 1 and None not in targets:
                aliases[node] = targets.pop()
        elif kind == "identifier":
            macros = tuple(dict.fromkeys(m for m, _ in env.get(node.text, absent)))
            if macros != (None,):
                uses[node] = macros
                if None in macros:
                    ordinary[node] = tuple(dict.fromkeys(
                        stack[-1][1] for macro, stack in env[node.text]
                        if macro is None and stack and stack[-1][1].type == "identifier"))
        elif not kind.startswith("preproc_") or kind == "preproc_else":
            for child in node.named_children:
                visit(child, env)

    if root is not None:
        visit(root, {})
    return uses, aliases, ordinary


def ordinary_candidates(graph, index):
    """宏缺席的路径中已证可见的普通声明，不代表确定的值来源。"""
    return [e.target for e in graph.es.select(_source=index, label="use", role="ordinary_candidate")]


def object_macros(root):
    return visible_bindings(root)[0]


def declarator_chain(node):
    """仅沿声明符主链前进，不进入参数列表或初始化值。"""
    while node is not None:
        yield node
        if node.type == "parenthesized_declarator":
            node = next((c for c in node.named_children if c.type != "comment"), None)
        else:
            node = node.child_by_field_name("declarator")


def declarator_name(node):
    return next((part for part in declarator_chain(node)
                 if part.type in ("type_identifier", "identifier")), None)


def function_parts(node):
    """函数名最近的函数声明符决定定义的形参。"""
    fn = name = None
    for part in declarator_chain(node.child_by_field_name("declarator")):
        if part.type == "function_declarator":
            fn = part
        elif part.type == "identifier":
            name = part
    params = fn.child_by_field_name("parameters") if fn else None
    return name, [p for p in params.named_children if p.type == "parameter_declaration"] if params else []


def typedef_parts(node):
    """将同组声明符还原成名字与各自的抽象类型。可见性和建图使用同一身份。"""
    parts = node.children_by_field_name("declarator")
    base = [t for part in node.named_children if part not in parts for t in type_tokens(part)]
    spec = node.child_by_field_name("type")
    for index, part in enumerate(parts):
        # 解析器会把宽度说明后的内建类型误作函数名，把括号中的别名误作匿名参数。
        if (index == 0 and spec and spec.type == "sized_type_specifier"
                and part.type == "function_declarator"):
            stem = part.child_by_field_name("declarator")
            params = part.child_by_field_name("parameters")
            args = [p for p in params.named_children if p.type != "comment"] if params else []
            if (stem and stem.type == "primitive_type" and len(args) == 1
                    and args[0].type == "parameter_declaration"):
                names = [c for c in args[0].named_children if c.type != "comment"]
                if len(names) == 1 and names[0].type == "type_identifier":
                    base.extend(type_tokens(stem))
                    yield names[0], " ".join(base)
                    continue

        ident = declarator_name(part)
        if ident is None:
            continue
        # 只有单独包围名称的括号才透明，函数指针的分组仍参与类型。
        omit = ident
        while omit != part and omit.parent.type == "parenthesized_declarator":
            omit = omit.parent
        yield ident, " ".join([*base, *type_tokens(part, omit)])
