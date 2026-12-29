"""TypeScript 更新动作和顺序语句中的写回来源。"""
from typing import NamedTuple


def parse_typescript(parser, source):
    """仅恢复已绑定的 undefined 被拆成二元运算和错误等号的情形。"""
    tree = parser.parse(source)
    root = tree.root_node
    if not root.has_error:
        return tree

    pending = [root]
    edits = []
    while pending:
        error = pending.pop()
        if error.is_missing:
            return tree
        if not error.is_error:
            pending.extend(c for c in error.children if c.has_error)
            continue
        expr = error.parent
        if not expr or expr.type != "binary_expression" or error.text != b"=":
            return tree
        left = expr.child_by_field_name("left")
        op = expr.child_by_field_name("operator")
        right = expr.child_by_field_name("right")
        if (not left or left.type != "undefined" or not right or right.is_missing
                or not op or op.end_byte != error.start_byte
                or op.type not in ("+", "-", "*", "/", "%", "**", "<<", ">>", ">>>",
                                   "&", "|", "^", "&&", "||", "??")):
            return tree
        edits.append((left, op, right))
    if not edits:
        return tree

    from core.graph.normalizers.typescript.normalizer import Normalizer
    normalizer = Normalizer()
    bindings, _ = normalizer._bindings(root)
    for left, _, _ in edits:
        declaration = bindings.get(left)
        if declaration is None or declaration.parent.type not in (
                "required_parameter", "optional_parameter", "variable_declarator", "arrow_function"):
            return tree

    # tree-sitter 的节点文本回读输入缓冲区。只在同步解析期间借用等长名字，
    # 返回前还原原始字节，再用真实名字和声明位置复核每一个左值。
    serial = 0
    while (alias := f"${serial:08x}".encode("ascii")) in source:
        serial += 1
    buffer = bytearray(source)
    for left, _, _ in edits:
        buffer[left.start_byte:left.end_byte] = alias
    repaired = parser.parse(buffer)
    buffer[:] = source
    new_root = repaired.root_node
    if new_root.has_error:
        return tree
    resolved, _ = normalizer._bindings(new_root)
    for left, op, right in edits:
        target = new_root.descendant_for_byte_range(left.start_byte, left.end_byte)
        expr = target.parent
        if (target.text != left.text or not expr or expr.type != "augmented_assignment_expression"
                or expr.child_by_field_name("left") != target or target not in resolved
                or resolved[target].byte_range != bindings[left].byte_range):
            return tree
        operator = expr.child_by_field_name("operator")
        value = expr.child_by_field_name("right")
        if (not operator or operator.byte_range != (op.start_byte, op.end_byte + 1)
                or operator.text != op.text + b"=" or not value
                or value.start_byte != right.start_byte or value.end_byte < right.end_byte):
            return tree
    return repaired


def runtime_parameters(node):
    """只枚举实际函数的直属形参。擦除 this，解构和剩余参数仍占位。"""
    group = node.child_by_field_name("parameters")
    if group is None:
        single = node.child_by_field_name("parameter")
        if single is not None:
            yield single, single
        return
    for param in group.named_children:
        if param.type == "comment":
            continue
        pattern = param.child_by_field_name("pattern")
        if pattern is None or pattern.type != "this":
            yield param, pattern


class Update(NamedTuple):
    operand: int
    write: int
    result: int
    delta: int


def update_parts(graph, action):
    """返回旧值读取、写点、表达式交付节点和变化方向，不假定操作数类型。"""
    node = graph.vs[action]
    if node["raw_type"] != "update_expression":
        raise ValueError("不是更新表达式")
    def child(role):
        edge, = graph.es.select(_source=action, label="ast", role=role)
        return edge.target
    return Update(child("operand"), child("write"), child("result"), int(node["delta"]))


def chain_receiver(node):
    """断言仅提供静态类型。保留括号，供外层步骤识别链的边界。"""
    child = node.child_by_field_name("function" if node.type == "call_expression" else "object")
    while child is not None and child.type == "non_null_expression":
        child = next((c for c in child.named_children if not c.is_extra), None)
    return child


def chain_boundary(node):
    receiver = chain_receiver(node)
    return {"restart": True} if receiver is not None and receiver.type == "parenthesized_expression" else {}


class ChainStep(NamedTuple):
    node: int
    kind: str
    receiver: int
    optional: bool
    key: int | None
    args: tuple
    restart: bool = False


def chain_steps(graph, node):
    """沿接收者逆向还原步骤。遇到可选步骤的空值时，跳过键和实参直到下一个 restart 步骤。"""
    steps = []
    while True:
        attrs = graph.vs[node].attributes()
        kind = attrs.get("raw_type")
        if kind not in ("member_expression", "subscript_expression", "call_expression"):
            break
        edges = graph.es.select(_source=node, label="ast")
        call = kind == "call_expression"
        receivers = edges.select(role="callee" if call else "operand")
        if len(receivers) != 1:
            break
        receiver = receivers[0].target
        key = None
        if kind == "subscript_expression":
            index, = edges.select(role="index")
            key = index.target
        args = sorted(edges.select(role="arg"), key=lambda e: int(e["arg_index"]))
        steps.append(ChainStep(node, kind, receiver, attrs.get("optional") in (True, "True"),
                               key, tuple(e.target for e in args), attrs.get("restart") in (True, "True")))
        node = receiver
    return list(reversed(steps))


def link_updates(root, bindings, private_slots, positions, writes, nodes, edges):
    """按原生语法顺序跟踪直线片段。分支中断证明，调用只保留私有槽的写点。"""
    # 调用可使数值或字段证明失效，但后续同名回溯仍须辨别本文件的声明槽。
    slots = {}
    for node, pos in positions.items():
        declaration = bindings.get(node)
        if declaration is not None:
            nodes[pos]["attrs"]["ts_slot"] = slots.setdefault(declaration, len(slots) + 1)

    def identity(node):
        return bindings.get(node, node.text)

    def guarded(step, expr, state, numbers):
        # 先求接收者。仅合并索引或实参中实际改写的局部槽。
        guards = []
        while step.type in ("call_expression", "member_expression", "subscript_expression"):
            receiver = chain_receiver(step)
            if receiver is None:
                break
            if step.child_by_field_name("optional_chain") or any(c.type == "?." for c in step.children):
                guards.append(receiver)
            step = receiver
        if not guards:
            return walk(expr, state, numbers)
        before = state.copy()
        walk(expr, state, numbers)
        for slot, old in before.items():
            if len(slot) != 1 or slot not in state or state[slot] == old:
                continue
            numbers.pop(slot[0], None)
            for guard in guards:
                if guard not in positions:
                    state.pop(slot, None)
                    break
                merged = len(nodes)
                nodes.append({"label": "operator", "language": "typescript", "name": "?.",
                              "lineno": nodes[old]["lineno"], "attrs": {"type": "optional_merge"}})
                for role, target in (("condition", positions[guard]), ("ifnullish", old),
                                     ("ifpresent", state[slot])):
                    edges.append({"source": merged, "target": target, "label": "ast",
                                  "attrs": {"role": role}})
                state[slot] = merged

    def walk(node, state, numbers):
        kind = node.type
        field = node.child_by_field_name
        if kind in ("function_declaration", "arrow_function", "method_definition", "function_expression"):
            body = field("body")
            if body:
                # 仅在函数入口提供形参的初始定义。证明失效后由常规数据流接管。
                params = (pattern for _, pattern in runtime_parameters(node))
                initial = {(identity(p),): positions[p] for p in params if p in positions}
                walk(body, initial, {})
            return
        if kind in ("if_statement", "switch_statement", "for_statement", "while_statement",
                    "do_statement", "try_statement", "ternary_expression", "for_in_statement"):
            state.clear()
            numbers.clear()
            return
        if kind in ("variable_declarator", "assignment_expression", "augmented_assignment_expression"):
            name = field("name") or field("left")
            value = field("value") or field("right")
            compound = kind == "augmented_assignment_expression"
            # 复合赋值先取旧值，再执行右侧，右侧也可能更新同一个槽。
            old = walk(name, state, numbers) if compound and name else None
            number = walk(value, state, numbers) if value else None
            if compound:
                op = field("operator")
                if old is None or number is None or not op:
                    number = None
                elif op.type == "+=":
                    number = old + number
                elif op.type == "-=":
                    number = old - number
                elif op.type == "*=":
                    number = old * number
                else:
                    number = None
                if number is not None and abs(number) >= 2 ** 53:
                    number = None
            if name and name.type in ("identifier", "undefined"):
                key = identity(name)
                numbers[key] = number
                for slot in list(state):
                    if slot[0] == key:
                        del state[slot]
                if name in positions and not compound:
                    state[(key,)] = positions[name]
                if compound and node in positions:
                    state[(key,)] = positions[node]
            else:
                state.clear()
                numbers.clear()
            return number
        if kind == "number":
            raw = node.text
            if raw.isdigit() and len(raw) <= 16 and (raw == b"0" or not raw.startswith(b"0")):
                value = int(raw)
                return value if value < 2 ** 53 else None
            return None
        if kind == "update_expression":
            arg = field("argument")
            if node not in writes:
                return
            slot, old = read(arg, state, numbers)
            write, delta, prefix = writes[node]
            new = old + delta if old is not None else None
            if slot:
                state[slot] = write
                if len(slot) == 1:
                    numbers[slot[0]] = new
            else:
                state.clear()
            return new if prefix else old
        if kind in ("identifier", "undefined", "member_expression", "subscript_expression"):
            return read(node, state, numbers)[1]
        for child in node.named_children:
            if kind == "call_expression" and child == field("arguments"):
                guarded(node, child, state, numbers)
            else:
                walk(child, state, numbers)
        if kind in ("call_expression", "new_expression"):
            # 实参已求值。成员可经别名改写，捕获槽也可能被调用修改。
            for slot in list(state):
                if len(slot) != 1 or slot[0] not in private_slots:
                    del state[slot]
            numbers.clear()

    def read(node, state, numbers):
        if node.type in ("identifier", "undefined"):
            slot = (identity(node),)
        elif node.type in ("member_expression", "subscript_expression"):
            obj = node.child_by_field_name("object")
            walk(obj, state, numbers)
            prop = node.child_by_field_name("property")
            index = node.child_by_field_name("index")
            if prop is not None:
                key = prop.text
            elif index.type == "string" and b"\\" not in index.text:
                # 仅无转义字符串可直接与点号属性比较，其他下标仍按表达式求值一次。
                key = index.text[1:-1]
            else:
                # 只转换已证的安全整数，字符串属性保留原字节（包括前导零）。
                number = guarded(node, index, state, numbers)
                key = str(number).encode("ascii") if number is not None and abs(number) < 2 ** 53 else None
            slot = (identity(obj), key) if obj.type == "identifier" and key is not None else None
        else:
            return None, None
        if slot in state and node in positions and state[slot] != positions[node]:
            target = positions[node]
            nodes[target]["attrs"]["updated_read"] = True
            edges.append({"source": state[slot], "target": target, "label": "dfg",
                          "attrs": {"type": "same"}})
        return slot, numbers.get(identity(node)) if node.type in ("identifier", "undefined") else None

    walk(root, {}, {})


def field_source(graph, root, key):
    """读取一个对象构造中最后可证的静态字段值。后置展开或动态键可能覆盖它。"""
    props = graph.es.select(_source=root, label="ast", role="property")
    for edge in sorted(props, key=lambda e: int(e["index"]), reverse=True):
        parts = {e["role"]: e.target for e in graph.es.select(_source=edge.target, label="ast")}
        if "key" not in parts:
            return None
        if graph.vs[parts["key"]]["name"] == key:
            return parts.get("value")
    return None
