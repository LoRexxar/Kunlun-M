"""按 C 和 C++ 的声明符链取得形参名及抽象声明类型。"""


def parameter_shape(param, text):
    base = text(param.child_by_field_name("type"))
    node = param.child_by_field_name("declarator")
    left, right = [], []
    while node is not None and node.type != "identifier":
        child = node.child_by_field_name("declarator")
        if node.type in ("reference_declarator", "parenthesized_declarator"):
            child = next((c for c in node.named_children if c.type != "comment"), None)
        if child is None:
            return param, "", base
        if node.type == "pointer_declarator":
            left.append("*")
        elif node.type == "reference_declarator":
            left.append(node.children[0].type)
        elif node.type == "parenthesized_declarator":
            left.append("(")
            right.append(")")
        elif node.type == "array_declarator":
            right.append("[" + text(node.child_by_field_name("size")) + "]")
        elif node.type == "function_declarator":
            right.append(text(node.child_by_field_name("parameters")))
        node = child
    return param, text(node), base + "".join(left) + "".join(reversed(right))
