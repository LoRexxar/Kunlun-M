"""从 C++ 调用动作读取本次形参及实参来源。"""


def call_bindings(graph, call):
    """按槽返回（位置、形参、选择方式、值），目标未决时不推断。"""
    targets = [e.target for e in graph.es.select(_source=call, label="use")]
    if len(targets) != 1:
        return []
    params = {int(e["index"]): e.target for e in graph.es.select(_source=targets[0], label="own")
              if graph.vs[e.target]["label"] == "parameter"}
    result = []
    for edge in graph.es.select(_source=call, label="ast"):
        if edge["role"] not in ("arg", "default_argument"):
            continue
        index = int(edge["arg_index"])
        if index in params:
            mode = "argument" if edge["role"] == "arg" else "default"
            result.append((index, params[index], mode, edge.target))
    return sorted(result)


def captures(graph, closure):
    """读取该闭包已证的捕获方式及外部声明。"""
    return [(e["mode"], e.target) for e in graph.es.select(_source=closure, label="ast", role="capture")]
