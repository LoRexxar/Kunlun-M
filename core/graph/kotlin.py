"""读取 Kotlin 调用现场的槽位，避免混入同一方法的其他调用。"""


def call_bindings(graph, call):
    """返回（声明位置、形参、来源方式、值节点），未决调用不推断。"""
    if graph.vs[call].attributes().get("kt_target") != "direct":
        return []
    targets = [e.target for e in graph.es.select(_source=call, label="use")]
    if len(targets) != 1:
        return []
    params = {int(e["index"]): e.target for e in graph.es.select(_source=targets[0], label="own")
              if graph.vs[e.target]["label"] == "parameter"}
    result = []
    for edge in graph.es.select(_source=call, label="ast"):
        if edge["role"] in ("arg", "default_argument"):
            index = int(edge["arg_index"])
            mode = "argument" if edge["role"] == "arg" else "default"
            result.append((index, params[index], mode, edge.target))
    return sorted(result)
