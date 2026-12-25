"""AST Graph Builder — assembles UnifiedNode/UnifiedEdge into an igraph Graph.

Language-independent.  Receives normalized node/edge lists from a Normalizer
and builds a complete, queryable AST graph.
"""

from __future__ import annotations

from typing import Any

from core.graph.semantic_fields import TYPES, encode_types
from core.graph.semantic_contract import validate_file

__all__ = ["AstGraphBuilder", "GraphStructureError"]


class GraphStructureError(ValueError):
    """边序号从零开始，端点保留出错时的局部值。"""

    def __init__(self, path, index, edge, field, reason):
        self.detail = dict(file=path, edge_index=index, source=edge.get("source"),
                           target=edge.get("target"), field=field, reason=reason)
        super().__init__(f"{path} 边 {index} {field}={edge.get(field)!r} ({reason})")


def _check_edge(edge, count, index, path):
    for key in ("source", "target"):
        value = edge.get(key)
        if type(value) is not int:
            reason = "invalid_type" if key in edge else "missing"
            raise GraphStructureError(path, index, edge, key, reason)
        if not 0 <= value < count:
            raise GraphStructureError(path, index, edge, key, "out_of_range")



# ---------------------------------------------------------------------------
# AstGraphBuilder
# ---------------------------------------------------------------------------

class AstGraphBuilder:
    """Builds an igraph Graph from UnifiedNode / UnifiedEdge lists.

    Usage::

        builder = AstGraphBuilder()
        builder.add_file(file_node, nodes, edges)
        graph = builder.build()

    The builder accumulates nodes and edges across files, then produces
    a single igraph Graph with all attributes stored as vertex/edge attributes.
    """

    def __init__(self) -> None:
        self._nodes: list[dict[str, Any]] = []
        self._edges: list[dict[str, Any]] = []
        self._node_offset = 0

    # -- public API -----------------------------------------------------------

    def add_file(
        self,
        file_node: dict[str, Any],
        nodes: list[dict[str, Any]],
        edges: list[dict[str, Any]],
    ) -> None:
        """Add a single file's worth of nodes and edges.

        Edge source/target values from the Normalizer are **local** (0-based
        per file).  This method applies a global offset so that edges from
        later files correctly reference their own nodes.
        """
        offset = self._node_offset

        location = file_node.get("attrs", {}).get("location", "")
        path = location or file_node.get("name", "")
        count = len(nodes) + 1
        for index, edge in enumerate(edges):
            _check_edge(edge, count, index, path)

        # 所有可能失败的转换都在追加前完成，仅复制需要改写的记录。
        prepared = [file_node]
        for node in nodes:
            attrs = node.get("attrs")
            if location and (not isinstance(attrs, dict) or "file_path" not in attrs):
                attrs = attrs.copy() if isinstance(attrs, dict) else {}
                attrs["file_path"] = location
                node = dict(node, attrs=attrs)
            prepared.append(node)
        validate_file(path, prepared, edges)
        typed = file_node.get("language") in (None, "python", "php")
        if typed:
            prepared = [dict(n, **{TYPES: encode_types(n.get("attrs", {}))}) for n in prepared]
        remapped = []
        for edge in edges:
            mapped = dict(edge, source=edge["source"] + offset, target=edge["target"] + offset)
            if typed:
                mapped[TYPES] = encode_types(edge.get("attrs", {}))
            remapped.append(mapped)
        self._nodes.extend(prepared)
        self._edges.extend(remapped)
        self._node_offset += count

    def build(self) -> Any:
        """Build the final igraph Graph from accumulated nodes and edges.

        Returns:
            An igraph Graph object.  Vertex attributes include ``label``,
            ``name``, ``lineno``, ``end_lineno``, ``language``, plus all keys
            from ``attrs`` flattened.  Edge attributes include ``label`` plus
            all keys from ``attrs`` flattened.

        Raises:
            ImportError: If igraph is not installed.
        """
        try:
            import igraph as ig
        except ImportError:
            raise ImportError(
                "igraph is required for graph building. "
                "Install it with: pip install python-igraph"
            )

        if not self._nodes:
            return ig.Graph(directed=True, edge_attrs={'label': []})

        # Collect all attribute keys across all nodes
        node_attr_keys = set()
        for n in self._nodes:
            node_attr_keys.update(k for k in n.keys() if k != "attrs")
            node_attr_keys.update(n.get("attrs", {}).keys())
        node_attr_keys.discard("attrs")
        # Exclude vertex attrs that are redundant or analysis-irrelevant:
        # - 'location': identical to 'file_path' (set by all normalizers)
        # - 'content_hash': only for cache validation, not analysis queries
        node_attr_keys -= {"location", "content_hash"}

        # Build vertex attribute lists
        n_count = len(self._nodes)
        v_attrs: dict[str, list] = {k: [] for k in node_attr_keys}

        for n in self._nodes:
            attrs = dict(n.get("attrs", {}))
            for k in node_attr_keys:
                if k == TYPES:
                    v_attrs[k].append(n.get(k))
                elif k == "label":
                    v_attrs["label"].append(n.get("label", ""))
                elif k == "name":
                    v_attrs["name"].append(str(n.get("name", "")))
                elif k == "lineno":
                    v_attrs["lineno"].append(n.get("lineno", 0))
                elif k == "end_lineno":
                    v_attrs["end_lineno"].append(n.get("end_lineno", 0))
                elif k == "language":
                    v_attrs["language"].append(n.get("language", ""))
                else:
                    v_attrs[k].append(str(attrs.get(k, "")))

        # Create graph
        g = ig.Graph(
            n=n_count,
            directed=True,
            vertex_attrs=v_attrs if v_attrs else None,
        )

        # Collect all edge attribute keys
        edge_attr_keys = set()
        for e in self._edges:
            edge_attr_keys.update(k for k in e.keys() if k != "attrs")
            edge_attr_keys.update(e.get("attrs", {}).keys())
        edge_attr_keys.discard("attrs")
        # 'source'/'target' define edge topology (consumed at L147-148);
        # igraph already stores them as e.source/e.target. No need to also
        # keep them as attributes (~31MB each on large graphs).
        edge_attr_keys -= {"source", "target"}

        if self._edges:
            e_list: list[tuple[int, int]] = []
            e_attrs: dict[str, list] = {k: [] for k in edge_attr_keys}

            for index, e in enumerate(self._edges):
                _check_edge(e, n_count, index, "全图")
                e_list.append((e["source"], e["target"]))

                e_extra = dict(e.get("attrs", {}))
                for k in edge_attr_keys:
                    if k == TYPES:
                        e_attrs[k].append(e.get(k))
                    elif k == "label":
                        e_attrs["label"].append(e.get("label", ""))
                    else:
                        e_attrs[k].append(str(e_extra.get(k, "")))

            g.add_edges(e_list, attributes=e_attrs if e_attrs else None)

        if not g.ecount():
            g.es['label'] = []

        # Release accumulated node/edge dicts — igraph now holds all data in C.
        # Keeping these alive until builder is GC'd wastes ~50MB on large graphs.
        self.clear()

        return g

    @property
    def node_count(self) -> int:
        """Number of accumulated nodes (including file nodes)."""
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        """Number of accumulated edges."""
        return len(self._edges)

    def clear(self) -> None:
        """Reset the builder, discarding all accumulated nodes and edges."""
        self._nodes.clear()
        self._edges.clear()
        self._node_offset = 0
