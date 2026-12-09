# -*- coding: utf-8 -*-
"""MyBatis mapper XML ``${}`` discovery (Fix 172, CVE-2024-57521 RuoYi).

A MyBatis mapper interface carries no body: the SQL lives in a sibling
XML document — ``<mapper namespace="com.x.GenTableMapper">`` holding
``<update id="createTable">${sql}</update>``.  ``#{}`` is a
prepared-statement bind; ``${}`` is RAW string interpolation, so a mapper
method whose statement interpolates a parameter through ``${}`` is a SQL
sink for exactly that parameter.  The Java graph knows the interface
method (``GenTableMapper.createTable`` with its ordered ``parameter``
children) but nothing about the XML, so every ``${}``-based injection
behind a mapper call was invisible (RuoYi ``/tool/gen/createTable`` →
``GenTableServiceImpl.createTable`` → ``genTableMapper.createTable(sql)``
→ ``${sql}``).

This module mines the XML: it returns ``{namespace.id.lower(): {...}}``
for every statement (``select|insert|update|delete``) that interpolates
``${...}`` — directly in its text, through an attribute value, or via an
``<include refid="..."/>`` of a ``<sql>`` fragment.  The scanner then
nominates ``<SimpleClass>.<id>`` (the graph's receiver-catalog form) as a
CVI 6071 sink and gates the walkable args to the ``${}``-referenced
parameters.

expat (stdlib) is used instead of ElementTree so that every statement
carries its line number; external DTDs are never fetched (MyBatis mapper
files open with the mybatis.org DTD declaration).
"""

import os
import re
import xml.parsers.expat as expat

# MyBatis statement elements — the only ones that become interface methods.
_STATEMENT_TAGS = frozenset(('select', 'insert', 'update', 'delete'))
_DOLLAR_RE = re.compile(r'\$\{\s*([^}]+?)\s*\}')
_SKIP_DIRS = frozenset(('.git', '.svn', '.hg', '.idea', 'node_modules',
                        'target', 'build', 'out', 'dist', '__pycache__'))
_MAX_XML_BYTES = 4 * 1024 * 1024


def _tokens_in(text):
    return [m.group(1).strip() for m in _DOLLAR_RE.finditer(text or '')]


class _MapperHandler:
    """expat handler collecting ``${}`` tokens per mapper statement."""

    def __init__(self):
        self.depth = 0
        self.namespace = None
        self.statements = []      # [{id, tag, line, text, tokens, includes}]
        self.fragments = {}       # <sql id> -> {tokens, includes}
        self._cur = None          # open statement ({id, tag, line, text, tokens, includes})
        self._frag = None         # open <sql> fragment ({id, tokens, includes, text})
        self._parser = None  # expat.XMLParserType, set in parse_mapper_xml

    def _collect_attrs(self, bucket, attrs):
        for val in attrs.values():
            if val and '${' in val:
                bucket['tokens'].extend(_tokens_in(val))

    def start(self, name, attrs):
        self.depth += 1
        local = name.rsplit(':', 1)[-1]
        if self.depth == 1:
            if local == 'mapper':
                self.namespace = attrs.get('namespace') or None
            return
        if not self.namespace:
            return
        if self.depth == 2 and local in _STATEMENT_TAGS:
            sid = attrs.get('id')
            if sid:
                self._cur = {'id': sid, 'tag': local,
                             'line': self._parser.CurrentLineNumber,
                             'text': '', 'tokens': [], 'includes': []}
                self._collect_attrs(self._cur, attrs)
            return
        if self.depth == 2 and local == 'sql':
            sid = attrs.get('id')
            if sid:
                self._frag = {'id': sid, 'tokens': [], 'includes': [], 'text': ''}
                self._collect_attrs(self._frag, attrs)
            return
        if local == 'include':
            refid = attrs.get('refid')
            if refid:
                bucket = self._cur if self._cur is not None else self._frag
                if bucket is not None:
                    bucket['includes'].append(refid)
            return
        # Nested dynamic-SQL elements (<if>/<choose>/<foreach>/<bind>...):
        # their attribute values may interpolate ${} too.
        bucket = self._cur if self._cur is not None else self._frag
        if bucket is not None:
            self._collect_attrs(bucket, attrs)

    def chars(self, data):
        bucket = self._cur if self._cur is not None else self._frag
        if bucket is not None:
            bucket['text'] += data

    def end(self, name):
        local = name.rsplit(':', 1)[-1]
        if (self._cur is not None and self.depth == 2
                and local == self._cur['tag']):
            st = self._cur
            self._cur = None
            self.statements.append(st)
        elif self._frag is not None and self.depth == 2 and local == 'sql':
            fr = self._frag
            self._frag = None
            self.fragments[fr['id']] = fr
        self.depth -= 1


def _fragment_tokens(fragments, refid, seen):
    """Tokens brought in by ``<include refid>`` (recursively, cycle-safe)."""
    frag = fragments.get(refid) or fragments.get(refid.rsplit('.', 1)[-1])
    if not frag or id(frag) in seen:
        return []
    seen.add(id(frag))
    toks = list(frag['tokens']) + _tokens_in(frag.get('text', ''))
    for sub in frag['includes']:
        toks.extend(_fragment_tokens(fragments, sub, seen))
    return toks


def parse_mapper_xml(path, rel):
    """Parse one XML file; return ``{namespace.id.lower(): info}`` for the
    statements that interpolate ``${}`` (empty for non-mapper files)."""
    try:
        if os.path.getsize(path) > _MAX_XML_BYTES:
            return {}
        with open(path, 'rb') as f:
            data = f.read()
    except OSError:
        return {}
    if b'${' not in data:
        return {}
    handler = _MapperHandler()
    parser = expat.ParserCreate()  # no namespace processing: tags stay literal
    handler._parser = parser
    parser.StartElementHandler = handler.start
    parser.EndElementHandler = handler.end
    parser.CharacterDataHandler = handler.chars
    try:
        parser.Parse(data, True)
    except expat.ExpatError:
        # Malformed/truncated document: keep the statements closed so far.
        pass
    if not handler.namespace:
        return {}
    # ``<sql>`` fragments need their text tokens too (collected at end()).
    for fr in handler.fragments.values():
        fr['tokens'] = list(fr['tokens']) + _tokens_in(fr.pop('text', ''))
    simple_cls = handler.namespace.rsplit('.', 1)[-1]
    out = {}
    for st in handler.statements:
        toks = list(st['tokens']) + _tokens_in(st['text'])
        for ref in st['includes']:
            toks.extend(_fragment_tokens(handler.fragments, ref, set()))
        toks = [t for t in dict.fromkeys(toks) if t]
        if not toks:
            continue
        fq = '{}.{}'.format(handler.namespace, st['id'])
        out[fq.lower()] = {
            'fq': fq,
            'simple': '{}.{}'.format(simple_cls, st['id']),
            'tokens': toks,
            'tag': st['tag'],
            'xml': rel,
            'line': st['line'],
        }
    return out


def discover_mybatis_dollar_statements(project_dir, max_files=20000):
    """Walk *project_dir* and collect every MyBatis mapper statement that
    interpolates ``${}``.  Returns ``{namespace.id.lower(): info}``.
    Pure stdlib, bounded by *max_files*; unreadable files are skipped."""
    out = {}
    if not project_dir or not os.path.isdir(project_dir):
        return out
    seen = 0
    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for fn in files:
            if not fn.lower().endswith('.xml'):
                continue
            seen += 1
            if seen > max_files:
                return out
            path = os.path.join(root, fn)
            try:
                rel = os.path.relpath(path, project_dir)
            except ValueError:
                rel = path
            out.update(parse_mapper_xml(path, rel))
    return out


__all__ = ('discover_mybatis_dollar_statements', 'parse_mapper_xml')
