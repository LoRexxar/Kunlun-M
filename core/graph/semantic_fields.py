"""扩展属性沿用原有字符串列，类型清单只记录本行实际存在的字段。"""
from dataclasses import dataclass
import json


TYPES = '_semantic_types'
_TAGS = {str: 's', int: 'i', bool: 'b', type(None): 'n', float: 'f'}


@dataclass(frozen=True)
class SemanticAttribute:
    present: bool | None
    value: object
    exact: bool


def encode_types(attrs):
    tags = {key: _TAGS.get(type(value), '?') for key, value in attrs.items()
            if key not in ('location', 'content_hash', 'source', 'target', TYPES)}
    return json.dumps(tags, sort_keys=True, separators=(',', ':'))


def decode_field(attrs, name, *, decode_types=None):
    """缺清单的历史记录只能展示旧值，不能由字符串推测其存在性或原类型。"""
    raw = attrs.get(name)
    try:
        encoded = attrs[TYPES]
        tags = decode_types(encoded) if decode_types and isinstance(encoded, str) else json.loads(encoded)
        if not isinstance(tags, dict):
            raise ValueError
        if name not in tags:
            if raw not in (None, ''):
                raise ValueError
            return SemanticAttribute(False, None, True)
        tag = tags[name]
        if not isinstance(raw, str):
            raise ValueError
        if tag == 's':
            value = raw
        elif tag == 'i':
            value = int(raw)
        elif tag == 'b' and raw in ('True', 'False'):
            value = raw == 'True'
        elif tag == 'n' and raw == 'None':
            value = None
        elif tag == 'f':
            value = float(raw)
        else:
            raise ValueError
        if str(value) != raw:
            raise ValueError
        return SemanticAttribute(True, value, True)
    except (KeyError, TypeError, ValueError):
        return SemanticAttribute(None, raw, False)
