"""YAML loading with line numbers, keeping ``yaml.safe_load`` semantics.

``load_all`` uses a ``yaml.SafeLoader`` subclass (no arbitrary object construction) whose mappings and
sequences are ``dict``/``list`` subclasses remembering the 1-based source line of each key / item.
"""

from __future__ import annotations

from collections.abc import Hashable
from typing import Any

import yaml


class LineDict(dict):  # type: ignore[type-arg]
    """dict that knows its own line and the line of each key."""

    line: int = 1
    key_lines: dict[Hashable, int]


class LineList(list):  # type: ignore[type-arg]
    """list that knows its own line and the line of each item."""

    line: int = 1
    item_lines: list[int]


class _LineLoader(yaml.SafeLoader):
    def _construct_map(self, node: yaml.MappingNode) -> Any:
        data = LineDict()
        data.line = node.start_mark.line + 1
        data.key_lines = {}
        yield data
        data.update(self.construct_mapping(node))  # also resolves merge keys in node.value
        for key_node, _ in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                data.key_lines.setdefault(self.construct_object(key_node), key_node.start_mark.line + 1)

    def _construct_seq(self, node: yaml.SequenceNode) -> Any:
        data = LineList()
        data.line = node.start_mark.line + 1
        data.item_lines = [child.start_mark.line + 1 for child in node.value]
        yield data
        data.extend(self.construct_sequence(node))


_LineLoader.add_constructor("tag:yaml.org,2002:map", _LineLoader._construct_map)
_LineLoader.add_constructor("tag:yaml.org,2002:seq", _LineLoader._construct_seq)


def load_all(text: str) -> list[Any]:
    """Parse every YAML document of ``text``. Raises ``yaml.YAMLError`` on malformed input."""
    return list(yaml.load_all(text, Loader=_LineLoader))


def key_line(mapping: object, key: Hashable, default: int = 1) -> int:
    """Line of ``key`` inside ``mapping`` (falls back to the mapping's line, then ``default``)."""
    if isinstance(mapping, LineDict):
        return mapping.key_lines.get(key, mapping.line)
    return default


def item_line(seq: object, index: int, default: int = 1) -> int:
    if isinstance(seq, LineList) and index < len(seq.item_lines):
        return seq.item_lines[index]
    return default


def node_line(node: object, default: int = 1) -> int:
    return node.line if isinstance(node, LineDict | LineList) else default
