"""YAML loading that tolerates Helm/Go templates and multi-document files."""

from __future__ import annotations

import re
from typing import Any

import yaml

_CONTROL_LINE = re.compile(r"^\s*\{\{-?\s*(if|else|end|range|with|define|template|include|block|/\*|-?\s*/\*).*\}\}\s*$")
_INLINE_TPL = re.compile(r"\{\{-?.*?-?\}\}")
TEMPLATE_PLACEHOLDER = "__TPL__"


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that keeps the *last* duplicate key (YAML 1.2 says error; kube/helm keep last)."""


def _construct_mapping(loader, node, deep=False):
    """Build a dict from a mapping node; later duplicate keys win, unhashable keys become str."""
    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError:
            key = str(key)
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping
)


def _strip_unknown_tags(loader, tag_suffix, node):
    """Construct a custom-tagged node as a plain scalar, list or dict, ignoring the tag."""
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    return _construct_mapping(loader, node, deep=True)


# CloudFormation / custom tags (!Ref, !Sub, ...) should not make a file unreadable.
_UniqueKeyLoader.add_multi_constructor("!", _strip_unknown_tags)
_UniqueKeyLoader.add_multi_constructor("tag:", _strip_unknown_tags)


def detemplate(text: str) -> tuple[str, dict[str, str]]:
    """Replace Go template expressions so the document parses as YAML.

    Control-flow lines are dropped; inline expressions become quoted placeholders.
    Returns (yaml_text, placeholder -> original expression).
    """
    mapping: dict[str, str] = {}
    out_lines = []
    for line in text.splitlines():
        if _CONTROL_LINE.match(line):
            continue
        counter = len(mapping)

        def repl(m: re.Match[str]) -> str:
            """Swap one template expression for a numbered placeholder and record it."""
            nonlocal counter
            key = f"{TEMPLATE_PLACEHOLDER}{counter}__"
            counter += 1
            mapping[key] = m.group(0)
            return key

        new = _INLINE_TPL.sub(repl, line)
        # A value that is only a placeholder must be quoted to stay a scalar
        out_lines.append(new)
    return "\n".join(out_lines), mapping


def load_documents(text: str, *, tolerate_templates: bool = True) -> list[Any]:
    """Load all YAML documents in text. Raises yaml.YAMLError on unrecoverable input."""
    if text is None:
        return []
    # Unrendered `{{ .Values.x }}` often parses *without* error as a nested flow mapping,
    # so templates must be neutralised up front rather than only after a parse failure.
    if not tolerate_templates or "{{" not in text:
        return [d for d in yaml.load_all(text, Loader=_UniqueKeyLoader) if d is not None]
    cleaned, _ = detemplate(text)
    return [d for d in yaml.load_all(cleaned, Loader=_UniqueKeyLoader) if d is not None]


def load_one(text: str, *, tolerate_templates: bool = True) -> Any:
    """First non-empty YAML document in text, or None if there is none."""
    docs = load_documents(text, tolerate_templates=tolerate_templates)
    if not docs:
        return None
    return docs[0]


def flatten(data: Any, prefix: str = "", *, list_index: bool = False) -> dict[str, Any]:
    """Flatten nested mappings into dotted keys. Lists are leaves unless list_index=True."""
    out: dict[str, Any] = {}
    if isinstance(data, dict):
        if not data and prefix:
            out[prefix] = {}
        for k, v in data.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(flatten(v, key, list_index=list_index))
    elif isinstance(data, list) and list_index:
        if not data and prefix:
            out[prefix] = []
        for i, v in enumerate(data):
            out.update(flatten(v, f"{prefix}[{i}]", list_index=list_index))
    else:
        out[prefix] = data
    return out


def get_path(data: Any, dotted: str, default: Any = None) -> Any:
    """Value at a dotted path (numeric parts index lists), or `default` if any step is missing."""
    cur = data
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
    return cur


def deep_merge(base: Any, override: Any) -> Any:
    """Helm-style merge: dicts merge recursively, everything else is replaced.
    An explicit None in override deletes the key (Helm semantics)."""
    if isinstance(base, dict) and isinstance(override, dict):
        out = dict(base)
        for k, v in override.items():
            if v is None:
                out.pop(k, None)
            elif k in out:
                out[k] = deep_merge(out[k], v)
            else:
                out[k] = v
        return out
    return override


def dump(data: Any) -> str:
    """Serialize data as block-style YAML, keeping key order and Unicode characters."""
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False, allow_unicode=True)
