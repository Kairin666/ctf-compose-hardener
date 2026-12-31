"""Zero-dependency subset YAML parser tailored for docker-compose files."""

from __future__ import annotations

from typing import Any


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_scalar(item) for item in inner.split(",")]
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in {"null", "~"}:
        return None
    if val.isdigit():
        return int(val)
    return val


def parse_compose_yaml(text: str) -> dict[str, Any]:
    """Parse common docker-compose YAML structures into nested dicts/lists."""
    tokens: list[tuple[int, str]] = []
    for raw in text.splitlines():
        cleaned = _strip_comment(raw).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.strip()))

    def parse_block(index: int, min_indent: int) -> tuple[Any, int]:
        if index >= len(tokens):
            return {}, index
        if tokens[index][1].startswith("- "):
            items: list[Any] = []
            while index < len(tokens):
                ind, body = tokens[index]
                if ind < min_indent or not body.startswith("- "):
                    break
                rest = body[2:].strip()
                if not rest:
                    child, index = parse_block(index + 1, ind + 1)
                    items.append(child)
                elif ":" in rest and not (rest.startswith('"') or rest.startswith("'")):
                    k, v = rest.split(":", 1)
                    entry: dict[str, Any] = {}
                    if v.strip():
                        entry[k.strip()] = _scalar(v)
                        index += 1
                    else:
                        child, index = parse_block(index + 1, ind + 2)
                        entry[k.strip()] = child
                    while index < len(tokens) and tokens[index][0] > ind and not tokens[index][1].startswith("- "):
                        ck, cv = tokens[index][1].split(":", 1) if ":" in tokens[index][1] else (tokens[index][1], "")
                        if cv.strip():
                            entry[ck.strip()] = _scalar(cv)
                            index += 1
                        else:
                            child, index = parse_block(index + 1, tokens[index][0] + 1)
                            entry[ck.strip()] = child
                    items.append(entry)
                else:
                    items.append(_scalar(rest))
                    index += 1
            return items, index

        mapping: dict[str, Any] = {}
        while index < len(tokens):
            ind, body = tokens[index]
            if ind < min_indent or body.startswith("- "):
                break
            if ":" not in body:
                index += 1
                continue
            key, rest = body.split(":", 1)
            key = key.strip().strip("'\"")
            if rest.strip():
                mapping[key] = _scalar(rest)
                index += 1
            else:
                if index + 1 < len(tokens) and tokens[index + 1][0] > ind:
                    child, index = parse_block(index + 1, tokens[index + 1][0])
                    mapping[key] = child
                else:
                    mapping[key] = None
                    index += 1
        return mapping, index

    data, _ = parse_block(0, 0)
    return data if isinstance(data, dict) else {}
