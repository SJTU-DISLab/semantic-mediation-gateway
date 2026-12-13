"""Unweighted, auditable changes computed from materialized snapshots."""
from __future__ import annotations

import ast
import difflib
import hashlib
import io
import json
from pathlib import Path
import tokenize


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_units(source: str) -> tuple[list[str], list[tuple[int, str]]]:
    docstrings = set()
    for node in ast.walk(ast.parse(source)):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            docstrings.update(range(body[0].lineno, body[0].end_lineno + 1))
    tokens = [token for token in tokenize.generate_tokens(io.StringIO(source).readline)
              if token.type not in {tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT, tokenize.ENDMARKER}
              and token.start[0] not in docstrings]
    active_lines = {line for token in tokens for line in range(token.start[0], token.end[0] + 1)}
    lines = [line.rstrip() for number, line in enumerate(source.splitlines(), 1) if number in active_lines and line.strip() and not line.lstrip().startswith("#")]
    return lines, [(token.type, token.string) for token in tokens]


def churn(before: list, after: list) -> dict[str, int]:
    added = removed = 0
    for tag, i, j, k, l in difflib.SequenceMatcher(a=before, b=after, autojunk=False).get_opcodes():
        if tag in {"insert", "replace"}:
            added += l - k
        if tag in {"delete", "replace"}:
            removed += j - i
    return {"added": added, "removed": removed, "churn": added + removed}


def leaves(value, prefix: str = "") -> dict:
    if isinstance(value, dict):
        return {key: item for name, child in sorted(value.items()) for key, item in leaves(child, f"{prefix}/{name}").items()}
    if isinstance(value, list):
        return {key: item for index, child in enumerate(value) for key, item in leaves(child, f"{prefix}/{index}").items()}
    return {prefix: value}


def object_changes(before: dict, after: dict) -> dict:
    added = sorted(after.keys() - before.keys())
    removed = sorted(before.keys() - after.keys())
    modified = sorted(key for key in before.keys() & after.keys() if before[key] != after[key])
    return {"added": len(added), "removed": len(removed), "modified": len(modified), "changed": len(added) + len(removed) + len(modified),
            "paths": {"added": added, "removed": removed, "modified": modified}}


def compare_file(before: Path, after: Path) -> dict:
    old = before.read_text(encoding="utf-8") if before.exists() else ""
    new = after.read_text(encoding="utf-8") if after.exists() else ""
    row = {"file": after.name, "changed": old != new, "before_sha256": digest(before) if before.exists() else None,
           "after_sha256": digest(after) if after.exists() else None, "before_bytes": len(old.encode()), "after_bytes": len(new.encode())}
    if after.suffix == ".py":
        old_lines, old_tokens = source_units(old)
        new_lines, new_tokens = source_units(new)
        row.update(sloc=churn(old_lines, new_lines), tokens=churn(old_tokens, new_tokens), installed_sloc=len(new_lines))
    elif after.suffix == ".jsonl":
        records = lambda text: {item["sample_id"]: item for item in map(json.loads, text.splitlines())}
        row["records"] = object_changes(records(old), records(new))
    elif after.name == "model.json":
        data = json.loads(new or old)
        row["parameters"] = sum(len(values) for values in data["weights"]) + len(data["bias"])
        row["thresholds"] = len(data["thresholds"])
    elif after.suffix == ".json":
        row["leaves"] = object_changes(leaves(json.loads(old or "{}")), leaves(json.loads(new or "{}")))
    return row


def snapshot_diff(before: Path, after: Path, patch_path: Path) -> list[dict]:
    names = sorted({path.name for root in [before, after] if root.exists() for path in root.iterdir() if path.is_file()})
    rows, patches = [], []
    for name in names:
        old_path, new_path = before / name, after / name
        rows.append(compare_file(old_path, new_path))
        # Generated model weights have hashes/bytes/parameter counts, not authored LOC.
        if name == "model.json":
            continue
        old = old_path.read_text(encoding="utf-8").splitlines(keepends=True) if old_path.exists() else []
        new = new_path.read_text(encoding="utf-8").splitlines(keepends=True) if new_path.exists() else []
        patches.extend(difflib.unified_diff(old, new, fromfile=f"before/{name}", tofile=f"after/{name}"))
    patch_path.parent.mkdir(parents=True, exist_ok=True)
    patch_path.write_text("".join(patches), encoding="utf-8", newline="\n")
    return rows


def sdk_sites(path: Path) -> int:
    return sum(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "submit"
               for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))))
