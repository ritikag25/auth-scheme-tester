"""
1Password credential helpers with ambiguity detection.

When a 1Password item has multiple fields sharing the same label (e.g. two
OAuthClientId entries — one production, one sandbox) the fetch functions detect
the conflict and prompt the user interactively to pick the correct one.
"""
from __future__ import annotations
import json
import subprocess
from collections import defaultdict


def _mask(value: str) -> str:
    """Show only first 6 and last 4 chars of a secret."""
    if len(value) <= 12:
        return "*" * len(value)
    return value[:6] + "…" + value[-4:]


def fetch_op_item_raw(item_name: str, account: str) -> list[dict]:
    """Return the raw fields list from a 1Password item (preserves duplicates)."""
    result = subprocess.run(
        ["op", "item", "get", item_name, "--format=json", "--reveal", "--account", account],
        capture_output=True, timeout=120,
    )
    if result.returncode != 0:
        raise RuntimeError(result.stderr.decode(errors="replace")[:400])
    data = json.loads(result.stdout.decode("utf-8-sig"))
    return [
        f for f in data.get("fields", [])
        if f.get("label") and f.get("value")
    ]


def resolve_fields(
    fields: list[dict],
    auto_pick: int | None = None,
) -> dict[str, str]:
    """
    Collapse the fields list into {label: value}, detecting ambiguity.

    For any label that appears more than once:
    - If auto_pick is set (1-based index), silently pick that occurrence.
    - Otherwise prompt the user on stdin to choose.
    """
    by_label: dict[str, list[str]] = defaultdict(list)
    for f in fields:
        by_label[f["label"]].append(f["value"])

    resolved: dict[str, str] = {}
    for label, values in by_label.items():
        if len(values) == 1:
            resolved[label] = values[0]
        elif auto_pick is not None:
            idx = max(0, min(auto_pick - 1, len(values) - 1))
            print(f"  [AMBIGUOUS] '{label}': auto-picked entry {idx+1} of {len(values)}")
            resolved[label] = values[idx]
        else:
            print(f"\n  [AMBIGUOUS] '{label}' has {len(values)} entries in 1Password:")
            for i, v in enumerate(values, 1):
                print(f"    {i}) {_mask(v)}")
            while True:
                raw = input(f"  Pick 1-{len(values)}: ").strip()
                if raw.isdigit() and 1 <= int(raw) <= len(values):
                    resolved[label] = values[int(raw) - 1]
                    break
                print(f"  Invalid — enter a number between 1 and {len(values)}.")

    return resolved


def fetch_op_fields(
    item_name: str,
    account: str,
    auto_pick: int | None = None,
) -> dict[str, str]:
    """
    Fetch a 1Password item and return resolved {label: value}.
    Prompts interactively on duplicate labels unless auto_pick is given.
    auto_pick=1 → always pick the first occurrence (production in Square's case).
    """
    raw_fields = fetch_op_item_raw(item_name, account)
    return resolve_fields(raw_fields, auto_pick=auto_pick)
