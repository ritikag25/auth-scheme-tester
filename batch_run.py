"""
Batch auth testing across every connector that has a 1Password item.

  python batch_run.py discover [--products-file F]   → results/batch/discovery.json
  python batch_run.py run [--only A,B] [--interactive] [--max-items 3]
                                                      → results/batch/summary.json + per-job Excel

Both phases run in ONE process each, so each needs at most one 1Password approval.
Field values never leave this process; outputs contain item titles, section/field
labels, verdicts and masked errors only.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import mcp_server as srv                      # noqa: E402  (reuses the server's tool functions)
from src import op_mapping                    # noqa: E402

OUT = ROOT / "results" / "batch"
CDATA = Path("C:/Program Files/CData")
_FOLDER = re.compile(r"^CData JDBC Driver for (.+?) (\d{4})(_.*)?$")


EDITION = "jdbc"


def installed_products() -> dict[str, dict]:
    """product name → newest installed driver of EDITION (jar / ODBC name / DLL / module)."""
    from src import editions
    return {n: {"jar": t, "year": None} for n, t in editions.installed(EDITION).items()}


def discover(products_file: str | None) -> None:
    installed = installed_products()
    names = set(installed)
    if products_file:
        names |= {l.strip() for l in Path(products_file).read_text(encoding="utf-8").splitlines() if l.strip()}
    items = op_mapping.list_items()                       # one approval
    matches = op_mapping.match_items(sorted(names), items)
    out = {}
    for name in sorted(names):
        hits = [i["title"] for i in matches.get(name, [])]
        if not hits:
            continue
        inst = installed.get(name)
        out[name] = {"items": hits, "jar": inst["jar"] if inst else None,
                     "year": inst["year"] if inst else None}
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "discovery.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps({"vault_items": len(items), "products_checked": len(names),
                      "products_with_items": len(out),
                      "installed_with_items": sum(1 for v in out.values() if v["jar"]),
                      "not_installed_with_items": sorted(k for k, v in out.items() if not v["jar"])},
                     indent=2))


def _rank_items(product: str, titles: list[str]) -> list[str]:
    """Closest title first: exact name, then titles that start with it, then shortest."""
    norm = lambda x: re.sub(r"[^a-z0-9]", "", x.lower())
    p = norm(product)
    return sorted(dict.fromkeys(titles),
                  key=lambda t: (norm(t) != p, not norm(t).startswith(p), len(norm(t))))


def run(only: set[str] | None, interactive: bool, max_items: int, timeout_s: int, workers: int) -> None:
    import threading
    from concurrent.futures import ThreadPoolExecutor, as_completed

    disc = json.loads((OUT / "discovery.json").read_text(encoding="utf-8"))
    summary_path = OUT / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
    lock = threading.Lock()

    # 0. Resolve item titles to ids (titles can repeat) and fetch every item up front,
    #    serially, so the parallel phase only reads the cache: one approval in total.
    ids_by_title: dict[str, list[str]] = {}
    for it in op_mapping.list_items():
        ids_by_title.setdefault(it["title"], []).append(it["id"])
    wanted: dict[str, list[tuple[str, str]]] = {}      # product -> [(id, title)]
    for product, info in disc.items():
        if (only and product.lower() not in only) or not info.get("jar"):
            continue
        info["items"] = _rank_items(product, info["items"])
        pairs = [(i, t) for t in dict.fromkeys(info["items"]) for i in ids_by_title.get(t, [])]
        wanted[product] = pairs[:max_items]
    all_ids = [i for pairs in wanted.values() for i, _ in pairs]
    fetch_failed: dict[str, str] = {}
    for k in range(0, len(all_ids), 25):
        chunk = all_ids[k:k + 25]
        try:
            op_mapping.fetch_items(chunk)
        except Exception:
            for i in chunk:                     # isolate the item that breaks the batch call
                try:
                    op_mapping.fetch_items([i])
                except Exception as e:          # noqa: BLE001
                    fetch_failed[i] = str(e)[:200]
    print(f"Prefetched {len(all_ids) - len(fetch_failed)} items ({len(fetch_failed)} failed)", flush=True)

    # 1. Load drivers serially (inspection uses the in-process JVM).
    work = []
    for product, info in disc.items():
        if only and product.lower() not in only:
            continue
        if not info.get("jar"):
            continue
        loaded = json.loads(srv.load_driver(info["jar"], edition=EDITION))
        if "error" in loaded:
            summary[product] = {"status": "load failed", "error": loaded["error"]}
            continue
        summary[product] = {"status": "running", "edition": EDITION,
                            "driver_class": loaded.get("driver_class") or loaded.get("driver"),
                            "driver_version": loaded["driver_version"],
                            "schemes": loaded["supported_schemes"], "runs": [],
                            "items_not_tried": info["items"][max_items:]}
        for item_id, title in wanted.get(product, []):
            if item_id in fetch_failed:
                summary[product]["runs"].append({"item": title, "error": "1Password fetch failed: "
                                                 + fetch_failed[item_id]})
                continue
            work.append((product, loaded["driver_id"], item_id, title))
    _save(summary_path, summary)
    print(f"{len(work)} runs queued across {len({w[0] for w in work})} products", flush=True)

    # 2. Run tests in parallel (each case is its own JVM process anyway).
    def one(product, driver_id, item_id, item):
        t0 = time.time()
        try:
            res = json.loads(srv.run_tests(driver_id, op_item_names=[item_id], schemes="with_credentials",
                                           interactive=interactive, timeout_s=timeout_s))
        except Exception as e:  # noqa: BLE001
            res = {"error": f"{type(e).__name__}: {e}"}
        res["item"], res["seconds"] = item, round(time.time() - t0)
        return product, res

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(one, *w) for w in work]
        for n, fut in enumerate(as_completed(futs), 1):
            product, res = fut.result()
            with lock:
                summary[product]["runs"].append(res)
                if len(summary[product]["runs"]) >= len(wanted.get(product, [])):
                    summary[product]["status"] = "tested"
                _save(summary_path, summary)
            print(f"[{n}/{len(futs)}] {product} / {res['item']}: "
                  f"{res.get('summary') or res.get('error')}", flush=True)
    print(f"Summary: {summary_path}")


def _save(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("phase", choices=["discover", "run"])
    ap.add_argument("--products-file")
    ap.add_argument("--only", help="comma-separated product names from discovery.json")
    ap.add_argument("--interactive", action="store_true", help="allow browser sign-in schemes")
    ap.add_argument("--max-items", type=int, default=3)
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--edition", default="jdbc", help="jdbc | odbc | adonet")
    a = ap.parse_args()
    from src import editions as _ed
    EDITION = _ed.normalize_edition(a.edition)
    if EDITION != "jdbc":                       # keep each edition's batch files apart
        OUT = OUT / EDITION
    if a.phase == "discover":
        discover(a.products_file)
    else:
        run({x.strip().lower() for x in a.only.split(",")} if a.only else None,
            a.interactive, a.max_items, a.timeout, a.workers)
