#!/usr/bin/env python3
"""
Analyst module: provenance_analyzer (Queue #3)

Normalize and validate provenance on preserved evidence.
Detect gaps and cycles. Never deletes records.
No admission change. No execution. No network. No live /opt.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cast_net import ACCEPTED_DIR, RECORDS, REJECTED_DIR, UNKNOWN_DIR

ROOT = Path(__file__).resolve().parent
OUT_DIR = RECORDS / "analyst" / "provenance"

REQUIRED_FIELDS = ("source", "pool")
OPTIONAL_FIELDS = ("ingested_at", "parent", "parent_hash", "origin")
MAX_WALK = 256
MAX_FIELD = 512

def _clean_str(value) -> str | None:
    if not isinstance(value, str):
        return None
    s = value.strip()
    if not s or len(s) > MAX_FIELD:
        return None
    if any(ord(c) < 32 for c in s):
        return None
    return s

def _suspicious_source(src: str | None) -> bool:
    if not src:
        return False
    return ".." in src or src.startswith("/") or "\\" in src


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def iter_metas():
    for pool in (ACCEPTED_DIR, REJECTED_DIR, UNKNOWN_DIR):
        if not pool.is_dir():
            continue
        for meta in sorted(pool.glob("*.json")):
            yield pool.name, meta


def load_records() -> list[dict]:
    rows = []
    for pool_name, meta_path in iter_metas():
        try:
            meta = json.loads(meta_path.read_text())
        except Exception as e:
            rows.append({
                "identity": meta_path.stem,
                "content_hash": None,
                "pool": pool_name,
                "meta_path": str(meta_path.relative_to(ROOT)),
                "load_error": str(e),
                "provenance": {},
            })
            continue
        prov = {
            "source": meta.get("source"),
            "pool": pool_name,
            "ingested_at": meta.get("ingested_at"),
            "parent": meta.get("parent"),
            "parent_hash": meta.get("parent_hash"),
            "origin": meta.get("origin"),
        }
        rows.append({
            "identity": meta.get("identity") or meta_path.stem,
            "content_hash": meta.get("content_hash"),
            "disposition": meta.get("decision") or meta.get("disposition"),
            "kind": meta.get("kind"),
            "meta_path": str(meta_path.relative_to(ROOT)),
            "provenance": prov,
        })
    return rows


def analyze(rows: list[dict]) -> dict:
    gaps = []
    normalized = []
    type_errors = []
    hash_mismatches = []
    collisions = []

    # Identity index: identity -> list of records (no last-wins)
    by_identity: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        ident = r.get("identity")
        if ident:
            by_identity[ident].append(r)

    # Collisions: same identity, different meta or hash
    for ident, group in sorted(by_identity.items()):
        if len(group) > 1:
            hashes = {g.get("content_hash") for g in group}
            paths = [g.get("meta_path") for g in group]
            collisions.append({
                "identity": ident,
                "count": len(group),
                "hashes": sorted(h for h in hashes if h),
                "meta_paths": paths,
                "ambiguous": len(hashes) > 1,
            })

    # Parent edges (string parents only)
    edges = defaultdict(list)
    for r in rows:
        ident = r.get("identity")
        parent = (r.get("provenance") or {}).get("parent")
        if parent is None or parent == "":
            continue
        if not isinstance(parent, str):
            type_errors.append({
                "identity": ident,
                "parent_type": type(parent).__name__,
                "meta_path": r.get("meta_path"),
            })
            continue
        cleaned = _clean_str(parent)
        if cleaned is None:
            type_errors.append({
                "identity": ident,
                "parent_type": "invalid_string",
                "meta_path": r.get("meta_path"),
            })
            continue
        if ident and cleaned:
            edges[ident].append(cleaned)

    def has_cycle(start: str) -> bool:
        seen = set()
        stack = [start]
        steps = 0
        while stack:
            if steps > MAX_WALK:
                return True  # fail-closed: treat unbounded as cycle
            steps += 1
            node = stack.pop()
            if node in seen:
                return True
            seen.add(node)
            for nxt in edges.get(node, []):
                if isinstance(nxt, str):
                    stack.append(nxt)
        return False

    cycles = []
    for ident in sorted(edges.keys()):
        if has_cycle(ident):
            cycles.append(ident)

    identities = set(by_identity.keys())
    dangling = []

    for r in sorted(rows, key=lambda x: (x.get("identity") or "", x.get("meta_path") or "")):
        prov = r.get("provenance") or {}
        missing = [f for f in REQUIRED_FIELDS if not prov.get(f)]
        if missing:
            gaps.append({
                "identity": r.get("identity"),
                "missing": missing,
                "meta_path": r.get("meta_path"),
            })
        parent = prov.get("parent")
        parent_is_str = isinstance(parent, str) and parent != ""
        parent_dangling = parent_is_str and parent not in identities
        if parent_dangling:
            dangling.append({
                "identity": r.get("identity"),
                "parent": parent,
                "meta_path": r.get("meta_path"),
            })

        # parent_hash verification (only when parent resolves uniquely)
        parent_hash_ok = None
        parent_hash_note = None
        declared_ph = prov.get("parent_hash")
        if parent_is_str and not parent_dangling:
            parents = by_identity.get(parent, [])
            if len(parents) == 1 and declared_ph:
                actual = parents[0].get("content_hash")
                parent_hash_ok = (actual == declared_ph)
                if not parent_hash_ok:
                    hash_mismatches.append({
                        "identity": r.get("identity"),
                        "parent": parent,
                        "declared_parent_hash": declared_ph,
                        "actual_parent_hash": actual,
                        "meta_path": r.get("meta_path"),
                    })
                    parent_hash_note = "mismatch"
                else:
                    parent_hash_note = "ok"
            elif len(parents) > 1 and declared_ph:
                parent_hash_note = "ambiguous_parent"
            elif declared_ph and parent_dangling:
                parent_hash_note = "dangling"
        elif declared_ph and parent_dangling:
            parent_hash_note = "dangling"

        normalized.append({
            "identity": r.get("identity"),
            "content_hash": r.get("content_hash"),
            "disposition": r.get("disposition"),
            "kind": r.get("kind"),
            "meta_path": r.get("meta_path"),
            "provenance": {
                k: prov.get(k) for k in (*REQUIRED_FIELDS, *OPTIONAL_FIELDS) if prov.get(k) is not None
            },
            "gap": bool(missing),
            "in_cycle": r.get("identity") in cycles,
            "parent_dangling": parent_dangling,
            "parent_hash_ok": parent_hash_ok,
            "parent_hash_note": parent_hash_note,
            "identity_collision": len(by_identity.get(r.get("identity") or "", [])) > 1,
            "pool_source": "directory",
            "source_suspicious": _suspicious_source(prov.get("source") if isinstance(prov.get("source"), str) else None),
        })

    return {
        "module": "provenance_analyzer",
        "engine": "analyst",
        "generated_at": utc_now(),
        "capability_note": "normalize + gap/cycle/hash/collision; no admission change",
        "total_records": len(rows),
        "records_with_gaps": len(gaps),
        "cycle_count": len(cycles),
        "cycles": sorted(set(cycles)),
        "dangling_parents": len(dangling),
        "dangling": dangling,
        "type_errors": type_errors,
        "hash_mismatches": hash_mismatches,
        "identity_collisions": collisions,
        "gaps": gaps,
        "normalized": normalized,
        "integrity": {
            "max_walk": MAX_WALK,
            "max_field": MAX_FIELD,
            "fail_closed_unbounded": True,
            "identity_index": "multi",
            "pool_source": "directory",
        },
        "contract": {
            "input": ["identity", "content_hash", "provenance", "payload/reference via meta"],
            "output": ["result", "evidence", "disposition=n/a", "reason", "derived_artifacts"],
            "dump_reject": "all source records retained; none deleted",
        },
    }


def main() -> int:
    print("Analyst module: provenance_analyzer")
    if not RECORDS.exists():
        print("No records/ — run cast_net.py fixtures/ first")
        return 1

    rows = load_records()
    if not rows:
        print("No evidence metas found under records/{accepted,rejected,unknown}")
        return 1

    report = analyze(rows)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "provenance_report.json"
    out.write_text(json.dumps(report, indent=2) + "\n")

    print(f"total_records:     {report['total_records']}")
    print(f"records_with_gaps: {report['records_with_gaps']}")
    print(f"cycles:            {report['cycle_count']}")
    if report["gaps"]:
        print("  gaps:")
        for g in report["gaps"][:10]:
            print(f"    {g['identity']}: missing {g['missing']}")
    if report["cycles"]:
        print("  cycles:", ", ".join(report["cycles"]))
    if report.get("dangling"):
        print("  dangling parents:")
        for d in report["dangling"][:10]:
            print(f"    {d['identity']} -> {d['parent']}")
    if report.get("type_errors"):
        print("  type errors:")
        for te in report["type_errors"][:10]:
            print(f"    {te['identity']}: parent is {te['parent_type']}")
    if report.get("hash_mismatches"):
        print("  hash mismatches:")
        for hm in report["hash_mismatches"][:10]:
            print(f"    {hm['identity']} parent={hm['parent']} declared={hm['declared_parent_hash']} actual={hm['actual_parent_hash']}")
    if report.get("identity_collisions"):
        print("  identity collisions:")
        for c in report["identity_collisions"][:10]:
            print(f"    {c['identity']} count={c['count']} ambiguous={c['ambiguous']}")
    print(f"report: {out.relative_to(ROOT)}")
    print("all source records retained")
    return 0


if __name__ == "__main__":
    sys.exit(main())
