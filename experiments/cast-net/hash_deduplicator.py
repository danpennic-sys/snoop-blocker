#!/usr/bin/env python3
"""
Analyst module: hash_deduplicator (Queue #1)

preserved evidence → group by content_hash → deterministic ordering
  → equivalence relationships → retain every source record

Evidence Contract I/O. Dump Reject: never deletes.
No admission changes. No execution. No network. No live /opt.
"""

from __future__ import annotations

import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from cast_net import ACCEPTED_DIR, RECORDS, REJECTED_DIR, UNKNOWN_DIR

ROOT = Path(__file__).resolve().parent
OUT_DIR = RECORDS / "analyst" / "dedup"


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
            rows.append(
                {
                    "identity": meta_path.stem,
                    "content_hash": None,
                    "disposition": "unknown",
                    "pool": pool_name,
                    "meta_path": str(meta_path.relative_to(ROOT)),
                    "load_error": str(e),
                }
            )
            continue
        rows.append(
            {
                "identity": meta.get("identity") or meta_path.stem,
                "content_hash": meta.get("content_hash"),
                "disposition": meta.get("decision") or meta.get("disposition"),
                "kind": meta.get("kind"),
                "source": meta.get("source"),
                "size": meta.get("size"),
                "pool": pool_name,
                "meta_path": str(meta_path.relative_to(ROOT)),
                "provenance": {
                    "source": meta.get("source"),
                    "pool": pool_name,
                    "ingested_at": meta.get("ingested_at"),
                },
            }
        )
    return rows


def deduplicate(rows: list[dict]) -> dict:
    """
    Group by content_hash. Canonical identity = lexicographically smallest
    identity among members with that hash. All members retained.
    """
    by_hash: dict[str, list[dict]] = defaultdict(list)
    no_hash: list[dict] = []

    for r in rows:
        h = r.get("content_hash")
        if not h:
            no_hash.append(r)
            continue
        by_hash[h].append(r)

    groups = []
    for h in sorted(by_hash.keys()):
        members = sorted(by_hash[h], key=lambda m: (m["identity"], m["meta_path"]))
        canonical = members[0]["identity"]
        groups.append(
            {
                "content_hash": h,
                "canonical_identity": canonical,
                "member_count": len(members),
                "is_duplicate_group": len(members) > 1,
                "members": [
                    {
                        "identity": m["identity"],
                        "disposition": m.get("disposition"),
                        "kind": m.get("kind"),
                        "source": m.get("source"),
                        "pool": m.get("pool"),
                        "meta_path": m.get("meta_path"),
                        "provenance": m.get("provenance"),
                        "is_canonical": m["identity"] == canonical,
                    }
                    for m in members
                ],
                "equivalence": {
                    "relation": "same_content_hash",
                    "members": [m["identity"] for m in members],
                },
            }
        )

    # Deterministic: groups already sorted by hash; members by identity
    return {
        "module": "hash_deduplicator",
        "engine": "analyst",
        "generated_at": utc_now(),
        "capability_note": "pure hash equality; no admission change",
        "total_records": len(rows),
        "groups": len(groups),
        "duplicate_groups": sum(1 for g in groups if g["is_duplicate_group"]),
        "unique_hashes": len(groups),
        "records_without_hash": len(no_hash),
        "no_hash_identities": [r["identity"] for r in sorted(no_hash, key=lambda x: x["identity"])],
        "equivalence_groups": groups,
        "contract": {
            "input": ["identity", "content_hash", "provenance", "payload/reference via meta"],
            "output": ["result", "evidence", "disposition=n/a", "reason", "derived_artifacts"],
            "dump_reject": "all source records retained; none deleted",
        },
    }


def main() -> int:
    print("Analyst module: hash_deduplicator")
    if not RECORDS.exists():
        print("No records/ — run cast_net.py fixtures/ first")
        return 1

    rows = load_records()
    if not rows:
        print("No evidence metas found under records/{accepted,rejected,unknown}")
        return 1

    report = deduplicate(rows)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "hash_dedup_report.json"
    out.write_text(json.dumps(report, indent=2) + "\n")

    print(f"total_records:     {report['total_records']}")
    print(f"unique_hashes:     {report['unique_hashes']}")
    print(f"duplicate_groups:  {report['duplicate_groups']}")
    print(f"without_hash:      {report['records_without_hash']}")
    for g in report["equivalence_groups"]:
        if g["is_duplicate_group"]:
            ids = ", ".join(g["equivalence"]["members"])
            print(f"  DUP hash={g['content_hash'][:12]}… canonical={g['canonical_identity']} members=[{ids}]")
    print(f"report: {out.relative_to(ROOT)}")
    print("all source records retained")
    return 0


if __name__ == "__main__":
    sys.exit(main())
