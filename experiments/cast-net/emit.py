#!/usr/bin/env python3
"""
Stage 3C — Accept-only EMIT (offline, no execution)

Reads preserved ACCEPT records only.
Produces a structured emit manifest (compile plan as data).
Does not execute content. Does not touch reject/unknown pools.
Does not access live /opt. Does not use network.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cast_net import ACCEPTED_DIR, RECORDS, load_admission

ROOT = Path(__file__).resolve().parent
EMIT_DIR = RECORDS / "emit"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def build_manifest() -> dict:
    known, reject, version = load_admission()
    entries = []
    if ACCEPTED_DIR.is_dir():
        for meta_path in sorted(ACCEPTED_DIR.glob("*.json")):
            meta = json.loads(meta_path.read_text())
            if meta.get("decision") != "accept":
                continue
            raw_path = meta_path.with_name(meta_path.name[:-5] + ".raw")
            entries.append(
                {
                    "identity": meta.get("identity"),
                    "content_hash": meta.get("content_hash"),
                    "kind": meta.get("kind"),
                    "source": meta.get("source"),
                    "size": meta.get("size"),
                    "meta": str(meta_path.relative_to(ROOT)),
                    "raw": str(raw_path.relative_to(ROOT)) if raw_path.exists() else None,
                    # Compile plan fields — data only, not executed
                    "compile": {
                        "admitted": True,
                        "admission_version": version,
                        "action": "plan_only",
                        "note": "no execution authority in Stage 3C",
                    },
                }
            )

    return {
        "emitted_at": utc_now(),
        "admission_version": version,
        "known_kinds": sorted(known),
        "reject_kinds": sorted(reject),
        "accept_count": len(entries),
        "entries": entries,
    }


def main() -> int:
    print("Stage 3C — Accept-only EMIT (no execution)")
    if not ACCEPTED_DIR.exists():
        print("No accepted records — run cast_net.py first")
        return 1

    manifest = build_manifest()
    EMIT_DIR.mkdir(parents=True, exist_ok=True)
    out = EMIT_DIR / "manifest.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n")

    print(f"Admission version: {manifest['admission_version']}")
    print(f"Accept entries:    {manifest['accept_count']}")
    for e in manifest["entries"]:
        print(f"  [PLAN] {e['identity']} kind={e['kind']} hash={e['content_hash'][:12]}")
    print(f"Manifest: {out.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
