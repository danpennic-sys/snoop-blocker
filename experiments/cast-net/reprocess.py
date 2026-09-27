#!/usr/bin/env python3
"""
Stage 3B — Reprocess preserved pool (offline)

Reads records/{rejected,unknown,accepted} raw sidecars.
Re-runs identify + classify with the *current* classifier.
Writes a reprocess report. Does not execute content.
Does not require casting the net again.

No live /opt. No network. No execution authority.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import cast_net
from cast_net import (
    ACCEPTED_DIR,
    RECORDS,
    REJECTED_DIR,
    UNKNOWN_DIR,
    classify,
    content_hash,
    identify_kind,
    load_admission,
)

ROOT = Path(__file__).resolve().parent
REPROCESS_DIR = RECORDS / "reprocess"


def refresh_admission():
    """Reload versioned admission from disk so capability expansion is durable."""
    known, reject, version = load_admission()
    cast_net.KNOWN_KINDS = known
    cast_net.REJECT_KINDS = reject
    cast_net.ADMISSION_VERSION = version
    return version



@dataclass
class ReprocessResult:
    source_meta: str
    source_raw: str
    prior_decision: str
    prior_kind: str
    prior_hash: str
    new_kind: str
    new_decision: str
    new_reason: str
    hash_match: bool
    decision_changed: bool
    reprocessed_at: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def iter_pool_metas(pools: list[Path]):
    for pool in pools:
        if not pool.is_dir():
            continue
        for meta in sorted(pool.glob("*.json")):
            raw = meta.with_suffix(".raw")
            if not raw.exists():
                # try pattern hash_name.raw
                candidates = list(pool.glob(meta.stem.split("_")[0] + "*.raw"))
                raw = candidates[0] if candidates else meta.with_name(meta.stem + ".raw")
            if not raw.exists():
                # sibling: same stem .raw written by cast_net as base.raw
                alt = meta.parent / (meta.name.replace(".json", ".raw"))
                raw = alt if alt.exists() else raw
            yield meta, raw


def load_meta(path: Path) -> dict:
    return json.loads(path.read_text())


def reprocess_one(meta_path: Path, raw_path: Path) -> ReprocessResult | None:
    if not raw_path.exists():
        print(f"  [SKIP] missing raw for {meta_path.name}")
        return None

    meta = load_meta(meta_path)
    data = raw_path.read_bytes()
    digest = content_hash(data)
    hash_match = digest == meta.get("content_hash")

    # Reconstruct a path-like name for identify_kind
    source_name = Path(meta.get("source", meta_path.stem)).name
    fake_path = Path(source_name)
    kind, note = identify_kind(fake_path, data)
    decision, reason = classify(kind, note)

    prior_decision = meta.get("decision", "unknown")
    changed = decision != prior_decision

    return ReprocessResult(
        source_meta=str(meta_path.relative_to(ROOT)),
        source_raw=str(raw_path.relative_to(ROOT)),
        prior_decision=prior_decision,
        prior_kind=meta.get("kind", ""),
        prior_hash=meta.get("content_hash", ""),
        new_kind=kind,
        new_decision=decision,
        new_reason=reason,
        hash_match=hash_match,
        decision_changed=changed,
        reprocessed_at=utc_now(),
    )


def run(pools: list[Path] | None = None) -> dict:
    version = refresh_admission()
    print(f"Admission version: {version}")
    if pools is None:
        pools = [REJECTED_DIR, UNKNOWN_DIR, ACCEPTED_DIR]

    results: list[ReprocessResult] = []
    for meta_path, raw_path in iter_pool_metas(pools):
        # Prefer exact sibling .raw from cast_net naming
        sibling = meta_path.with_name(meta_path.name[:-5] + ".raw")  # strip .json
        if sibling.exists():
            raw_path = sibling
        rec = reprocess_one(meta_path, raw_path)
        if rec:
            results.append(rec)
            flag = "CHANGED" if rec.decision_changed else "same"
            print(
                f"  [{flag:7}] {rec.prior_decision} → {rec.new_decision} "
                f"kind={rec.prior_kind}→{rec.new_kind} hash_ok={rec.hash_match} "
                f"{Path(rec.source_meta).name}"
            )

    REPROCESS_DIR.mkdir(parents=True, exist_ok=True)
    report = {
        "reprocessed_at": utc_now(),
        "total": len(results),
        "changed": sum(1 for r in results if r.decision_changed),
        "hash_mismatches": sum(1 for r in results if not r.hash_match),
        "by_new_decision": {
            "accept": sum(1 for r in results if r.new_decision == "accept"),
            "reject": sum(1 for r in results if r.new_decision == "reject"),
            "unknown": sum(1 for r in results if r.new_decision == "unknown"),
        },
        "results": [asdict(r) for r in results],
    }
    out = REPROCESS_DIR / f"report_{utc_now().replace(':', '').replace('-', '')[:15]}.json"
    # simpler stable name for smoke
    out = REPROCESS_DIR / "latest_report.json"
    out.write_text(json.dumps(report, indent=2) + "\n")
    print()
    print(f"Report: {out.relative_to(ROOT)}")
    print(json.dumps({k: report[k] for k in ("total", "changed", "hash_mismatches", "by_new_decision")}, indent=2))
    return report


def main(argv: list[str]) -> int:
    print("Stage 3B — Reprocess preserved pool (no second cast)")
    print(f"Records root: {RECORDS}")
    if not RECORDS.exists():
        print("No records/ yet — run cast_net.py fixtures/ first")
        return 1

    pools = [REJECTED_DIR, UNKNOWN_DIR, ACCEPTED_DIR]
    if len(argv) > 1:
        pools = [Path(a) for a in argv[1:]]

    run(pools)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
