#!/usr/bin/env python3
"""
Stage 3D — Bounded Reclassification Loop (offline)

CAST → INGEST → CLASSIFY → PRESERVE → REPROCESS → …
  → NEW CAPABILITY (external only) → RECLASSIFY → EMIT PLAN → STOP

Loop controller tracks:
  max passes | unchanged-hash | changed-record count |
  capability version | termination reason | final manifest

Rules:
  - Same preserved identity / content hash every pass
  - Original evidence (.raw) never modified
  - No recursive self-expansion of admission
  - No execution, no network, no live /opt
  - Stops when: no classification changes | max passes | human admission required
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
from emit import build_manifest
from reprocess import refresh_admission

ROOT = Path(__file__).resolve().parent
LOOP_DIR = RECORDS / "loop"
DEFAULT_MAX_PASSES = 3


@dataclass
class PassResult:
    pass_number: int
    admission_version: int
    total: int
    changed: int
    hash_mismatches: int
    by_decision: dict
    decisions: list  # per-record snapshot


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sibling_raw(meta_path: Path) -> Path:
    return meta_path.with_name(meta_path.name[:-5] + ".raw")


def iter_all_metas():
    for pool in (REJECTED_DIR, UNKNOWN_DIR, ACCEPTED_DIR):
        if not pool.is_dir():
            continue
        for meta in sorted(pool.glob("*.json")):
            yield meta


def classify_pool() -> tuple[list[dict], int, int]:
    """
    Reclassify all preserved records using current admission.
    Does not write back over original meta (evidence permanent).
    Returns (decision_rows, changed_vs_meta, hash_mismatches).
    """
    rows = []
    changed = 0
    hash_mismatches = 0
    for meta_path in iter_all_metas():
        meta = json.loads(meta_path.read_text())
        raw_path = sibling_raw(meta_path)
        if not raw_path.exists():
            continue
        data = raw_path.read_bytes()
        digest = content_hash(data)
        hash_ok = digest == meta.get("content_hash")
        if not hash_ok:
            hash_mismatches += 1

        source_name = Path(meta.get("source", meta_path.stem)).name
        kind, note = identify_kind(Path(source_name), data)
        decision, reason = classify(kind, note)
        prior = meta.get("decision", "unknown")
        if decision != prior:
            changed += 1

        rows.append(
            {
                "identity": meta.get("identity"),
                "content_hash": meta.get("content_hash"),
                "hash_ok": hash_ok,
                "prior_decision": prior,
                "new_decision": decision,
                "prior_kind": meta.get("kind"),
                "new_kind": kind,
                "reason": reason,
                "changed": decision != prior,
                "meta": str(meta_path.relative_to(ROOT)),
            }
        )
    return rows, changed, hash_mismatches


def summarize(rows: list[dict]) -> dict:
    by = {"accept": 0, "reject": 0, "unknown": 0}
    for r in rows:
        d = r["new_decision"]
        by[d] = by.get(d, 0) + 1
    return by


def run_loop(max_passes: int = DEFAULT_MAX_PASSES) -> dict:
    LOOP_DIR.mkdir(parents=True, exist_ok=True)
    passes: list[dict] = []
    termination = "max_passes"
    last_changed = None

    print("Stage 3D — Bounded Reclassification Loop")
    print(f"max_passes={max_passes}")

    for n in range(1, max_passes + 1):
        version = refresh_admission()
        rows, changed, hash_mismatches = classify_pool()
        by = summarize(rows)
        pr = PassResult(
            pass_number=n,
            admission_version=version,
            total=len(rows),
            changed=changed,
            hash_mismatches=hash_mismatches,
            by_decision=by,
            decisions=rows,
        )
        passes.append(asdict(pr))
        print(
            f"  pass={n} admission_v={version} total={len(rows)} "
            f"changed={changed} hash_mismatches={hash_mismatches} "
            f"by={by}"
        )
        last_changed = changed

        # Fail closed on hash integrity
        if hash_mismatches > 0:
            termination = "hash_mismatch"
            print("  STOP: hash mismatch — evidence integrity failed")
            break

        # Stable classifications under current capability
        if changed == 0:
            termination = "no_classification_change"
            print("  STOP: no classifications changed")
            break

        # Capability did not change between passes → further loops won't help
        # without human admission bump. Avoid silent self-expansion.
        if n < max_passes:
            # Detect if admission file version is static (always true unless human edits)
            # If changed > 0 but admission unchanged, next pass will repeat same result → stop
            next_version = refresh_admission()
            if next_version == version:
                termination = "capability_requires_human_admission"
                print(
                    "  STOP: classifications differ from stored meta, "
                    "but admission version unchanged — human admission required to progress"
                )
                break

        if n == max_passes:
            termination = "max_passes"

    # Final accept-only emit (plan_only) — gated, no execution
    manifest = build_manifest()
    emit_path = LOOP_DIR / "final_manifest.json"
    emit_path.write_text(json.dumps(manifest, indent=2) + "\n")

    controller = {
        "loop_completed_at": utc_now(),
        "max_passes": max_passes,
        "passes_run": len(passes),
        "termination_reason": termination,
        "capability_version_final": refresh_admission(),
        "last_changed_record_count": last_changed,
        "passes": passes,
        "final_manifest": str(emit_path.relative_to(ROOT)),
        "rules": {
            "evidence_immutable": True,
            "no_self_expansion": True,
            "no_execution": True,
            "no_network": True,
            "no_live_opt": True,
        },
    }
    out = LOOP_DIR / "loop_report.json"
    out.write_text(json.dumps(controller, indent=2) + "\n")

    print()
    print(f"termination: {termination}")
    print(f"report:      {out.relative_to(ROOT)}")
    print(f"manifest:    {emit_path.relative_to(ROOT)}")
    print(f"emit accepts: {manifest.get('accept_count', 0)} (plan_only)")
    return controller


def main(argv: list[str]) -> int:
    max_passes = DEFAULT_MAX_PASSES
    if len(argv) > 1:
        max_passes = int(argv[1])
    if not RECORDS.exists() or not any(
        (RECORDS / p).exists() for p in ("accepted", "rejected", "unknown")
    ):
        print("No preserved pool — run cast_net.py fixtures/ first")
        return 1
    run_loop(max_passes=max_passes)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
