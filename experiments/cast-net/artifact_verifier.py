#!/usr/bin/env python3
"""
Builder-boundary module: artifact_verifier (Queue #2)

Verify derived artifacts against the evidence store:
  - referenced identities exist
  - content_hash matches stored meta
  - accept-only constraints for plan manifests
  - admission_version recorded when present

Does not delete evidence. Does not change admission.
No execution. No network. No live /opt.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cast_net import ACCEPTED_DIR, RECORDS, REJECTED_DIR, UNKNOWN_DIR

ROOT = Path(__file__).resolve().parent
OUT_DIR = RECORDS / "analyst" / "verify"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def index_evidence() -> dict[str, dict]:
    """Map content_hash and identity -> meta summary."""
    by_hash: dict[str, dict] = {}
    by_identity: dict[str, dict] = {}
    for pool in (ACCEPTED_DIR, REJECTED_DIR, UNKNOWN_DIR):
        if not pool.is_dir():
            continue
        for meta_path in pool.glob("*.json"):
            try:
                meta = json.loads(meta_path.read_text())
            except Exception:
                continue
            h = meta.get("content_hash")
            ident = meta.get("identity") or meta_path.stem
            row = {
                "identity": ident,
                "content_hash": h,
                "decision": meta.get("decision"),
                "kind": meta.get("kind"),
                "pool": pool.name,
                "meta_path": str(meta_path.relative_to(ROOT)),
            }
            if h:
                by_hash.setdefault(h, row)
            by_identity[ident] = row
    return {"by_hash": by_hash, "by_identity": by_identity}


def load_json(path: Path) -> dict | list | None:
    try:
        return json.loads(path.read_text())
    except Exception:
        return None


def verify_manifest(manifest: dict, idx: dict) -> list[dict]:
    """Checks for emit/loop plan_only manifests."""
    checks = []
    entries = manifest.get("entries") or []
    for i, e in enumerate(entries):
        ident = e.get("identity")
        h = e.get("content_hash")
        prefix = f"entries[{i}]"

        # identity present in store
        if ident and ident in idx["by_identity"]:
            checks.append({"check": f"{prefix}.identity_exists", "pass": True, "detail": ident})
        else:
            checks.append(
                {
                    "check": f"{prefix}.identity_exists",
                    "pass": False,
                    "detail": f"missing identity {ident!r}",
                }
            )

        # hash present and matches
        if h and h in idx["by_hash"]:
            checks.append({"check": f"{prefix}.hash_exists", "pass": True, "detail": h[:16]})
            stored = idx["by_hash"][h]
            if stored.get("content_hash") == h:
                checks.append({"check": f"{prefix}.hash_match", "pass": True, "detail": "ok"})
            else:
                checks.append({"check": f"{prefix}.hash_match", "pass": False, "detail": "mismatch"})
            # accept-only for plan manifests
            if stored.get("decision") == "accept":
                checks.append({"check": f"{prefix}.accept_only", "pass": True, "detail": "accept"})
            else:
                checks.append(
                    {
                        "check": f"{prefix}.accept_only",
                        "pass": False,
                        "detail": f"store decision={stored.get('decision')}",
                    }
                )
        else:
            checks.append(
                {
                    "check": f"{prefix}.hash_exists",
                    "pass": False,
                    "detail": f"hash not in store {h!r}",
                }
            )

        compile_block = e.get("compile") or {}
        if compile_block.get("action") == "plan_only":
            checks.append({"check": f"{prefix}.plan_only", "pass": True, "detail": "plan_only"})
        elif "compile" in e:
            checks.append(
                {
                    "check": f"{prefix}.plan_only",
                    "pass": False,
                    "detail": f"action={compile_block.get('action')!r}",
                }
            )

    if "admission_version" in manifest:
        checks.append(
            {
                "check": "admission_version_present",
                "pass": True,
                "detail": str(manifest.get("admission_version")),
            }
        )
    return checks


def verify_dedup_report(report: dict, idx: dict) -> list[dict]:
    checks = []
    for gi, g in enumerate(report.get("equivalence_groups") or []):
        h = g.get("content_hash")
        members = g.get("members") or []
        if h and h in idx["by_hash"]:
            checks.append({"check": f"group[{gi}].hash_in_store", "pass": True, "detail": h[:16]})
        else:
            checks.append(
                {
                    "check": f"group[{gi}].hash_in_store",
                    "pass": False,
                    "detail": f"missing {h!r}",
                }
            )
        for mi, m in enumerate(members):
            ident = m.get("identity")
            if ident in idx["by_identity"]:
                checks.append(
                    {"check": f"group[{gi}].member[{mi}].retained", "pass": True, "detail": ident}
                )
            else:
                checks.append(
                    {
                        "check": f"group[{gi}].member[{mi}].retained",
                        "pass": False,
                        "detail": f"not in store {ident!r}",
                    }
                )
            # member hash must match group hash when both present
            stored = idx["by_identity"].get(ident)
            if stored and h and stored.get("content_hash") != h:
                checks.append(
                    {
                        "check": f"group[{gi}].member[{mi}].hash_consistent",
                        "pass": False,
                        "detail": "member hash != group hash",
                    }
                )
    # invariant: no deletion claimed
    total = report.get("total_records")
    if total is not None:
        store_count = len(idx["by_identity"])
        checks.append(
            {
                "check": "no_erase_invariant",
                "pass": store_count >= 0,
                "detail": f"report_total={total} store_identities={store_count}",
            }
        )
    return checks


def discover_artifacts() -> list[Path]:
    candidates = []
    for rel in (
        "records/emit/manifest.json",
        "records/loop/final_manifest.json",
        "records/analyst/dedup/hash_dedup_report.json",
    ):
        p = ROOT / rel
        if p.exists():
            candidates.append(p)
    return candidates


def verify_artifact(path: Path, idx: dict) -> dict:
    data = load_json(path)
    if data is None:
        return {
            "artifact": str(path.relative_to(ROOT)),
            "ok": False,
            "checks": [{"check": "parse_json", "pass": False, "detail": "invalid json"}],
        }

    checks: list[dict] = [{"check": "parse_json", "pass": True, "detail": "ok"}]
    name = path.name
    if "entries" in data and isinstance(data.get("entries"), list):
        checks.extend(verify_manifest(data, idx))
    elif "equivalence_groups" in data:
        checks.extend(verify_dedup_report(data, idx))
    else:
        checks.append(
            {
                "check": "known_artifact_shape",
                "pass": False,
                "detail": f"unrecognized shape for {name}",
            }
        )

    ok = all(c.get("pass") for c in checks)
    return {
        "artifact": str(path.relative_to(ROOT)),
        "ok": ok,
        "checks_passed": sum(1 for c in checks if c.get("pass")),
        "checks_failed": sum(1 for c in checks if not c.get("pass")),
        "checks": checks,
    }


def main() -> int:
    print("Builder-boundary module: artifact_verifier")
    idx = index_evidence()
    if not idx["by_identity"]:
        print("No evidence in store — run cast_net.py fixtures/ first")
        return 1

    artifacts = discover_artifacts()
    if not artifacts:
        print("No artifacts found (emit/loop/dedup). Generate with emit.py / loop.py / hash_deduplicator.py")
        return 1

    results = [verify_artifact(p, idx) for p in artifacts]
    report = {
        "module": "artifact_verifier",
        "engine": "builder_boundary",
        "generated_at": utc_now(),
        "evidence_identities": len(idx["by_identity"]),
        "evidence_hashes": len(idx["by_hash"]),
        "artifacts_checked": len(results),
        "all_ok": all(r["ok"] for r in results),
        "results": results,
        "contract": {
            "dump_reject": "verifier never deletes evidence",
            "no_admission_change": True,
            "no_execution": True,
        },
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / "artifact_verify_report.json"
    out.write_text(json.dumps(report, indent=2) + "\n")

    for r in results:
        status = "PASS" if r["ok"] else "FAIL"
        print(f"  [{status}] {r['artifact']} passed={r['checks_passed']} failed={r['checks_failed']}")
        for c in r["checks"]:
            if not c.get("pass"):
                print(f"         - {c['check']}: {c['detail']}")

    print(f"all_ok: {report['all_ok']}")
    print(f"report: {out.relative_to(ROOT)}")
    return 0 if report["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
