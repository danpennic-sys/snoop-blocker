#!/usr/bin/env python3
"""
Stage 3A — Open Ingest / Dump Reject (offline)

input → identify → hash → classify → accept | reject | unknown
                              ↓
                    REJECT RECORD (preserved)

No execution of accepted content.
No live /opt access.
No network.
Baseline packaging untouched.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
RECORDS = ROOT / "records"
ACCEPTED_DIR = RECORDS / "accepted"
REJECTED_DIR = RECORDS / "rejected"
UNKNOWN_DIR = RECORDS / "unknown"
ADMISSION_FILE = ROOT / "admission.json"

# Defaults if admission.json missing (conservative)
_DEFAULT_KNOWN = {"policy_json", "plain_text", "rule_snippet"}
_DEFAULT_REJECT = {"executable", "shell_script", "binary", "network_hint"}


def load_admission() -> tuple[set[str], set[str], int]:
    """Load versioned admission policy from disk. Compiler capability is explicit."""
    if not ADMISSION_FILE.exists():
        return set(_DEFAULT_KNOWN), set(_DEFAULT_REJECT), 0
    data = json.loads(ADMISSION_FILE.read_text())
    known = set(data.get("known_kinds", _DEFAULT_KNOWN))
    reject = set(data.get("reject_kinds", _DEFAULT_REJECT))
    version = int(data.get("version", 0))
    return known, reject, version


KNOWN_KINDS, REJECT_KINDS, ADMISSION_VERSION = load_admission()


@dataclass
class IngestRecord:
    identity: str
    content_hash: str
    kind: str
    decision: str  # accept | reject | unknown
    reason: str
    source: str
    size: int
    ingested_at: str
    preview: str


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def content_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def identity_for(source: str, digest: str) -> str:
    """Stable identity: source stem + short hash (not a secret)."""
    stem = Path(source).name.replace(" ", "_")
    return f"{stem}:{digest[:12]}"


def identify_kind(path: Path, data: bytes) -> tuple[str, str]:
    """
    Conservative kind detection.
    Returns (kind, note).
    """
    name = path.name.lower()
    text_sample = ""
    try:
        text_sample = data[:512].decode("utf-8")
    except UnicodeDecodeError:
        return "binary", "non-utf8 payload"

    # Explicit reject signals
    if name.endswith((".sh", ".bash", ".zsh")):
        return "shell_script", "shell script extension"
    if name.endswith((".exe", ".bin", ".so", ".dll")):
        return "executable", "binary/executable extension"
    if data[:4] in (b"\x7fELF", b"MZ\x90\x00", b"\xca\xfe\xba\xbe"):
        return "binary", "magic indicates binary"

    lower = text_sample.lower()
    if "http://" in lower or "https://" in lower or "dns:" in lower:
        return "network_hint", "contains network locator"

    # Acceptable offline kinds only (conservative)
    if name.endswith(".json") or (text_sample.strip().startswith("{") and "disrupt_mode" in text_sample):
        return "policy_json", "json/policy-shaped"
    if name.endswith((".txt", ".md", ".rule")):
        return "plain_text", "text extension"
    if "rule" in name or text_sample.strip().startswith("# rule"):
        return "rule_snippet", "rule-shaped text"

    # Code/other languages: not admitted yet — UNKNOWN, not silent drop
    if name.endswith((".py", ".js", ".c", ".go", ".rs")):
        return "source_code", "source not in admit list"

    return "unknown_blob", "unclassified"


def classify(kind: str, note: str) -> tuple[str, str]:
    """
    Returns (decision, reason).
    ACCEPT only for KNOWN_KINDS.
    REJECT for explicit reject kinds.
    UNKNOWN otherwise — still preserved.
    """
    if kind in REJECT_KINDS:
        return "reject", f"deliberately excluded: {kind} ({note})"
    if kind in KNOWN_KINDS:
        return "accept", f"admitted: {kind} ({note})"
    return "unknown", f"not understood: {kind} ({note})"


def record_dir(decision: str) -> Path:
    if decision == "accept":
        return ACCEPTED_DIR
    if decision == "reject":
        return REJECTED_DIR
    return UNKNOWN_DIR


def preserve(record: IngestRecord, raw: bytes) -> Path:
    """Write reject/accept/unknown record + raw sidecar. Nothing vanishes."""
    dest = record_dir(record.decision)
    dest.mkdir(parents=True, exist_ok=True)
    base = f"{record.content_hash[:16]}_{Path(record.source).name}"
    meta_path = dest / f"{base}.json"
    raw_path = dest / f"{base}.raw"
    meta_path.write_text(json.dumps(asdict(record), indent=2) + "\n")
    raw_path.write_bytes(raw)
    return meta_path


def ingest_file(path: Path) -> IngestRecord:
    data = path.read_bytes()
    digest = content_hash(data)
    ident = identity_for(str(path), digest)
    kind, note = identify_kind(path, data)
    decision, reason = classify(kind, note)
    preview = ""
    try:
        preview = data[:120].decode("utf-8", errors="replace").replace("\n", " ")
    except Exception:
        preview = "<binary>"

    rec = IngestRecord(
        identity=ident,
        content_hash=digest,
        kind=kind,
        decision=decision,
        reason=reason,
        source=str(path),
        size=len(data),
        ingested_at=utc_now(),
        preview=preview,
    )
    meta = preserve(rec, data)
    print(f"[{decision.upper():7}] {ident} kind={kind} → {meta.relative_to(ROOT)}")
    return rec


def ingest_path(target: Path) -> list[IngestRecord]:
    results: list[IngestRecord] = []
    if target.is_file():
        results.append(ingest_file(target))
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix != ".json" or (p.is_file() and "records" not in p.parts):
                # skip our own record outputs if nested
                if RECORDS in p.parents or p.parent == RECORDS:
                    continue
                if p.is_file():
                    results.append(ingest_file(p))
    else:
        raise FileNotFoundError(target)
    return results


def summary(records: list[IngestRecord]) -> dict[str, Any]:
    counts = {"accept": 0, "reject": 0, "unknown": 0}
    for r in records:
        counts[r.decision] = counts.get(r.decision, 0) + 1
    return {
        "total": len(records),
        "counts": counts,
        "records_root": str(RECORDS),
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: cast_net.py <file-or-dir> [more...]")
        print("Offline ingest only. Accept/reject/unknown all preserved under records/.")
        return 2

    all_recs: list[IngestRecord] = []
    for arg in argv[1:]:
        target = Path(arg)
        all_recs.extend(ingest_path(target))

    s = summary(all_recs)
    print()
    print(json.dumps(s, indent=2))
    # Fail closed only on hard errors; rejects are success-with-record
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
