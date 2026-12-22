"""Queue #3 provenance_analyzer (Analyst Engine).

Normalizes/validates provenance, reports gaps and cycles as findings.
Malformed provenance schema is rejected (derived finding only); source
records are never mutated, deleted, or replaced. No admission change,
no execution, no network. Deterministic output.
"""
import hashlib, json, os, sys, tempfile

SCHEMA_VERSION = "provenance/v1"
# Chain entries are provenance, not a side channel for admission claims.
RESERVED_CHAIN_KEYS = {"admission", "admitted", "admit", "approval",
                       "approved", "disposition", "verdict"}

def _norm_str(v):
    return v.strip() if isinstance(v, str) else v

def normalize_provenance(prov):
    """Return (normalized, errors). Errors => malformed schema."""
    errors = []
    if not isinstance(prov, dict):
        return None, ["provenance must be an object"]
    allowed = {"source", "parents", "captured_at", "capability_version", "chain"}
    unknown = sorted(set(prov) - allowed,
                     key=lambda k: (not isinstance(k, str), str(k)))
    if unknown:
        errors.append(f"unknown provenance fields: {unknown} (schema extension requires admission)")
    source = _norm_str(prov.get("source"))
    if not isinstance(source, str) or not source:
        errors.append("provenance.source must be a non-empty string")
    parents = prov.get("parents", [])
    if not isinstance(parents, list) or any(not isinstance(p, str) or not p.strip() for p in parents):
        errors.append("provenance.parents must be a list of non-empty strings")
        parents = []
    for field in ("captured_at", "capability_version"):
        v = prov.get(field)
        if v is not None and not isinstance(v, str):
            errors.append(f"provenance.{field} must be a string")
    chain = prov.get("chain", [])
    if not isinstance(chain, list) or any(not isinstance(c, dict) for c in chain):
        errors.append("provenance.chain must be a list of objects")
        chain = []
    else:
        bad_entry = reserved = False
        for c in chain:
            for k, v in c.items():
                if not isinstance(k, str) or not k or k != k.strip() \
                        or not isinstance(v, str):
                    bad_entry = True
                elif k.lower() in RESERVED_CHAIN_KEYS:
                    reserved = True
        if bad_entry:
            errors.append("provenance.chain entries must have non-empty string keys and string values")
        if reserved:
            errors.append("provenance.chain entries must not carry admission/disposition fields")
    if errors:
        return None, errors
    norm = {
        "source": source,
        "parents": sorted({p.strip() for p in parents}),
        "captured_at": _norm_str(prov.get("captured_at")),
        "capability_version": _norm_str(prov.get("capability_version")),
        "chain": [dict(sorted((k, _norm_str(v)) for k, v in c.items())) for c in chain],
    }
    return norm, []

def _report(records_examined, normalized, findings, cycles):
    findings.sort(key=lambda f: (str(f["identity"]), f["kind"], f["reason"]))
    report = {
        "module": "provenance_analyzer", "engine": "analyst",
        "schema_version": SCHEMA_VERSION,
        "records_examined": records_examined,
        "normalized": {k: normalized[k] for k in sorted(normalized)},
        "findings": findings,
        "counts": {
            "malformed_rejected": sum(1 for f in findings if f["disposition"] == "reject"),
            "gaps": sum(1 for f in findings if f["kind"] == "provenance_gap"),
            "cycles": len(cycles),
        },
        "source_records_preserved": True,
        "admission_changed": False, "execution": False, "network": False,
    }
    canon = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    report["report_sha256"] = hashlib.sha256(canon).hexdigest()
    return report

def analyze(records):
    """records: list of evidence dicts with identity/content_hash/provenance.
    Returns derived report; inputs untouched."""
    if not isinstance(records, (list, tuple)):
        return _report(0, {}, [{"identity": None, "kind": "malformed_record",
                                 "disposition": "reject",
                                 "reason": "records must be a list of objects"}], [])
    findings, normalized, entries, counts = [], {}, [], {}
    for r in records:
        ident = r.get("identity") if isinstance(r, dict) else None
        if not isinstance(r, dict) or ident is None \
                or (isinstance(ident, str) and not ident):
            findings.append({"identity": None, "kind": "malformed_record", "disposition": "reject",
                             "reason": "record must be an object with identity"})
            continue
        if not isinstance(ident, str) or not ident.strip():
            findings.append({"identity": None, "kind": "malformed_record", "disposition": "reject",
                             "reason": "identity must be a non-empty string"})
            continue
        ident = ident.strip()
        counts[ident] = counts.get(ident, 0) + 1
        entries.append((ident, r))
    # Duplicate identities are ambiguous evidence: fail closed, exclude
    # every copy from normalized/graph so input order cannot pick a winner.
    duplicates = {i for i, n in counts.items() if n > 1}
    for ident in sorted(duplicates):
        findings.append({"identity": ident, "kind": "duplicate_identity",
                         "disposition": "reject",
                         "reason": f"identity appears {counts[ident]} times; all copies excluded"})
    for ident, r in entries:
        norm, errors = normalize_provenance(r.get("provenance"))
        if errors:
            findings.append({"identity": ident, "kind": "malformed_provenance",
                             "disposition": "reject", "reason": "; ".join(errors)})
            continue
        if ident in duplicates:
            continue
        normalized[ident] = norm
        ch = r.get("content_hash")
        if not isinstance(ch, str) or not ch.strip():
            findings.append({"identity": ident, "kind": "provenance_gap",
                             "disposition": "finding",
                             "reason": "content_hash missing or not a non-empty string"})
    graph = {ident: norm["parents"] for ident, norm in normalized.items()}
    for ident in sorted(normalized):
        norm = normalized[ident]
        for p in norm["parents"]:
            if p not in normalized:
                findings.append({"identity": ident, "kind": "provenance_gap",
                                 "disposition": "finding", "reason": f"parent {p} not in evidence set"})
        if not norm["captured_at"]:
            findings.append({"identity": ident, "kind": "provenance_gap",
                             "disposition": "finding", "reason": "captured_at missing"})
        if not norm["capability_version"]:
            findings.append({"identity": ident, "kind": "provenance_gap",
                             "disposition": "finding", "reason": "capability_version missing"})
    # cycle detection (deterministic iterative DFS; deep chains must not
    # hit the recursion limit)
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {k: WHITE for k in graph}
    cycles = []
    for root in sorted(graph):
        if color[root] != WHITE:
            continue
        color[root] = GRAY
        path, pos = [root], {root: 0}
        stack = [(root, iter(sorted(graph.get(root, []))))]
        while stack:
            node, neighbours = stack[-1]
            descended = False
            for nxt in neighbours:
                if nxt not in graph:
                    continue
                if color[nxt] == GRAY:
                    cycles.append(path[pos[nxt]:] + [nxt])
                elif color[nxt] == WHITE:
                    color[nxt] = GRAY
                    pos[nxt] = len(path); path.append(nxt)
                    stack.append((nxt, iter(sorted(graph.get(nxt, [])))))
                    descended = True
                    break
            if not descended:
                stack.pop(); path.pop(); del pos[node]; color[node] = BLACK
    for c in sorted(cycles):
        findings.append({"identity": c[0], "kind": "provenance_cycle",
                         "disposition": "finding", "reason": "cycle: " + " -> ".join(c)})
    return _report(len(records), normalized, findings, cycles)

def main(argv):
    if len(argv) != 3:
        print("usage: provenance_analyzer.py <records.json> <report.json>"); return 2
    src_path, out_path = argv[1], argv[2]
    # The report must never replace the source records, via any alias.
    try:
        same = os.path.realpath(src_path) == os.path.realpath(out_path) or (
            os.path.exists(src_path) and os.path.exists(out_path)
            and os.path.samefile(src_path, out_path))
    except OSError:
        same = False
    if same:
        print("error: report path must differ from records path", file=sys.stderr)
        return 2
    try:
        with open(src_path) as f: records = json.load(f)
    except (OSError, ValueError, RecursionError) as e:
        print(f"error: cannot read records: {e}", file=sys.stderr); return 2
    report = analyze(records)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(
            dir=os.path.dirname(os.path.abspath(out_path)),
            prefix=".provenance-report-", suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            json.dump(report, f, indent=2, sort_keys=True); f.write("\n")
        os.replace(tmp, out_path); tmp = None
    except OSError as e:
        print(f"error: cannot write report: {e}", file=sys.stderr); return 2
    finally:
        if tmp is not None:
            try: os.unlink(tmp)
            except OSError: pass
    print(json.dumps(report["counts"], sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
