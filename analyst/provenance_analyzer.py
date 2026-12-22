"""Queue #3 provenance_analyzer (Analyst Engine).

Normalizes/validates provenance, reports gaps and cycles as findings.
Malformed provenance schema is rejected (derived finding only); source
records are never mutated, deleted, or replaced. No admission change,
no execution, no network. Deterministic output.
"""
import copy, hashlib, json, sys

SCHEMA_VERSION = "provenance/v1"

def _norm_str(v):
    return v.strip() if isinstance(v, str) else v

def normalize_provenance(prov):
    """Return (normalized, errors). Errors => malformed schema."""
    errors = []
    if not isinstance(prov, dict):
        return None, ["provenance must be an object"]
    allowed = {"source", "parents", "captured_at", "capability_version", "chain"}
    unknown = sorted(set(prov) - allowed)
    if unknown:
        errors.append(f"unknown provenance fields: {unknown} (schema extension requires admission)")
    source = _norm_str(prov.get("source"))
    if not isinstance(source, str) or not source:
        errors.append("provenance.source must be a non-empty string")
    parents = prov.get("parents", [])
    if not isinstance(parents, list) or any(not isinstance(p, str) or not p.strip() for p in parents):
        errors.append("provenance.parents must be a list of non-empty strings")
        parents = []
    chain = prov.get("chain", [])
    if not isinstance(chain, list) or any(not isinstance(c, dict) for c in chain):
        errors.append("provenance.chain must be a list of objects")
        chain = []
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

def analyze(records):
    """records: list of evidence dicts with identity/content_hash/provenance.
    Returns derived report; inputs untouched."""
    src = copy.deepcopy(records)
    findings, normalized = [], {}
    ids = {r.get("identity") for r in src if isinstance(r, dict)}
    graph = {}
    for r in sorted(src, key=lambda x: str(x.get("identity")) if isinstance(x, dict) else ""):
        if not isinstance(r, dict) or not r.get("identity"):
            findings.append({"identity": None, "kind": "malformed_record", "disposition": "reject",
                             "reason": "record must be an object with identity"})
            continue
        ident = r["identity"]
        norm, errors = normalize_provenance(r.get("provenance"))
        if errors:
            findings.append({"identity": ident, "kind": "malformed_provenance",
                             "disposition": "reject", "reason": "; ".join(errors)})
            graph[ident] = []
            continue
        normalized[ident] = norm
        graph[ident] = norm["parents"]
        for p in norm["parents"]:
            if p not in ids:
                findings.append({"identity": ident, "kind": "provenance_gap",
                                 "disposition": "finding", "reason": f"parent {p} not in evidence set"})
        if not norm["captured_at"]:
            findings.append({"identity": ident, "kind": "provenance_gap",
                             "disposition": "finding", "reason": "captured_at missing"})
        if not norm["capability_version"]:
            findings.append({"identity": ident, "kind": "provenance_gap",
                             "disposition": "finding", "reason": "capability_version missing"})
    # cycle detection (deterministic DFS)
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {k: WHITE for k in graph}
    cycles = []
    def dfs(node, stack):
        color[node] = GRAY; stack.append(node)
        for nxt in sorted(graph.get(node, [])):
            if nxt not in graph:
                continue
            if color[nxt] == GRAY:
                cycles.append(stack[stack.index(nxt):] + [nxt])
            elif color[nxt] == WHITE:
                dfs(nxt, stack)
        stack.pop(); color[node] = BLACK
    for n in sorted(graph):
        if color[n] == WHITE:
            dfs(n, [])
    for c in sorted(cycles):
        findings.append({"identity": c[0], "kind": "provenance_cycle",
                         "disposition": "finding", "reason": "cycle: " + " -> ".join(c)})
    findings.sort(key=lambda f: (str(f["identity"]), f["kind"], f["reason"]))
    report = {
        "module": "provenance_analyzer", "engine": "analyst",
        "schema_version": SCHEMA_VERSION,
        "records_examined": len(src),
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

def main(argv):
    if len(argv) != 3:
        print("usage: provenance_analyzer.py <records.json> <report.json>"); return 2
    with open(argv[1]) as f: records = json.load(f)
    report = analyze(records)
    with open(argv[2], "w") as f: json.dump(report, f, indent=2, sort_keys=True); f.write("\n")
    print(json.dumps(report["counts"], sort_keys=True))
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv))
