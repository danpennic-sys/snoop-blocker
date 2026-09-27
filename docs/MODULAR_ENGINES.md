# Modular Engine Architecture

Fully modular. Not three hardwired monoliths — each piece is replaceable, independently testable, and able to gain capabilities without rewriting the others.

```
                    OPEN CAST NET
                         │
                    ┌────▼────┐
                    │ EVIDENCE │
                    │ CONTRACT │
                    └────┬────┘
                         │
       ┌─────────────────┼─────────────────┐
       │                 │                 │
   ┌───▼───┐         ┌───▼───┐         ┌───▼───┐
   │ SCOUT │         │ANALYST│         │BUILDER│
   │ENGINE │         │ENGINE │         │ENGINE │
   └───┬───┘         └───┬───┘         └───┬───┘
       │                 │                 │
    adapters          analyzers          builders
       │                 │                 │
       └────────────┬────┴────┬────────────┘
                    ▼         ▼
                EVIDENCE   ARTIFACT
                  STORE     STORE
                    │         │
                    └────┬────┘
                         ▼
                 ADMISSION GATE
                         │
                         ▼
                    VERIFIED PLAN
```

## Principle

**Dump Reject** applies under the whole system:

> A module may reject an input. It may never make the input disappear.

- Evidence is permanent  
- Capability is versioned  
- Admission is explicit  
- Emission is gated  
- Execution stays outside until deliberately authorized  

## Evidence Contract (common interface)

Every module speaks the same small contract. No module reaches around it into another module’s private state.

**INPUT**

| Field | Meaning |
|-------|---------|
| `identity` | Stable id for this observation |
| `content_hash` | SHA-256 (or equivalent) of payload |
| `provenance` | Where/how it was obtained |
| `payload` / `reference` | Bytes or pointer to preserved raw |
| `capability_version` | Admission/classifier version in force |

**OUTPUT**

| Field | Meaning |
|-------|---------|
| `result` | Structured outcome of the module |
| `evidence` | What was observed (never dropped on reject) |
| `disposition` | `accept` \| `reject` \| `unknown` |
| `reason` | Why that disposition |
| `derived_artifacts` | Optional secondary products (plans, reports) |

## Scout modules (adapters)

Obtain observations; do not decide authority.

| Adapter | Role |
|---------|------|
| filesystem | Local paths / sandboxes |
| Git | Repo trees, diffs, history |
| document | Structured/unstructured docs |
| web | Explicit, authorized fetches only |
| feed | Subscriptions / streams |
| *(future)* | Additional sources |

Current offline spine maps Scout → `cast_net.py` ingest (filesystem fixtures).

## Analyst modules

Interpret evidence; never delete it.

| Analyzer | Role |
|----------|------|
| deduplicator | Same hash → one identity |
| comparator | Diff across versions |
| relationship detector | Links between records |
| contradiction detector | Conflicting claims |
| classifier | Kind + disposition |
| provenance analyzer | Source trust / chain |

Current spine maps Analyst → identify / hash / classify / `reprocess.py` / `loop.py`.

## Builder modules

Produce artifacts from **admitted** evidence only.

| Builder | Role |
|---------|------|
| report builder | Human-readable summary |
| manifest builder | Compile/emit plan |
| policy builder | Policy fragments |
| configuration builder | Config artifacts |
| evidence-package builder | Bundled evidence export |

Current spine maps Builder → `emit.py` (`plan_only` manifest).

## Stores

| Store | Holds |
|-------|--------|
| Evidence store | Preserved records + raw sidecars (`records/{accepted,rejected,unknown}`) |
| Artifact store | Derived plans/reports (`records/emit`, `records/loop`) |

Reject and unknown remain in the evidence store. They are not compiled away.

## Admission gate

- Driven by versioned `admission.json`
- Only **accept** dispositions enter verified-plan emission
- Capability expansion requires explicit version bump (human), not loop self-promotion
- Bounded loop may reclassify; it may not silently create authority

## Mapping to sealed Stage 3 spine

| Stage | Commit (local) | Maps to |
|-------|----------------|---------|
| 3A | `e5b6569` | Scout + preserve (Dump Reject) |
| 3B | `deae0b1` | Analyst reprocess (no second cast) |
| 3C | `2dfa5a8` | Admission gate + Builder plan-only emit |
| 3D | `5717c04` | Bounded loop + human admission boundary |

Locked baseline (`main` / `79bb24b`) is unchanged by this architecture note.

## Expansion rule

Add or remove one Scout adapter, Analyst, or Builder without rewriting the engines — as long as it honors the Evidence Contract and Dump Reject.
