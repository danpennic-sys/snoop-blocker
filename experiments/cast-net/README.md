# Stage 3A–3D — Cast-net compiler spine (offline)

```
CAST → INGEST → CLASSIFY → PRESERVE → REPROCESS
         → capability (versioned) → RECLASSIFY → EMIT PLAN → STOP
```

Bounded loop controller (`loop.py`):
- max passes
- unchanged-hash check
- changed-record count
- capability version
- termination reason
- final manifest

## Guardrails
- Evidence immutable (`.raw` never rewritten)
- No recursive self-expansion of admission
- No execution · no network · no live `/opt`
- A loop may revisit evidence; it may never silently create authority

## Stop conditions
| Reason | Meaning |
|--------|---------|
| `no_classification_change` | Stable under current capability |
| `capability_requires_human_admission` | Decisions differ from stored meta; human must bump `admission.json` |
| `hash_mismatch` | Evidence integrity failed |
| `max_passes` | Safety ceiling |

## Run
```bash
python3 cast_net.py fixtures/
python3 reprocess.py
python3 emit.py
python3 loop.py [max_passes]
# records/loop/loop_report.json
# records/loop/final_manifest.json  (plan_only)
```

## Stages
| Stage | Proof |
|-------|-------|
| 3A | ingest + preserve accept/reject/unknown |
| 3B | reprocess without second cast |
| 3C | versioned admission + accept-only emit |
| 3D | bounded reclassification loop |
