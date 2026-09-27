# Stage 3A / 3B — Open Ingest / Dump Reject / Reprocess (offline)

```
input → identify → hash → classify → accept | reject | unknown
                                         ↓
                               RECORD PRESERVED (json + raw)
                                         ↓
                         reprocess.py  (no second cast)
```

## Guardrails
- No execution of accepted content
- No live `/opt` access
- No network
- Does not modify locked baseline packaging
- Reject ≠ vanish — records kept under `records/`

## Three kinds of truth
| Decision | Meaning |
|----------|---------|
| accept | Understood enough for a future compile path |
| reject | Deliberately kept out — record preserved |
| unknown | Not understood — existence + evidence preserved |

## Stage 3A — Ingest
```bash
python3 cast_net.py fixtures/
ls records/accepted records/rejected records/unknown
```

## Stage 3B — Reprocess preserved pool
```bash
python3 reprocess.py
# reads records/*/*.raw + metadata
# re-classifies with current rules
# writes records/reprocess/latest_report.json
```

No second cast. Hash integrity checked. Decision changes surface when classifier capability expands.

## Proof shape
- First reprocess with unchanged rules → `changed: 0`, all `hash_ok`
- After admitting a new kind in-memory → prior UNKNOWN can become ACCEPT without re-reading the net
