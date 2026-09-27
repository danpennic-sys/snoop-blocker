# Stage 3A — Open Ingest / Dump Reject (offline)

```
input → identify → hash → classify → accept | reject | unknown
                                         ↓
                               REJECT/UNKNOWN RECORD (preserved)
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

## Run
```bash
python3 cast_net.py fixtures/
ls records/accepted records/rejected records/unknown
```

## Reprocess later
Rejected/unknown pools stay on disk. When a new adapter exists, point `cast_net.py` at `records/rejected` or `records/unknown` raw sidecars (or re-ingest originals) without casting the net again.
