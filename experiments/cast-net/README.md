# Stage 3A / 3B / 3C — Cast-net compiler spine (offline)

```
input → identify → hash → classify → accept | reject | unknown
                                         ↓
                               RECORD PRESERVED (json + raw)
                                         ↓
                         reprocess.py  (admission.json versioned)
                                         ↓
                    emit.py  (ACCEPT only → manifest, no execution)
```

## Guardrails
- No execution of content
- No live `/opt` access
- No network
- Does not modify locked baseline packaging
- Reject ≠ vanish
- Capability expands only via explicit `admission.json` version bump

## Stages
| Stage | Module | Proof |
|-------|--------|-------|
| 3A | `cast_net.py` | ingest + preserve accept/reject/unknown |
| 3B | `reprocess.py` | no second cast; hash_ok; decision changes when capability grows |
| 3C | `admission.json` + `emit.py` | durable admission; accept-only compile plan (data) |

## Run
```bash
python3 cast_net.py fixtures/
python3 reprocess.py
python3 emit.py
# records/emit/manifest.json — plan_only, no execution
```

## Durable capability expansion
Edit `admission.json` (bump `version`, add a kind to `known_kinds`), then:
```bash
python3 reprocess.py   # same bytes, new decisions where applicable
```
No second cast required.
