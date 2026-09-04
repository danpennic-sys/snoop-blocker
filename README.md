# Snoop-Blocker Clone

Slim, offline, identical entryway agent.

Detects and disrupts snoop / recon / attack activity at the host level.  
Zero external dependencies. Fully offline. Drop identical copies at any entryway.

## Entryways
- Process creation
- Network sockets (TCP/UDP)

## Run
```bash
python3 clone.py
```

## Design
- Single file
- Pure Python stdlib
- Local integrity-protected log
- Identical clones think the same
