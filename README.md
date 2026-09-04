# Snoop-Blocker Clone

Slim, offline, identical entryway agent.

Detects and disrupts snoop / recon / attack activity at the host level.  
Zero external dependencies. Fully offline. Drop identical copies at any entryway.

## Entryways
1. Process creation
2. Network sockets (TCP/UDP)
3. Privilege escalation (UID, capabilities, privileged binaries)
4. Audit netlink (optional — activates only when kernel permits)

## Run
```bash
python3 clone.py
```

## Design
- Single file
- Pure Python stdlib
- Local integrity-protected log
- Identical clones think the same
- Deterministic offline rules
- Graceful fallback when audit netlink is restricted
