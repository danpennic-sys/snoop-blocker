#!/usr/bin/env python3
"""
Snoop-Blocker Clone v0.2 — slim, offline, identical entryway agent.
Zero external deps. Pure stdlib. Drop identical copies at any entryway.

Entryways covered:
  1. Process creation
  2. Network sockets (TCP/UDP)
"""

import os
import sys
import time
import hashlib
import signal
from pathlib import Path
from datetime import datetime, timezone
from collections import defaultdict

# === CONFIG (same for every clone) ===
LOG_FILE = Path("/tmp/snoop-blocker.log")
STATE_FILE = Path("/tmp/snoop-blocker.state")
CHECK_INTERVAL = 1.5
KILL_ENABLED = True
MAX_NEW_PROCS_PER_CYCLE = 12
MAX_NEW_SOCKETS_PER_CYCLE = 20
SUSPICIOUS_CMDS = {
    "nmap", "masscan", "zmap", "hydra", "medusa",
    "sqlmap", "nikto", "dirb", "gobuster", "ffuf",
    "tcpdump", "wireshark", "tshark", "strace",
    "ltrace", "gdb", "radare2", "r2", "objdump",
}
# Simple offline network rules
SUSPICIOUS_PORTS = {22, 23, 445, 3389, 5900, 6379, 27017}  # common targets
MAX_OUTBOUND_PER_PID = 8  # soft threshold in one cycle

def log(msg: str, level: str = "INFO"):
    ts = datetime.now(timezone.utc).isoformat()
    line = f"{ts} [{level}] {msg}"
    print(line, flush=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")
    h = hashlib.sha256()
    if LOG_FILE.exists():
        h.update(LOG_FILE.read_bytes())
    STATE_FILE.write_text(h.hexdigest())

def get_procs():
    """pid -> (comm, cmdline)"""
    procs = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
            cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            procs[pid] = (comm, cmdline)
        except (FileNotFoundError, PermissionError, ProcessLookupError):
            continue
    return procs

def parse_hex_ip_port(hex_str: str):
    """Convert /proc/net hex 'IP:PORT' to (ip, port)"""
    try:
        ip_hex, port_hex = hex_str.split(":")
        ip_bytes = bytes.fromhex(ip_hex)
        # little-endian on most Linux
        ip = ".".join(str(b) for b in reversed(ip_bytes))
        port = int(port_hex, 16)
        return ip, port
    except Exception:
        return "0.0.0.0", 0

def get_sockets():
    """
    Return set of (inode, local_ip, local_port, remote_ip, remote_port, state)
    from /proc/net/tcp and /proc/net/udp
    """
    sockets = set()
    for proto in ("tcp", "udp", "tcp6", "udp6"):
        path = Path(f"/proc/net/{proto}")
        if not path.exists():
            continue
        try:
            lines = path.read_text().strip().splitlines()[1:]  # skip header
        except Exception:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            local = parts[1]
            remote = parts[2]
            state = parts[3]
            inode = parts[9]
            lip, lport = parse_hex_ip_port(local)
            rip, rport = parse_hex_ip_port(remote)
            sockets.add((inode, lip, lport, rip, rport, state, proto))
    return sockets

def inode_to_pid():
    """Best-effort map socket inode -> pid by scanning /proc/*/fd"""
    mapping = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        fd_dir = Path(f"/proc/{pid}/fd")
        try:
            for fd in fd_dir.iterdir():
                try:
                    target = os.readlink(fd)
                    if target.startswith("socket:["):
                        inode = target[8:-1]
                        mapping[inode] = pid
                except (FileNotFoundError, PermissionError, OSError):
                    continue
        except (FileNotFoundError, PermissionError, NotADirectoryError):
            continue
    return mapping

def is_suspicious_proc(comm: str, cmdline: str) -> str | None:
    lower_cmd = (comm + " " + cmdline).lower()
    for bad in SUSPICIOUS_CMDS:
        if bad in lower_cmd:
            return f"matched rulebook term: {bad}"
    if cmdline.count("-") > 8 and len(cmdline) > 120:
        return "high flag density (possible scanner)"
    return None

def is_suspicious_socket(lip, lport, rip, rport, state, proto) -> str | None:
    # Listening on suspicious high ports or common attack ports
    if state == "0A" and lport in SUSPICIOUS_PORTS:  # 0A = TCP_LISTEN
        return f"listening on sensitive port {lport}"
    # Outbound to common target ports from non-standard processes (handled later)
    if rport in SUSPICIOUS_PORTS and rip not in ("0.0.0.0", "127.0.0.1", "::"):
        return f"outbound to sensitive port {rport}"
    return None

def disrupt(pid: int, reason: str):
    log(f"DISRUPT pid={pid} reason={reason}", "ALERT")
    if not KILL_ENABLED:
        log(f"KILL_ENABLED=False — would have killed {pid}", "WARN")
        return
    try:
        os.kill(pid, signal.SIGKILL)
        log(f"KILLED pid={pid}", "ALERT")
    except ProcessLookupError:
        log(f"pid={pid} already gone", "INFO")
    except PermissionError:
        log(f"no permission to kill pid={pid}", "WARN")

def main():
    log("=== Snoop-Blocker Clone v0.2 started (slim offline mode) ===")
    log(f"PID of this clone: {os.getpid()}")
    log("Entryways: process creation + network sockets")

    known_procs = get_procs()
    known_socks = get_sockets()
    log(f"Baseline: {len(known_procs)} processes, {len(known_socks)} sockets")

    while True:
        time.sleep(CHECK_INTERVAL)

        # --- Process entryway ---
        current_procs = get_procs()
        new_pids = set(current_procs) - set(known_procs)

        if len(new_pids) > MAX_NEW_PROCS_PER_CYCLE:
            log(f"Burst of new processes: {len(new_pids)}", "WARN")

        for pid in new_pids:
            comm, cmdline = current_procs[pid]
            reason = is_suspicious_proc(comm, cmdline)
            if reason:
                log(f"SUSPICIOUS process pid={pid} comm={comm} cmd={cmdline[:80]}", "ALERT")
                disrupt(pid, reason)
            else:
                log(f"new process pid={pid} comm={comm}", "DEBUG")

        # --- Socket entryway ---
        current_socks = get_sockets()
        new_socks = current_socks - known_socks

        if len(new_socks) > MAX_NEW_SOCKETS_PER_CYCLE:
            log(f"Burst of new sockets: {len(new_socks)}", "WARN")

        # Map inodes for ownership
        inode_map = inode_to_pid() if new_socks else {}

        # Count outbound per pid this cycle
        outbound_count = defaultdict(int)

        for sock in new_socks:
            inode, lip, lport, rip, rport, state, proto = sock
            reason = is_suspicious_socket(lip, lport, rip, rport, state, proto)
            pid = inode_map.get(inode)

            if reason:
                log(f"SUSPICIOUS socket inode={inode} {proto} {lip}:{lport}->{rip}:{rport} state={state} pid={pid}", "ALERT")
                if pid:
                    disrupt(pid, reason)
            else:
                # Track outbound volume
                if rip not in ("0.0.0.0", "127.0.0.1") and rport != 0 and pid:
                    outbound_count[pid] += 1

        # Volume-based disruption
        for pid, count in outbound_count.items():
            if count >= MAX_OUTBOUND_PER_PID:
                log(f"High outbound volume pid={pid} count={count}", "ALERT")
                disrupt(pid, f"excessive outbound sockets ({count})")

        known_procs = current_procs
        known_socks = current_socks

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("Clone stopped by signal")
        sys.exit(0)
