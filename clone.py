#!/usr/bin/env python3
"""
Snoop-Blocker Clone v0.3 — slim, offline, identical entryway agent.
Zero external deps. Pure stdlib. Drop identical copies at any entryway.

Entryways covered:
  1. Process creation
  2. Network sockets (TCP/UDP)
  3. Privilege escalation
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
SUSPICIOUS_PORTS = {22, 23, 445, 3389, 5900, 6379, 27017}
MAX_OUTBOUND_PER_PID = 8

# Privilege-escalation state (shared across cycles, same on every clone)
_prev_priv = {}  # pid -> {uid_eff, gid_eff, cap_eff}

_PRIV_BINARIES = {
    "/usr/bin/sudo",
    "/bin/su",
    "/usr/bin/passwd",
    "/bin/mount",
    "/usr/bin/chsh",
    "/usr/sbin/useradd",
    "/usr/sbin/usermod",
    "/usr/sbin/userdel",
}

_HIGH_RISK_CAPS = {
    8,   # CAP_SYS_ADMIN
    12,  # CAP_NET_ADMIN
    13,  # CAP_NET_RAW
    16,  # CAP_SYS_MODULE
    17,  # CAP_SYS_RAWIO
    19,  # CAP_SYS_PTRACE
    21,  # CAP_SYS_BOOT
    25,  # CAP_SYS_TIME
}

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
    """Return dict: pid -> (comm, cmdline, ppid)"""
    procs = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            comm = Path(f"/proc/{pid}/comm").read_text().strip()
            raw = Path(f"/proc/{pid}/cmdline").read_bytes()
            cmdline = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").strip()
            # ppid from status
            ppid = -1
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("PPid:"):
                    ppid = int(line.split()[1])
                    break
            procs[pid] = (comm, cmdline, ppid)
        except (FileNotFoundError, PermissionError, ProcessLookupError, ValueError):
            continue
    return procs

def parse_hex_ip_port(hex_str: str):
    try:
        ip_hex, port_hex = hex_str.split(":")
        ip_bytes = bytes.fromhex(ip_hex)
        ip = ".".join(str(b) for b in reversed(ip_bytes))
        port = int(port_hex, 16)
        return ip, port
    except Exception:
        return "0.0.0.0", 0

def get_sockets():
    sockets = set()
    for proto in ("tcp", "udp", "tcp6", "udp6"):
        path = Path(f"/proc/net/{proto}")
        if not path.exists():
            continue
        try:
            lines = path.read_text().strip().splitlines()[1:]
        except Exception:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            lip, lport = parse_hex_ip_port(parts[1])
            rip, rport = parse_hex_ip_port(parts[2])
            state = parts[3]
            inode = parts[9]
            sockets.add((inode, lip, lport, rip, rport, state, proto))
    return sockets

def inode_to_pid():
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
    if state == "0A" and lport in SUSPICIOUS_PORTS:
        return f"listening on sensitive port {lport}"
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

# ----------------------------------------------------------------------
# Privilege-escalation entryway
# ----------------------------------------------------------------------

def _parse_status_priv(pid: int):
    """Return (uid_eff, gid_eff, cap_eff) or None"""
    try:
        uid_eff = gid_eff = None
        cap_eff = 0
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("Uid:"):
                parts = line.split()
                if len(parts) >= 3:
                    uid_eff = int(parts[2])
            elif line.startswith("Gid:"):
                parts = line.split()
                if len(parts) >= 3:
                    gid_eff = int(parts[2])
            elif line.startswith("CapEff:"):
                parts = line.split()
                if len(parts) >= 2:
                    cap_eff = int(parts[1], 16)
        if uid_eff is None or gid_eff is None:
            return None
        return uid_eff, gid_eff, cap_eff
    except (OSError, ValueError):
        return None

def _cap_has_high_risk(cap_eff: int) -> bool:
    for bit in _HIGH_RISK_CAPS:
        if cap_eff & (1 << bit):
            return True
    return False

def _read_exe(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return "unknown"

def scan_priv_escalation(all_pids: set, ppid_lookup: dict):
    """Third entryway: detect and disrupt privilege escalations"""
    global _prev_priv

    for pid in all_pids:
        priv = _parse_status_priv(pid)
        if priv is None:
            continue

        uid_curr, gid_curr, cap_curr = priv
        prev = _prev_priv.get(pid)
        uid_prev = prev["uid_eff"] if prev else uid_curr
        gid_prev = prev["gid_eff"] if prev else gid_curr
        cap_prev = prev["cap_eff"] if prev else cap_curr

        exe_path = _read_exe(pid)
        ppid = ppid_lookup.get(pid, -1)

        escalated = False
        rule_id = None

        # Rule 1: non-root -> root
        if uid_prev != 0 and uid_curr == 0:
            escalated = True
            rule_id = "PE_UID"

        # Rule 2: gain high-risk capabilities
        elif not _cap_has_high_risk(cap_prev) and _cap_has_high_risk(cap_curr):
            escalated = True
            rule_id = "PE_CAP"

        # Rule 3: non-root parent spawned root child
        elif uid_curr == 0:
            parent = _prev_priv.get(ppid)
            if parent and parent["uid_eff"] != 0:
                escalated = True
                rule_id = "PE_PARENT_ROOT"

        # Rule 4: privileged binary executed by non-root
        elif exe_path in _PRIV_BINARIES and uid_curr != 0:
            escalated = True
            rule_id = "PE_PRIV_BIN"

        if escalated and rule_id:
            log(
                f"[priv] pid={pid} ppid={ppid} "
                f"uid={uid_prev}->{uid_curr} gid={gid_prev}->{gid_curr} "
                f"cap=0x{cap_prev:016x}->0x{cap_curr:016x} "
                f"exe={exe_path} rule={rule_id}",
                "ALERT",
            )
            disrupt(pid, f"privilege escalation ({rule_id})")

        # Update snapshot
        _prev_priv[pid] = {
            "uid_eff": uid_curr,
            "gid_eff": gid_curr,
            "cap_eff": cap_curr,
        }

    # Drop dead PIDs
    dead = [p for p in _prev_priv if p not in all_pids]
    for p in dead:
        _prev_priv.pop(p, None)

def main():
    log("=== Snoop-Blocker Clone v0.3 started (slim offline mode) ===")
    log(f"PID of this clone: {os.getpid()}")
    log("Entryways: process creation + network sockets + privilege escalation")

    known_procs = get_procs()
    known_socks = get_sockets()
    log(f"Baseline: {len(known_procs)} processes, {len(known_socks)} sockets")

    while True:
        time.sleep(CHECK_INTERVAL)

        # --- 1. Process entryway ---
        current_procs = get_procs()
        new_pids = set(current_procs) - set(known_procs)

        if len(new_pids) > MAX_NEW_PROCS_PER_CYCLE:
            log(f"Burst of new processes: {len(new_pids)}", "WARN")

        ppid_lookup = {}
        for pid, (comm, cmdline, ppid) in current_procs.items():
            ppid_lookup[pid] = ppid
            if pid in new_pids:
                reason = is_suspicious_proc(comm, cmdline)
                if reason:
                    log(f"SUSPICIOUS process pid={pid} comm={comm} cmd={cmdline[:80]}", "ALERT")
                    disrupt(pid, reason)
                else:
                    log(f"new process pid={pid} comm={comm}", "DEBUG")

        # --- 2. Socket entryway ---
        current_socks = get_sockets()
        new_socks = current_socks - known_socks

        if len(new_socks) > MAX_NEW_SOCKETS_PER_CYCLE:
            log(f"Burst of new sockets: {len(new_socks)}", "WARN")

        inode_map = inode_to_pid() if new_socks else {}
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
                if rip not in ("0.0.0.0", "127.0.0.1") and rport != 0 and pid:
                    outbound_count[pid] += 1

        for pid, count in outbound_count.items():
            if count >= MAX_OUTBOUND_PER_PID:
                log(f"High outbound volume pid={pid} count={count}", "ALERT")
                disrupt(pid, f"excessive outbound sockets ({count})")

        # --- 3. Privilege-escalation entryway ---
        scan_priv_escalation(set(current_procs.keys()), ppid_lookup)

        known_procs = current_procs
        known_socks = current_socks

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log("Clone stopped by signal")
        sys.exit(0)
