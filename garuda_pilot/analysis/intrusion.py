"""Intrusion checks — read-only look for signs of compromise.

Every check only reads. Each one returns the things it saw (logins, listening
ports, timers, keys, ...). Those are compared with a baseline kept in the
database: the first run of a check records what is there as known, later runs
report what is new. Items that match a bad pattern are reported even on the
first run. Nothing here needs root; what cannot be seen without root is said
in a note instead of being guessed.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import os
import pwd
import re
import stat
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

LOOK = "LOOK"
ALARM = "ALARM"

TEMP_ROOTS = ("/tmp", "/dev/shm", "/var/tmp")
_SYSTEM_PREFIXES = ("/usr/", "/opt/", "/var/lib/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/nix/")
_INVENTORY_LIMIT = 200


@dataclass
class Item:
    """One thing a check saw."""
    key: str            # stable identity, used for the baseline
    label: str          # what the user reads
    level: str = LOOK   # level reported while the item is not accepted
    reason: str = ""    # why it is worth a look
    seed: bool = True   # accepted silently on the first run of its check


@dataclass
class CheckOutput:
    items: list[Item] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class Finding:
    check: str
    title: str
    key: str
    level: str
    label: str
    reason: str = ""
    first_seen: str = ""


@dataclass
class CheckReport:
    name: str
    title: str
    status: str = "OK"          # OK, LOOK, ALARM or ERROR
    total_items: int = 0
    known: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    error: str = ""
    first_run: bool = False


@dataclass
class IntrusionResult:
    checks: list[CheckReport] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    duration_seconds: float = 0.0
    hardening: list[dict] = field(default_factory=list)   # tips from analysis/hardening.py

    @property
    def hardening_pass(self) -> int:
        return sum(1 for t in self.hardening if t.get("status") == "PASS")

    @property
    def hardening_total(self) -> int:
        return sum(1 for t in self.hardening if t.get("status") != "UNKNOWN")

    @property
    def hardening_open(self) -> int:
        return sum(1 for t in self.hardening if t.get("status") == "TIP" and not t.get("dismissed"))

    @property
    def alarm_count(self) -> int:
        return sum(1 for f in self.findings if f.level == ALARM)

    @property
    def look_count(self) -> int:
        return sum(1 for f in self.findings if f.level == LOOK)

    @property
    def error_count(self) -> int:
        return sum(1 for c in self.checks if c.error)

    @property
    def all_clear(self) -> bool:
        return not self.findings

    @property
    def worst_level(self) -> str:
        if self.alarm_count:
            return ALARM
        if self.look_count:
            return LOOK
        return "OK"

    @property
    def first_run(self) -> bool:
        return any(c.first_run for c in self.checks)

    def to_json(self) -> str:
        return json.dumps({
            "checks": [asdict(c) for c in self.checks],
            "findings": [asdict(f) for f in self.findings],
            "duration_seconds": self.duration_seconds,
            "hardening": self.hardening,
        })

    @classmethod
    def from_json(cls, raw: str) -> IntrusionResult:
        data = json.loads(raw)
        return cls(
            checks=[CheckReport(**c) for c in data.get("checks", [])],
            findings=[Finding(**f) for f in data.get("findings", [])],
            duration_seconds=data.get("duration_seconds", 0.0),
            hardening=data.get("hardening", []),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _run(*cmd: str, timeout: float = 15) -> tuple[int, str] | None:
    """Run a command, return (exit code, stdout). None if it is missing or hangs."""
    env = dict(os.environ, LC_ALL="C")
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL, env=env,
        )
    except (FileNotFoundError, PermissionError):
        return None
    try:
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        return None
    return proc.returncode or 0, stdout.decode(errors="replace")


def _me() -> str:
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return str(os.getuid())


def _short(text: str, limit: int = 140) -> str:
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ---------------------------------------------------------------------------
# 1. Remote logins
# ---------------------------------------------------------------------------

_LAST_SKIP_USERS = {"reboot", "shutdown", "runlevel"}
_LAST_NOT_HOST = {"in", "running", "down", "crash", "logout", "0.0.0.0", "::"}
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:\-]*$")


def parse_last(text: str) -> dict[str, set[str]]:
    """Parse `last -a` output into {remote host: users}. Local logins are left out."""
    hosts: dict[str, set[str]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] in _LAST_SKIP_USERS or line.startswith(("wtmp", "btmp")):
            continue
        host = parts[-1]
        if host in _LAST_NOT_HOST or host.endswith(")") or not _HOST_RE.match(host):
            continue
        # A bare clock time ("22:27") is not a host.
        if not (re.search(r"[A-Za-z.]", host) or host.count(":") >= 2):
            continue
        hosts.setdefault(host, set()).add(parts[0])
    return hosts


async def check_logins() -> CheckOutput:
    res = await _run("last", "-a")
    if res is None:
        return CheckOutput(error="`last` is not available")
    out = CheckOutput()
    for host, users in sorted(parse_last(res[1]).items()):
        out.items.append(Item(
            key=host,
            label=f"Login from {host} (user: {', '.join(sorted(users))})",
            reason="login from a host not seen before",
        ))
    return out


# ---------------------------------------------------------------------------
# 2. Failed logins
# ---------------------------------------------------------------------------

FAILED_LOOK = 5
FAILED_ALARM = 50
_SSH_FAIL_RE = re.compile(r"Failed \S+ for (?:invalid user )?\S+ from (\S+)")
_PAM_FAIL_RE = re.compile(r"pam_unix\(([\w.-]+):auth\): authentication failure")


def parse_failed_logins(text: str) -> Counter:
    """Count failed logins per source: an IP for ssh, 'local <service>' otherwise."""
    counts: Counter = Counter()
    for line in text.splitlines():
        m = _SSH_FAIL_RE.search(line)
        if m:
            counts[m.group(1)] += 1
            continue
        m = _PAM_FAIL_RE.search(line)
        if m and m.group(1) != "sshd":  # sshd failures are counted above
            counts[f"local {m.group(1)}"] += 1
    return counts


def failed_login_items(counts: Counter, day: str) -> list[Item]:
    items = []
    for source, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        if n < FAILED_LOOK:
            continue
        level = ALARM if n >= FAILED_ALARM else LOOK
        items.append(Item(
            key=f"{source}|{day}|{level}",
            label=f"{n} failed logins from {source} in the last 24 hours",
            level=level,
            reason=f"{FAILED_ALARM} or more failures" if level == ALARM else f"{FAILED_LOOK} or more failures",
            seed=False,
        ))
    return items


async def check_failed_logins() -> CheckOutput:
    res = await _run("journalctl", "-q", "--no-pager", "--since", "24 hours ago",
                     "-o", "cat", "_TRANSPORT=syslog", timeout=30)
    if res is None:
        return CheckOutput(error="journalctl is not available or timed out")
    day = datetime.now().strftime("%Y-%m-%d")
    out = CheckOutput(items=failed_login_items(parse_failed_logins(res[1]), day))
    out.notes.append("Read from the system journal; the classic failed-login file (lastb) is readable by root only.")
    return out


# ---------------------------------------------------------------------------
# 3. Current sessions
# ---------------------------------------------------------------------------

def parse_sessions(text: str) -> list[dict[str, str]]:
    """Parse `loginctl show-session a b c -p ...` output (blank-line separated blocks)."""
    sessions = []
    for block in re.split(r"\n\s*\n", text.strip()):
        props = {}
        for line in block.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k.strip()] = v.strip()
        if props:
            sessions.append(props)
    return sessions


def session_items(sessions: list[dict[str, str]], me: str) -> list[Item]:
    items: dict[str, Item] = {}
    for s in sessions:
        name = s.get("Name", "")
        if s.get("Class", "user") != "user" or not name:
            continue
        if name != me:
            key = f"user:{name}"
            items[key] = Item(key=key, label=f"Session of another user: {name}",
                              level=ALARM, reason="someone other than you is logged in", seed=False)
        elif s.get("Remote") == "yes":
            host = s.get("RemoteHost") or "unknown host"
            key = f"remote:{name}@{host}"
            items[key] = Item(key=key, label=f"Remote session of {name} from {host}",
                              reason="remote session from a host not seen before")
    return list(items.values())


async def check_sessions() -> CheckOutput:
    res = await _run("loginctl", "list-sessions", "--no-legend", "--no-pager")
    if res is None:
        return CheckOutput(error="loginctl is not available")
    ids = [line.split()[0] for line in res[1].splitlines() if line.split()]
    if not ids:
        return CheckOutput()
    res = await _run("loginctl", "show-session", *ids, "-p", "Id", "-p", "Name",
                     "-p", "Remote", "-p", "RemoteHost", "-p", "Class")
    if res is None:
        return CheckOutput(error="loginctl show-session failed")
    return CheckOutput(items=session_items(parse_sessions(res[1]), _me()))


# ---------------------------------------------------------------------------
# 4. Suspicious processes
# ---------------------------------------------------------------------------

CPU_PERCENT = 80.0
_APPIMAGE_RE = re.compile(r"^/tmp/\.mount_([^/]{1,6})[^/]*/")


def classify_exe(exe: str) -> Item | None:
    """Judge a process by where its binary lives (the /proc/<pid>/exe link target)."""
    deleted = exe.endswith(" (deleted)")
    path = exe[: -len(" (deleted)")] if deleted else exe
    if path.startswith("/memfd:"):
        return Item(key=path, label=f"Process running from memory only: {path}",
                    level=ALARM, reason="no file on disk behind this program", seed=False)
    m = _APPIMAGE_RE.match(path)
    if m:
        return Item(key=f"appimage:{m.group(1)}", label=f"AppImage program: {m.group(1)}",
                    reason="runs from a temporary AppImage mount")
    if any(path.startswith(root + "/") for root in TEMP_ROOTS):
        return Item(key=path, label=f"Process running from a temp folder: {path}",
                    level=ALARM, reason="programs normally do not run from temp folders", seed=False)
    if deleted and not path.startswith(_SYSTEM_PREFIXES):
        return Item(key=f"deleted:{path}", label=f"Process whose binary was deleted: {path}",
                    reason="the file was removed while the program kept running")
    return None


def _proc_pids() -> list[int]:
    try:
        return [int(n) for n in os.listdir("/proc") if n.isdigit()]
    except OSError:
        return []


def _cpu_ticks(pid: int) -> int | None:
    try:
        raw = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    fields = raw[raw.rfind(")") + 2:].split()
    try:
        return int(fields[11]) + int(fields[12])  # utime + stime
    except (IndexError, ValueError):
        return None


def busy_pids(before: dict[int, int], after: dict[int, int], interval: float,
              ticks_per_second: int, threshold: float = CPU_PERCENT) -> dict[int, float]:
    """PIDs that used at least `threshold` percent of one core between two samples."""
    busy = {}
    for pid, end in after.items():
        start = before.get(pid)
        if start is None or interval <= 0:
            continue
        pct = (end - start) / ticks_per_second / interval * 100
        if pct >= threshold:
            busy[pid] = pct
    return busy


_CONTAINER_RE = re.compile(r"(?:docker[-/]|libpod-)([0-9a-f]{64})")


def container_id(cgroup_text: str) -> str | None:
    """Short id of the docker/podman container a process runs in, from /proc/<pid>/cgroup."""
    m = _CONTAINER_RE.search(cgroup_text)
    return m.group(1)[:12] if m else None


def parse_container_names(text: str) -> dict[str, str]:
    """`docker ps --no-trunc --format '{{.ID}} {{.Names}}'` -> {short id: name}."""
    names = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2:
            names[parts[0][:12]] = parts[1]
    return names


def measured_text(seconds: float, when: str) -> str:
    """Says that a CPU reading is a short sample from the time of the check, not the present."""
    unit = "second" if seconds == 1 else "seconds"
    return f"Measured for {seconds:g} {unit} at {when}; it may be over by now."


def busy_item(path: str, pct: float, owned: bool, container: str | None, measured: str = "") -> Item | None:
    """Finding for a process that keeps a core busy, or None when it is a packaged host program."""
    tail = f". {measured}" if measured else ""
    if container:
        # The path is inside the container, so asking pacman about it says nothing.
        return Item(key=f"cpu:container:{container}",
                    label=f"High CPU ({pct:.0f}% of a core) from {path} in container {container}",
                    reason="busy program inside a container" + tail)
    if owned:
        return None
    return Item(key=f"cpu:{path}", label=f"High CPU ({pct:.0f}% of a core) from {path}",
                reason="busy program that does not belong to an installed package" + tail)


def _container_of(pid: int) -> str | None:
    try:
        return container_id(Path(f"/proc/{pid}/cgroup").read_text())
    except OSError:
        return None


async def check_processes(cpu_interval: float = 2.0) -> CheckOutput:
    out = CheckOutput()
    items: dict[str, Item] = {}
    exes: dict[int, str] = {}
    hidden = 0
    for pid in _proc_pids():
        try:
            exes[pid] = os.readlink(f"/proc/{pid}/exe")
        except PermissionError:
            try:
                if Path(f"/proc/{pid}/cmdline").read_bytes():  # skip kernel threads
                    hidden += 1
            except OSError:
                pass
        except OSError:
            continue
    for exe in exes.values():
        item = classify_exe(exe)
        if item:
            items.setdefault(item.key, item)

    # Second signal: sustained CPU from a binary that no package owns.
    before = {pid: t for pid in exes if (t := _cpu_ticks(pid)) is not None}
    await asyncio.sleep(cpu_interval)
    after = {pid: t for pid in exes if (t := _cpu_ticks(pid)) is not None}
    busy = busy_pids(before, after, cpu_interval, os.sysconf("SC_CLK_TCK"))
    names: dict[str, str] | None = None
    measured = measured_text(cpu_interval, datetime.now().strftime("%Y-%m-%d %H:%M"))
    for pid, pct in sorted(busy.items(), key=lambda kv: -kv[1])[:8]:
        path = exes[pid].removesuffix(" (deleted)")
        cid = _container_of(pid)
        if cid:
            if names is None:
                ps = await _run("docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}", timeout=10)
                names = parse_container_names(ps[1]) if ps and ps[0] == 0 else {}
            item = busy_item(path, pct, owned=False, container=names.get(cid, cid), measured=measured)
        else:
            owned = await _run("pacman", "-Qqo", path, timeout=10)
            is_owned = owned[0] == 0 if owned is not None else path.startswith(_SYSTEM_PREFIXES)
            item = busy_item(path, pct, owned=is_owned, container=None, measured=measured)
        if item:
            items.setdefault(item.key, item)
    out.items = list(items.values())
    if hidden:
        out.notes.append(f"{hidden} processes of other users: where their binary lives is not visible without root.")
    return out


# ---------------------------------------------------------------------------
# 5. Listening ports
# ---------------------------------------------------------------------------

BACKDOOR_PORTS = {1337, 4444, 5555, 6666, 6667, 31337}
_SS_PROC_RE = re.compile(r'users:\(\("([^"]+)"')
_WILDCARDS = {"0.0.0.0", "*", "[::]", "::"}


@dataclass
class Listener:
    proto: str
    addr: str
    port: int
    proc: str = ""

    @property
    def loopback(self) -> bool:
        return self.addr.startswith("127.") or self.addr in ("[::1]", "::1") or self.addr.endswith("%lo")

    @property
    def wildcard(self) -> bool:
        return self.addr in _WILDCARDS

    @property
    def scope(self) -> str:
        if self.wildcard:
            return "all interfaces"
        if "%" in self.addr:
            return self.addr.split("%", 1)[1].rstrip("]")
        return self.addr


def parse_ss(text: str) -> list[Listener]:
    """Parse `ss -tulpnH` output."""
    listeners = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        addr, _, port = parts[4].rpartition(":")
        if not port.isdigit():
            continue
        m = _SS_PROC_RE.search(line)
        listeners.append(Listener(parts[0], addr, int(port), m.group(1) if m else ""))
    return listeners


def port_items(listeners: list[Listener], ephemeral_min: int = 32768) -> list[Item]:
    """Baseline items for listeners reachable from outside this machine.

    Loopback listeners are ignored. Ports in the ephemeral range change on every
    start of the program that owns them, so they are grouped per interface and
    program instead of per port number.
    """
    groups: dict[str, list[Listener]] = {}
    for l in listeners:
        if l.loopback:
            continue
        if l.port >= ephemeral_min:
            scope = "any" if l.wildcard else l.scope if "%" in l.addr else "addr"
            key = f"{l.proto}:ephemeral:{scope}:{l.proc or '?'}"
        else:
            key = f"{l.proto}:{l.port}:{l.proc or '?'}"
        groups.setdefault(key, []).append(l)

    items = []
    for key, group in sorted(groups.items()):
        first = group[0]
        ports = sorted({l.port for l in group})
        scopes = sorted({l.scope for l in group})
        where = "all interfaces" if "all interfaces" in scopes else ", ".join(scopes[:4])
        program = first.proc or "program not visible"
        port_text = (f"high port{'s' if len(ports) > 1 else ''} {', '.join(map(str, ports))}"
                     if first.port >= ephemeral_min else f"port {first.port}")
        item = Item(key=key, label=f"{first.proto.upper()} {port_text} ({program}) on {where}",
                    reason="new listener reachable from other machines")
        if BACKDOOR_PORTS.intersection(ports):
            item.level, item.seed = ALARM, False
            item.reason = "port number commonly used by backdoors and remote shells"
        items.append(item)
    return items


def _ephemeral_min() -> int:
    try:
        return int(Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


async def _listeners() -> list[Listener] | None:
    res = await _run("ss", "-tulpnH")
    return None if res is None else parse_ss(res[1])


async def check_ports() -> CheckOutput:
    listeners = await _listeners()
    if listeners is None:
        return CheckOutput(error="`ss` is not available")
    out = CheckOutput(items=port_items(listeners, _ephemeral_min()))
    outside = [l for l in listeners if not l.loopback]
    unseen = sum(1 for l in outside if not l.proc)
    if unseen:
        out.notes.append(f"{unseen} of {len(outside)} listeners belong to other users: the program behind them is not visible without root.")
    out.notes.append(f"{len(listeners) - len(outside)} loopback listeners are not tracked; they are not reachable from other machines.")
    return out


# ---------------------------------------------------------------------------
# 6. Scheduled jobs and autostart
# ---------------------------------------------------------------------------

_SUSPICIOUS = [
    (re.compile(r"\b(curl|wget)\b"), "downloads something from the network"),
    (re.compile(r"(?<![\w.])/(tmp|dev/shm|var/tmp)/"), "runs a file from a temp folder"),
    (re.compile(r"base64\s+(-d\b|--decode)"), "decodes hidden content"),
    (re.compile(r"\b(nc|ncat|netcat)\b.*\s-e\b"), "opens a remote shell"),
]


def suspicious_command(command: str) -> str:
    """Return the reason a command looks bad, or '' if it does not."""
    for pattern, reason in _SUSPICIOUS:
        if pattern.search(command):
            return reason
    return ""


def parse_timers(text: str) -> dict[str, str]:
    """Parse `systemctl list-timers --all --no-legend` into {timer: activated unit}."""
    timers = {}
    for line in text.splitlines():
        parts = line.split()
        for i, tok in enumerate(parts):
            if tok.endswith(".timer"):
                timers[tok] = parts[i + 1] if i + 1 < len(parts) else ""
                break
    return timers


def parse_unit_files(text: str) -> list[str]:
    """Parse `systemctl list-unit-files --no-legend` into unit names."""
    return [line.split()[0] for line in text.splitlines() if line.split()]


def parse_exec_starts(text: str) -> dict[str, str]:
    """Parse `systemctl show -p Id -p ExecStart a b c` into {unit: command text}."""
    commands = {}
    for block in re.split(r"\n\s*\n", text.strip()):
        unit, execs = "", []
        for line in block.splitlines():
            if line.startswith("Id="):
                unit = line[3:].strip()
            elif line.startswith("ExecStart="):
                m = re.search(r"argv\[\]=(.*?) ;", line)
                execs.append(m.group(1).strip() if m else line[len("ExecStart="):].strip())
        if unit and execs:
            commands[unit] = " ; ".join(execs)
    return commands


def scheduled_item(key: str, what: str, command: str) -> Item:
    label = f"{what}: {_short(command)}" if command else what
    reason = suspicious_command(command)
    if reason:
        return Item(key=key, label=label, level=ALARM, reason=reason, seed=False)
    return Item(key=key, label=label, reason="new scheduled or autostart entry")


_SNAP_MOUNT_RE = re.compile(r"^var-lib-snapd-snap-(.+)-(?:x?\d+)\.mount$")


def snap_mount_name(unit: str) -> str | None:
    """Name of the snap package behind a snap mount unit, or None for any other unit.

    snapd creates one mount unit per package revision (var-lib-snapd-snap-core22-3177.mount)
    and a new one at every automatic refresh. Dashes inside the name arrive as \\x2d.
    """
    m = _SNAP_MOUNT_RE.match(unit)
    return m.group(1).replace("\\x2d", "-") if m else None


def unit_items(scope: str, enabled: list[str], commands: dict[str, str]) -> list[Item]:
    """Enabled units as findings. Snap mount units collapse into one item per snap package,
    without the revision in the key, so a refresh of the same package is not reported again."""
    items: dict[str, Item] = {}
    for unit in sorted(enabled):
        snap = snap_mount_name(unit)
        if snap:
            key = f"{scope}-snap:{snap}"
            items.setdefault(key, Item(key=key, label=f"snap package {snap} (mounted at boot)",
                                       reason="new snap package"))
            continue
        key = f"{scope}-unit:{unit}"
        items[key] = scheduled_item(key, f"{scope} unit {unit} (enabled)", commands.get(unit, ""))
    return list(items.values())


async def _systemd_scope(scope: str) -> list[Item] | None:
    flag = ["--user"] if scope == "user" else []
    timers_res = await _run("systemctl", *flag, "list-timers", "--all", "--no-legend", "--no-pager")
    units_res = await _run("systemctl", *flag, "list-unit-files", "--state=enabled", "--no-legend", "--no-pager")
    if timers_res is None or units_res is None:
        return None
    timers = parse_timers(timers_res[1])
    enabled = parse_unit_files(units_res[1])
    services = sorted({u for u in list(timers.values()) + enabled
                       if u.endswith(".service") and "@." not in u})
    commands: dict[str, str] = {}
    if services:
        show = await _run("systemctl", *flag, "show", "--no-pager", "-p", "Id", "-p", "ExecStart", *services)
        if show is not None:
            commands = parse_exec_starts(show[1])
    items = []
    for timer, unit in sorted(timers.items()):
        items.append(scheduled_item(f"{scope}-timer:{timer}", f"{scope} timer {timer}", commands.get(unit, "")))
    items.extend(unit_items(scope, enabled, commands))
    return items


def parse_desktop_exec(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("Exec="):
            return line[5:].strip()
    return ""


def cron_lines(text: str) -> list[str]:
    return [l.strip() for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]


async def check_scheduled(autostart_dirs: list[Path] | None = None) -> CheckOutput:
    out = CheckOutput()
    for scope in ("system", "user"):
        items = await _systemd_scope(scope)
        if items is None:
            out.notes.append(f"Could not list {scope} timers and units (systemctl missing or not answering).")
        else:
            out.items.extend(items)

    if autostart_dirs is None:
        autostart_dirs = [Path.home() / ".config/autostart", Path("/etc/xdg/autostart")]
    for directory in autostart_dirs:
        for path in sorted(directory.glob("*.desktop")) if directory.is_dir() else []:
            try:
                command = parse_desktop_exec(path.read_text(errors="replace"))
            except OSError:
                command = ""
            out.items.append(scheduled_item(f"autostart:{path}", f"autostart {path}", command))

    cron = await _run("crontab", "-l")
    if cron is not None and cron[0] == 0:
        for line in cron_lines(cron[1]):
            out.items.append(scheduled_item(f"cron:user:{line}", "cron job (your crontab)", line))
    for path in [Path("/etc/crontab")] + sorted(Path("/etc/cron.d").glob("*")):
        try:
            for line in cron_lines(path.read_text(errors="replace")):
                out.items.append(scheduled_item(f"cron:{path}:{line}", f"cron job ({path})", line))
        except OSError:
            continue
    out.notes.append("Cron jobs of root and of other users are not visible without root.")
    return out


# ---------------------------------------------------------------------------
# 7. SSH keys allowed to log in
# ---------------------------------------------------------------------------

_KEY_PREFIXES = ("ssh-", "ecdsa-", "sk-")


def parse_authorized_keys(text: str) -> list[tuple[str, str, str]]:
    """Return (key type, SHA256 fingerprint, comment) per key. Key material is never returned."""
    keys = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        tokens = line.split()
        for i, tok in enumerate(tokens[:-1]):
            if not tok.startswith(_KEY_PREFIXES):
                continue
            try:
                blob = base64.b64decode(tokens[i + 1], validate=True)
            except (binascii.Error, ValueError):
                continue
            name = tok.encode()
            if blob[4:4 + len(name)] != name:
                continue
            digest = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
            keys.append((tok, f"SHA256:{digest}", " ".join(tokens[i + 2:])))
            break
    return keys


async def check_ssh_keys(files: list[Path] | None = None) -> CheckOutput:
    if files is None:
        ssh_dir = Path.home() / ".ssh"
        files = [ssh_dir / "authorized_keys", ssh_dir / "authorized_keys2"]
    out = CheckOutput()
    for path in files:
        try:
            text = path.read_text(errors="replace")
        except FileNotFoundError:
            continue
        except OSError as e:
            out.notes.append(f"Could not read {path}: {e.strerror}")
            continue
        for key_type, fingerprint, comment in parse_authorized_keys(text):
            out.items.append(Item(
                key=fingerprint,
                label=f"{key_type} {fingerprint} {comment or '(no comment)'} in {path}",
                level=ALARM,
                reason="a new key is allowed to log in as you",
            ))
    out.notes.append("Keys of root and of other users are not visible without root.")
    return out


# ---------------------------------------------------------------------------
# 8. Executable files in temp folders
# ---------------------------------------------------------------------------

def scan_temp_executables(roots: tuple[str, ...] = TEMP_ROOTS,
                          max_entries: int = 200_000) -> tuple[dict[str, int], list[str], bool]:
    """Walk temp folders for executable regular files.

    Returns ({folder directly under the temp root: count}, hidden executables
    under /dev/shm, True if the walk was cut short).
    """
    buckets: dict[str, int] = {}
    hidden: list[str] = []
    seen = 0
    for root in roots:
        try:
            root_dev = os.stat(root).st_dev
        except OSError:
            continue
        stack = [root]
        while stack:
            current = stack.pop()
            try:
                entries = list(os.scandir(current))
            except OSError:
                continue
            for entry in entries:
                seen += 1
                if seen > max_entries:
                    return buckets, hidden, True
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if st.st_dev != root_dev:
                    continue
                if stat.S_ISDIR(st.st_mode):
                    stack.append(entry.path)
                elif stat.S_ISREG(st.st_mode) and st.st_mode & 0o111:
                    rel = os.path.relpath(entry.path, root)
                    bucket = os.path.join(root, rel.split(os.sep, 1)[0])
                    buckets[bucket] = buckets.get(bucket, 0) + 1
                    if root == "/dev/shm" and any(p.startswith(".") for p in rel.split(os.sep)):
                        hidden.append(entry.path)
    return buckets, hidden, False


def temp_items(buckets: dict[str, int], hidden: list[str]) -> list[Item]:
    items = [Item(key=path, label=f"Hidden executable in shared memory: {path}",
                  level=ALARM, reason="hidden programs in /dev/shm are a common hiding place", seed=False)
             for path in sorted(hidden)]
    for bucket, count in sorted(buckets.items()):
        items.append(Item(
            key=f"folder:{bucket}",
            label=f"{count} executable file{'s' if count != 1 else ''} under {bucket}",
            reason="executable files in a temp location not seen before",
        ))
    return items


async def check_temp_executables() -> CheckOutput:
    buckets, hidden, truncated = await asyncio.to_thread(scan_temp_executables)
    out = CheckOutput(items=temp_items(buckets, hidden))
    if truncated:
        out.notes.append("The temp folders hold very many files; the scan stopped early.")
    out.notes.append("Once a folder is accepted, further executables inside it are not reported again.")
    return out


# ---------------------------------------------------------------------------
# 9. Accounts
# ---------------------------------------------------------------------------

PRIVILEGED_GROUPS = ("wheel", "sudo", "docker")


def account_items(passwd_text: str, group_text: str) -> list[Item]:
    items = []
    for line in passwd_text.splitlines():
        parts = line.split(":")
        if len(parts) < 7 or line.startswith("#"):
            continue
        name, uid, shell = parts[0], parts[2], parts[6]
        if uid == "0" and name != "root":
            items.append(Item(key=f"uid0:{name}", label=f"Account {name} has user id 0 (same rights as root)",
                              level=ALARM, reason="a second root account", seed=False))
            continue
        kind = "system account" if uid.isdigit() and int(uid) < 1000 else "account"
        login = "" if shell.endswith(("nologin", "false")) else f", shell {shell}"
        items.append(Item(key=f"user:{name}:{uid}", label=f"{kind} {name} (id {uid}{login})",
                          reason="new account"))
    for line in group_text.splitlines():
        parts = line.split(":")
        if len(parts) < 4 or parts[0] not in PRIVILEGED_GROUPS:
            continue
        for member in filter(None, parts[3].split(",")):
            items.append(Item(key=f"group:{parts[0]}:{member}", label=f"{member} is a member of group {parts[0]}",
                              reason=f"new member of {parts[0]}, a group with root-level rights"))
    return items


async def check_accounts() -> CheckOutput:
    try:
        passwd_text = Path("/etc/passwd").read_text(errors="replace")
        group_text = Path("/etc/group").read_text(errors="replace")
    except OSError as e:
        return CheckOutput(error=f"Could not read the account files: {e.strerror}")
    return CheckOutput(items=account_items(passwd_text, group_text))


# ---------------------------------------------------------------------------
# Running, baseline, storage
# ---------------------------------------------------------------------------

CHECKS = [
    ("logins", "Remote logins", check_logins),
    ("failed_logins", "Failed logins", check_failed_logins),
    ("sessions", "Current sessions", check_sessions),
    ("processes", "Suspicious processes", check_processes),
    ("ports", "Listening ports", check_ports),
    ("scheduled", "Scheduled jobs and autostart", check_scheduled),
    ("ssh_keys", "SSH keys allowed to log in", check_ssh_keys),
    ("temp_executables", "Executables in temp folders", check_temp_executables),
    ("accounts", "Accounts and privileged groups", check_accounts),
]
CHECK_TITLES = {name: title for name, title, _ in CHECKS}


async def collect() -> dict[str, CheckOutput]:
    """Run all checks in parallel. A check that crashes becomes an error, not a crash."""
    results = await asyncio.gather(*[fn() for _, _, fn in CHECKS], return_exceptions=True)
    outputs = {}
    for (name, _, _), result in zip(CHECKS, results):
        if isinstance(result, CheckOutput):
            outputs[name] = result
        else:
            outputs[name] = CheckOutput(error=f"check failed: {result!r}")
    return outputs


async def evaluate(db, outputs: dict[str, CheckOutput]) -> IntrusionResult:
    """Compare what the checks saw with the baseline and update the baseline."""
    now = datetime.now(timezone.utc).isoformat()
    result = IntrusionResult()
    for name, output in outputs.items():
        title = CHECK_TITLES.get(name, name)
        report = CheckReport(name=name, title=title, notes=list(output.notes), error=output.error)
        result.checks.append(report)
        if output.error:
            report.status = "ERROR"
            continue

        seeded_key = f"intrusion_seeded:{name}"
        seeded = await db.fetchone("SELECT value FROM _meta WHERE key = ?", (seeded_key,)) is not None
        report.first_run = not seeded
        rows = await db.fetchall(
            "SELECT item_key, first_seen, acknowledged_at FROM intrusion_baseline WHERE check_name = ?",
            (name,),
        )
        baseline = {r["item_key"]: r for r in rows}

        levels = set()
        seen_keys = set()
        for item in output.items:
            if item.key in seen_keys:
                continue
            seen_keys.add(item.key)
            row = baseline.get(item.key)
            if row is None:
                accepted = not seeded and item.seed
                first_seen = now
                await db.execute(
                    "INSERT OR IGNORE INTO intrusion_baseline (check_name, item_key, label, first_seen, last_seen, acknowledged_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (name, item.key, item.label, now, now, now if accepted else None),
                )
            else:
                accepted = row["acknowledged_at"] is not None
                first_seen = row["first_seen"]
                await db.execute(
                    "UPDATE intrusion_baseline SET last_seen = ?, label = ? WHERE check_name = ? AND item_key = ?",
                    (now, item.label, name, item.key),
                )
            if accepted:
                if len(report.known) < _INVENTORY_LIMIT:
                    report.known.append(item.label)
            else:
                levels.add(item.level)
                result.findings.append(Finding(check=name, title=title, key=item.key, level=item.level,
                                               label=item.label, reason=item.reason, first_seen=first_seen))
        report.total_items = len(seen_keys)
        report.status = ALARM if ALARM in levels else LOOK if LOOK in levels else "OK"
        if not seeded:
            await db.execute("INSERT OR REPLACE INTO _meta (key, value) VALUES (?, ?)", (seeded_key, now))
    result.findings.sort(key=lambda f: (f.level != ALARM, f.title, f.label))
    await db.commit()
    return result


_run_lock = asyncio.Lock()


async def run_checks(db) -> IntrusionResult:
    """Run the intrusion checks and the hardening tips. Does not store the result."""
    from . import hardening   # imported here: hardening itself imports this module

    start = time.monotonic()
    outputs, tips = await asyncio.gather(collect(), hardening.collect(db))
    result = await evaluate(db, outputs)
    result.hardening = tips
    result.duration_seconds = round(time.monotonic() - start, 2)
    return result


async def _store_snapshot(db, result: IntrusionResult, source: str) -> str:
    now = datetime.now(timezone.utc).isoformat()
    await db.execute(
        "INSERT INTO intrusion_snapshots (checked_at, source, results) VALUES (?, ?, ?)",
        (now, source, result.to_json()),
    )
    await db.commit()
    return now


async def run_and_store(db, source: str = "manual") -> tuple[IntrusionResult, str]:
    """Run the checks and store the result. One run at a time."""
    async with _run_lock:
        result = await run_checks(db)
        return result, await _store_snapshot(db, result, source)


async def latest_or_run(db, source: str = "auto") -> tuple[IntrusionResult, str]:
    """Return the latest stored result; run the checks only if there is none.

    Waits for a run that is already under way (the one started at startup)
    instead of starting a second one next to it.
    """
    result, checked_at = await load_latest_snapshot(db)
    if result is not None:
        return result, checked_at
    async with _run_lock:
        result, checked_at = await load_latest_snapshot(db)
        if result is not None:
            return result, checked_at
        result = await run_checks(db)
        return result, await _store_snapshot(db, result, source)


async def load_latest_snapshot(db) -> tuple[IntrusionResult | None, str | None]:
    row = await db.fetchone(
        "SELECT results, checked_at FROM intrusion_snapshots ORDER BY id DESC LIMIT 1"
    )
    if not row:
        return None, None
    return IntrusionResult.from_json(row["results"]), row["checked_at"]


async def load_snapshot_history(db, limit: int = 20) -> list[dict]:
    rows = await db.fetchall(
        "SELECT checked_at, source, results FROM intrusion_snapshots ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    history = []
    for row in rows:
        result = IntrusionResult.from_json(row["results"])
        history.append({
            "checked_at": row["checked_at"],
            "source": row["source"],
            "worst_level": result.worst_level,
            "alarm_count": result.alarm_count,
            "look_count": result.look_count,
            "error_count": result.error_count,
        })
    return history


async def acknowledge(db, check: str, key: str) -> IntrusionResult | None:
    """Mark one finding as known and take it out of the latest stored result."""
    now = datetime.now(timezone.utc).isoformat()
    await db.execute(
        "UPDATE intrusion_baseline SET acknowledged_at = ? WHERE check_name = ? AND item_key = ?"
        " AND acknowledged_at IS NULL",
        (now, check, key),
    )
    row = await db.fetchone("SELECT id, results FROM intrusion_snapshots ORDER BY id DESC LIMIT 1")
    if not row:
        await db.commit()
        return None
    result = IntrusionResult.from_json(row["results"])
    accepted = [f for f in result.findings if f.check == check and f.key == key]
    result.findings = [f for f in result.findings if not (f.check == check and f.key == key)]
    for report in result.checks:
        if report.name != check:
            continue
        report.known.extend(f.label for f in accepted)
        if not report.error:
            levels = {f.level for f in result.findings if f.check == check}
            report.status = ALARM if ALARM in levels else LOOK if LOOK in levels else "OK"
    await db.execute("UPDATE intrusion_snapshots SET results = ? WHERE id = ?", (result.to_json(), row["id"]))
    await db.commit()
    return result
