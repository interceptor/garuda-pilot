"""Hardening tips — how this machine is set up, most important first.

Unlike the intrusion checks these do not compare against a baseline: a tip
stays until the setting changes or the user says "not for me". Everything is
read without root and nothing is changed; each fix is shown as text to copy.
"""

from __future__ import annotations

import asyncio
import glob
import json
import os
import grp
import re
import stat
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

from .intrusion import Listener, _listeners, _me, _run

PASS = "PASS"
TIP = "TIP"
INFO = "INFO"          # worth knowing, optional or costly to change
UNKNOWN = "UNKNOWN"    # could not be read

BASELINE_CHECK = "hardening"   # check_name used for dismissed tips in intrusion_baseline

TIERS = {
    1: "Where desktop compromises actually come from",
    2: "If someone has the machine or your session",
    3: "Standard checklist items, small gain on a single-user desktop",
}


@dataclass
class Tip:
    key: str
    tier: int
    title: str
    status: str = PASS
    detail: str = ""     # what was found
    why: str = ""
    cost: str = ""       # what fixing it costs you
    fix: str = ""        # commands or steps, as text only
    link: str = ""
    dismissed: bool = False


_WIKI = "https://wiki.archlinux.org/title/"

# key: (tier, title, why, cost, fix, link)
META: dict[str, tuple[int, str, str, str, str, str]] = {
    "updates": (
        1, "Updates applied",
        "Unpatched software is the most common way into a machine.",
        "A full upgrade takes a few minutes and now and then a reboot.",
        "Run a full system upgrade (Upgrade System on the Dashboard, or: garuda-update).",
        _WIKI + "System_maintenance#Upgrading_the_system"),
    "firewall": (
        1, "Firewall",
        "Without a firewall every machine on your networks can reach every listening program.",
        "Programs that should be reachable (Samba, KDE Connect, a dev server) need an allow rule each.",
        "sudo pacman -S ufw\nsudo ufw default deny incoming\nsudo ufw default allow outgoing\n"
        "sudo ufw enable\nsudo systemctl enable --now ufw\n"
        "# then allow what you use, for example Samba from the home network only:\n"
        "sudo ufw allow from 192.168.1.0/24 to any port 445 proto tcp\n"
        "# note: ports published by Docker containers bypass ufw",
        _WIKI + "Uncomplicated_Firewall"),
    "ssh": (
        1, "SSH server",
        "An SSH server that accepts passwords can be attacked by guessing them.",
        "Key-only login needs a key on every device you log in from.",
        "# if you never log in to this machine from another one:\n"
        "sudo systemctl disable --now sshd\n"
        "# otherwise, after copying your key here (ssh-copy-id), in /etc/ssh/sshd_config:\n"
        "PasswordAuthentication no\nPermitRootLogin no\n"
        "sudo systemctl restart sshd",
        _WIKI + "OpenSSH#Force_public_key_authentication"),
    "package_sources": (
        1, "Package sources",
        "On Arch the realistic risk is a bad package. Each extra repository and each AUR "
        "package is someone else you trust with root on this machine.",
        "Removing a repository removes the packages that only it provides.",
        "Keep signature checking on (SigLevel = Required). Read the PKGBUILD before installing "
        "from the AUR. Remove foreign packages you no longer use (list them: pacman -Qm).",
        _WIKI + "Pacman/Package_signing"),
    "root_access": (
        1, "Root-equivalent groups",
        "Members of these groups can become root without a password, so any program running "
        "as you can too.",
        "Without the group, the tool needs sudo each time (or a rootless setup).",
        "# leave the group (takes effect after logging out):\nsudo gpasswd -d $USER docker\n"
        "# or switch to rootless Docker / Podman",
        _WIKI + "Docker#Installation"),
    "disk_encryption": (
        2, "Disk encryption",
        "Without encryption, anyone holding the disk (theft, repair, resale) can read everything.",
        "Encrypting an installed system means reinstalling or migrating. Swap alone is easy.",
        "# swap with a random key on each boot, in /etc/crypttab:\n"
        "swap  /dev/disk/by-partuuid/<partuuid>  /dev/urandom  swap,cipher=aes-xts-plain64,size=256\n"
        "# and in /etc/fstab use /dev/mapper/swap. Root and home: plan it for the next reinstall.",
        _WIKI + "Dm-crypt"),
    "session_lock": (
        2, "Autologin and screen lock",
        "With autologin or without a screen lock, physical access is enough to use your session.",
        "You type your password after boot and after a pause.",
        "System Settings > Screen Locking: lock automatically. "
        "Autologin: empty User= under [Autologin] in /etc/sddm.conf.d/.",
        _WIKI + "SDDM#Autologin"),
    "permissions": (
        2, "Home and SSH folder permissions",
        "Other accounts and services on this machine could read your files or keys.",
        "None.",
        "chmod 700 ~ ~/.ssh\nchmod 600 ~/.ssh/id_*\nchmod 644 ~/.ssh/*.pub",
        _WIKI + "Security#File_permissions"),
    "flatpak": (
        2, "Flatpak apps with full file access",
        "An app with access to your whole home or the host file system is not sandboxed.",
        "The app can then open only the folders you allow.",
        "flatpak override --user --nofilesystem=home --nofilesystem=host <app-id>\n"
        "# or use Flatseal to pick folders per app",
        _WIKI + "Flatpak#Permission_management"),
    "firmware": (
        2, "Firmware updates",
        "Fixes for the BIOS and for devices do not arrive through pacman.",
        "A firmware update usually needs a reboot; do not cut power while it runs.",
        "fwupdmgr get-updates\nfwupdmgr update",
        _WIKI + "Fwupd"),
    "cpu": (
        3, "CPU vulnerabilities and microcode",
        "Processor flaws are fixed by microcode and kernel mitigations.",
        "None for microcode. Some mitigations cost a little speed.",
        "sudo pacman -S amd-ucode   # or intel-ucode\n"
        "# then regenerate the boot entries and reboot. A fix may also need a BIOS update.",
        _WIKI + "Microcode"),
    "kernel_settings": (
        3, "Kernel settings",
        "These settings make some kernel attacks harder.",
        "Usually none. ptrace_scope, if listed, can get in the way of debuggers and some game tools.",
        "", _WIKI + "Security#Kernel_hardening"),
    "boot_integrity": (
        3, "Secure Boot, kernel lockdown, AppArmor",
        "They protect against tampering with the boot chain and limit what a broken program can do.",
        "Setup work; Secure Boot can break dual boot and out-of-tree drivers. "
        "AppArmor only helps for programs that have a profile.",
        "Optional. See the Arch wiki pages on Secure Boot and AppArmor before starting.",
        _WIKI + "Unified_Extensible_Firmware_Interface/Secure_Boot"),
    "login_lockout": (
        3, "Login lockout",
        "Locking an account after repeated wrong passwords stops guessing.",
        "You can lock yourself out for a few minutes after typos.",
        "In /etc/security/faillock.conf set for example: deny = 5",
        _WIKI + "Security#Lock_out_user_after_three_failed_login_attempts"),
}


def make_tip(key: str, status: str, detail: str, fix: str | None = None) -> Tip:
    tier, title, why, cost, default_fix, link = META[key]
    return Tip(key=key, tier=tier, title=title, status=status, detail=detail,
               why=why, cost=cost, fix=default_fix if fix is None else fix, link=link)


def _read(path: str | Path) -> str | None:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return None


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


# ---------------------------------------------------------------------------
# Tier 1
# ---------------------------------------------------------------------------

UPGRADE_MAX_DAYS = 14
_UPGRADE_RE = re.compile(r"^\[([^\]]+)\] \[PACMAN\] starting full system upgrade")


def parse_last_full_upgrade(log_text: str) -> datetime | None:
    for line in reversed(log_text.splitlines()):
        m = _UPGRADE_RE.match(line)
        if m:
            try:
                return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S%z")
            except ValueError:
                continue
    return None


def updates_tip(last_upgrade: datetime | None, now: datetime, pending_security: int) -> Tip:
    if last_upgrade is None:
        return make_tip("updates", UNKNOWN, "No full system upgrade found in the pacman log.")
    days = (now - last_upgrade).days
    parts = [f"Last full upgrade {_plural(days, 'day')} ago."]
    if pending_security:
        parts.append(f"{_plural(pending_security, 'pending update')} fix known security issues (see Preview).")
    status = TIP if days > UPGRADE_MAX_DAYS or pending_security else PASS
    return make_tip("updates", status, " ".join(parts))


async def check_updates(db=None, pacman_log: Path = Path("/var/log/pacman.log")) -> Tip:
    text = await asyncio.to_thread(_read, pacman_log)
    pending = 0
    if db is not None:
        try:
            row = await db.fetchone(
                "SELECT COUNT(*) AS cnt FROM pending_updates WHERE COALESCE(security_severity, '') != ''")
            pending = row["cnt"] if row else 0
        except Exception:
            pending = 0
    last = parse_last_full_upgrade(text) if text else None
    return updates_tip(last, datetime.now(timezone.utc), pending)


FIREWALL_UNITS = ("ufw", "firewalld", "nftables", "iptables")


def firewall_tip(firewall_active: bool, listeners: list[Listener]) -> Tip:
    open_tcp = sorted({l.port for l in listeners if l.proto == "tcp" and l.wildcard})
    if firewall_active:
        return make_tip("firewall", PASS, "A firewall service is active.")
    if not open_tcp:
        return make_tip("firewall", INFO,
                        "No firewall service is active, but nothing listens on all interfaces either.")
    shown = ", ".join(map(str, open_tcp[:12])) + (" ..." if len(open_tcp) > 12 else "")
    return make_tip("firewall", TIP,
                    f"No firewall service is active ({', '.join(FIREWALL_UNITS)}). "
                    f"TCP ports listening on all interfaces: {shown}. "
                    "Rules loaded by Docker or Tailscale are not visible without root.")


async def _any_active(*units: str) -> bool:
    res = await _run("systemctl", "is-active", *units)
    return res is not None and any(l.strip() == "active" for l in res[1].splitlines())


async def check_firewall() -> Tip:
    return firewall_tip(await _any_active(*FIREWALL_UNITS), await _listeners() or [])


def parse_sshd_config(main: Path, _depth: int = 0) -> dict[str, str]:
    """Global sshd settings, first value wins (as sshd does). Raises OSError if unreadable."""
    settings: dict[str, str] = {}
    for raw in main.read_text(errors="replace").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.replace("=", " ", 1).split(None, 1)
        keyword = parts[0].lower()
        value = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if keyword == "match":
            break
        if keyword == "include" and _depth < 4:
            for pattern in value.split():
                if not pattern.startswith("/"):
                    pattern = str(main.parent / pattern) if _depth else f"/etc/ssh/{pattern}"
                for included in sorted(glob.glob(pattern)):
                    try:
                        for k, v in parse_sshd_config(Path(included), _depth + 1).items():
                            settings.setdefault(k, v)
                    except OSError:
                        continue
            continue
        settings.setdefault(keyword, value)
    return settings


def ssh_tip(sshd_active: bool, settings: dict[str, str] | None) -> Tip:
    if not sshd_active:
        return make_tip("ssh", PASS, "No SSH server is running.")
    if settings is None:
        return make_tip("ssh", UNKNOWN, "An SSH server is running; its settings are not readable without root.")
    problems = []
    if settings.get("passwordauthentication", "yes").lower() != "no":
        problems.append("accepts password logins")
    if settings.get("permitrootlogin", "prohibit-password").lower() == "yes":
        problems.append("lets root log in with a password")
    if not problems:
        return make_tip("ssh", PASS, "The SSH server is running with key-only login.")
    return make_tip("ssh", TIP, f"The SSH server is running and {' and '.join(problems)}.")


async def check_ssh(sshd_config: Path = Path("/etc/ssh/sshd_config")) -> Tip:
    active = await _any_active("sshd.service", "sshd.socket", "ssh.service", "ssh.socket")
    settings = None
    if active:
        try:
            settings = parse_sshd_config(sshd_config)
        except OSError:
            settings = None
    return ssh_tip(active, settings)


OFFICIAL_REPOS = {"core", "extra", "multilib", "core-testing", "extra-testing", "multilib-testing"}
_WEAK_SIG = ("never", "trustall", "packagetrustall")


def parse_pacman_conf(text: str) -> dict[str, str]:
    """Return {section: SigLevel value or ''} for [options] and every repository."""
    sections: dict[str, str] = {}
    current = ""
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            sections.setdefault(current, "")
        elif current and "=" in line:
            key, value = (p.strip() for p in line.split("=", 1))
            if key == "SigLevel":
                sections[current] = value
    return sections


def package_sources_tip(sections: dict[str, str], foreign_count: int | None) -> Tip:
    repos = [name for name in sections if name != "options"]
    weak = [name for name, sig in sections.items() if any(w in sig.lower().split() for w in _WEAK_SIG)]
    third_party = [r for r in repos if r not in OFFICIAL_REPOS]
    parts = []
    if weak:
        where = ", ".join("global setting" if w == "options" else w for w in weak)
        parts.append(f"Signature checking is weakened for: {where}.")
    if third_party:
        noun = "third-party repository" if len(third_party) == 1 else "third-party repositories"
        parts.append(f"{len(third_party)} {noun}: {', '.join(third_party)}.")
    if foreign_count:
        parts.append(f"{_plural(foreign_count, 'package')} from outside the repositories (AUR or manual).")
    if weak:
        return make_tip("package_sources", TIP, " ".join(parts))
    if parts:
        parts.append("Signatures are required.")
        return make_tip("package_sources", INFO, " ".join(parts))
    return make_tip("package_sources", PASS, "Only official repositories, signatures required, no foreign packages.")


async def check_package_sources(pacman_conf: Path = Path("/etc/pacman.conf")) -> Tip:
    text = _read(pacman_conf)
    if text is None:
        return make_tip("package_sources", UNKNOWN, f"{pacman_conf} is not readable.")
    foreign = await _run("pacman", "-Qmq")
    count = len([l for l in foreign[1].splitlines() if l.strip()]) if foreign is not None else None
    return package_sources_tip(parse_pacman_conf(text), count)


ROOT_GROUPS = ("docker", "libvirt", "lxd", "incus-admin")


def root_access_tip(user: str, groups: set[str]) -> Tip:
    found = [g for g in ROOT_GROUPS if g in groups]
    note = " Whether sudo works without a password is not checked (readable by root only)."
    if not found:
        return make_tip("root_access", PASS, f"{user} is in none of: {', '.join(ROOT_GROUPS)}." + note)
    fix = "\n".join(["# leave a group (takes effect after logging out):"]
                    + [f"sudo gpasswd -d {user} {g}" for g in found]
                    + ["# docker: rootless Docker or Podman avoid the group entirely"])
    return make_tip("root_access", TIP,
                    f"{user} is a member of: {', '.join(found)}. Each gives root-level control." + note, fix)


async def check_root_access() -> Tip:
    try:
        groups = {grp.getgrgid(g).gr_name for g in os.getgroups()}
    except KeyError:
        groups = set()
    return root_access_tip(_me(), groups)


# ---------------------------------------------------------------------------
# Tier 2
# ---------------------------------------------------------------------------

def encryption_tip(lsblk: dict) -> Tip:
    """Judge from `lsblk -J -o NAME,TYPE,MOUNTPOINTS` whether /, /home and swap sit on encrypted volumes."""
    mounts: dict[str, bool] = {}
    swaps: dict[str, bool] = {}

    def walk(node: dict, encrypted: bool) -> None:
        encrypted = encrypted or node.get("type") == "crypt"
        for mp in node.get("mountpoints") or []:
            if mp in ("/", "/home"):
                mounts[mp] = encrypted
            elif mp == "[SWAP]" and not str(node.get("name", "")).startswith("zram"):
                swaps[str(node.get("name"))] = encrypted
        for child in node.get("children") or []:
            walk(child, encrypted)

    for device in lsblk.get("blockdevices") or []:
        walk(device, False)
    if "/" not in mounts:
        return make_tip("disk_encryption", UNKNOWN, "Could not find the volume that holds the system.")
    open_parts = [f"{mp} ({'system' if mp == '/' else 'your files'})" for mp, enc in sorted(mounts.items()) if not enc]
    open_parts += [f"swap partition {name}" for name, enc in sorted(swaps.items()) if not enc]
    if open_parts:
        return make_tip("disk_encryption", TIP, f"Not encrypted: {', '.join(open_parts)}.")
    return make_tip("disk_encryption", PASS, "System, home and swap are on encrypted volumes.")


async def check_disk_encryption() -> Tip:
    res = await _run("lsblk", "-J", "-o", "NAME,TYPE,MOUNTPOINTS")
    if res is None or res[0] != 0:
        return make_tip("disk_encryption", UNKNOWN, "lsblk is not available.")
    try:
        return encryption_tip(json.loads(res[1]))
    except json.JSONDecodeError:
        return make_tip("disk_encryption", UNKNOWN, "Could not read the lsblk output.")


def ini_value(text: str, section: str, key: str) -> str | None:
    """Value of key in [section] of an INI-style file, or None if not set."""
    current, found = "", None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1]
        elif current == section and "=" in line and not line.startswith(("#", ";")):
            k, v = line.split("=", 1)
            if k.strip() == key:
                found = v.strip()
    return found


def session_lock_tip(autologin_user: str, autolock_off: bool) -> Tip:
    problems = []
    if autologin_user:
        problems.append(f"autologin is on for {autologin_user}")
    if autolock_off:
        problems.append("the screen does not lock automatically")
    if problems:
        return make_tip("session_lock", TIP, f"{' and '.join(problems).capitalize()}.")
    return make_tip("session_lock", PASS, "No autologin; automatic screen lock is not switched off.")


async def check_session_lock(sddm_files: list[Path] | None = None, lock_rc: Path | None = None) -> Tip:
    if sddm_files is None:
        sddm_files = [Path(p) for p in sorted(glob.glob("/usr/lib/sddm/sddm.conf.d/*.conf"))
                      + sorted(glob.glob("/etc/sddm.conf.d/*.conf")) + ["/etc/sddm.conf"]]
    user = ""
    for path in sddm_files:   # later files override earlier ones
        text = _read(path)
        value = ini_value(text, "Autologin", "User") if text else None
        if value is not None:
            user = value
    lock_text = _read(lock_rc or Path.home() / ".config/kscreenlockerrc")
    autolock = ini_value(lock_text, "Daemon", "Autolock") if lock_text else None
    return session_lock_tip(user, (autolock or "").lower() == "false")


def permissions_tip(modes: dict[str, int]) -> Tip:
    """modes: {path: permission bits}. Anything readable by group or others is reported."""
    loose = [f"{path} ({mode & 0o777:o})" for path, mode in sorted(modes.items()) if mode & 0o077]
    if loose:
        return make_tip("permissions", TIP, f"Readable by other accounts: {', '.join(loose)}.")
    return make_tip("permissions", PASS, "Home folder, ~/.ssh and private keys are readable by you only.")


async def check_permissions(home: Path | None = None) -> Tip:
    home = home or Path.home()
    paths = [home, home / ".ssh"]
    ssh_dir = home / ".ssh"
    if ssh_dir.is_dir():
        paths += [p for p in sorted(ssh_dir.glob("id_*")) if p.suffix != ".pub"]
    modes = {}
    for path in paths:
        try:
            modes[str(path)] = stat.S_IMODE(path.stat().st_mode)
        except OSError:
            continue
    return permissions_tip(modes)


def flatpak_wide_access(permissions_text: str) -> bool:
    """True if `flatpak info --show-permissions` grants the whole home or host file system."""
    for line in permissions_text.splitlines():
        if line.startswith("filesystems="):
            entries = {e.split(":", 1)[0].strip() for e in line.split("=", 1)[1].split(";")}
            return bool(entries & {"host", "home"})
    return False


def flatpak_tip(wide: list[str], total: int) -> Tip:
    if total == 0:
        return make_tip("flatpak", PASS, "No Flatpak apps installed.")
    if not wide:
        return make_tip("flatpak", PASS, f"None of {_plural(total, 'Flatpak app')} has full file access.")
    fix = "\n".join(["# backup and file-manager apps need this access; for the others:"]
                    + [f"flatpak override --user --nofilesystem=home --nofilesystem=host {app}" for app in sorted(wide)[:10]]
                    + ["# undo with: flatpak override --user --reset <app-id>   (or use Flatseal to pick folders)"])
    return make_tip("flatpak", TIP,
                    f"{len(wide)} of {_plural(total, 'Flatpak app')} can read your whole home or the host: "
                    f"{', '.join(sorted(wide)[:10])}{' ...' if len(wide) > 10 else ''}.", fix)


async def check_flatpak() -> Tip:
    res = await _run("flatpak", "list", "--app", "--columns=application")
    if res is None:
        return make_tip("flatpak", PASS, "Flatpak is not installed.")
    apps = [l.strip() for l in res[1].splitlines() if l.strip()]
    limit = asyncio.Semaphore(8)

    async def wide(app: str) -> bool:
        async with limit:
            info = await _run("flatpak", "info", "--show-permissions", app)
        return info is not None and flatpak_wide_access(info[1])

    flags = await asyncio.gather(*[wide(a) for a in apps])
    return flatpak_tip([a for a, w in zip(apps, flags) if w], len(apps))


def firmware_tip(output: str) -> Tip:
    """Judge `fwupdmgr get-updates --json` output."""
    try:
        devices = json.loads(output).get("Devices") or []
    except (json.JSONDecodeError, AttributeError):
        return make_tip("firmware", PASS, "No firmware updates are waiting.")
    names = [d.get("Name", "unknown device") for d in devices if d.get("Releases")]
    if not names:
        return make_tip("firmware", PASS, "No firmware updates are waiting.")
    return make_tip("firmware", TIP, f"Firmware updates are waiting for: {', '.join(names)}.")


async def check_firmware() -> Tip:
    res = await _run("fwupdmgr", "get-updates", "--json", timeout=25)
    if res is None:
        return make_tip("firmware", UNKNOWN, "fwupdmgr is not installed or did not answer, so firmware updates are not checked.")
    return firmware_tip(res[1])


# ---------------------------------------------------------------------------
# Tier 3
# ---------------------------------------------------------------------------

def cpu_tip(vulnerabilities: dict[str, str], microcode_package: str, microcode_installed: bool | None) -> Tip:
    open_ = [f"{name} ({text.strip()})" for name, text in sorted(vulnerabilities.items())
             if text.strip().startswith("Vulnerable")]
    parts = []
    if open_:
        parts.append(f"The kernel reports no mitigation for: {', '.join(open_)}.")
    if microcode_installed is False:
        parts.append(f"The microcode package {microcode_package} is not installed.")
    if parts:
        fix = None
        if microcode_installed is False:
            fix = (f"sudo pacman -S {microcode_package}\n"
                   "# then regenerate the boot entries (for GRUB: sudo grub-mkconfig -o /boot/grub/grub.cfg) and reboot")
        elif open_:
            parts.append(f"{microcode_package or 'Microcode'} is installed, so the fix probably has to come from a BIOS update.")
            fix = ("# look for a BIOS update from the maker of the board or laptop:\n"
                   "fwupdmgr get-updates\n# or the support page of the manufacturer")
        return make_tip("cpu", TIP, " ".join(parts), fix)
    if not vulnerabilities:
        return make_tip("cpu", UNKNOWN, "The kernel does not list CPU vulnerabilities on this machine.")
    return make_tip("cpu", PASS, f"All {len(vulnerabilities)} known CPU vulnerabilities are mitigated or do not apply.")


async def check_cpu(vuln_dir: Path = Path("/sys/devices/system/cpu/vulnerabilities")) -> Tip:
    vulnerabilities = {}
    if vuln_dir.is_dir():
        for path in vuln_dir.iterdir():
            text = _read(path)
            if text is not None:
                vulnerabilities[path.name] = text
    cpuinfo = _read("/proc/cpuinfo") or ""
    package = "amd-ucode" if "AuthenticAMD" in cpuinfo else "intel-ucode" if "GenuineIntel" in cpuinfo else ""
    installed: bool | None = None
    if package:
        res = await _run("pacman", "-Qq", package)
        installed = None if res is None else res[0] == 0
    return cpu_tip(vulnerabilities, package, installed)


# (sysctl name, comparison, wanted value, what it does)
SYSCTLS = [
    ("kernel.kptr_restrict", "min", 1, "hides kernel memory addresses from programs"),
    ("kernel.dmesg_restrict", "min", 1, "keeps the kernel log from normal programs"),
    ("kernel.yama.ptrace_scope", "min", 1, "stops programs from inspecting each other"),
    ("kernel.unprivileged_bpf_disabled", "min", 1, "keeps normal programs from loading kernel filters"),
    ("net.ipv4.tcp_syncookies", "min", 1, "protects against connection floods"),
    ("net.ipv4.conf.all.rp_filter", "min", 1, "drops packets with a faked sender address"),
    ("net.ipv4.conf.all.accept_redirects", "max", 0, "ignores route changes sent by other machines"),
]


def kernel_settings_tip(values: dict[str, int | None]) -> Tip:
    weak = []
    for name, op, wanted, what in SYSCTLS:
        value = values.get(name)
        if value is None:
            continue
        if (op == "min" and value < wanted) or (op == "max" and value > wanted):
            weak.append((name, value, wanted, what))
    checked = sum(1 for name, *_ in SYSCTLS if values.get(name) is not None)
    if not checked:
        return make_tip("kernel_settings", UNKNOWN, "Kernel settings are not readable.")
    if not weak:
        return make_tip("kernel_settings", PASS, f"All {checked} checked kernel settings are at the recommended value.")
    detail = "; ".join(f"{name} is {value}, recommended {wanted} ({what})" for name, value, wanted, what in weak)
    fix = "\n".join(["# as root, in /etc/sysctl.d/99-hardening.conf:"]
                    + [f"{name} = {wanted}" for name, _, wanted, _ in weak]
                    + ["# then: sudo sysctl --system"])
    return make_tip("kernel_settings", TIP, f"{detail}.", fix)


def _sysctl(name: str) -> int | None:
    text = _read("/proc/sys/" + name.replace(".", "/"))
    try:
        return int(text.split()[0]) if text else None
    except (ValueError, IndexError):
        return None


async def check_kernel_settings() -> Tip:
    values = {name: _sysctl(name) for name, *_ in SYSCTLS}
    # The effective reverse-path filter is the stricter of "all" and the per-interface default.
    default_rp = _sysctl("net.ipv4.conf.default.rp_filter")
    if default_rp is not None and values.get("net.ipv4.conf.all.rp_filter") is not None:
        values["net.ipv4.conf.all.rp_filter"] = max(values["net.ipv4.conf.all.rp_filter"], default_rp)
    return kernel_settings_tip(values)


def boot_integrity_tip(secure_boot: bool | None, lockdown: str, lsm: str) -> Tip:
    modules = [m for m in ("apparmor", "selinux") if m in lsm.split(",")]
    locked = "[none]" not in lockdown and bool(lockdown.strip())
    parts = [
        "Secure Boot is " + ("on" if secure_boot else "off" if secure_boot is False else "not available (no UEFI)"),
        "kernel lockdown is " + ("on" if locked else "off"),
        (f"{modules[0]} is active" if modules else "no AppArmor or SELinux"),
    ]
    status = PASS if secure_boot and modules else INFO
    return make_tip("boot_integrity", status, f"{'; '.join(parts)}.")


async def check_boot_integrity() -> Tip:
    secure_boot: bool | None = None
    for path in glob.glob("/sys/firmware/efi/efivars/SecureBoot-*"):
        try:
            data = Path(path).read_bytes()
            secure_boot = len(data) >= 5 and data[4] == 1
        except OSError:
            pass
    return boot_integrity_tip(secure_boot,
                              _read("/sys/kernel/security/lockdown") or "",
                              (_read("/sys/kernel/security/lsm") or "").strip())


def login_lockout_tip(faillock_conf: str | None) -> Tip:
    deny = 3   # pam_faillock default
    for raw in (faillock_conf or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        m = re.match(r"deny\s*=\s*(\d+)$", line)
        if m:
            deny = int(m.group(1))
    if deny == 0:
        return make_tip("login_lockout", TIP, "Lockout after wrong passwords is switched off (deny = 0).")
    return make_tip("login_lockout", PASS, f"Accounts lock after {_plural(deny, 'wrong password')}.")


async def check_login_lockout(conf: Path = Path("/etc/security/faillock.conf")) -> Tip:
    return login_lockout_tip(_read(conf))


# ---------------------------------------------------------------------------
# Running and dismissing
# ---------------------------------------------------------------------------

CHECKS = [
    ("updates", check_updates),
    ("firewall", check_firewall),
    ("ssh", check_ssh),
    ("package_sources", check_package_sources),
    ("root_access", check_root_access),
    ("disk_encryption", check_disk_encryption),
    ("session_lock", check_session_lock),
    ("permissions", check_permissions),
    ("flatpak", check_flatpak),
    ("firmware", check_firmware),
    ("cpu", check_cpu),
    ("kernel_settings", check_kernel_settings),
    ("boot_integrity", check_boot_integrity),
    ("login_lockout", check_login_lockout),
]


async def dismissed_keys(db) -> set[str]:
    rows = await db.fetchall(
        "SELECT item_key FROM intrusion_baseline WHERE check_name = ? AND acknowledged_at IS NOT NULL",
        (BASELINE_CHECK,),
    )
    return {r["item_key"] for r in rows}


async def collect(db) -> list[dict]:
    """Run all hardening checks in priority order. Returns plain dicts for storage."""
    calls = [fn(db) if key == "updates" else fn() for key, fn in CHECKS]
    results = await asyncio.gather(*calls, return_exceptions=True)
    dismissed = await dismissed_keys(db)
    tips = []
    for (key, _), result in zip(CHECKS, results):
        tip = result if isinstance(result, Tip) else make_tip(key, UNKNOWN, f"Check failed: {result!r}")
        tip.dismissed = tip.key in dismissed
        tips.append(asdict(tip))
    return tips


async def set_dismissed(db, key: str, dismissed: bool) -> None:
    """Remember (or forget) that the user does not want this tip. Only garuda-pilot's own data changes."""
    if key not in META:
        return
    now = datetime.now(timezone.utc).isoformat()
    await db.execute("DELETE FROM intrusion_baseline WHERE check_name = ? AND item_key = ?",
                     (BASELINE_CHECK, key))
    if dismissed:
        await db.execute(
            "INSERT INTO intrusion_baseline (check_name, item_key, label, first_seen, last_seen, acknowledged_at)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (BASELINE_CHECK, key, META[key][1], now, now, now),
        )
    row = await db.fetchone("SELECT id, results FROM intrusion_snapshots ORDER BY id DESC LIMIT 1")
    if row:
        data = json.loads(row["results"])
        for tip in data.get("hardening", []):
            if tip.get("key") == key:
                tip["dismissed"] = dismissed
        await db.execute("UPDATE intrusion_snapshots SET results = ? WHERE id = ?", (json.dumps(data), row["id"]))
    await db.commit()
