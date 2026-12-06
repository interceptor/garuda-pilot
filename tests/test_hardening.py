"""Tests for the hardening tips: one judgement function per tip, plus dismissing."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from garuda_pilot.analysis import hardening as hd
from garuda_pilot.analysis import intrusion as it
from garuda_pilot.analysis.hardening import INFO, PASS, TIP, UNKNOWN
from garuda_pilot.analysis.intrusion import Listener
from garuda_pilot.db import Database

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=timezone.utc)


def run(coro):
    return asyncio.run(coro)


def test_every_check_has_metadata_and_tiers_are_ordered():
    keys = [key for key, _ in hd.CHECKS]
    assert set(keys) == set(hd.META) and len(keys) == 14
    tiers = [hd.META[key][0] for key in keys]
    assert tiers == sorted(tiers) and set(tiers) == set(hd.TIERS)
    tip = hd.make_tip("firewall", TIP, "detail")
    assert tip.tier == 1 and tip.why and tip.fix and tip.link.startswith("https://wiki.archlinux.org/")


# --- tier 1 ----------------------------------------------------------------

def test_parse_last_full_upgrade():
    log = (
        "[2026-11-01T10:00:00+0100] [PACMAN] starting full system upgrade\n"
        "[2026-11-01T10:05:00+0100] [ALPM] upgraded linux (1 -> 2)\n"
        "[2026-12-05T17:26:52+0100] [PACMAN] starting full system upgrade\n"
        "[2026-12-05T17:30:00+0100] [PACMAN] Running 'pacman -S foo'\n"
    )
    assert hd.parse_last_full_upgrade(log) == datetime.fromisoformat("2026-12-05T17:26:52+01:00")
    assert hd.parse_last_full_upgrade("[bad date] [PACMAN] starting full system upgrade\n") is None
    assert hd.parse_last_full_upgrade("") is None


def test_updates_tip():
    assert hd.updates_tip(NOW - timedelta(days=1), NOW, 0).status == PASS
    assert hd.updates_tip(NOW - timedelta(days=14), NOW, 0).status == PASS
    old = hd.updates_tip(NOW - timedelta(days=15), NOW, 0)
    assert old.status == TIP and "15 days ago" in old.detail
    pending = hd.updates_tip(NOW - timedelta(days=1), NOW, 2)
    assert pending.status == TIP and "2 pending updates" in pending.detail and "1 day ago" in pending.detail
    assert hd.updates_tip(None, NOW, 0).status == UNKNOWN


def test_firewall_tip():
    listeners = [Listener("tcp", "0.0.0.0", 22), Listener("tcp", "[::]", 445),
                 Listener("tcp", "127.0.0.1", 8080), Listener("udp", "0.0.0.0", 137)]
    off = hd.firewall_tip(False, listeners)
    assert off.status == TIP and "22, 445" in off.detail and "8080" not in off.detail and "137" not in off.detail
    assert hd.firewall_tip(True, listeners).status == PASS
    assert hd.firewall_tip(False, [Listener("tcp", "127.0.0.1", 22)]).status == INFO


def test_parse_sshd_config_first_value_wins(tmp_path):
    (tmp_path / "conf.d").mkdir()
    (tmp_path / "conf.d/10-a.conf").write_text("PasswordAuthentication no\n")
    (tmp_path / "conf.d/20-b.conf").write_text("PasswordAuthentication yes\nPermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(
        "# comment\n"
        f"Include {tmp_path}/conf.d/*.conf\n"
        "PermitRootLogin no   # later value loses\n"
        "KbdInteractiveAuthentication=no\n"
        "Match User git\n"
        "    X11Forwarding yes\n"
    )
    settings = hd.parse_sshd_config(main)
    assert settings["passwordauthentication"] == "no"
    assert settings["permitrootlogin"] == "yes"
    assert settings["kbdinteractiveauthentication"] == "no"
    assert "x11forwarding" not in settings
    with pytest.raises(OSError):
        hd.parse_sshd_config(tmp_path / "missing")


def test_ssh_tip():
    assert hd.ssh_tip(False, None).status == PASS
    assert hd.ssh_tip(True, None).status == UNKNOWN          # running, settings unreadable: no guess
    default = hd.ssh_tip(True, {})
    assert default.status == TIP and "password logins" in default.detail and "root" not in default.detail
    worst = hd.ssh_tip(True, {"permitrootlogin": "yes"})
    assert "password logins and lets root log in" in worst.detail
    assert hd.ssh_tip(True, {"passwordauthentication": "no"}).status == PASS


PACMAN_CONF = """\
[options]
HoldPkg     = pacman glibc
SigLevel    = Required DatabaseOptional
#SigLevel = Never

[garuda]
Include = /etc/pacman.d/chaotic-mirrorlist

[core]
Include = /etc/pacman.d/mirrorlist

[extra]
Include = /etc/pacman.d/mirrorlist

[chaotic-aur]
Include = /etc/pacman.d/chaotic-mirrorlist
"""


def test_package_sources_tip():
    sections = hd.parse_pacman_conf(PACMAN_CONF)
    assert sections == {"options": "Required DatabaseOptional", "garuda": "", "core": "", "extra": "", "chaotic-aur": ""}

    info = hd.package_sources_tip(sections, 37)
    assert info.status == INFO
    assert "2 third-party repositories: garuda, chaotic-aur" in info.detail and "37 packages" in info.detail

    clean = hd.package_sources_tip({"options": "Required", "core": "", "extra": ""}, 0)
    assert clean.status == PASS

    weak = hd.package_sources_tip(hd.parse_pacman_conf(PACMAN_CONF + "\n[custom]\nSigLevel = Optional TrustAll\n"), None)
    assert weak.status == TIP and "weakened for: custom" in weak.detail and "3 third-party" in weak.detail

    never = hd.package_sources_tip({"options": "Never", "core": ""}, 0)
    assert never.status == TIP and "global setting" in never.detail


def test_root_access_tip():
    none = hd.root_access_tip("mike", {"wheel", "video"})
    assert none.status == PASS and "sudo works without a password is not checked" in none.detail
    tip = hd.root_access_tip("mike", {"wheel", "docker", "libvirt"})
    assert tip.status == TIP and "docker, libvirt" in tip.detail
    assert "sudo gpasswd -d mike docker" in tip.fix and "sudo gpasswd -d mike libvirt" in tip.fix


# --- tier 2 ----------------------------------------------------------------

def _disk(children):
    return {"blockdevices": [{"name": "zram0", "type": "disk", "mountpoints": ["[SWAP]"]},
                             {"name": "nvme0n1", "type": "disk", "mountpoints": [None], "children": children}]}


def test_encryption_tip():
    plain = _disk([
        {"name": "nvme0n1p1", "type": "part", "mountpoints": ["/boot/efi"]},
        {"name": "nvme0n1p2", "type": "part", "mountpoints": ["/var/log", "/home", "/"]},
        {"name": "nvme0n1p3", "type": "part", "mountpoints": ["[SWAP]"]},
    ])
    tip = hd.encryption_tip(plain)
    assert tip.status == TIP
    assert "/ (system)" in tip.detail and "/home (your files)" in tip.detail
    assert "swap partition nvme0n1p3" in tip.detail and "zram" not in tip.detail

    encrypted = _disk([
        {"name": "nvme0n1p2", "type": "part", "mountpoints": [None], "children": [
            {"name": "cryptroot", "type": "crypt", "mountpoints": ["/", "/home"]}]},
    ])
    assert hd.encryption_tip(encrypted).status == PASS

    mixed = _disk([
        {"name": "nvme0n1p2", "type": "part", "mountpoints": [None], "children": [
            {"name": "cryptroot", "type": "crypt", "mountpoints": ["/"]}]},
        {"name": "nvme0n1p3", "type": "part", "mountpoints": ["[SWAP]"]},
    ])
    tip = hd.encryption_tip(mixed)
    assert tip.status == TIP and tip.detail == "Not encrypted: swap partition nvme0n1p3."

    assert hd.encryption_tip({"blockdevices": []}).status == UNKNOWN
    assert hd.encryption_tip({}).status == UNKNOWN


def test_ini_value_and_session_lock_tip():
    text = "[General]\nUser=other\n\n[Autologin]\nRelogin=false\nSession=plasma\n#User=ghost\nUser=mike\n"
    assert hd.ini_value(text, "Autologin", "User") == "mike"
    assert hd.ini_value(text, "Autologin", "Missing") is None
    assert hd.ini_value("[Autologin]\nUser=\n", "Autologin", "User") == ""

    assert hd.session_lock_tip("", False).status == PASS
    both = hd.session_lock_tip("mike", True)
    assert both.status == TIP and "Autologin is on for mike" in both.detail and "does not lock" in both.detail
    assert hd.session_lock_tip("", True).status == TIP


def test_check_session_lock_later_file_overrides(tmp_path):
    first = tmp_path / "10.conf"
    first.write_text("[Autologin]\nUser=mike\n")
    second = tmp_path / "20.conf"
    second.write_text("[Autologin]\nUser=\n")
    lock = tmp_path / "kscreenlockerrc"
    lock.write_text("[Daemon]\nAutolock=false\n")

    tip = run(hd.check_session_lock(sddm_files=[first, second, tmp_path / "missing"], lock_rc=tmp_path / "none"))
    assert tip.status == PASS
    tip = run(hd.check_session_lock(sddm_files=[second, first], lock_rc=lock))
    assert tip.status == TIP and "mike" in tip.detail and "does not lock" in tip.detail


def test_permissions(tmp_path):
    assert hd.permissions_tip({"/home/mike": 0o700, "/home/mike/.ssh/id_ed25519": 0o600}).status == PASS
    tip = hd.permissions_tip({"/home/mike": 0o755, "/home/mike/.ssh": 0o700})
    assert tip.status == TIP and "/home/mike (755)" in tip.detail and ".ssh" not in tip.detail

    home = tmp_path / "home"
    (home / ".ssh").mkdir(parents=True)
    home.chmod(0o700)
    (home / ".ssh").chmod(0o700)
    key = home / ".ssh/id_ed25519"
    key.write_text("private")
    key.chmod(0o644)
    pub = home / ".ssh/id_ed25519.pub"
    pub.write_text("public")
    pub.chmod(0o644)
    tip = run(hd.check_permissions(home=home))
    assert tip.status == TIP and "id_ed25519 (644)" in tip.detail and ".pub" not in tip.detail
    key.chmod(0o600)
    assert run(hd.check_permissions(home=home)).status == PASS


def test_flatpak():
    assert hd.flatpak_wide_access("[Context]\nshared=network;\nfilesystems=xdg-download;home:ro;\n")
    assert hd.flatpak_wide_access("[Context]\nfilesystems=host;\n")
    assert not hd.flatpak_wide_access("[Context]\nfilesystems=xdg-download;~/Games;host-os;\n")
    assert not hd.flatpak_wide_access("[Context]\nshared=network;\n")

    assert hd.flatpak_tip([], 0).status == PASS
    assert hd.flatpak_tip([], 3).status == PASS
    tip = hd.flatpak_tip(["org.b.App", "org.a.App"], 3)
    assert tip.status == TIP and "2 of 3 Flatpak apps" in tip.detail and "org.a.App, org.b.App" in tip.detail
    assert "--nofilesystem=home --nofilesystem=host org.a.App" in tip.fix


def test_firmware_tip():
    waiting = '{"Devices": [{"Name": "UEFI dbx", "Releases": [{"Version": "2"}]}, {"Name": "SSD", "Releases": []}]}'
    tip = hd.firmware_tip(waiting)
    assert tip.status == TIP and tip.detail == "Firmware updates are waiting for: UEFI dbx."
    assert hd.firmware_tip('{"Devices": []}').status == PASS
    assert hd.firmware_tip("No updatable devices").status == PASS
    assert hd.firmware_tip("[]").status == PASS


# --- tier 3 ----------------------------------------------------------------

def test_cpu_tip():
    vulns = {"meltdown": "Not affected\n", "spectre_v2": "Mitigation: Retpolines\n", "tsa": "Vulnerable: No microcode\n"}
    tip = hd.cpu_tip(vulns, "amd-ucode", True)
    assert tip.status == TIP and "tsa (Vulnerable: No microcode)" in tip.detail and "BIOS update" in tip.detail
    assert "meltdown" not in tip.detail
    assert "BIOS update" in tip.fix and "pacman -S" not in tip.fix

    fine = {"meltdown": "Not affected\n", "spectre_v2": "Mitigation: Retpolines\n"}
    assert hd.cpu_tip(fine, "amd-ucode", True).status == PASS
    missing = hd.cpu_tip(fine, "intel-ucode", False)
    assert missing.status == TIP and "intel-ucode is not installed" in missing.detail and "BIOS" not in missing.detail
    assert "sudo pacman -S intel-ucode" in missing.fix
    assert hd.cpu_tip(fine, "", None).status == PASS            # pacman or vendor unknown: no claim
    assert hd.cpu_tip({}, "amd-ucode", True).status == UNKNOWN


def test_kernel_settings_tip():
    good = {"kernel.kptr_restrict": 1, "kernel.dmesg_restrict": 1, "kernel.yama.ptrace_scope": 1,
            "kernel.unprivileged_bpf_disabled": 2, "net.ipv4.tcp_syncookies": 1,
            "net.ipv4.conf.all.rp_filter": 2, "net.ipv4.conf.all.accept_redirects": 0}
    assert hd.kernel_settings_tip(good).status == PASS

    weak = dict(good, **{"kernel.kptr_restrict": 0, "net.ipv4.conf.all.accept_redirects": 1,
                         "kernel.dmesg_restrict": None})
    tip = hd.kernel_settings_tip(weak)
    assert tip.status == TIP
    assert "kernel.kptr_restrict is 0, recommended 1" in tip.detail
    assert "accept_redirects is 1, recommended 0" in tip.detail and "dmesg" not in tip.detail
    assert "kernel.kptr_restrict = 1" in tip.fix and "net.ipv4.conf.all.accept_redirects = 0" in tip.fix
    assert "ptrace" not in tip.fix

    assert hd.kernel_settings_tip({}).status == UNKNOWN


def test_boot_integrity_tip():
    off = hd.boot_integrity_tip(False, "[none] integrity confidentiality", "capability,landlock,lockdown,yama,bpf")
    assert off.status == INFO
    assert "Secure Boot is off" in off.detail and "lockdown is off" in off.detail and "no AppArmor" in off.detail
    on = hd.boot_integrity_tip(True, "none [integrity] confidentiality", "capability,apparmor,bpf")
    assert on.status == PASS and "lockdown is on" in on.detail and "apparmor is active" in on.detail
    assert "not available" in hd.boot_integrity_tip(None, "", "").detail


def test_login_lockout_tip():
    assert "3 wrong passwords" in hd.login_lockout_tip(None).detail
    ten = hd.login_lockout_tip("# deny = 3\ndeny = 10\nunlock_time = 600\n")
    assert ten.status == PASS and "10 wrong passwords" in ten.detail
    assert hd.login_lockout_tip("deny=0\n").status == TIP


# --- collecting and dismissing ---------------------------------------------

def test_collect_survives_a_crashing_check_and_applies_dismissals(tmp_path, monkeypatch):
    async def ok(db=None):
        return hd.make_tip("firewall", TIP, "no firewall")

    async def crash():
        raise RuntimeError("boom")
    # "updates" is the only check that receives the database
    monkeypatch.setattr(hd, "CHECKS", [("updates", ok), ("ssh", crash)])

    async def body():
        db = Database(tmp_path / "t.db")
        await db.connect()
        first = await hd.collect(db)
        await it._store_snapshot(db, it.IntrusionResult(hardening=first), "manual")

        await hd.set_dismissed(db, "firewall", True)
        await hd.set_dismissed(db, "not-a-tip", True)        # ignored
        keys = await hd.dismissed_keys(db)
        stored, _ = await it.load_latest_snapshot(db)
        second = await hd.collect(db)

        await hd.set_dismissed(db, "firewall", False)
        after = await hd.dismissed_keys(db)
        await db.close()
        return first, keys, stored, second, after
    first, keys, stored, second, after = run(body())

    assert [t["status"] for t in first] == [TIP, UNKNOWN]
    assert "boom" in first[1]["detail"] and first[1]["key"] == "ssh"
    assert keys == {"firewall"}
    assert stored.hardening[0]["dismissed"] is True and stored.hardening_open == 0
    assert second[0]["dismissed"] is True
    assert after == set()


def test_run_checks_includes_hardening_without_adding_findings(tmp_path, monkeypatch):
    async def no_checks():
        return {}

    async def tips(db):
        return [{"key": "firewall", "tier": 1, "title": "Firewall", "status": TIP, "dismissed": False},
                {"key": "ssh", "tier": 1, "title": "SSH server", "status": PASS, "dismissed": False},
                {"key": "firmware", "tier": 2, "title": "Firmware", "status": UNKNOWN, "dismissed": False}]
    monkeypatch.setattr(it, "collect", no_checks)
    monkeypatch.setattr(hd, "collect", tips)

    async def body():
        db = Database(tmp_path / "t.db")
        await db.connect()
        result = await it.run_checks(db)
        await db.close()
        return result
    result = run(body())
    assert result.all_clear and result.worst_level == "OK"
    assert (result.hardening_pass, result.hardening_total, result.hardening_open) == (1, 2, 1)
    assert it.IntrusionResult.from_json(result.to_json()).hardening == result.hardening
