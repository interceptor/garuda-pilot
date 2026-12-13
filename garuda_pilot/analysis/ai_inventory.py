"""What is installed around Claude Code: plugins, skills, MCP servers, hooks.

Everything is read from Claude Code's own files. The only network access is the update
check, which runs on request and asks GitHub for the marketplace lists of installed plugins.
"""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse

import httpx

from .ai_usage import _load_json

UPDATES_KEY = "ai_plugin_updates"
_GITHUB_RE = re.compile(r"github\.com[:/]([\w.-]+/[\w.-]+?)(?:\.git)?/?$")
_URL_RE = re.compile(r"https?://[^\s)>\"']+")


def github_repo(url) -> str:
    """'owner/name' for a GitHub address, '' for anything else."""
    m = _GITHUB_RE.search(url) if isinstance(url, str) else None
    return m.group(1) if m else ""


def _short(text, limit: int = 160) -> str:
    text = " ".join(str(text or "").split())
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def frontmatter(text: str) -> dict[str, str]:
    """Top-level keys of a SKILL.md header. Folded values (`key: >`) are joined into one line."""
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    out: dict[str, str] = {}
    key = None
    for line in text[3:end if end != -1 else len(text)].splitlines():
        m = re.match(r"^([A-Za-z][\w-]*):\s*(.*)$", line)
        if m:
            key, value = m.group(1), m.group(2).strip()
            out[key] = "" if value in (">", "|", ">-", "|-") else value.strip("\"'")
        elif key and line.startswith((" ", "\t")):
            out[key] = (out[key] + " " + line.strip()).strip()
    return out


def _day(stamp) -> str:
    return stamp[:10] if isinstance(stamp, str) else ""


def _enabled(settings_file: Path, key: str):
    data = _load_json(settings_file)
    plugins = data.get("enabledPlugins") if isinstance(data, dict) else None
    return plugins.get(key) if isinstance(plugins, dict) else None


def _manifest(root: Path) -> dict:
    data = _load_json(root / ".claude-plugin" / "plugin.json")
    return data if isinstance(data, dict) else {}


def _link(manifest: dict, fallback: str = "") -> str:
    for field in ("repository", "homepage"):
        value = manifest.get(field)
        if isinstance(value, dict):
            value = value.get("url")
        if isinstance(value, str) and value.startswith("http"):
            return value.removesuffix(".git")
    return fallback


def marketplaces(claude_dir: Path) -> dict[str, str]:
    """{marketplace name: GitHub 'owner/name'} for the marketplaces that live on GitHub."""
    data = _load_json(claude_dir / "plugins" / "known_marketplaces.json")
    out = {}
    for name, entry in (data.items() if isinstance(data, dict) else []):
        source = entry.get("source") if isinstance(entry, dict) else None
        if isinstance(source, dict):
            repo = source.get("repo") if source.get("source") == "github" else github_repo(source.get("url"))
            if repo:
                out[name] = repo
    return out


def plugins(claude_dir: Path) -> list[dict]:
    """One row per installed plugin and place it is installed for."""
    data = _load_json(claude_dir / "plugins" / "installed_plugins.json")
    installed = data.get("plugins") if isinstance(data, dict) else None
    repos = marketplaces(claude_dir)
    rows = []
    for key, installs in sorted(installed.items()) if isinstance(installed, dict) else []:
        name, _, market = key.partition("@")
        for inst in installs if isinstance(installs, list) else []:
            if not isinstance(inst, dict):
                continue
            scope = inst.get("scope") or "user"
            project = inst.get("projectPath") or ""
            root = Path(inst.get("installPath") or "/nonexistent")
            manifest = _manifest(root)
            if scope == "user":
                on = _enabled(claude_dir / "settings.json", key)
            else:
                file = "settings.local.json" if scope == "local" else "settings.json"
                on = _enabled(Path(project) / ".claude" / file, key)
            market_repo = repos.get(market, "")
            rows.append({
                "key": key, "name": name, "marketplace": market, "scope": scope, "project": project,
                "version": str(inst.get("version") or manifest.get("version") or ""),
                "sha": inst.get("gitCommitSha") or "",
                "description": _short(manifest.get("description")),
                "link": _link(manifest, f"https://github.com/{market_repo}" if market_repo else ""),
                "enabled": on,
                "installed": _day(inst.get("installedAt")), "updated": _day(inst.get("lastUpdated")),
                "skills": len(list(root.glob("skills/*/SKILL.md"))) if root.is_dir() else 0,
            })
    return rows


def synced_plugins(claude_dir: Path) -> list[dict]:
    """Plugins Claude Code pulled in from the claude.ai account (not installed by hand)."""
    rows = []
    base = claude_dir / "plugins" / "synced"
    for root in sorted(base.glob("*/*")) if base.is_dir() else []:
        manifest = _manifest(root) if root.is_dir() else {}
        if not manifest.get("name"):
            continue
        rows.append({
            "name": manifest["name"], "version": str(manifest.get("version") or ""),
            "description": _short(manifest.get("description")), "link": _link(manifest),
            "skills": len(list(root.glob("skills/*/SKILL.md"))),
        })
    return sorted(rows, key=lambda r: r["name"])


def skills(claude_dir: Path) -> list[dict]:
    """Skills in ~/.claude/skills. Version and link only where the skill states them.

    A SOURCE.txt next to SKILL.md says where a skill comes from: a GitHub address (best: the
    address of the SKILL.md file itself) for a copy, or a first line starting with "own:"
    for a skill written on this machine. origin: "own", "copied" or "" (not stated).
    """
    rows = []
    base = claude_dir / "skills"
    for file in sorted(base.glob("*/SKILL.md")) if base.is_dir() else []:
        try:
            meta = frontmatter(file.read_text(errors="replace")[:20000])
            source = (file.parent / "SOURCE.txt").read_text(errors="replace")[:4000] \
                if (file.parent / "SOURCE.txt").is_file() else ""
            changed = datetime.fromtimestamp(file.stat().st_mtime).strftime("%Y-%m-%d")
        except OSError:
            continue
        own = source.lstrip().lower().startswith("own:")
        found = None if own else _URL_RE.search(source)
        link = found.group(0).rstrip(".,") if found else ""
        for field in ("repository", "homepage", "url"):
            if not own and not link and meta.get(field, "").startswith("http"):
                link = meta[field]
        rows.append({
            "name": file.parent.name, "version": meta.get("version", ""),
            "description": _short(meta.get("description")), "link": link, "changed": changed,
            "origin": "own" if own else "copied" if link else "",
            "note": _short(source.strip().splitlines()[0].partition(":")[2], 120) if own else "",
        })
    return rows


def _server_row(name: str, cfg, scope: str, project: str = "") -> dict:
    cfg = cfg if isinstance(cfg, dict) else {}
    url = cfg.get("url")
    if isinstance(url, str) and url:
        # host only: paths and query strings of such addresses can carry tokens
        kind, runs = cfg.get("type") or "http", urlparse(url).netloc
    else:
        kind, runs = cfg.get("type") or "stdio", Path(str(cfg.get("command") or "")).name
    return {"name": name, "scope": scope, "project": project, "kind": kind, "runs": runs}


def mcp_servers(claude_dir: Path) -> list[dict]:
    """MCP servers from ~/.claude.json: user level and per project. Arguments and env are never shown."""
    data = _load_json(claude_dir.parent / ".claude.json")
    if not isinstance(data, dict):
        return []
    rows = []
    servers = data.get("mcpServers")
    for name, cfg in sorted(servers.items()) if isinstance(servers, dict) else []:
        rows.append(_server_row(name, cfg, "user"))
    projects = data.get("projects")
    for path, entry in sorted(projects.items()) if isinstance(projects, dict) else []:
        servers = entry.get("mcpServers") if isinstance(entry, dict) else None
        for name, cfg in sorted(servers.items()) if isinstance(servers, dict) else []:
            rows.append(_server_row(name, cfg, "project", path))
    return rows


def hooks(claude_dir: Path) -> list[dict]:
    """Hooks from the user's settings.json: event, matcher and the start of the command."""
    data = _load_json(claude_dir / "settings.json")
    table = data.get("hooks") if isinstance(data, dict) else None
    rows = []
    for event, groups in sorted(table.items()) if isinstance(table, dict) else []:
        for group in groups if isinstance(groups, list) else []:
            if not isinstance(group, dict):
                continue
            for hook in group.get("hooks") if isinstance(group.get("hooks"), list) else []:
                if isinstance(hook, dict):
                    rows.append({"event": event, "matcher": str(group.get("matcher") or ""),
                                 "command": _short(hook.get("command") or hook.get("type"), 110)})
    return rows


def details(claude_dir: Path) -> dict:
    return {"plugins": plugins(claude_dir), "synced": synced_plugins(claude_dir),
            "skills": skills(claude_dir), "servers": mcp_servers(claude_dir), "hooks": hooks(claude_dir)}


# --------------------------------------------------------------------------- update check

def _raw(repo: str, ref: str, path: str) -> str:
    return f"https://raw.githubusercontent.com/{repo}/{ref}/{path.strip('/')}".rstrip("/")


async def _fetch_json(client: httpx.AsyncClient, url: str):
    try:
        response = await client.get(url, timeout=15, follow_redirects=True)
        return response.json() if response.status_code == 200 else None
    except (httpx.HTTPError, ValueError):
        return None


async def latest_for(entry: dict, market_repo: str, fetch) -> dict:
    """What a marketplace currently offers for one plugin entry of its list.

    Returns version and/or sha, plus upstream_version when the plugin's own repository
    is ahead of the commit the marketplace pins.
    """
    source = entry.get("source")
    out = {"version": str(entry.get("version") or ""), "sha": "", "upstream_version": ""}
    if isinstance(source, dict):
        repo = github_repo(source.get("url")) or (source.get("repo") or "")
        sub = (source.get("path") or "").strip("/")
        path = f"{sub}/.claude-plugin/plugin.json" if sub else ".claude-plugin/plugin.json"
        out["sha"] = source.get("sha") or ""
        if repo:
            pinned, head = await asyncio.gather(
                fetch(_raw(repo, out["sha"] or source.get("ref") or "HEAD", path)),
                fetch(_raw(repo, source.get("ref") or "HEAD", path)) if out["sha"] else asyncio.sleep(0),
            )
            if isinstance(pinned, dict):
                out["version"] = out["version"] or str(pinned.get("version") or "")
            if isinstance(head, dict) and str(head.get("version") or "") not in ("", out["version"]):
                out["upstream_version"] = str(head["version"])
    elif isinstance(source, str) and not out["version"] and market_repo:
        manifest = await fetch(_raw(market_repo, "HEAD", f"{source.lstrip('./')}/.claude-plugin/plugin.json"))
        if isinstance(manifest, dict):
            out["version"] = str(manifest.get("version") or "")
    return out


async def check_updates(claude_dir: Path, fetch=None) -> dict:
    """Ask GitHub what the marketplaces offer for the installed plugins. {plugin key: latest_for()}."""
    keys = sorted({row["key"] for row in plugins(claude_dir)})
    repos = marketplaces(claude_dir)
    async with httpx.AsyncClient() as client:
        fetch = fetch or (lambda url: _fetch_json(client, url))
        wanted = sorted({k.partition("@")[2] for k in keys} & set(repos))
        lists = dict(zip(wanted, await asyncio.gather(
            *(fetch(_raw(repos[m], "HEAD", ".claude-plugin/marketplace.json")) for m in wanted))))

        async def one(key: str):
            name, _, market = key.partition("@")
            listing = lists.get(market)
            entries = listing.get("plugins") if isinstance(listing, dict) else None
            entry = next((e for e in entries or [] if isinstance(e, dict) and e.get("name") == name), None)
            if entry is None:
                return key, {"error": "not in the marketplace list" if entries else "marketplace not reachable"}
            return key, await latest_for(entry, repos[market], fetch)

        return dict(await asyncio.gather(*(one(k) for k in keys)))


def update_status(row: dict, latest: dict | None) -> dict:
    """Compare one installed row with what the marketplace offers. state: '', ok, update, unknown."""
    if not latest:
        return {"state": "", "text": ""}
    if latest.get("error"):
        return {"state": "unknown", "text": latest["error"]}
    version, sha = latest.get("version") or "", latest.get("sha") or ""
    if sha and row.get("sha"):
        current = sha == row["sha"]
    elif version and row.get("version"):
        current = version == row["version"]
    else:
        return {"state": "unknown", "text": "no version number to compare"}
    text = "up to date" if current else f"update available: {version or sha[:12]}"
    if latest.get("upstream_version"):
        text += f" (its own repository already has {latest['upstream_version']}, not yet in the marketplace)"
    return {"state": "ok" if current else "update", "text": text}


_REPO_ANYWHERE_RE = re.compile(r"github\.com/([\w.-]+/[\w.-]+)(?:/blob/[^/]+/(\S+/SKILL\.md|SKILL\.md))?")


async def check_skills(claude_dir: Path, fetch=None) -> dict:
    """For skills that name a GitHub source: when was their SKILL.md last changed there?

    Hand-copied skills have no version to compare and may carry local edits, so the only
    honest signal is the date of the last upstream commit to the file. {skill: {date, path} | {error}}
    """
    wanted = {}
    for row in skills(claude_dir):
        m = _REPO_ANYWHERE_RE.search(row["link"])
        if m:
            wanted[row["name"]] = (m.group(1).removesuffix(".git"), m.group(2) or "")
    async with httpx.AsyncClient() as client:
        fetch = fetch or (lambda url: _fetch_json(client, url))

        async def one(name: str, repo: str, path: str):
            api = f"https://api.github.com/repos/{repo}"
            paths = [path] if path else []
            if not paths:
                tree = await fetch(f"{api}/git/trees/HEAD?recursive=1")
                entries = tree.get("tree") if isinstance(tree, dict) else None
                if not isinstance(entries, list):
                    return name, {"error": "source not reachable"}
                paths = sorted((e["path"] for e in entries if isinstance(e, dict) and isinstance(e.get("path"), str)
                                and (e["path"] == "SKILL.md" or f"/{e['path']}".endswith(f"/{name}/SKILL.md"))), key=len)
            if not paths:
                return name, {"error": "skill not found in its source"}
            commits = await fetch(f"{api}/commits?path={paths[0]}&per_page=1")
            try:
                return name, {"date": commits[0]["commit"]["committer"]["date"][:10], "path": paths[0]}
            except (TypeError, KeyError, IndexError):
                return name, {"error": "source not reachable" if commits is None else "no history for the file"}

        return dict(await asyncio.gather(*(one(n, *w) for n, w in sorted(wanted.items()))))


def skill_status(row: dict, latest: dict | None) -> dict:
    if not latest:
        return {"state": "", "text": ""}
    if latest.get("error"):
        return {"state": "unknown", "text": latest["error"]}
    if latest["date"] > row["changed"]:
        return {"state": "update", "text": f"changed at the source on {latest['date']}, after your copy"}
    return {"state": "ok", "text": f"no change at the source since your copy (last: {latest['date']})"}


async def apply_update(claude_dir: Path, key: str, scope: str, project: str, run=None) -> tuple[bool, str]:
    """Run Claude Code's own updater for one installed plugin. Only rows that plugins() lists are accepted."""
    if not any((r["key"], r["scope"], r["project"]) == (key, scope, project) for r in plugins(claude_dir)):
        return False, "This plugin is not installed there."
    program = shutil.which("claude")
    if run is None and not program:
        return False, "The claude program was not found."

    async def default_run(*args: str) -> tuple[int, str]:
        proc = await asyncio.create_subprocess_exec(
            program, *args, cwd=project or str(claude_dir.parent),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=180)
        except asyncio.TimeoutError:
            proc.kill()
            return 1, "timed out"
        lines = out.decode(errors="replace").strip().splitlines()
        return proc.returncode or 0, lines[-1] if lines else ""

    run = run or default_run
    await run("plugin", "marketplace", "update", key.partition("@")[2])
    code, last = await run("plugin", "update", key, "--scope", scope)
    return code == 0, _short(last, 200)


async def run_update_check(db, claude_dir: Path) -> None:
    result, skill_result = await asyncio.gather(check_updates(claude_dir), check_skills(claude_dir))
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
    await db.execute("INSERT OR REPLACE INTO _meta (key, value) VALUES (?, ?)",
                     (UPDATES_KEY, json.dumps({"checked_at": stamp, "plugins": result, "skills": skill_result})))
    await db.commit()


async def details_with_updates(db, claude_dir: Path) -> dict:
    """details() plus, per plugin row, the result of the last update check (if one was run)."""
    data = await asyncio.to_thread(details, claude_dir)
    row = await db.fetchone("SELECT value FROM _meta WHERE key = ?", (UPDATES_KEY,))
    try:
        stored = json.loads(row["value"]) if row else {}
    except ValueError:
        stored = {}
    latest = stored.get("plugins") if isinstance(stored.get("plugins"), dict) else {}
    for plugin in data["plugins"]:
        plugin["status"] = update_status(plugin, latest.get(plugin["key"]))
    latest_skills = stored.get("skills") if isinstance(stored.get("skills"), dict) else {}
    for skill in data["skills"]:
        skill["status"] = skill_status(skill, latest_skills.get(skill["name"]))
    data["places"] = sorted({p["project"] for p in data["plugins"] if p["project"]})
    data["checked_at"] = stored.get("checked_at", "")
    data["updates"] = sum(1 for p in data["plugins"] if p["status"]["state"] == "update")
    return data
