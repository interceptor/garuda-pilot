"""Tests for the installed-details part of the AI Tooling page."""

import asyncio
import json

from garuda_pilot.analysis import ai_inventory as inv


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def make_home(tmp_path):
    claude = tmp_path / ".claude"
    project = tmp_path / "code" / "app"
    cache = claude / "plugins" / "cache"
    _write(claude / "plugins" / "known_marketplaces.json", {
        "official": {"source": {"source": "github", "repo": "acme/market"}},
        "solo": {"source": {"source": "git", "url": "https://github.com/dev/solo.git"}},
        "local": {"source": {"source": "directory", "path": "/x"}}})
    _write(claude / "plugins" / "installed_plugins.json", {"plugins": {
        "power@official": [{"scope": "project", "projectPath": str(project), "version": "7.0.2",
                            "installPath": str(cache / "power"), "gitCommitSha": "aaa111",
                            "installedAt": "2026-05-28T18:00:25Z", "lastUpdated": "2026-06-01T10:00:00Z"}],
        "solo@solo": [{"scope": "user", "version": "1.0.0", "installPath": str(cache / "solo")},
                      {"scope": "local", "projectPath": str(project), "version": "1.1.0",
                       "installPath": str(cache / "gone")}],
        "broken@official": "nonsense"}})
    _write(cache / "power" / ".claude-plugin" / "plugin.json",
           {"name": "power", "description": "Does things", "repository": "https://github.com/up/power.git"})
    _write(cache / "power" / "skills" / "a" / "SKILL.md", "---\nname: a\n---\n")
    _write(claude / "settings.json", {
        "enabledPlugins": {"solo@solo": False},
        "hooks": {"Stop": [{"matcher": "x", "hooks": [{"type": "command", "command": "echo " + "y" * 300}]}]}})
    _write(project / ".claude" / "settings.json", {"enabledPlugins": {"power@official": True}})
    _write(claude / "skills" / "tidy" / "SKILL.md",
           "---\nname: tidy\nversion: 0.2\ndescription: >\n  Cleans\n  things up.\n---\nbody")
    _write(claude / "skills" / "tidy" / "SOURCE.txt", "upstream: https://github.com/x/tidy (copied), MIT")
    _write(claude / "skills" / "bare" / "SKILL.md", "no header")
    _write(claude / "plugins" / "synced" / "a" / "b" / ".claude-plugin" / "plugin.json",
           {"name": "office", "version": "3", "homepage": "https://example.org/office"})
    _write(tmp_path / ".claude.json", {
        "mcpServers": {"mem": {"type": "stdio", "command": "/usr/bin/mem-mcp", "env": {"TOKEN": "secret"}},
                       "web": {"type": "http", "url": "https://api.example.org/mcp?key=secret"}},
        "projects": {str(project): {"mcpServers": {"gh": {"command": "npx", "args": ["--token", "secret"]}}}}})
    return claude, project


def test_github_repo_and_frontmatter():
    assert inv.github_repo("https://github.com/obra/superpowers.git") == "obra/superpowers"
    assert inv.github_repo("git@github.com:a/b.c") == "a/b.c"
    assert inv.github_repo("https://gitlab.com/a/b") == "" and inv.github_repo(None) == ""
    meta = inv.frontmatter('---\nname: "x"\ndescription: >\n  one\n  two\nversion: 1.2\n---\nversion: 9\n')
    assert meta == {"name": "x", "description": "one two", "version": "1.2"}
    assert inv.frontmatter("plain text") == {}


def test_plugins_scope_version_link_and_switch(tmp_path):
    claude, project = make_home(tmp_path)
    rows = inv.plugins(claude)
    power, solo_user, solo_local = rows
    assert (power["name"], power["scope"], power["project"], power["version"]) == ("power", "project", str(project), "7.0.2")
    assert power["link"] == "https://github.com/up/power" and power["enabled"] is True
    assert (power["installed"], power["updated"], power["skills"]) == ("2026-05-28", "2026-06-01", 1)
    assert (solo_user["scope"], solo_user["enabled"], solo_user["link"]) == ("user", False, "https://github.com/dev/solo")
    assert (solo_local["scope"], solo_local["enabled"], solo_local["skills"]) == ("local", None, 0)


def test_skills_servers_hooks_synced(tmp_path):
    claude, project = make_home(tmp_path)
    data = inv.details(claude)
    tidy = next(s for s in data["skills"] if s["name"] == "tidy")
    assert (tidy["version"], tidy["description"], tidy["link"]) == ("0.2", "Cleans things up.", "https://github.com/x/tidy")
    assert next(s for s in data["skills"] if s["name"] == "bare")["version"] == ""
    assert [(s["name"], s["scope"], s["runs"]) for s in data["servers"]] == [
        ("mem", "user", "mem-mcp"), ("web", "user", "api.example.org"), ("gh", "project", "npx")]
    assert "secret" not in json.dumps(data)
    assert data["hooks"][0]["event"] == "Stop" and len(data["hooks"][0]["command"]) <= 110
    assert data["synced"] == [{"name": "office", "version": "3", "description": "",
                               "link": "https://example.org/office", "skills": 0}]


def test_details_survive_missing_and_broken_files(tmp_path):
    claude = tmp_path / ".claude"
    claude.mkdir()
    assert inv.details(claude) == {"plugins": [], "synced": [], "skills": [], "servers": [], "hooks": []}
    _write(claude / "plugins" / "installed_plugins.json", "{not json")
    _write(tmp_path / ".claude.json", "[1, 2]")
    assert inv.details(claude)["plugins"] == []


def test_update_check_against_marketplace(tmp_path):
    claude, _ = make_home(tmp_path)
    web = {
        "https://raw.githubusercontent.com/acme/market/HEAD/.claude-plugin/marketplace.json": {"plugins": [
            {"name": "power", "source": {"source": "url", "url": "https://github.com/up/power.git", "sha": "bbb222"}}]},
        "https://raw.githubusercontent.com/up/power/bbb222/.claude-plugin/plugin.json": {"version": "7.0.3"},
        "https://raw.githubusercontent.com/up/power/HEAD/.claude-plugin/plugin.json": {"version": "7.1.0"},
        "https://raw.githubusercontent.com/dev/solo/HEAD/.claude-plugin/marketplace.json": {"plugins": [
            {"name": "solo", "source": "./"}]},
        "https://raw.githubusercontent.com/dev/solo/HEAD/.claude-plugin/plugin.json": {"version": "1.1.0"},
    }

    async def fetch(url):
        return web.get(url)

    latest = asyncio.run(inv.check_updates(claude, fetch))
    assert latest["power@official"] == {"version": "7.0.3", "sha": "bbb222", "upstream_version": "7.1.0"}
    assert latest["solo@solo"]["version"] == "1.1.0"
    rows = {(r["name"], r["scope"]): inv.update_status(r, latest[r["key"]]) for r in inv.plugins(claude)}
    assert rows[("power", "project")]["state"] == "update" and "7.0.3" in rows[("power", "project")]["text"]
    assert "7.1.0" in rows[("power", "project")]["text"]
    assert rows[("solo", "user")]["state"] == "update" and rows[("solo", "local")]["state"] == "ok"


def test_update_status_edge_cases():
    row = {"version": "1.0", "sha": ""}
    assert inv.update_status(row, None) == {"state": "", "text": ""}
    assert inv.update_status(row, {"error": "marketplace not reachable"})["state"] == "unknown"
    assert inv.update_status(row, {"version": "", "sha": "abc"})["state"] == "unknown"
    assert inv.update_status({"version": "x", "sha": "abc"}, {"version": "2", "sha": "abc"})["text"] == "up to date"


def test_unreachable_marketplace(tmp_path):
    claude, _ = make_home(tmp_path)

    async def fetch(url):
        return None

    latest = asyncio.run(inv.check_updates(claude, fetch))
    assert latest["power@official"] == {"error": "marketplace not reachable"}


def test_page_shows_update_text(tmp_path):
    from fastapi.testclient import TestClient
    from tests.test_ai_usage import make_app

    claude, _ = make_home(tmp_path)
    (claude / "projects").mkdir()
    app = make_app(tmp_path, claude)
    with TestClient(app) as client:
        stored = {"checked_at": "2026-12-13 12:00", "plugins": {"power@official": {"version": "7.0.3", "sha": "bbb222"}}}
        asyncio.run(app.state.db.execute("INSERT OR REPLACE INTO _meta (key, value) VALUES (?, ?)",
                                         (inv.UPDATES_KEY, json.dumps(stored))))
        page = client.get("/ai").text
    assert "update available: 7.0.3" in page and "1 update available" in page
    assert "https://github.com/up/power" in page and "this project" in page
