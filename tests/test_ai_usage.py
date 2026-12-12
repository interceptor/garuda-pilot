"""Tests for the AI Tooling page: log import, cost arithmetic, health file, inventory, routes."""

from __future__ import annotations

import asyncio
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import date, datetime
from pathlib import Path

from fastapi import FastAPI
from fastapi.templating import Jinja2Templates
from fastapi.testclient import TestClient

from garuda_pilot.analysis import ai_usage as ai
from garuda_pilot.config import Config
from garuda_pilot.db import Database
from garuda_pilot.routes import ai as ai_routes
from garuda_pilot.routes import settings as settings_routes

TEMPLATES = Path(ai.__file__).parent.parent / "templates"


def run(coro):
    return asyncio.run(coro)


async def open_db(tmp_path) -> Database:
    db = Database(tmp_path / "test.db")
    await db.connect()
    return db


def reply_line(message_id="msg_1", model="claude-fable-5-2", ts="2026-12-10T10:00:00.000Z",
               inp=10, out=100, cread=1000, w5=0, w1h=200, cwd="/home/u/proj", session="s1",
               sidechain=False) -> str:
    return json.dumps({
        "type": "assistant", "timestamp": ts, "cwd": cwd, "sessionId": session,
        "isSidechain": sidechain, "uuid": "u-" + message_id,
        "message": {"id": message_id, "model": model, "usage": {
            "input_tokens": inp, "output_tokens": out, "cache_read_input_tokens": cread,
            "cache_creation_input_tokens": w5 + w1h,
            "cache_creation": {"ephemeral_5m_input_tokens": w5, "ephemeral_1h_input_tokens": w1h},
        }},
    })


def make_claude_dir(tmp_path, lines: list[str], name="s1.jsonl") -> Path:
    claude = tmp_path / ".claude"
    proj = claude / "projects" / "-home-u-proj"
    proj.mkdir(parents=True, exist_ok=True)
    (proj / name).write_text("".join(line + "\n" for line in lines))
    return claude


# ----------------------------------------------------------------------------- parsing

def test_parse_line_reads_usage():
    r = ai.parse_line(reply_line(), "fallback")
    assert r.message_id == "msg_1" and r.model == "claude-fable-5-2"
    assert (r.input_tokens, r.output_tokens, r.cache_read_tokens) == (10, 100, 1000)
    assert (r.cache_write_5m_tokens, r.cache_write_1h_tokens) == (0, 200)
    assert r.project == "/home/u/proj" and r.session_id == "s1" and r.sidechain == 0


def test_parse_line_skips_what_is_not_a_reply():
    assert ai.parse_line('{"type": "user", "message": {"content": "usage"}}', "p") is None
    assert ai.parse_line('{"usage": broken json', "p") is None
    assert ai.parse_line(reply_line(model="<synthetic>"), "p") is None
    assert ai.parse_line("plain text", "p") is None


def test_parse_line_old_log_without_cache_breakdown():
    obj = json.loads(reply_line())
    del obj["message"]["usage"]["cache_creation"]
    obj["message"]["usage"]["cache_creation_input_tokens"] = 300
    del obj["cwd"]
    r = ai.parse_line(json.dumps(obj), "folder-name")
    assert (r.cache_write_5m_tokens, r.cache_write_1h_tokens) == (300, 0)
    assert r.project == "folder-name"


def test_parse_line_ignores_negative_and_odd_numbers():
    obj = json.loads(reply_line())
    obj["message"]["usage"]["input_tokens"] = -5
    obj["message"]["usage"]["output_tokens"] = "many"
    r = ai.parse_line(json.dumps(obj), "p")
    assert (r.input_tokens, r.output_tokens) == (0, 0)


# ----------------------------------------------------------------------------- import

def test_migration_creates_ai_tables(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        tables = {r["name"] for r in await db.fetchall("SELECT name FROM sqlite_master WHERE type='table'")}
        await db.close()
        return tables
    assert {"ai_replies", "ai_log_files"} <= run(body())


def test_import_counts_a_repeated_reply_once(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        claude = make_claude_dir(tmp_path, [reply_line("m1"), reply_line("m1"), reply_line("m2", out=7)])
        await ai.import_logs(db, claude)
        row = await db.fetchone("SELECT COUNT(*) AS n, SUM(output_tokens) AS out FROM ai_replies")
        await db.close()
        return row["n"], row["out"]
    assert run(body()) == (2, 107)


def test_import_is_incremental_and_handles_a_growing_file(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        claude = make_claude_dir(tmp_path, [reply_line("m1")])
        log = claude / "projects" / "-home-u-proj" / "s1.jsonl"
        first = await ai.import_logs(db, claude)
        again = await ai.import_logs(db, claude)
        # a line still being written (no newline) must wait for the next import
        with open(log, "a") as f:
            f.write(reply_line("m2") + "\n" + reply_line("m3")[:40])
        third = await ai.import_logs(db, claude)
        with open(log, "a") as f:
            f.write(reply_line("m3")[40:] + "\n")
        fourth = await ai.import_logs(db, claude)
        n = (await db.fetchone("SELECT COUNT(*) AS n FROM ai_replies"))["n"]
        await db.close()
        return first, again, third, fourth, n
    assert run(body()) == (1, 0, 1, 1, 3)


def test_import_survives_broken_lines_and_a_replaced_file(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        claude = make_claude_dir(tmp_path, [reply_line("m1"), '{"usage": not json', "", reply_line("m2")])
        await ai.import_logs(db, claude)
        log = claude / "projects" / "-home-u-proj" / "s1.jsonl"
        log.write_text(reply_line("m9") + "\n")       # shorter file under the same name
        await ai.import_logs(db, claude)
        ids = [r["message_id"] for r in await db.fetchall("SELECT message_id FROM ai_replies ORDER BY 1")]
        await db.close()
        return ids
    assert run(body()) == ["m1", "m2", "m9"]


def test_import_without_projects_folder(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        (tmp_path / ".claude").mkdir()
        n = await ai.import_logs(db, tmp_path / ".claude")
        stamp = await ai.imported_at(db)
        await db.close()
        return n, stamp
    n, stamp = run(body())
    assert n == 0 and stamp


# ----------------------------------------------------------------------------- cost

def test_price_lookup_takes_the_longest_prefix():
    table = ai.DEFAULT_PRICES
    assert ai.price_for("claude-fable-5-2", table) == (8.0, 40.0, 0.20)
    assert ai.price_for("claude-fable-5-1", table) == (10.0, 50.0, 0.25)
    assert ai.price_for("claude-sonnet-5-5", table) == (2.0, 10.0, 0.10)
    assert ai.price_for("claude-haiku-4-5-20251001", table) == (1.0, 5.0, 0.10)
    assert ai.price_for("some-other-model", table) is None


def test_reply_cost_arithmetic():
    # 1M of each kind on Fable 5.2: 8 + 40 + 0.20 + 8*1.25 + 8*2 = 74.20
    cost = ai.reply_cost("claude-fable-5-2", 10**6, 10**6, 10**6, 10**6, 10**6, ai.DEFAULT_PRICES)
    assert round(cost, 2) == 74.20
    assert ai.reply_cost("unknown", 1, 1, 1, 1, 1, ai.DEFAULT_PRICES) is None


def test_settings_text_parsers():
    assert ai.parse_extra_paid("2026-11 48.65\n2026-11 10\nnonsense\n2026-13x 5\n2026-12, 20") == {
        "2026-11": 58.65, "2026-12": 20.0}
    assert ai.parse_prices("my-model 1 2 0.1\nbad line\nneg -1 2 3\nfour 1 2 3 4") == {"my-model": (1.0, 2.0, 0.1)}


def test_settings_round_trip_and_bad_json(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        s = ai.AiSettings(health_file="~/h.txt", plan_price=108.1, currency="USD",
                          extra_paid={"2026-11": 48.65}, prices={"x": (1.0, 2.0, 0.5)})
        await ai.save_settings(db, s)
        back = await ai.load_settings(db)
        await db.execute("UPDATE _meta SET value = 'not json' WHERE key = ?", (ai.SETTINGS_KEY,))
        broken = await ai.load_settings(db)
        await db.close()
        return back, broken
    back, broken = run(body())
    assert back.plan_price == 108.1 and back.extra_paid == {"2026-11": 48.65}
    assert back.price_table()["x"] == (1.0, 2.0, 0.5) and "claude-fable-5-2" in back.price_table()
    assert broken == ai.AiSettings()


def test_usage_summary_periods_months_and_unpriced(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        claude = make_claude_dir(tmp_path, [
            reply_line("a", ts="2026-12-10T10:00:00Z", inp=0, out=10**6, cread=0, w1h=0),         # 40 USD today
            reply_line("b", ts="2026-12-07T10:00:00Z", inp=10**6, out=0, cread=0, w1h=0),         # 8 USD this week
            reply_line("c", ts="2026-11-20T10:00:00Z", inp=0, out=0, cread=10**6, w1h=0,
                       cwd="/home/u/other", session="s2"),                                         # 0.20 USD
            reply_line("d", ts="2026-12-10T11:00:00Z", model="mystery-1", sidechain=True, session="s3"),
        ])
        await ai.import_logs(db, claude)
        s = ai.AiSettings(plan_price=100.0, extra_paid={"2026-11": 50.0})
        out = await ai.usage_summary(db, s, today=date(2026, 12, 10))
        await db.close()
        return out
    u = run(body())
    assert u["has_data"] and u["reply_count"] == 4
    today, week, month = u["periods"]
    assert today["value"] == "40.00" and week["value"] == "48.00" and month["value"] == "48.20"
    assert u["unpriced"] == ["mystery-1"]
    assert u["sessions_30d"] == 2                      # the sidechain session is not counted
    months = {m["month"]: m for m in u["months"]}
    assert months["2026-12"]["paid"] == 100.0 and months["2026-11"]["paid"] == 150.0
    assert months["2026-11"]["value_text"] == "0.20"
    assert u["projects"][0]["name"] == "/home/u/proj" and u["projects"][0]["share"] == 100
    assert len(u["chart"]["bars"]) >= 3 and u["month_chart"]["lines"]


def test_usage_summary_empty_database(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        out = await ai.usage_summary(db, ai.AiSettings(), today=date(2026, 12, 10))
        await db.close()
        return out
    u = run(body())
    assert not u["has_data"] and u["months"] == [] and u["month_chart"] is None


def test_stacked_bars_geometry():
    chart = ai.stacked_bars([("a", [("m1", 10), ("m2", 30)]), ("b", [("m1", 0)])],
                            {"m1": "#111", "m2": "#222"}, str, width=200, height=100)
    assert len(chart["bars"]) == 2
    tallest = min(b["y"] for b in chart["bars"])
    assert tallest >= 0 and all(b["y"] + b["h"] <= chart["base_y"] + 0.11 for b in chart["bars"])
    assert ai.stacked_bars([], {}, str)["bars"] == []


def test_number_formats():
    assert ai.fmt_tokens(999) == "999" and ai.fmt_tokens(1500) == "1.5 k"
    assert ai.fmt_tokens(2_500_000) == "2.5 M" and ai.fmt_tokens(3_200_000_000) == "3.2 B"
    assert ai.fmt_money(1234.5) == "1'234.50"


# ----------------------------------------------------------------------------- health file

HEALTH = """setup-health 2026-12-12 19:02: 1 red, 1 yellow, 2 green
RED    service failed: foo.service
YELLOW skill 'x' missing
ok     search server a: connected | asks the client which servers answer
ok     backups recent
some stray line
"""


def test_health_text_parsing():
    header, red, yellow, green = ai.parse_health_text(HEALTH)
    assert header.startswith("setup-health 2026-12-12")
    assert (red[0].level, red[0].check, red[0].result) == ("red", "service failed", "foo.service")
    assert (yellow[0].check, yellow[0].result) == ("skill 'x' missing", "")
    assert [(g.check, g.result, g.how) for g in green] == [
        ("search server a", "connected", "asks the client which servers answer"), ("backups recent", "", "")]


def test_health_line_parts():
    line = ai.split_health_line("green", "timer x: ran 3 h ago, ok | last run time and result: of the timer")
    assert (line.check, line.result, line.how) == ("timer x", "ran 3 h ago, ok", "last run time and result: of the timer")
    assert ai.split_health_line("red", "plain text").check == "plain text"


def test_health_file_states(tmp_path):
    assert ai.read_health_file("") is None
    missing = ai.read_health_file(str(tmp_path / "nope.txt"))
    assert not missing.found and missing.level == "none" and missing.error == "file not found"

    f = tmp_path / "h.txt"
    f.write_text(HEALTH)
    h = ai.read_health_file(str(f))
    assert h.found and h.level == "red" and not h.stale

    f.write_text("ok all fine\n")
    assert ai.read_health_file(str(f)).level == "green"
    old = time.time() - 3 * 86400
    os.utime(f, (old, old))
    stale = ai.read_health_file(str(f))
    assert stale.stale and stale.level == "yellow"

    f.write_text("<html>not a health file</html>\n")
    odd = ai.read_health_file(str(f))
    assert odd.found and odd.error and not odd.green

    assert not ai.read_health_file(str(tmp_path)).found      # a folder is not a file


# ----------------------------------------------------------------------------- inventory

def test_inventory_counts(tmp_path):
    claude = make_claude_dir(tmp_path, [reply_line()])
    (claude / "skills" / "alpha").mkdir(parents=True)
    (claude / "skills" / "alpha" / "SKILL.md").write_text("x")
    (claude / "skills" / "no-skill-file").mkdir()
    (claude / "settings.json").write_text(json.dumps({
        "hooks": {"Stop": [{"hooks": [{"command": "a"}, {"command": "b"}]}], "Odd": "not a list"},
        "enabledPlugins": {"one@market": True, "two@market": False},
    }))
    (tmp_path / ".claude.json").write_text(json.dumps({"mcpServers": {"srv": {}}}))
    mem = claude / "projects" / "-home-u-proj" / "memory"
    mem.mkdir()
    (mem / "MEMORY.md").write_text("index")
    (mem / "note.md").write_text("fact")
    items = {i["label"]: i for i in ai.inventory(claude)}
    assert items["Skills"]["value"] == 1 and items["Skills"]["detail"] == "alpha"
    assert items["Hooks"]["value"] == 2
    assert items["Plugins"]["value"] == 1 and items["Plugins"]["detail"] == "one"
    assert items["MCP servers (user level)"]["value"] == 1
    assert items["Memory notes"]["value"] == 1 and items["Session logs on disk"]["value"] == 1


def test_inventory_with_broken_files(tmp_path):
    claude = tmp_path / ".claude"
    claude.mkdir()
    (claude / "settings.json").write_text("{ not json")
    items = {i["label"]: i["value"] for i in ai.inventory(claude)}
    assert set(items.values()) == {0}


# ----------------------------------------------------------------------------- routes

def make_app(tmp_path, claude_dir: Path) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        db = Database(app.state.config.db_path)
        await db.connect()
        app.state.db = db
        yield
        await db.close()

    app = FastAPI(lifespan=lifespan)
    app.state.config = Config(db_path=tmp_path / "r.db", claude_dir=claude_dir)
    templates = Jinja2Templates(directory=TEMPLATES)
    templates.env.globals["ai_available"] = ai.claude_available(claude_dir)
    app.state.templates = templates
    app.include_router(ai_routes.router)
    app.include_router(settings_routes.router)
    return app


def test_page_shows_usage_and_health(tmp_path):
    today = datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")
    claude = make_claude_dir(tmp_path, [reply_line("m1", ts=today), reply_line("m2", ts=today, model="mystery-9")])
    health = tmp_path / "health.txt"
    health.write_text(HEALTH)
    with TestClient(make_app(tmp_path, claude)) as client:
        saved = client.post("/htmx/ai-settings-save", data={
            "health_file": str(health), "plan_price": "108.10", "currency": "USD",
            "extra_paid": "2026-11 48.65", "prices": "mystery-9 1 2 0.1\nclaude-fable-5-2 8 40 0.2"})
        assert "Saved" in saved.text
        page = client.get("/ai")
        assert page.status_code == 200
        assert "AI Tooling" in page.text and "foo.service" in page.text and "How it is checked" in page.text
        assert "1 red" in page.text and "<svg" in page.text and "/home/u/proj" in page.text
        assert "No price known" not in page.text            # mystery-9 got a price in the settings
        refreshed = client.post("/htmx/ai-refresh")
        assert refreshed.status_code == 200 and "<html" not in refreshed.text
        settings_page = client.get("/settings")
        assert "AI Tooling page" in settings_page.text and str(health) in settings_page.text


def test_settings_keep_only_changed_prices(tmp_path):
    claude = make_claude_dir(tmp_path, [])
    app = make_app(tmp_path, claude)
    with TestClient(app) as client:
        client.post("/htmx/ai-settings-save", data={
            "prices": "claude-fable-5-2 8 40 0.2\nclaude-opus-5-5 1 1 1", "plan_price": ""})
        bad = client.post("/htmx/ai-settings-save", data={"plan_price": "abc"})
        assert "not a number" in bad.text

        async def stored():
            return await ai.load_settings(app.state.db)
        s = client.portal.call(stored)
    assert s.prices == {"claude-opus-5-5": (1.0, 1.0, 1.0)}


def test_page_hidden_without_claude_code(tmp_path):
    with TestClient(make_app(tmp_path, tmp_path / "no-claude-here")) as client:
        assert client.get("/ai").status_code == 404
        assert client.post("/htmx/ai-refresh").status_code == 404
        assert "AI Tooling page" not in client.get("/settings").text


def test_page_with_claude_code_but_no_usage(tmp_path):
    claude = tmp_path / ".claude"
    claude.mkdir()
    with TestClient(make_app(tmp_path, claude)) as client:
        page = client.get("/ai")
        assert page.status_code == 200 and "No usage yet" in page.text and "No health file is set" in page.text


def test_dashboard_card(tmp_path):
    async def body():
        db = await open_db(tmp_path)
        hidden = await ai.dashboard_card(db, tmp_path / "nope")
        claude = make_claude_dir(tmp_path, [reply_line("m1", ts=datetime.now().astimezone().isoformat())])
        await ai.import_logs(db, claude)
        card = await ai.dashboard_card(db, claude)
        await db.close()
        return hidden, card
    hidden, card = run(body())
    assert hidden is None
    assert card["today_replies"] == 1 and card["imported"] and card["health"] is None
