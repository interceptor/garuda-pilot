"""AI tooling page: Claude Code usage, cost estimate, health file and inventory.

Read-only. Everything comes from files Claude Code already writes under
``~/.claude``; nothing is sent anywhere and no model is called.

Usage is imported step by step from the session logs
(``~/.claude/projects/**/*.jsonl``) into the ``ai_replies`` table, the way the
pacman log is imported: a read position per file is remembered in
``ai_log_files`` so only new lines are parsed. Claude Code deletes old session
logs after a while; rows that were imported stay.

One model reply is often written to the log as several lines that repeat the
same token counts. Rows are keyed by the reply's message id, so each reply is
counted once.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import Path

SETTINGS_KEY = "ai_settings"
HEALTH_FILE_MAX_BYTES = 256 * 1024
HEALTH_STALE_HOURS = 24

# USD per million tokens: (input, output, cache read). Longest matching prefix wins,
# so dated ids such as "claude-haiku-4-5-20251001" match "claude-haiku-4-5".
# Cache writes are priced from the input price: x1.25 (5 minutes), x2 (1 hour).
DEFAULT_PRICES: dict[str, tuple[float, float, float]] = {
    "claude-fable-5-2": (8.00, 40.00, 0.20),
    "claude-mythos-5-2": (8.00, 40.00, 0.20),
    "claude-fable-5": (10.00, 50.00, 0.25),
    "claude-mythos-5": (10.00, 50.00, 0.25),
    "claude-opus-5-5": (4.00, 20.00, 0.20),
    "claude-opus-5": (5.00, 25.00, 0.50),
    "claude-opus-4": (5.00, 25.00, 0.50),
    "claude-sonnet-5": (2.00, 10.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-sonnet-4": (3.00, 15.00, 0.30),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-haiku-4-5": (1.00, 5.00, 0.10),
}
CACHE_WRITE_5M = 1.25
CACHE_WRITE_1H = 2.0

CHART_COLORS = ["#4ee1ff", "#90ee90", "#6fa8dc", "#f0c674", "#c792ea", "#f08080", "#aaa"]

_import_lock = asyncio.Lock()


def claude_available(claude_dir: Path) -> bool:
    """The page is shown only where Claude Code has left its folder."""
    return claude_dir.is_dir()


# --------------------------------------------------------------------------- settings

@dataclass
class AiSettings:
    health_file: str = ""
    plan_price: float = 0.0          # paid per month, 0 = not set
    currency: str = "USD"
    extra_paid: dict[str, float] = field(default_factory=dict)   # "YYYY-MM" -> amount
    prices: dict[str, tuple[float, float, float]] = field(default_factory=dict)  # overrides

    def price_table(self) -> dict[str, tuple[float, float, float]]:
        table = dict(DEFAULT_PRICES)
        table.update(self.prices)
        return table

    def to_json(self) -> str:
        return json.dumps({
            "health_file": self.health_file,
            "plan_price": self.plan_price,
            "currency": self.currency,
            "extra_paid": self.extra_paid,
            "prices": {k: list(v) for k, v in self.prices.items()},
        })

    @classmethod
    def from_json(cls, raw: str | None) -> AiSettings:
        if not raw:
            return cls()
        try:
            data = json.loads(raw)
        except ValueError:
            return cls()
        if not isinstance(data, dict):
            return cls()
        prices = {}
        for model, vals in (data.get("prices") or {}).items():
            try:
                a, b, c = (float(v) for v in vals)
            except (TypeError, ValueError):
                continue
            prices[str(model)] = (a, b, c)
        extra = {}
        for month, amount in (data.get("extra_paid") or {}).items():
            try:
                extra[str(month)] = float(amount)
            except (TypeError, ValueError):
                continue
        try:
            plan = float(data.get("plan_price") or 0)
        except (TypeError, ValueError):
            plan = 0.0
        return cls(
            health_file=str(data.get("health_file") or ""),
            plan_price=plan,
            currency=str(data.get("currency") or "USD")[:8],
            extra_paid=extra,
            prices=prices,
        )


async def load_settings(db) -> AiSettings:
    row = await db.fetchone("SELECT value FROM _meta WHERE key = ?", (SETTINGS_KEY,))
    return AiSettings.from_json(row["value"] if row else None)


async def save_settings(db, settings: AiSettings) -> None:
    await db.execute(
        "INSERT OR REPLACE INTO _meta (key, value) VALUES (?, ?)",
        (SETTINGS_KEY, settings.to_json()),
    )
    await db.commit()


def parse_extra_paid(text: str) -> dict[str, float]:
    """Lines "YYYY-MM amount"; several lines for one month add up. Bad lines are skipped."""
    out: dict[str, float] = {}
    for line in text.splitlines():
        parts = line.replace(",", " ").split()
        if len(parts) < 2:
            continue
        month = parts[0]
        if len(month) != 7 or month[4] != "-" or not (month[:4] + month[5:]).isdigit():
            continue
        try:
            amount = float(parts[1])
        except ValueError:
            continue
        out[month] = round(out.get(month, 0.0) + amount, 2)
    return out


def parse_prices(text: str) -> dict[str, tuple[float, float, float]]:
    """Lines "model input output cache_read" in USD per million tokens. Bad lines are skipped."""
    out: dict[str, tuple[float, float, float]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        try:
            vals = tuple(float(p) for p in parts[1:])
        except ValueError:
            continue
        if any(v < 0 for v in vals):
            continue
        out[parts[0]] = vals  # type: ignore[assignment]
    return out


def prices_text(table: dict[str, tuple[float, float, float]]) -> str:
    return "\n".join(f"{m} {i:g} {o:g} {c:g}" for m, (i, o, c) in sorted(table.items()))


def extra_text(extra: dict[str, float]) -> str:
    return "\n".join(f"{m} {a:g}" for m, a in sorted(extra.items()))


# --------------------------------------------------------------------------- pricing

def price_for(model: str, table: dict[str, tuple[float, float, float]]):
    """Longest prefix match; None when the model has no price."""
    best = None
    for prefix in table:
        if model.startswith(prefix) and (best is None or len(prefix) > len(best)):
            best = prefix
    return table[best] if best else None


def reply_cost(model: str, inp: int, out: int, cache_read: int, write_5m: int, write_1h: int,
               table: dict[str, tuple[float, float, float]]) -> float | None:
    """What one reply would cost at API prices, in USD. None when the model has no price."""
    price = price_for(model, table)
    if price is None:
        return None
    p_in, p_out, p_read = price
    return (inp * p_in + out * p_out + cache_read * p_read
            + write_5m * p_in * CACHE_WRITE_5M + write_1h * p_in * CACHE_WRITE_1H) / 1_000_000


# --------------------------------------------------------------------------- log import

@dataclass
class Reply:
    message_id: str
    ts: str
    day: str
    project: str
    session_id: str
    model: str
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int
    cache_write_5m_tokens: int
    cache_write_1h_tokens: int
    sidechain: int


def _int(value) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


def _local_day(ts: str) -> str:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone().date().isoformat()
    except ValueError:
        return ts[:10]


def parse_line(line: str, fallback_project: str) -> Reply | None:
    """One log line -> a Reply, or None when the line carries no usage."""
    if '"usage"' not in line:
        return None
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict) or obj.get("type") != "assistant":
        return None
    msg = obj.get("message")
    if not isinstance(msg, dict):
        return None
    usage = msg.get("usage")
    model = msg.get("model")
    ts = obj.get("timestamp")
    message_id = msg.get("id") or obj.get("uuid")
    if (not isinstance(usage, dict) or not isinstance(model, str) or model.startswith("<")
            or not isinstance(ts, str) or not isinstance(message_id, str)):
        return None
    creation = usage.get("cache_creation") if isinstance(usage.get("cache_creation"), dict) else {}
    write_5m = _int(creation.get("ephemeral_5m_input_tokens"))
    write_1h = _int(creation.get("ephemeral_1h_input_tokens"))
    if not creation:
        # Older logs give only the total; count it at the cheaper 5-minute rate.
        write_5m = _int(usage.get("cache_creation_input_tokens"))
    cwd = obj.get("cwd")
    return Reply(
        message_id=message_id,
        ts=ts,
        day=_local_day(ts),
        project=cwd if isinstance(cwd, str) and cwd else fallback_project,
        session_id=str(obj.get("sessionId") or ""),
        model=model,
        input_tokens=_int(usage.get("input_tokens")),
        output_tokens=_int(usage.get("output_tokens")),
        cache_read_tokens=_int(usage.get("cache_read_input_tokens")),
        cache_write_5m_tokens=write_5m,
        cache_write_1h_tokens=write_1h,
        sidechain=1 if obj.get("isSidechain") else 0,
    )


def read_new_lines(path: Path, offset: int) -> tuple[list[Reply], int]:
    """Parse the complete lines of ``path`` after ``offset``. Returns replies and the new offset.

    A last line without a newline is still being written and is left for next time.
    """
    replies: list[Reply] = []
    fallback = path.parent.name
    with open(path, "rb") as f:
        f.seek(offset)
        data = f.read()
    end = data.rfind(b"\n")
    if end < 0:
        return replies, offset
    for raw in data[: end + 1].splitlines():
        reply = parse_line(raw.decode("utf-8", errors="replace"), fallback)
        if reply is not None:
            replies.append(reply)
    return replies, offset + end + 1


def _scan(projects_dir: Path, known: dict[str, tuple[int, int]]) -> list[tuple[str, int, int, list[Reply]]]:
    """Blocking part of the import: find changed log files and parse their new lines."""
    out = []
    if not projects_dir.is_dir():
        return out
    for path in sorted(projects_dir.rglob("*.jsonl")):
        try:
            if not path.is_file():
                continue
            size = path.stat().st_size
            offset, old_size = known.get(str(path), (0, 0))
            if size == old_size and offset:
                continue
            if size < offset:
                offset = 0          # file was replaced by a shorter one: read it again
            replies, new_offset = read_new_lines(path, offset)
        except OSError:
            continue
        out.append((str(path), new_offset, size, replies))
    return out


async def import_logs(db, claude_dir: Path) -> int:
    """Import new replies from the session logs. Returns the number of replies read."""
    async with _import_lock:
        rows = await db.fetchall("SELECT path, offset, size FROM ai_log_files")
        known = {r["path"]: (r["offset"], r["size"]) for r in rows}
        scanned = await asyncio.to_thread(_scan, claude_dir / "projects", known)
        count = 0
        for path, offset, size, replies in scanned:
            if replies:
                await db.executemany(
                    """INSERT INTO ai_replies
                       (message_id, ts, day, project, session_id, model, input_tokens, output_tokens,
                        cache_read_tokens, cache_write_5m_tokens, cache_write_1h_tokens, sidechain)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT(message_id) DO UPDATE SET
                         output_tokens = MAX(output_tokens, excluded.output_tokens),
                         input_tokens = MAX(input_tokens, excluded.input_tokens),
                         cache_read_tokens = MAX(cache_read_tokens, excluded.cache_read_tokens),
                         cache_write_5m_tokens = MAX(cache_write_5m_tokens, excluded.cache_write_5m_tokens),
                         cache_write_1h_tokens = MAX(cache_write_1h_tokens, excluded.cache_write_1h_tokens)""",
                    [(r.message_id, r.ts, r.day, r.project, r.session_id, r.model, r.input_tokens,
                      r.output_tokens, r.cache_read_tokens, r.cache_write_5m_tokens,
                      r.cache_write_1h_tokens, r.sidechain) for r in replies],
                )
                count += len(replies)
            await db.execute(
                "INSERT OR REPLACE INTO ai_log_files (path, offset, size) VALUES (?, ?, ?)",
                (path, offset, size),
            )
        await db.execute(
            "INSERT OR REPLACE INTO _meta (key, value) VALUES ('ai_imported_at', ?)",
            (datetime.now().isoformat(timespec="seconds"),),
        )
        await db.commit()
        return count


async def imported_at(db) -> str | None:
    row = await db.fetchone("SELECT value FROM _meta WHERE key = 'ai_imported_at'")
    return row["value"] if row else None


async def ensure_imported(db, claude_dir: Path) -> None:
    """Import on the first visit; later visits use what is stored until Refresh."""
    if await imported_at(db) is None:
        await import_logs(db, claude_dir)


# --------------------------------------------------------------------------- numbers for the page

def fmt_tokens(n: int) -> str:
    if n >= 1_000_000_000:
        return f"{n / 1_000_000_000:.1f} B"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} M"
    if n >= 1_000:
        return f"{n / 1_000:.1f} k"
    return str(n)


def fmt_money(amount: float) -> str:
    return f"{amount:,.2f}".replace(",", "'")


def short_model(model: str) -> str:
    return model.removeprefix("claude-")


_SUMS = """COUNT(*) AS replies,
           COALESCE(SUM(input_tokens), 0) AS inp, COALESCE(SUM(output_tokens), 0) AS out,
           COALESCE(SUM(cache_read_tokens), 0) AS cread,
           COALESCE(SUM(cache_write_5m_tokens), 0) AS w5, COALESCE(SUM(cache_write_1h_tokens), 0) AS w1"""


def _total_tokens(row) -> int:
    return row["inp"] + row["out"] + row["cread"] + row["w5"] + row["w1"]


def _row_cost(row, table) -> float | None:
    return reply_cost(row["model"], row["inp"], row["out"], row["cread"], row["w5"], row["w1"], table)


async def usage_summary(db, settings: AiSettings, today: date | None = None) -> dict:
    """Everything the usage and cost blocks show."""
    today = today or date.today()
    table = settings.price_table()
    d7 = (today - timedelta(days=6)).isoformat()
    d30 = (today - timedelta(days=29)).isoformat()

    rows = await db.fetchall(
        f"SELECT day, model, {_SUMS} FROM ai_replies WHERE day >= ? GROUP BY day, model", (d30,))

    periods = {"today": [today.isoformat(), 0, 0.0, 0], "week": [d7, 0, 0.0, 0], "month": [d30, 0, 0.0, 0]}
    per_day: dict[str, dict[str, int]] = {}
    model_tokens: dict[str, int] = {}
    unpriced: set[str] = set()
    for r in rows:
        tokens = _total_tokens(r)
        cost = _row_cost(r, table)
        if cost is None:
            unpriced.add(r["model"])
        for p in periods.values():
            if r["day"] >= p[0]:
                p[1] += tokens
                p[2] += cost or 0.0
                p[3] += r["replies"]
        per_day.setdefault(r["day"], {})[r["model"]] = tokens
        model_tokens[r["model"]] = model_tokens.get(r["model"], 0) + tokens

    models = sorted(model_tokens, key=lambda m: -model_tokens[m])
    colors = {m: CHART_COLORS[min(i, len(CHART_COLORS) - 1)] for i, m in enumerate(models)}
    days = [(today - timedelta(days=i)).isoformat() for i in range(29, -1, -1)]
    chart = stacked_bars(
        [(d[5:], [(m, per_day.get(d, {}).get(m, 0)) for m in models]) for d in days],
        colors, fmt_tokens,
    )

    # Per project, last 30 days, by API value
    prow = await db.fetchall(
        f"SELECT project, model, {_SUMS} FROM ai_replies WHERE day >= ? GROUP BY project, model", (d30,))
    projects: dict[str, list] = {}
    for r in prow:
        p = projects.setdefault(r["project"], [0, 0.0])
        p[0] += _total_tokens(r)
        p[1] += _row_cost(r, table) or 0.0
    total_value = sum(p[1] for p in projects.values()) or 1.0
    project_rows = [
        {"name": name, "tokens": fmt_tokens(t), "value": fmt_money(v),
         "share": round(100 * v / total_value)}
        for name, (t, v) in sorted(projects.items(), key=lambda kv: -kv[1][1])
    ][:8]

    sess = await db.fetchone(
        "SELECT COUNT(DISTINCT session_id) AS n FROM ai_replies WHERE day >= ? AND sidechain = 0", (d30,))
    span = await db.fetchone("SELECT MIN(day) AS first, MAX(day) AS last, COUNT(*) AS n FROM ai_replies")

    # Per month: API value against what was paid
    mrows = await db.fetchall(
        f"SELECT substr(day, 1, 7) AS month, model, {_SUMS} FROM ai_replies GROUP BY month, model")
    month_value: dict[str, float] = {}
    for r in mrows:
        month_value[r["month"]] = month_value.get(r["month"], 0.0) + (_row_cost(r, table) or 0.0)
    months = []
    for month in sorted(set(month_value) | set(settings.extra_paid))[-12:]:
        paid = None
        if settings.plan_price or month in settings.extra_paid:
            paid = (settings.plan_price if month in month_value else 0.0) + settings.extra_paid.get(month, 0.0)
        months.append({"month": month, "value": month_value.get(month, 0.0), "paid": paid})
    month_chart = stacked_bars(
        [(m["month"][2:], [("API value", m["value"])]) for m in months],
        {"API value": CHART_COLORS[0]}, lambda v: "USD " + fmt_money(v),
        marks=[m["paid"] for m in months], width=max(220, 70 * len(months)), height=150,
    ) if months else None
    for m in months:
        m["value_text"] = fmt_money(m["value"])
        m["paid_text"] = fmt_money(m["paid"]) if m["paid"] is not None else None

    return {
        "has_data": bool(span and span["n"]),
        "first_day": span["first"] if span else None,
        "reply_count": span["n"] if span else 0,
        "periods": [
            {"label": label, "tokens": fmt_tokens(p[1]), "value": fmt_money(p[2]), "replies": p[3]}
            for label, p in (("Today", periods["today"]), ("7 days", periods["week"]),
                             ("30 days", periods["month"]))
        ],
        "today_tokens": fmt_tokens(periods["today"][1]),
        "sessions_30d": sess["n"] if sess else 0,
        "chart": chart,
        "legend": [{"model": short_model(m), "color": colors[m], "tokens": fmt_tokens(model_tokens[m])}
                   for m in models],
        "projects": project_rows,
        "months": months,
        "month_chart": month_chart,
        "unpriced": sorted(unpriced),
        "currency": settings.currency,
        "paid_known": bool(settings.plan_price or settings.extra_paid),
    }


def stacked_bars(columns, colors: dict[str, str], fmt, marks=None,
                 width: int = 720, height: int = 180) -> dict:
    """Geometry for a stacked bar chart drawn as plain SVG by the template.

    ``columns`` is a list of (label, [(series, value), ...]). ``marks`` optionally gives one
    value per column drawn as a horizontal line (what was paid).
    """
    pad_l, pad_b, pad_t = 8, 18, 8
    plot_h = height - pad_b - pad_t
    n = max(len(columns), 1)
    step = (width - pad_l) / n
    bar_w = max(step * 0.72, 2)
    totals = [sum(v for _, v in parts) for _, parts in columns]
    top = max(totals + [m for m in (marks or []) if m] + [0])
    scale = plot_h / top if top else 0
    bars, labels, lines = [], [], []
    for i, (label, parts) in enumerate(columns):
        x = pad_l + i * step + (step - bar_w) / 2
        y = pad_t + plot_h
        for series, value in parts:
            if value <= 0:
                continue
            h = value * scale
            y -= h
            bars.append({"x": round(x, 1), "y": round(y, 1), "w": round(bar_w, 1), "h": round(max(h, 0.5), 1),
                         "color": colors.get(series, CHART_COLORS[-1]),
                         "title": f"{label} {short_model(series)}: {fmt(value)}"})
        if n <= 12 or i % 5 == 0 or i == n - 1:
            labels.append({"x": round(x + bar_w / 2, 1), "y": height - 4, "text": label})
        if marks and marks[i]:
            my = pad_t + plot_h - marks[i] * scale
            lines.append({"x1": round(x - 3, 1), "x2": round(x + bar_w + 3, 1), "y": round(my, 1),
                          "title": f"{label} paid: {fmt(marks[i])}"})
    return {"width": width, "height": height, "bars": bars, "labels": labels, "lines": lines,
            "base_y": pad_t + plot_h, "top_text": fmt(top) if top else ""}


# --------------------------------------------------------------------------- health file

@dataclass
class HealthLine:
    level: str          # "red", "yellow" or "green"
    check: str          # what was checked (text before the first ": ")
    result: str = ""    # what it found
    how: str = ""       # optional: how it is checked (text after " | ")


def split_health_line(level: str, text: str) -> HealthLine:
    """"check: result | how" -> its three parts; both separators are optional."""
    text, _, how = text.partition(" | ")
    check, sep, result = text.partition(": ")
    if not sep:
        check, result = text, ""
    return HealthLine(level, check.strip(), result.strip(), how.strip())


@dataclass
class HealthFile:
    path: str
    found: bool = False
    error: str = ""
    header: str = ""
    checked: str = ""
    stale: bool = False
    red: list[HealthLine] = field(default_factory=list)
    yellow: list[HealthLine] = field(default_factory=list)
    green: list[HealthLine] = field(default_factory=list)

    @property
    def lines(self) -> list[HealthLine]:
        """All checks, worst first."""
        return self.red + self.yellow + self.green

    @property
    def has_how(self) -> bool:
        return any(line.how for line in self.lines)

    @property
    def level(self) -> str:
        if not self.found:
            return "none"
        if self.red:
            return "red"
        if self.yellow or self.stale:
            return "yellow"
        return "green"


def parse_health_text(text: str) -> tuple[str, list[HealthLine], list[HealthLine], list[HealthLine]]:
    """Lines starting with RED, YELLOW or ok are checks; a first line of another kind is the header.

    The text of a check may be "check: result | how it is checked"; the last two parts are optional.
    """
    header, red, yellow, green = "", [], [], []
    for i, line in enumerate(text.splitlines()):
        line = line.rstrip()
        if not line:
            continue
        word, _, rest = line.partition(" ")
        rest = rest.strip()
        if word == "RED":
            red.append(split_health_line("red", rest))
        elif word == "YELLOW":
            yellow.append(split_health_line("yellow", rest))
        elif word.lower() == "ok":
            green.append(split_health_line("green", rest))
        elif i == 0:
            header = line[:200]
    return header, red, yellow, green


def read_health_file(path_text: str, now: datetime | None = None) -> HealthFile | None:
    """Read the health result file named in the settings. None when no file is configured."""
    path_text = (path_text or "").strip()
    if not path_text:
        return None
    result = HealthFile(path=path_text)
    path = Path(path_text).expanduser()
    try:
        if not path.is_file():
            result.error = "file not found"
            return result
        stat = path.stat()
        with open(path, "rb") as f:
            text = f.read(HEALTH_FILE_MAX_BYTES).decode("utf-8", errors="replace")
    except OSError as e:
        result.error = f"cannot read: {e.strerror or e}"
        return result
    result.found = True
    result.header, result.red, result.yellow, result.green = parse_health_text(text)
    modified = datetime.fromtimestamp(stat.st_mtime)
    result.checked = modified.strftime("%Y-%m-%d %H:%M")
    result.stale = ((now or datetime.now()) - modified) > timedelta(hours=HEALTH_STALE_HOURS)
    if not (result.red or result.yellow or result.green):
        result.error = "no lines starting with RED, YELLOW or ok"
    return result


# --------------------------------------------------------------------------- inventory

def _load_json(path: Path):
    try:
        if path.is_file() and path.stat().st_size < 64 * 1024 * 1024:
            with open(path, "rb") as f:
                return json.load(f)
    except (OSError, ValueError):
        pass
    return None


def inventory(claude_dir: Path) -> list[dict]:
    """Counts read from Claude Code's own files. Each entry: label, value, detail."""
    items: list[dict] = []

    skills_dir = claude_dir / "skills"
    skills = sorted(p.parent.name for p in skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []
    items.append({"label": "Skills", "value": len(skills), "detail": ", ".join(skills[:12])})

    settings = _load_json(claude_dir / "settings.json") or {}
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    events: dict[str, int] = {}
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            n = 0
            for group in groups if isinstance(groups, list) else []:
                inner = group.get("hooks") if isinstance(group, dict) else None
                n += len(inner) if isinstance(inner, list) else 0
            if n:
                events[event] = n
    items.append({"label": "Hooks", "value": sum(events.values()),
                  "detail": ", ".join(f"{e} {n}" for e, n in sorted(events.items()))})

    plugins = settings.get("enabledPlugins") if isinstance(settings, dict) else None
    enabled = sorted(k.split("@")[0] for k, v in plugins.items() if v) if isinstance(plugins, dict) else []
    items.append({"label": "Plugins", "value": len(enabled), "detail": ", ".join(enabled[:12])})

    user_cfg = _load_json(claude_dir.parent / ".claude.json") or {}
    servers = user_cfg.get("mcpServers") if isinstance(user_cfg, dict) else None
    names = sorted(servers) if isinstance(servers, dict) else []
    items.append({"label": "MCP servers (user level)", "value": len(names), "detail": ", ".join(names[:12])})

    projects = claude_dir / "projects"
    notes = logs = size = 0
    if projects.is_dir():
        for path in projects.rglob("*"):
            try:
                if path.suffix == ".md" and path.parent.name == "memory" and path.name != "MEMORY.md":
                    notes += 1
                elif path.suffix == ".jsonl" and path.is_file():
                    logs += 1
                    size += path.stat().st_size
            except OSError:
                continue
    items.append({"label": "Memory notes", "value": notes, "detail": "files Claude wrote for itself"})
    items.append({"label": "Session logs on disk", "value": logs,
                  "detail": f"{size / 1_048_576:.0f} MB; Claude Code deletes old ones, imported usage stays"})
    return items


async def dashboard_card(db, claude_dir: Path) -> dict | None:
    """Small summary for the start page; None when the page is hidden."""
    if not claude_available(claude_dir):
        return None
    settings = await load_settings(db)
    health = await asyncio.to_thread(read_health_file, settings.health_file)
    row = await db.fetchone(
        f"SELECT {_SUMS} FROM ai_replies WHERE day = ?", (date.today().isoformat(),))
    return {
        "health": health,
        "today_tokens": fmt_tokens(_total_tokens(row)) if row else "0",
        "today_replies": row["replies"] if row else 0,
        "imported": await imported_at(db) is not None,
    }


def default_claude_dir() -> Path:
    return Path(os.path.expanduser("~")) / ".claude"
