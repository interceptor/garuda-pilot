# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Mandatory Behaviors

- **ALWAYS save/update project context to memory after significant work.** Memory dir: `~/.claude/projects/-home-mike-code-garuda-pilot/memory/`. If MEMORY.md is empty or stale, update it BEFORE ending a session.
- **Never re-explore the entire codebase from scratch.** Read MEMORY.md first. Only explore files relevant to the current task.
- **Don't waste tokens.** Be direct. Skip pleasantries. No over-explaining.
- **Don't create files unless asked.** Don't add docs, READMEs, comments, or type annotations unprompted.

## Project: garuda-pilot

Upgrade management dashboard for Garuda Linux / Arch-based distros.
Local web service at http://127.0.0.1:8471.

### Tech Stack
- Python 3.11+, FastAPI, Uvicorn, aiosqlite (SQLite WAL mode), Jinja2, HTMX (vendored), httpx
- Poetry for dependency management
- Entry point: `poetry run garuda-pilot`
- Fully async (subprocess, HTTP, DB)

### Dev Commands
```bash
poetry install
poetry run garuda-pilot
poetry run pytest
poetry run pytest tests/test_foo.py::test_bar   # single test
```

### Architecture

**Request flow:** Browser → FastAPI router (`routes/`) → DB queries + analysis modules → Jinja2 template response. HTMX partials follow the same path but return partial HTML fragments (templates named `*_content.html` or `*_table.html`).

**Startup (app.py `lifespan`):** connects DB → runs schema migrations → imports pacman.log (incremental) → imports flatpak history (incremental, ISO cursor in `_meta`) → snapshots pipx packages (new only) → refreshes `is_explicit` flags from `pacman -Qe` → detects hardware. The `db` and `config` objects live on `app.state` and are accessed in routes via `request.app.state.db / .config / .templates`.

**Preview refresh flow** (`routes/preview.py:_refresh_pending`): the most complex path — runs `checkupdates`, then fans out in parallel (asyncio.gather) to fetch Arch news, security advisories, and Garuda forum RSS, then scores each package and stores in `pending_updates`. HTMX POST to `/htmx/preview-refresh` triggers this and returns `preview_table.html`.

**Risk scoring** (`analysis/risk.py:score_package`): additive 0-100. Base weights by category (kernel=40, graphics=30, system=25, mesa=20, xorg=15), plus CVE severity, news mentions, Garuda news, flagged-outdated, high dep count, nvidia+kernel combo, major version bump. Trivial packages cap at 5; patch-only at 10.

**DB schema** (`db.py`): schema version 10. Only `_meta` is created outside migrations. Fresh installs start at version 0 and run ALL migration blocks — same path as upgrades, guaranteeing identical schema. To add a column or table: add a new `if from_version < N:` block, bump `SCHEMA_VERSION` to N, use `CREATE TABLE IF NOT EXISTS` for new tables and `ALTER TABLE` wrapped in `try/except` for new columns. Never edit an existing migration block. Key tables: `transactions` (+ `source`: log/flatpak/pipx) + `package_operations` (+ `is_explicit` flag) (history), `pending_updates` (current check results), `transaction_logs` (warnings/scriptlet/command per txn), `security_advisories`, `news`, `garuda_news`, `health_snapshots`, `intrusion_baseline` (known/accepted items per check, also dismissed hardening tips under check_name `hardening`), `intrusion_snapshots`, `ai_replies` + `ai_log_files` (AI Tooling page), `hardware_profile`, `_meta` (key/value flags: `schema_version`, `needs_log_backfill`, `flatpak_cursor`, `needs_explicit_backfill`). v6 migration drops the hard UNIQUE constraint on transactions to allow flatpak/pipx rows with NULL log_line_start.

**Pacman log parsing** (`pacman/log_parser.py`): incremental — tracks `log_line_end` in DB so only new lines are parsed on each startup. Regex-based line-by-line; `from_line=0` for full re-parse (used during backfill).

**Transaction type classification** (`routes/history.py`): `_classify_transaction(source, cmd, removed)` — source override for flatpak/pipx; falls through to `_classify_command(cmd)` for pacman log entries. Types: system-upgrade, manual-install, manual-remove, aur-install, aur-helper, garuda-internal, mhwd, flatpak-install, flatpak-remove, pipx-install, other, unknown.

**Intrusion check + hardening** (`analysis/intrusion.py`, `analysis/hardening.py`, `routes/intrusion.py`): read-only, no root. Intrusion checks return `Item(key, label, level, reason, seed)`; `evaluate()` compares with `intrusion_baseline` (first run of a check seeds `seed=True` items as known, tracked by `_meta` keys `intrusion_seeded:<check>`). Hardening tips are static posture (`META` table + one pure `*_tip()` function per tip), stored in the same snapshot JSON, never counted as findings. Snap mount units collapse to one item per snap package with a revision-free key `<scope>-snap:<name>` (`unit_items`), so snapd refreshes are not reported; the v10 migration carried old per-revision baseline rows over. Runs as a background task at startup (`run_and_store`), on first page visit (`latest_or_run`) and on demand; one run at a time. Tests: `tests/test_intrusion.py`, `tests/test_hardening.py`.

**AI Tooling page** (`analysis/ai_usage.py`, `routes/ai.py`, `templates/ai*.html`): read-only, shown only when `config.claude_dir` (`~/.claude`) exists (`templates.env.globals["ai_available"]`, routes 404 otherwise). `import_logs()` reads new complete lines of `~/.claude/projects/**/*.jsonl` (byte offset per file in `ai_log_files`) into `ai_replies`, keyed by the reply's message id because one reply is logged as several lines with the same usage. Runs as a background task at startup, on first visit (`ensure_imported`) and on Refresh; one import at a time. Cost is an estimate: tokens times `DEFAULT_PRICES` (longest prefix match, cache writes x1.25 / x2 of the input price), overridable per model. Settings (health file path, plan price, extra payments, price overrides) live in `_meta` key `ai_settings` as JSON and are edited in the second form on the Settings page. The health block only displays an external result file (lines starting `RED`, `YELLOW`, `ok`); garuda-pilot never runs a check or a script for it. Charts are plain SVG from `stacked_bars()`. Tests: `tests/test_ai_usage.py`. Installed details live in `analysis/ai_inventory.py` (plugins per scope with version/link/on-off from `plugins/installed_plugins.json` + settings files, account-synced plugins, user skills, MCP servers without args/env, hooks). The plugin update check (`check_updates`, button only, result in `_meta` key `ai_plugin_updates`) is the page's only network access: marketplace.json and plugin.json from raw.githubusercontent.com; a sha pinned by the marketplace is compared with the installed commit, otherwise version strings. `check_skills` does the same for user skills that name a GitHub source (SOURCE.txt or header): date of the last upstream commit to their SKILL.md (api.github.com, unauthenticated) against the copy's mtime. `apply_update` is the page's only action: it runs `claude plugin marketplace update` + `claude plugin update <key> --scope <scope>` via exec (no shell), only for a (key, scope, project) row that `plugins()` lists. Template gotcha: never name a dict key `update`/`items`/`keys`, Jinja resolves `row.update` to the dict method. Tests: `tests/test_ai_inventory.py`.

**Explicit package flag** (`package_operations.is_explicit`): set on every startup by cross-referencing `pacman -Qe`. Used in history detail view to badge installed packages as `explicit` or `dep`.

**Packages page** (`routes/packages.py`): shows explicitly installed packages grouped by pacman/aur/flatpak/pipx. Native packages filtered via `pacman -Qe` to exclude transitive deps. Descriptions via `query.bulk_query()`. Copyable reinstall commands per group.

**External data sources:**
- `checkupdates` (pacman-contrib) — available updates
- `pacman -Qi` / `pacman -Si` — local/remote package info (`pacman/query.py:bulk_query`, 2 calls total)
- `https://archlinux.org/feeds/news/` — Arch news RSS
- `https://security.archlinux.org/issues/all.json` — CVE advisories
- `https://forum.garudalinux.org/c/announcements/16.rss` — Garuda forum news
- `https://archlinux.org/packages/{repo}/{arch}/{pkg}/json/` — flag_date, deps (`analysis/pkg_api.py`)
- `garuda-health` — system health check

**System deps:** `pacman`, `checkupdates` (pacman-contrib), `lspci`, `garuda-health`, `flatpak`, `pipx`

### Release Process
`master` is protected: no direct pushes, changes arrive through a pull request whose CI (`Test (Python 3.11)`, `Test (Python 3.13)`) is green.
1. On a branch: bump version in `pyproject.toml`, commit, push, open a pull request
2. When CI is green: `gh pr merge <n> --squash --delete-branch`
3. `gh release create vX.Y.Z --target master --title "vX.Y.Z" --notes "..."`  ← creates the tag and triggers the PyPI publish
4. `pipx upgrade garuda-pilot` to install; then update `aur/PKGBUILD` (pkgver + sha256 of the GitHub tag archive `archive/vX.Y.Z.tar.gz`)

Dependencies: Dependabot opens grouped pull requests (`.github/dependabot.yml`). The published ranges in `pyproject.toml` must allow the fixed versions, the lock file alone does not protect pip/pipx users.

### Structure
```
garuda_pilot/
├── __main__.py          # CLI entry point
├── app.py               # FastAPI app factory + lifespan (startup logic here)
├── config.py            # TOML config (~/.config/garuda-pilot/config.toml)
├── db.py                # SQLite async wrapper, schema v10, migrations
├── models.py            # Pydantic models
├── pacman/              # checkupdates, query, log_parser, categorizer, lock
├── analysis/            # hardware, risk, news, garuda_news, security, health, pkg_api,
│                        # flatpak_parser, pipx_parser, snapshots, pacnew, intrusion, hardening, ai_usage
├── routes/              # dashboard, preview, history, news, health, security,
│                        # changelog, about, snapshots, pacnew, settings, packages, intrusion, ai
├── templates/           # Jinja2; full pages extend base.html; partials are standalone
└── static/              # htmx.min.js, style.css, diff2html, highlight.js
```
