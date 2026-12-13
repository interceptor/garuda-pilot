"""AI Tooling routes: Claude Code usage, cost estimate, health file and inventory. Read-only."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Form, HTTPException, Request
from fastapi.responses import HTMLResponse

from ..analysis import ai_inventory, ai_usage

router = APIRouter()


def _claude_dir(request: Request):
    claude_dir = request.app.state.config.claude_dir
    if not ai_usage.claude_available(claude_dir):
        raise HTTPException(status_code=404, detail="Claude Code is not installed for this user")
    return claude_dir


async def _context(request: Request, notice: str = "") -> dict:
    db = request.app.state.db
    claude_dir = _claude_dir(request)
    settings = await ai_usage.load_settings(db)
    return {
        "request": request,
        "notice": notice,
        "active_page": "ai",
        "usage": await ai_usage.usage_summary(db, settings),
        "health": await asyncio.to_thread(ai_usage.read_health_file, settings.health_file),
        "inventory": await asyncio.to_thread(ai_usage.inventory, claude_dir),
        "imported_at": await ai_usage.imported_at(db),
        "details": await ai_inventory.details_with_updates(db, claude_dir),
    }


@router.get("/ai")
async def ai_page(request: Request):
    await ai_usage.ensure_imported(request.app.state.db, _claude_dir(request))
    return request.app.state.templates.TemplateResponse(request, "ai.html", await _context(request))


@router.post("/htmx/ai-refresh")
async def ai_refresh(request: Request):
    """HTMX: read the new lines of the session logs and return updated content."""
    await ai_usage.import_logs(request.app.state.db, _claude_dir(request))
    return request.app.state.templates.TemplateResponse(request, "ai_content.html", await _context(request))


@router.post("/htmx/ai-updates-check")
async def ai_updates_check(request: Request):
    """HTMX: ask GitHub what the marketplaces offer for the installed plugins. Only on request."""
    await ai_inventory.run_update_check(request.app.state.db, _claude_dir(request))
    return request.app.state.templates.TemplateResponse(request, "ai_content.html", await _context(request))


@router.post("/htmx/ai-plugin-update")
async def ai_plugin_update(request: Request, key: str = Form(), scope: str = Form(), project: str = Form(default="")):
    """HTMX: update one installed plugin with Claude Code's own updater, then check again."""
    claude_dir = _claude_dir(request)
    ok, text = await ai_inventory.apply_update(claude_dir, key, scope, project)
    if ok:
        await ai_inventory.run_update_check(request.app.state.db, claude_dir)
    notice = text or ("Updated." if ok else "The update failed.")
    return request.app.state.templates.TemplateResponse(
        request, "ai_content.html", await _context(request, notice))


@router.post("/htmx/ai-settings-save")
async def ai_settings_save(
    request: Request,
    health_file: str = Form(default=""),
    plan_price: str = Form(default=""),
    currency: str = Form(default="USD"),
    extra_paid: str = Form(default=""),
    prices: str = Form(default=""),
):
    """HTMX: save the settings of the AI Tooling page. Changes only garuda-pilot's own database."""
    try:
        plan = max(float(plan_price.replace(",", ".").replace("'", "") or 0), 0.0)
    except ValueError:
        return HTMLResponse('<span style="color: var(--warning);">Monthly price is not a number.</span>')
    typed = ai_usage.parse_prices(prices)
    # Keep only the lines that differ from the built-in table, so later built-in updates still apply
    overrides = {m: p for m, p in typed.items() if ai_usage.DEFAULT_PRICES.get(m) != p}
    settings = ai_usage.AiSettings(
        health_file=health_file.strip(),
        plan_price=plan,
        currency=(currency.strip() or "USD")[:8],
        extra_paid=ai_usage.parse_extra_paid(extra_paid),
        prices=overrides,
    )
    await ai_usage.save_settings(request.app.state.db, settings)
    return HTMLResponse('<span style="color: var(--green);">Saved.</span>')
