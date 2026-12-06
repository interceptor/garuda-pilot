"""Intrusion routes — read-only checks for signs of compromise."""

from __future__ import annotations

from fastapi import APIRouter, Form, Request

from ..analysis import hardening as hardening_mod
from ..analysis import intrusion as intrusion_mod

router = APIRouter()


async def _context(request: Request, result, checked_at) -> dict:
    history = await intrusion_mod.load_snapshot_history(request.app.state.db)
    return {
        "request": request,
        "active_page": "intrusion",
        "result": result,
        "checked_at": checked_at,
        "history": history,
        "tiers": hardening_mod.TIERS,
    }


@router.get("/intrusion")
async def intrusion_page(request: Request):
    db = request.app.state.db
    templates = request.app.state.templates

    result, checked_at = await intrusion_mod.latest_or_run(db)

    return templates.TemplateResponse(request, "intrusion.html",
                                      await _context(request, result, checked_at))


@router.post("/htmx/intrusion-refresh")
async def intrusion_refresh(request: Request):
    """HTMX: run the checks again and return updated content."""
    db = request.app.state.db
    templates = request.app.state.templates

    result, checked_at = await intrusion_mod.run_and_store(db, source="manual")

    return templates.TemplateResponse(request, "intrusion_content.html",
                                      await _context(request, result, checked_at))


@router.post("/htmx/intrusion-ack")
async def intrusion_ack(request: Request, check: str = Form(...), key: str = Form(...)):
    """HTMX: mark one finding as known. Changes only garuda-pilot's own database."""
    db = request.app.state.db
    templates = request.app.state.templates

    await intrusion_mod.acknowledge(db, check, key)
    result, checked_at = await intrusion_mod.load_latest_snapshot(db)

    return templates.TemplateResponse(request, "intrusion_content.html",
                                      await _context(request, result, checked_at))


@router.post("/htmx/hardening-dismiss")
async def hardening_dismiss(request: Request, key: str = Form(...), dismissed: str = Form("1")):
    """HTMX: hide a hardening tip ("not for me") or show it again. Changes only garuda-pilot's own database."""
    db = request.app.state.db
    templates = request.app.state.templates

    await hardening_mod.set_dismissed(db, key, dismissed == "1")
    result, checked_at = await intrusion_mod.load_latest_snapshot(db)

    return templates.TemplateResponse(request, "intrusion_content.html",
                                      await _context(request, result, checked_at))
