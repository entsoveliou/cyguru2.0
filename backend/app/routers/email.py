import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_db
from app.middleware.auth import require_analyst, require_org_admin
from app.models.db_models import User
from app.services.email_service import send_email, get_smtp_for_org
from app.settings import settings

router = APIRouter()

MAILPIT_BASE = "http://mailpit:8025/api/v1"

RELAY_PRESETS = {
    "resend": {
        "name": "Resend",
        "host": "smtp.resend.com",
        "port": 465,
        "tls": True,
        "password_hint": "Your Resend API key (re_...)",
        "free_tier": "3,000 emails/month",
    },
    "brevo": {
        "name": "Brevo (Sendinblue)",
        "host": "smtp-relay.brevo.com",
        "port": 587,
        "tls": False,
        "password_hint": "Your Brevo SMTP key (Settings → SMTP & API)",
        "free_tier": "300 emails/day",
    },
    "gmail": {
        "name": "Gmail",
        "host": "smtp.gmail.com",
        "port": 587,
        "tls": False,
        "password_hint": "Gmail App Password (Google Account → Security → App Passwords)",
        "free_tier": "500 emails/day",
    },
    "mailgun": {
        "name": "Mailgun",
        "host": "smtp.mailgun.org",
        "port": 587,
        "tls": False,
        "password_hint": "Mailgun SMTP password from your domain settings",
        "free_tier": "100 emails/day",
    },
}


@router.get("/status")
async def email_status(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    is_mailpit = settings.smtp_host == "mailpit"

    smtp_cfg = None
    active_provider = None
    if not is_mailpit and current_user.organization_id:
        smtp_cfg = await get_smtp_for_org(current_user.organization_id, db)
        if smtp_cfg:
            active_provider = smtp_cfg.host

    return {
        "mode": "mailpit" if is_mailpit else "relay",
        "configured": is_mailpit or smtp_cfg is not None,
        "active_provider": active_provider,
        "relay_presets": RELAY_PRESETS,
    }


class TestEmailRequest(BaseModel):
    to: str


@router.post("/test")
async def send_test_email(
    body: TestEmailRequest,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    is_mailpit = settings.smtp_host == "mailpit"

    smtp_cfg = None
    if not is_mailpit:
        if not current_user.organization_id:
            raise HTTPException(400, "No email relay configured — configure one in Settings → Integrations")
        smtp_cfg = await get_smtp_for_org(current_user.organization_id, db)
        if smtp_cfg is None:
            raise HTTPException(
                400,
                "No email relay configured — add a provider in Settings → Integrations and test it first",
            )

    host_label = smtp_cfg.host if smtp_cfg else "mailpit"
    port_label = smtp_cfg.port if smtp_cfg else 1025
    sender_label = smtp_cfg.sender if smtp_cfg else "support@cyguru.io"

    html = f"""
    <html>
    <body style="font-family:Arial,sans-serif;background:#0f172a;color:#e5e7eb;padding:32px;margin:0">
      <div style="max-width:480px;margin:0 auto;background:#131D2D;border:1px solid #243247;border-radius:8px;padding:32px">
        <div style="font-size:16px;font-weight:700;color:#E5E7EB;margin-bottom:16px">Cyguru Mail Test</div>
        <p style="color:#94A3B8;font-size:13px;line-height:1.6">
          SMTP configuration is working correctly.
        </p>
        <div style="background:#182438;border:1px solid #243247;border-radius:6px;padding:12px;margin:16px 0;font-size:11px;color:#64748B">
          <div><b style="color:#94A3B8">SMTP Host:</b> {host_label}:{port_label}</div>
          <div><b style="color:#94A3B8">From:</b> {sender_label}</div>
          <div><b style="color:#94A3B8">Mode:</b> {"Mailpit (local dev)" if is_mailpit else "Relay"}</div>
        </div>
        <hr style="border:none;border-top:1px solid #243247;margin:20px 0">
        <p style="color:#475569;font-size:11px;margin:0">Cyguru v2 · {host_label}</p>
      </div>
    </body>
    </html>
    """
    try:
        await send_email(body.to, "Cyguru — SMTP Test", html, smtp_cfg)
        return {"sent": True, "to": body.to, "mode": "mailpit" if is_mailpit else "relay"}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@router.get("/inbox")
async def get_inbox(
    limit: int = Query(50, ge=1, le=200),
    start: int = Query(0, ge=0),
    current_user=Depends(require_analyst),
):
    if settings.smtp_host != "mailpit":
        return {"messages": [], "total": 0, "mode": "relay", "note": "Inbox only available in Mailpit (dev) mode"}

    async with httpx.AsyncClient(timeout=5.0) as client:
        try:
            r = await client.get(f"{MAILPIT_BASE}/messages", params={"limit": limit, "start": start})
            r.raise_for_status()
            return {**r.json(), "mode": "mailpit"}
        except Exception as exc:
            return {"messages": [], "total": 0, "mode": "mailpit", "error": str(exc)}


@router.get("/inbox/{msg_id}")
async def get_message(msg_id: str, current_user=Depends(require_analyst)):
    if settings.smtp_host != "mailpit":
        raise HTTPException(status_code=400, detail="Inbox only available in Mailpit mode")

    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.get(f"{MAILPIT_BASE}/message/{msg_id}")
        r.raise_for_status()
        return r.json()


@router.delete("/inbox/{msg_id}")
async def delete_message(msg_id: str, current_user=Depends(require_org_admin)):
    if settings.smtp_host != "mailpit":
        raise HTTPException(status_code=400, detail="Inbox only available in Mailpit mode")

    async with httpx.AsyncClient(timeout=5.0) as client:
        r = await client.delete(f"{MAILPIT_BASE}/message/{msg_id}")
        r.raise_for_status()
        return {"deleted": True}
