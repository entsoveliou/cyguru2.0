import json
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.database import get_db
from app.middleware.auth import require_analyst, require_org_admin
from app.models.db_models import User, Organization, IntegrationConfig
from app.services.wazuh_service import encrypt, decrypt
from app.services.email_service import send_email, SmtpConfig

router = APIRouter()

# ── Provider definitions ──────────────────────────────────────────────────────

SMTP_PROVIDERS = {
    "smtp_resend": {
        "display_name": "Resend",
        "category": "email",
        "host": "smtp.resend.com",
        "port": 465,
        "use_tls": True,
        "username_label": "Username",
        "username_placeholder": "resend",
        "username_fixed": "resend",
        "password_label": "API Key",
        "password_placeholder": "re_xxxxxxxxxxxx",
        "description": "Send transactional email via Resend. 3,000 emails/month free.",
        "docs_url": "https://resend.com/docs/send-with-smtp",
        "free_tier": "3,000 emails/month",
    },
    "smtp_brevo": {
        "display_name": "Brevo",
        "category": "email",
        "host": "smtp-relay.brevo.com",
        "port": 587,
        "use_tls": False,
        "username_label": "Login Email",
        "username_placeholder": "your@email.com",
        "username_fixed": None,
        "password_label": "SMTP Key",
        "password_placeholder": "xsmtpsib-xxxxxxxxxx",
        "description": "Formerly Sendinblue. 300 emails/day free tier.",
        "docs_url": "https://help.brevo.com/hc/en-us/articles/209462765",
        "free_tier": "300 emails/day",
    },
    "smtp_gmail": {
        "display_name": "Gmail",
        "category": "email",
        "host": "smtp.gmail.com",
        "port": 587,
        "use_tls": False,
        "username_label": "Gmail Address",
        "username_placeholder": "you@gmail.com",
        "username_fixed": None,
        "password_label": "App Password",
        "password_placeholder": "xxxx xxxx xxxx xxxx",
        "description": "Use a Gmail App Password (not your login password). 500 emails/day.",
        "docs_url": "https://support.google.com/accounts/answer/185833",
        "free_tier": "500 emails/day",
    },
    "smtp_mailgun": {
        "display_name": "Mailgun",
        "category": "email",
        "host": "smtp.mailgun.org",
        "port": 587,
        "use_tls": False,
        "username_label": "SMTP Login",
        "username_placeholder": "postmaster@mg.yourdomain.com",
        "username_fixed": None,
        "password_label": "SMTP Password",
        "password_placeholder": "your-mailgun-smtp-password",
        "description": "Mailgun reliable transactional email. 100 emails/day free.",
        "docs_url": "https://documentation.mailgun.com/en/latest/user_manual.html#smtp-relay",
        "free_tier": "100 emails/day",
    },
}

PLACEHOLDER_INTEGRATIONS = [
    {
        "type": "slack",
        "display_name": "Slack",
        "category": "alerting",
        "description": "Send security alerts to Slack channels.",
        "coming_soon": True,
    },
    {
        "type": "pagerduty",
        "display_name": "PagerDuty",
        "category": "alerting",
        "description": "Create PagerDuty incidents from Cyguru alerts.",
        "coming_soon": True,
    },
    {
        "type": "jira",
        "display_name": "Jira",
        "category": "ticketing",
        "description": "Auto-create Jira tickets for security incidents.",
        "coming_soon": True,
    },
    {
        "type": "teams",
        "display_name": "Microsoft Teams",
        "category": "alerting",
        "description": "Send alerts to Microsoft Teams channels.",
        "coming_soon": True,
    },
    {
        "type": "opsgenie",
        "display_name": "OpsGenie",
        "category": "alerting",
        "description": "Route Cyguru alerts to OpsGenie.",
        "coming_soon": True,
    },
    {
        "type": "splunk",
        "display_name": "Splunk",
        "category": "siem",
        "description": "Forward events to Splunk HEC.",
        "coming_soon": True,
    },
]


# ── Helpers ───────────────────────────────────────────────────────────────────

async def _resolve_org_id(user: User, db: AsyncSession):
    """Return the org UUID for the user, or None for SUPER_ADMIN (system-level config)."""
    from app.models.db_models import UserRole
    if not user.organization_id:
        if user.role == UserRole.SUPER_ADMIN:
            return None   # system-level integration
        raise HTTPException(400, "User has no organization")
    result = await db.execute(select(Organization).where(Organization.id == user.organization_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(404, "Organization not found")
    return org.id


async def _get_integration(org_id, itype: str, db: AsyncSession) -> IntegrationConfig | None:
    result = await db.execute(
        select(IntegrationConfig).where(
            IntegrationConfig.organization_id == org_id,
            IntegrationConfig.type == itype,
        )
    )
    return result.scalar_one_or_none()


def _safe_config(raw: dict) -> dict:
    """Return config dict with password masked."""
    out = dict(raw)
    if "password" in out:
        out["password"] = "••••••••" if out["password"] else ""
    return out


def _build_smtp_config(raw: dict, provider_key: str) -> SmtpConfig:
    p = SMTP_PROVIDERS[provider_key]
    return SmtpConfig(
        host=p["host"],
        port=p["port"],
        username=raw.get("username") or None,
        password=raw.get("password") or None,
        use_tls=p["use_tls"],
        sender=raw.get("sender", "alerts@cyguru.io"),
    )


# ── Schemas ───────────────────────────────────────────────────────────────────

class SmtpSaveRequest(BaseModel):
    username: str
    password: str
    sender: str = "alerts@cyguru.io"


class TestEmailRequest(BaseModel):
    to: str


# ── Routes ───────────────────────────────────────────────────────────────────

@router.get("")
async def list_integrations(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    org_id = await _resolve_org_id(current_user, db)

    result = await db.execute(
        select(IntegrationConfig).where(
            IntegrationConfig.organization_id == org_id
        )
    )
    saved = {r.type: r for r in result.scalars().all()}

    smtp_out = []
    for key, prov in SMTP_PROVIDERS.items():
        saved_rec = saved.get(key)
        item = {
            "type": key,
            **{k: v for k, v in prov.items() if k not in ("username_fixed",)},
            "connected": bool(saved_rec and saved_rec.is_active),
            "last_tested_at": saved_rec.last_tested_at.isoformat() if saved_rec and saved_rec.last_tested_at else None,
            "test_status": saved_rec.test_status if saved_rec else None,
            "test_error": saved_rec.test_error if saved_rec else None,
        }
        if saved_rec:
            raw = json.loads(decrypt(saved_rec.config_encrypted))
            item["saved_config"] = _safe_config(raw)
        smtp_out.append(item)

    return {"smtp": smtp_out, "other": PLACEHOLDER_INTEGRATIONS}


@router.put("/{itype}")
async def save_integration(
    itype: str,
    body: SmtpSaveRequest,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    if itype not in SMTP_PROVIDERS:
        raise HTTPException(400, f"Unknown integration type: {itype}")

    p = SMTP_PROVIDERS[itype]
    username = p["username_fixed"] or body.username

    org_id = await _resolve_org_id(current_user, db)
    existing = await _get_integration(org_id, itype, db)

    # Resolve password: keep existing encrypted one if sentinel sent
    if body.password == "UNCHANGED" and existing:
        existing_raw = json.loads(decrypt(existing.config_encrypted))
        password = existing_raw.get("password", "")
    else:
        password = body.password

    config = {"username": username, "password": password, "sender": body.sender}
    encrypted = encrypt(json.dumps(config))

    if existing:
        existing.config_encrypted = encrypted
        existing.display_name = p["display_name"]
        existing.is_active = True
        existing.updated_at = datetime.utcnow()
    else:
        db.add(IntegrationConfig(
            organization_id=org_id,
            type=itype,
            display_name=p["display_name"],
            config_encrypted=encrypted,
            is_active=True,
        ))

    await db.commit()
    return {"saved": True, "type": itype, "display_name": p["display_name"]}


@router.delete("/{itype}")
async def delete_integration(
    itype: str,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    org_id = await _resolve_org_id(current_user, db)
    existing = await _get_integration(org_id, itype, db)
    if not existing:
        raise HTTPException(404, "Integration not configured")
    await db.delete(existing)
    await db.commit()
    return {"deleted": True}


@router.post("/{itype}/test")
async def test_integration(
    itype: str,
    body: TestEmailRequest,
    current_user: User = Depends(require_org_admin),
    db: AsyncSession = Depends(get_db),
):
    if itype not in SMTP_PROVIDERS:
        raise HTTPException(400, f"Unknown integration type: {itype}")

    org_id = await _resolve_org_id(current_user, db)
    existing = await _get_integration(org_id, itype, db)
    if not existing:
        raise HTTPException(404, "Integration not saved yet — save it first, then test")

    raw = json.loads(decrypt(existing.config_encrypted))
    smtp_cfg = _build_smtp_config(raw, itype)
    prov = SMTP_PROVIDERS[itype]

    html = f"""
    <html>
    <body style="font-family:Arial,sans-serif;background:#0f172a;color:#e5e7eb;padding:32px;margin:0">
      <div style="max-width:480px;margin:0 auto;background:#131D2D;border:1px solid #243247;border-radius:8px;padding:32px">
        <div style="font-size:16px;font-weight:700;color:#E5E7EB;margin-bottom:12px">Cyguru — SMTP Test</div>
        <p style="color:#94A3B8;font-size:13px;line-height:1.6">
          Your <strong style="color:#E5E7EB">{prov['display_name']}</strong> integration is working correctly.
        </p>
        <div style="background:#182438;border:1px solid #243247;border-radius:6px;padding:12px;margin:16px 0;font-size:11px;color:#64748B">
          <div><b style="color:#94A3B8">Provider:</b> {prov['display_name']}</div>
          <div><b style="color:#94A3B8">SMTP Host:</b> {smtp_cfg.host}:{smtp_cfg.port}</div>
          <div><b style="color:#94A3B8">From:</b> {smtp_cfg.sender}</div>
        </div>
        <hr style="border:none;border-top:1px solid #243247;margin:20px 0">
        <p style="color:#475569;font-size:11px;margin:0">Cyguru v2 Integration Test</p>
      </div>
    </body>
    </html>
    """

    try:
        await send_email(body.to, f"Cyguru — {prov['display_name']} SMTP Test", html, smtp_cfg)
        existing.last_tested_at = datetime.utcnow()
        existing.test_status = "ok"
        existing.test_error = None
        await db.commit()
        return {"success": True, "to": body.to, "provider": prov["display_name"]}
    except Exception as exc:
        existing.last_tested_at = datetime.utcnow()
        existing.test_status = "failed"
        existing.test_error = str(exc)[:500]
        await db.commit()
        raise HTTPException(500, detail=str(exc))


@router.get("/active-smtp")
async def get_active_smtp(
    current_user: User = Depends(require_analyst),
    db: AsyncSession = Depends(get_db),
):
    """Returns the active SMTP config for this org (or system-level) (used by other services)."""
    org_id = await _resolve_org_id(current_user, db)

    result = await db.execute(
        select(IntegrationConfig).where(
            IntegrationConfig.organization_id == org_id,
            IntegrationConfig.is_active == True,
            IntegrationConfig.type.like("smtp_%"),
        )
    )
    integrations = result.scalars().all()
    if not integrations:
        return {"configured": False}

    # Sort: tested-OK first, then by declared priority order
    _priority = list(SMTP_PROVIDERS.keys())
    def _sort_key(i):
        return (0 if i.test_status == "ok" else 1, _priority.index(i.type) if i.type in _priority else 99)
    best = sorted(integrations, key=_sort_key)[0]
    p = SMTP_PROVIDERS.get(best.type, {})
    raw = json.loads(decrypt(best.config_encrypted))
    return {
        "configured": True,
        "provider": best.display_name,
        "host": p.get("host", ""),
        "port": p.get("port", 587),
        "sender": raw.get("sender", ""),
        "last_tested": best.last_tested_at.isoformat() if best.last_tested_at else None,
        "test_status": best.test_status,
    }
