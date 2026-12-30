import json
import logging
import aiosmtplib
from dataclasses import dataclass
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from app.settings import settings

logger = logging.getLogger(__name__)

# Host/port/tls for each DB-stored provider type
_PROVIDER_HOSTS: dict[str, tuple[str, int, bool]] = {
    "smtp_resend":  ("smtp.resend.com",      465, True),
    "smtp_brevo":   ("smtp-relay.brevo.com", 587, False),
    "smtp_gmail":   ("smtp.gmail.com",        587, False),
    "smtp_mailgun": ("smtp.mailgun.org",      587, False),
}

# Priority order when multiple providers are configured
_PROVIDER_PRIORITY = ["smtp_resend", "smtp_brevo", "smtp_gmail", "smtp_mailgun"]


@dataclass
class SmtpConfig:
    host: str
    port: int
    username: str | None
    password: str | None
    use_tls: bool
    sender: str


def _mailpit_config() -> SmtpConfig:
    return SmtpConfig(
        host="mailpit", port=1025,
        username=None, password=None,
        use_tls=False, sender="support@cyguru.io",
    )


async def get_smtp_for_org(organization_id, db: AsyncSession) -> SmtpConfig | None:
    """Return the best active SMTP config for an org from the DB.
    Falls back to the system-level config (organization_id=NULL) if none found."""
    from app.models.db_models import IntegrationConfig
    from app.services.wazuh_service import decrypt

    def _pick(integrations) -> SmtpConfig | None:
        if not integrations:
            return None
        # Sort by: tested-OK first, then by declared priority order
        def _sort_key(i):
            ok = 0 if i.test_status == "ok" else 1
            priority = _PROVIDER_PRIORITY.index(i.type) if i.type in _PROVIDER_PRIORITY else 99
            return (ok, priority)
        best = sorted(integrations, key=_sort_key)[0]
        host, port, use_tls = _PROVIDER_HOSTS.get(best.type, ("", 587, False))
        if not host:
            return None
        raw = json.loads(decrypt(best.config_encrypted))
        return SmtpConfig(
            host=host, port=port, use_tls=use_tls,
            username=raw.get("username") or None,
            password=raw.get("password") or None,
            sender=raw.get("sender", "support@cyguru.io"),
        )

    # Try org-specific first
    if organization_id is not None:
        result = await db.execute(
            select(IntegrationConfig).where(
                IntegrationConfig.organization_id == organization_id,
                IntegrationConfig.is_active == True,
                IntegrationConfig.type.in_(list(_PROVIDER_HOSTS.keys())),
            )
        )
        cfg = _pick(result.scalars().all())
        if cfg:
            return cfg

    # Fall back to system-level config (NULL org = admin-configured)
    result = await db.execute(
        select(IntegrationConfig).where(
            IntegrationConfig.organization_id == None,  # noqa: E711
            IntegrationConfig.is_active == True,
            IntegrationConfig.type.in_(list(_PROVIDER_HOSTS.keys())),
        )
    )
    return _pick(result.scalars().all())


async def send_email(
    to: str,
    subject: str,
    html_body: str,
    smtp_config: SmtpConfig | None = None,
) -> None:
    """Send an email. Requires an explicit smtp_config in production.
    In mailpit dev mode (smtp_host=mailpit) the config is derived automatically."""
    if smtp_config is None:
        if settings.smtp_host == "mailpit":
            smtp_config = _mailpit_config()
        else:
            raise ValueError(
                "No email relay configured. Add a provider in Settings → Integrations."
            )

    message = MIMEMultipart("alternative")
    message["Subject"] = subject
    message["From"] = smtp_config.sender
    message["To"] = to
    message.attach(MIMEText(html_body, "html"))

    try:
        await aiosmtplib.send(
            message,
            hostname=smtp_config.host,
            port=smtp_config.port,
            username=smtp_config.username,
            password=smtp_config.password,
            use_tls=smtp_config.use_tls,
        )
    except Exception as e:
        logger.error(
            "Failed to send email to %s via %s:%s — %s",
            to, smtp_config.host, smtp_config.port, e,
        )
        raise


async def send_password_reset_email(
    to: str, reset_url: str, smtp_config: SmtpConfig | None = None
) -> None:
    html = f"""
    <html><body style="font-family:Arial,sans-serif;background:#0f172a;color:#e5e7eb;padding:32px">
    <div style="max-width:480px;margin:0 auto;background:#131D2D;border:1px solid #243247;border-radius:8px;padding:32px">
      <h2 style="color:#E5E7EB;margin:0 0 16px">Password Reset</h2>
      <p style="color:#94A3B8;font-size:13px">You requested a password reset for your Cyguru account.</p>
      <a href="{reset_url}" style="display:inline-block;margin:16px 0;padding:10px 20px;background:#3B82F6;color:#fff;border-radius:6px;text-decoration:none;font-size:13px;font-weight:700">Reset Password</a>
      <p style="color:#64748B;font-size:11px">This link expires in 1 hour. If you did not request this, ignore this email.</p>
    </div>
    </body></html>
    """
    await send_email(to, "Cyguru — Password Reset", html, smtp_config)


async def send_welcome_email(
    to: str, full_name: str, smtp_config: SmtpConfig | None = None
) -> None:
    html = f"""
    <html><body style="font-family:Arial,sans-serif;background:#0f172a;color:#e5e7eb;padding:32px">
    <div style="max-width:480px;margin:0 auto;background:#131D2D;border:1px solid #243247;border-radius:8px;padding:32px">
      <h2 style="color:#E5E7EB;margin:0 0 16px">Welcome to Cyguru</h2>
      <p style="color:#94A3B8;font-size:13px">Hi {full_name}, your Cyguru account has been created.</p>
      <p style="color:#64748B;font-size:11px">Contact your administrator for login details.</p>
    </div>
    </body></html>
    """
    await send_email(to, "Welcome to Cyguru", html, smtp_config)
