import aiosmtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from app.settings import settings
import logging

logger = logging.getLogger(__name__)


async def send_email(to: str, subject: str, html_body: str) -> None:
    message = MIMEMultipart("alternative")
    message["Subject"] = subject
    message["From"] = settings.smtp_sender
    message["To"] = to
    message.attach(MIMEText(html_body, "html"))

    try:
        await aiosmtplib.send(
            message,
            hostname=settings.smtp_host,
            port=settings.smtp_port,
            username=settings.smtp_username or None,
            password=settings.smtp_password or None,
            use_tls=settings.smtp_tls,
        )
    except Exception as e:
        logger.error(f"Email to {to} failed: {e}")
        raise


async def send_alert_email(
    to: str,
    agent_name: str,
    rule_id: str,
    description: str,
    recommended_actions: str | None,
    raw_alert: dict,
) -> None:
    severity = raw_alert.get("rule", {}).get("level", "?")
    timestamp = raw_alert.get("timestamp", "")

    actions_html = f"<p><strong>Recommended actions:</strong> {recommended_actions}</p>" if recommended_actions else ""

    html = f"""
    <html>
    <body style="font-family: Arial, sans-serif; background: #f4f4f4; padding: 20px;">
      <div style="background: #0D1527; color: #fff; padding: 24px; border-radius: 8px; max-width: 600px;">
        <div style="border-left: 4px solid #2563EB; padding-left: 16px; margin-bottom: 20px;">
          <h2 style="color: #2563EB; margin: 0;">Security Alert Detected</h2>
          <p style="color: #94a3b8; margin: 4px 0 0 0;">Cyguru Security Platform</p>
        </div>
        <table style="width: 100%; border-collapse: collapse; margin-bottom: 16px;">
          <tr>
            <td style="color: #64748b; padding: 6px 0; width: 140px;">Agent</td>
            <td style="color: #f1f5f9; font-weight: bold;">{agent_name}</td>
          </tr>
          <tr>
            <td style="color: #64748b; padding: 6px 0;">Rule ID</td>
            <td style="color: #f1f5f9; font-family: monospace;">{rule_id}</td>
          </tr>
          <tr>
            <td style="color: #64748b; padding: 6px 0;">Severity Level</td>
            <td style="color: #EF4444; font-weight: bold;">{severity}</td>
          </tr>
          <tr>
            <td style="color: #64748b; padding: 6px 0;">Timestamp</td>
            <td style="color: #f1f5f9;">{timestamp}</td>
          </tr>
        </table>
        <div style="background: #111F38; padding: 16px; border-radius: 6px; margin-bottom: 16px;">
          <p style="color: #94a3b8; margin: 0 0 8px 0; font-size: 12px;">DESCRIPTION</p>
          <p style="color: #f1f5f9; margin: 0;">{description}</p>
        </div>
        {actions_html}
        <p style="color: #475569; font-size: 12px; margin-top: 20px;">
          Cyguru Security Platform · <a href="#" style="color: #2563EB;">View in Dashboard</a>
        </p>
      </div>
    </body>
    </html>
    """
    await send_email(to, f"[Cyguru Alert] Rule {rule_id} on {agent_name}", html)
