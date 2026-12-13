"""
SMTP Email Delivery Service for FraudRing AI.
- Uses real SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SENDER_EMAIL`, `FRONTEND_URL`)
  whenever configured.
- In production (`ENVIRONMENT=production` or `SMTP_STRICT=true`), missing SMTP raises EmailDeliveryError (503).
- In local development (`ENVIRONMENT=development` with unconfigured SMTP), transparently logs/returns
  a `dev_outbox` preview link without bypassing token validation or auto-verifying accounts.
"""
from email.message import EmailMessage
import html
import logging
import os
from pathlib import Path
import smtplib
import ssl
from typing import Any, Dict, Optional

import certifi
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

logger = logging.getLogger("fraudring.email")


class EmailDeliveryError(Exception):
    """Raised when SMTP is not configured in strict/production mode or fails to transmit an email."""


def get_smtp_config() -> dict:
    host = os.getenv("SMTP_HOST", "").strip()
    port_raw = os.getenv("SMTP_PORT", "587").strip() or "587"
    user = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    sender = os.getenv("SENDER_EMAIL", "").strip() or user
    frontend_url = (
        os.getenv("FRONTEND_URL", "").strip()
        or os.getenv("RENDER_EXTERNAL_URL", "").strip()
        or "http://127.0.0.1:8000"
    ).rstrip("/")
    use_ssl = os.getenv("SMTP_USE_SSL", "").strip().lower() in ("true", "1", "yes")
    try:
        port = int(port_raw)
    except ValueError:
        port = 587
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "sender": sender,
        "frontend_url": frontend_url,
        "use_ssl": use_ssl or port == 465,
    }


def is_smtp_configured() -> bool:
    cfg = get_smtp_config()
    return bool(cfg["host"] and cfg["user"] and cfg["password"] and cfg["sender"])


def is_dev_outbox_allowed() -> bool:
    is_prod = os.getenv("ENVIRONMENT", "development").strip().lower() == "production"
    strict = os.getenv("SMTP_STRICT", "").strip().lower() in ("1", "true", "yes")
    return not is_prod and not strict


def send_email(to_email: str, subject: str, html_body: str, text_body: str) -> Dict[str, Any]:
    cfg = get_smtp_config()
    if not is_smtp_configured():
        if is_dev_outbox_allowed():
            logger.warning(
                "[DEV_OUTBOX] SMTP not configured; captured email for %s (%s):\n%s",
                to_email,
                subject,
                text_body,
            )
            return {"delivery_mode": "dev_outbox"}
        raise EmailDeliveryError(
            "Email service is not configured. Set SMTP_HOST, SMTP_PORT, SMTP_USER, "
            "SMTP_PASSWORD, SENDER_EMAIL, and FRONTEND_URL environment variables."
        )

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"FraudRing AI Security <{cfg['sender']}>"
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    context = ssl.create_default_context(cafile=certifi.where())
    try:
        if cfg["use_ssl"]:
            with smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=15, context=context) as server:
                server.login(cfg["user"], cfg["password"])
                server.send_message(msg)
        else:
            with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as server:
                server.ehlo()
                if server.has_extn("starttls"):
                    server.starttls(context=context)
                    server.ehlo()
                server.login(cfg["user"], cfg["password"])
                server.send_message(msg)
    except Exception as exc:
        raise EmailDeliveryError(f"Failed to deliver email via SMTP: {exc}") from exc

    return {"delivery_mode": "smtp"}


def send_verification_email(
    to_email: str,
    full_name: str,
    raw_token: str,
    expires_hours: int = 24,
    otp_code: Optional[str] = None,
) -> Dict[str, Optional[str]]:
    cfg = get_smtp_config()
    verify_url = f"{cfg['frontend_url']}/verify-email?token={raw_token}"
    safe_name = html.escape(full_name or "User")
    safe_url = html.escape(verify_url)
    safe_otp = html.escape(otp_code) if otp_code else None

    otp_text_block = (
        f"\nOr enter this 6-digit verification OTP code on the verification page:\n{otp_code}\n"
        if otp_code
        else ""
    )
    otp_html_block = (
        f"""
        <div style="margin:18px 0; padding:14px 18px; background:#020617; border:1px solid #38bdf8; border-radius:10px; text-align:center;">
          <div style="font-size:11px; letter-spacing:0.1em; text-transform:uppercase; color:#94a3b8; margin-bottom:6px;">
            Verification OTP Code
          </div>
          <div style="font-size:28px; font-weight:800; letter-spacing:0.25em; color:#38bdf8; font-family:monospace;">
            {safe_otp}
          </div>
        </div>
        """
        if safe_otp
        else ""
    )

    text_body = (
        f"Hello {full_name or 'User'},\n\n"
        "Thank you for registering with FraudRing AI.\n"
        "Please verify your email address before signing in by opening the link below:\n\n"
        f"{verify_url}\n"
        f"{otp_text_block}\n"
        f"This verification link expires in {expires_hours} hours.\n"
        "If you did not create this account, you can safely ignore this email.\n"
    )

    html_body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0b1120; color:#e2e8f0; padding:32px;">
      <div style="max-width:520px; margin:0 auto; background:#0f172a; border:1px solid #1e293b; border-radius:14px; padding:28px;">
        <div style="font-size:12px; letter-spacing:0.08em; text-transform:uppercase; color:#38bdf8; font-weight:700;">
          FraudRing AI • Email Verification
        </div>
        <h2 style="margin:10px 0 12px; color:#f8fafc;">Verify your email address</h2>
        <p style="font-size:14px; line-height:1.6; color:#cbd5e1;">
          Hello {safe_name},<br/><br/>
          Your FraudRing AI account was created and is currently pending email verification.
          Click the button below or enter the 6-digit OTP code to activate your account:
        </p>
        {otp_html_block}
        <div style="margin:24px 0;">
          <a href="{safe_url}"
             style="display:inline-block; background:#0284c7; color:#ffffff; text-decoration:none; font-weight:600; padding:12px 22px; border-radius:8px;">
            Verify Email
          </a>
        </div>
        <p style="font-size:12px; color:#94a3b8; word-break:break-all;">
          Or copy and paste this link into your browser:<br/>
          <a href="{safe_url}" style="color:#38bdf8;">{safe_url}</a>
        </p>
        <hr style="border:none; border-top:1px solid #1e293b; margin:20px 0;" />
        <p style="font-size:12px; color:#64748b; margin:0;">
          This link expires in {expires_hours} hours. You cannot sign in until your email is verified.
        </p>
      </div>
    </div>
    """

    result = send_email(to_email, "Verify your FraudRing AI account email", html_body, text_body)
    return {
        "delivery_mode": result["delivery_mode"],
        "action_url": verify_url if result["delivery_mode"] == "dev_outbox" else None,
        "dev_otp": otp_code if result["delivery_mode"] == "dev_outbox" else None,
    }


def send_otp_email(
    to_email: str,
    full_name: str,
    otp_code: str,
    purpose_label: str = "Sign-In Verification",
    expires_minutes: int = 10,
) -> Dict[str, Optional[str]]:
    safe_name = html.escape(full_name or "User")
    safe_purpose = html.escape(purpose_label)
    safe_otp = html.escape(otp_code)

    text_body = (
        f"Hello {full_name or 'User'},\n\n"
        f"Your FraudRing AI {purpose_label} OTP code is:\n\n"
        f"    {otp_code}\n\n"
        f"This code expires in {expires_minutes} minutes and allows at most 5 attempts.\n"
        "Never share this code with anyone.\n"
    )

    html_body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0b1120; color:#e2e8f0; padding:32px;">
      <div style="max-width:520px; margin:0 auto; background:#0f172a; border:1px solid #1e293b; border-radius:14px; padding:28px;">
        <div style="font-size:12px; letter-spacing:0.08em; text-transform:uppercase; color:#38bdf8; font-weight:700;">
          FraudRing AI • Security OTP
        </div>
        <h2 style="margin:10px 0 12px; color:#f8fafc;">{safe_purpose}</h2>
        <p style="font-size:14px; line-height:1.6; color:#cbd5e1;">
          Hello {safe_name},<br/><br/>
          Use the following one-time verification code to complete authentication:
        </p>
        <div style="margin:22px 0; padding:16px 20px; background:#020617; border:1px solid #38bdf8; border-radius:10px; text-align:center;">
          <div style="font-size:32px; font-weight:800; letter-spacing:0.28em; color:#38bdf8; font-family:monospace;">
            {safe_otp}
          </div>
        </div>
        <p style="font-size:12px; color:#94a3b8; margin:0;">
          Expires in {expires_minutes} minutes. Do not share this code with anyone.
        </p>
      </div>
    </div>
    """

    result = send_email(to_email, f"FraudRing AI {purpose_label} Code: {otp_code}", html_body, text_body)
    return {
        "delivery_mode": result["delivery_mode"],
        "dev_otp": otp_code if result["delivery_mode"] == "dev_outbox" else None,
    }


def send_password_reset_email(
    to_email: str,
    full_name: str,
    raw_token: str,
    expires_minutes: int = 15,
) -> Dict[str, Optional[str]]:
    cfg = get_smtp_config()
    reset_url = f"{cfg['frontend_url']}/reset-password?token={raw_token}"
    safe_name = html.escape(full_name or "User")
    safe_url = html.escape(reset_url)

    text_body = (
        f"Hello {full_name or 'User'},\n\n"
        "We received a request to reset your FraudRing AI password.\n"
        f"Use the link below within {expires_minutes} minutes to choose a new password:\n\n"
        f"{reset_url}\n\n"
        "If you did not request a password reset, you can safely ignore this email.\n"
    )

    html_body = f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0b1120; color:#e2e8f0; padding:32px;">
      <div style="max-width:520px; margin:0 auto; background:#0f172a; border:1px solid #1e293b; border-radius:14px; padding:28px;">
        <div style="font-size:12px; letter-spacing:0.08em; text-transform:uppercase; color:#38bdf8; font-weight:700;">
          FraudRing AI • Password Recovery
        </div>
        <h2 style="margin:10px 0 12px; color:#f8fafc;">Reset your password</h2>
        <p style="font-size:14px; line-height:1.6; color:#cbd5e1;">
          Hello {safe_name},<br/><br/>
          Click the button below to set a new password for your FraudRing AI account:
        </p>
        <div style="margin:24px 0;">
          <a href="{safe_url}"
             style="display:inline-block; background:#2563eb; color:#ffffff; text-decoration:none; font-weight:600; padding:12px 22px; border-radius:8px;">
            Reset Password
          </a>
        </div>
        <p style="font-size:12px; color:#94a3b8; word-break:break-all;">
          Or copy and paste this link into your browser:<br/>
          <a href="{safe_url}" style="color:#38bdf8;">{safe_url}</a>
        </p>
        <hr style="border:none; border-top:1px solid #1e293b; margin:20px 0;" />
        <p style="font-size:12px; color:#64748b; margin:0;">
          This single-use link expires in {expires_minutes} minutes.
        </p>
      </div>
    </div>
    """

    result = send_email(to_email, "Reset your FraudRing AI password", html_body, text_body)
    return {
        "delivery_mode": result["delivery_mode"],
        "action_url": reset_url if result["delivery_mode"] == "dev_outbox" else None,
    }
