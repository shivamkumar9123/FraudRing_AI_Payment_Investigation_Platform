"""
SMTP Email Delivery Service for FraudRing AI.
- Reads configuration strictly from environment variables (supporting both canonical
  SMTP_USERNAME / SMTP_FROM_EMAIL / SMTP_TLS and legacy SMTP_USER / SENDER_EMAIL aliases).
- Never overwrites production environment variables with local .env files.
- Never silently fakes email delivery, never logs OTP values or secrets, and never returns OTPs in API responses.
"""
from email.message import EmailMessage
import html
import logging
import os
from pathlib import Path
import smtplib
import ssl
from typing import Any, Dict, List, Optional

import certifi
from dotenv import dotenv_values, load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
_ENV_PATH = PROJECT_ROOT / ".env"
_ENV_LAST_MTIME: Optional[float] = None


def _apply_nonempty_local_env() -> None:
    """In development, fill unset or empty os.environ keys from local .env without touching non-empty OS vars."""
    if not _ENV_PATH.exists():
        return
    for key, val in dotenv_values(_ENV_PATH).items():
        if val and not os.environ.get(key, "").strip():
            os.environ[key] = val


if os.getenv("ENVIRONMENT", "development").strip().lower() != "production":
    if _ENV_PATH.exists():
        _apply_nonempty_local_env()
        _ENV_LAST_MTIME = _ENV_PATH.stat().st_mtime

logger = logging.getLogger("fraudring.email")


class EmailDeliveryError(Exception):
    """Raised when SMTP is not configured, misconfigured, or fails to transmit an email."""


def _refresh_local_env_if_dev() -> None:
    """Reload local .env automatically in development if edited on disk; never touch production env."""
    global _ENV_LAST_MTIME
    if os.getenv("ENVIRONMENT", "development").strip().lower() == "production":
        return
    if not _ENV_PATH.exists():
        return
    cur_mtime = _ENV_PATH.stat().st_mtime
    if _ENV_LAST_MTIME is None or cur_mtime != _ENV_LAST_MTIME:
        load_dotenv(_ENV_PATH, override=True)
        _ENV_LAST_MTIME = cur_mtime


def _parse_bool_env(raw: str, default: bool = True) -> Optional[bool]:
    val = (raw or "").strip().lower()
    if not val:
        return default
    if val in ("true", "1", "yes", "on"):
        return True
    if val in ("false", "0", "no", "off"):
        return False
    return None


def get_smtp_config() -> Dict[str, Any]:
    """Read SMTP settings dynamically from environment variables without exposing secrets."""
    _refresh_local_env_if_dev()
    host = os.getenv("SMTP_HOST", "").strip()
    port_raw = os.getenv("SMTP_PORT", "587").strip() or "587"
    username = (os.getenv("SMTP_USERNAME", "") or os.getenv("SMTP_USER", "")).strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    from_email = (os.getenv("SMTP_FROM_EMAIL", "") or os.getenv("SENDER_EMAIL", "")).strip()
    frontend_url = (
        os.getenv("FRONTEND_URL", "").strip()
        or os.getenv("RENDER_EXTERNAL_URL", "").strip()
        or "http://127.0.0.1:8000"
    ).rstrip("/")

    tls_parsed = _parse_bool_env(os.getenv("SMTP_TLS", ""), default=True)
    use_ssl_flag = _parse_bool_env(os.getenv("SMTP_USE_SSL", ""), default=False)

    port: Optional[int] = None
    port_valid = True
    try:
        parsed_port = int(port_raw)
        if 1 <= parsed_port <= 65535:
            port = parsed_port
        else:
            port_valid = False
    except ValueError:
        port_valid = False

    return {
        "host": host,
        "port": port,
        "port_raw": port_raw,
        "port_valid": port_valid,
        "username": username,
        "password": password,
        "from_email": from_email,
        "frontend_url": frontend_url,
        "tls_enabled": bool(tls_parsed) if tls_parsed is not None else False,
        "tls_valid": tls_parsed is not None,
        "use_ssl": bool(use_ssl_flag) or (port == 465),
    }


def validate_smtp_configuration() -> Dict[str, Any]:
    """Validate required SMTP variables and return non-sensitive diagnostics."""
    cfg = get_smtp_config()
    missing: List[str] = []
    invalid: List[str] = []

    if not cfg["host"]:
        missing.append("SMTP_HOST")
    if not cfg["username"]:
        missing.append("SMTP_USERNAME")
    if not cfg["password"]:
        missing.append("SMTP_PASSWORD")
    elif cfg["password"].lower().startswith(("your_", "smtp_password=", "replace_with")):
        invalid.append("SMTP_PASSWORD")
    if not cfg["from_email"]:
        missing.append("SMTP_FROM_EMAIL")

    if not cfg["port_valid"]:
        invalid.append("SMTP_PORT")
    if not cfg["tls_valid"]:
        invalid.append("SMTP_TLS")
    if cfg["from_email"] and "@" not in cfg["from_email"]:
        invalid.append("SMTP_FROM_EMAIL")

    configured = len(missing) == 0 and len(invalid) == 0
    return {
        "configured": configured,
        "missing_fields": missing,
        "invalid_fields": invalid,
        "tls_enabled": cfg["tls_enabled"] or cfg["use_ssl"],
        "host_configured": bool(cfg["host"]),
        "port": cfg["port"],
    }


def is_smtp_configured() -> bool:
    return validate_smtp_configuration()["configured"]


def is_dev_outbox_allowed() -> bool:
    """Explicit local dev outbox mode when opted in via AUTH_DEV_OUTBOX_ENABLED=true outside production."""
    if os.getenv("ENVIRONMENT", "development").strip().lower() == "production":
        return False
    if os.getenv("SMTP_STRICT", "").strip().lower() in ("1", "true", "yes"):
        return False
    return os.getenv("AUTH_DEV_OUTBOX_ENABLED", "").strip().lower() in ("1", "true", "yes")


def ensure_smtp_configured() -> Dict[str, Any]:
    """Ensure SMTP is configured (or explicit local dev outbox is enabled); otherwise raise EmailDeliveryError."""
    diag = validate_smtp_configuration()
    if not diag["configured"]:
        if is_dev_outbox_allowed():
            return get_smtp_config()
        problems = []
        if diag["missing_fields"]:
            problems.append(f"missing {', '.join(diag['missing_fields'])}")
        if diag["invalid_fields"]:
            problems.append(f"invalid {', '.join(diag['invalid_fields'])}")
        detail = "; ".join(problems)
        raise EmailDeliveryError(
            "Email service is not configured ("
            + detail
            + "). Set SMTP_HOST, SMTP_PORT, SMTP_USERNAME, SMTP_PASSWORD, SMTP_FROM_EMAIL, and SMTP_TLS environment variables."
        )
    return get_smtp_config()


def _login_smtp_server(server, cfg: Dict[str, Any]) -> None:
    """Authenticate an open SMTP connection and translate Gmail's post-535 disconnect cleanly."""
    try:
        server.login(cfg["username"], cfg["password"])
    except smtplib.SMTPServerDisconnected as exc:
        raise EmailDeliveryError(
            "SMTP authentication was rejected by the mail server. Verify SMTP_USERNAME and use a 16-letter Gmail App Password (not your regular Gmail password)."
        ) from exc


def _open_authenticated_smtp(cfg: Dict[str, Any]):
    """Open an authenticated SMTP or SMTP_SSL connection and return the active client."""
    context = ssl.create_default_context(cafile=certifi.where())
    server = (
        smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=15, context=context)
        if cfg["use_ssl"]
        else smtplib.SMTP(cfg["host"], cfg["port"], timeout=15)
    )
    try:
        if not cfg["use_ssl"]:
            server.ehlo()
            if cfg["tls_enabled"]:
                if not server.has_extn("starttls"):
                    raise EmailDeliveryError("SMTP server does not support STARTTLS while SMTP_TLS=true.")
                server.starttls(context=context)
                server.ehlo()
        _login_smtp_server(server, cfg)
        return server
    except Exception:
        try:
            server.quit()
        except Exception:
            pass
        raise


def _translate_smtp_exception(exc: Exception) -> EmailDeliveryError:
    if isinstance(exc, EmailDeliveryError):
        return exc
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return EmailDeliveryError(
            "SMTP authentication failed. Verify SMTP_USERNAME and your 16-character Gmail App Password."
        )
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return EmailDeliveryError("Recipient email address was rejected by the SMTP server.")
    if isinstance(exc, smtplib.SMTPConnectError):
        return EmailDeliveryError("Could not connect to the SMTP server. Check SMTP_HOST, SMTP_PORT, and network access.")
    if isinstance(exc, (TimeoutError, OSError)):
        return EmailDeliveryError(f"SMTP network connection failed: {type(exc).__name__}.")
    if isinstance(exc, ssl.SSLError):
        return EmailDeliveryError("SMTP TLS/SSL handshake failed. Verify SMTP_PORT and SMTP_TLS settings.")
    if isinstance(exc, smtplib.SMTPException):
        return EmailDeliveryError(f"SMTP delivery error: {type(exc).__name__}.")
    return EmailDeliveryError(f"Failed to deliver email via SMTP: {type(exc).__name__}.")


def verify_smtp_connection() -> Dict[str, Any]:
    """Actively test SMTP handshake and authentication without exposing credentials."""
    cfg = ensure_smtp_configured()
    try:
        with _open_authenticated_smtp(cfg) as server:
            status_code, _ = server.noop()
        return {
            "ok": status_code == 250,
            "host": cfg["host"],
            "port": cfg["port"],
            "tls_enabled": cfg["tls_enabled"] or cfg["use_ssl"],
            "from_email": cfg["from_email"],
        }
    except Exception as exc:
        logger.warning("SMTP connectivity verification failed: %s", type(exc).__name__)
        raise _translate_smtp_exception(exc) from exc


def send_email(to_email: str, subject: str, html_body: str, text_body: str) -> Dict[str, Any]:
    """Send an email over configured SMTP with TLS, or capture in explicit local dev_outbox without logging OTPs."""
    if not is_smtp_configured():
        if is_dev_outbox_allowed():
            recipient_domain = to_email.split("@", 1)[-1] if "@" in to_email else "unknown"
            logger.info("[DEV_OUTBOX] Prepared local verification message for domain=%s (%s)", recipient_domain, subject)
            return {"delivery_mode": "dev_outbox"}
    cfg = ensure_smtp_configured()

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"FraudRing AI Security <{cfg['from_email']}>"
    msg["To"] = to_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    try:
        with _open_authenticated_smtp(cfg) as server:
            server.send_message(msg)
    except Exception as exc:
        recipient_domain = to_email.split("@", 1)[-1] if "@" in to_email else "unknown"
        logger.error("SMTP transmission failed (%s) for recipient domain=%s", type(exc).__name__, recipient_domain)
        raise _translate_smtp_exception(exc) from exc

    return {"delivery_mode": "smtp"}


def _build_security_email_html(
    eyebrow: str,
    heading: str,
    greeting_name: str,
    intro_html: str,
    otp_code: Optional[str] = None,
    otp_label: str = "One-Time Verification Code",
    otp_expires_minutes: int = 5,
    action_url: Optional[str] = None,
    action_label: Optional[str] = None,
    footer_note: str = "",
) -> str:
    safe_name = html.escape(greeting_name or "User")
    safe_otp = html.escape(otp_code) if otp_code else None
    safe_url = html.escape(action_url) if action_url else None

    otp_block = (
        f"""
        <div style="margin:20px 0; padding:16px 20px; background:#020617; border:1px solid #38bdf8; border-radius:10px; text-align:center;">
          <div style="font-size:11px; letter-spacing:0.1em; text-transform:uppercase; color:#94a3b8; margin-bottom:8px;">
            {html.escape(otp_label)}
          </div>
          <div style="font-size:32px; font-weight:800; letter-spacing:0.28em; color:#38bdf8; font-family:ui-monospace, SFMono-Regular, Menlo, monospace;">
            {safe_otp}
          </div>
          <div style="font-size:12px; color:#94a3b8; margin-top:8px;">
            Valid for <strong>{otp_expires_minutes} minutes</strong> &bull; Single use only
          </div>
        </div>
        """
        if safe_otp
        else ""
    )

    action_block = (
        f"""
        <div style="margin:22px 0;">
          <a href="{safe_url}"
             style="display:inline-block; background:#0284c7; color:#ffffff; text-decoration:none; font-weight:600; padding:12px 22px; border-radius:8px;">
            {html.escape(action_label or "Continue")}
          </a>
        </div>
        <p style="font-size:12px; color:#94a3b8; word-break:break-all;">
          Or copy and paste this link into your browser:<br/>
          <a href="{safe_url}" style="color:#38bdf8;">{safe_url}</a>
        </p>
        """
        if safe_url
        else ""
    )

    return f"""
    <div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background:#0b1120; color:#e2e8f0; padding:32px;">
      <div style="max-width:540px; margin:0 auto; background:#0f172a; border:1px solid #1e293b; border-radius:14px; padding:28px;">
        <div style="font-size:12px; letter-spacing:0.08em; text-transform:uppercase; color:#38bdf8; font-weight:700;">
          FraudRing AI &bull; {html.escape(eyebrow)}
        </div>
        <h2 style="margin:10px 0 12px; color:#f8fafc;">{html.escape(heading)}</h2>
        <p style="font-size:14px; line-height:1.6; color:#cbd5e1;">
          Hello {safe_name},<br/><br/>
          {intro_html}
        </p>
        {otp_block}
        {action_block}
        <hr style="border:none; border-top:1px solid #1e293b; margin:20px 0;" />
        <p style="font-size:12px; line-height:1.5; color:#94a3b8; margin:0;">
          <strong>Security Notice:</strong> {html.escape(footer_note)}
          If you did not request this verification, ignore this email and do not share this code with anyone.
          FraudRing AI support will never ask you for your OTP code.
        </p>
      </div>
    </div>
    """


def send_verification_email(
    to_email: str,
    full_name: str,
    raw_token: str,
    expires_hours: int = 24,
    otp_code: Optional[str] = None,
    otp_expires_minutes: int = 5,
) -> Dict[str, Optional[str]]:
    cfg = ensure_smtp_configured()
    verify_url = f"{cfg['frontend_url']}/verify-email?token={raw_token}"

    otp_text_block = (
        f"\nVerification OTP Code (expires in {otp_expires_minutes} minutes):\n    {otp_code}\n"
        if otp_code
        else ""
    )
    text_body = (
        f"Hello {full_name or 'User'},\n\n"
        "Thank you for registering with FraudRing AI.\n"
        f"{otp_text_block}\n"
        "You can also verify your email address using this single-use link:\n"
        f"{verify_url}\n\n"
        f"This link expires in {expires_hours} hours.\n"
        "SECURITY WARNING: If you did not create a FraudRing AI account, ignore this email and never share your OTP.\n"
    )

    html_body = _build_security_email_html(
        eyebrow="Email Verification",
        heading="Verify your FraudRing AI email address",
        greeting_name=full_name,
        intro_html=(
            "Your FraudRing AI account has been created and requires email verification before sign-in. "
            "Enter the 6-digit OTP code below on the verification screen or click the verification button."
        ),
        otp_code=otp_code,
        otp_label="Email Verification OTP Code",
        otp_expires_minutes=otp_expires_minutes,
        action_url=verify_url,
        action_label="Verify Email",
        footer_note=f"OTP expires in {otp_expires_minutes} minutes; verification link expires in {expires_hours} hours.",
    )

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
    expires_minutes: int = 5,
) -> Dict[str, Optional[str]]:
    text_body = (
        f"Hello {full_name or 'User'},\n\n"
        f"Your FraudRing AI {purpose_label} OTP code is:\n\n"
        f"    {otp_code}\n\n"
        f"This code expires in {expires_minutes} minutes and allows at most 5 verification attempts.\n"
        "SECURITY WARNING: If you did not request this login code, ignore this message, never share this code, "
        "and update your account password immediately.\n"
    )

    html_body = _build_security_email_html(
        eyebrow="Security OTP",
        heading=purpose_label,
        greeting_name=full_name,
        intro_html="Use the following one-time verification code to complete your FraudRing AI authentication:",
        otp_code=otp_code,
        otp_label="6-Digit Security Code",
        otp_expires_minutes=expires_minutes,
        footer_note=f"Code expires in {expires_minutes} minutes and locks after 5 incorrect attempts.",
    )

    subject_prefix = (
        f"FraudRing AI {purpose_label}"
        if purpose_label.lower().endswith("code")
        else f"FraudRing AI {purpose_label} Code"
    )
    result = send_email(to_email, f"{subject_prefix}", html_body, text_body)
    return {
        "delivery_mode": result["delivery_mode"],
        "dev_otp": otp_code if result["delivery_mode"] == "dev_outbox" else None,
    }


def send_password_reset_email(
    to_email: str,
    full_name: str,
    raw_token: str,
    expires_minutes: int = 15,
    otp_code: Optional[str] = None,
    otp_expires_minutes: int = 5,
) -> Dict[str, Optional[str]]:
    cfg = ensure_smtp_configured()
    reset_url = f"{cfg['frontend_url']}/reset-password?token={raw_token}"

    otp_text_block = (
        f"\nPassword Recovery OTP Code (expires in {otp_expires_minutes} minutes):\n    {otp_code}\n"
        if otp_code
        else ""
    )
    text_body = (
        f"Hello {full_name or 'User'},\n\n"
        "We received a request to reset your FraudRing AI password.\n"
        f"{otp_text_block}\n"
        f"Or open this single-use reset link within {expires_minutes} minutes:\n"
        f"{reset_url}\n\n"
        "SECURITY WARNING: If you did not request a password reset, ignore this email and do not share this code.\n"
    )

    html_body = _build_security_email_html(
        eyebrow="Password Recovery",
        heading="Reset your FraudRing AI password",
        greeting_name=full_name,
        intro_html=(
            "We received a password recovery request for your FraudRing AI account. "
            "Use the 6-digit recovery OTP code below or click the Reset Password button."
        ),
        otp_code=otp_code,
        otp_label="Password Recovery OTP Code",
        otp_expires_minutes=otp_expires_minutes,
        action_url=reset_url,
        action_label="Reset Password",
        footer_note=f"Recovery OTP expires in {otp_expires_minutes} minutes; reset link expires in {expires_minutes} minutes.",
    )

    result = send_email(to_email, "Reset your FraudRing AI password", html_body, text_body)
    return {
        "delivery_mode": result["delivery_mode"],
        "action_url": reset_url if result["delivery_mode"] == "dev_outbox" else None,
        "dev_otp": otp_code if result["delivery_mode"] == "dev_outbox" else None,
    }
