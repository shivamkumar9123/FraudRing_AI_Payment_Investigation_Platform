import React, { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { AlertCircle, CheckCircle2, KeyRound, Mail, MailCheck, Send } from "lucide-react";
import { resendVerificationEmail, verifyEmailOtp } from "../services/authApi";

function toLocalVerifyPath(rawUrl) {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return rawUrl;
  }
}

export default function VerificationPendingPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const initialEmail = location.state?.email || "";
  const [email, setEmail] = useState(initialEmail);
  const [otpCode, setOtpCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [verifyingOtp, setVerifyingOtp] = useState(false);
  const [deliveryMode, setDeliveryMode] = useState(location.state?.delivery_mode || "smtp");
  const [devVerifyUrl, setDevVerifyUrl] = useState(location.state?.dev_verification_url || null);
  const [devOtp, setDevOtp] = useState(location.state?.dev_otp || null);
  const [message, setMessage] = useState(
    location.state?.message || "Verification email sent. Enter the 6-digit OTP or click the link in your email."
  );
  const [error, setError] = useState("");

  const handleVerifyOtp = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    const cleanOtp = otpCode.trim();
    if (!email.trim()) {
      setError("Please enter your registered email address.");
      return;
    }
    if (!/^\d{6}$/.test(cleanOtp)) {
      setError("Please enter the 6-digit verification OTP code.");
      return;
    }
    setVerifyingOtp(true);
    try {
      const res = await verifyEmailOtp({ email: email.trim(), otp_code: cleanOtp });
      setMessage((res.message || "Email verified successfully.") + " Redirecting to login...");
      setTimeout(() => {
        navigate("/login", {
          replace: true,
          state: { verifiedSuccess: true, registeredEmail: email.trim() },
        });
      }, 1100);
    } catch (err) {
      setError(err.message || "Invalid or expired OTP code.");
    } finally {
      setVerifyingOtp(false);
    }
  };

  const handleResend = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!email.trim()) {
      setError("Please enter your registered email address.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await resendVerificationEmail(email.trim());
      setMessage(res.message || "Verification email sent.");
      setDeliveryMode(res.delivery_mode || "smtp");
      setDevVerifyUrl(res.dev_verification_url || null);
      setDevOtp(res.dev_otp || null);
    } catch (err) {
      setError(err.message || "Could not resend verification email.");
    } finally {
      setSubmitting(false);
    }
  };

  const localVerifyPath = toLocalVerifyPath(devVerifyUrl);

  return (
    <div className="auth-shell">
      <div className="auth-grid-bg" />
      <div className="auth-card glass-panel">
        <div className="auth-brand-header">
          <div className="auth-shield-badge">
            <Mail size={26} />
          </div>
          <div>
            <span className="auth-eyebrow">FraudRing AI • Email Verification</span>
            <h1>Verify Your Email Address</h1>
            <p className="auth-subtitle">
              Your account has <strong>unverified</strong> status. Verify via the 6-digit OTP code or
              the verification link before signing in.
            </p>
          </div>
        </div>

        {message && (
          <div className="auth-alert auth-alert-success" role="status">
            <CheckCircle2 size={16} />
            <span>{message}</span>
          </div>
        )}

        {deliveryMode === "dev_outbox" && (localVerifyPath || devOtp) && (
          <div className="auth-alert auth-alert-warning" role="region" aria-label="Local Dev Verification Link">
            <MailCheck size={18} style={{ flexShrink: 0, marginTop: "2px" }} />
            <div style={{ width: "100%" }}>
              <div style={{ fontWeight: 600, marginBottom: "0.35rem" }}>
                Local Dev Mailbox (SMTP not configured in .env)
              </div>
              {devOtp && (
                <div style={{ marginBottom: "0.55rem", fontSize: "0.85rem" }}>
                  Verification OTP Code: <strong className="otp-dev-code">{devOtp}</strong>
                </div>
              )}
              {localVerifyPath && (
                <Link to={localVerifyPath} className="auth-submit-btn">
                  <MailCheck size={15} />
                  <span>Verify Email via Link</span>
                </Link>
              )}
            </div>
          </div>
        )}

        {error && (
          <div className="auth-alert auth-alert-error" role="alert">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleVerifyOtp} className="auth-form" style={{ marginBottom: "1rem" }}>
          <div className="auth-field">
            <label htmlFor="pending-email">Registered Email Address</label>
            <div className="auth-input-wrap">
              <Mail size={16} className="auth-input-icon" />
              <input
                id="pending-email"
                type="email"
                placeholder="name@organization.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="auth-field">
            <label htmlFor="pending-otp">6-Digit Email Verification OTP</label>
            <div className="auth-input-wrap">
              <KeyRound size={16} className="auth-input-icon" />
              <input
                id="pending-otp"
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="Enter 6-digit OTP code"
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                required
              />
            </div>
          </div>

          <button type="submit" className="auth-submit-btn" disabled={verifyingOtp}>
            <CheckCircle2 size={15} />
            <span>{verifyingOtp ? "Verifying OTP..." : "Verify Email with OTP"}</span>
          </button>
        </form>

        <button
          type="button"
          onClick={handleResend}
          className="auth-oauth-btn"
          disabled={submitting}
        >
          <Send size={15} />
          <span>{submitting ? "Sending New OTP & Link..." : "Resend Verification Email & OTP"}</span>
        </button>

        <div className="auth-footer">
          <span>Already verified?</span>
          <Link to="/login" className="auth-inline-link strong">
            Sign In
          </Link>
        </div>
      </div>
    </div>
  );
}
