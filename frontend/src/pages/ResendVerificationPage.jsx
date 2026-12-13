import React, { useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { AlertCircle, CheckCircle2, Mail, MailCheck, Send } from "lucide-react";
import { resendVerificationEmail } from "../services/authApi";

function toLocalVerifyPath(rawUrl) {
  if (!rawUrl) return null;
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.pathname}${parsed.search}`;
  } catch {
    return rawUrl;
  }
}

export default function ResendVerificationPage() {
  const location = useLocation();
  const [email, setEmail] = useState(location.state?.email || "");
  const [submitting, setSubmitting] = useState(false);
  const [deliveryMode, setDeliveryMode] = useState("smtp");
  const [devVerifyUrl, setDevVerifyUrl] = useState(null);
  const [devOtp, setDevOtp] = useState(null);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    setDevVerifyUrl(null);
    setDevOtp(null);
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError("Please enter a valid email address.");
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
      setError(err.message || "Failed to resend verification email.");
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
            <Send size={24} />
          </div>
          <div>
            <span className="auth-eyebrow">FraudRing AI • Email Verification</span>
            <h1>Resend Verification Email</h1>
            <p className="auth-subtitle">
              Generate a fresh time-limited verification link if your previous link expired or was not received.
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
          <div className="auth-alert auth-alert-warning">
            <MailCheck size={18} style={{ flexShrink: 0, marginTop: "2px" }} />
            <div style={{ width: "100%" }}>
              <div style={{ fontWeight: 600, marginBottom: "0.35rem" }}>
                Local Dev Mailbox
              </div>
              {devOtp && (
                <div style={{ marginBottom: "0.55rem", fontSize: "0.85rem" }}>
                  Verification OTP Code: <strong className="otp-dev-code">{devOtp}</strong>
                </div>
              )}
              {localVerifyPath && (
                <Link to={localVerifyPath} className="auth-submit-btn">
                  <MailCheck size={15} />
                  <span>Verify Email Now</span>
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

        <form onSubmit={handleSubmit} className="auth-form" noValidate>
          <div className="auth-field">
            <label htmlFor="resend-email">Email Address</label>
            <div className="auth-input-wrap">
              <Mail size={16} className="auth-input-icon" />
              <input
                id="resend-email"
                type="email"
                placeholder="name@organization.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>
          </div>

          <button type="submit" className="auth-submit-btn" disabled={submitting}>
            <Send size={15} />
            <span>{submitting ? "Sending..." : "Send New Verification Link"}</span>
          </button>
        </form>

        <div className="auth-footer">
          <Link to="/login" className="auth-inline-link strong">
            Back to Sign In
          </Link>
        </div>
      </div>
    </div>
  );
}
