import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { AlertCircle, CheckCircle2, Mail, Send } from "lucide-react";
import { resendVerificationEmail } from "../services/authApi";

export default function ResendVerificationPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const [email, setEmail] = useState(location.state?.email || "");
  const [submitting, setSubmitting] = useState(false);
  const [cooldownLeft, setCooldownLeft] = useState(0);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (cooldownLeft <= 0) return undefined;
    const timer = setInterval(() => {
      setCooldownLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [cooldownLeft]);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (submitting || cooldownLeft > 0) return;
    setError("");
    setMessage("");
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError("Please enter a valid email address.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await resendVerificationEmail(email.trim());
      setMessage(res.message || "Verification email and 6-digit OTP sent.");
      const cooldown = Number.isFinite(res.resend_cooldown_seconds)
        ? res.resend_cooldown_seconds
        : 60;
      setCooldownLeft(cooldown);
      setTimeout(() => {
        navigate("/verification-pending", {
          replace: true,
          state: {
            email: email.trim(),
            message: res.message || "Verification email and 6-digit OTP sent.",
            delivery_mode: res.delivery_mode || "smtp",
            dev_verification_url: res.dev_verification_url || null,
            dev_otp: res.dev_otp || null,
            expires_in: res.expires_in || 300,
            resend_cooldown_seconds: cooldown,
          },
        });
      }, 900);
    } catch (err) {
      setError(err.message || "Failed to resend verification email.");
    } finally {
      setSubmitting(false);
    }
  };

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
              Send a fresh 6-digit OTP code and verification link if your previous code expired or was not received.
            </p>
          </div>
        </div>

        {message && (
          <div className="auth-alert auth-alert-success" role="status">
            <CheckCircle2 size={16} />
            <span>{message}</span>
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

          <button type="submit" className="auth-submit-btn" disabled={submitting || cooldownLeft > 0}>
            <Send size={15} />
            <span>
              {submitting
                ? "Sending..."
                : cooldownLeft > 0
                  ? `Resend Available in ${cooldownLeft}s`
                  : "Send New Verification OTP & Link"}
            </span>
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
