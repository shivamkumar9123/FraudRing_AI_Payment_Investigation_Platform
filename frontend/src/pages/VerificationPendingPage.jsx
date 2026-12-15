import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { AlertCircle, CheckCircle2, Clock, KeyRound, Mail, MailCheck, Send } from "lucide-react";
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

function formatCountdown(totalSeconds) {
  const safe = Math.max(0, totalSeconds);
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export default function VerificationPendingPage() {
  const location = useLocation();
  const navigate = useNavigate();
  const initialEmail = location.state?.email || "";
  const initialExpires = Number.isFinite(location.state?.expires_in) ? location.state.expires_in : 300;
  const initialCooldown = Number.isFinite(location.state?.resend_cooldown_seconds)
    ? location.state.resend_cooldown_seconds
    : 0;

  const [email, setEmail] = useState(initialEmail);
  const [otpCode, setOtpCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [verifyingOtp, setVerifyingOtp] = useState(false);
  const [deliveryMode, setDeliveryMode] = useState(location.state?.delivery_mode || "smtp");
  const [devVerifyUrl, setDevVerifyUrl] = useState(location.state?.dev_verification_url || null);
  const [devOtp, setDevOtp] = useState(location.state?.dev_otp || null);
  const [expiresLeft, setExpiresLeft] = useState(initialExpires);
  const [cooldownLeft, setCooldownLeft] = useState(initialCooldown);
  const [message, setMessage] = useState(
    location.state?.message ||
      "Verification email sent. Enter the 6-digit OTP or click the verification link in your email."
  );
  const [error, setError] = useState("");

  useEffect(() => {
    if (expiresLeft <= 0 && cooldownLeft <= 0) return undefined;
    const timer = setInterval(() => {
      setExpiresLeft((prev) => (prev > 0 ? prev - 1 : 0));
      setCooldownLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [expiresLeft, cooldownLeft]);

  const handleVerifyOtp = async (e) => {
    e.preventDefault();
    if (verifyingOtp || submitting) return;
    setError("");
    setMessage("");
    const cleanOtp = otpCode.trim();
    if (!email.trim()) {
      setError("Please enter your registered email address.");
      return;
    }
    if (expiresLeft <= 0) {
      setError("This OTP code has expired. Please click Resend Verification Email & OTP.");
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
    if (submitting || verifyingOtp || cooldownLeft > 0) return;
    setError("");
    setMessage("");
    if (!email.trim()) {
      setError("Please enter your registered email address.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await resendVerificationEmail(email.trim());
      setMessage(res.message || "A new verification email and 6-digit OTP have been sent.");
      setDeliveryMode(res.delivery_mode || "smtp");
      setDevVerifyUrl(res.dev_verification_url || null);
      setDevOtp(res.dev_otp || null);
      setExpiresLeft(Number.isFinite(res.expires_in) ? res.expires_in : 300);
      setCooldownLeft(
        Number.isFinite(res.resend_cooldown_seconds) ? res.resend_cooldown_seconds : 60
      );
      setOtpCode("");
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
              verification link sent to your inbox before signing in.
            </p>
          </div>
        </div>

        {deliveryMode === "firebase" ? (
          <div className="denied-actions">
            <Link
              to="/login"
              state={{ registeredEmail: email.trim() }}
              className="auth-submit-btn"
            >
              <MailCheck size={15} />
              <span>I&apos;ve Verified My Email &mdash; Continue to Sign In</span>
            </Link>
          </div>
        ) : (
          <>
            <div className="otp-timer-bar" role="status" aria-live="polite">
              <span className={`otp-timer-pill ${expiresLeft <= 0 ? "expired" : ""}`}>
                <Clock size={14} />
                {expiresLeft > 0
                  ? `OTP expires in ${formatCountdown(expiresLeft)}`
                  : "OTP expired — request a new code"}
              </span>
              {cooldownLeft > 0 && (
                <span className="otp-timer-cooldown">Resend available in {cooldownLeft}s</span>
              )}
            </div>

            {deliveryMode === "dev_outbox" && (localVerifyPath || devOtp) && (
              <div className="auth-alert auth-alert-warning" role="region" aria-label="Local Dev Verification Link">
                <MailCheck size={18} style={{ flexShrink: 0, marginTop: "2px" }} />
                <div style={{ width: "100%" }}>
                  <div style={{ fontWeight: 600, marginBottom: "0.35rem" }}>
                    Local Dev Verification (SMTP unconfigured in .env)
                  </div>
                  {devOtp && (
                    <div style={{ marginBottom: "0.55rem", fontSize: "0.85rem" }}>
                      Verification OTP Code: <strong className="otp-dev-code">{devOtp}</strong>
                    </div>
                  )}
                  {localVerifyPath && (
                    <Link to={localVerifyPath} className="auth-submit-btn">
                      <MailCheck size={15} />
                      <span>Verify Email in 1 Click</span>
                    </Link>
                  )}
                </div>
              </div>
            )}
          </>
        )}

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

        {deliveryMode !== "firebase" && (
          <>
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

              <button
                type="submit"
                className="auth-submit-btn"
                disabled={verifyingOtp || submitting || expiresLeft <= 0}
              >
                <CheckCircle2 size={15} />
                <span>{verifyingOtp ? "Verifying OTP..." : "Verify Email with OTP"}</span>
              </button>
            </form>

            <button
              type="button"
              onClick={handleResend}
              className="auth-oauth-btn"
              disabled={submitting || verifyingOtp || cooldownLeft > 0}
            >
              <Send size={15} />
              <span>
                {submitting
                  ? "Sending New OTP & Link..."
                  : cooldownLeft > 0
                    ? `Resend Verification OTP (${cooldownLeft}s)`
                    : "Resend Verification Email & OTP"}
              </span>
            </button>
          </>
        )}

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
