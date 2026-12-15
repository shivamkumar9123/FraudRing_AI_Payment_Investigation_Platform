import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, CheckCircle2, Clock, KeyRound, Lock, Mail, Send } from "lucide-react";
import { forgotPassword, resetPassword } from "../services/authApi";
import { useAuth } from "../context/AuthContext";

function formatOtpTimer(totalSeconds) {
  const safe = Math.max(0, totalSeconds);
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export default function ForgotPasswordPage() {
  const { firebaseConfigured, sendPasswordReset } = useAuth();
  const navigate = useNavigate();
  const [step, setStep] = useState("request"); // "request" | "reset"
  const [resetMethod, setResetMethod] = useState("otp"); // "otp" | "token"
  const [email, setEmail] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [resending, setResending] = useState(false);
  const [expiresLeft, setExpiresLeft] = useState(0);
  const [cooldownLeft, setCooldownLeft] = useState(0);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    if (step !== "reset" || (expiresLeft <= 0 && cooldownLeft <= 0)) return undefined;
    const timer = setInterval(() => {
      setExpiresLeft((prev) => (prev > 0 ? prev - 1 : 0));
      setCooldownLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [step, expiresLeft, cooldownLeft]);

  const sendRecoveryRequest = async (isResend = false) => {
    setError("");
    setMessage("");
    if (!email.trim() || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
      setError("Please enter a valid account email address.");
      return;
    }
    if (isResend) setResending(true);
    else setSubmitting(true);

    try {
      if (firebaseConfigured) {
        const fbRes = await sendPasswordReset(email.trim());
        setMessage(fbRes.message);
        return;
      }
      const res = await forgotPassword(email.trim());
      setMessage(
        res.message ||
          "If an active account matches that email, a password reset email and 6-digit recovery OTP have been sent."
      );
      setExpiresLeft(Number.isFinite(res.expires_in) ? res.expires_in : 300);
      setCooldownLeft(
        Number.isFinite(res.resend_cooldown_seconds) ? res.resend_cooldown_seconds : 60
      );
      if (res?.dev_otp) {
        setOtpCode(res.dev_otp);
      } else {
        setOtpCode("");
      }
      if (res?.dev_reset_url) {
        try {
          const parsed = new URL(res.dev_reset_url);
          const tok = parsed.searchParams.get("token");
          if (tok) setToken(tok);
        } catch {
          // ignore
        }
      }
      setStep("reset");
    } catch (err) {
      setError(err.message || "Unable to process password reset request.");
    } finally {
      setSubmitting(false);
      setResending(false);
    }
  };

  const handleRequestReset = async (e) => {
    e.preventDefault();
    if (submitting) return;
    await sendRecoveryRequest(false);
  };

  const handleResetSubmit = async (e) => {
    e.preventDefault();
    if (submitting || resending) return;
    setError("");
    setMessage("");
    if (resetMethod === "otp") {
      if (!email.trim()) {
        setError("Please enter your account email address.");
        return;
      }
      if (expiresLeft <= 0) {
        setError("Your recovery OTP has expired. Please resend a new recovery email.");
        return;
      }
      if (!/^\d{6}$/.test(otpCode.trim())) {
        setError("Please enter the 6-digit recovery OTP sent to your email.");
        return;
      }
    } else if (!token.trim()) {
      setError("Please enter your password reset token.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const res = await resetPassword(
        resetMethod === "otp"
          ? {
              email: email.trim(),
              otp_code: otpCode.trim(),
              new_password: newPassword,
              confirm_password: confirmPassword,
            }
          : {
              token: token.trim(),
              new_password: newPassword,
              confirm_password: confirmPassword,
            }
      );
      setMessage(res.message || "Password reset successfully. Redirecting to login...");
      setTimeout(() => navigate("/login", { replace: true }), 1200);
    } catch (err) {
      setError(err.message || "Reset credential invalid or expired.");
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
            <KeyRound size={26} />
          </div>
          <div>
            <span className="auth-eyebrow">Account Recovery</span>
            <h1>Reset Your Password</h1>
            <p className="auth-subtitle">
              Receive a 6-digit recovery OTP or single-use reset link at your verified email address.
            </p>
          </div>
        </div>

        <div className="auth-step-tabs">
          <button
            type="button"
            className={`auth-step-tab ${step === "request" ? "active" : ""}`}
            onClick={() => setStep("request")}
          >
            1. Request Recovery Email
          </button>
          <button
            type="button"
            className={`auth-step-tab ${step === "reset" ? "active" : ""}`}
            onClick={() => setStep("reset")}
          >
            2. Verify OTP / Token
          </button>
        </div>

        {step === "reset" && resetMethod === "otp" && (
          <div className="otp-timer-bar" role="status" aria-live="polite">
            <span className={`otp-timer-pill ${expiresLeft <= 0 ? "expired" : ""}`}>
              <Clock size={14} />
              {expiresLeft > 0
                ? `Recovery OTP expires in ${formatOtpTimer(expiresLeft)}`
                : "Recovery OTP expired — resend email"}
            </span>
            {cooldownLeft > 0 && (
              <span className="otp-timer-cooldown">Resend available in {cooldownLeft}s</span>
            )}
          </div>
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

        {step === "request" ? (
          <form onSubmit={handleRequestReset} className="auth-form">
            <div className="auth-field">
              <label htmlFor="forgot-email">Registered Email Address</label>
              <div className="auth-input-wrap">
                <Mail size={16} className="auth-input-icon" />
                <input
                  id="forgot-email"
                  type="email"
                  placeholder="name@organization.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
            </div>
            <button type="submit" className="auth-submit-btn" disabled={submitting}>
              {submitting ? "Sending Recovery Email..." : "Send Recovery OTP & Link"}
            </button>
          </form>
        ) : (
          <form onSubmit={handleResetSubmit} className="auth-form">
            <div className="auth-step-tabs" style={{ marginBottom: "0.75rem" }}>
              <button
                type="button"
                className={`auth-step-tab ${resetMethod === "otp" ? "active" : ""}`}
                onClick={() => {
                  setResetMethod("otp");
                  setError("");
                }}
              >
                Use 6-Digit OTP
              </button>
              <button
                type="button"
                className={`auth-step-tab ${resetMethod === "token" ? "active" : ""}`}
                onClick={() => {
                  setResetMethod("token");
                  setError("");
                }}
              >
                Use Email Token
              </button>
            </div>

            {resetMethod === "otp" ? (
              <>
                <div className="auth-field">
                  <label htmlFor="reset-otp-email">Account Email</label>
                  <div className="auth-input-wrap">
                    <Mail size={16} className="auth-input-icon" />
                    <input
                      id="reset-otp-email"
                      type="email"
                      placeholder="name@organization.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                    />
                  </div>
                </div>
                <div className="auth-field">
                  <label htmlFor="reset-otp-code">6-Digit Recovery OTP</label>
                  <div className="auth-input-wrap">
                    <KeyRound size={16} className="auth-input-icon" />
                    <input
                      id="reset-otp-code"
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
              </>
            ) : (
              <div className="auth-field">
                <label htmlFor="reset-token">Reset Token</label>
                <div className="auth-input-wrap">
                  <KeyRound size={16} className="auth-input-icon" />
                  <input
                    id="reset-token"
                    type="text"
                    placeholder="Paste single-use reset token"
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    required
                  />
                </div>
              </div>
            )}

            <div className="auth-field">
              <label htmlFor="reset-new-pw">New Password</label>
              <div className="auth-input-wrap">
                <Lock size={16} className="auth-input-icon" />
                <input
                  id="reset-new-pw"
                  type="password"
                  placeholder="Min 8 chars, mixed case + digit/symbol"
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  required
                />
              </div>
            </div>
            <div className="auth-field">
              <label htmlFor="reset-confirm-pw">Confirm New Password</label>
              <div className="auth-input-wrap">
                <Lock size={16} className="auth-input-icon" />
                <input
                  id="reset-confirm-pw"
                  type="password"
                  placeholder="Repeat new password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  required
                />
              </div>
            </div>
            <button type="submit" className="auth-submit-btn" disabled={submitting || resending}>
              {submitting ? "Resetting Password..." : "Confirm Password Reset"}
            </button>
            <button
              type="button"
              className="auth-oauth-btn"
              disabled={resending || submitting || cooldownLeft > 0}
              onClick={() => sendRecoveryRequest(true)}
            >
              <Send size={15} />
              <span>
                {resending
                  ? "Sending New Recovery OTP..."
                  : cooldownLeft > 0
                    ? `Resend Recovery OTP (${cooldownLeft}s)`
                    : "Resend Recovery OTP & Link"}
              </span>
            </button>
          </form>
        )}

        <div className="auth-footer">
          <Link to="/login" className="auth-inline-link strong">
            Back to Sign In
          </Link>
        </div>
      </div>
    </div>
  );
}
