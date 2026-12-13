import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, CheckCircle2, KeyRound, Lock, Mail } from "lucide-react";
import { forgotPassword, resetPassword } from "../services/authApi";
import { useAuth } from "../context/AuthContext";

export default function ForgotPasswordPage() {
  const { firebaseConfigured, sendPasswordReset } = useAuth();
  const navigate = useNavigate();
  const [step, setStep] = useState("request"); // "request" | "reset"
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const handleRequestReset = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!email.trim()) {
      setError("Please enter your account email address.");
      return;
    }
    setSubmitting(true);
    try {
      if (firebaseConfigured) {
        const fbRes = await sendPasswordReset(email.trim());
        setMessage(fbRes.message);
        return;
      }
      const res = await forgotPassword(email.trim());
      setMessage(res.message);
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
    }
  };

  const handleResetSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setMessage("");
    if (!token.trim()) {
      setError("Please enter your password reset token.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      const res = await resetPassword({
        token: token.trim(),
        new_password: newPassword,
        confirm_password: confirmPassword,
      });
      setMessage(res.message);
      setTimeout(() => navigate("/login", { replace: true }), 1200);
    } catch (err) {
      setError(err.message || "Reset token invalid or expired.");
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
              Request a single-use cryptographic reset token and configure a new password.
            </p>
          </div>
        </div>

        <div className="auth-step-tabs">
          <button
            type="button"
            className={`auth-step-tab ${step === "request" ? "active" : ""}`}
            onClick={() => setStep("request")}
          >
            1. Request Token
          </button>
          <button
            type="button"
            className={`auth-step-tab ${step === "reset" ? "active" : ""}`}
            onClick={() => setStep("reset")}
          >
            2. Apply Reset Token
          </button>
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
              {submitting ? "Sending Request..." : "Request Reset Instructions"}
            </button>
          </form>
        ) : (
          <form onSubmit={handleResetSubmit} className="auth-form">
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
            <button type="submit" className="auth-submit-btn" disabled={submitting}>
              {submitting ? "Resetting Password..." : "Confirm Password Reset"}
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
