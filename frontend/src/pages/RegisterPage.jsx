import { useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  Mail,
  ShieldPlus,
  User,
  UserPlus,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

function evaluatePasswordStrength(pw) {
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (/[A-Z]/.test(pw)) score += 1;
  if (/[a-z]/.test(pw)) score += 1;
  if (/[0-9]/.test(pw)) score += 1;
  if (/[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]/.test(pw)) score += 1;

  if (!pw) return { score: 0, label: "Enter a password", tone: "muted", pct: 0 };
  if (score <= 2) return { score, label: "Weak — add uppercase, digits & symbols", tone: "danger", pct: 35 };
  if (score === 3) return { score, label: "Fair — almost there", tone: "warning", pct: 60 };
  if (score === 4) return { score, label: "Strong", tone: "good", pct: 82 };
  return { score, label: "Very Strong", tone: "excellent", pct: 100 };
}

export default function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [acceptTerms, setAcceptTerms] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [showConfirm, setShowConfirm] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [successMsg, setSuccessMsg] = useState("");

  const strength = useMemo(() => evaluatePasswordStrength(password), [password]);

  const validate = () => {
    if (fullName.trim().length < 2) return "Full name must be at least 2 characters.";
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) return "Please enter a valid email address.";
    if (password.length < 8) return "Password must be at least 8 characters long.";
    if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9!@#$%^&*]/.test(password)) {
      return "Password must include uppercase, lowercase, and at least one number or symbol.";
    }
    if (password !== confirmPassword) return "Passwords do not match.";
    if (!acceptTerms) return "You must accept the security terms and conditions.";
    return null;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSuccessMsg("");

    const validationError = validate();
    if (validationError) {
      setError(validationError);
      return;
    }

    setSubmitting(true);
    try {
      const regRes = await register({
        full_name: fullName.trim(),
        email: email.trim(),
        password,
        confirm_password: confirmPassword,
        accept_terms: acceptTerms,
      });
      setSuccessMsg(regRes?.message || "Verification email sent. Please check your inbox.");
      setTimeout(() => {
        navigate("/verification-pending", {
          replace: true,
          state: {
            email: email.trim(),
            message: regRes?.message || "Verification email sent.",
            delivery_mode: regRes?.delivery_mode || "smtp",
            expires_in: regRes?.expires_in || 300,
            resend_cooldown_seconds: regRes?.resend_cooldown_seconds ?? 60,
            dev_verification_url: regRes?.dev_verification_url || null,
            dev_otp: regRes?.dev_otp || null,
          },
        });
      }, 700);
    } catch (err) {
      setError(err.message || "Unable to register account.");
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
            <ShieldPlus size={26} />
          </div>
          <div>
            <span className="auth-eyebrow">FraudRing AI • Onboarding</span>
            <h1>Create FraudRing Account</h1>
            <p className="auth-subtitle">
              Accounts are protected with Argon2 password hashing and strict role-based controls.
            </p>
          </div>
        </div>

        {successMsg && (
          <div className="auth-alert auth-alert-success" role="status">
            <CheckCircle2 size={16} />
            <span>{successMsg}</span>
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
            <label htmlFor="reg-name">Full Name</label>
            <div className="auth-input-wrap">
              <User size={16} className="auth-input-icon" />
              <input
                id="reg-name"
                type="text"
                autoComplete="name"
                placeholder="Alex Morgan"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="auth-field">
            <label htmlFor="reg-email">Email Address</label>
            <div className="auth-input-wrap">
              <Mail size={16} className="auth-input-icon" />
              <input
                id="reg-email"
                type="email"
                autoComplete="email"
                placeholder="alex@organization.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="auth-field">
            <label htmlFor="reg-password">Password</label>
            <div className="auth-input-wrap">
              <Lock size={16} className="auth-input-icon" />
              <input
                id="reg-password"
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                placeholder="Min 8 chars, mixed case + digit/symbol"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <button
                type="button"
                className="auth-eye-btn"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
              >
                {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
            <div className="password-strength-meter">
              <div className="strength-track">
                <div
                  className={`strength-fill tone-${strength.tone}`}
                  style={{ width: `${strength.pct}%` }}
                />
              </div>
              <span className={`strength-label tone-${strength.tone}`}>{strength.label}</span>
            </div>
          </div>

          <div className="auth-field">
            <label htmlFor="reg-confirm">Confirm Password</label>
            <div className="auth-input-wrap">
              <Lock size={16} className="auth-input-icon" />
              <input
                id="reg-confirm"
                type={showConfirm ? "text" : "password"}
                autoComplete="new-password"
                placeholder="Repeat password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
              <button
                type="button"
                className="auth-eye-btn"
                onClick={() => setShowConfirm((prev) => !prev)}
                aria-label={showConfirm ? "Hide confirm password" : "Show confirm password"}
              >
                {showConfirm ? <EyeOff size={16} /> : <Eye size={16} />}
              </button>
            </div>
          </div>

          <div className="auth-options-row">
            <label className="auth-checkbox-label">
              <input
                type="checkbox"
                checked={acceptTerms}
                onChange={(e) => setAcceptTerms(e.target.checked)}
              />
              <span>
                I accept the Security Policy &amp; Terms (new signups receive standard USER access)
              </span>
            </label>
          </div>

          <button type="submit" className="auth-submit-btn" disabled={submitting}>
            {submitting ? (
              <>
                <span className="auth-btn-spinner" />
                <span>Provisioning account...</span>
              </>
            ) : (
              <>
                <UserPlus size={16} />
                <span>Create Account</span>
              </>
            )}
          </button>
        </form>

        <div className="auth-footer">
          <span>Already have an account?</span>
          <Link to="/login" className="auth-inline-link strong">
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
}
