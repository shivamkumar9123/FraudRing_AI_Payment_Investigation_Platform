import { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  LogIn,
  Mail,
  Send,
  ShieldCheck,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

function formatOtpTimer(totalSeconds) {
  const safe = Math.max(0, totalSeconds);
  const mins = Math.floor(safe / 60);
  const secs = safe % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

export default function LoginPage() {
  const {
    login,
    loginWithGoogle,
    requestOtpLogin,
    resendOtpLogin,
    completeOtpLogin,
    isAuthenticated,
    user,
    providers,
    firebaseConfigured,
    sessionExpired,
    dismissSessionExpired,
  } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [loginMode, setLoginMode] = useState("password"); // "password" | "otp"
  const [email, setEmail] = useState(location.state?.registeredEmail || "");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [successMsg, setSuccessMsg] = useState(
    location.state?.verifiedSuccess
      ? "Email verified successfully. You can now sign in."
      : location.state?.registeredSuccess
        ? "Account created successfully. Please sign in with your credentials."
        : ""
  );

  // OTP challenge state (used for both 2FA on password login & passwordless Email OTP login)
  const [otpChallenge, setOtpChallenge] = useState(null); // { challenge_token, purpose, expires_in, resend_cooldown_seconds }
  const [otpCode, setOtpCode] = useState("");
  const [otpExpiresLeft, setOtpExpiresLeft] = useState(0);
  const [otpCooldownLeft, setOtpCooldownLeft] = useState(0);
  const [resendingOtp, setResendingOtp] = useState(false);

  useEffect(() => {
    if (!otpChallenge || (otpExpiresLeft <= 0 && otpCooldownLeft <= 0)) return undefined;
    const timer = setInterval(() => {
      setOtpExpiresLeft((prev) => (prev > 0 ? prev - 1 : 0));
      setOtpCooldownLeft((prev) => (prev > 0 ? prev - 1 : 0));
    }, 1000);
    return () => clearInterval(timer);
  }, [otpChallenge, otpExpiresLeft, otpCooldownLeft]);

  useEffect(() => {
    if (isAuthenticated && user) {
      if (!user.is_verified) {
        navigate("/verification-pending", { replace: true, state: { email: user.email } });
      } else {
        navigate("/dashboard", { replace: true });
      }
    }
  }, [isAuthenticated, user, navigate]);

  const validateEmail = () => {
    const trimmedEmail = email.trim();
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      return "Please enter a valid email address.";
    }
    return null;
  };

  const handlePasswordSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSuccessMsg("");
    dismissSessionExpired();

    const emailErr = validateEmail();
    if (emailErr) {
      setError(emailErr);
      return;
    }
    if (!password) {
      setError("Please enter your password.");
      return;
    }

    setSubmitting(true);
    try {
      const result = await login({
        email: email.trim(),
        password,
        remember_me: rememberMe,
      });
      if (result?.otp_required) {
        setOtpChallenge(result);
        setOtpCode("");
        setOtpExpiresLeft(Number.isFinite(result.expires_in) ? result.expires_in : 300);
        setOtpCooldownLeft(
          Number.isFinite(result.resend_cooldown_seconds) ? result.resend_cooldown_seconds : 60
        );
        setSuccessMsg(result.message || "Enter the 6-digit OTP sent to your email.");
        return;
      }
      setSuccessMsg(`Welcome back, ${result.user.full_name}. Opening FraudRing AI Home...`);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setError(err.message || "Authentication failed. Please check your credentials.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleRequestEmailOtp = async (e) => {
    e.preventDefault();
    setError("");
    setSuccessMsg("");
    dismissSessionExpired();

    const emailErr = validateEmail();
    if (emailErr) {
      setError(emailErr);
      return;
    }

    setSubmitting(true);
    try {
      const challenge = await requestOtpLogin({
        email: email.trim(),
        remember_me: rememberMe,
      });
      setOtpChallenge(challenge);
      setOtpCode("");
      setOtpExpiresLeft(Number.isFinite(challenge.expires_in) ? challenge.expires_in : 300);
      setOtpCooldownLeft(
        Number.isFinite(challenge.resend_cooldown_seconds) ? challenge.resend_cooldown_seconds : 60
      );
      setSuccessMsg(challenge.message || "6-digit OTP sent to your email.");
    } catch (err) {
      setError(err.message || "Unable to request login OTP.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendOtp = async () => {
    if (!otpChallenge?.challenge_token || resendingOtp || submitting || otpCooldownLeft > 0) return;
    setError("");
    setSuccessMsg("");
    setResendingOtp(true);
    try {
      const refreshed = await resendOtpLogin({ challenge_token: otpChallenge.challenge_token });
      setOtpChallenge(refreshed);
      setOtpCode("");
      setOtpExpiresLeft(Number.isFinite(refreshed.expires_in) ? refreshed.expires_in : 300);
      setOtpCooldownLeft(
        Number.isFinite(refreshed.resend_cooldown_seconds) ? refreshed.resend_cooldown_seconds : 60
      );
      setSuccessMsg(refreshed.message || "A new 6-digit OTP has been sent to your email.");
    } catch (err) {
      setError(err.message || "Unable to resend OTP.");
    } finally {
      setResendingOtp(false);
    }
  };

  const handleVerifyOtpSubmit = async (e) => {
    e.preventDefault();
    if (submitting || resendingOtp) return;
    setError("");
    setSuccessMsg("");
    if (otpExpiresLeft <= 0) {
      setError("This OTP code has expired. Please click Resend OTP.");
      return;
    }
    const cleanOtp = otpCode.trim();
    if (!/^\d{6}$/.test(cleanOtp)) {
      setError("Please enter the 6-digit OTP code.");
      return;
    }

    setSubmitting(true);
    try {
      const loggedInUser = await completeOtpLogin({
        challenge_token: otpChallenge.challenge_token,
        otp_code: cleanOtp,
        remember_me: rememberMe,
      });
      setSuccessMsg(`Welcome back, ${loggedInUser.full_name}. Opening FraudRing AI Home...`);
      navigate("/dashboard", { replace: true });
    } catch (err) {
      setError(err.message || "Invalid or expired OTP code.");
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
            <ShieldCheck size={26} />
          </div>
          <div>
            <span className="auth-eyebrow">FraudRing AI • Security Gateway</span>
            <h1>
              {otpChallenge ? "Verify One-Time Password" : "Sign in to Investigation Portal"}
            </h1>
            <p className="auth-subtitle">
              {otpChallenge
                ? `Enter the 6-digit security code issued for ${email.trim()}.`
                : "Role-verified access to payment network intelligence & SHAP explainability."}
            </p>
          </div>
        </div>

        {!otpChallenge && (
          <div className="auth-step-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={loginMode === "password"}
              className={`auth-step-tab ${loginMode === "password" ? "active" : ""}`}
              onClick={() => {
                setLoginMode("password");
                setError("");
              }}
            >
              Password Sign-In
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={loginMode === "otp"}
              className={`auth-step-tab ${loginMode === "otp" ? "active" : ""}`}
              onClick={() => {
                setLoginMode("otp");
                setError("");
              }}
            >
              Email OTP Sign-In
            </button>
          </div>
        )}

        {sessionExpired && (
          <div className="auth-alert auth-alert-warning" role="alert">
            <AlertCircle size={16} />
            <span>Your session expired due to inactivity or token rotation. Please sign in again.</span>
          </div>
        )}

        {successMsg && (
          <div className="auth-alert auth-alert-success" role="status">
            <CheckCircle2 size={16} />
            <span>{successMsg}</span>
          </div>
        )}

        {otpChallenge && (
          <div className="otp-timer-bar" role="status" aria-live="polite">
            <span className={`otp-timer-pill ${otpExpiresLeft <= 0 ? "expired" : ""}`}>
              <Clock size={14} />
              {otpExpiresLeft > 0
                ? `OTP expires in ${formatOtpTimer(otpExpiresLeft)}`
                : "OTP expired — request a new code"}
            </span>
            {otpCooldownLeft > 0 && (
              <span className="otp-timer-cooldown">Resend available in {otpCooldownLeft}s</span>
            )}
          </div>
        )}

        {otpChallenge?.delivery_mode === "dev_outbox" && otpChallenge?.dev_otp && (
          <div className="auth-alert auth-alert-warning" role="region" aria-label="Local Dev Login OTP">
            <KeyRound size={16} />
            <span>
              Local Dev OTP (SMTP unconfigured):{" "}
              <strong className="otp-dev-code">{otpChallenge.dev_otp}</strong>
            </span>
          </div>
        )}

        {!otpChallenge && !error && loginMode === "otp" && providers?.smtp_configured === false && (
          <div className="auth-alert auth-alert-warning" role="status">
            <AlertCircle size={16} />
            <span>
              SMTP email is unconfigured in local dev; OTP requests will use local dev preview when enabled, or Password Sign-In / Google Sign-In work directly.
            </span>
          </div>
        )}

        {error && (
          <div className="auth-alert auth-alert-error" role="alert">
            <AlertCircle size={16} />
            <div>
              <span>{error}</span>
              {error.toLowerCase().includes("verify") && !error.toLowerCase().includes("no account is registered") && !otpChallenge && (
                <div style={{ marginTop: "0.4rem" }}>
                  <Link
                    to="/resend-verification"
                    state={{ email: email.trim() }}
                    className="auth-inline-link strong"
                  >
                    Resend verification email &rarr;
                  </Link>
                </div>
              )}
              {error.toLowerCase().includes("no account is registered") && !otpChallenge && (
                <div style={{ marginTop: "0.4rem" }}>
                  <Link to="/register" className="auth-inline-link strong">
                    Create an account &rarr;
                  </Link>
                </div>
              )}
            </div>
          </div>
        )}

        {otpChallenge ? (
          <form onSubmit={handleVerifyOtpSubmit} className="auth-form" noValidate>
            <div className="auth-field">
              <label htmlFor="login-otp-code">6-Digit OTP Code</label>
              <div className="auth-input-wrap">
                <KeyRound size={16} className="auth-input-icon" />
                <input
                  id="login-otp-code"
                  type="text"
                  inputMode="numeric"
                  maxLength={6}
                  autoFocus
                  placeholder="Enter 6-digit security code"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  required
                />
              </div>
            </div>

            <button
              type="submit"
              className="auth-submit-btn"
              disabled={submitting || resendingOtp || otpExpiresLeft <= 0}
            >
              {submitting ? (
                <>
                  <span className="auth-btn-spinner" />
                  <span>Verifying OTP...</span>
                </>
              ) : (
                <>
                  <ShieldCheck size={16} />
                  <span>Verify OTP &amp; Sign In</span>
                </>
              )}
            </button>

            <button
              type="button"
              className="auth-oauth-btn"
              disabled={resendingOtp || submitting || otpCooldownLeft > 0}
              onClick={handleResendOtp}
            >
              <Send size={15} />
              <span>
                {resendingOtp
                  ? "Sending New OTP..."
                  : otpCooldownLeft > 0
                    ? `Resend OTP (${otpCooldownLeft}s)`
                    : "Resend 6-Digit OTP"}
              </span>
            </button>

            <button
              type="button"
              className="auth-oauth-btn"
              disabled={submitting || resendingOtp}
              onClick={() => {
                setOtpChallenge(null);
                setOtpCode("");
                setOtpExpiresLeft(0);
                setOtpCooldownLeft(0);
                setError("");
                setSuccessMsg("");
              }}
            >
              <ArrowLeft size={15} />
              <span>Back to Sign-In Options</span>
            </button>
          </form>
        ) : loginMode === "password" ? (
          <form onSubmit={handlePasswordSubmit} className="auth-form" noValidate>
            <div className="auth-field">
              <label htmlFor="login-email">Email Address</label>
              <div className="auth-input-wrap">
                <Mail size={16} className="auth-input-icon" />
                <input
                  id="login-email"
                  type="email"
                  autoComplete="email"
                  placeholder="investigator@company.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="auth-field">
              <div className="auth-field-row">
                <label htmlFor="login-password">Password</label>
                <Link to="/forgot-password" className="auth-inline-link">
                  Forgot password?
                </Link>
              </div>
              <div className="auth-input-wrap">
                <Lock size={16} className="auth-input-icon" />
                <input
                  id="login-password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  placeholder="Enter your password"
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
            </div>

            <div className="auth-options-row">
              <label className="auth-checkbox-label">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                />
                <span>Remember me for 14 days</span>
              </label>
            </div>

            <button type="submit" className="auth-submit-btn" disabled={submitting}>
              {submitting ? (
                <>
                  <span className="auth-btn-spinner" />
                  <span>Verifying credentials...</span>
                </>
              ) : (
                <>
                  <LogIn size={16} />
                  <span>Sign In</span>
                </>
              )}
            </button>
          </form>
        ) : (
          <form onSubmit={handleRequestEmailOtp} className="auth-form" noValidate>
            <div className="auth-field">
              <label htmlFor="otp-login-email">Verified Email Address</label>
              <div className="auth-input-wrap">
                <Mail size={16} className="auth-input-icon" />
                <input
                  id="otp-login-email"
                  type="email"
                  autoComplete="email"
                  placeholder="investigator@company.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="auth-options-row">
              <label className="auth-checkbox-label">
                <input
                  type="checkbox"
                  checked={rememberMe}
                  onChange={(e) => setRememberMe(e.target.checked)}
                />
                <span>Remember me for 14 days</span>
              </label>
            </div>

            <button type="submit" className="auth-submit-btn" disabled={submitting}>
              {submitting ? (
                <>
                  <span className="auth-btn-spinner" />
                  <span>Sending 6-Digit OTP...</span>
                </>
              ) : (
                <>
                  <KeyRound size={16} />
                  <span>Send Login OTP</span>
                </>
              )}
            </button>
          </form>
        )}

        {!otpChallenge && (firebaseConfigured || providers?.google_oauth_enabled) && (
          <div className="auth-oauth-section">
            <div className="auth-divider">
              <span>OR CONTINUE WITH</span>
            </div>
            <button
              type="button"
              className="auth-oauth-btn"
              disabled={submitting}
              onClick={async () => {
                setError("");
                setSuccessMsg("");
                if (!firebaseConfigured) {
                  setError("Firebase Web SDK config (VITE_FIREBASE_*) is not set yet in .env.");
                  return;
                }
                setSubmitting(true);
                try {
                  const loggedInUser = await loginWithGoogle(rememberMe);
                  setSuccessMsg(`Signed in via Google as ${loggedInUser.full_name}.`);
                  navigate("/dashboard", { replace: true });
                } catch (err) {
                  setError(err.message || "Google sign-in failed.");
                } finally {
                  setSubmitting(false);
                }
              }}
            >
              <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
                <path fill="#4285F4" d="M23.745 12.27c0-.7-.06-1.4-.19-2.07H12v4.51h6.6c-.29 1.52-1.14 2.82-2.4 3.68v3.05h3.88c2.27-2.09 3.665-5.17 3.665-9.17Z" />
                <path fill="#34A853" d="M12 24c3.3 0 6.08-1.09 8.1-2.96l-3.88-3.05c-1.08.72-2.45 1.16-4.22 1.16-3.24 0-5.99-2.19-6.97-5.13H1.03v3.14C3.04 21.14 7.21 24 12 24Z" />
                <path fill="#FBBC05" d="M5.03 14.02c-.25-.74-.39-1.54-.39-2.36 0-.82.14-1.62.39-2.36V6.16H1.03A11.98 11.98 0 0 0 0 11.66c0 1.94.46 3.77 1.03 5.5l4-3.14Z" />
                <path fill="#EA4335" d="M12 4.75c1.8 0 3.41.62 4.68 1.84l3.5-3.5C18.07 1.19 15.3 0 12 0 7.21 0 3.04 2.86 1.03 7.16l4 3.14C6.01 6.94 8.76 4.75 12 4.75Z" />
              </svg>
              <span>Continue with Google</span>
            </button>
          </div>
        )}

        <div className="auth-footer">
          <span>New to FraudRing AI?</span>
          <Link to="/register" className="auth-inline-link strong">
            Create an account
          </Link>
        </div>
      </div>
    </div>
  );
}
