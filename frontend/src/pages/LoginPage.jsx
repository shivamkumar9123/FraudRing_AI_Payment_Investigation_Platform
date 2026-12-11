import React, { useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  AlertCircle,
  CheckCircle2,
  Eye,
  EyeOff,
  Lock,
  LogIn,
  Mail,
  ShieldCheck,
} from "lucide-react";
import { getHomeRouteForRole, useAuth } from "../context/AuthContext";

export default function LoginPage() {
  const {
    login,
    loginWithGoogle,
    isAuthenticated,
    user,
    providers,
    firebaseConfigured,
    sessionExpired,
    dismissSessionExpired,
  } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState(location.state?.registeredEmail || "");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");
  const [successMsg, setSuccessMsg] = useState(
    location.state?.registeredSuccess
      ? "Account created successfully. Please sign in with your credentials."
      : ""
  );

  useEffect(() => {
    if (isAuthenticated && user) {
      const target = getHomeRouteForRole(user.role);
      navigate(target, { replace: true });
    }
  }, [isAuthenticated, user, navigate]);

  const validateForm = () => {
    const trimmedEmail = email.trim();
    if (!trimmedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmedEmail)) {
      return "Please enter a valid email address.";
    }
    if (!password) {
      return "Please enter your password.";
    }
    return null;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    setSuccessMsg("");
    dismissSessionExpired();

    const validationError = validateForm();
    if (validationError) {
      setError(validationError);
      return;
    }

    setSubmitting(true);
    try {
      const loggedInUser = await login({
        email: email.trim(),
        password,
        remember_me: rememberMe,
      });
      setSuccessMsg(`Welcome back, ${loggedInUser.full_name}. Redirecting...`);
      const homeRoute = getHomeRouteForRole(loggedInUser.role);
      const fromPath = location.state?.from?.pathname;
      const safeTarget =
        fromPath && fromPath !== "/login" && fromPath !== "/register"
          ? fromPath
          : homeRoute;
      navigate(loggedInUser.role === "USER" ? homeRoute : safeTarget, { replace: true });
    } catch (err) {
      setError(err.message || "Authentication failed. Please check your credentials.");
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
            <h1>Sign in to Investigation Portal</h1>
            <p className="auth-subtitle">
              Role-verified access to payment network intelligence &amp; SHAP explainability.
            </p>
          </div>
        </div>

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

        {error && (
          <div className="auth-alert auth-alert-error" role="alert">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="auth-form" noValidate>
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

        {(firebaseConfigured || providers?.google_oauth_enabled) && (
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
                  navigate(getHomeRouteForRole(loggedInUser.role), { replace: true });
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
