import React, { useEffect, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { AlertCircle, CheckCircle2, MailCheck, RefreshCw } from "lucide-react";
import { verifyEmailToken } from "../services/authApi";

export default function VerifyEmailPage() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const token = searchParams.get("token") || "";
  const [status, setStatus] = useState(token ? "verifying" : "error"); // "verifying" | "success" | "already_verified" | "expired" | "error"
  const [message, setMessage] = useState(
    token ? "Validating your verification link..." : "Invalid verification token."
  );
  const calledRef = useRef(false);

  useEffect(() => {
    if (!token || calledRef.current) return;
    calledRef.current = true;

    async function runVerification() {
      try {
        const res = await verifyEmailToken(token);
        setStatus("success");
        setMessage((res.message || "Email verified successfully.") + " Redirecting to login...");
        setTimeout(() => {
          navigate("/login", {
            replace: true,
            state: { verifiedSuccess: true, registeredEmail: res.user?.email || "" },
          });
        }, 1400);
      } catch (err) {
        const errMsg = err.message || "Invalid verification token.";
        const lower = errMsg.toLowerCase();
        if (lower.includes("already verified")) {
          setStatus("already_verified");
        } else if (lower.includes("expired")) {
          setStatus("expired");
        } else {
          setStatus("error");
        }
        setMessage(errMsg);
      }
    }

    runVerification();
  }, [token, navigate]);

  return (
    <div className="auth-shell">
      <div className="auth-grid-bg" />
      <div className="auth-card glass-panel">
        <div className="auth-brand-header">
          <div className={`auth-shield-badge ${status === "error" || status === "expired" ? "danger" : ""}`}>
            {status === "verifying" ? (
              <RefreshCw size={26} className="spin" />
            ) : (
              <MailCheck size={26} />
            )}
          </div>
          <div>
            <span className="auth-eyebrow">FraudRing AI • Email Verification</span>
            <h1>
              {status === "verifying" && "Verifying Your Email..."}
              {status === "success" && "Email Verified"}
              {status === "already_verified" && "Already Verified"}
              {status === "expired" && "Verification Link Expired"}
              {status === "error" && "Verification Failed"}
            </h1>
            <p className="auth-subtitle">
              Single-use cryptographic verification confirms account ownership before login access.
            </p>
          </div>
        </div>

        {(status === "success" || status === "already_verified") && (
          <div className="auth-alert auth-alert-success" role="status">
            <CheckCircle2 size={16} />
            <span>{message}</span>
          </div>
        )}

        {(status === "error" || status === "expired") && (
          <div className="auth-alert auth-alert-error" role="alert">
            <AlertCircle size={16} />
            <span>{message}</span>
          </div>
        )}

        <div className="denied-actions">
          {(status === "success" || status === "already_verified") && (
            <Link
              to="/login"
              state={{ verifiedSuccess: true }}
              className="auth-submit-btn"
            >
              Continue to Sign In
            </Link>
          )}

          {(status === "expired" || status === "error") && (
            <Link to="/resend-verification" className="auth-submit-btn">
              Resend Verification Email
            </Link>
          )}

          <div className="auth-footer">
            <Link to="/login" className="auth-inline-link strong">
              Back to Sign In
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
