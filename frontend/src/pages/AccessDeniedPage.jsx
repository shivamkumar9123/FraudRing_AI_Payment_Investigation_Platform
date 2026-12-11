import React from "react";
import { Link } from "react-router-dom";
import { ShieldAlert, ArrowLeft } from "lucide-react";
import { getHomeRouteForRole, useAuth } from "../context/AuthContext";

export default function AccessDeniedPage({ requiredRoles = [] }) {
  const { user, logout } = useAuth();
  const homePath = user ? getHomeRouteForRole(user.role) : "/login";

  return (
    <div className="auth-shell">
      <div className="auth-grid-bg" />
      <div className="auth-card glass-panel access-denied-card">
        <div className="auth-shield-badge danger">
          <ShieldAlert size={28} />
        </div>
        <span className="auth-eyebrow">HTTP 403 • Authorization Enforced</span>
        <h1>Access Denied</h1>
        <p className="auth-subtitle">
          Your current clearance role (<strong>{user?.role || "GUEST"}</strong>) does not have
          permission to access this workspace.
        </p>
        {requiredRoles.length > 0 && (
          <div className="denied-meta">
            Required Role: <code>{requiredRoles.join(" or ")}</code>
          </div>
        )}
        <div className="denied-actions">
          <Link to={homePath} className="auth-submit-btn">
            <ArrowLeft size={16} />
            <span>Return to My Dashboard</span>
          </Link>
          {user && (
            <button type="button" className="btn-secondary" onClick={logout}>
              Sign Out
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
