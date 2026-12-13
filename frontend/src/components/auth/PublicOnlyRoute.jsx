import React from "react";
import { Navigate } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";

export default function PublicOnlyRoute({ children }) {
  const { user, isAuthenticated, loading } = useAuth();

  if (loading) {
    return (
      <div className="auth-shell">
        <div className="auth-loading-card">
          <div className="auth-spinner" />
          <p>Checking authentication status...</p>
        </div>
      </div>
    );
  }

  if (isAuthenticated && user) {
    if (!user.is_verified) {
      return <Navigate to="/verification-pending" state={{ email: user.email }} replace />;
    }
    return <Navigate to="/dashboard" replace />;
  }

  return children;
}
