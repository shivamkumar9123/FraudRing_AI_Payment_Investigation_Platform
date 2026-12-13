import React from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";
import AccessDeniedPage from "../../pages/AccessDeniedPage";

export default function RoleProtectedRoute({ allowedRoles = [], children }) {
  const { user, isAuthenticated, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="auth-shell">
        <div className="auth-loading-card">
          <div className="auth-spinner" />
          <p>Checking authorization clearance...</p>
        </div>
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  if (user && !user.is_verified) {
    return <Navigate to="/verification-pending" state={{ email: user.email }} replace />;
  }

  if (allowedRoles.length > 0 && !allowedRoles.includes(user?.role)) {
    return <AccessDeniedPage requiredRoles={allowedRoles} />;
  }

  return children;
}
