import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Lock,
  Shield,
  ShieldAlert,
  User,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import { changePassword, fetchUserDashboard, updateProfile } from "../services/authApi";
import UserProfileMenu from "../components/UserProfileMenu";

export default function UserDashboard() {
  const { user, refreshUserProfile } = useAuth();
  const [dashboard, setDashboard] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  // Profile form state
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileStatus, setProfileStatus] = useState({ type: "", text: "" });

  // Password form state
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [pwSaving, setPwSaving] = useState(false);
  const [pwStatus, setPwStatus] = useState({ type: "", text: "" });

  useEffect(() => {
    if (user?.full_name) {
      setFullName(user.full_name);
    }
  }, [user?.full_name]);

  useEffect(() => {
    let active = true;
    async function load() {
      try {
        setLoading(true);
        const data = await fetchUserDashboard();
        if (active) setDashboard(data);
      } catch (err) {
        if (active) setError(err.message || "Unable to load personal dashboard");
      } finally {
        if (active) setLoading(false);
      }
    }
    load();
    return () => {
      active = false;
    };
  }, []);

  const handleProfileUpdate = async (e) => {
    e.preventDefault();
    setProfileStatus({ type: "", text: "" });
    if (fullName.trim().length < 2) {
      setProfileStatus({ type: "error", text: "Name must be at least 2 characters." });
      return;
    }
    setProfileSaving(true);
    try {
      await updateProfile(fullName.trim());
      await refreshUserProfile();
      setProfileStatus({ type: "success", text: "Profile updated successfully." });
    } catch (err) {
      setProfileStatus({ type: "error", text: err.message });
    } finally {
      setProfileSaving(false);
    }
  };

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setPwStatus({ type: "", text: "" });
    if (newPassword !== confirmPassword) {
      setPwStatus({ type: "error", text: "New passwords do not match." });
      return;
    }
    setPwSaving(true);
    try {
      const res = await changePassword({
        current_password: currentPassword,
        new_password: newPassword,
        confirm_password: confirmPassword,
      });
      setPwStatus({ type: "success", text: res.message });
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
    } catch (err) {
      setPwStatus({ type: "error", text: err.message });
    } finally {
      setPwSaving(false);
    }
  };

  return (
    <div className="app-container">
      <header className="top-header">
        <div className="brand-block">
          <div className="brand-logo">
            <ShieldAlert size={24} className="text-accent" />
          </div>
          <div>
            <div className="brand-title-row">
              <h1>FraudRing AI</h1>
              <span className="version-badge">Personal Security Portal</span>
            </div>
            <p className="brand-subtitle">
              Account activity overview, permitted transaction telemetry, and security controls.
            </p>
          </div>
        </div>

        <div className="header-actions">
          {(user?.role === "ADMIN" || user?.role === "INVESTIGATOR") && (
            <Link to={user.role === "ADMIN" ? "/admin" : "/investigator"} className="btn-primary">
              <Shield size={15} /> Open Investigation Workbench
            </Link>
          )}
          <UserProfileMenu />
        </div>
      </header>

      <main className="role-dashboard-main">
        {error && (
          <div className="auth-alert auth-alert-error">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        <section className="metrics-grid">
          <div className="metric-card">
            <div className="metric-label">Account Status</div>
            <div className="metric-value">
              {dashboard?.activity_summary?.account_status || (user?.is_active ? "ACTIVE" : "INACTIVE")}
            </div>
            <div className="metric-sub">Verified Role: {user?.role}</div>
          </div>

          <div className="metric-card">
            <div className="metric-label">Permitted Records</div>
            <div className="metric-value">
              {loading ? "..." : dashboard?.activity_summary?.total_permitted_records ?? 0}
            </div>
            <div className="metric-sub">Scoped standard telemetry</div>
          </div>

          <div className="metric-card">
            <div className="metric-label">Last Login</div>
            <div className="metric-value small-val">
              {user?.last_login ? new Date(user.last_login).toLocaleString() : "Active Session"}
            </div>
            <div className="metric-sub">Argon2 + JWT HS256</div>
          </div>
        </section>

        <div className="user-dashboard-grid">
          <section className="panel-card glass-panel">
            <div className="panel-card-header">
              <h2>
                <User size={18} /> Profile Information
              </h2>
              <span className={`role-badge role-${user?.role?.toLowerCase()}`}>{user?.role}</span>
            </div>

            {profileStatus.text && (
              <div className={`auth-alert auth-alert-${profileStatus.type}`}>
                {profileStatus.type === "success" ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
                <span>{profileStatus.text}</span>
              </div>
            )}

            <form onSubmit={handleProfileUpdate} className="auth-form">
              <div className="auth-field">
                <label htmlFor="profile-email">Email Address</label>
                <input
                  id="profile-email"
                  type="email"
                  value={user?.email || ""}
                  disabled
                  className="auth-input-disabled"
                />
              </div>
              <div className="auth-field">
                <label htmlFor="profile-name">Full Name</label>
                <input
                  id="profile-name"
                  type="text"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="auth-plain-input"
                  required
                />
              </div>
              <button type="submit" className="auth-submit-btn" disabled={profileSaving}>
                {profileSaving ? "Saving..." : "Update Profile"}
              </button>
            </form>
          </section>

          <section className="panel-card glass-panel">
            <div className="panel-card-header">
              <h2>
                <KeyRound size={18} /> Update Password
              </h2>
              <span className="muted-tag">Rotates Refresh Sessions</span>
            </div>

            {pwStatus.text && (
              <div className={`auth-alert auth-alert-${pwStatus.type}`}>
                {pwStatus.type === "success" ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
                <span>{pwStatus.text}</span>
              </div>
            )}

            <form onSubmit={handlePasswordChange} className="auth-form">
              <div className="auth-field">
                <label htmlFor="curr-pw">Current Password</label>
                <div className="auth-input-wrap">
                  <Lock size={15} className="auth-input-icon" />
                  <input
                    id="curr-pw"
                    type="password"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div className="auth-field">
                <label htmlFor="new-pw">New Password</label>
                <div className="auth-input-wrap">
                  <Lock size={15} className="auth-input-icon" />
                  <input
                    id="new-pw"
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Min 8 chars, mixed case + digit/symbol"
                    required
                  />
                </div>
              </div>
              <div className="auth-field">
                <label htmlFor="conf-pw">Confirm New Password</label>
                <div className="auth-input-wrap">
                  <Lock size={15} className="auth-input-icon" />
                  <input
                    id="conf-pw"
                    type="password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                  />
                </div>
              </div>
              <button type="submit" className="auth-submit-btn" disabled={pwSaving}>
                {pwSaving ? "Updating..." : "Change Password"}
              </button>
            </form>
          </section>
        </div>

        <section className="panel-card glass-panel">
          <div className="panel-card-header">
            <h2>
              <Activity size={18} /> Permitted Recent Activity
            </h2>
            <span className="muted-tag">Scoped View (No Investigator PII Exposed)</span>
          </div>
          <div className="admin-table-wrap">
            <table className="admin-table">
              <thead>
                <tr>
                  <th>Transaction ID</th>
                  <th>Amount (USD)</th>
                  <th>Timestamp</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {(dashboard?.recent_activity || []).map((tx) => (
                  <tr key={tx.transaction_id}>
                    <td>
                      <code>{tx.transaction_id}</code>
                    </td>
                    <td>${Number(tx.amount).toLocaleString(undefined, { minimumFractionDigits: 2 })}</td>
                    <td>{new Date(tx.timestamp).toLocaleString()}</td>
                    <td>
                      <span className="status-pill status-active">{tx.status}</span>
                    </td>
                  </tr>
                ))}
                {!loading && (!dashboard?.recent_activity || dashboard.recent_activity.length === 0) && (
                  <tr>
                    <td colSpan={4} className="empty-cell">
                      No recent activity records available.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}
