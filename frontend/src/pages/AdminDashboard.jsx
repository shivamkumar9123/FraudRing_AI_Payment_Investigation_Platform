import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
  Users,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";
import {
  adminDeleteUser,
  adminGetAnalytics,
  adminListUsers,
  adminUpdateUserRole,
  adminUpdateUserStatus,
} from "../services/authApi";
import UserProfileMenu from "../components/UserProfileMenu";

export default function AdminDashboard({ FraudWorkspaceComponent }) {
  const { user: currentAdmin } = useAuth();
  const [adminTab, setAdminTab] = useState("users"); // "users" | "analytics" | "workspace"
  const [users, setUsers] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [banner, setBanner] = useState("");

  const loadAdminData = useCallback(async () => {
    try {
      setLoading(true);
      setError("");
      const [usersRes, analyticsRes] = await Promise.all([
        adminListUsers(),
        adminGetAnalytics(),
      ]);
      setUsers(usersRes.users || []);
      setAnalytics(analyticsRes);
    } catch (err) {
      setError(err.message || "Failed to load admin controls.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (adminTab !== "workspace") {
      loadAdminData();
    }
  }, [adminTab, loadAdminData]);

  const handleRoleChange = async (userId, nextRole) => {
    setError("");
    setBanner("");
    try {
      const updated = await adminUpdateUserRole(userId, nextRole);
      setUsers((prev) => prev.map((u) => (u.id === userId ? updated : u)));
      setBanner(`Updated ${updated.email} role to ${updated.role}.`);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleStatusToggle = async (targetUser) => {
    setError("");
    setBanner("");
    try {
      const updated = await adminUpdateUserStatus(targetUser.id, !targetUser.is_active);
      setUsers((prev) => prev.map((u) => (u.id === targetUser.id ? updated : u)));
      setBanner(`${updated.email} is now ${updated.is_active ? "Active" : "Suspended"}.`);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleDeleteUser = async (targetUser) => {
    if (!window.confirm(`Permanently delete user ${targetUser.email}?`)) return;
    setError("");
    setBanner("");
    try {
      await adminDeleteUser(targetUser.id);
      setUsers((prev) => prev.filter((u) => u.id !== targetUser.id));
      setBanner(`Deleted user ${targetUser.email}.`);
    } catch (err) {
      setError(err.message);
    }
  };

  if (adminTab === "workspace" && FraudWorkspaceComponent) {
    return (
      <div>
        <div className="admin-subnav-bar">
          <div className="admin-subnav-inner">
            <span className="admin-mode-pill">
              <Shield size={14} /> ADMIN ELEVATED SESSION
            </span>
            <div className="admin-subnav-tabs">
              <button type="button" onClick={() => setAdminTab("users")}>
                User &amp; Role Management
              </button>
              <button type="button" onClick={() => setAdminTab("analytics")}>
                System Analytics &amp; Audit Logs
              </button>
              <button type="button" className="active" onClick={() => setAdminTab("workspace")}>
                FraudRing Investigation Suite
              </button>
            </div>
          </div>
        </div>
        <FraudWorkspaceComponent />
      </div>
    );
  }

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
              <span className="version-badge">Admin Control Center</span>
            </div>
            <p className="brand-subtitle">
              Role-Based Access Governance, User Directory, Security Audit Logs &amp; Full Fraud Suite
            </p>
          </div>
        </div>

        <div className="header-actions">
          <button type="button" className="btn-secondary" onClick={loadAdminData} disabled={loading}>
            <RefreshCw size={15} className={loading ? "spin" : ""} /> Refresh
          </button>
          <UserProfileMenu />
        </div>
      </header>

      <nav className="nav-tabs">
        <button
          type="button"
          className={`tab-btn ${adminTab === "users" ? "active" : ""}`}
          onClick={() => setAdminTab("users")}
        >
          <Users size={16} /> Registered Users &amp; RBAC ({users.length})
        </button>
        <button
          type="button"
          className={`tab-btn ${adminTab === "analytics" ? "active" : ""}`}
          onClick={() => setAdminTab("analytics")}
        >
          <Activity size={16} /> System Analytics &amp; Audit Logs
        </button>
        <button
          type="button"
          className={`tab-btn ${adminTab === "workspace" ? "active" : ""}`}
          onClick={() => setAdminTab("workspace")}
        >
          <Shield size={16} /> Full FraudRing Investigation Suite
        </button>
      </nav>

      <main className="role-dashboard-main">
        {banner && (
          <div className="auth-alert auth-alert-success">
            <CheckCircle2 size={16} />
            <span>{banner}</span>
          </div>
        )}
        {error && (
          <div className="auth-alert auth-alert-error">
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}

        <section className="metrics-grid">
          <div className="metric-card">
            <div className="metric-label">Registered Accounts</div>
            <div className="metric-value">{analytics?.user_metrics?.total_users ?? users.length}</div>
            <div className="metric-sub">
              {analytics?.user_metrics?.active_users ?? 0} active accounts
            </div>
          </div>
          <div className="metric-card">
            <div className="metric-label">Role Breakdown</div>
            <div className="metric-value small-val">
              A:{analytics?.user_metrics?.role_distribution?.ADMIN ?? 0} / I:
              {analytics?.user_metrics?.role_distribution?.INVESTIGATOR ?? 0} / U:
              {analytics?.user_metrics?.role_distribution?.USER ?? 0}
            </div>
            <div className="metric-sub">Admin / Investigator / User</div>
          </div>
          <div className="metric-card">
            <div className="metric-label">Flagged Fraud Groups</div>
            <div className="metric-value">
              {analytics?.network_summary?.suspicious_groups_count ?? 0}
            </div>
            <div className="metric-sub">
              {analytics?.network_summary?.total_transactions ?? 0} transactions analyzed
            </div>
          </div>
        </section>

        {adminTab === "users" && (
          <section className="panel-card glass-panel">
            <div className="panel-card-header">
              <h2>
                <Users size={18} /> User &amp; Role Governance
              </h2>
              <span className="muted-tag">Server-side RBAC Enforcement</span>
            </div>

            <div className="admin-table-wrap">
              <table className="admin-table">
                <thead>
                  <tr>
                    <th>Full Name</th>
                    <th>Email</th>
                    <th>Role Assignment</th>
                    <th>Status</th>
                    <th>Last Login</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => {
                    const isSelf = u.id === currentAdmin?.id;
                    return (
                      <tr key={u.id}>
                        <td>
                          <strong>{u.full_name}</strong>
                          {isSelf && <span className="self-tag">YOU</span>}
                        </td>
                        <td>{u.email}</td>
                        <td>
                          <select
                            className="admin-role-select"
                            value={u.role}
                            disabled={isSelf}
                            onChange={(e) => handleRoleChange(u.id, e.target.value)}
                            aria-label={`Role for ${u.email}`}
                          >
                            <option value="USER">USER</option>
                            <option value="INVESTIGATOR">INVESTIGATOR</option>
                            <option value="ADMIN">ADMIN</option>
                          </select>
                        </td>
                        <td>
                          <button
                            type="button"
                            disabled={isSelf}
                            className={`status-pill ${u.is_active ? "status-active" : "status-inactive"}`}
                            onClick={() => handleStatusToggle(u)}
                          >
                            {u.is_active ? "Active" : "Suspended"}
                          </button>
                        </td>
                        <td>
                          {u.last_login ? new Date(u.last_login).toLocaleString() : "Never"}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="icon-danger-btn"
                            disabled={isSelf}
                            title={isSelf ? "Cannot delete current admin" : "Delete user"}
                            onClick={() => handleDeleteUser(u)}
                          >
                            <Trash2 size={15} />
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                  {!loading && users.length === 0 && (
                    <tr>
                      <td colSpan={6} className="empty-cell">
                        No users found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {adminTab === "analytics" && (
          <section className="panel-card glass-panel">
            <div className="panel-card-header">
              <h2>
                <Activity size={18} /> Security &amp; Authentication Audit Log
              </h2>
              <span className="muted-tag">Latest 25 SQLite Events</span>
            </div>

            <div className="admin-table-wrap">
              <table className="admin-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Event Type</th>
                    <th>User ID</th>
                    <th>Detail</th>
                    <th>IP</th>
                  </tr>
                </thead>
                <tbody>
                  {(analytics?.audit_logs || []).map((log) => (
                    <tr key={log.id}>
                      <td>{new Date(log.created_at).toLocaleString()}</td>
                      <td>
                        <code>{log.event_type}</code>
                      </td>
                      <td>{log.user_id ? <code>{log.user_id.slice(0, 8)}...</code> : "—"}</td>
                      <td>{log.detail || "—"}</td>
                      <td>{log.ip_address || "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </main>
    </div>
  );
}
