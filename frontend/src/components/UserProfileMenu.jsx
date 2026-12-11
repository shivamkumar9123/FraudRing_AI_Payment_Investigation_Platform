import React, { useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  ChevronDown,
  LayoutDashboard,
  LogOut,
  Shield,
  UserCheck,
  User as UserIcon,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function UserProfileMenu() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [open, setOpen] = useState(false);
  const menuRef = useRef(null);

  useEffect(() => {
    const handleClickOutside = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, []);

  if (!user) return null;

  const initials = (user.full_name || user.email || "U")
    .split(" ")
    .filter(Boolean)
    .slice(0, 2)
    .map((p) => p[0].toUpperCase())
    .join("");

  const roleClass = `role-badge role-${user.role.toLowerCase()}`;

  const handleLogout = async () => {
    setOpen(false);
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="user-profile-menu" ref={menuRef}>
      <button
        type="button"
        className="user-menu-trigger"
        onClick={() => setOpen((prev) => !prev)}
        aria-expanded={open}
      >
        <span className="user-avatar-chip">{initials}</span>
        <span className="user-trigger-info">
          <span className="user-trigger-name">{user.full_name}</span>
          <span className={roleClass}>{user.role}</span>
        </span>
        <ChevronDown size={15} className={`chevron ${open ? "rotated" : ""}`} />
      </button>

      {open && (
        <div className="user-dropdown glass-panel">
          <div className="user-dropdown-header">
            <div className="dropdown-user-name">{user.full_name}</div>
            <div className="dropdown-user-email">{user.email}</div>
            <span className={roleClass}>{user.role} CLEARANCE</span>
          </div>

          <div className="user-dropdown-links">
            <Link
              to="/dashboard"
              className={`dropdown-item ${location.pathname === "/dashboard" ? "active" : ""}`}
              onClick={() => setOpen(false)}
            >
              <UserIcon size={15} />
              <span>Personal Dashboard &amp; Security</span>
            </Link>

            {(user.role === "INVESTIGATOR" || user.role === "ADMIN") && (
              <Link
                to="/investigator"
                className={`dropdown-item ${location.pathname === "/investigator" ? "active" : ""}`}
                onClick={() => setOpen(false)}
              >
                <UserCheck size={15} />
                <span>Investigator Workbench</span>
              </Link>
            )}

            {user.role === "ADMIN" && (
              <Link
                to="/admin"
                className={`dropdown-item ${location.pathname === "/admin" ? "active" : ""}`}
                onClick={() => setOpen(false)}
              >
                <Shield size={15} />
                <span>Admin Control Center</span>
              </Link>
            )}

            <button type="button" className="dropdown-item danger" onClick={handleLogout}>
              <LogOut size={15} />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
