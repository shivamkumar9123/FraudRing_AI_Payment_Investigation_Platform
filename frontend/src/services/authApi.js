import { getFreshFirebaseToken, isFirebaseConfigured } from "./firebaseClient";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

const ACCESS_TOKEN_KEY = "fraudring_access_token";
const REMEMBER_KEY = "fraudring_remember_me";

let inMemoryToken = null;
let refreshPromise = null;
let sessionExpiredHandler = null;

export function registerSessionExpiredHandler(fn) {
  sessionExpiredHandler = fn;
}

export function getAuthToken() {
  if (inMemoryToken) return inMemoryToken;
  const stored =
    sessionStorage.getItem(ACCESS_TOKEN_KEY) ||
    localStorage.getItem(ACCESS_TOKEN_KEY);
  if (stored) {
    inMemoryToken = stored;
  }
  return inMemoryToken;
}

export function setAuthToken(token, rememberMe = null) {
  inMemoryToken = token || null;
  if (!token) {
    sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    localStorage.removeItem(ACCESS_TOKEN_KEY);
    return;
  }
  const shouldPersist =
    rememberMe !== null
      ? Boolean(rememberMe)
      : localStorage.getItem(REMEMBER_KEY) === "true";
  if (rememberMe !== null) {
    localStorage.setItem(REMEMBER_KEY, shouldPersist ? "true" : "false");
  }
  if (shouldPersist) {
    localStorage.setItem(ACCESS_TOKEN_KEY, token);
    sessionStorage.removeItem(ACCESS_TOKEN_KEY);
  } else {
    sessionStorage.setItem(ACCESS_TOKEN_KEY, token);
    localStorage.removeItem(ACCESS_TOKEN_KEY);
  }
}

export function clearAuthStorage() {
  inMemoryToken = null;
  sessionStorage.removeItem(ACCESS_TOKEN_KEY);
  localStorage.removeItem(ACCESS_TOKEN_KEY);
}

export function extractErrorMessage(payload, fallback = "Request failed") {
  if (!payload) return fallback;
  if (typeof payload.detail === "string") return payload.detail;
  if (Array.isArray(payload.detail) && payload.detail.length > 0) {
    return payload.detail
      .map((item) => item?.msg || JSON.stringify(item))
      .join(" ");
  }
  if (typeof payload.message === "string") return payload.message;
  return fallback;
}

async function parseJsonSafe(res) {
  return res.json().catch(() => ({}));
}

export async function refreshSession() {
  if (refreshPromise) return refreshPromise;
  refreshPromise = (async () => {
    const res = await fetch(`${API_BASE}/api/auth/refresh`, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    if (!res.ok) {
      clearAuthStorage();
      throw new Error("Session expired");
    }
    const data = await parseJsonSafe(res);
    if (data?.access_token) {
      setAuthToken(data.access_token);
    }
    return data;
  })();

  try {
    return await refreshPromise;
  } finally {
    refreshPromise = null;
  }
}

export async function authorizedFetch(path, options = {}, _retried = false) {
  let token = getAuthToken();
  if (isFirebaseConfigured()) {
    const fbToken = await getFreshFirebaseToken().catch(() => null);
    if (fbToken) {
      token = fbToken;
      setAuthToken(fbToken);
    }
  }
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (options.body && !(options.body instanceof FormData) && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    credentials: "include",
  });

  if (res.status === 401 && !_retried && !path.includes("/api/auth/refresh") && !path.includes("/api/auth/login")) {
    if (isFirebaseConfigured()) {
      const freshFbToken = await getFreshFirebaseToken().catch(() => null);
      if (freshFbToken) {
        setAuthToken(freshFbToken);
        return authorizedFetch(path, options, true);
      }
      clearAuthStorage();
      if (sessionExpiredHandler) sessionExpiredHandler();
      throw new Error("Your Firebase session has expired. Please sign in again.");
    }
    try {
      await refreshSession();
      return authorizedFetch(path, options, true);
    } catch {
      clearAuthStorage();
      if (sessionExpiredHandler) {
        sessionExpiredHandler();
      }
      throw new Error("Your session has expired. Please sign in again.");
    }
  }

  return res;
}

export async function exchangeFirebaseSession(idToken, fullName = null, rememberMe = true) {
  const res = await fetch(`${API_BASE}/api/auth/firebase-session`, {
    method: "POST",
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify({ id_token: idToken, full_name: fullName }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Firebase session verification failed"));
  }
  setAuthToken(data.access_token, rememberMe);
  return data;
}

export async function getAuthProviders() {
  const res = await fetch(`${API_BASE}/api/auth/providers`, { credentials: "include" });
  if (!res.ok) return { password_auth: true, google_oauth_enabled: false };
  return parseJsonSafe(res);
}

export async function registerUser({ full_name, email, password, confirm_password, accept_terms }) {
  const res = await fetch(`${API_BASE}/api/auth/register`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ full_name, email, password, confirm_password, accept_terms }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Registration failed"));
  }
  return data;
}

export async function verifyEmailToken(token) {
  const res = await fetch(`${API_BASE}/api/auth/verify-email`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Invalid verification token."));
  }
  return data;
}

export async function resendVerificationEmail(email) {
  const res = await fetch(`${API_BASE}/api/auth/resend-verification`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Unable to resend verification email."));
  }
  return data;
}

export async function verifyEmailOtp({ email, otp_code }) {
  const res = await fetch(`${API_BASE}/api/auth/verify-otp`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, otp_code }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Invalid or expired OTP code."));
  }
  return data;
}

export async function requestLoginOtp({ email, remember_me }) {
  const res = await fetch(`${API_BASE}/api/auth/otp/request-login`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, remember_me: Boolean(remember_me) }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Unable to send login OTP."));
  }
  return data;
}

export async function resendLoginOtp({ challenge_token }) {
  const res = await fetch(`${API_BASE}/api/auth/otp/resend`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ challenge_token }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Unable to resend login OTP."));
  }
  return data;
}

export async function verifyLoginOtp({ challenge_token, otp_code, remember_me = false }) {
  const res = await fetch(`${API_BASE}/api/auth/otp/verify-login`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ challenge_token, otp_code }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Invalid or expired OTP code."));
  }
  setAuthToken(data.access_token, remember_me);
  return data;
}

export async function toggleOtp2FA({ enabled, current_password }) {
  const res = await authorizedFetch("/api/auth/otp/toggle-2fa", {
    method: "POST",
    body: JSON.stringify({ enabled: Boolean(enabled), current_password }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Unable to update two-factor OTP setting."));
  }
  return data;
}

export async function loginUser({ email, password, remember_me }) {
  const res = await fetch(`${API_BASE}/api/auth/login`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password, remember_me: Boolean(remember_me) }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Invalid email or password"));
  }
  if (!data?.otp_required && data?.access_token) {
    setAuthToken(data.access_token, remember_me);
  }
  return data;
}

export async function logoutUser() {
  try {
    await authorizedFetch("/api/auth/logout", { method: "POST" }, true);
  } finally {
    clearAuthStorage();
    localStorage.removeItem(REMEMBER_KEY);
  }
}

export async function fetchMe() {
  const res = await authorizedFetch("/api/auth/me");
  const data = await parseJsonSafe(res);
  if (!res.ok) {
    throw new Error(extractErrorMessage(data, "Failed to verify session"));
  }
  return data;
}

export async function updateProfile(full_name) {
  const res = await authorizedFetch("/api/auth/profile", {
    method: "PATCH",
    body: JSON.stringify({ full_name }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to update profile"));
  return data;
}

export async function changePassword({ current_password, new_password, confirm_password }) {
  const res = await authorizedFetch("/api/auth/change-password", {
    method: "POST",
    body: JSON.stringify({ current_password, new_password, confirm_password }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to change password"));
  return data;
}

export async function forgotPassword(email) {
  const res = await fetch(`${API_BASE}/api/auth/forgot-password`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to request password reset"));
  return data;
}

export async function resetPassword({ token, email, otp_code, new_password, confirm_password }) {
  const body = { new_password, confirm_password };
  if (token) body.token = token;
  if (email) body.email = email;
  if (otp_code) body.otp_code = otp_code;
  const res = await fetch(`${API_BASE}/api/auth/reset-password`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to reset password"));
  return data;
}

export async function fetchUserDashboard() {
  const res = await authorizedFetch("/api/user/dashboard");
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to load personal dashboard"));
  return data;
}

export async function fetchInvestigatorOverview() {
  const res = await authorizedFetch("/api/investigator/overview");
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to load investigator overview"));
  return data;
}

export async function adminListUsers() {
  const res = await authorizedFetch("/api/admin/users");
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to fetch registered users"));
  return data;
}

export async function adminGetUser(userId) {
  const res = await authorizedFetch(`/api/admin/users/${encodeURIComponent(userId)}`);
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to fetch user details"));
  return data;
}

export async function adminUpdateUserRole(userId, role) {
  const res = await authorizedFetch(`/api/admin/users/${encodeURIComponent(userId)}/role`, {
    method: "PATCH",
    body: JSON.stringify({ role }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to update user role"));
  return data;
}

export async function adminUpdateUserStatus(userId, is_active) {
  const res = await authorizedFetch(`/api/admin/users/${encodeURIComponent(userId)}/status`, {
    method: "PATCH",
    body: JSON.stringify({ is_active }),
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to update user status"));
  return data;
}

export async function adminDeleteUser(userId) {
  const res = await authorizedFetch(`/api/admin/users/${encodeURIComponent(userId)}`, {
    method: "DELETE",
  });
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to delete user"));
  return data;
}

export async function adminGetAnalytics() {
  const res = await authorizedFetch("/api/admin/analytics");
  const data = await parseJsonSafe(res);
  if (!res.ok) throw new Error(extractErrorMessage(data, "Failed to load admin analytics"));
  return data;
}
